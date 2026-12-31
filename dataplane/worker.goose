// SPDX-License-Identifier: Apache-2.0

// Per-worker multiplexed event loop driving HTTP/1.x, HTTP/2, HTTP/3, WebSocket, and SSE.
namespace dataplane;

import std;
import os;
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import config.config;
import router.router;
import state.state;
import .types;
import .runtime_types;
import .runtime_internal;
import .conn_io_internal;
import .conn_fsm;
import .conn_upstream_internal;
import .conn_relay_internal;
import .h2_slot_internal;
import .h2_loop_internal;
import .http2_frontend;
import .h3_slot_internal;
import .h3_loop_internal;
import .http3_frontend;
import .worker_internal;

namespace core = wing_core;
namespace net = wing_net;
namespace security = wing_security;
namespace tls = wing_tls;

extern fn edge_epoll_wait_events(
    epfd:       i64,
    out_fds:    i64[:],
    out_udata:  u64[:],
    out_events: u32[:],
    timeout_ms: i32,
) -> i32 = "wing_epoll_wait_events";

abortfree fn clear_worker_pool_storage(w: WorkerRuntime&) {
    w.conns.clear();
    w.free_slots.clear();
    w.head_4k_bufs.clear();
    w.free_head_4k_bufs.clear();
    w.head_64k_bufs.clear();
    w.free_head_64k_bufs.clear();
    w.h1_bufs.clear();
    w.free_h1_bufs.clear();
    w.tls_bufs.clear();
    w.free_tls_bufs.clear();
    w.relay_bufs.clear();
    w.free_relay_bufs.clear();
    w.io_16k_bufs.clear();
    w.free_io_16k_bufs.clear();
    w.client_cert_bufs.clear();
    w.free_client_cert_bufs.clear();
    w.ready_conns.clear();
    w.next_ready_conns.clear();
    w.h2_streams.clear();
    w.free_h2_streams.clear();
    w.h2_slab_data.clear();
    w.h2_slab_meta.clear();
    w.free_h2_slabs.clear();
    core::secure_zeroize_slice(w.h2_drain_scratch[..]);
    w.h2_drain_scratch.clear();
    w.telem_queue.clear();
    w.access_log_queue.clear();
    w.ip_counts.clear();
    w.ip_counts_used = 0;
    w.ip_counts_tombstones = 0;
    w.cached_mem_current = 0;
    w.last_mem_check_ns = 0;
    w.accepts_since_mem_check = 0;
    w.evict_cursor = 0;
}

// Initializes a worker event-loop runtime, OS epoll multiplexer, and idle upstream pool.
abortfree fn worker_init(w: WorkerRuntime&, worker_id: i32) -> bool {
    w.worker_id = worker_id;
    w.has_snapshot = false;
    w.last_snapshot_gen = 0;
    w.last_topology_version = 0;
    w.last_health_version = 0;
    w.last_limiter_sig = 0;
    w.active_conn_count = 0;
    w.earliest_deadline_ns = 0;
    w.telem_urgent = false;
    clear_worker_pool_storage(w);
    w.up_conns.clear();
    w.free_up_conns.clear();
    w.idle_upstreams.clear();
    w.limiters.clear();
    dataplane_internal::release_worker_tls_ctxs(w);
    tls::trust_store_release(w.upstream_trust_store);
    w.upstream_trust_store = tls::TrustStoreHandle { .. };
    var tls_env: u8[>..] = [];
    w.force_pure_tls = env("GOOSE_EDGE_TLS_BACKEND", tls_env) &&
        tls_env[..].eq_ascii_fold("pure");
    w.cgroup_mem_max = dataplane_internal::cgroup_memory_max();
    w.target_active_conns = [[0; 16]; 16];
    w.outlier_pools = [WorkerPoolOutlierState { .. }; 16];
    w.retry_budgets = [WorkerPoolRetryBudget { .. }; 16];

    w.epoll_fd = net::epoll_create();
    guard w.epoll_fd >= 0 else { return false; }
    return true;
}

abortfree fn hash_route_limiters_sig(routes: const config::RouteConfig[:]) -> u64 {
    var h = (core::FNV1A_64_OFFSET ^ (routes.len as u64)) * core::FNV1A_64_PRIME;
    for i in routes.len {
        let rt .= routes[i];
        let en = if rt.rate_limit.enabled { 1 as u64 } else { 0 as u64 };
        h = (h ^ core::fnv1a_64(rt.name[..])) * core::FNV1A_64_PRIME;
        h = (h ^ en) * core::FNV1A_64_PRIME;
        h = (h ^ rt.rate_limit.rps) * core::FNV1A_64_PRIME;
        h = (h ^ rt.rate_limit.burst) * core::FNV1A_64_PRIME;
    }
    return h;
}

fn reconcile_worker_topology(w: WorkerRuntime&, snap: state::RuntimeSnapshot&) {
    let lim_sig = hash_route_limiters_sig(snap.routes[..]);
    if !w.has_snapshot || lim_sig != w.last_limiter_sig {
        for &lim in w.limiters {
            security::release_edge_rate_limiter(lim);
        }
        w.limiters.clear();
        w.last_limiter_sig = lim_sig;
    }
    w.target_active_conns = [[0; 16]; 16];
    let n_conns = w.conns.len;
    for i in n_conns {
        guard i < w.conns.len else { break; }
        if w.conns[i].in_use {
            dataplane_internal::remap_slot_snapshot_indices(w, snap, w.conns[i]);
            dataplane_internal::enqueue_ready_conn(w, i as i32);
        }
    }
    dataplane_internal::h2_remap_streams_on_snapshot(w, snap);
    dataplane_internal::h3_reconcile_listeners_on_snapshot(w, snap);
    dataplane_internal::h3_remap_streams_on_snapshot(w, snap);
    dataplane_internal::sync_snapshot_pool_active_conns(w, snap);
    dataplane_internal::reconcile_worker_outlier_and_retry_pools(w, snap);
    dataplane_internal::sync_worker_server_tls_ctxs(w, snap);
}

// Reconciles worker state when `snap.config_version` changes. Full topology work runs only
// when topology_version changed (or legacy snapshots without version fields); health-only
// updates keep slots, limiters, and TLS contexts intact.
fn worker_reconcile_snapshot(w: WorkerRuntime&, snap: state::RuntimeSnapshot&) {
    guard snap.config_version > 0 else { return; }
    if w.has_snapshot && snap.config_version == w.last_snapshot_gen {
        return;
    }
    let topology_changed = !w.has_snapshot || snap.topology_version == 0 ||
        snap.topology_version != w.last_topology_version ||
        snap.health_version == w.last_health_version;
    if topology_changed {
        reconcile_worker_topology(w, snap);
    }
    w.has_snapshot = true;
    w.last_snapshot_gen = snap.config_version;
    w.last_topology_version = snap.topology_version;
    w.last_health_version = snap.health_version;
}

// Closes all live connections using caller-owned zeroized `empty_snap` to avoid extra stack reservation.
fn worker_close_with_snap(w: WorkerRuntime&, empty_snap: state::RuntimeSnapshot&) {
    for i in w.conns.len {
        guard i < w.conns.len else { break; }
        if w.conns[i].in_use {
            if w.conns[i].stage == ConnStage.H2Multiplex {
                dataplane_internal::close_h2_conn_and_streams(w, empty_snap, i as i32, 0);
            } else {
                dataplane_internal::close_conn_slot(w, empty_snap, i as i32, 0);
            }
        }
    }
    for si in w.h2_streams.len {
        guard si < w.h2_streams.len else { break; }
        if w.h2_streams[si].in_use {
            dataplane_internal::close_h2_stream_slot(w, empty_snap, si as i32, UpstreamEndMode.CloseSocket, 0);
        }
    }
    dataplane_internal::h3_close_all_listeners(w, empty_snap);
    for &lim in w.limiters {
        security::release_edge_rate_limiter(lim);
    }
    w.limiters.clear();
    dataplane_internal::drain_idle_upstreams(w);
    dataplane_internal::release_worker_tls_ctxs(w);
    if w.epoll_fd >= 0 {
        net::epoll_close(w.epoll_fd);
        w.epoll_fd = -1;
    }
    clear_worker_pool_storage(w);
    tls::trust_store_release(w.upstream_trust_store);
    w.upstream_trust_store = tls::TrustStoreHandle { .. };
    w.upstream_insecure_skip_verify = false;
    w.active_conn_count = 0;
    w.earliest_deadline_ns = 0;
    w.telem_urgent = false;
    w.has_snapshot = false;
    w.last_snapshot_gen = 0;
    w.last_topology_version = 0;
    w.last_health_version = 0;
}

// Closes all live connections, releases rate limiters, drains pooled sockets, and closes `Poller`.
fn worker_close(w: WorkerRuntime&) {
    var empty_snap = state::RuntimeSnapshot { .. };
    worker_close_with_snap(w, empty_snap);
}

fn init_accepted_conn_stage(
    w:            WorkerRuntime&,
    snap:         const state::RuntimeSnapshot&,
    slot:         ConnSlot&,
    listener_idx: i32,
    client_ip:    const u8[:],
    now_ns:       u64,
) -> bool {
    let li: i64 = listener_idx;
    guard li >= 0 && li < snap.listeners.len else { return false; }
    let lcfg .= snap.listeners[li];
    if lcfg.accept_proxy_protocol_v2 &&
        dataplane_internal::is_trusted_proxy_peer(lcfg.trusted_proxies[..], client_ip) {
        let hs_ms = if snap.runtime.tls_handshake_timeout_ms > 0 {
            snap.runtime.tls_handshake_timeout_ms
        } else {
            CONN_DEFAULT_TLS_HANDSHAKE_MS
        };
        slot.stage = ConnStage.ReadProxyV2;
        slot.deadline_ns = dataplane_internal::calc_deadline_ns(
            now_ns, min(hs_ms, dataplane::CONN_DEFAULT_PROXY_V2_MS),
        );
        return true;
    }
    return dataplane_internal::begin_post_proxy_v2_stage(w, snap, slot, listener_idx, now_ns);
}

// Registers a newly accepted client TCP socket with the worker's non-blocking state machine.
fn worker_accept_conn(
    w:            WorkerRuntime&,
    snap:         const state::RuntimeSnapshot&,
    fd:           i64,
    listener_idx: i32,
    client_ip:    const u8[:],
    now_ns:       u64,
) -> bool {
    guard fd > 0 else { return false; };
    let li: i64 = listener_idx;
    guard li >= 0 && li < snap.listeners.len else { return false; };
    let lcfg_probe .= snap.listeners[li];
    let proxy_peer = lcfg_probe.accept_proxy_protocol_v2 &&
        dataplane_internal::is_trusted_proxy_peer(lcfg_probe.trusted_proxies[..], client_ip);
    var listener_name_copy: u8[..64] = [];
    let _ = listener_name_copy.try_set(lcfg_probe.name[..]);
    guard dataplane_internal::admit_worker_conn_capacity(w, snap, client_ip, now_ns, proxy_peer) else {
        return false;
    }

    let conn_idx, ok_alloc = dataplane_internal::alloc_conn_slot(w);
    let ci = conn_idx as i64;
    guard ok_alloc && ci >= 0 && ci < w.conns.len && li < snap.listeners.len else { return false; };
    let slot .= w.conns[ci];
    slot.listener_idx = listener_idx;
    let _ = slot.listener_name.try_set(listener_name_copy[..]);
    slot.client_fd = fd;
    slot.accepted_ns = now_ns;
    slot.last_active_ns = now_ns;
    let _ = net::tcp_set_nonblocking(fd, true);
    let _ = net::tcp_set_nodelay(fd, true);
    dataplane_internal::slot_set_tracked_ip(w, slot, client_ip);

    if !init_accepted_conn_stage(w, snap, slot, listener_idx, client_ip, now_ns) {
        dataplane_internal::release_aborted_accept_slot(w, conn_idx);
        return false;
    }
    let ok_c, _ = dataplane_internal::sync_conn_poll_interests(w, conn_idx, slot);
    if !ok_c {
        dataplane_internal::release_aborted_accept_slot(w, conn_idx);
        return false;
    }
    dataplane_internal::note_worker_deadline(w, slot.deadline_ns);
    dataplane_internal::enqueue_ready_conn(w, conn_idx);
    return true;
}

// Computes effective epoll poll timeout in milliseconds clamped by ready queue and earliest deadline.
fn calc_effective_poll_timeout_ms(
    w:          const WorkerRuntime&,
    timeout_ms: u32,
    now_ns:     u64,
) -> at: i64
    ensures at >= 0
{
    if w.ready_conns.len > 0 { return 0; }
    var min_ms: i64 = timeout_ms;
    if w.earliest_deadline_ns > 0 {
        if !dataplane_internal::clamp_deadline_poll_ms(w.earliest_deadline_ns, now_ns, min_ms) {
            return 0;
        }
    }
    if !dataplane_internal::calc_h3_effective_poll_timeout_ms(w, now_ns, min_ms) { return 0; }
    return max(min_ms, 0);
}

fn slot_client_rx_is_empty(w: const WorkerRuntime&, slot: const ConnSlot&) -> bool {
    return dataplane_internal::slot_client_rx_len(w, slot) == 0;
}

abortfree fn finish_h2_ready_conn_step(w: WorkerRuntime&, cidx: i32) {
    let slot_i = cidx as i64;
    guard slot_i >= 0 && slot_i < w.conns.len && w.conns[slot_i].in_use else { return; }
    if dataplane_internal::note_h2_deadlines_and_check_local_work(w, cidx, w.conns[slot_i]) {
        dataplane_internal::enqueue_next_ready_conn(w, cidx);
    }
}

fn step_one_ready_conn(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    CoreDecision&,
    cidx:   i32,
    now_ns: u64,
) -> i64 {
    let slot_i = cidx as i64;
    guard slot_i >= 0 && slot_i < w.conns.len else { return 0; }
    w.conns[slot_i].in_ready_queue = false;
    guard w.conns[slot_i].in_use else { return 0; }
    if w.conns[slot_i].stage == ConnStage.H2Multiplex {
        dataplane_internal::step_h2_multiplex_conn(w, snap, dec, cidx, now_ns);
        finish_h2_ready_conn_step(w, cidx);
        return 1;
    }
    dataplane_internal::step_conn_slot(w, snap, dec, cidx, now_ns);
    guard slot_i < w.conns.len && w.conns[slot_i].in_use else { return 1; }
    if w.conns[slot_i].stage == ConnStage.H2Multiplex {
        dataplane_internal::step_h2_multiplex_conn(w, snap, dec, cidx, now_ns);
        finish_h2_ready_conn_step(w, cidx);
        return 1;
    }
    dataplane_internal::note_worker_deadline(w, w.conns[slot_i].deadline_ns);
    if conn_slot_has_pending_local_work(w, w.conns[slot_i]) {
        dataplane_internal::enqueue_next_ready_conn(w, cidx);
    }
    return 1;
}

fn sweep_worker_mem_pressure(w: WorkerRuntime&, now_ns: u64) {
    dataplane_internal::refresh_worker_mem_usage(w, now_ns, false);
    let lvl = dataplane_internal::worker_mem_pressure_level(w);
    if lvl >= 2 {
        let _ = dataplane_internal::evict_idle_batch_under_mem_pressure(w, now_ns, 16);
    } else if lvl == 1 {
        let _ = dataplane_internal::evict_idle_batch_under_mem_pressure(w, now_ns, 4);
    }
}

// Advances all ready or timed-out connections once and updates epoll registrations.
// Returns the number of connection slots processed during this tick.
fn worker_step_once(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        CoreDecision&,
    timeout_ms: u32,
    now_ns:     u64,
) -> i32 {
    worker_reconcile_snapshot(w, snap);

    let eff_timeout = calc_effective_poll_timeout_ms(w, timeout_ms, now_ns);
    var raw_fds:    i64[512] = [0; 512];
    var raw_udata:  u64[512] = [0; 512];
    var raw_events: u32[512] = [0; 512];
    let t_clamped = min(max(eff_timeout, 0), 2147483647) as i32;
    let ready_n = if w.epoll_fd >= 0 {
        edge_epoll_wait_events(
            w.epoll_fd, raw_fds[..], raw_udata[..], raw_events[..], t_clamped,
        )
    } else {
        0
    };
    if ready_n > 0 {
        dataplane_internal::dispatch_epoll_ready_events(
            w, raw_udata[..], raw_events[..], min(ready_n, WORKER_EPOLL_BATCH_CAP as i32),
        );
    }
    if w.earliest_deadline_ns > 0 && now_ns >= w.earliest_deadline_ns {
        dataplane_internal::sweep_worker_deadlines(w, now_ns);
    }
    sweep_worker_mem_pressure(w, now_ns);

    var stepped: i64 = 0;
    let ready_cnt = w.ready_conns.len;
    for ri in ready_cnt {
        guard ri < w.ready_conns.len else { break; }
        stepped += step_one_ready_conn(w, snap, dec, w.ready_conns[ri], now_ns);
    }
    w.ready_conns.clear();
    for ni in w.next_ready_conns.len {
        guard ni < w.next_ready_conns.len else { break; }
        w.ready_conns.push(w.next_ready_conns[ni]);
    }
    w.next_ready_conns.clear();
    if w.h3_listeners.len > 0 {
        stepped += dataplane_internal::h3_step_listeners(w, snap, dec, now_ns);
    }
    return stepped as i32;
}

// Drains queued telemetry batches into caller's sink buffer and returns the drained count.
fn worker_drain_telemetry(
    w:   WorkerRuntime&,
    out: state::TelemetryBatch[>..]&,
) -> i32 {
    let n = w.telem_queue.len as i32;
    guard n > 0 else { return 0; };
    for &tb in w.telem_queue {
        out.push(tb);
    }
    w.telem_queue.clear();
    return n;
}

// Drains queued access-log entries into caller's sink buffer and returns the drained count.
fn worker_drain_access_logs(
    w:   WorkerRuntime&,
    out: state::AccessLogEntry[>..]&,
) -> i64 {
    let n = w.access_log_queue.len;
    guard n > 0 else { return 0; }
    for &ent in w.access_log_queue {
        out.push(ent);
    }
    w.access_log_queue.clear();
    return n;
}
