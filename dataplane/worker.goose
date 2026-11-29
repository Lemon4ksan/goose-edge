// SPDX-License-Identifier: Apache-2.0

// Per-worker multiplexed event loop driving HTTP/1.x, HTTP/2, HTTP/3, WebSocket, and SSE.
namespace dataplane;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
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

const WORKER_UPSTREAM_POOL_MAX_PER_HOST: i32 = 64;
const WORKER_UPSTREAM_POOL_SOFT_CAP:     i32 = 64;
const WORKER_UPSTREAM_IDLE_NS:           i64 = 60000000000;

// Initializes a worker event-loop runtime, OS socket poller, and upstream keep-alive pool.
fn worker_init(w: WorkerRuntime&, worker_id: i32) -> bool {
    w.worker_id = worker_id;
    w.has_snapshot = false;
    w.last_snapshot_gen = 0;
    w.active_conn_count = 0;
    w.conns.clear();
    w.free_slots.clear();
    w.h2_streams.clear();
    w.free_h2_streams.clear();
    w.h2_slab_data.clear();
    w.h2_slab_meta.clear();
    w.free_h2_slabs.clear();
    w.h2_drain_scratch.clear();
    w.limiters.clear();
    w.telem_queue.clear();
    w.access_log_queue.clear();
    w.target_active_conns = [[0; 16]; 16];

    w.upstream_pool = net::new_stream_pool(
        WORKER_UPSTREAM_POOL_MAX_PER_HOST,
        WORKER_UPSTREAM_POOL_SOFT_CAP,
        WORKER_UPSTREAM_POOL_SOFT_CAP,
    );
    net::configure_stream_pool(
        w.upstream_pool,
        WORKER_UPSTREAM_POOL_MAX_PER_HOST,
        false,
        WORKER_UPSTREAM_IDLE_NS,
    );

    let drv_cfg = net_internal::auto_transport_driver_config();
    w.poller = net::new_poller(drv_cfg);
    if !net::enable_os_multiplexing(w.poller) {
        net::drain_stream_pool(w.upstream_pool);
        net::close_poller(w.poller);
        return false;
    }
    return true;
}

// Reconciles worker state when `snap.config_version` changes (releases stale route limiters,
// remaps live connections by pool/target/route/listener identity, and resynchronizes counts).
fn worker_reconcile_snapshot(w: WorkerRuntime&, snap: state::RuntimeSnapshot&) {
    guard snap.config_version > 0 else { return; }
    if w.has_snapshot && snap.config_version == w.last_snapshot_gen {
        return;
    }
    for &lim in w.limiters {
        security::release_edge_rate_limiter(lim);
    }
    w.limiters.clear();
    w.target_active_conns = [[0; 16]; 16];
    for &slot in w.conns {
        if slot.in_use {
            dataplane_internal::remap_slot_snapshot_indices(w, snap, slot);
        }
    }
    dataplane_internal::h2_remap_streams_on_snapshot(w, snap);
    dataplane_internal::h3_reconcile_listeners_on_snapshot(w, snap);
    dataplane_internal::h3_remap_streams_on_snapshot(w, snap);
    dataplane_internal::sync_snapshot_pool_active_conns(w, snap);
    w.has_snapshot = true;
    w.last_snapshot_gen = snap.config_version;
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
    net::drain_stream_pool(w.upstream_pool);
    net::close_poller(w.poller);
    w.conns.clear();
    w.free_slots.clear();
    w.h2_streams.clear();
    w.free_h2_streams.clear();
    w.h2_slab_data.clear();
    w.h2_slab_meta.clear();
    w.free_h2_slabs.clear();
    core::secure_zeroize_slice(w.h2_drain_scratch[..]);
    w.h2_drain_scratch.clear();
    w.telem_queue.clear();
    w.access_log_queue.clear();
    w.upstream_trust_store = tls::TrustAnchorStore { .. };
    w.upstream_insecure_skip_verify = false;
    w.active_conn_count = 0;
    w.has_snapshot = false;
    w.last_snapshot_gen = 0;
}

// Closes all live connections, releases rate limiters, drains pooled sockets, and closes `Poller`.
fn worker_close(w: WorkerRuntime&) {
    var empty_snap = state::RuntimeSnapshot { .. };
    worker_close_with_snap(w, empty_snap);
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
    let cap_limit = min(snap.runtime.max_conns_per_worker, MAX_WORKER_CONN_SLOTS);
    guard w.active_conn_count < cap_limit else { return false; };

    let conn_idx, ok_alloc = dataplane_internal::alloc_conn_slot(w);
    let ci: i64 = conn_idx;
    guard ok_alloc && ci >= 0 && ci < w.conns.len else { return false; };
    let slot .= w.conns[ci];
    slot.listener_idx = listener_idx;
    let _ = slot.listener_name.try_set(snap.listeners[li].name[..]);
    slot.client_fd = fd;
    let _ = net::tcp_set_nonblocking(fd, true);
    let _ = net::tcp_set_nodelay(fd, true);
    if !slot.client_ip.try_set(client_ip) {
        slot.client_ip.clear();
    }

    if snap.listeners[li].protocol == config::ListenerProtocol.Tcp {
        if !dataplane_internal::init_tcp_stream_accept_slot(snap, slot, listener_idx, now_ns) {
            dataplane_internal::release_aborted_accept_slot(w, conn_idx);
            return false;
        }
    } else if snap.listeners[li].protocol == config::ListenerProtocol.Https {
        let ep, ok_tls = dataplane_internal::open_server_tls_for_slot(snap, listener_idx);
        if !ok_tls {
            dataplane_internal::release_aborted_accept_slot(w, conn_idx);
            return false;
        }
        slot.has_client_tls = true;
        slot.client_tls = ep;
        slot.stage = ConnStage.TlsHandshake;
        slot.deadline_ns = dataplane_internal::calc_deadline_ns(now_ns, CONN_DEFAULT_READ_MS);
    } else {
        slot.stage = ConnStage.ReadClientHead;
        slot.deadline_ns = dataplane_internal::calc_deadline_ns(now_ns, CONN_DEFAULT_READ_MS);
    }
    let ok_c, _ = dataplane_internal::sync_conn_poll_interests(w, conn_idx, slot);
    if !ok_c {
        dataplane_internal::release_aborted_accept_slot(w, conn_idx);
        return false;
    }
    return true;
}

// Computes effective epoll/kqueue/IOCP poll timeout in milliseconds clamped by active deadlines.
fn calc_effective_poll_timeout_ms(
    w:          const WorkerRuntime&,
    timeout_ms: u32,
    now_ns:     u64,
) -> i64 {
    var min_ms: i64 = timeout_ms;
    if !dataplane_internal::min_conn_deadline_ms(w, now_ns, min_ms) { return 0; }
    if !dataplane_internal::min_h2_stream_deadline_ms(w, now_ns, min_ms) { return 0; }
    if !dataplane_internal::calc_h3_effective_poll_timeout_ms(w, now_ns, min_ms) { return 0; }
    return max(min_ms, 0);
}

// Advances all ready or timed-out connections once and updates poller registrations.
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
    var events: core::PollReadyEvent[..64] = [];
    let ready_n = net::poll_events(w.poller, eff_timeout, now_ns, events);
    if ready_n > 0 {
        dataplane_internal::dispatch_poller_ready_events(w, events, min(ready_n, 64));
    }

    var stepped: i64 = 0;
    for i in w.conns.len {
        let cidx = i as i32;
        if w.conns[i].stage == ConnStage.H2Multiplex {
            if dataplane_internal::h2_slot_needs_step(w, cidx, w.conns[i], now_ns) {
                dataplane_internal::step_h2_multiplex_conn(w, snap, dec, cidx, now_ns);
                stepped = core::add_sat_i64(stepped, 1);
            }
            continue;
        }
        if dataplane_internal::slot_needs_step(w.conns[i], now_ns) {
            dataplane_internal::step_conn_slot(w, snap, dec, cidx, now_ns);
            if w.conns[i].in_use && w.conns[i].stage == ConnStage.H2Multiplex {
                dataplane_internal::step_h2_multiplex_conn(w, snap, dec, cidx, now_ns);
            }
            stepped = core::add_sat_i64(stepped, 1);
        }
    }
    stepped = core::add_sat_i64(stepped, dataplane_internal::h3_step_listeners(w, snap, dec, now_ns));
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
