// SPDX-License-Identifier: Apache-2.0

// Per-worker multiplexed event loop driving HTTP/HTTPS, WebSocket, and SSE connections.
namespace dataplane;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import pkg.config.config;
import pkg.router.router;
import pkg.state.state;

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
    for pi in TARGET_INDEX_CAP {
        for ti in TARGET_INDEX_CAP {
            w.target_active_conns[pi][ti] = 0;
        }
    }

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

fn find_snapshot_listener_idx(snap: const state::RuntimeSnapshot&, name: const u8[:]) -> i32 {
    for &l, i in snap.listeners {
        if l.name[..] == name {
            return i as i32;
        }
    }
    return -1;
}

fn find_snapshot_pool_target_idx(pool: const state::SnapshotPool&, tid: const u8[:]) -> i32 {
    for &id, i in pool.target_ids {
        if id[..] == tid {
            return i as i32;
        }
    }
    return -1;
}

fn find_snapshot_route_idx(snap: const state::RuntimeSnapshot&, name: const u8[:]) -> i32 {
    for &r, i in snap.routes {
        if r.name[..] == name {
            return i as i32;
        }
    }
    return -1;
}

fn abort_connecting_tcp_slot_for_reselect(
    w:          WorkerRuntime&,
    slot:       ConnSlot&,
    new_pi:     i32,
    exclude_ti: i32,
) {
    slot_deregister_upstream(w, slot);
    if slot.upstream_fd >= 0 {
        net::tcp_close(slot.upstream_fd);
        slot.upstream_fd = -1;
    }
    slot.upstream_rx.clear();
    slot.upstream_tx.clear();
    slot.upstream_tls_rx.clear();
    slot.upstream_tls_tx.clear();
    slot.upstream_eof = false;
    slot.upstream_readable = false;
    slot.upstream_writable = false;
    slot.upstream_err = false;
    slot.upstream_hup = false;
    slot.indices_orphaned = false;
    slot.counted_target_active = false;
    slot.pool_idx = new_pi;
    slot.target_idx = -1;
    slot.route_idx = -1;
    slot.target_id.clear();
    slot.tried_target_mask = if exclude_ti >= 0 {
        core::shl_sat_u64(1, exclude_ti as u32) as u16
    } else {
        0
    };
}

fn remap_slot_snapshot_indices(
    w:    WorkerRuntime&,
    snap: const state::RuntimeSnapshot&,
    slot: ConnSlot&,
) {
    if slot.listener_name.len > 0 {
        slot.listener_idx = find_snapshot_listener_idx(snap, slot.listener_name[..]);
    }
    guard slot.pool_name.len > 0 else { return; };

    let new_pi = state::find_snapshot_pool_index(snap, slot.pool_name[..]);
    let new_ti = if new_pi >= 0 {
        find_snapshot_pool_target_idx(snap.pools[new_pi], slot.target_id[..])
    } else {
        -1
    };
    let new_ri = if slot.route_name.len > 0 {
        find_snapshot_route_idx(snap, slot.route_name[..])
    } else {
        -1
    };
    let tcp_reselect = slot.is_tcp_stream && new_pi >= 0 &&
        slot.stage == ConnStage.ConnectUpstream && !slot.upstream_wrote_any &&
        (new_ti < 0 || !snap.pools[new_pi].cluster.targets[new_ti].is_healthy);
    if tcp_reselect {
        abort_connecting_tcp_slot_for_reselect(w, slot, new_pi, new_ti);
        return;
    }
    if new_pi < 0 || new_ti < 0 {
        slot.indices_orphaned = true;
        slot.counted_target_active = false;
        slot.upstream_keep_alive = false;
        slot.allow_retry_connect = false;
        slot.pool_idx = -1;
        slot.target_idx = -1;
        slot.route_idx = -1;
        return;
    }

    slot.indices_orphaned = false;
    slot.pool_idx = new_pi;
    slot.target_idx = new_ti;
    slot.route_idx = new_ri;
    if !slot.is_tcp_stream && new_ri < 0 {
        slot.allow_retry_connect = false;
    }
    slot.tried_target_mask = core::shl_sat_u64(1, new_ti as u32) as u16;
    if slot.counted_target_active && new_pi < TARGET_INDEX_CAP && new_ti < TARGET_INDEX_CAP {
        let cur = w.target_active_conns[new_pi][new_ti];
        w.target_active_conns[new_pi][new_ti] = core::add_sat_i64(cur, 1) as i32;
    }
}

fn remap_one_h2_stream(
    w:    WorkerRuntime&,
    snap: const state::RuntimeSnapshot&,
    hs:   H2StreamSlot&,
) {
    if hs.conn_idx >= 0 && hs.conn_idx < w.conns.len && w.conns[hs.conn_idx].in_use {
        hs.listener_idx = w.conns[hs.conn_idx].listener_idx;
    } else {
        hs.listener_idx = -1;
    }
    guard hs.pool_name.len > 0 else { return; }

    let p_idx = state::find_snapshot_pool_index(snap, hs.pool_name[..]);
    let t_idx = if p_idx >= 0 {
        find_snapshot_pool_target_idx(snap.pools[p_idx], hs.target_id[..])
    } else {
        -1
    };
    let r_idx = if hs.route_name.len > 0 {
        find_snapshot_route_idx(snap, hs.route_name[..])
    } else {
        -1
    };
    if p_idx < 0 || t_idx < 0 {
        hs.pool_idx = -1;
        hs.target_idx = -1;
        hs.route_idx = -1;
        hs.indices_orphaned = true;
        hs.counted_target_active = false;
        hs.upstream_keep_alive = false;
        hs.allow_retry_connect = false;
        return;
    }

    hs.indices_orphaned = false;
    hs.pool_idx = p_idx;
    hs.target_idx = t_idx;
    hs.route_idx = r_idx;
    if r_idx < 0 {
        hs.allow_retry_connect = false;
    }
    hs.tried_target_mask = core::shl_sat_u64(1, t_idx as u32) as u16;
    if hs.counted_target_active && p_idx < TARGET_INDEX_CAP && t_idx < TARGET_INDEX_CAP {
        w.target_active_conns[p_idx][t_idx] =
            core::add_sat_i64(w.target_active_conns[p_idx][t_idx], 1) as i32;
    }
}

fn h2_remap_streams_on_snapshot(w: WorkerRuntime&, snap: const state::RuntimeSnapshot&) {
    for &hs in w.h2_streams {
        guard hs.in_use else { continue; }
        remap_one_h2_stream(w, snap, hs);
    }
}

fn sync_snapshot_pool_active_conns(w: const WorkerRuntime&, snap: state::RuntimeSnapshot&) {
    for pi in snap.pools.len {
        guard pi < TARGET_INDEX_CAP else { break; };
        let cl .= snap.pools[pi].cluster;
        for ti in cl.targets.len {
            guard ti < TARGET_INDEX_CAP else { break; };
            cl.targets[ti].active_conns = w.target_active_conns[pi][ti];
        }
    }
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
    for pi in TARGET_INDEX_CAP {
        for ti in TARGET_INDEX_CAP {
            w.target_active_conns[pi][ti] = 0;
        }
    }
    for &slot in w.conns {
        if slot.in_use {
            remap_slot_snapshot_indices(w, snap, slot);
        }
    }
    h2_remap_streams_on_snapshot(w, snap);
    h3_reconcile_listeners_on_snapshot(w, snap);
    h3_remap_streams_on_snapshot(w, snap);
    sync_snapshot_pool_active_conns(w, snap);
    w.has_snapshot = true;
    w.last_snapshot_gen = snap.config_version;
}

// Closes all live connections, releases rate limiters, drains pooled sockets, and closes `Poller`.
fn worker_close(w: WorkerRuntime&) {
    var empty_snap = state::RuntimeSnapshot { .. };
    for i in w.conns.len {
        if w.conns[i].in_use {
            if w.conns[i].stage == ConnStage.H2Multiplex {
                close_h2_conn_and_streams(w, empty_snap, i as i32, 0);
            } else {
                close_conn_slot(w, empty_snap, i as i32, 0);
            }
        }
    }
    for si in w.h2_streams.len {
        if w.h2_streams[si].in_use {
            close_h2_stream_slot(w, empty_snap, si as i32, UpstreamEndMode.CloseSocket, 0);
        }
    }
    h3_close_all_listeners(w);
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
    guard listener_idx >= 0 && listener_idx < snap.listeners.len else { return false; };
    let cap_limit = min(snap.runtime.max_conns_per_worker, MAX_WORKER_CONN_SLOTS);
    guard w.active_conn_count < cap_limit else { return false; };

    let conn_idx, ok_alloc = alloc_conn_slot(w);
    guard ok_alloc else { return false; };
    let slot .= w.conns[conn_idx];
    slot.listener_idx = listener_idx;
    let _ = slot.listener_name.try_set(snap.listeners[listener_idx].name[..]);
    slot.client_fd = fd;
    let _ = net::tcp_set_nonblocking(fd, true);
    let _ = net::tcp_set_nodelay(fd, true);
    if !slot.client_ip.try_set(client_ip) {
        slot.client_ip.clear();
    }

    if snap.listeners[listener_idx].protocol == config::ListenerProtocol.Tcp {
        if !init_tcp_stream_accept_slot(snap, slot, listener_idx, now_ns) {
            release_aborted_accept_slot(w, conn_idx);
            return false;
        }
    } else if snap.listeners[listener_idx].protocol == config::ListenerProtocol.Https {
        let ep, ok_tls = open_server_tls_for_slot(snap, listener_idx);
        if !ok_tls {
            release_aborted_accept_slot(w, conn_idx);
            return false;
        }
        slot.has_client_tls = true;
        slot.client_tls = ep;
        slot.stage = ConnStage.TlsHandshake;
        slot.deadline_ns = calc_deadline_ns(now_ns, CONN_DEFAULT_READ_MS);
    } else {
        slot.stage = ConnStage.ReadClientHead;
        slot.deadline_ns = calc_deadline_ns(now_ns, CONN_DEFAULT_READ_MS);
    }
    let ok_c, _ = sync_conn_poll_interests(w, conn_idx, slot);
    if !ok_c {
        release_aborted_accept_slot(w, conn_idx);
        return false;
    }
    return true;
}

inline fn apply_poller_side_flags(
    ev:       const core::PollReadyEvent&,
    readable: bool&,
    writable: bool&,
    errored:  bool&,
    hup:      bool&,
) {
    if (ev.events & core::POLL_READ) != 0 || ev.is_eof { readable = true; }
    if (ev.events & core::POLL_WRITE) != 0 { writable = true; }
    if (ev.events & core::POLL_ERROR) != 0 { errored = true; }
    if (ev.events & core::POLL_HANGUP) != 0 { hup = true; }
}

inline fn dispatch_one_poller_event(w: WorkerRuntime&, ev: core::PollReadyEvent) {
    if ev.is_timer { return; }
    let kind = ev.tag & 3;
    if kind == POLL_TAG_H2_STREAM_UPSTREAM {
        h2_dispatch_poller_event(w, ev);
        return;
    }
    if kind == POLL_TAG_H3 {
        h3_dispatch_poller_event(w, ev);
        return;
    }
    let conn_idx = (ev.tag >> 2) as i32;
    if conn_idx < 0 || conn_idx >= w.conns.len { return; }
    let slot .= w.conns[conn_idx];
    if !slot.in_use { return; }
    if kind == POLL_TAG_H1_UPSTREAM {
        apply_poller_side_flags(
            ev, slot.upstream_readable, slot.upstream_writable,
            slot.upstream_err, slot.upstream_hup,
        );
    } else {
        apply_poller_side_flags(
            ev, slot.client_readable, slot.client_writable,
            slot.client_err, slot.client_hup,
        );
    }
}

fn dispatch_poller_ready_events(
    w:      WorkerRuntime&,
    events: const core::PollReadyEvent[..64]&,
    count:  i32,
) {
    for ei in count {
        dispatch_one_poller_event(w, events[ei]);
    }
}

fn slot_needs_step(slot: const ConnSlot&, now_ns: u64) -> bool {
    if !slot.in_use {
        return false;
    }
    if slot.client_readable || slot.client_writable || slot.client_err || slot.client_hup {
        return true;
    }
    if slot.upstream_readable || slot.upstream_writable || slot.upstream_err || slot.upstream_hup {
        return true;
    }
    if slot.deadline_ns > 0 && now_ns >= slot.deadline_ns {
        return true;
    }
    return conn_slot_has_pending_local_work(slot);
}

fn clamp_deadline_poll_ms(deadline_ns: u64, now_ns: u64, min_ms: i64&) -> bool {
    if deadline_ns == 0 { return true; }
    if now_ns >= deadline_ns { return false; }
    let rem_ns = core::sub_sat_u64(deadline_ns, now_ns);
    let ceil_ns = core::add_sat_u64(rem_ns, 999999);
    let rem_ms = core::mulhi_u64(ceil_ns, NS_TO_MS_MULHI_RECIP) as i64;
    if rem_ms < min_ms { min_ms = rem_ms; }
    return true;
}

fn min_h2_stream_deadline_ms(
    w:      const WorkerRuntime&,
    now_ns: u64,
    min_ms: i64&,
) -> bool {
    for &hs in w.h2_streams {
        if !hs.in_use { continue; }
        if !clamp_deadline_poll_ms(hs.deadline_ns, now_ns, min_ms) { return false; }
    }
    return true;
}

fn min_conn_deadline_ms(
    w:      const WorkerRuntime&,
    now_ns: u64,
    min_ms: i64&,
) -> bool {
    for i in w.conns.len {
        let s .= w.conns[i];
        if !s.in_use { continue; }
        let busy = if s.stage == ConnStage.H2Multiplex {
            h2_conn_has_pending_local_work(w, i as i32, s)
        } else {
            conn_slot_has_pending_local_work(s)
        };
        if busy { return false; }
        if !clamp_deadline_poll_ms(s.deadline_ns, now_ns, min_ms) { return false; }
    }
    return true;
}

fn calc_effective_poll_timeout_ms(
    w:          const WorkerRuntime&,
    timeout_ms: u32,
    now_ns:     u64,
) -> i64 {
    var min_ms: i64 = timeout_ms;
    if !min_conn_deadline_ms(w, now_ns, min_ms) { return 0; }
    if !min_h2_stream_deadline_ms(w, now_ns, min_ms) { return 0; }
    if !calc_h3_effective_poll_timeout_ms(w, now_ns, min_ms) { return 0; }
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
        dispatch_poller_ready_events(w, events, min(ready_n, 64));
    }

    var stepped: i64 = 0;
    for i in w.conns.len {
        let cidx = i as i32;
        if w.conns[i].stage == ConnStage.H2Multiplex {
            if h2_slot_needs_step(w, cidx, w.conns[i], now_ns) {
                step_h2_multiplex_conn(w, snap, dec, cidx, now_ns);
                stepped = core::add_sat_i64(stepped, 1);
            }
            continue;
        }
        if slot_needs_step(w.conns[i], now_ns) {
            step_conn_slot(w, snap, dec, cidx, now_ns);
            if w.conns[i].in_use && w.conns[i].stage == ConnStage.H2Multiplex {
                step_h2_multiplex_conn(w, snap, dec, cidx, now_ns);
            }
            stepped = core::add_sat_i64(stepped, 1);
        }
    }
    stepped = core::add_sat_i64(stepped, h3_step_listeners(w, snap, dec, now_ns));
    return stepped as i32;
}

// Returns current worker-local live connection count for `(pool_idx, target_idx)`.
fn worker_live_target_conns(
    w:          const WorkerRuntime&,
    pool_idx:   i32,
    target_idx: i32,
) -> i32 {
    guard pool_idx >= 0 && pool_idx < TARGET_INDEX_CAP else { return 0; };
    guard target_idx >= 0 && target_idx < TARGET_INDEX_CAP else { return 0; };
    return w.target_active_conns[pool_idx][target_idx];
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
