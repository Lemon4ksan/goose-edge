// SPDX-License-Identifier: Apache-2.0

// Per-worker multiplexed event loop driving HTTP/HTTPS, WebSocket, and SSE connections.
namespace dataplane;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import config from "../config";
import router from "../router";
import state from "../state";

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
    w.limiters.clear();
    w.telem_queue.clear();
    let wid_salt = core::mul_sat_u64(worker_id as u64, 0xBF58476D1CE4E5B9);
    for pi in TARGET_INDEX_CAP {
        w.target_rng_state[pi] = 0x9E3779B97F4A7C15 ^ wid_salt ^ (pi as u64);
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

// Reconciles worker state when `snap.config_version` changes (releases stale route limiters
// and resynchronizes per-worker live connection counts into the active snapshot clusters).
fn worker_reconcile_snapshot(w: WorkerRuntime&, snap: state::RuntimeSnapshot&) {
    if w.has_snapshot && snap.config_version == w.last_snapshot_gen {
        return;
    }
    for &lim in w.limiters {
        security::release_edge_rate_limiter(lim);
    }
    w.limiters.clear();
    for pi in snap.pools.len {
        guard pi < TARGET_INDEX_CAP else { break; };
        let cl .= snap.pools[pi].cluster;
        for ti in cl.targets.len {
            guard ti < TARGET_INDEX_CAP else { break; };
            cl.targets[ti].active_conns = w.target_active_conns[pi][ti];
        }
    }
    w.has_snapshot = true;
    w.last_snapshot_gen = snap.config_version;
}

// Closes all live connections, releases rate limiters, drains pooled sockets, and closes `Poller`.
fn worker_close(w: WorkerRuntime&) {
    var empty_snap = state::RuntimeSnapshot { .. };
    for i in w.conns.len {
        if w.conns[i].in_use {
            close_conn_slot(w, empty_snap, i as i32, 0);
        }
    }
    for &lim in w.limiters {
        security::release_edge_rate_limiter(lim);
    }
    w.limiters.clear();
    net::drain_stream_pool(w.upstream_pool);
    net::close_poller(w.poller);
    w.conns.clear();
    w.free_slots.clear();
    w.telem_queue.clear();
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
    slot.client_fd = fd;
    let _ = net::tcp_set_nonblocking(fd, true);
    let _ = net::tcp_set_nodelay(fd, true);
    if !slot.client_ip.try_set(client_ip) {
        slot.client_ip.clear();
    }

    if snap.listeners[listener_idx].protocol == config::ListenerProtocol.Https {
        let ep, ok_tls = open_server_tls_for_slot(snap, listener_idx);
        if !ok_tls {
            release_aborted_accept_slot(w, conn_idx);
            return false;
        }
        slot.has_client_tls = true;
        slot.client_tls = ep;
        slot.stage = ConnStage.TlsHandshake;
    } else {
        slot.stage = ConnStage.ReadClientHead;
    }
    slot.deadline_ns = calc_deadline_ns(now_ns, CONN_DEFAULT_READ_MS);
    sync_conn_poll_interests(w, conn_idx, slot);
    return true;
}

inline fn apply_poller_side_flags(
    ev:       const core::PollReadyEvent&,
    readable: bool&,
    writable: bool&,
    errored:  bool&,
) {
    if (ev.events & core::POLL_READ) != 0 || ev.is_eof { readable = true; }
    if (ev.events & core::POLL_WRITE) != 0 { writable = true; }
    if (ev.events & (core::POLL_ERROR | core::POLL_HANGUP)) != 0 { errored = true; }
}

fn dispatch_poller_ready_events(
    w:      WorkerRuntime&,
    events: const core::PollReadyEvent[..64]&,
    count:  i32,
) {
    for ei in count {
        let ev = events[ei];
        if ev.is_timer { continue; }
        let conn_idx = (ev.tag >> 1) as i32;
        if conn_idx < 0 || conn_idx >= w.conns.len { continue; }
        let slot .= w.conns[conn_idx];
        if !slot.in_use { continue; }
        if (ev.tag & 1) != 0 {
            apply_poller_side_flags(
                ev, slot.upstream_readable, slot.upstream_writable, slot.upstream_err,
            );
        } else {
            apply_poller_side_flags(
                ev, slot.client_readable, slot.client_writable, slot.client_err,
            );
        }
    }
}

fn slot_needs_step(slot: const ConnSlot&, now_ns: u64) -> bool {
    if !slot.in_use {
        return false;
    }
    if slot.client_readable || slot.client_writable || slot.client_err {
        return true;
    }
    if slot.upstream_readable || slot.upstream_writable || slot.upstream_err {
        return true;
    }
    if slot.deadline_ns > 0 && now_ns >= slot.deadline_ns {
        return true;
    }
    return conn_slot_has_pending_local_work(slot);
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

    var any_local = false;
    for i in w.conns.len {
        if w.conns[i].in_use && conn_slot_has_pending_local_work(w.conns[i]) {
            any_local = true;
            break;
        }
    }

    let eff_timeout: i64 = if any_local { 0 } else { timeout_ms };
    var events: core::PollReadyEvent[..64] = [];
    let ready_n = net::poll_events(w.poller, eff_timeout, now_ns, events);
    if ready_n > 0 {
        dispatch_poller_ready_events(w, events, min(ready_n, 64));
    }

    var stepped: i64 = 0;
    for i in w.conns.len {
        if slot_needs_step(w.conns[i], now_ns) {
            step_conn_slot(w, snap, dec, i as i32, now_ns);
            stepped = core::add_sat_i64(stepped, 1);
        }
    }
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
