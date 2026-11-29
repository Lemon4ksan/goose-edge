// SPDX-License-Identifier: Apache-2.0

// Internal worker snapshot remapping, poller event dispatch, and deadline calculation helpers.
namespace dataplane_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import state.state;
import .types;
import .runtime_types;
import .runtime_internal;
import .conn_fsm;
import .h2_loop_internal;
import .h3_slot_internal;
import .h3_loop_internal;

fn abort_connecting_tcp_slot_for_reselect(
    w:          dataplane::WorkerRuntime&,
    slot:       dataplane::ConnSlot&,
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
    w:    dataplane::WorkerRuntime&,
    snap: const state::RuntimeSnapshot&,
    slot: dataplane::ConnSlot&,
) {
    if slot.listener_name.len > 0 {
        slot.listener_idx = find_snapshot_listener_idx(snap, slot.listener_name[..]);
    }
    guard slot.pool_name.len > 0 else { return; };

    let new_pi = state::find_snapshot_pool_index(snap, slot.pool_name[..]);
    let new_ti = if new_pi >= 0 && new_pi < snap.pools.len {
        find_snapshot_pool_target_idx(snap.pools[new_pi], slot.target_id[..])
    } else {
        -1
    };
    let new_ri = if slot.route_name.len > 0 {
        find_snapshot_route_idx(snap, slot.route_name[..])
    } else {
        -1
    };
    let pi = new_pi as i64;
    let ti = new_ti as i64;
    var tgt_ok = false;
    var tgt_unhealthy = false;
    if pi >= 0 && pi < snap.pools.len {
        let cl .= snap.pools[pi].cluster;
        if ti >= 0 && ti < cl.targets.len {
            tgt_ok = true;
            tgt_unhealthy = !cl.targets[ti].is_healthy;
        }
    }
    let tcp_reselect = slot.is_tcp_stream && pi >= 0 &&
        slot.stage == dataplane::ConnStage.ConnectUpstream && !slot.upstream_wrote_any &&
        (!tgt_ok || tgt_unhealthy);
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
    if slot.counted_target_active && new_pi < dataplane::TARGET_INDEX_CAP && new_ti < dataplane::TARGET_INDEX_CAP {
        let cur = w.target_active_conns[new_pi][new_ti];
        w.target_active_conns[new_pi][new_ti] = core::add_sat_i64(cur, 1) as i32;
    }
}

fn remap_one_h2_stream(
    w:    dataplane::WorkerRuntime&,
    snap: const state::RuntimeSnapshot&,
    hs:   dataplane::H2StreamSlot&,
) {
    let ci = hs.conn_idx as i64;
    if ci >= 0 && ci < w.conns.len && w.conns[ci].in_use {
        hs.listener_idx = w.conns[ci].listener_idx;
    } else {
        hs.listener_idx = -1;
    }
    guard hs.pool_name.len > 0 else { return; }

    let p_idx = state::find_snapshot_pool_index(snap, hs.pool_name[..]);
    let t_idx = if p_idx >= 0 && p_idx < snap.pools.len {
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
    if hs.counted_target_active && p_idx < dataplane::TARGET_INDEX_CAP && t_idx < dataplane::TARGET_INDEX_CAP {
        w.target_active_conns[p_idx][t_idx] =
            core::add_sat_i64(w.target_active_conns[p_idx][t_idx], 1) as i32;
    }
}

fn h2_remap_streams_on_snapshot(w: dataplane::WorkerRuntime&, snap: const state::RuntimeSnapshot&) {
    for &hs in w.h2_streams {
        guard hs.in_use else { continue; }
        remap_one_h2_stream(w, snap, hs);
    }
}

fn sync_snapshot_pool_active_conns(w: const dataplane::WorkerRuntime&, snap: state::RuntimeSnapshot&) {
    for pi in snap.pools.len {
        guard pi < dataplane::TARGET_INDEX_CAP else { break; };
        let cl .= snap.pools[pi].cluster;
        for ti in cl.targets.len {
            guard ti < dataplane::TARGET_INDEX_CAP else { break; };
            cl.targets[ti].active_conns = w.target_active_conns[pi][ti];
        }
    }
}

inline fn dispatch_one_poller_event(w: dataplane::WorkerRuntime&, ev: core::PollReadyEvent) {
    if ev.is_timer { return; }
    let kind = ev.tag & 3;
    if kind == dataplane::POLL_TAG_H2_STREAM_UPSTREAM {
        h2_dispatch_poller_event(w, ev);
        return;
    }
    if kind == dataplane::POLL_TAG_H3 {
        h3_dispatch_poller_event(w, ev);
        return;
    }
    let conn_idx = (ev.tag >> 2) as i64;
    if conn_idx < 0 || conn_idx >= w.conns.len { return; }
    let slot .= w.conns[conn_idx];
    if !slot.in_use { return; }
    if kind == dataplane::POLL_TAG_H1_UPSTREAM {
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
    w:      dataplane::WorkerRuntime&,
    events: const core::PollReadyEvent[..64]&,
    count:  i32,
) {
    let n = min(count as i64, events.len);
    guard n >= 0 && n <= events.len else { return; }
    for ei in n {
        guard ei < events.len else { break; }
        dispatch_one_poller_event(w, events[ei]);
    }
}

fn slot_needs_step(slot: const dataplane::ConnSlot&, now_ns: u64) -> bool {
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
    return dataplane::conn_slot_has_pending_local_work(slot);
}

fn min_h2_stream_deadline_ms(
    w:      const dataplane::WorkerRuntime&,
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
    w:      const dataplane::WorkerRuntime&,
    now_ns: u64,
    min_ms: i64&,
) -> bool {
    for i in w.conns.len {
        let s .= w.conns[i];
        if !s.in_use { continue; }
        let busy = if s.stage == dataplane::ConnStage.H2Multiplex {
            h2_conn_has_pending_local_work(w, i as i32, s)
        } else {
            dataplane::conn_slot_has_pending_local_work(s)
        };
        if busy { return false; }
        if !clamp_deadline_poll_ms(s.deadline_ns, now_ns, min_ms) { return false; }
    }
    return true;
}
