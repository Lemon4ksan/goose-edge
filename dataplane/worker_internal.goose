// SPDX-License-Identifier: Apache-2.0

// Internal worker snapshot remapping, poller event dispatch, and deadline calculation helpers.
namespace dataplane_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import state.state;
import .types;
import .runtime_types;
import .runtime_internal;
import .conn_fsm;
import .h2_loop_internal;
import .h3_slot_internal;
import .h3_loop_internal;

namespace core = wing_core;
namespace net = wing_net;
namespace tls = wing_tls;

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
    let bi = slot.h1_buf_idx as i64;
    if bi >= 0 && bi < w.h1_bufs.len {
        w.h1_bufs[bi].upstream_rx.clear();
        w.h1_bufs[bi].upstream_tx.clear();
    }
    if slot.upstream_tls_buf_idx >= 0 {
        free_tls_side_buf(w, slot.upstream_tls_buf_idx);
    }
    slot.upstream_tls_wire_pending = false;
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

    if slot.is_tcp_stream && slot.stage == dataplane::ConnStage.ConnectUpstream &&
       !slot.upstream_wrote_any {
        let new_pi = state::find_snapshot_pool_index(snap, slot.pool_name[..]);
        let pi = new_pi as i64;
        if pi >= 0 && pi < snap.pools.len {
            let new_ti = find_snapshot_pool_target_idx(snap.pools[pi], slot.target_id[..]);
            let cl .= snap.pools[pi].cluster;
            let ti = new_ti as i64;
            if ti < 0 || ti >= cl.targets.len || !cl.targets[ti].is_healthy {
                abort_connecting_tcp_slot_for_reselect(w, slot, new_pi, new_ti);
                return;
            }
        }
    }
    remap_slot_pool_target_indices(w, snap, slot, slot.is_tcp_stream);
}

fn remap_one_h2_stream(
    w:    dataplane::WorkerRuntime&,
    snap: const state::RuntimeSnapshot&,
    hs:   dataplane::H2StreamSlot&,
) {
    let ci = hs.conn_idx as i64;
    hs.listener_idx = if ci >= 0 && ci < w.conns.len && w.conns[ci].in_use {
        w.conns[ci].listener_idx
    } else {
        -1
    };
    remap_slot_pool_target_indices(w, snap, hs, false);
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

fn dispatch_pooled_upstream_event(w: dataplane::WorkerRuntime&, ev: const core::PollReadyEvent&) {
    let up_idx = (ev.tag >> 3) as i64;
    guard up_idx >= 0 && up_idx < w.up_conns.len && w.up_conns[up_idx].in_use else { return; }
    let kind = w.up_conns[up_idx].owner_kind;
    let oidx = w.up_conns[up_idx].owner_idx;
    if kind == dataplane::UpstreamOwnerKind.Idle {
        let up .= w.up_conns[up_idx];
        let has_err = ev.is_eof || (ev.events & (core::POLL_ERROR | core::POLL_HANGUP)) != 0;
        if up.has_tls && !has_err && probe_idle_tls_upstream(up, w.io_scratch[..]) {
            return;
        }
        if up.has_tls {
            tls::tls_endpoint_close(up.tls_ep);
            up.has_tls = false;
            up.tls_ep = tls::TlsEndpoint { .. };
        }
        if up.fd >= 0 {
            if up.registered && w.epoll_fd >= 0 {
                let _ = net::epoll_del(w.epoll_fd, up.fd);
            }
            net::tcp_close(up.fd);
            up.fd = -1;
        }
        up.registered = false;
        up.interest = core::PollInterest.None;
        up.dead = true;
        return;
    }
    let oi = oidx as i64;
    if kind == dataplane::UpstreamOwnerKind.H1Conn {
        guard oi >= 0 && oi < w.conns.len && w.conns[oi].in_use &&
            w.conns[oi].upstream_pool_conn_id == (up_idx as i32) else { return; }
        let slot .= w.conns[oi];
        apply_poller_side_flags(
            ev, slot.upstream_readable, slot.upstream_writable,
            slot.upstream_err, slot.upstream_hup,
        );
        enqueue_ready_conn(w, oidx);
        return;
    }
    if kind == dataplane::UpstreamOwnerKind.H2Stream {
        guard oi >= 0 && oi < w.h2_streams.len && w.h2_streams[oi].in_use &&
            w.h2_streams[oi].upstream_pool_conn_id == (up_idx as i32) else { return; }
        let hs .= w.h2_streams[oi];
        apply_poller_side_flags(
            ev, hs.upstream_readable, hs.upstream_writable,
            hs.upstream_err, hs.upstream_hup,
        );
        let ci: i64 = hs.conn_idx;
        if ci >= 0 && ci < w.conns.len && w.conns[ci].in_use {
            w.conns[ci].h2_needs_step = true;
            enqueue_ready_conn(w, hs.conn_idx);
        }
        return;
    }
    if kind == dataplane::UpstreamOwnerKind.H3Stream {
        guard oi >= 0 && oi < w.h3_streams.len && w.h3_streams[oi].in_use &&
            w.h3_streams[oi].upstream_pool_conn_id == (up_idx as i32) else { return; }
        let hs .= w.h3_streams[oi];
        apply_poller_side_flags(
            ev, hs.upstream_readable, hs.upstream_writable,
            hs.upstream_err, hs.upstream_hup,
        );
    }
}

inline fn dispatch_one_epoll_event(w: dataplane::WorkerRuntime&, tag: u64, ev_flags: u32) {
    let ev = core::PollReadyEvent {
        tag:      tag,
        fd:       -1,
        events:   ev_flags,
        is_eof:   (ev_flags & core::POLL_HANGUP) != 0,
        is_timer: false,
        ..
    };
    if (tag & 3) == dataplane::POLL_TAG_H3 {
        h3_dispatch_poller_event(w, ev);
        return;
    }
    let kind = tag & 7;
    if kind == dataplane::POLL_TAG_POOLED_UPSTREAM {
        dispatch_pooled_upstream_event(w, ev);
        return;
    }
    if kind == dataplane::POLL_TAG_H2_STREAM_UPSTREAM {
        h2_dispatch_poller_event(w, ev);
        return;
    }
    let conn_idx = (tag >> 3) as i64;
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
    enqueue_ready_conn(w, conn_idx as i32);
}

fn dispatch_epoll_ready_events(
    w:          dataplane::WorkerRuntime&,
    raw_udata:  const u64[:],
    raw_events: const u32[:],
    count:      i32,
) {
    let n = min(min(count as i64, raw_udata.len), raw_events.len);
    guard n > 0 else { return; }
    for ei in n {
        guard ei < raw_udata.len && ei < raw_events.len else { break; }
        dispatch_one_epoll_event(w, raw_udata[ei], raw_events[ei]);
    }
}

fn sweep_worker_deadlines(w: dataplane::WorkerRuntime&, now_ns: u64) {
    var next_min = 0 as u64;
    for i in w.conns.len {
        let s .= w.conns[i];
        guard s.in_use else { continue; }
        let dl = s.deadline_ns;
        if dl > 0 {
            if now_ns >= dl {
                enqueue_ready_conn(w, i as i32);
            } else if next_min == 0 || dl < next_min {
                next_min = dl;
            }
        }
    }
    for &hs in w.h2_streams {
        guard hs.in_use else { continue; }
        let dl = hs.deadline_ns;
        if dl > 0 {
            if now_ns >= dl {
                enqueue_ready_conn(w, hs.conn_idx);
            } else if next_min == 0 || dl < next_min {
                next_min = dl;
            }
        }
    }
    w.earliest_deadline_ns = next_min;
}

fn note_h2_conn_deadlines(w: dataplane::WorkerRuntime&, conn_idx: i32) {
    let ci: i64 = conn_idx;
    guard ci >= 0 && ci < w.conns.len && w.conns[ci].in_use else { return; }
    note_worker_deadline(w, w.conns[ci].deadline_ns);
    var cur = w.conns[ci].h2_stream_head;
    for _ in w.h2_streams.len {
        guard cur >= 0 && cur < w.h2_streams.len else { break; }
        let hs .= w.h2_streams[cur];
        let nxt = hs.next_on_conn;
        if hs.in_use {
            note_worker_deadline(w, hs.deadline_ns);
        }
        cur = nxt;
    }
}

fn enqueue_next_ready_conn(w: dataplane::WorkerRuntime&, conn_idx: i32) {
    let ci = conn_idx as i64;
    guard ci >= 0 && ci < w.conns.len else { return; }
    let slot .= w.conns[ci];
    guard slot.in_use && !slot.in_ready_queue else { return; }
    slot.in_ready_queue = true;
    w.next_ready_conns.push(conn_idx);
}
