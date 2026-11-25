// SPDX-License-Identifier: Apache-2.0

// Dual-stack UDP HTTP/3 and QUIC server frontend multiplexing requests onto per-stream HTTP/1.1 upstreams.
namespace dataplane;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import config from "../config";
import router from "../router";
import state from "../state";
import .types;
import .http1_frontend;
import .proxy_core;
import .conn_fsm;
import .http2_frontend;

const H3_ALPN_WIRE:                 const u8[:] = "\x02h3";
const H3_MAX_CONNS_PER_LISTENER:    i32         = 64;
const H3_IDLE_TIMEOUT_MS:           u64         = 30000;
const H3_DRAIN_GRACE_NS:            u64         = 50000000;
const H3_RX_DGRAM_BUDGET:           i32         = 32;
const H3_TX_DGRAM_BUDGET:           i32         = 64;
const H3_STREAM_MAX_TX_SLAB_BYTES:  i64         = 262144;
const H3_MAX_UPSTREAM_HEADER_BYTES: i64         = 16384;
const H3_MAX_EVENTS_PER_TICK:       i64         = 64;
const H3_CTRL_UNI_SID:              u64         = 3;
const H3_QENC_UNI_SID:              u64         = 7;
const H3_QDEC_UNI_SID:              u64         = 11;
const H3_TLS_ALERT_UNRECOGNIZED:    u64         = 112;

enum H3TxFlushState {
    Drained,
    Stalled,
    Closed,
}

// ---- Listener Registration & Poller Dispatch ----------------------------

// Binds an opened dual-stack UDP socket to a QUIC server endpoint on `w.poller`.
fn worker_attach_h3_listener(
    w:            WorkerRuntime&,
    snap:         const state::RuntimeSnapshot&,
    udp_fd:       i64,
    listener_idx: i32,
) -> bool {
    guard udp_fd > 0 && listener_idx >= 0 && listener_idx < snap.listeners.len else {
        return false;
    }
    guard listener_idx < config::MAX_LISTENERS else { return false; }
    let lcfg .= snap.listeners[listener_idx];
    guard lcfg.protocol == config::ListenerProtocol.Https && lcfg.enable_h3 else {
        return false;
    }
    for &existing in w.h3_listeners {
        if existing.in_use && existing.listener_idx == listener_idx {
            return false;
        }
    }
    guard net::tcp_set_nonblocking(udp_fd, true) else { return false; }

    var ep = quic::quic_server_open(H3_ALPN_WIRE, H3_MAX_CONNS_PER_LISTENER, H3_IDLE_TIMEOUT_MS);
    guard ep.slot_idx >= 0 else { return false; }

    let ep_slot = w.h3_listeners.len as i32;
    var slot = H3ListenerSlot {
        in_use:       true,
        listener_idx: listener_idx,
        udp_fd:       udp_fd,
        ep:           ep,
        ..
    };
    let _ = slot.listener_name.try_set(lcfg.name[..]);
    let tag = ((ep_slot as u64) << 3) | POLL_TAG_H3;
    if !sync_one_poll_fd(
        w.poller, slot.udp_fd, tag, core::PollInterest.Read,
        slot.udp_poll_registered, slot.udp_poll_interest,
    ) {
        quic::quic_server_close(slot.ep);
        return false;
    }
    w.h3_listeners.push(slot);
    return true;
}

fn h3_sync_listener_poll(w: WorkerRuntime&, ep_slot: i32) {
    guard ep_slot >= 0 && ep_slot < w.h3_listeners.len else { return; }
    let l .= w.h3_listeners[ep_slot];
    guard l.in_use && l.udp_fd >= 0 else { return; }
    let want = if l.tx_pending && l.tx_blocked {
        core::PollInterest.ReadWrite
    } else {
        core::PollInterest.Read
    };
    let tag = ((ep_slot as u64) << 3) | POLL_TAG_H3;
    let _ = sync_one_poll_fd(
        w.poller, l.udp_fd, tag, want, l.udp_poll_registered, l.udp_poll_interest,
    );
}

fn h3_stream_wants_upstream_read(stream: const H3StreamSlot&) -> bool {
    guard stream.stage == H2StreamStage.RelayBody && !stream.upstream_eof else { return false; }
    let paused = stream.h3_send_stalled || stream.tx_slab_bytes >= H3_STREAM_MAX_TX_SLAB_BYTES;
    let tls_room = !stream.has_upstream_tls ||
        stream.upstream_tls_rx.len < stream.upstream_tls_rx.cap;
    return !paused && stream.upstream_rx.len < stream.upstream_rx.cap && tls_room;
}

fn h3_stream_wants_upstream_write(stream: const H3StreamSlot&) -> bool {
    let pend = if stream.has_upstream_tls {
        tls::tls_endpoint_pending_wire(stream.upstream_tls) > 0
    } else {
        false
    };
    let head_unsent = core::sub_sat_i64(stream.up_head_bytes, stream.up_head_sent_off) > 0;
    let body_eof_pend = stream.req_end_seen && !stream.req_end_flushed &&
        stream.req_body_bytes_queued == 0;
    return stream.upstream_tx.len > 0 || stream.upstream_tls_tx.len > 0 || pend ||
        head_unsent || proxy::incoming_slice(stream.relay.c2u).len > 0 ||
        stream.req_body_bytes_queued > 0 || body_eof_pend;
}

fn h3_handshake_poll_interest(stream: const H3StreamSlot&) -> core::PollInterest {
    let pend = if stream.has_upstream_tls {
        tls::tls_endpoint_pending_wire(stream.upstream_tls) > 0
    } else {
        false
    };
    let want_wr = stream.upstream_tls_tx.len > 0 || pend;
    let want_rd = !stream.upstream_eof &&
        (!stream.has_upstream_tls || stream.upstream_tls_rx.len < stream.upstream_tls_rx.cap);
    if want_rd && want_wr { return core::PollInterest.ReadWrite; }
    if want_wr { return core::PollInterest.Write; }
    if want_rd { return core::PollInterest.Read; }
    return core::PollInterest.None;
}

fn h3_relay_poll_interest(stream: const H3StreamSlot&) -> core::PollInterest {
    let want_rd = h3_stream_wants_upstream_read(stream);
    let want_wr = h3_stream_wants_upstream_write(stream);
    if want_rd && want_wr { return core::PollInterest.ReadWrite; }
    if want_wr { return core::PollInterest.Write; }
    if want_rd { return core::PollInterest.Read; }
    return core::PollInterest.None;
}

fn h3_desired_stream_upstream_interest(stream: const H3StreamSlot&) -> core::PollInterest {
    guard stream.in_use && stream.upstream_fd >= 0 else { return core::PollInterest.None; }
    return match stream.stage {
        ConnectUpstream => core::PollInterest.ReadWrite,
        UpstreamTlsHandshake => h3_handshake_poll_interest(stream),
        SendUpstreamHead => h3_relay_poll_interest(stream),
        RelayBody => h3_relay_poll_interest(stream),
        _ => core::PollInterest.None,
    };
}

fn h3_sync_stream_upstream_poll(w: WorkerRuntime&, stream_idx: i32) {
    guard stream_idx >= 0 && stream_idx < w.h3_streams.len else { return; }
    let s .= w.h3_streams[stream_idx];
    let want = h3_desired_stream_upstream_interest(s);
    let tag = ((stream_idx as u64) << 3) | POLL_TAG_H3_UPSTREAM_SUB | POLL_TAG_H3;
    let _ = sync_one_poll_fd(
        w.poller, s.upstream_fd, tag, want, s.upstream_poll_registered, s.upstream_poll_interest,
    );
}

fn h3_dispatch_poller_event(w: WorkerRuntime&, ev: const core::PollReadyEvent&) {
    let sub = (ev.tag >> 2) & 1;
    let slot = (ev.tag >> 3) as i64;
    if sub == 0 {
        guard slot >= 0 && slot < w.h3_listeners.len && w.h3_listeners[slot].in_use else {
            return;
        }
        let l .= w.h3_listeners[slot];
        l.udp_poll_ready |= ev.events;
        if (ev.events & core::POLL_WRITE) != 0 && l.tx_blocked {
            l.tx_blocked = false;
        }
        l.needs_step = true;
        return;
    }
    guard slot >= 0 && slot < w.h3_streams.len && w.h3_streams[slot].in_use else { return; }
    let s .= w.h3_streams[slot];
    if (ev.events & core::POLL_READ) != 0 { s.upstream_readable = true; }
    if (ev.events & core::POLL_WRITE) != 0 { s.upstream_writable = true; }
    if (ev.events & core::POLL_ERROR) != 0 { s.upstream_err = true; }
    if (ev.events & core::POLL_HANGUP) != 0 { s.upstream_hup = true; }
}

// ---- Slot Lifecycle & Target Accounting ---------------------------------

fn reset_h3_stream_slot(w: WorkerRuntime&, stream: H3StreamSlot&) {
    free_h2_slab_chain(w, stream.up_head_head_slab, stream.up_head_tail_slab, stream.up_head_bytes);
    free_h2_slab_chain(w, stream.req_body_head_slab, stream.req_body_tail_slab, stream.req_body_bytes_queued);
    free_h2_slab_chain(w, stream.tx_head_slab, stream.tx_tail_slab, stream.tx_slab_bytes);
    core::secure_zeroize_slice(stream.upstream_rx[..]);
    core::secure_zeroize_slice(stream.upstream_tx[..]);
    core::secure_zeroize_slice(stream.upstream_tls_rx[..]);
    core::secure_zeroize_slice(stream.upstream_tls_tx[..]);
    stream = H3StreamSlot { .. };
}

fn alloc_h3_stream_slot(w: WorkerRuntime&) -> i32, bool {
    if w.free_h3_streams.len > 0 {
        let last = core::sub_sat_i64(w.free_h3_streams.len, 1);
        let idx = w.free_h3_streams[last];
        w.free_h3_streams.resize(last);
        reset_h3_stream_slot(w, w.h3_streams[idx]);
        w.h3_streams[idx].in_use = true;
        return idx, true;
    }
    let idx = w.h3_streams.len as i32;
    w.h3_streams.push(H3StreamSlot { in_use: true, .. });
    return idx, true;
}

fn find_h3_stream_slot(w: const WorkerRuntime&, h3_conn_slot: i32, stream_id: u64) -> i32 {
    for &s, i in w.h3_streams {
        if s.in_use && s.h3_conn_slot == h3_conn_slot && s.stream_id == stream_id {
            return i as i32;
        }
    }
    return -1;
}

fn alloc_h3_conn_slot(w: WorkerRuntime&) -> i32, bool {
    if w.free_h3_conns.len > 0 {
        let last = core::sub_sat_i64(w.free_h3_conns.len, 1);
        let idx = w.free_h3_conns[last];
        w.free_h3_conns.resize(last);
        w.h3_conns[idx] = H3ConnSlot { in_use: true, .. };
        w.h3_active_conn_count = core::add_sat_i64(w.h3_active_conn_count, 1) as i32;
        return idx, true;
    }
    let idx = w.h3_conns.len as i32;
    w.h3_conns.push(H3ConnSlot { in_use: true, .. });
    w.h3_active_conn_count = core::add_sat_i64(w.h3_active_conn_count, 1) as i32;
    return idx, true;
}

fn find_h3_conn_slot(w: const WorkerRuntime&, ep_slot: i32, conn_id: u64) -> i32 {
    for &c, i in w.h3_conns {
        if c.in_use && c.ep_slot == ep_slot && c.conn_id == conn_id {
            return i as i32;
        }
    }
    return -1;
}

fn h3_stream_resolve_timeout(
    snap:   const state::RuntimeSnapshot&,
    stream: const H3StreamSlot&,
    kind:   PoolTimeoutKind,
) -> u64 {
    return resolve_pool_timeout_ms_by_idx(snap, stream.pool_idx, stream.indices_orphaned, kind);
}

fn add_h3_target_active(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    pool_idx:   i32,
    target_idx: i32,
    delta:      i32,
) {
    guard pool_idx >= 0 && pool_idx < TARGET_INDEX_CAP &&
        target_idx >= 0 && target_idx < TARGET_INDEX_CAP else {
        return;
    }
    let cur = w.target_active_conns[pool_idx][target_idx];
    let next_v = max(0, (cur as i64) + delta) as i32;
    w.target_active_conns[pool_idx][target_idx] = next_v;
    let live_cur = worker_live_target_conns(w, pool_idx, target_idx);
    sync_pool_target_active_count(snap, pool_idx, target_idx, live_cur);
}

fn release_h3_stream_target_active(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    stream: H3StreamSlot&,
) {
    guard stream.counted_target_active else { return; }
    stream.counted_target_active = false;
    add_h3_target_active(w, snap, stream.pool_idx, stream.target_idx, -1);
    if !stream.indices_orphaned && stream.pool_idx >= 0 && stream.pool_idx < snap.pools.len &&
       stream.target_idx >= 0 && stream.target_idx < snap.pools[stream.pool_idx].cluster.targets.len {
        proxy::release_upstream_connection(snap.pools[stream.pool_idx].cluster, stream.target_idx);
    }
}

fn release_or_park_h3_stream_fd(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    stream: H3StreamSlot&,
    mode:   UpstreamEndMode,
    now_ns: u64,
) {
    if stream.upstream_pool_conn_id >= 0 {
        if mode == UpstreamEndMode.ReleaseToPool {
            let _ = net::release_connection(
                w.upstream_pool, stream.upstream_pool_conn_id, now_ns as i64,
            );
        } else {
            let _ = net::close_pooled_connection(w.upstream_pool, stream.upstream_pool_conn_id);
        }
        stream.upstream_pool_conn_id = -1;
        return;
    }
    let can_park = mode == UpstreamEndMode.ReleaseToPool
        && !stream.indices_orphaned
        && !stream.upstream_use_tls
        && !stream.has_upstream_tls
        && stream.pool_idx >= 0
        && stream.pool_idx < snap.pools.len
        && stream.target_idx >= 0
        && stream.target_idx < snap.pools[stream.pool_idx].cluster.targets.len;
    if !can_park {
        net::tcp_close(stream.upstream_fd);
        return;
    }
    let _ = net::reclaim_idle_origin_groups(w.upstream_pool);
    let key = proxy_internal::build_upstream_pool_key(
        snap.pools[stream.pool_idx].cluster.targets[stream.target_idx],
    );
    let cid = net::register_connection(
        w.upstream_pool,
        key,
        net::NegotiatedProtocol.Http11,
        net::Transport.Tcp { fd: stream.upstream_fd },
        "",
        1,
        now_ns as i64,
        net::RespectLimits.Disabled,
    );
    if cid > 0 {
        let _ = net::release_connection(w.upstream_pool, cid, now_ns as i64);
    } else {
        net::tcp_close(stream.upstream_fd);
    }
}

fn close_h3_stream_upstream(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    stream: H3StreamSlot&,
    mode:   UpstreamEndMode,
    now_ns: u64,
) {
    if stream.upstream_poll_registered && stream.upstream_fd >= 0 {
        let _ = net::deregister_socket(w.poller, stream.upstream_fd as i32);
    }
    stream.upstream_poll_registered = false;
    stream.upstream_poll_interest = core::PollInterest.None;
    if stream.has_upstream_tls {
        let _ = tls::tls_endpoint_shutdown(stream.upstream_tls);
        tls::tls_endpoint_close(stream.upstream_tls);
        stream.has_upstream_tls = false;
    }
    if stream.upstream_fd >= 0 {
        release_or_park_h3_stream_fd(w, snap, stream, mode, now_ns);
        stream.upstream_fd = -1;
    }
    release_h3_stream_target_active(w, snap, stream);
    core::secure_zeroize_slice(stream.upstream_rx[..]);
    core::secure_zeroize_slice(stream.upstream_tx[..]);
    core::secure_zeroize_slice(stream.upstream_tls_rx[..]);
    core::secure_zeroize_slice(stream.upstream_tls_tx[..]);
    stream.upstream_rx.clear();
    stream.upstream_tx.clear();
    stream.upstream_tls_rx.clear();
    stream.upstream_tls_tx.clear();
    stream.up_head_sent_off = 0;
    stream.upstream_tls = tls::TlsEndpoint { .. };
    stream.upstream_eof = false;
    stream.upstream_readable = false;
    stream.upstream_writable = false;
    stream.upstream_err = false;
    stream.upstream_hup = false;
    stream.upstream_tls_more_in = false;
}

fn emit_h3_stream_access_log(
    w:           WorkerRuntime&,
    snap:        const state::RuntimeSnapshot&,
    stream:      H3StreamSlot&,
    status_code: i32,
    extra_bytes: u64,
    err_code:    const u8[:],
    now_ns:      u64,
) {
    guard !stream.access_logged else { return; }
    stream.access_logged = true;
    let has_conn = stream.h3_conn_slot >= 0 &&
        stream.h3_conn_slot < w.h3_conns.len &&
        w.h3_conns[stream.h3_conn_slot].in_use;
    let c_ip: const u8[:] = if has_conn { w.h3_conns[stream.h3_conn_slot].peer_ip[..] } else { "" };
    let c_lname: const u8[:] = if has_conn {
        w.h3_conns[stream.h3_conn_slot].listener_name[..]
    } else {
        ""
    };
    let l_name = resolve_listener_name(snap, stream.listener_idx, c_lname);
    let total_bytes = core::add_sat_u64(stream.bytes_sent, extra_bytes);
    emit_access_log(
        w, snap, state::AccessLogProto.Http3, l_name, c_ip,
        stream.req_method[..], stream.req_path[..], status_code,
        stream.route_name[..], stream.pool_name[..], stream.target_id[..],
        total_bytes, stream.req_start_ns, now_ns, err_code,
    );
}

fn emit_h3_head_access_log(
    w:           WorkerRuntime&,
    snap:        const state::RuntimeSnapshot&,
    conn_slot:   i32,
    method:      const u8[:],
    raw_uri:     const u8[:],
    status_code: i32,
    route_idx:   i32,
    pool_idx:    i32,
    sent_n:      i64,
    err_code:    const u8[:],
    now_ns:      u64,
) {
    let has_conn = conn_slot >= 0 && conn_slot < w.h3_conns.len && w.h3_conns[conn_slot].in_use;
    let c_ip:    const u8[:] = if has_conn { w.h3_conns[conn_slot].peer_ip[..] } else { "" };
    let c_lname: const u8[:] = if has_conn { w.h3_conns[conn_slot].listener_name[..] } else { "" };
    let l_idx = if has_conn { w.h3_conns[conn_slot].listener_idx } else { -1 };
    let l_name = resolve_listener_name(snap, l_idx, c_lname);
    let bytes_u: u64 = if sent_n > 0 { sent_n as u64 } else { 0 };
    emit_access_log(
        w, snap, state::AccessLogProto.Http3, l_name, c_ip,
        method, raw_uri, status_code,
        resolve_snapshot_route_name(snap, route_idx),
        resolve_snapshot_pool_name(snap, pool_idx),
        "", bytes_u, now_ns, now_ns, err_code,
    );
}

fn close_h3_stream_slot(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    stream_idx: i32,
    mode:       UpstreamEndMode,
    now_ns:     u64,
) {
    guard stream_idx >= 0 && stream_idx < w.h3_streams.len else { return; }
    let stream .= w.h3_streams[stream_idx];
    guard stream.in_use else { return; }
    if now_ns > 0 && !stream.access_logged && stream.req_start_ns > 0 {
        let sc = if stream.resp_head_sent { stream.last_resp_status } else { 0 };
        emit_h3_stream_access_log(w, snap, stream, sc, 0, "stream_reset", now_ns);
    }
    let c_idx = stream.h3_conn_slot;
    close_h3_stream_upstream(w, snap, stream, mode, now_ns);
    if c_idx >= 0 && c_idx < w.h3_conns.len && w.h3_conns[c_idx].in_use {
        if w.h3_conns[c_idx].active_streams > 0 {
            w.h3_conns[c_idx].active_streams -= 1;
        }
    }
    reset_h3_stream_slot(w, stream);
    w.free_h3_streams.push(stream_idx);
}

fn close_all_h3_streams_for_conn(
    w:         WorkerRuntime&,
    snap:      state::RuntimeSnapshot&,
    conn_slot: i32,
    now_ns:    u64,
) {
    for i in w.h3_streams.len {
        let s .= w.h3_streams[i];
        if s.in_use && s.h3_conn_slot == conn_slot {
            if s.ep_slot >= 0 && s.ep_slot < w.h3_listeners.len &&
               conn_slot >= 0 && conn_slot < w.h3_conns.len && w.h3_conns[conn_slot].h3_opened {
                http3::h3_edge_reset_stream(w.h3_conns[conn_slot].h3_sess, s.stream_id);
            }
            close_h3_stream_slot(w, snap, i as i32, UpstreamEndMode.CloseSocket, now_ns);
        }
    }
}

fn close_h3_conn_and_streams(
    w:               WorkerRuntime&,
    snap:            state::RuntimeSnapshot&,
    ep_slot:         i32,
    conn_slot:       i32,
    skip_quic_close: bool,
    app_err:         u64,
    reason:          const u8[:],
    now_ns:          u64,
) {
    guard conn_slot >= 0 && conn_slot < w.h3_conns.len else { return; }
    let conn .= w.h3_conns[conn_slot];
    guard conn.in_use else { return; }
    let cid = conn.conn_id;
    close_all_h3_streams_for_conn(w, snap, conn_slot, now_ns);
    if conn.h3_opened {
        http3::h3_edge_close(conn.h3_sess);
        conn.h3_opened = false;
    }
    if !skip_quic_close && ep_slot >= 0 && ep_slot < w.h3_listeners.len &&
       w.h3_listeners[ep_slot].in_use {
        quic::quic_server_close_conn(w.h3_listeners[ep_slot].ep, cid, app_err, reason);
        w.h3_listeners[ep_slot].needs_step = true;
    }
    conn = H3ConnSlot { .. };
    if w.h3_active_conn_count > 0 { w.h3_active_conn_count -= 1; }
    w.free_h3_conns.push(conn_slot);
}

fn close_h3_listener_slot(
    w:            WorkerRuntime&,
    snap:         state::RuntimeSnapshot&,
    ep_slot:      i32,
    close_err:    u64,
    close_reason: const u8[:],
) {
    guard ep_slot >= 0 && ep_slot < w.h3_listeners.len else { return; }
    let l .= w.h3_listeners[ep_slot];
    guard l.in_use else { return; }
    for ci in w.h3_conns.len {
        if w.h3_conns[ci].in_use && w.h3_conns[ci].ep_slot == ep_slot {
            close_h3_conn_and_streams(
                w, snap, ep_slot, ci as i32, false, close_err, close_reason, 0,
            );
        }
    }
    if l.udp_poll_registered && l.udp_fd >= 0 {
        let _ = net::deregister_socket(w.poller, l.udp_fd as i32);
    }
    l.udp_poll_registered = false;
    l.udp_poll_interest = core::PollInterest.None;
    quic::quic_server_close(l.ep);
    if l.udp_fd >= 0 {
        net::tcp_close(l.udp_fd);
    }
    core::secure_zeroize_slice(l.tx_pkt[..]);
    l = H3ListenerSlot { .. };
}

fn h3_close_all_listeners(w: WorkerRuntime&) {
    var empty_snap = state::RuntimeSnapshot { .. };
    for ei in w.h3_listeners.len {
        if w.h3_listeners[ei].in_use {
            close_h3_listener_slot(w, empty_snap, ei as i32, rfc::H3_ERR_NO_ERROR, "shutdown");
        }
    }
    for si in w.h3_streams.len {
        if w.h3_streams[si].in_use {
            close_h3_stream_slot(w, empty_snap, si as i32, UpstreamEndMode.CloseSocket, 0);
        }
        reset_h3_stream_slot(w, w.h3_streams[si]);
    }
    core::secure_zeroize_slice(w.h3_udp_rx_buf[..]);
    core::secure_zeroize_slice(w.h3_wire_scratch[..]);
    w.h3_listeners.clear();
    w.h3_conns.clear();
    w.free_h3_conns.clear();
    w.h3_streams.clear();
    w.free_h3_streams.clear();
    w.h3_wire_scratch.clear();
    w.h3_active_conn_count = 0;
}

fn count_inflight_h3_conns(w: const WorkerRuntime&) -> i32 {
    var total: i32 = 0;
    for &c in w.h3_conns {
        guard c.in_use else { continue; }
        let has_uni_pending = (c.ctrl_tx_off < c.ctrl_tx.len) ||
            (c.qenc_tx_off < c.qenc_tx.len) ||
            (c.qdec_tx_off < c.qdec_tx.len);
        if c.active_streams > 0 || has_uni_pending {
            total = core::add_sat_i64(total, 1) as i32;
        }
    }
    return total;
}

fn h3_reconcile_listeners_on_snapshot(w: WorkerRuntime&, snap: state::RuntimeSnapshot&) {
    for ei in w.h3_listeners.len {
        let l .= w.h3_listeners[ei];
        guard l.in_use else { continue; }
        let new_li = find_snapshot_listener_idx(snap, l.listener_name[..]);
        let valid = new_li >= 0 && new_li < snap.listeners.len &&
            snap.listeners[new_li].protocol == config::ListenerProtocol.Https &&
            snap.listeners[new_li].enable_h3;
        if !valid {
            close_h3_listener_slot(w, snap, ei as i32, rfc::H3_ERR_NO_ERROR, "listener_removed");
            continue;
        }
        l.listener_idx = new_li;
        for &c in w.h3_conns {
            if c.in_use && c.ep_slot == (ei as i32) {
                c.listener_idx = new_li;
            }
        }
    }
}

fn remap_one_h3_stream(
    w:    WorkerRuntime&,
    snap: const state::RuntimeSnapshot&,
    hs:   H3StreamSlot&,
) {
    if hs.h3_conn_slot >= 0 && hs.h3_conn_slot < w.h3_conns.len &&
       w.h3_conns[hs.h3_conn_slot].in_use {
        hs.listener_idx = w.h3_conns[hs.h3_conn_slot].listener_idx;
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
        hs.tried_target_mask = 0;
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

fn h3_remap_streams_on_snapshot(w: WorkerRuntime&, snap: const state::RuntimeSnapshot&) {
    for &hs in w.h3_streams {
        guard hs.in_use else { continue; }
        remap_one_h3_stream(w, snap, hs);
    }
}

// ---- QUIC SNI, Server Preambles, GOAWAY & H3 Wire Encoding ---------------

fn resolve_h3_sni_creds(
    snap:         const state::RuntimeSnapshot&,
    listener_idx: i32,
    sni:          const u8[:],
) -> server::SniCredentials, bool {
    if sni.len > 0 {
        let creds, ok = server::resolve_sni_registry(snap.sni, sni);
        if ok && creds.cert_pem.len > 0 && creds.key_pem.len > 0 {
            return creds, true;
        }
    }
    let def_creds, ok_d = state::resolve_default_listener_cert(snap, listener_idx);
    if ok_d && def_creds.cert_pem.len > 0 && def_creds.key_pem.len > 0 {
        return def_creds, true;
    }
    return server::SniCredentials { .. }, false;
}

fn flush_h3_uni_buf<B>(
    ep:        quic::QuicServerEndpoint&,
    conn_id:   u64,
    stream_id: u64,
    buf:       B&,
    off:       i32&,
) -> bool {
    guard off < buf.len else {
        buf.clear();
        off = 0;
        return true;
    }
    let wn, ok = quic::quic_server_stream_write(ep, conn_id, stream_id, buf[off..], false);
    guard ok else { return false; }
    off += wn as i32;
    if off >= buf.len {
        buf.clear();
        off = 0;
    }
    return true;
}

fn pump_h3_conn_uni_tx(ep: quic::QuicServerEndpoint&, conn: H3ConnSlot&) -> bool {
    guard conn.in_use else { return false; }
    guard flush_h3_uni_buf(ep, conn.conn_id, H3_CTRL_UNI_SID, conn.ctrl_tx, conn.ctrl_tx_off) else {
        return false;
    }
    guard flush_h3_uni_buf(ep, conn.conn_id, H3_QENC_UNI_SID, conn.qenc_tx, conn.qenc_tx_off) else {
        return false;
    }
    return flush_h3_uni_buf(ep, conn.conn_id, H3_QDEC_UNI_SID, conn.qdec_tx, conn.qdec_tx_off);
}

fn compact_uni_ctrl_buf(conn: H3ConnSlot&) {
    if conn.ctrl_tx_off > 0 && conn.ctrl_tx_off < conn.ctrl_tx.len {
        conn.ctrl_tx.compact_wire_buffer(conn.ctrl_tx_off);
        conn.ctrl_tx_off = 0;
    } else if conn.ctrl_tx_off >= conn.ctrl_tx.len {
        conn.ctrl_tx.clear();
        conn.ctrl_tx_off = 0;
    }
}

fn trigger_h3_conn_goaway(
    w:         WorkerRuntime&,
    ep_slot:   i32,
    conn_slot: i32,
) {
    guard ep_slot >= 0 && ep_slot < w.h3_listeners.len && w.h3_listeners[ep_slot].in_use else {
        return;
    }
    guard conn_slot >= 0 && conn_slot < w.h3_conns.len && w.h3_conns[conn_slot].in_use else {
        return;
    }
    let conn .= w.h3_conns[conn_slot];
    conn.draining = true;
    guard !conn.goaway_sent else { return; }
    var gw: u8[..32] = [];
    guard http3::h3_edge_encode_goaway(conn.next_goaway_id, gw) else { return; }
    compact_uni_ctrl_buf(conn);
    guard conn.ctrl_tx.try_append(gw[..]) else { return; }
    conn.goaway_sent = true;
    let _ = flush_h3_uni_buf(
        w.h3_listeners[ep_slot].ep, conn.conn_id, H3_CTRL_UNI_SID, conn.ctrl_tx, conn.ctrl_tx_off,
    );
}

// Encodes HTTP/3 response HEADERS frame into `out_wire` and clears `out_wire` on failure.
//
// Example:
//   status_code = 200, hdrs = {"content-type": "text/plain"}, out_wire = []
//   returns: true, out_wire contains length-prefixed HTTP/3 HEADERS frame
fn encode_h3_resp_headers_wire(
    sess:        http3::H3EdgeSession&,
    status_code: i32,
    hdrs:        const http::HeaderMap&,
    arena:       const http::OverflowArena&,
    out_wire:    u8[>..]&,
) -> bool {
    out_wire.clear();
    var committed = false;
    defer if !committed { out_wire.clear(); };
    guard http3::h3_edge_encode_response_headers_spill(
        sess, status_code, hdrs, arena, out_wire,
    ) else {
        return false;
    }
    committed = true;
    return true;
}

fn pump_one_h3_tx_slab_chunk(
    w:      WorkerRuntime&,
    ep:     quic::QuicServerEndpoint&,
    stream: H3StreamSlot&,
) -> i32 {
    let chunk = h2_slab_peek(w, stream.tx_head_slab);
    guard chunk.len > 0 else { return 2; }
    let is_last = chunk.len == stream.tx_slab_bytes && stream.resp_fin_pending;
    let wn, ok = quic::quic_server_stream_write(ep, stream.conn_id, stream.stream_id, chunk, is_last);
    guard ok else { return -1; }
    if wn > 0 {
        stream.bytes_sent = core::add_sat_u64(stream.bytes_sent, wn as u64);
        h2_slab_consume(w, stream.tx_head_slab, stream.tx_tail_slab, stream.tx_slab_bytes, wn);
        stream.h3_send_stalled = false;
    }
    if wn < chunk.len {
        stream.h3_send_stalled = true;
        return 0;
    }
    if is_last {
        stream.resp_fin_sent = true;
        stream.resp_fin_pending = false;
        return 2;
    }
    return 1;
}

fn pump_h3_stream_tx_to_quic(
    w:          WorkerRuntime&,
    stream_idx: i32,
) -> H3TxFlushState {
    let stream .= w.h3_streams[stream_idx];
    let ep_slot = stream.ep_slot;
    guard ep_slot >= 0 && ep_slot < w.h3_listeners.len && w.h3_listeners[ep_slot].in_use else {
        return H3TxFlushState.Closed;
    }
    let ep .= w.h3_listeners[ep_slot].ep;
    while stream.tx_slab_bytes > 0 {
        let rc = pump_one_h3_tx_slab_chunk(w, ep, stream);
        if rc < 0 { return H3TxFlushState.Closed; }
        if rc == 0 { return H3TxFlushState.Stalled; }
        if rc == 2 { return H3TxFlushState.Drained; }
    }
    if stream.resp_fin_pending && !stream.resp_fin_sent {
        let _, ok_f = quic::quic_server_stream_write(ep, stream.conn_id, stream.stream_id, "", true);
        guard ok_f else { return H3TxFlushState.Closed; }
        stream.resp_fin_sent = true;
        stream.resp_fin_pending = false;
    }
    return H3TxFlushState.Drained;
}

fn queue_h3_stream_tx_bytes(
    w:          WorkerRuntime&,
    stream_idx: i32,
    bytes:      const u8[:],
    set_fin:    bool,
) -> bool {
    let stream .= w.h3_streams[stream_idx];
    if bytes.len > 0 {
        guard h2_slab_append(
            w, stream.tx_head_slab, stream.tx_tail_slab, stream.tx_slab_bytes, bytes,
        ) else {
            return false;
        }
    }
    if set_fin { stream.resp_fin_pending = true; }
    let fst = pump_h3_stream_tx_to_quic(w, stream_idx);
    return fst != H3TxFlushState.Closed;
}

fn fail_send_h3_local_response(w: WorkerRuntime&, sess: http3::H3EdgeSession&, stream_id: u64) -> i64 {
    w.h3_wire_scratch.clear();
    http3::h3_edge_reset_stream(sess, stream_id);
    return -1;
}

fn send_h3_local_response(
    w:           WorkerRuntime&,
    snap:        const state::RuntimeSnapshot&,
    ep_slot:     i32,
    conn_slot:   i32,
    stream_id:   u64,
    status_code: i32,
    hdrs:        http::HeaderMap&,
    arena:       http::OverflowArena&,
    body:        const u8[:],
    is_head:     bool,
) -> i64 {
    guard ep_slot >= 0 && ep_slot < w.h3_listeners.len && w.h3_listeners[ep_slot].in_use else {
        return -1;
    }
    guard conn_slot >= 0 && conn_slot < w.h3_conns.len && w.h3_conns[conn_slot].in_use else {
        return -1;
    }
    let conn .= w.h3_conns[conn_slot];
    guard conn.h3_opened else { return -1; }

    guard append_h2_proxy_policy_headers(snap, conn.listener_idx, status_code, hdrs, arena) else {
        return fail_send_h3_local_response(w, conn.h3_sess, stream_id);
    }
    var cl_buf: u8[..24] = [];
    let body_sz = if is_head { 0 } else { body.len };
    body_sz.format_i64_dec(cl_buf);
    guard http::set_or_replace_spill(hdrs, arena, "content-length", cl_buf[..]) else {
        return fail_send_h3_local_response(w, conn.h3_sess, stream_id);
    }

    guard encode_h3_resp_headers_wire(
        conn.h3_sess, status_code, hdrs, arena, w.h3_wire_scratch,
    ) else {
        return fail_send_h3_local_response(w, conn.h3_sess, stream_id);
    }
    if !is_head && body.len > 0 {
        guard http3::h3_edge_encode_data_frame(body, w.h3_wire_scratch) else {
            return fail_send_h3_local_response(w, conn.h3_sess, stream_id);
        }
    }
    let wn, ok_w = quic::quic_server_stream_write(
        w.h3_listeners[ep_slot].ep, conn.conn_id, stream_id, w.h3_wire_scratch[..], true,
    );
    let sent_all = ok_w && wn == w.h3_wire_scratch.len;
    w.h3_wire_scratch.clear();
    if !sent_all {
        http3::h3_edge_reset_stream(conn.h3_sess, stream_id);
        return -1;
    }
    w.h3_listeners[ep_slot].needs_step = true;
    return wn;
}

fn send_h3_local_status(
    w:           WorkerRuntime&,
    snap:        const state::RuntimeSnapshot&,
    ep_slot:     i32,
    conn_slot:   i32,
    stream_id:   u64,
    status_code: i32,
    body:        const u8[:],
    is_head:     bool,
) -> i64 {
    var hdrs = http::HeaderMap { .. };
    var arena = http::OverflowArena { .. };
    defer http::reset_overflow_arena(arena);
    guard http::append_header_spill(hdrs, arena, "content-type", "text/plain; charset=utf-8") else {
        if conn_slot >= 0 && conn_slot < w.h3_conns.len && w.h3_conns[conn_slot].h3_opened {
            http3::h3_edge_reset_stream(w.h3_conns[conn_slot].h3_sess, stream_id);
        }
        return -1;
    }
    return send_h3_local_response(
        w, snap, ep_slot, conn_slot, stream_id, status_code, hdrs, arena, body, is_head,
    );
}

fn send_h3_local_decision(
    w:         WorkerRuntime&,
    snap:      const state::RuntimeSnapshot&,
    ep_slot:   i32,
    conn_slot: i32,
    stream_id: u64,
    dec:       const CoreDecision&,
    is_head:   bool,
) -> i64 {
    var hdrs = http::HeaderMap { .. };
    var arena = http::OverflowArena { .. };
    defer http::reset_overflow_arena(arena);
    for &ent in dec.response_headers.entries {
        let nm = http::entry_name(dec.response_headers, ent);
        let vl = http::entry_value(dec.response_headers, ent);
        guard http::append_header_spill(hdrs, arena, nm, vl) else {
            if conn_slot >= 0 && conn_slot < w.h3_conns.len && w.h3_conns[conn_slot].h3_opened {
                http3::h3_edge_reset_stream(w.h3_conns[conn_slot].h3_sess, stream_id);
            }
            return -1;
        }
    }
    return send_h3_local_response(
        w, snap, ep_slot, conn_slot, stream_id, dec.status_code,
        hdrs, arena, dec.response_body[..], is_head,
    );
}

fn finalize_h3_upstream_failure_response(
    w:           WorkerRuntime&,
    snap:        const state::RuntimeSnapshot&,
    dec:         CoreDecision&,
    stream:      H3StreamSlot&,
    status_code: i32,
    phrase:      const u8[:],
    now_ns:      u64,
) {
    let ep_slot = stream.ep_slot;
    let c_idx = stream.h3_conn_slot;
    let sid = stream.stream_id;
    let resp_sent = stream.resp_head_sent;
    let is_head = stream.req_method[..] == "HEAD";
    var sent_n: i64 = 0;
    let has_conn = c_idx >= 0 && c_idx < w.h3_conns.len &&
        w.h3_conns[c_idx].in_use && w.h3_conns[c_idx].h3_opened;
    if has_conn && !resp_sent {
        if dec.response_headers.entries.len > 0 { dec.response_headers.clear(); }
        sent_n = send_h3_local_status(w, snap, ep_slot, c_idx, sid, status_code, phrase, is_head);
        if sent_n >= 0 && ep_slot >= 0 && ep_slot < w.h3_listeners.len {
            w.h3_listeners[ep_slot].needs_step = true;
        }
    } else if has_conn {
        http3::h3_edge_reset_stream(w.h3_conns[c_idx].h3_sess, sid);
    }
    let log_sc = if resp_sent { stream.last_resp_status } else { status_code };
    let extra_b: u64 = if !resp_sent && sent_n > 0 { sent_n as u64 } else { 0 };
    emit_h3_stream_access_log(
        w, snap, stream, log_sc, extra_b,
        resolve_upstream_fail_err_code(resp_sent, status_code), now_ns,
    );
}

fn fail_h3_stream_upstream(
    w:           WorkerRuntime&,
    snap:        state::RuntimeSnapshot&,
    dec:         CoreDecision&,
    stream_idx:  i32,
    status_code: i32,
    phrase:      const u8[:],
    outcome:     TelemetryOutcomeFlag,
    now_ns:      u64,
) {
    let stream .= w.h3_streams[stream_idx];
    let p_idx = stream.pool_idx;
    let t_idx = stream.target_idx;
    let orphaned = stream.indices_orphaned;
    let rstart = stream.req_start_ns;
    let was_counted = stream.counted_target_active;

    close_h3_stream_upstream(w, snap, stream, UpstreamEndMode.AbortFailure, now_ns);
    if !orphaned && p_idx >= 0 && p_idx < snap.pools.len &&
       t_idx >= 0 && t_idx < snap.pools[p_idx].cluster.targets.len {
        if was_counted {
            proxy::record_upstream_failure(snap.pools[p_idx].cluster, t_idx);
        }
        let live_after = worker_live_target_conns(w, p_idx, t_idx);
        emit_slot_telemetry(w, p_idx, t_idx, rstart, status_code, outcome, live_after, now_ns);
    }
    finalize_h3_upstream_failure_response(w, snap, dec, stream, status_code, phrase, now_ns);
    close_h3_stream_slot(w, snap, stream_idx, UpstreamEndMode.AbortFailure, now_ns);
}

// ---- Upstream Dial, TLS, Send Head, Retry & Body Relay ------------------

fn select_h3_retry_target(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    stream: H3StreamSlot&,
) -> bool {
    guard !stream.indices_orphaned
        && stream.pool_idx >= 0 && stream.pool_idx < snap.pools.len
        && stream.route_idx >= 0 && stream.route_idx < snap.routes.len else {
        return false;
    }
    let pool_cfg .= snap.pools[stream.pool_idx];
    let route_cfg .= snap.routes[stream.route_idx];
    let worker_cap = calc_worker_target_cap(pool_cfg.max_conns_per_target, snap.runtime.workers);
    var sel_cluster = proxy::UpstreamCluster { .. };
    guard init_masked_retry_cluster(
        pool_cfg, stream.tried_target_mask, worker_cap, sel_cluster,
    ) else {
        return false;
    }

    var raw:     u8[>..]  = [];
    var m_buf:   u8[..16] = [];
    var uri_buf: u8[>..]  = [];
    var hdrs = http::HeaderMap { .. };
    var arena = http::OverflowArena { .. };
    defer {
        core::secure_zeroize_slice(raw[..]);
        raw.clear();
        uri_buf.clear();
        http::reset_overflow_arena(arena);
    };
    guard unpack_and_parse_slab_up_head(
        w, stream.up_head_head_slab, raw, m_buf, uri_buf, hdrs, arena,
    ) else {
        return false;
    }
    var peer_ip: u8[..64] = [];
    if stream.h3_conn_slot >= 0 && stream.h3_conn_slot < w.h3_conns.len &&
       w.h3_conns[stream.h3_conn_slot].in_use {
        let _ = peer_ip.try_set(w.h3_conns[stream.h3_conn_slot].peer_ip[..]);
    }
    var hash_key: u8[..256] = [];
    build_retry_hash_key(pool_cfg, peer_ip[..], uri_buf[..], hdrs, arena, hash_key);

    let new_idx, ok_sel = proxy::select_upstream_with_key(sel_cluster, hash_key[..]);
    guard ok_sel && new_idx >= 0 && new_idx < pool_cfg.cluster.targets.len else {
        return false;
    }
    stream.up_head_sent_off = 0;
    guard commit_slab_retry_up_head(
        w, pool_cfg.cluster.targets[new_idx], route_cfg.preserve_host,
        m_buf[..], uri_buf[..], hdrs, arena,
        stream.up_head_head_slab, stream.up_head_tail_slab, stream.up_head_bytes,
    ) else {
        proxy::release_upstream_connection(sel_cluster, new_idx);
        return false;
    }
    sync_selected_cluster_state(snap.pools[stream.pool_idx].cluster, sel_cluster, new_idx);
    stream.target_idx = new_idx;
    let _ = stream.target_id.try_set(pool_cfg.target_ids[new_idx][..]);
    stream.counted_target_active = true;
    stream.tried_target_mask |= core::shl_sat_u64(1, new_idx as u32) as u16;
    add_h3_target_active(w, snap, stream.pool_idx, new_idx, 1);
    return true;
}

fn handle_h3_stream_connect_failure(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        CoreDecision&,
    stream_idx: i32,
    now_ns:     u64,
) {
    let stream .= w.h3_streams[stream_idx];
    let fail_pool = stream.pool_idx;
    let fail_tgt = stream.target_idx;
    let was_orphaned = stream.indices_orphaned;
    close_h3_stream_upstream(w, snap, stream, UpstreamEndMode.AbortFailure, now_ns);
    if !was_orphaned && fail_pool >= 0 && fail_pool < snap.pools.len &&
       fail_tgt >= 0 && fail_tgt < snap.pools[fail_pool].cluster.targets.len {
        proxy::record_upstream_failure(snap.pools[fail_pool].cluster, fail_tgt);
    }

    let can_retry = !was_orphaned && stream.allow_retry_connect &&
        !stream.upstream_wrote_any && stream.retry_count < stream.max_retries;
    if can_retry {
        let live_after = worker_live_target_conns(w, fail_pool, fail_tgt);
        stream.retry_count = core::add_sat_i64(stream.retry_count, 1) as u8;
        if select_h3_retry_target(w, snap, stream) {
            emit_slot_telemetry(
                w, fail_pool, fail_tgt, stream.req_start_ns, 0,
                TelemetryOutcomeFlag.PassiveFailure, live_after, now_ns,
            );
            let c_ms = h3_stream_resolve_timeout(snap, stream, PoolTimeoutKind.Connect);
            stream.deadline_ns = calc_deadline_ns(now_ns, c_ms);
            stream.stage = H2StreamStage.ConnectUpstream;
            return;
        }
    }
    fail_h3_stream_upstream(
        w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
        TelemetryOutcomeFlag.PassiveFailure, now_ns,
    );
}

fn finish_h3_stream_tcp_connect(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        CoreDecision&,
    stream_idx: i32,
    target:     const proxy::UpstreamTarget&,
    write_ms:   u64,
    now_ns:     u64,
) {
    let stream .= w.h3_streams[stream_idx];
    stream.upstream_writable = false;
    stream.upstream_use_tls = target.use_tls;
    let eff_ms = if write_ms > 0 { write_ms } else { CONN_DEFAULT_WRITE_MS };
    stream.deadline_ns = calc_deadline_ns(now_ns, eff_ms);
    if target.use_tls {
        let ep, ok_tls = open_client_tls_for_target(w, target);
        guard ok_tls else {
            handle_h3_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
            return;
        }
        stream.upstream_tls = ep;
        stream.has_upstream_tls = true;
        stream.stage = H2StreamStage.UpstreamTlsHandshake;
        step_h3_stream_upstream_tls(w, snap, dec, stream_idx, now_ns);
    } else {
        stream.stage = H2StreamStage.SendUpstreamHead;
    }
}

fn begin_fresh_h3_stream_dial(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        CoreDecision&,
    stream_idx: i32,
    now_ns:     u64,
) {
    let stream .= w.h3_streams[stream_idx];
    guard !stream.indices_orphaned
        && stream.pool_idx >= 0 && stream.pool_idx < snap.pools.len
        && stream.target_idx >= 0
        && stream.target_idx < snap.pools[stream.pool_idx].cluster.targets.len else {
        fail_h3_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return;
    }
    let target .= snap.pools[stream.pool_idx].cluster.targets[stream.target_idx];
    stream.upstream_use_tls = target.use_tls;
    let write_ms = h3_stream_resolve_timeout(snap, stream, PoolTimeoutKind.Write);
    let conn_ms = h3_stream_resolve_timeout(snap, stream, PoolTimeoutKind.Connect);
    let pooled_fd, pooled_cid, pool_hit = try_acquire_pooled_upstream(w, target, now_ns);
    if pool_hit {
        stream.upstream_fd = pooled_fd;
        stream.upstream_pool_conn_id = pooled_cid;
        stream.stage = H2StreamStage.SendUpstreamHead;
        stream.deadline_ns = calc_deadline_ns(now_ns, write_ms);
        return;
    }
    var cstate: i32 = 0;
    let fd = net::tcp_connect_begin(target.host[..], target.port, cstate);
    if fd <= 0 || cstate < 0 {
        handle_h3_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
        return;
    }
    let _ = net::tcp_set_nonblocking(fd, true);
    let _ = net::tcp_set_nodelay(fd, true);
    stream.upstream_fd = fd;
    stream.upstream_pool_conn_id = -1;
    stream.deadline_ns = calc_deadline_ns(now_ns, conn_ms);
    if cstate == 0 {
        finish_h3_stream_tcp_connect(w, snap, dec, stream_idx, target, write_ms, now_ns);
    }
}

fn step_h3_stream_connect(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        CoreDecision&,
    stream_idx: i32,
    now_ns:     u64,
) {
    let stream .= w.h3_streams[stream_idx];
    if stream.upstream_fd < 0 {
        begin_fresh_h3_stream_dial(w, snap, dec, stream_idx, now_ns);
        return;
    }
    guard !stream.upstream_hup else {
        handle_h3_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
        return;
    }
    guard stream.upstream_writable else { return; }
    let poll_rc = net::tcp_connect_poll(stream.upstream_fd);
    if poll_rc < 0 {
        handle_h3_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
        return;
    }
    guard poll_rc == 0 else { return; }
    guard !stream.indices_orphaned
        && stream.pool_idx >= 0 && stream.pool_idx < snap.pools.len
        && stream.target_idx >= 0
        && stream.target_idx < snap.pools[stream.pool_idx].cluster.targets.len else {
        handle_h3_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
        return;
    }
    let target .= snap.pools[stream.pool_idx].cluster.targets[stream.target_idx];
    let w_ms = h3_stream_resolve_timeout(snap, stream, PoolTimeoutKind.Write);
    finish_h3_stream_tcp_connect(w, snap, dec, stream_idx, target, w_ms, now_ns);
}

fn step_h3_stream_upstream_tls(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        CoreDecision&,
    stream_idx: i32,
    now_ns:     u64,
) {
    let stream .= w.h3_streams[stream_idx];
    for _ in 4 {
        let st = tls::tls_endpoint_step_handshake(stream.upstream_tls);
        guard drain_tls_to_wire_buf(stream.upstream_tls, stream.upstream_tls_tx) else {
            handle_h3_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
            return;
        }
        guard flush_raw_wire_buf(stream.upstream_fd, stream.upstream_tls_tx) else {
            handle_h3_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
            return;
        }
        let ok_st = st == tls::TlsBackendStatus.Ok || st == tls::TlsBackendStatus.WantRead ||
            st == tls::TlsBackendStatus.WantWrite;
        guard ok_st else {
            handle_h3_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
            return;
        }
        if tls::tls_endpoint_is_established(stream.upstream_tls) {
            stream.stage = H2StreamStage.SendUpstreamHead;
            let w_ms = h3_stream_resolve_timeout(snap, stream, PoolTimeoutKind.Write);
            stream.deadline_ns = calc_deadline_ns(now_ns, w_ms);
            return;
        }
        let prev_len = stream.upstream_tls_rx.len;
        guard pump_tls_side_rx(
            stream.upstream_fd, stream.upstream_tls, stream.upstream_rx, stream.upstream_tls_rx,
            stream.upstream_tls_tx, stream.upstream_eof, stream.upstream_tls_more_in,
        ) else {
            handle_h3_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
            return;
        }
        if stream.upstream_tls_rx.len == prev_len { break; }
    }
    if stream.upstream_eof && !stream.upstream_tls_more_in {
        handle_h3_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
    }
}

fn flush_h3_raw_wire_buf<B>(fd: i64, wire_buf: B&, wrote_any: bool&) -> bool {
    for _ in 4 {
        if wire_buf.len == 0 {
            return true;
        }
        let r = pump_raw_tx_slice(fd, wire_buf);
        if r == IoSideStep.Progress {
            wrote_any = true;
            continue;
        }
        if r == IoSideStep.ClosedOrError { return false; }
        return true;
    }
    return true;
}

fn step_h3_tls_tx_iter(stream: H3StreamSlot&, done: bool&) -> bool {
    if stream.upstream_tx.len > 0 && tls::tls_endpoint_is_established(stream.upstream_tls) {
        let wn, wst = tls::tls_endpoint_write_app(stream.upstream_tls, stream.upstream_tx[..]);
        if wn > 0 { stream.upstream_tx.compact_wire_buffer(wn); }
        guard is_tls_rx_recoverable(wst) else { return false; }
    }
    guard drain_tls_to_wire_buf(stream.upstream_tls, stream.upstream_tls_tx) else {
        return false;
    }
    guard flush_h3_raw_wire_buf(
        stream.upstream_fd, stream.upstream_tls_tx, stream.upstream_wrote_any,
    ) else {
        return false;
    }
    done = stream.upstream_tls_tx.len > 0 || (
        stream.upstream_tx.len == 0 && tls::tls_endpoint_pending_wire(stream.upstream_tls) == 0
    );
    return true;
}

fn pump_h3_stream_tx_to_upstream(stream: H3StreamSlot&) -> bool {
    if !stream.has_upstream_tls {
        return flush_h3_raw_wire_buf(
            stream.upstream_fd, stream.upstream_tx, stream.upstream_wrote_any,
        );
    }
    for _ in 4 {
        var done = false;
        guard step_h3_tls_tx_iter(stream, done) else { return false; }
        if done { return true; }
    }
    return true;
}

fn pump_h3_stream_upstream_rx(stream: H3StreamSlot&) -> bool {
    guard !stream.upstream_eof else { return true; }
    let prev_rx_len = stream.upstream_rx.len;
    var ok = true;
    if !stream.has_upstream_tls {
        ok = pump_plain_side_rx(stream.upstream_fd, stream.upstream_rx, stream.upstream_eof);
    } else {
        ok = pump_tls_side_rx(
            stream.upstream_fd, stream.upstream_tls, stream.upstream_rx, stream.upstream_tls_rx,
            stream.upstream_tls_tx, stream.upstream_eof, stream.upstream_tls_more_in,
        );
    }
    if ok && (stream.upstream_rx.len > prev_rx_len || stream.upstream_eof) {
        stream.resp_chunk_stalled = false;
    }
    return ok;
}

fn copy_h3_up_head_chunk(
    chunk:  const u8[:],
    skip:   i64&,
    stream: H3StreamSlot&,
) -> bool {
    if skip >= chunk.len {
        skip -= chunk.len;
        return true;
    }
    let free_sp = core::sub_sat_i64(stream.upstream_tx.cap, stream.upstream_tx.len);
    guard free_sp > 0 else { return false; }
    let take = min(chunk.len - skip, free_sp);
    guard stream.upstream_tx.try_append(chunk[skip..(skip + take)]) else { return false; }
    stream.up_head_sent_off = core::add_sat_i64(stream.up_head_sent_off, take);
    skip = 0;
    return true;
}

fn copy_h3_up_head_to_tx(w: const WorkerRuntime&, stream: H3StreamSlot&) {
    var skip = stream.up_head_sent_off;
    var cur = stream.up_head_head_slab;
    while cur >= 0 && cur < w.h2_slab_meta.len {
        let m .= w.h2_slab_meta[cur];
        let h = m.head as i64;
        let t = m.tail as i64;
        if h >= 0 && t > h && t <= H2_SLAB_BYTES {
            guard copy_h3_up_head_chunk(w.h2_slab_data[cur].bytes[h..t], skip, stream) else {
                return;
            }
        }
        cur = m.next;
    }
}

fn step_h3_stream_send_head(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        CoreDecision&,
    stream_idx: i32,
    now_ns:     u64,
) {
    let stream .= w.h3_streams[stream_idx];
    if stream.up_head_sent_off < stream.up_head_bytes {
        copy_h3_up_head_to_tx(w, stream);
    }
    guard pump_h3_stream_tx_to_upstream(stream) else {
        if !stream.upstream_wrote_any {
            handle_h3_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
        } else {
            fail_h3_stream_upstream(
                w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
                TelemetryOutcomeFlag.PassiveFailure, now_ns,
            );
        }
        return;
    }
    let tls_tx_pending = stream.has_upstream_tls
        && tls::tls_endpoint_pending_wire(stream.upstream_tls) > 0;
    if stream.up_head_sent_off >= stream.up_head_bytes && stream.upstream_tx.len == 0
       && stream.upstream_tls_tx.len == 0 && !tls_tx_pending {
        free_h2_slab_chain(
            w, stream.up_head_head_slab, stream.up_head_tail_slab, stream.up_head_bytes,
        );
        stream.up_head_sent_off = 0;
        stream.stage = H2StreamStage.RelayBody;
        let r_ms = h3_stream_resolve_timeout(snap, stream, PoolTimeoutKind.Read);
        stream.deadline_ns = calc_deadline_ns(now_ns, r_ms);
    }
}

fn feed_h3_chunked_req_slice(
    stream:  H3StreamSlot&,
    payload: const u8[:],
    free_sp: i64,
) -> i32 {
    var c_wire: u8[..24] = [];
    (payload.len as u64).format_u64_hex(c_wire, false);
    guard c_wire.try_append("\r\n") else { return -1; }
    let need = core::add_sat_i64(c_wire.len, core::add_sat_i64(payload.len, 2));
    guard free_sp >= need else { return 0; }
    let n1, o1 = proxy::relay_feed_client(stream.relay, c_wire[..]);
    let n2, o2 = proxy::relay_feed_client(stream.relay, payload);
    let n3, o3 = proxy::relay_feed_client(stream.relay, "\r\n");
    guard o1 && o2 && o3 && n1 == c_wire.len && n2 == payload.len && n3 == 2 else { return -1; }
    return 1;
}

fn feed_one_h3_req_body_chunk(w: WorkerRuntime&, stream: H3StreamSlot&, moved: bool&) -> i32 {
    let free_sp = ring_free_space(stream.relay.c2u);
    let is_chunked = stream.req_body_mode == proxy::StreamBodyMode.Chunked;
    let reserve = if is_chunked { H2_CHUNK_PREFIX_RESERVE } else { 0 };
    guard free_sp > reserve else { return 0; }
    let chunk = h2_slab_peek(w, stream.req_body_head_slab);
    guard chunk.len > 0 else { return 0; }
    let take = min(chunk.len, core::sub_sat_i64(free_sp, reserve));
    if is_chunked {
        let rc = feed_h3_chunked_req_slice(stream, chunk[..take], free_sp);
        guard rc > 0 else { return rc; }
    } else {
        let n, ok = proxy::relay_feed_client(stream.relay, chunk[..take]);
        guard ok && n == take else { return -1; }
    }
    h2_slab_consume(
        w, stream.req_body_head_slab, stream.req_body_tail_slab,
        stream.req_body_bytes_queued, take,
    );
    stream.req_body_bytes_relayed = core::add_sat_i64(stream.req_body_bytes_relayed, take);
    moved = true;
    return 1;
}

fn flush_h3_req_body_end(stream: H3StreamSlot&, moved: bool&) -> bool {
    guard stream.req_end_seen && stream.req_body_bytes_queued == 0 &&
        !stream.req_end_flushed else {
        return true;
    }
    if stream.req_body_mode != proxy::StreamBodyMode.Chunked {
        stream.req_end_flushed = true;
        return true;
    }
    guard ring_free_space(stream.relay.c2u) >= H2_CHUNK_EOF_LEN else { return true; }
    let n0, o0 = proxy::relay_feed_client(stream.relay, "0\r\n\r\n");
    guard o0 && n0 == H2_CHUNK_EOF_LEN else { return false; }
    stream.req_end_flushed = true;
    stream.relay.req_done = true;
    moved = true;
    return true;
}

fn drain_h3_req_body_to_relay(w: WorkerRuntime&, stream: H3StreamSlot&, moved: bool&) -> bool {
    moved = false;
    while stream.req_body_bytes_queued > 0 {
        let rc = feed_one_h3_req_body_chunk(w, stream, moved);
        if rc < 0 { return false; }
        if rc == 0 { break; }
    }
    return flush_h3_req_body_end(stream, moved);
}

inline fn h3_stream_upstream_plaintext_drained(s: const H3StreamSlot&) -> bool {
    return s.upstream_eof && (!s.has_upstream_tls || !s.upstream_tls_more_in) &&
        s.upstream_tls_rx.len == 0 && s.upstream_rx.len == 0;
}

fn apply_h3_resp_body_framing(
    stream:   H3StreamSlot&,
    meta:     const UpstreamSpillHeadMeta&,
    is_empty: bool,
) {
    if is_empty {
        stream.resp_is_chunked = false;
        stream.relay.resp_done = true;
    } else if meta.is_chunked {
        stream.resp_is_chunked = true;
        stream.resp_chunk_fsm = http_internal::new_chunk_fsm_decoder();
        stream.relay.resp_mode = proxy::StreamBodyMode.RawTunnel;
    } else if meta.content_len > 0 {
        stream.resp_is_chunked = false;
        stream.relay.resp_mode = proxy::StreamBodyMode.FixedLength;
        stream.relay.resp_remaining = meta.content_len;
    } else {
        stream.resp_is_chunked = false;
        stream.relay.resp_mode = proxy::StreamBodyMode.UntilEof;
        stream.upstream_keep_alive = false;
    }
}

fn emit_final_h3_stream_resp_head(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        CoreDecision&,
    stream_idx: i32,
    meta:       const UpstreamSpillHeadMeta&,
    out_hdrs:   http::HeaderMap&,
    out_arena:  http::OverflowArena&,
    now_ns:     u64,
) -> i32 {
    let stream .= w.h3_streams[stream_idx];
    let c_idx = stream.h3_conn_slot;
    guard c_idx >= 0 && c_idx < w.h3_conns.len && w.h3_conns[c_idx].in_use &&
        w.h3_conns[c_idx].h3_opened else {
        return -1;
    }
    guard append_h2_proxy_policy_headers(
        snap, stream.listener_idx, meta.status_code, out_hdrs, out_arena,
    ) else {
        fail_h3_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return -1;
    }

    let is_empty = stream.req_method[..] == "HEAD" || meta.status_code == 204 ||
        meta.status_code == 304 || (!meta.is_chunked && meta.content_len == 0);
    guard encode_h3_resp_headers_wire(
        w.h3_conns[c_idx].h3_sess, meta.status_code, out_hdrs, out_arena, w.h3_wire_scratch,
    ) else {
        fail_h3_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return -1;
    }

    stream.upstream_rx.compact_wire_buffer(meta.consumed);
    stream.resp_head_parsed = true;
    stream.resp_head_sent = true;
    stream.last_resp_status = meta.status_code;
    if meta.is_sse || meta.accel.disable_buffering { stream.disable_buffering = true; }
    let ka_ok = meta.keep_alive && !stream.upstream_use_tls && !stream.indices_orphaned;
    stream.upstream_keep_alive = ka_ok && (is_empty || meta.is_chunked || meta.content_len > 0);
    apply_h3_resp_body_framing(stream, meta, is_empty);

    let ok_q = queue_h3_stream_tx_bytes(w, stream_idx, w.h3_wire_scratch[..], is_empty);
    w.h3_wire_scratch.clear();
    guard ok_q else { return -1; }
    return if is_empty { 2 } else { 1 };
}

fn emit_h3_interim_1xx_head(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        CoreDecision&,
    stream_idx: i32,
    meta:       const UpstreamSpillHeadMeta&,
    out_hdrs:   const http::HeaderMap&,
    out_arena:  const http::OverflowArena&,
    now_ns:     u64,
) -> i32 {
    let stream .= w.h3_streams[stream_idx];
    if stream.interim_1xx_count >= CONN_MAX_INTERIM_1XX {
        fail_h3_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return -1;
    }
    if stream.h3_send_stalled || stream.tx_slab_bytes >= H3_STREAM_MAX_TX_SLAB_BYTES {
        return 0;
    }
    let c_idx = stream.h3_conn_slot;
    guard c_idx >= 0 && c_idx < w.h3_conns.len && w.h3_conns[c_idx].in_use &&
        w.h3_conns[c_idx].h3_opened else {
        return -1;
    }
    guard encode_h3_resp_headers_wire(
        w.h3_conns[c_idx].h3_sess, meta.status_code, out_hdrs, out_arena, w.h3_wire_scratch,
    ) else {
        fail_h3_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return -1;
    }
    stream.interim_1xx_count = core::add_sat_i64(stream.interim_1xx_count, 1) as u8;
    stream.upstream_rx.compact_wire_buffer(meta.consumed);
    let ok_q = queue_h3_stream_tx_bytes(w, stream_idx, w.h3_wire_scratch[..], false);
    w.h3_wire_scratch.clear();
    guard ok_q else {
        fail_h3_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return -1;
    }
    return 3;
}

fn process_one_h3_stream_resp_head(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        CoreDecision&,
    stream_idx: i32,
    out_hdrs:   http::HeaderMap&,
    out_arena:  http::OverflowArena&,
    now_ns:     u64,
) -> i32 {
    let stream .= w.h3_streams[stream_idx];
    if stream.upstream_rx.len == 0 {
        if h3_stream_upstream_plaintext_drained(stream) {
            fail_h3_stream_upstream(
                w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
                TelemetryOutcomeFlag.PassiveFailure, now_ns,
            );
            return -1;
        }
        return 0;
    }
    var meta = UpstreamSpillHeadMeta { .. };
    let rc = parse_h2_upstream_head(
        stream.upstream_rx[..], stream.req_method[..], out_hdrs, out_arena, meta,
    );
    if rc == 0 {
        let tls_pending = stream.has_upstream_tls && stream.upstream_tls_more_in;
        if (stream.upstream_eof && !tls_pending) ||
           stream.upstream_rx.len >= H3_MAX_UPSTREAM_HEADER_BYTES {
            fail_h3_stream_upstream(
                w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
                TelemetryOutcomeFlag.PassiveFailure, now_ns,
            );
            return -1;
        }
        return 0;
    }
    if rc < 0 || meta.status_code == rfc::STATUS_SWITCHING_PROTOCOLS {
        fail_h3_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return -1;
    }
    if proxy::is_interim_1xx_status(meta.status_code) {
        return emit_h3_interim_1xx_head(
            w, snap, dec, stream_idx, meta, out_hdrs, out_arena, now_ns,
        );
    }
    return emit_final_h3_stream_resp_head(
        w, snap, dec, stream_idx, meta, out_hdrs, out_arena, now_ns,
    );
}

fn process_h3_stream_response_head(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        CoreDecision&,
    stream_idx: i32,
    now_ns:     u64,
) -> bool {
    var hdrs = http::HeaderMap { .. };
    var arena = http::OverflowArena { .. };
    defer http::reset_overflow_arena(arena);

    for _ in 6 {
        let rc = process_one_h3_stream_resp_head(w, snap, dec, stream_idx, hdrs, arena, now_ns);
        if rc < 0 { return false; }
        if rc == 0 || rc == 1 { break; }
        if rc == 2 { return true; }
    }
    return w.h3_streams[stream_idx].in_use;
}

fn feed_h3_unframed_resp(stream: H3StreamSlot&, moved: bool&) -> bool {
    if stream.upstream_rx.len > 0 {
        let acc, ok = proxy::relay_feed_upstream(stream.relay, stream.upstream_rx[..]);
        guard ok else { return false; }
        if acc > 0 {
            stream.upstream_rx.compact_wire_buffer(acc);
            moved = true;
        }
    }
    if h3_stream_upstream_plaintext_drained(stream) && !stream.relay.resp_done {
        guard stream.relay.resp_mode == proxy::StreamBodyMode.UntilEof else { return false; }
        stream.relay.resp_done = true;
        moved = true;
    }
    return true;
}

fn feed_one_h3_chunked_resp_slice(stream: H3StreamSlot&, moved: bool&) -> i32 {
    let free_sp = ring_free_space(stream.relay.u2c);
    guard free_sp > 0 else { return 0; }
    let take = min(stream.upstream_rx.len, free_sp);
    let st, cons, chunk = http_internal::chunk_fsm_feed(
        stream.resp_chunk_fsm, stream.upstream_rx[..take],
    );
    guard st != http_internal::ChunkFsmStatus.Error else { return -1; }
    if chunk.len > 0 {
        let acc, ok = proxy::relay_feed_upstream(stream.relay, chunk);
        guard ok && acc == chunk.len else { return -1; }
        moved = true;
    }
    if cons > 0 {
        stream.upstream_rx.compact_wire_buffer(cons);
        moved = true;
    }
    if st == http_internal::ChunkFsmStatus.Complete {
        stream.relay.resp_done = true;
        stream.resp_chunk_stalled = false;
        return 2;
    }
    if cons == 0 && chunk.len == 0 {
        stream.resp_chunk_stalled = true;
        return 0;
    }
    stream.resp_chunk_stalled = false;
    return 1;
}

fn feed_h3_stream_upstream_resp(stream: H3StreamSlot&, moved: bool&) -> bool {
    moved = false;
    if !stream.resp_is_chunked { return feed_h3_unframed_resp(stream, moved); }
    while stream.upstream_rx.len > 0 && !stream.relay.resp_done {
        let rc = feed_one_h3_chunked_resp_slice(stream, moved);
        if rc < 0 { return false; }
        if rc != 1 { break; }
    }
    if h3_stream_upstream_plaintext_drained(stream) && !stream.relay.resp_done {
        return false;
    }
    return true;
}

fn pump_h3_resp_u2c_to_tx_slabs(
    w:          WorkerRuntime&,
    stream_idx: i32,
) -> bool {
    let stream .= w.h3_streams[stream_idx];
    while stream.tx_slab_bytes < H3_STREAM_MAX_TX_SLAB_BYTES {
        let u2c_unread = proxy::relay_drain_to_client(stream.relay);
        if u2c_unread.len == 0 { break; }
        w.h3_wire_scratch.clear();
        let take = min(u2c_unread.len, 4080);
        let slice = u2c_unread[..take];
        guard http3::h3_edge_encode_data_frame(slice, w.h3_wire_scratch) else {
            w.h3_wire_scratch.clear();
            return false;
        }
        guard h2_slab_append(
            w, stream.tx_head_slab, stream.tx_tail_slab, stream.tx_slab_bytes,
            w.h3_wire_scratch[..],
        ) else {
            w.h3_wire_scratch.clear();
            return false;
        }
        w.h3_wire_scratch.clear();
        let _ = proxy::relay_advance_client(stream.relay, take);
    }
    if stream.relay.resp_done && proxy::incoming_slice(stream.relay.u2c).len == 0 && !stream.resp_fin_sent {
        stream.resp_fin_pending = true;
    }
    return pump_h3_stream_tx_to_quic(w, stream_idx) != H3TxFlushState.Closed;
}

fn finish_h3_stream_relay(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    stream_idx: i32,
    now_ns:     u64,
) {
    let stream .= w.h3_streams[stream_idx];
    let p_idx = stream.pool_idx;
    let t_idx = stream.target_idx;
    let orphaned = stream.indices_orphaned;
    let rstart = stream.req_start_ns;
    let sc = stream.last_resp_status;
    let c_idx = stream.h3_conn_slot;
    let sid = stream.stream_id;
    let req_incomplete = !stream.req_end_seen;

    let can_pool = stream.upstream_keep_alive
        && !orphaned
        && !stream.has_upstream_tls
        && !stream.upstream_use_tls
        && stream.req_end_seen
        && stream.req_end_flushed
        && stream.req_body_bytes_queued == 0
        && stream.relay.req_done
        && stream.relay.resp_done
        && !stream.upstream_eof
        && !stream.upstream_err
        && !stream.upstream_hup
        && stream.upstream_rx.len == 0
        && stream.upstream_tx.len == 0
        && stream.upstream_tls_tx.len == 0
        && stream.upstream_tls_rx.len == 0
        && proxy::relay_drain_to_upstream(stream.relay).len == 0
        && proxy::relay_drain_to_client(stream.relay).len == 0;
    let end_mode = if can_pool { UpstreamEndMode.ReleaseToPool } else { UpstreamEndMode.CloseSocket };
    emit_h3_stream_access_log(w, snap, stream, sc, 0, "", now_ns);
    close_h3_stream_slot(w, snap, stream_idx, end_mode, now_ns);
    if req_incomplete && c_idx >= 0 && c_idx < w.h3_conns.len &&
       w.h3_conns[c_idx].in_use && w.h3_conns[c_idx].h3_opened {
        http3::h3_edge_reset_stream(w.h3_conns[c_idx].h3_sess, sid);
    }
    if !orphaned && p_idx >= 0 && p_idx < snap.pools.len &&
       t_idx >= 0 && t_idx < snap.pools[p_idx].cluster.targets.len {
        proxy::record_upstream_success(snap.pools[p_idx].cluster, t_idx);
        let live_after = worker_live_target_conns(w, p_idx, t_idx);
        emit_slot_telemetry(w, p_idx, t_idx, rstart, sc, TelemetryOutcomeFlag.Normal, live_after, now_ns);
    }
}

fn pump_h3_c2u_upstream_phase(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        CoreDecision&,
    stream_idx: i32,
    req_moved:  bool&,
    now_ns:     u64,
) -> bool {
    let stream .= w.h3_streams[stream_idx];
    guard drain_h3_req_body_to_relay(w, stream, req_moved) else {
        fail_h3_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return false;
    }
    let c2u_unread = proxy::relay_drain_to_upstream(stream.relay);
    let tx_free = core::sub_sat_i64(stream.upstream_tx.cap, stream.upstream_tx.len);
    if c2u_unread.len > 0 && tx_free > 0 {
        let take = min(c2u_unread.len, tx_free);
        if stream.upstream_tx.try_append(c2u_unread[..take]) {
            let _ = proxy::relay_advance_upstream(stream.relay, take);
            req_moved = true;
        }
    }
    guard pump_h3_stream_tx_to_upstream(stream) else {
        fail_h3_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return false;
    }
    return true;
}

fn abort_h3_stream_post_head(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    stream_idx: i32,
    now_ns:     u64,
) {
    let s .= w.h3_streams[stream_idx];
    guard s.in_use else { return; }
    let c_idx = s.h3_conn_slot;
    if c_idx >= 0 && c_idx < w.h3_conns.len &&
       w.h3_conns[c_idx].in_use && w.h3_conns[c_idx].h3_opened {
        http3::h3_edge_reset_stream(w.h3_conns[c_idx].h3_sess, s.stream_id);
    }
    let sc = if s.resp_head_sent { s.last_resp_status } else { 0 };
    emit_h3_stream_access_log(w, snap, s, sc, 0, "h3_tx_abort", now_ns);
    close_h3_stream_slot(w, snap, stream_idx, UpstreamEndMode.AbortFailure, now_ns);
}

fn pump_h3_u2c_downstream_phase(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        CoreDecision&,
    stream_idx: i32,
    resp_moved: bool&,
    now_ns:     u64,
) -> bool {
    let stream .= w.h3_streams[stream_idx];
    if !h3_stream_tx_pressured(stream) {
        guard pump_h3_stream_upstream_rx(stream) else {
            fail_h3_stream_upstream(
                w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
                TelemetryOutcomeFlag.PassiveFailure, now_ns,
            );
            return false;
        }
    }
    if !stream.resp_head_parsed {
        guard process_h3_stream_response_head(w, snap, dec, stream_idx, now_ns) else {
            return false;
        }
        guard w.h3_streams[stream_idx].in_use else { return false; }
    }
    guard stream.resp_head_sent && !stream.resp_fin_sent else { return true; }
    guard feed_h3_stream_upstream_resp(stream, resp_moved) else {
        fail_h3_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return false;
    }
    guard pump_h3_resp_u2c_to_tx_slabs(w, stream_idx) else {
        abort_h3_stream_post_head(w, snap, stream_idx, now_ns);
        return false;
    }
    return true;
}

fn step_h3_stream_relay_body(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        CoreDecision&,
    stream_idx: i32,
    now_ns:     u64,
) {
    var req_moved = false;
    guard pump_h3_c2u_upstream_phase(w, snap, dec, stream_idx, req_moved, now_ns) else { return; }
    var resp_moved = false;
    guard pump_h3_u2c_downstream_phase(w, snap, dec, stream_idx, resp_moved, now_ns) else { return; }

    let stream .= w.h3_streams[stream_idx];
    if req_moved || resp_moved {
        let kind = if stream.disable_buffering { PoolTimeoutKind.Idle } else { PoolTimeoutKind.Read };
        let r_ms = h3_stream_resolve_timeout(snap, stream, kind);
        stream.deadline_ns = calc_deadline_ns(now_ns, r_ms);
    }
    if stream.resp_fin_sent && stream.tx_slab_bytes == 0 && stream.relay.resp_done &&
       proxy::incoming_slice(stream.relay.u2c).len == 0 {
        finish_h3_stream_relay(w, snap, stream_idx, now_ns);
    }
}

inline fn h3_stream_is_pre_write_dial(s: const H3StreamSlot&) -> bool {
    return s.stage == H2StreamStage.ConnectUpstream ||
        s.stage == H2StreamStage.UpstreamTlsHandshake ||
        (s.stage == H2StreamStage.SendUpstreamHead && !s.upstream_wrote_any);
}

fn step_h3_stream_slot(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        CoreDecision&,
    stream_idx: i32,
    now_ns:     u64,
) {
    let stream .= w.h3_streams[stream_idx];
    guard stream.in_use else { return; }
    if stream.upstream_err {
        if h3_stream_is_pre_write_dial(stream) {
            handle_h3_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
        } else {
            fail_h3_stream_upstream(
                w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
                TelemetryOutcomeFlag.PassiveFailure, now_ns,
            );
        }
        return;
    }
    if stream.deadline_ns > 0 && now_ns >= stream.deadline_ns {
        if stream.stage == H2StreamStage.ConnectUpstream ||
           stream.stage == H2StreamStage.UpstreamTlsHandshake {
            handle_h3_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
        } else {
            fail_h3_stream_upstream(
                w, snap, dec, stream_idx, rfc::STATUS_GATEWAY_TIMEOUT, "Gateway Timeout",
                TelemetryOutcomeFlag.PassiveFailure, now_ns,
            );
        }
        return;
    }
    match stream.stage {
        ConnectUpstream => { step_h3_stream_connect(w, snap, dec, stream_idx, now_ns); },
        UpstreamTlsHandshake => { step_h3_stream_upstream_tls(w, snap, dec, stream_idx, now_ns); },
        SendUpstreamHead => { step_h3_stream_send_head(w, snap, dec, stream_idx, now_ns); },
        RelayBody => { step_h3_stream_relay_body(w, snap, dec, stream_idx, now_ns); },
        _ => { close_h3_stream_slot(w, snap, stream_idx, UpstreamEndMode.CloseSocket, now_ns); },
    }
    if stream_idx < w.h3_streams.len && w.h3_streams[stream_idx].in_use {
        let st .= w.h3_streams[stream_idx];
        st.upstream_readable = false;
        st.upstream_writable = false;
        st.upstream_err = false;
        st.upstream_hup = false;
    }
}

// ---- QUIC Event & HTTP/3 Session Event Dispatchers -----------------------

fn init_h3_stream_from_decision(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        CoreDecision&,
    ep_slot:    i32,
    conn_slot:  i32,
    stream_id:  u64,
    req_head:   const ProxyRequestHead&,
    end_stream: bool,
    now_ns:     u64,
) -> i32, bool {
    let s_idx, ok_s = alloc_h3_stream_slot(w);
    guard ok_s else { return -1, false; }
    let stream .= w.h3_streams[s_idx];
    let conn .= w.h3_conns[conn_slot];
    stream.ep_slot = ep_slot;
    stream.h3_conn_slot = conn_slot;
    stream.conn_id = conn.conn_id;
    stream.stream_id = stream_id;
    stream.listener_idx = conn.listener_idx;
    stream.stage = H2StreamStage.ConnectUpstream;
    stream.req_end_seen = end_stream;
    stream.req_end_flushed = end_stream && req_head.body_mode == proxy::StreamBodyMode.FixedLength;
    let _ = stream.req_method.try_set(req_head.method[..]);
    set_bounded_log_str(stream.req_path, state::strip_query_for_access_log(req_head.uri[..]));
    stream.bytes_sent = 0;
    stream.access_logged = false;
    stream.req_body_mode = req_head.body_mode;
    stream.req_content_length = req_head.content_length;
    stream.pool_idx = dec.pool_idx;
    stream.target_idx = dec.target_idx;
    stream.route_idx = dec.route_idx;
    let _ = stream.pool_name.try_set(snap.pools[dec.pool_idx].name[..]);
    let _ = stream.target_id.try_set(snap.pools[dec.pool_idx].target_ids[dec.target_idx][..]);
    let _ = stream.route_name.try_set(snap.routes[dec.route_idx].name[..]);
    stream.disable_buffering = dec.disable_buffering;
    stream.allow_retry_connect = dec.allow_retry_connect;
    stream.max_retries = min(snap.routes[dec.route_idx].retry_idempotent_on_connect_fail, 255);
    stream.tried_target_mask = core::shl_sat_u64(1, dec.target_idx as u32) as u16;
    stream.max_body_bytes = snap.routes[dec.route_idx].max_body_bytes;
    stream.req_start_ns = now_ns;
    stream.deadline_ns = calc_deadline_ns(
        now_ns, h3_stream_resolve_timeout(snap, stream, PoolTimeoutKind.Connect),
    );

    let req_mode = if req_head.body_mode == proxy::StreamBodyMode.Chunked {
        proxy::StreamBodyMode.RawTunnel
    } else {
        proxy::StreamBodyMode.FixedLength
    };
    stream.relay = proxy::relay_init(req_mode, req_head.content_length, proxy::StreamBodyMode.UntilEof, 0);
    guard h2_slab_append(
        w, stream.up_head_head_slab, stream.up_head_tail_slab, stream.up_head_bytes,
        dec.upstream_head[..],
    ) else {
        stream.req_start_ns = 0;
        close_h3_stream_slot(w, snap, s_idx, UpstreamEndMode.CloseSocket, now_ns);
        return -1, false;
    }
    conn.active_streams += 1;
    stream.counted_target_active = true;
    add_h3_target_active(w, snap, dec.pool_idx, dec.target_idx, 1);
    return s_idx, true;
}

fn send_and_log_h3_local_status(
    w:         WorkerRuntime&,
    snap:      state::RuntimeSnapshot&,
    ep_slot:   i32,
    conn_slot: i32,
    stream_id: u64,
    method:    const u8[:],
    raw_uri:   const u8[:],
    status:    i32,
    phrase:    const u8[:],
    is_head:   bool,
    route_idx: i32,
    pool_idx:  i32,
    err_code:  const u8[:],
    now_ns:    u64,
) {
    let sent_n = send_h3_local_status(
        w, snap, ep_slot, conn_slot, stream_id, status, phrase, is_head,
    );
    let ec = if sent_n >= 0 { err_code } else { "h3_tx_err" };
    emit_h3_head_access_log(
        w, snap, conn_slot, method, raw_uri, status, route_idx, pool_idx, sent_n, ec, now_ns,
    );
}

fn send_and_log_h3_local_decision(
    w:         WorkerRuntime&,
    snap:      const state::RuntimeSnapshot&,
    ep_slot:   i32,
    conn_slot: i32,
    stream_id: u64,
    dec:       CoreDecision&,
    req_head:  const ProxyRequestHead&,
    is_head:   bool,
    now_ns:    u64,
) {
    if dec.status_code == rfc::STATUS_TOO_MANY_REQUESTS && dec.route_idx >= 0 {
        emit_slot_telemetry(
            w, dec.pool_idx, -1, now_ns, rfc::STATUS_TOO_MANY_REQUESTS,
            TelemetryOutcomeFlag.RateLimited, 0, now_ns,
        );
    }
    let sent_n = send_h3_local_decision(w, snap, ep_slot, conn_slot, stream_id, dec, is_head);
    let ec = if sent_n >= 0 {
        resolve_local_err_code(dec.action, dec.status_code)
    } else {
        "h3_tx_err"
    };
    emit_h3_head_access_log(
        w, snap, conn_slot, req_head.method[..], req_head.uri[..],
        dec.status_code, dec.route_idx, dec.pool_idx, sent_n, ec, now_ns,
    );
}

fn handle_h3_req_head_event(
    w:         WorkerRuntime&,
    snap:      state::RuntimeSnapshot&,
    dec:       CoreDecision&,
    ep_slot:   i32,
    conn_slot: i32,
    ev:        const http3::H3EdgeEventView&,
    now_ns:    u64,
) -> bool {
    let conn .= w.h3_conns[conn_slot];
    if (ev.stream_id & rfc::QUIC_STREAM_TYPE_MASK) == rfc::QUIC_CLIENT_BIDI_TYPE {
        let next_gid = core::add_sat_u64(ev.stream_id, 4);
        if next_gid > conn.next_goaway_id { conn.next_goaway_id = next_gid; }
    }
    if conn.draining || conn.goaway_sent || snap.is_draining {
        let ec: const u8[:] = if snap.is_draining { "draining" } else { "goaway" };
        send_and_log_h3_local_status(
            w, snap, ep_slot, conn_slot, ev.stream_id, "", "",
            rfc::STATUS_SERVICE_UNAVAILABLE, "Service Unavailable", false, -1, -1, ec, now_ns,
        );
        return true;
    }
    guard conn.listener_idx >= 0 && conn.listener_idx < snap.listeners.len else {
        send_and_log_h3_local_status(
            w, snap, ep_slot, conn_slot, ev.stream_id, "", "",
            rfc::STATUS_SERVICE_UNAVAILABLE, "Service Unavailable", false, -1, -1,
            "listener_removed", now_ns,
        );
        return true;
    }

    var req_head = ProxyRequestHead { .. };
    var req_arena = http::OverflowArena { .. };
    defer {
        reset_proxy_request_head(req_head);
        http::reset_overflow_arena(req_arena);
    };
    guard extract_h2_request_meta(
        ev.headers, conn.peer_ip[..], ev.end_stream, req_head, req_arena,
    ) else {
        send_and_log_h3_local_status(
            w, snap, ep_slot, conn_slot, ev.stream_id, "", "",
            rfc::STATUS_BAD_REQUEST, "Bad Request", false, -1, -1, "bad_request", now_ns,
        );
        return true;
    }
    let is_head = req_head.method[..] == "HEAD";

    let lcfg .= snap.listeners[conn.listener_idx];
    let _ = evaluate_request_core_spill(
        snap, w.limiters, lcfg, req_head, req_arena, now_ns, dec,
    );
    if dec.action != CoreAction.ForwardUpstream {
        send_and_log_h3_local_decision(
            w, snap, ep_slot, conn_slot, ev.stream_id, dec, req_head, is_head, now_ns,
        );
        return true;
    }

    let dec_r = dec.route_idx;
    let dec_p = dec.pool_idx;
    let _, ok_s = init_h3_stream_from_decision(
        w, snap, dec, ep_slot, conn_slot, ev.stream_id, req_head, ev.end_stream, now_ns,
    );
    if !ok_s {
        send_and_log_h3_local_status(
            w, snap, ep_slot, conn_slot, ev.stream_id, req_head.method[..], req_head.uri[..],
            rfc::STATUS_SERVICE_UNAVAILABLE, "Service Unavailable", is_head, dec_r, dec_p,
            "stream_limit", now_ns,
        );
    }
    return true;
}

fn reject_h3_req_stream(
    w:         WorkerRuntime&,
    snap:      state::RuntimeSnapshot&,
    ep_slot:   i32,
    conn_slot: i32,
    s_idx:     i32,
    stream_id: u64,
    status:    i32,
    phrase:    const u8[:],
    now_ns:    u64,
) {
    let s .= w.h3_streams[s_idx];
    let resp_sent = s.resp_head_sent;
    var sent_n: i64 = 0;
    if !resp_sent {
        sent_n = send_h3_local_status(w, snap, ep_slot, conn_slot, stream_id, status, phrase, false);
    }
    let log_sc = if resp_sent { s.last_resp_status } else { status };
    let extra_b: u64         = if !resp_sent && sent_n > 0 { sent_n as u64 } else { 0 };
    let ec:      const u8[:] = if status == 413 { "body_too_large" } else { "bad_request" };
    emit_h3_stream_access_log(w, snap, s, log_sc, extra_b, ec, now_ns);
    http3::h3_edge_reset_stream(w.h3_conns[conn_slot].h3_sess, stream_id);
    close_h3_stream_slot(w, snap, s_idx, UpstreamEndMode.AbortFailure, now_ns);
}

fn queue_h3_req_data_slice(
    w:         WorkerRuntime&,
    snap:      state::RuntimeSnapshot&,
    ep_slot:   i32,
    conn_slot: i32,
    s_idx:     i32,
    stream_id: u64,
    data:      const u8[:],
    now_ns:    u64,
) -> bool {
    guard data.len > 0 else { return true; }
    let stream .= w.h3_streams[s_idx];
    let next_bytes = core::add_sat_i64(stream.req_body_bytes, data.len);
    if stream.max_body_bytes > 0 && next_bytes > stream.max_body_bytes {
        reject_h3_req_stream(
            w, snap, ep_slot, conn_slot, s_idx, stream_id, 413, "Payload Too Large", now_ns,
        );
        return false;
    }
    if stream.req_body_mode == proxy::StreamBodyMode.FixedLength &&
       next_bytes > stream.req_content_length {
        reject_h3_req_stream(
            w, snap, ep_slot, conn_slot, s_idx, stream_id,
            rfc::STATUS_BAD_REQUEST, "Bad Request", now_ns,
        );
        return false;
    }
    guard h2_slab_append(
        w, stream.req_body_head_slab, stream.req_body_tail_slab,
        stream.req_body_bytes_queued, data,
    ) else {
        close_h3_stream_slot(w, snap, s_idx, UpstreamEndMode.AbortFailure, now_ns);
        return false;
    }
    stream.req_body_bytes = next_bytes;
    return true;
}

fn handle_h3_req_data_event(
    w:         WorkerRuntime&,
    snap:      state::RuntimeSnapshot&,
    ep_slot:   i32,
    conn_slot: i32,
    ev:        const http3::H3EdgeEventView&,
    now_ns:    u64,
) -> bool {
    let s_idx = find_h3_stream_slot(w, conn_slot, ev.stream_id);
    guard s_idx >= 0 else { return true; }
    guard queue_h3_req_data_slice(
        w, snap, ep_slot, conn_slot, s_idx, ev.stream_id, ev.data, now_ns,
    ) else {
        return true;
    }
    let stream .= w.h3_streams[s_idx];
    if ev.end_stream {
        if stream.req_body_mode == proxy::StreamBodyMode.FixedLength &&
           stream.req_body_bytes != stream.req_content_length {
            reject_h3_req_stream(
                w, snap, ep_slot, conn_slot, s_idx, ev.stream_id,
                rfc::STATUS_BAD_REQUEST, "Bad Request", now_ns,
            );
            return true;
        }
        stream.req_end_seen = true;
    }
    return true;
}

fn dispatch_h3_session_event(
    w:         WorkerRuntime&,
    snap:      state::RuntimeSnapshot&,
    dec:       CoreDecision&,
    ep_slot:   i32,
    conn_slot: i32,
    ev:        const http3::H3EdgeEventView&,
    now_ns:    u64,
) -> bool {
    return match ev.kind {
        None => true,
        RequestHead => handle_h3_req_head_event(w, snap, dec, ep_slot, conn_slot, ev, now_ns),
        RequestData => handle_h3_req_data_event(w, snap, ep_slot, conn_slot, ev, now_ns),
        RequestEnd => handle_h3_req_data_event(w, snap, ep_slot, conn_slot, ev, now_ns),
        StreamReset => {
            let s_idx = find_h3_stream_slot(w, conn_slot, ev.stream_id);
            if s_idx >= 0 {
                close_h3_stream_slot(w, snap, s_idx, UpstreamEndMode.CloseSocket, now_ns);
            }
            true
        },
        GoAway => {
            if conn_slot >= 0 && conn_slot < w.h3_conns.len && w.h3_conns[conn_slot].in_use {
                w.h3_conns[conn_slot].peer_goaway_seen = true;
            }
            true
        },
        ProtocolError => {
            close_h3_conn_and_streams(
                w, snap, ep_slot, conn_slot, false, ev.error_code, "h3_protocol_error", now_ns,
            );
            false
        },
    };
}

fn poll_and_dispatch_h3_events(
    w:         WorkerRuntime&,
    snap:      state::RuntimeSnapshot&,
    dec:       CoreDecision&,
    ep_slot:   i32,
    conn_slot: i32,
    now_ns:    u64,
) {
    var ev = http3::H3EdgeEventView { .. };
    var count: i64 = 0;
    while count < H3_MAX_EVENTS_PER_TICK {
        guard conn_slot >= 0 && conn_slot < w.h3_conns.len &&
            w.h3_conns[conn_slot].in_use && w.h3_conns[conn_slot].h3_opened else {
            return;
        }
        guard http3::h3_edge_poll_event_view(w.h3_conns[conn_slot].h3_sess, ev) else { break; }
        guard dispatch_h3_session_event(w, snap, dec, ep_slot, conn_slot, ev, now_ns) else {
            return;
        }
        count += 1;
    }
    if count == H3_MAX_EVENTS_PER_TICK {
        w.h3_listeners[ep_slot].needs_step = true;
    }
}

fn handle_quic_need_sni(
    w:       WorkerRuntime&,
    snap:    const state::RuntimeSnapshot&,
    ep_slot: i32,
    ev:      const quic::QuicServerEvent&,
) {
    let l .= w.h3_listeners[ep_slot];
    let creds, ok = resolve_h3_sni_creds(snap, l.listener_idx, ev.sni[..]);
    guard ok else {
        quic::quic_server_close_conn(
            l.ep, ev.conn_id, rfc::QUIC_CRYPTO_ERROR_BASE + H3_TLS_ALERT_UNRECOGNIZED, "unknown_sni",
        );
        return;
    }
    if !quic::quic_server_set_credentials_pem(l.ep, ev.conn_id, creds.cert_pem, creds.key_pem) {
        quic::quic_server_close_conn(
            l.ep, ev.conn_id, rfc::QUIC_CRYPTO_ERROR_BASE + H3_TLS_ALERT_UNRECOGNIZED, "bad_sni_creds",
        );
    }
}

fn open_h3_conn_on_handshake(
    w:       WorkerRuntime&,
    snap:    const state::RuntimeSnapshot&,
    ep_slot: i32,
    conn_id: u64,
    now_ns:  u64,
) {
    let l .= w.h3_listeners[ep_slot];
    let existing = find_h3_conn_slot(w, ep_slot, conn_id);
    if existing >= 0 { return; }

    let c_idx, ok_c = alloc_h3_conn_slot(w);
    guard ok_c else {
        quic::quic_server_close_conn(l.ep, conn_id, rfc::H3_ERR_EXCESSIVE_LOAD, "busy");
        return;
    }
    let conn .= w.h3_conns[c_idx];
    conn.ep_slot = ep_slot;
    conn.listener_idx = l.listener_idx;
    let _ = conn.listener_name.try_set(l.listener_name[..]);
    conn.conn_id = conn_id;
    let _ = conn.peer_ip.try_set(l.last_rx_peer_ip[..]);
    conn.h3_sess = http3::h3_edge_open();
    if conn.h3_sess.slot_idx < 0 {
        conn = H3ConnSlot { .. };
        if w.h3_active_conn_count > 0 { w.h3_active_conn_count -= 1; }
        w.free_h3_conns.push(c_idx);
        quic::quic_server_close_conn(l.ep, conn_id, rfc::H3_ERR_INTERNAL, "h3_open_fail");
        return;
    }
    conn.h3_opened = true;

    let h3_settings = fingerprint::H3Settings { .. };
    let h3_proto = http3::new_server_connection(h3_settings);
    var p_ctrl: u8[..128] = [];
    var p_qenc: u8[..16]  = [];
    var p_qdec: u8[..16]  = [];
    guard http3::encode_server_preambles(h3_proto, p_ctrl, p_qenc, p_qdec)
        && conn.ctrl_tx.try_set(p_ctrl[..])
        && conn.qenc_tx.try_set(p_qenc[..])
        && conn.qdec_tx.try_set(p_qdec[..]) else {
        http3::h3_edge_close(conn.h3_sess);
        conn = H3ConnSlot { .. };
        if w.h3_active_conn_count > 0 { w.h3_active_conn_count -= 1; }
        w.free_h3_conns.push(c_idx);
        quic::quic_server_close_conn(l.ep, conn_id, rfc::H3_ERR_INTERNAL, "h3_preamble_fail");
        return;
    }
    if snap.is_draining {
        trigger_h3_conn_goaway(w, ep_slot, c_idx);
        conn.drain_close_at_ns = core::add_sat_u64(now_ns, H3_DRAIN_GRACE_NS);
    } else {
        let _ = pump_h3_conn_uni_tx(l.ep, conn);
    }
}

fn handle_quic_stream_readable(
    w:       WorkerRuntime&,
    snap:    state::RuntimeSnapshot&,
    dec:     CoreDecision&,
    ep_slot: i32,
    ev:      const quic::QuicServerEvent&,
    now_ns:  u64,
) {
    let c_slot = find_h3_conn_slot(w, ep_slot, ev.conn_id);
    guard c_slot >= 0 && w.h3_conns[c_slot].in_use && w.h3_conns[c_slot].h3_opened else {
        return;
    }
    let l .= w.h3_listeners[ep_slot];
    let conn .= w.h3_conns[c_slot];
    w.h3_wire_scratch.clear();
    var fin = false;
    let nr = quic::quic_server_stream_read(
        l.ep, ev.conn_id, ev.stream_id, w.h3_wire_scratch, fin,
    );
    guard nr >= 0 else {
        w.h3_wire_scratch.clear();
        return;
    }
    if w.h3_wire_scratch.len == 0 && !fin { return; }

    let stype = ev.stream_id & rfc::QUIC_STREAM_TYPE_MASK;
    var ok_feed = true;
    if stype == rfc::QUIC_CLIENT_BIDI_TYPE {
        ok_feed = http3::h3_edge_feed_bidi_stream(
            conn.h3_sess, ev.stream_id, w.h3_wire_scratch[..], fin,
        );
    } else if stype == rfc::QUIC_CLIENT_UNI_TYPE {
        ok_feed = http3::h3_edge_feed_uni_stream(
            conn.h3_sess, ev.stream_id, w.h3_wire_scratch[..], fin,
        );
    }
    w.h3_wire_scratch.clear();
    guard ok_feed else {
        close_h3_conn_and_streams(
            w, snap, ep_slot, c_slot, false, rfc::H3_ERR_GENERAL_PROTOCOL, "h3_feed", now_ns,
        );
        return;
    }
    poll_and_dispatch_h3_events(w, snap, dec, ep_slot, c_slot, now_ns);
}

fn handle_quic_stream_reset(
    w:         WorkerRuntime&,
    snap:      state::RuntimeSnapshot&,
    ep_slot:   i32,
    conn_id:   u64,
    stream_id: u64,
    now_ns:    u64,
) {
    let c_slot = find_h3_conn_slot(w, ep_slot, conn_id);
    guard c_slot >= 0 && w.h3_conns[c_slot].in_use else { return; }
    if w.h3_conns[c_slot].h3_opened {
        http3::h3_edge_reset_stream(w.h3_conns[c_slot].h3_sess, stream_id);
    }
    let s_idx = find_h3_stream_slot(w, c_slot, stream_id);
    if s_idx >= 0 {
        close_h3_stream_slot(w, snap, s_idx, UpstreamEndMode.CloseSocket, now_ns);
    }
}

fn handle_quic_conn_closed(
    w:       WorkerRuntime&,
    snap:    state::RuntimeSnapshot&,
    ep_slot: i32,
    conn_id: u64,
    now_ns:  u64,
) {
    let c_slot = find_h3_conn_slot(w, ep_slot, conn_id);
    if c_slot >= 0 {
        close_h3_conn_and_streams(w, snap, ep_slot, c_slot, true, 0, "", now_ns);
    }
}

fn dispatch_one_quic_endpoint_event(
    w:       WorkerRuntime&,
    snap:    state::RuntimeSnapshot&,
    dec:     CoreDecision&,
    ep_slot: i32,
    ev:      const quic::QuicServerEvent&,
    now_ns:  u64,
) {
    match ev.kind {
        NeedSniCredentials => { handle_quic_need_sni(w, snap, ep_slot, ev); },
        HandshakeComplete => { open_h3_conn_on_handshake(w, snap, ep_slot, ev.conn_id, now_ns); },
        StreamReadable => { handle_quic_stream_readable(w, snap, dec, ep_slot, ev, now_ns); },
        StreamReset => {
            handle_quic_stream_reset(w, snap, ep_slot, ev.conn_id, ev.stream_id, now_ns);
        },
        ConnectionClosed => { handle_quic_conn_closed(w, snap, ep_slot, ev.conn_id, now_ns); },
        _ => {},
    }
}

fn dispatch_quic_endpoint_events(
    w:       WorkerRuntime&,
    snap:    state::RuntimeSnapshot&,
    dec:     CoreDecision&,
    ep_slot: i32,
    now_ns:  u64,
) {
    var ev = quic::QuicServerEvent { .. };
    var count: i64 = 0;
    while count < H3_MAX_EVENTS_PER_TICK &&
          quic::quic_server_poll_event(w.h3_listeners[ep_slot].ep, ev) {
        dispatch_one_quic_endpoint_event(w, snap, dec, ep_slot, ev, now_ns);
        count = core::add_sat_i64(count, 1);
    }
    if count == H3_MAX_EVENTS_PER_TICK {
        w.h3_listeners[ep_slot].needs_step = true;
    }
}

// ---- UDP Loop, Timer Clamping & Tick Stepper ----------------------------

fn clear_ep_stream_send_stalls(w: WorkerRuntime&, ep_slot: i32) -> bool {
    var woke = false;
    for &s in w.h3_streams {
        if s.in_use && s.ep_slot == ep_slot && s.h3_send_stalled {
            s.h3_send_stalled = false;
            woke = true;
        }
    }
    return woke;
}

fn pump_h3_listener_rx(
    w:       WorkerRuntime&,
    snap:    state::RuntimeSnapshot&,
    dec:     CoreDecision&,
    ep_slot: i32,
    now_ns:  u64,
) -> bool {
    let l .= w.h3_listeners[ep_slot];
    guard l.in_use && l.udp_fd >= 0 else { return false; }

    var peer_ip:  u8[64] = [0; 64];
    var peer_len: i32    = 0;
    var peer_pt:  u16    = 0;
    var rx_cnt:   i32    = 0;
    while rx_cnt < H3_RX_DGRAM_BUDGET {
        let nr = net::udp_recvfrom_dual(
            l.udp_fd, w.h3_udp_rx_buf[..], peer_ip[..], peer_len, peer_pt,
        );
        if nr <= 0 { break; }
        if peer_len > 0 && peer_len <= peer_ip.len {
            let _ = l.last_rx_peer_ip.try_set(peer_ip[..peer_len]);
            let _ = quic::quic_server_feed_datagram(
                l.ep, w.h3_udp_rx_buf[..nr], peer_ip[..peer_len], peer_pt, now_ns,
            );
            dispatch_quic_endpoint_events(w, snap, dec, ep_slot, now_ns);
        }
        rx_cnt += 1;
    }
    if rx_cnt == H3_RX_DGRAM_BUDGET { l.needs_step = true; }
    return rx_cnt > 0;
}

fn send_pending_h3_udp_pkt(l: H3ListenerSlot&) -> bool {
    guard l.tx_pending else { return true; }
    let sent = net::udp_sendto_dual(l.udp_fd, l.tx_pkt[..], l.tx_peer_ip[..], l.tx_peer_port);
    if sent == l.tx_pkt.len as i32 {
        l.tx_pending = false;
        l.tx_blocked = false;
        return true;
    }
    if sent == -2 {
        l.tx_blocked = true;
        return false;
    }
    l.tx_pending = false;
    l.tx_blocked = false;
    return true;
}

fn pump_h3_listener_tx(w: WorkerRuntime&, ep_slot: i32, now_ns: u64) -> bool {
    let l .= w.h3_listeners[ep_slot];
    guard l.in_use && l.udp_fd >= 0 else { return false; }
    guard send_pending_h3_udp_pkt(l) else { return false; }

    var sent_cnt: i32 = 0;
    while sent_cnt < H3_TX_DGRAM_BUDGET {
        guard quic::quic_server_poll_transmit(
            l.ep, now_ns, l.tx_pkt, l.tx_peer_ip, l.tx_peer_port,
        ) else {
            break;
        }
        l.tx_pending = true;
        guard send_pending_h3_udp_pkt(l) else { break; }
        sent_cnt += 1;
    }
    if sent_cnt > 0 && clear_ep_stream_send_stalls(w, ep_slot) {
        l.needs_step = true;
    }
    if sent_cnt == H3_TX_DGRAM_BUDGET { l.needs_step = true; }
    return sent_cnt > 0;
}

fn step_h3_conn_drain_and_uni(
    w:         WorkerRuntime&,
    snap:      state::RuntimeSnapshot&,
    ep_slot:   i32,
    conn_slot: i32,
    now_ns:    u64,
) {
    let conn .= w.h3_conns[conn_slot];
    guard conn.in_use && conn.ep_slot == ep_slot else { return; }
    if snap.is_draining && !conn.goaway_sent {
        trigger_h3_conn_goaway(w, ep_slot, conn_slot);
    }
    let _ = pump_h3_conn_uni_tx(w.h3_listeners[ep_slot].ep, conn);
    if conn.draining && conn.active_streams == 0 {
        if conn.drain_close_at_ns == 0 {
            conn.drain_close_at_ns = core::add_sat_u64(now_ns, H3_DRAIN_GRACE_NS);
        } else if now_ns >= conn.drain_close_at_ns {
            close_h3_conn_and_streams(
                w, snap, ep_slot, conn_slot, false, rfc::H3_ERR_NO_ERROR, "drain", now_ns,
            );
        }
    }
}

fn step_one_h3_listener_stream(
    w:       WorkerRuntime&,
    snap:    state::RuntimeSnapshot&,
    dec:     CoreDecision&,
    ep_slot: i32,
    si:      i32,
    now_ns:  u64,
) {
    step_h3_stream_slot(w, snap, dec, si, now_ns);
    let s .= w.h3_streams[si];
    guard s.in_use && s.ep_slot == ep_slot else { return; }
    if (s.tx_slab_bytes > 0 || s.resp_fin_pending) &&
       pump_h3_stream_tx_to_quic(w, si) == H3TxFlushState.Closed {
        abort_h3_stream_post_head(w, snap, si, now_ns);
        return;
    }
    if s.in_use && s.ep_slot == ep_slot && s.upstream_fd >= 0 {
        h3_sync_stream_upstream_poll(w, si);
    }
}

fn step_h3_listener_streams(
    w:       WorkerRuntime&,
    snap:    state::RuntimeSnapshot&,
    dec:     CoreDecision&,
    ep_slot: i32,
    now_ns:  u64,
) -> i64 {
    var work: i64 = 0;
    for si in w.h3_streams.len {
        let s .= w.h3_streams[si];
        guard s.in_use && s.ep_slot == ep_slot else { continue; }
        step_one_h3_listener_stream(w, snap, dec, ep_slot, si as i32, now_ns);
        work = core::add_sat_i64(work, 1);
    }
    return work;
}

fn step_h3_listener_conns(
    w:       WorkerRuntime&,
    snap:    state::RuntimeSnapshot&,
    ep_slot: i32,
    now_ns:  u64,
) {
    for ci in w.h3_conns.len {
        if w.h3_conns[ci].in_use && w.h3_conns[ci].ep_slot == ep_slot {
            step_h3_conn_drain_and_uni(w, snap, ep_slot, ci as i32, now_ns);
        }
    }
}

fn step_h3_listener(
    w:       WorkerRuntime&,
    snap:    state::RuntimeSnapshot&,
    dec:     CoreDecision&,
    ep_slot: i32,
    now_ns:  u64,
) -> i64 {
    let l .= w.h3_listeners[ep_slot];
    guard l.in_use else { return 0; }
    l.needs_step = false;
    var work: i64 = 0;

    if pump_h3_listener_rx(w, snap, dec, ep_slot, now_ns) {
        work = core::add_sat_i64(work, 1);
    }
    let q_dl = quic::quic_server_next_timeout_ns(l.ep);
    if q_dl > 0 && now_ns >= q_dl {
        quic::quic_server_on_timeout(l.ep, now_ns);
        dispatch_quic_endpoint_events(w, snap, dec, ep_slot, now_ns);
        work = core::add_sat_i64(work, 1);
    }
    work = core::add_sat_i64(work, step_h3_listener_streams(w, snap, dec, ep_slot, now_ns));
    step_h3_listener_conns(w, snap, ep_slot, now_ns);
    if pump_h3_listener_tx(w, ep_slot, now_ns) {
        work = core::add_sat_i64(work, 1);
    }
    l.udp_poll_ready = 0;
    h3_sync_listener_poll(w, ep_slot);
    return work;
}

fn h3_step_listeners(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    CoreDecision&,
    now_ns: u64,
) -> i64 {
    var stepped: i64 = 0;
    for ei in w.h3_listeners.len {
        if w.h3_listeners[ei].in_use {
            stepped = core::add_sat_i64(
                stepped, step_h3_listener(w, snap, dec, ei as i32, now_ns),
            );
        }
    }
    return stepped;
}

inline fn h3_stream_has_tx_headroom(s: const H3StreamSlot&) -> bool {
    if s.upstream_tx.len >= s.upstream_tx.cap { return false; }
    if s.has_upstream_tls && s.upstream_tls_tx.len >= s.upstream_tls_tx.cap { return false; }
    return true;
}

inline fn h3_stream_tx_pressured(s: const H3StreamSlot&) -> bool {
    return s.h3_send_stalled || s.tx_slab_bytes >= H3_STREAM_MAX_TX_SLAB_BYTES;
}

fn h3_stream_resp_head_work(s: const H3StreamSlot&) -> bool {
    guard !s.resp_head_parsed else { return false; }
    guard !h3_stream_tx_pressured(s) else { return false; }
    if core::fast_find_crlfcrlf(s.upstream_rx[..]) >= 0 { return true; }
    if s.upstream_rx.len >= H3_MAX_UPSTREAM_HEADER_BYTES { return true; }
    return h3_stream_upstream_plaintext_drained(s);
}

fn h3_stream_dial_or_tls_work(s: const H3StreamSlot&) -> bool {
    if s.stage == H2StreamStage.ConnectUpstream {
        return s.upstream_fd < 0 || s.upstream_writable;
    }
    if s.stage == H2StreamStage.UpstreamTlsHandshake {
        if s.upstream_eof && !s.upstream_tls_more_in { return true; }
        if s.upstream_tls_more_in && s.upstream_rx.len < s.upstream_rx.cap { return true; }
        if s.has_upstream_tls && s.upstream_tls_tx.len < s.upstream_tls_tx.cap &&
           tls::tls_endpoint_pending_wire(s.upstream_tls) > 0 {
            return true;
        }
        return false;
    }
    if s.stage == H2StreamStage.SendUpstreamHead {
        return core::sub_sat_i64(s.up_head_bytes, s.up_head_sent_off) > 0 &&
            h3_stream_has_tx_headroom(s);
    }
    return false;
}

fn h3_stream_req_body_work(s: const H3StreamSlot&) -> bool {
    let c2u_free = ring_free_space(s.relay.c2u);
    let min_body_free = if s.req_body_mode == proxy::StreamBodyMode.Chunked {
        H2_CHUNK_PREFIX_RESERVE
    } else {
        0
    };
    if s.req_body_bytes_queued > 0 && c2u_free > min_body_free { return true; }
    if proxy::incoming_slice(s.relay.c2u).len > 0 && h3_stream_has_tx_headroom(s) { return true; }
    guard s.req_end_seen && !s.req_end_flushed && s.req_body_bytes_queued == 0 else {
        return false;
    }
    return s.req_body_mode != proxy::StreamBodyMode.Chunked || c2u_free >= H2_CHUNK_EOF_LEN;
}

fn h3_stream_resp_body_work(s: const H3StreamSlot&, pressured: bool) -> bool {
    guard s.resp_head_sent && !s.resp_fin_sent else { return false; }
    if !s.relay.resp_done && s.upstream_rx.len > 0 && !s.resp_chunk_stalled &&
       ring_free_space(s.relay.u2c) > 0 {
        return true;
    }
    if !s.relay.resp_done && h3_stream_upstream_plaintext_drained(s) { return true; }
    return !pressured && (proxy::incoming_slice(s.relay.u2c).len > 0 || s.relay.resp_done);
}

fn h3_stream_has_relay_body_work(s: const H3StreamSlot&) -> bool {
    guard s.stage == H2StreamStage.RelayBody else { return false; }
    if h3_stream_req_body_work(s) { return true; }
    let pressured = h3_stream_tx_pressured(s);
    if !pressured && s.has_upstream_tls && s.upstream_tls_more_in &&
       s.upstream_rx.len < s.upstream_rx.cap {
        return true;
    }
    if h3_stream_resp_head_work(s) { return true; }
    return h3_stream_resp_body_work(s, pressured);
}

fn h3_stream_has_pending_local_work(s: const H3StreamSlot&) -> bool {
    guard s.in_use else { return false; }
    if s.upstream_err || s.upstream_hup { return true; }
    return h3_stream_dial_or_tls_work(s) || h3_stream_has_relay_body_work(s);
}

fn min_h3_listener_deadline_ms(
    w:      const WorkerRuntime&,
    now_ns: u64,
    min_ms: i64&,
) -> bool {
    for &l in w.h3_listeners {
        guard l.in_use else { continue; }
        let udp_tx_blocked = l.tx_pending && l.tx_blocked;
        if l.needs_step || (l.tx_pending && !l.tx_blocked) {
            min_ms = 0;
            return false;
        }
        if !udp_tx_blocked {
            let q_dl = quic::quic_server_next_timeout_ns(l.ep);
            if !clamp_deadline_poll_ms(q_dl, now_ns, min_ms) { return false; }
        }
    }
    return true;
}

fn min_h3_conn_deadline_ms(
    w:      const WorkerRuntime&,
    now_ns: u64,
    min_ms: i64&,
) -> bool {
    for &c in w.h3_conns {
        guard c.in_use else { continue; }
        if !clamp_deadline_poll_ms(c.drain_close_at_ns, now_ns, min_ms) { return false; }
    }
    return true;
}

fn min_h3_stream_deadline_ms(
    w:      const WorkerRuntime&,
    now_ns: u64,
    min_ms: i64&,
) -> bool {
    for &s in w.h3_streams {
        guard s.in_use else { continue; }
        if h3_stream_has_pending_local_work(s) {
            min_ms = 0;
            return false;
        }
        if !clamp_deadline_poll_ms(s.deadline_ns, now_ns, min_ms) { return false; }
    }
    return true;
}

fn calc_h3_effective_poll_timeout_ms(
    w:      const WorkerRuntime&,
    now_ns: u64,
    min_ms: i64&,
) -> bool {
    guard min_h3_listener_deadline_ms(w, now_ns, min_ms) else { return false; }
    guard min_h3_conn_deadline_ms(w, now_ns, min_ms) else { return false; }
    return min_h3_stream_deadline_ms(w, now_ns, min_ms);
}
