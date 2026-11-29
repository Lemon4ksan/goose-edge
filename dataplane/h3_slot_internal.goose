// SPDX-License-Identifier: Apache-2.0

// Internal HTTP/3 constants, poller helpers, slot lifecycle, target accounting, and access logs.
namespace dataplane_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import config.config;
import state.state;
import .types;
import .proxy_core;
import .runtime_types;
import .runtime_internal;
import .h2_slab_internal;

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

fn h3_sync_listener_poll(w: dataplane::WorkerRuntime&, ep_slot: i32) {
    guard ep_slot >= 0 && ep_slot < w.h3_listeners.len else { return; }
    let l .= w.h3_listeners[ep_slot];
    guard l.in_use && l.udp_fd >= 0 else { return; }
    let want = if l.tx_pending && l.tx_blocked {
        core::PollInterest.ReadWrite
    } else {
        core::PollInterest.Read
    };
    let tag = ((ep_slot as u64) << 3) | dataplane::POLL_TAG_H3;
    let _ = dataplane_internal::sync_one_poll_fd(
        w.poller, l.udp_fd, tag, want, l.udp_poll_registered, l.udp_poll_interest,
    );
}

fn h3_stream_wants_upstream_read(stream: const dataplane::H3StreamSlot&) -> bool {
    guard stream.stage == dataplane::H2StreamStage.RelayBody && !stream.upstream_eof else { return false; }
    let paused = stream.h3_send_stalled || stream.tx_slab_bytes >= H3_STREAM_MAX_TX_SLAB_BYTES;
    let tls_room = !stream.has_upstream_tls ||
        stream.upstream_tls_rx.len < stream.upstream_tls_rx.cap;
    return !paused && stream.upstream_rx.len < stream.upstream_rx.cap && tls_room;
}

fn h3_stream_wants_upstream_write(stream: const dataplane::H3StreamSlot&) -> bool {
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

fn h3_handshake_poll_interest(stream: const dataplane::H3StreamSlot&) -> core::PollInterest {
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

fn h3_relay_poll_interest(stream: const dataplane::H3StreamSlot&) -> core::PollInterest {
    let want_rd = h3_stream_wants_upstream_read(stream);
    let want_wr = h3_stream_wants_upstream_write(stream);
    if want_rd && want_wr { return core::PollInterest.ReadWrite; }
    if want_wr { return core::PollInterest.Write; }
    if want_rd { return core::PollInterest.Read; }
    return core::PollInterest.None;
}

fn h3_desired_stream_upstream_interest(stream: const dataplane::H3StreamSlot&) -> core::PollInterest {
    guard stream.in_use && stream.upstream_fd >= 0 else { return core::PollInterest.None; }
    return match stream.stage {
        ConnectUpstream => core::PollInterest.ReadWrite,
        UpstreamTlsHandshake => h3_handshake_poll_interest(stream),
        SendUpstreamHead => h3_relay_poll_interest(stream),
        RelayBody => h3_relay_poll_interest(stream),
        _ => core::PollInterest.None,
    };
}

fn h3_sync_stream_upstream_poll(w: dataplane::WorkerRuntime&, stream_idx: i32) {
    guard stream_idx >= 0 && stream_idx < w.h3_streams.len else { return; }
    let s .= w.h3_streams[stream_idx];
    let want = h3_desired_stream_upstream_interest(s);
    let tag = ((stream_idx as u64) << 3) | dataplane::POLL_TAG_H3_UPSTREAM_SUB | dataplane::POLL_TAG_H3;
    let _ = dataplane_internal::sync_one_poll_fd(
        w.poller, s.upstream_fd, tag, want, s.upstream_poll_registered, s.upstream_poll_interest,
    );
}

fn h3_dispatch_poller_event(w: dataplane::WorkerRuntime&, ev: const core::PollReadyEvent&) {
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

fn reset_h3_stream_slot(w: dataplane::WorkerRuntime&, stream: dataplane::H3StreamSlot&) {
    free_h2_slab_chain(w, stream.up_head_head_slab, stream.up_head_tail_slab, stream.up_head_bytes);
    free_h2_slab_chain(w, stream.req_body_head_slab, stream.req_body_tail_slab, stream.req_body_bytes_queued);
    free_h2_slab_chain(w, stream.tx_head_slab, stream.tx_tail_slab, stream.tx_slab_bytes);
    core::secure_zeroize_slice(stream.upstream_rx[..]);
    core::secure_zeroize_slice(stream.upstream_tx[..]);
    core::secure_zeroize_slice(stream.upstream_tls_rx[..]);
    core::secure_zeroize_slice(stream.upstream_tls_tx[..]);
    stream = dataplane::H3StreamSlot { .. };
}

fn alloc_h3_stream_slot(w: dataplane::WorkerRuntime&) -> i32, bool {
    if w.free_h3_streams.len > 0 {
        let last = w.free_h3_streams.len - 1;
        let idx = w.free_h3_streams[last];
        w.free_h3_streams.resize(last);
        let si = idx as i64;
        guard si >= 0 && si < w.h3_streams.len else { return -1, false; }
        let s .= w.h3_streams[si];
        reset_h3_stream_slot(w, s);
        s.in_use = true;
        return idx, true;
    }
    let idx = w.h3_streams.len as i32;
    w.h3_streams.push(dataplane::H3StreamSlot { in_use: true, .. });
    return idx, true;
}

fn find_h3_stream_slot(w: const dataplane::WorkerRuntime&, h3_conn_slot: i32, stream_id: u64) -> i32 {
    for &s, i in w.h3_streams {
        if s.in_use && s.h3_conn_slot == h3_conn_slot && s.stream_id == stream_id {
            return i as i32;
        }
    }
    return -1;
}

fn alloc_h3_conn_slot(w: dataplane::WorkerRuntime&) -> i32, bool {
    if w.free_h3_conns.len > 0 {
        let last = w.free_h3_conns.len - 1;
        let idx = w.free_h3_conns[last];
        w.free_h3_conns.resize(last);
        let ci: i64 = idx;
        guard ci >= 0 && ci < w.h3_conns.len else { return -1, false; }
        w.h3_conns[ci] = dataplane::H3ConnSlot { in_use: true, .. };
        w.h3_active_conn_count = core::add_sat_i64(w.h3_active_conn_count, 1) as i32;
        return idx, true;
    }
    let idx = w.h3_conns.len as i32;
    w.h3_conns.push(dataplane::H3ConnSlot { in_use: true, .. });
    w.h3_active_conn_count = core::add_sat_i64(w.h3_active_conn_count, 1) as i32;
    return idx, true;
}

fn find_h3_conn_slot(w: const dataplane::WorkerRuntime&, ep_slot: i32, conn_id: u64) -> i32 {
    for &c, i in w.h3_conns {
        if c.in_use && c.ep_slot == ep_slot && c.conn_id == conn_id {
            return i as i32;
        }
    }
    return -1;
}

fn h3_stream_resolve_timeout(
    snap:   const state::RuntimeSnapshot&,
    stream: const dataplane::H3StreamSlot&,
    kind:   dataplane::PoolTimeoutKind,
) -> u64 {
    return dataplane_internal::resolve_pool_timeout_ms_by_idx(snap, stream.pool_idx, stream.indices_orphaned, kind);
}

fn add_h3_target_active(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    pool_idx:   i32,
    target_idx: i32,
    delta:      i32,
) {
    let pi: i64 = pool_idx;
    let ti: i64 = target_idx;
    guard pi >= 0 && pi < dataplane::TARGET_INDEX_CAP &&
        ti >= 0 && ti < dataplane::TARGET_INDEX_CAP else {
        return;
    }
    let cur = w.target_active_conns[pi][ti];
    let next_v = max(0, (cur as i64) + delta) as i32;
    w.target_active_conns[pi][ti] = next_v;
    let live_cur = dataplane::worker_live_target_conns(w, pool_idx, target_idx);
    dataplane_internal::sync_pool_target_active_count(snap, pool_idx, target_idx, live_cur);
}

fn release_h3_stream_target_active(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    stream: dataplane::H3StreamSlot&,
) {
    guard stream.counted_target_active else { return; }
    stream.counted_target_active = false;
    add_h3_target_active(w, snap, stream.pool_idx, stream.target_idx, -1);
    let pi: i64 = stream.pool_idx;
    let ti: i64 = stream.target_idx;
    if !stream.indices_orphaned && pi >= 0 && pi < snap.pools.len &&
       ti >= 0 && ti < snap.pools[pi].cluster.targets.len {
        proxy::release_upstream_connection(snap.pools[pi].cluster, stream.target_idx);
    }
}

fn release_or_park_h3_stream_fd(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    stream: dataplane::H3StreamSlot&,
    mode:   dataplane::UpstreamEndMode,
    now_ns: u64,
) {
    if stream.upstream_pool_conn_id >= 0 {
        if mode == dataplane::UpstreamEndMode.ReleaseToPool {
            let _ = net::release_connection(
                w.upstream_pool, stream.upstream_pool_conn_id, now_ns as i64,
            );
        } else {
            let _ = net::close_pooled_connection(w.upstream_pool, stream.upstream_pool_conn_id);
        }
        stream.upstream_pool_conn_id = -1;
        return;
    }
    let pi = stream.pool_idx as i64;
    let ti = stream.target_idx as i64;
    guard mode == dataplane::UpstreamEndMode.ReleaseToPool
        && !stream.indices_orphaned
        && !stream.upstream_use_tls
        && !stream.has_upstream_tls
        && pi >= 0
        && pi < snap.pools.len else {
        net::tcp_close(stream.upstream_fd);
        return;
    }
    let cl .= snap.pools[pi].cluster;
    guard ti >= 0 && ti < cl.targets.len else {
        net::tcp_close(stream.upstream_fd);
        return;
    }
    let key = proxy_internal::build_upstream_pool_key(cl.targets[ti]);
    let _ = net::reclaim_idle_origin_groups(w.upstream_pool);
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
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    stream: dataplane::H3StreamSlot&,
    mode:   dataplane::UpstreamEndMode,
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
    w:           dataplane::WorkerRuntime&,
    snap:        const state::RuntimeSnapshot&,
    stream:      dataplane::H3StreamSlot&,
    status_code: i32,
    extra_bytes: u64,
    err_code:    const u8[:],
    now_ns:      u64,
) {
    guard !stream.access_logged else { return; }
    stream.access_logged = true;
    let ci: i64 = stream.h3_conn_slot;
    let total_bytes = core::add_sat_u64(stream.bytes_sent, extra_bytes);
    if ci >= 0 && ci < w.h3_conns.len && w.h3_conns[ci].in_use {
        let c .= w.h3_conns[ci];
        let l_name = dataplane_internal::resolve_listener_name(
            snap, stream.listener_idx, c.listener_name[..],
        );
        dataplane_internal::emit_access_log(
            w, snap, state::AccessLogProto.Http3, l_name, c.peer_ip[..],
            stream.req_method[..], stream.req_path[..], status_code,
            stream.route_name[..], stream.pool_name[..], stream.target_id[..],
            total_bytes, stream.req_start_ns, now_ns, err_code,
        );
        return;
    }
    let l_name = dataplane_internal::resolve_listener_name(snap, stream.listener_idx, "");
    dataplane_internal::emit_access_log(
        w, snap, state::AccessLogProto.Http3, l_name, "",
        stream.req_method[..], stream.req_path[..], status_code,
        stream.route_name[..], stream.pool_name[..], stream.target_id[..],
        total_bytes, stream.req_start_ns, now_ns, err_code,
    );
}

fn emit_h3_head_access_log(
    w:           dataplane::WorkerRuntime&,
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
    let ci:      i64 = conn_slot;
    let bytes_u: u64 = if sent_n > 0 { sent_n as u64 } else { 0 };
    let r_name = dataplane_internal::resolve_snapshot_route_name(snap, route_idx);
    let p_name = dataplane_internal::resolve_snapshot_pool_name(snap, pool_idx);
    if ci >= 0 && ci < w.h3_conns.len && w.h3_conns[ci].in_use {
        let c .= w.h3_conns[ci];
        let l_name = dataplane_internal::resolve_listener_name(
            snap, c.listener_idx, c.listener_name[..],
        );
        dataplane_internal::emit_access_log(
            w, snap, state::AccessLogProto.Http3, l_name, c.peer_ip[..],
            method, raw_uri, status_code, r_name, p_name, "", bytes_u, now_ns, now_ns, err_code,
        );
        return;
    }
    let l_name = dataplane_internal::resolve_listener_name(snap, -1, "");
    dataplane_internal::emit_access_log(
        w, snap, state::AccessLogProto.Http3, l_name, "",
        method, raw_uri, status_code, r_name, p_name, "", bytes_u, now_ns, now_ns, err_code,
    );
}

fn close_h3_stream_slot(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    stream_idx: i32,
    mode:       dataplane::UpstreamEndMode,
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
    w:         dataplane::WorkerRuntime&,
    snap:      state::RuntimeSnapshot&,
    conn_slot: i32,
    now_ns:    u64,
) {
    for i in w.h3_streams.len {
        guard i < w.h3_streams.len else { break; }
        let s .= w.h3_streams[i];
        if s.in_use && s.h3_conn_slot == conn_slot {
            if s.ep_slot >= 0 && s.ep_slot < w.h3_listeners.len &&
               conn_slot >= 0 && conn_slot < w.h3_conns.len && w.h3_conns[conn_slot].h3_opened {
                http3::h3_edge_reset_stream(w.h3_conns[conn_slot].h3_sess, s.stream_id);
            }
            close_h3_stream_slot(w, snap, i as i32, dataplane::UpstreamEndMode.CloseSocket, now_ns);
        }
    }
}

fn close_h3_conn_and_streams(
    w:               dataplane::WorkerRuntime&,
    snap:            state::RuntimeSnapshot&,
    ep_slot:         i32,
    conn_slot:       i32,
    skip_quic_close: bool,
    app_err:         u64,
    reason:          const u8[:],
    now_ns:          u64,
) {
    let ci: i64 = conn_slot;
    let ei: i64 = ep_slot;
    guard ci >= 0 && ci < w.h3_conns.len else { return; }
    let conn .= w.h3_conns[ci];
    guard conn.in_use else { return; }
    let cid = conn.conn_id;
    close_all_h3_streams_for_conn(w, snap, conn_slot, now_ns);
    if conn.h3_opened {
        http3::h3_edge_close(conn.h3_sess);
        conn.h3_opened = false;
    }
    if !skip_quic_close && ei >= 0 && ei < w.h3_listeners.len && w.h3_listeners[ei].in_use {
        let l .= w.h3_listeners[ei];
        quic::quic_server_close_conn(l.ep, cid, app_err, reason);
        l.needs_step = true;
    }
    conn = dataplane::H3ConnSlot { .. };
    if w.h3_active_conn_count > 0 { w.h3_active_conn_count -= 1; }
    w.free_h3_conns.push(conn_slot);
}

fn close_h3_listener_slot(
    w:            dataplane::WorkerRuntime&,
    snap:         state::RuntimeSnapshot&,
    ep_slot:      i32,
    close_err:    u64,
    close_reason: const u8[:],
) {
    guard ep_slot >= 0 && ep_slot < w.h3_listeners.len else { return; }
    let l .= w.h3_listeners[ep_slot];
    guard l.in_use else { return; }
    for ci in w.h3_conns.len {
        guard ci < w.h3_conns.len else { break; }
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
    l = dataplane::H3ListenerSlot { .. };
}

fn h3_close_all_listeners(w: dataplane::WorkerRuntime&, empty_snap: state::RuntimeSnapshot&) {
    for ei in w.h3_listeners.len {
        guard ei < w.h3_listeners.len else { break; }
        if w.h3_listeners[ei].in_use {
            close_h3_listener_slot(w, empty_snap, ei as i32, rfc::H3_ERR_NO_ERROR, "shutdown");
        }
    }
    for si in w.h3_streams.len {
        guard si < w.h3_streams.len else { break; }
        if w.h3_streams[si].in_use {
            close_h3_stream_slot(w, empty_snap, si as i32, dataplane::UpstreamEndMode.CloseSocket, 0);
        }
        guard si < w.h3_streams.len else { break; }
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

fn h3_reconcile_listeners_on_snapshot(w: dataplane::WorkerRuntime&, snap: state::RuntimeSnapshot&) {
    for ei in w.h3_listeners.len {
        guard ei < w.h3_listeners.len else { break; }
        let l .= w.h3_listeners[ei];
        guard l.in_use else { continue; }
        let new_li = dataplane_internal::find_snapshot_listener_idx(snap, l.listener_name[..]);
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
    w:    dataplane::WorkerRuntime&,
    snap: const state::RuntimeSnapshot&,
    hs:   dataplane::H3StreamSlot&,
) {
    let hci = hs.h3_conn_slot as i64;
    if hci >= 0 && hci < w.h3_conns.len && w.h3_conns[hci].in_use {
        hs.listener_idx = w.h3_conns[hci].listener_idx;
    } else {
        hs.listener_idx = -1;
    }
    guard hs.pool_name.len > 0 else { return; }

    let p_idx = state::find_snapshot_pool_index(snap, hs.pool_name[..]);
    let t_idx = if p_idx >= 0 && p_idx < snap.pools.len {
        dataplane_internal::find_snapshot_pool_target_idx(snap.pools[p_idx], hs.target_id[..])
    } else {
        -1
    };
    let r_idx = if hs.route_name.len > 0 {
        dataplane_internal::find_snapshot_route_idx(snap, hs.route_name[..])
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
    if hs.counted_target_active && p_idx < dataplane::TARGET_INDEX_CAP &&
       t_idx < dataplane::TARGET_INDEX_CAP {
        w.target_active_conns[p_idx][t_idx] =
            core::add_sat_i64(w.target_active_conns[p_idx][t_idx], 1) as i32;
    }
}

fn h3_remap_streams_on_snapshot(w: dataplane::WorkerRuntime&, snap: const state::RuntimeSnapshot&) {
    for &hs in w.h3_streams {
        guard hs.in_use else { continue; }
        remap_one_h3_stream(w, snap, hs);
    }
}

inline fn h3_stream_has_tx_headroom(s: const dataplane::H3StreamSlot&) -> bool {
    if s.upstream_tx.len >= s.upstream_tx.cap { return false; }
    if s.has_upstream_tls && s.upstream_tls_tx.len >= s.upstream_tls_tx.cap { return false; }
    return true;
}

inline fn h3_stream_tx_pressured(s: const dataplane::H3StreamSlot&) -> bool {
    return s.h3_send_stalled || s.tx_slab_bytes >= H3_STREAM_MAX_TX_SLAB_BYTES;
}
