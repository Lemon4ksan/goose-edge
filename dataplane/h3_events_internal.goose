// SPDX-License-Identifier: Apache-2.0

// Internal QUIC endpoint and HTTP/3 session event dispatchers.
namespace dataplane_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import state.state;
import .types;
import .proxy_core_internal;
import .runtime_types;
import .runtime_internal;
import .h2_slab_internal;
import .stream_shared_internal;
import .h3_slot_internal;
import .h3_wire_internal;

namespace core = wing_core;
namespace http = wing_http;
namespace http3 = wing_http3;
namespace proxy = wing_proxy;
namespace quic = wing_quic;
namespace rfc = wing_rfc;

// ---- QUIC Event & HTTP/3 Session Event Dispatchers -----------------------

abortfree fn init_h3_stream_from_decision(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    ep_slot:    i32,
    conn_slot:  i32,
    stream_id:  u64,
    req_head:   const dataplane::ProxyRequestHead&,
    end_stream: bool,
    now_ns:     u64,
) -> i32, bool {
    let ci = conn_slot as i64;
    guard ci >= 0 && ci < w.h3_conns.len else { return -1, false; }
    let conn_id = w.h3_conns[ci].conn_id;
    let listener_idx = w.h3_conns[ci].listener_idx;
    let s_idx, ok_s = alloc_h3_stream_slot(w);
    let si = s_idx as i64;
    guard ok_s && si >= 0 && si < w.h3_streams.len else { return -1, false; }
    let stream .= w.h3_streams[si];
    stream.ep_slot = ep_slot;
    stream.conn_id = conn_id;
    stream.stream_id = stream_id;
    guard init_stream_common_from_decision(
        w, snap, dec, stream, listener_idx, req_head, end_stream, now_ns,
    ) else {
        reset_h3_stream_slot(w, stream);
        w.free_h3_streams.push(s_idx);
        return -1, false;
    }
    let rx_bi, ok_rx = dataplane_internal::alloc_stream_io_buf(w);
    let tx_bi, ok_tx = dataplane_internal::alloc_stream_io_buf(w);
    let rel_bi, ok_rel = dataplane_internal::alloc_relay_buf(w);
    let rel_i = rel_bi as i64;
    guard ok_rx && ok_tx && ok_rel && rel_i >= 0 && rel_i < w.relay_bufs.len &&
        si < w.h3_streams.len else {
        var r_idx = rx_bi;
        var t_idx = tx_bi;
        var l_idx = rel_bi;
        if ok_rx { dataplane_internal::free_stream_io_buf(w, r_idx); }
        if ok_tx { dataplane_internal::free_stream_io_buf(w, t_idx); }
        if ok_rel { dataplane_internal::free_relay_buf(w, l_idx); }
        if si < w.h3_streams.len {
            reset_h3_stream_slot(w, w.h3_streams[si]);
        }
        w.free_h3_streams.push(s_idx);
        return -1, false;
    }
    let stream .= w.h3_streams[si];
    stream.upstream_rx_buf_idx = rx_bi;
    stream.upstream_tx_buf_idx = tx_bi;
    stream.relay_buf_idx = rel_bi;
    let req_mode = if req_head.body_mode == proxy::StreamBodyMode.Chunked {
        proxy::StreamBodyMode.RawTunnel
    } else {
        proxy::StreamBodyMode.FixedLength
    };
    dataplane_internal::init_relay_buf_in_place(
        w.relay_bufs[rel_i], req_mode, req_head.content_length, proxy::StreamBodyMode.UntilEof, 0,
    );
    stream.h3_conn_slot = conn_slot;
    if !stream.req_end_seen {
        stream.req_body_start_ns = now_ns;
        stream.req_body_window_start_ns = now_ns;
        stream.req_body_window_bytes = 0;
    }
    if ci < w.h3_conns.len {
        w.h3_conns[ci].active_streams += 1;
    }
    stream.counted_target_active = true;
    add_h3_target_active(w, snap, dec.pool_idx, dec.target_idx, 1);
    return s_idx, true;
}

fn send_and_log_h3_local_status(
    w:         dataplane::WorkerRuntime&,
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
    w:         dataplane::WorkerRuntime&,
    snap:      const state::RuntimeSnapshot&,
    ep_slot:   i32,
    conn_slot: i32,
    stream_id: u64,
    dec:       dataplane::CoreDecision&,
    req_head:  const dataplane::ProxyRequestHead&,
    is_head:   bool,
    now_ns:    u64,
) {
    if dec.status_code == rfc::STATUS_TOO_MANY_REQUESTS && dec.route_idx >= 0 {
        dataplane_internal::emit_slot_telemetry(
            w, dec.pool_idx, -1, now_ns, rfc::STATUS_TOO_MANY_REQUESTS,
            dataplane::TelemetryOutcomeFlag.RateLimited, 0, now_ns,
        );
    }
    let sent_n = send_h3_local_decision(w, snap, ep_slot, conn_slot, stream_id, dec, is_head);
    let ec = if sent_n >= 0 {
        dataplane_internal::resolve_local_err_code(dec.action, dec.status_code)
    } else {
        "h3_tx_err"
    };
    emit_h3_head_access_log(
        w, snap, conn_slot, req_head.method[..], req_head.uri[..],
        dec.status_code, dec.route_idx, dec.pool_idx, sent_n, ec, now_ns,
    );
}

fn handle_h3_req_head_event(
    w:         dataplane::WorkerRuntime&,
    snap:      state::RuntimeSnapshot&,
    dec:       dataplane::CoreDecision&,
    ep_slot:   i32,
    conn_slot: i32,
    ev:        const http3::H3EdgeEventView&,
    now_ns:    u64,
) -> bool {
    let ci: i64 = conn_slot;
    guard ci >= 0 && ci < w.h3_conns.len else { return true; }
    let conn .= w.h3_conns[ci];
    conn.last_active_ns = now_ns;
    if (ev.stream_id & rfc::QUIC_STREAM_TYPE_MASK) == rfc::QUIC_CLIENT_BIDI_TYPE {
        let next_gid = goose_core::add_sat_u64(ev.stream_id, 4);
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
    let li: i64 = conn.listener_idx;
    guard li >= 0 && li < snap.listeners.len else {
        send_and_log_h3_local_status(
            w, snap, ep_slot, conn_slot, ev.stream_id, "", "",
            rfc::STATUS_SERVICE_UNAVAILABLE, "Service Unavailable", false, -1, -1,
            "listener_removed", now_ns,
        );
        return true;
    }

    dataplane::reset_proxy_request_head(w.h2_req_head_scratch);
    var req_arena = http::OverflowArena { .. };
    defer {
        dataplane::reset_proxy_request_head(w.h2_req_head_scratch);
        http::reset_overflow_arena(req_arena);
    };
    guard extract_h2_request_meta(
        ev.headers, conn.peer_ip[..], ev.end_stream, w.h2_req_head_scratch, req_arena,
    ) else {
        send_and_log_h3_local_status(
            w, snap, ep_slot, conn_slot, ev.stream_id, "", "",
            rfc::STATUS_BAD_REQUEST, "Bad Request", false, -1, -1, "bad_request", now_ns,
        );
        return true;
    }
    if conn.tls_sni.len > 0 {
        let _ = w.h2_req_head_scratch.tls_sni.try_set(conn.tls_sni[..]);
    }
    let is_head = w.h2_req_head_scratch.method[..] == "HEAD";

    guard li >= 0 && li < snap.listeners.len else { return true; }
    let lcfg .= snap.listeners[li];
    let spill = dataplane_internal::SpillSliceView {
        entries: req_arena.spill_entries[..],
        raw:     req_arena.spill_raw[..],
    };
    let _ = dataplane_internal::evaluate_request_core_slices(
        snap, w.limiters, lcfg, w.h2_req_head_scratch, spill, now_ns, dec,
    );
    if dec.action != dataplane::CoreAction.ForwardUpstream {
        send_and_log_h3_local_decision(
            w, snap, ep_slot, conn_slot, ev.stream_id, dec, w.h2_req_head_scratch, is_head, now_ns,
        );
        return true;
    }

    let dec_r = dec.route_idx;
    let dec_p = dec.pool_idx;
    let dec_t = dec.target_idx;
    dataplane_internal::retry_budget_record_request(w, snap, dec_p, now_ns);
    let _, ok_s = init_h3_stream_from_decision(
        w, snap, dec, ep_slot, conn_slot, ev.stream_id, w.h2_req_head_scratch, ev.end_stream, now_ns,
    );
    if !ok_s {
        let pi = dec_p as i64;
        if pi >= 0 && pi < snap.pools.len {
            proxy::release_upstream_connection(snap.pools[pi].cluster, dec_t);
        }
        send_and_log_h3_local_status(
            w, snap, ep_slot, conn_slot, ev.stream_id,
            w.h2_req_head_scratch.method[..], w.h2_req_head_scratch.uri[..],
            rfc::STATUS_SERVICE_UNAVAILABLE, "Service Unavailable", is_head, dec_r, dec_p,
            "stream_limit", now_ns,
        );
    }
    return true;
}

fn reject_h3_req_stream(
    w:         dataplane::WorkerRuntime&,
    snap:      state::RuntimeSnapshot&,
    ep_slot:   i32,
    conn_slot: i32,
    s_idx:     i32,
    stream_id: u64,
    status:    i32,
    phrase:    const u8[:],
    now_ns:    u64,
) {
    let si: i64 = s_idx;
    let ci: i64 = conn_slot;
    guard si >= 0 && si < w.h3_streams.len && ci >= 0 && ci < w.h3_conns.len else { return; }
    let s .= w.h3_streams[si];
    let resp_sent = s.resp_head_sent;
    var sent_n: i64 = 0;
    if !resp_sent {
        sent_n = send_h3_local_status(w, snap, ep_slot, conn_slot, stream_id, status, phrase, false);
    }
    let log_sc = if resp_sent { s.last_resp_status } else { status };
    let extra_b: u64         = if !resp_sent && sent_n > 0 { sent_n as u64 } else { 0 };
    let ec:      const u8[:] = if status == 413 { "body_too_large" } else { "bad_request" };
    emit_h3_stream_access_log(w, snap, s, log_sc, extra_b, ec, now_ns);
    if ci < w.h3_conns.len {
        http3::h3_edge_reset_stream(w.h3_conns[ci].h3_sess, stream_id);
    }
    close_h3_stream_slot(w, snap, s_idx, dataplane::UpstreamEndMode.AbortFailure, now_ns);
}

enum H3EvPostKind {
    None,
    CloseStream,
    AbortStream,
    Reject400,
    Reject413,
    CloseConn,
}

struct H3EvPostAction {
    kind:      H3EvPostKind = H3EvPostKind.None,
    stream_id: u64          = 0,
    s_idx:     i32          = -1,
    err_code:  u64          = 0,
}

abortfree fn queue_h3_req_data_slice(
    w:     dataplane::WorkerRuntime&,
    s_idx: i32,
    data:  const u8[:],
) -> H3EvPostKind {
    guard data.len > 0 else { return H3EvPostKind.None; }
    let si: i64 = s_idx;
    guard si >= 0 && si < w.h3_streams.len else { return H3EvPostKind.None; }
    let stream .= w.h3_streams[si];
    let next_bytes = goose_core::add_sat_i64(stream.req_body_bytes, data.len);
    if stream.max_body_bytes > 0 && next_bytes > stream.max_body_bytes {
        return H3EvPostKind.Reject413;
    }
    if stream.req_body_mode == proxy::StreamBodyMode.FixedLength &&
       next_bytes > stream.req_content_length {
        return H3EvPostKind.Reject400;
    }
    guard h2_slab_append(
        w, stream.req_body_head_slab, stream.req_body_tail_slab,
        stream.req_body_bytes_queued, data,
    ) else {
        return H3EvPostKind.AbortStream;
    }
    stream.req_body_bytes = next_bytes;
    stream.req_body_window_bytes = goose_core::add_sat_i64(stream.req_body_window_bytes, data.len);
    return H3EvPostKind.None;
}

abortfree fn handle_h3_req_data_event(
    w:         dataplane::WorkerRuntime&,
    conn_slot: i32,
    ev:        const http3::H3EdgeEventView&,
) -> H3EvPostAction {
    let s_idx = find_h3_stream_slot(w, conn_slot, ev.stream_id);
    guard s_idx >= 0 else { return H3EvPostAction { .. }; }
    let q_act = queue_h3_req_data_slice(w, s_idx, ev.data);
    if q_act != H3EvPostKind.None {
        return H3EvPostAction { kind: q_act, stream_id: ev.stream_id, s_idx: s_idx, .. };
    }
    guard s_idx < w.h3_streams.len else { return H3EvPostAction { .. }; }
    let stream .= w.h3_streams[s_idx];
    if ev.end_stream {
        if stream.req_body_mode == proxy::StreamBodyMode.FixedLength &&
           stream.req_body_bytes != stream.req_content_length {
            return H3EvPostAction {
                kind:      H3EvPostKind.Reject400,
                stream_id: ev.stream_id,
                s_idx:     s_idx,
                ..
            };
        }
        stream.req_end_seen = true;
    }
    return H3EvPostAction { .. };
}

fn dispatch_h3_session_event(
    w:         dataplane::WorkerRuntime&,
    snap:      state::RuntimeSnapshot&,
    dec:       dataplane::CoreDecision&,
    ep_slot:   i32,
    conn_slot: i32,
    ev:        const http3::H3EdgeEventView&,
    now_ns:    u64,
) -> H3EvPostAction {
    match ev.kind {
        None => { return H3EvPostAction { .. }; },
        RequestHead => {
            let _ = handle_h3_req_head_event(w, snap, dec, ep_slot, conn_slot, ev, now_ns);
            return H3EvPostAction { .. };
        },
        RequestData => { return handle_h3_req_data_event(w, conn_slot, ev); },
        RequestEnd => { return handle_h3_req_data_event(w, conn_slot, ev); },
        StreamReset => {
            return H3EvPostAction {
                kind:      H3EvPostKind.CloseStream,
                stream_id: ev.stream_id,
                ..
            };
        },
        GoAway => {
            if conn_slot >= 0 && conn_slot < w.h3_conns.len && w.h3_conns[conn_slot].in_use {
                w.h3_conns[conn_slot].peer_goaway_seen = true;
            }
            return H3EvPostAction { .. };
        },
        ProtocolError => {
            return H3EvPostAction {
                kind:     H3EvPostKind.CloseConn,
                err_code: ev.error_code,
                ..
            };
        },
    }
}

fn poll_one_h3_event(
    w:         dataplane::WorkerRuntime&,
    snap:      state::RuntimeSnapshot&,
    dec:       dataplane::CoreDecision&,
    ep_slot:   i32,
    conn_slot: i32,
    now_ns:    u64,
) -> bool, H3EvPostAction {
    guard conn_slot >= 0 && conn_slot < w.h3_conns.len &&
        w.h3_conns[conn_slot].in_use && w.h3_conns[conn_slot].h3_opened else {
        return false, H3EvPostAction { .. };
    }
    var ev = http3::H3EdgeEventView { .. };
    let got_ev = http3::h3_edge_poll_event_view(w.h3_conns[conn_slot].h3_sess, ev);
    guard got_ev else {
        return false, H3EvPostAction { .. };
    }
    return true, dispatch_h3_session_event(w, snap, dec, ep_slot, conn_slot, ev, now_ns);
}

fn dispatch_h3_event_action(
    w:         dataplane::WorkerRuntime&,
    snap:      state::RuntimeSnapshot&,
    dec:       dataplane::CoreDecision&,
    ep_slot:   i32,
    conn_slot: i32,
    act:       const H3EvPostAction&,
    now_ns:    u64,
) -> bool {
    match act.kind {
        None => {},
        CloseStream => {
            let s_idx = find_h3_stream_slot(w, conn_slot, act.stream_id);
            if s_idx >= 0 {
                close_h3_stream_slot(w, snap, s_idx, dataplane::UpstreamEndMode.CloseSocket, now_ns);
            }
        },
        AbortStream => {
            close_h3_stream_slot(w, snap, act.s_idx, dataplane::UpstreamEndMode.AbortFailure, now_ns);
        },
        Reject400 => {
            reject_h3_req_stream(
                w, snap, ep_slot, conn_slot, act.s_idx, act.stream_id,
                rfc::STATUS_BAD_REQUEST, "Bad Request", now_ns,
            );
        },
        Reject413 => {
            reject_h3_req_stream(
                w, snap, ep_slot, conn_slot, act.s_idx, act.stream_id, 413, "Payload Too Large", now_ns,
            );
        },
        CloseConn => {
            close_h3_conn_and_streams(
                w, snap, ep_slot, conn_slot, false, act.err_code, "h3_protocol_error", now_ns,
            );
            return false;
        },
    }
    return true;
}

fn poll_and_dispatch_h3_events(
    w:         dataplane::WorkerRuntime&,
    snap:      state::RuntimeSnapshot&,
    dec:       dataplane::CoreDecision&,
    ep_slot:   i32,
    conn_slot: i32,
    now_ns:    u64,
) {
    var hit_limit = true;
    for _ in H3_MAX_EVENTS_PER_TICK {
        let polled, act = poll_one_h3_event(w, snap, dec, ep_slot, conn_slot, now_ns);
        if !polled {
            hit_limit = false;
            break;
        }
        guard dispatch_h3_event_action(w, snap, dec, ep_slot, conn_slot, act, now_ns) else {
            return;
        }
    }
    if hit_limit && ep_slot >= 0 && ep_slot < w.h3_listeners.len {
        w.h3_listeners[ep_slot].needs_step = true;
    }
}

fn handle_quic_need_sni(
    w:       dataplane::WorkerRuntime&,
    snap:    const state::RuntimeSnapshot&,
    ep_slot: i32,
    ev:      const quic::QuicServerEvent&,
) {
    let ei: i64 = ep_slot;
    guard ei >= 0 && ei < w.h3_listeners.len else { return; }
    let l .= w.h3_listeners[ei];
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
    w:       dataplane::WorkerRuntime&,
    snap:    const state::RuntimeSnapshot&,
    ep_slot: i32,
    conn_id: u64,
    sni:     const u8[:],
    now_ns:  u64,
) {
    let ei: i64 = ep_slot;
    guard ei >= 0 && ei < w.h3_listeners.len else { return; }
    let existing = find_h3_conn_slot(w, ep_slot, conn_id);
    if existing >= 0 { return; }

    guard ei < w.h3_listeners.len else { return; }
    let l0 .= w.h3_listeners[ei];
    let ep_id = l0.ep;
    var peer_ip: u8[..64] = [];
    let _ = peer_ip.try_set(l0.last_rx_peer_ip[..]);
    guard dataplane_internal::admit_worker_conn_capacity(w, snap, peer_ip[..], now_ns) else {
        quic::quic_server_close_conn(ep_id, conn_id, rfc::H3_ERR_EXCESSIVE_LOAD, "busy");
        return;
    }

    var c_idx, ok_c = alloc_h3_conn_slot(w);
    if !ok_c && dataplane_internal::evict_best_idle_h3_conn(w, now_ns, 0) {
        c_idx, ok_c = alloc_h3_conn_slot(w);
    }
    let ci: i64 = c_idx;
    guard ok_c && ei < w.h3_listeners.len && ci >= 0 && ci < w.h3_conns.len else {
        quic::quic_server_close_conn(ep_id, conn_id, rfc::H3_ERR_EXCESSIVE_LOAD, "busy");
        return;
    }
    let l .= w.h3_listeners[ei];
    let conn .= w.h3_conns[ci];
    conn.ep_slot = ep_slot;
    conn.listener_idx = l.listener_idx;
    let _ = conn.listener_name.try_set(l.listener_name[..]);
    conn.conn_id = conn_id;
    conn.accepted_ns = now_ns;
    conn.last_active_ns = now_ns;
    let _ = conn.tls_sni.try_set(sni);
    dataplane_internal::h3_slot_set_tracked_ip(w, conn, peer_ip[..]);
    conn.h3_sess = http3::h3_edge_open();
    if conn.h3_sess.slot_idx < 0 {
        dataplane_internal::h3_slot_release_tracked_ip(w, conn);
        conn = dataplane::H3ConnSlot { .. };
        if w.h3_active_conn_count > 0 { w.h3_active_conn_count -= 1; }
        w.free_h3_conns.push(c_idx);
        quic::quic_server_close_conn(l.ep, conn_id, rfc::H3_ERR_INTERNAL, "h3_open_fail");
        return;
    }
    conn.h3_opened = true;

    let h3_settings = rfc::H3Settings { .. };
    var p_ctrl: u8[..128] = [];
    var p_qenc: u8[..16]  = [];
    var p_qdec: u8[..16]  = [];
    guard rfc::encode_varint(rfc::H3_STREAM_CONTROL, p_ctrl)
        && http3::encode_settings_frame(p_ctrl, h3_settings)
        && rfc::encode_varint(rfc::H3_STREAM_QPACK_ENCODER, p_qenc)
        && rfc::encode_varint(rfc::H3_STREAM_QPACK_DECODER, p_qdec)
        && conn.ctrl_tx.try_set(p_ctrl[..])
        && conn.qenc_tx.try_set(p_qenc[..])
        && conn.qdec_tx.try_set(p_qdec[..]) else {
        http3::h3_edge_close(conn.h3_sess);
        dataplane_internal::h3_slot_release_tracked_ip(w, conn);
        conn = dataplane::H3ConnSlot { .. };
        if w.h3_active_conn_count > 0 { w.h3_active_conn_count -= 1; }
        w.free_h3_conns.push(c_idx);
        quic::quic_server_close_conn(l.ep, conn_id, rfc::H3_ERR_INTERNAL, "h3_preamble_fail");
        return;
    }
    if snap.is_draining {
        trigger_h3_conn_goaway(w, ep_slot, c_idx);
        conn.drain_close_at_ns = goose_core::add_sat_u64(now_ns, H3_DRAIN_GRACE_NS);
    } else {
        let _ = pump_h3_conn_uni_tx(l.ep, conn);
    }
}

enum QuicEvPostKind {
    None,
    PollH3,
    FeedFailClose,
    StreamReset,
    ConnClosed,
}

struct QuicEvPostAction {
    kind:      QuicEvPostKind = QuicEvPostKind.None,
    conn_id:   u64            = 0,
    c_slot:    i32            = -1,
    stream_id: u64            = 0,
}

fn handle_quic_stream_readable(
    w:       dataplane::WorkerRuntime&,
    ep_slot: i32,
    ev:      const quic::QuicServerEvent&,
    now_ns:  u64,
) -> QuicEvPostAction {
    let c_slot = find_h3_conn_slot(w, ep_slot, ev.conn_id);
    guard ep_slot >= 0 && ep_slot < w.h3_listeners.len &&
        c_slot >= 0 && c_slot < w.h3_conns.len &&
        w.h3_conns[c_slot].in_use && w.h3_conns[c_slot].h3_opened else {
        return QuicEvPostAction { .. };
    }
    let l .= w.h3_listeners[ep_slot];
    let conn .= w.h3_conns[c_slot];
    conn.last_active_ns = now_ns;
    w.h3_wire_scratch.clear();
    var fin = false;
    let nr = quic::quic_server_stream_read(
        l.ep, ev.conn_id, ev.stream_id, w.h3_wire_scratch, fin,
    );
    guard nr >= 0 else {
        w.h3_wire_scratch.clear();
        return QuicEvPostAction { .. };
    }
    if w.h3_wire_scratch.len == 0 && !fin { return QuicEvPostAction { .. }; }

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
        return QuicEvPostAction { kind: QuicEvPostKind.FeedFailClose, c_slot: c_slot, .. };
    }
    return QuicEvPostAction { kind: QuicEvPostKind.PollH3, c_slot: c_slot, .. };
}

fn handle_quic_stream_reset(
    w:         dataplane::WorkerRuntime&,
    snap:      state::RuntimeSnapshot&,
    ep_slot:   i32,
    conn_id:   u64,
    stream_id: u64,
    now_ns:    u64,
) {
    let c_slot = find_h3_conn_slot(w, ep_slot, conn_id);
    guard c_slot >= 0 && c_slot < w.h3_conns.len && w.h3_conns[c_slot].in_use else { return; }
    if w.h3_conns[c_slot].h3_opened {
        http3::h3_edge_reset_stream(w.h3_conns[c_slot].h3_sess, stream_id);
    }
    let s_idx = find_h3_stream_slot(w, c_slot, stream_id);
    if s_idx >= 0 {
        close_h3_stream_slot(w, snap, s_idx, dataplane::UpstreamEndMode.CloseSocket, now_ns);
    }
}

fn handle_quic_conn_closed(
    w:       dataplane::WorkerRuntime&,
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

fn poll_one_quic_event(
    w:       dataplane::WorkerRuntime&,
    snap:    const state::RuntimeSnapshot&,
    ep_slot: i32,
    now_ns:  u64,
) -> bool, QuicEvPostAction {
    guard ep_slot >= 0 && ep_slot < w.h3_listeners.len else {
        return false, QuicEvPostAction { .. };
    }
    var ev = quic::QuicServerEvent { .. };
    let got_ev = quic::quic_server_poll_event(w.h3_listeners[ep_slot].ep, ev);
    guard got_ev else {
        return false, QuicEvPostAction { .. };
    }
    match ev.kind {
        NeedSniCredentials => { handle_quic_need_sni(w, snap, ep_slot, ev); },
        HandshakeComplete => {
            open_h3_conn_on_handshake(w, snap, ep_slot, ev.conn_id, ev.sni[..], now_ns);
        },
        StreamReadable => { return true, handle_quic_stream_readable(w, ep_slot, ev, now_ns); },
        StreamReset => {
            return true, QuicEvPostAction {
                kind:      QuicEvPostKind.StreamReset,
                conn_id:   ev.conn_id,
                stream_id: ev.stream_id,
                ..
            };
        },
        ConnectionClosed => {
            return true, QuicEvPostAction {
                kind:    QuicEvPostKind.ConnClosed,
                conn_id: ev.conn_id,
                ..
            };
        },
        _ => {},
    }
    return true, QuicEvPostAction { .. };
}

fn dispatch_quic_event_action(
    w:       dataplane::WorkerRuntime&,
    snap:    state::RuntimeSnapshot&,
    dec:     dataplane::CoreDecision&,
    ep_slot: i32,
    act:     const QuicPollAction&,
    now_ns:  u64,
) {
    match act.kind {
        None => {},
        PollH3 => { poll_and_dispatch_h3_events(w, snap, dec, ep_slot, act.c_slot, now_ns); },
        FeedFailClose => {
            close_h3_conn_and_streams(
                w, snap, ep_slot, act.c_slot, false, rfc::H3_ERR_GENERAL_PROTOCOL, "h3_feed", now_ns,
            );
        },
        StreamReset => {
            handle_quic_stream_reset(w, snap, ep_slot, act.conn_id, act.stream_id, now_ns);
        },
        ConnClosed => { handle_quic_conn_closed(w, snap, ep_slot, act.conn_id, now_ns); },
    }
}

fn dispatch_quic_endpoint_events(
    w:       dataplane::WorkerRuntime&,
    snap:    state::RuntimeSnapshot&,
    dec:     dataplane::CoreDecision&,
    ep_slot: i32,
    now_ns:  u64,
) {
    var hit_limit = true;
    for _ in H3_MAX_EVENTS_PER_TICK {
        let polled, act = poll_one_quic_event(w, snap, ep_slot, now_ns);
        if !polled {
            hit_limit = false;
            break;
        }
        dispatch_quic_event_action(w, snap, dec, ep_slot, act, now_ns);
    }
    if hit_limit && ep_slot >= 0 && ep_slot < w.h3_listeners.len {
        w.h3_listeners[ep_slot].needs_step = true;
    }
}
