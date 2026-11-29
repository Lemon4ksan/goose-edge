// SPDX-License-Identifier: Apache-2.0

// Internal QUIC endpoint and HTTP/3 session event dispatchers.
namespace dataplane_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import state.state;
import .types;
import .proxy_core_internal;
import .runtime_types;
import .runtime_internal;
import .h2_slab_internal;
import .h3_slot_internal;
import .h3_wire_internal;

// ---- QUIC Event & HTTP/3 Session Event Dispatchers -----------------------

fn init_h3_stream_from_decision(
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
    let dpi = dec.pool_idx as i64;
    let dti = dec.target_idx as i64;
    let dri = dec.route_idx as i64;
    guard ci >= 0 && ci < w.h3_conns.len else { return -1, false; }
    guard dpi >= 0 && dpi < snap.pools.len && dri >= 0 && dri < snap.routes.len else {
        return -1, false;
    }
    let pool .= snap.pools[dpi];
    guard dti >= 0 && dti < pool.target_ids.len else { return -1, false; }
    let tid .= pool.target_ids[dti];
    let route .= snap.routes[dri];
    let conn_id = w.h3_conns[ci].conn_id;
    let listener_idx = w.h3_conns[ci].listener_idx;
    let s_idx, ok_s = alloc_h3_stream_slot(w);
    let si = s_idx as i64;
    guard ok_s && si >= 0 && si < w.h3_streams.len else { return -1, false; }
    let stream .= w.h3_streams[si];
    stream.ep_slot = ep_slot;
    stream.conn_id = conn_id;
    stream.stream_id = stream_id;
    stream.listener_idx = listener_idx;
    stream.stage = dataplane::H2StreamStage.ConnectUpstream;
    stream.req_end_seen = end_stream;
    stream.req_end_flushed = end_stream && req_head.body_mode == proxy::StreamBodyMode.FixedLength;
    let _ = stream.req_method.try_set(req_head.method[..]);
    dataplane_internal::set_bounded_log_str(stream.req_path, state::strip_query_for_access_log(req_head.uri[..]));
    stream.bytes_sent = 0;
    stream.access_logged = false;
    stream.req_body_mode = req_head.body_mode;
    stream.req_content_length = req_head.content_length;
    stream.pool_idx = dec.pool_idx;
    stream.target_idx = dec.target_idx;
    stream.route_idx = dec.route_idx;
    let _ = stream.pool_name.try_set(pool.name[..]);
    let _ = stream.target_id.try_set(tid[..]);
    let _ = stream.route_name.try_set(route.name[..]);
    stream.disable_buffering = dec.disable_buffering;
    stream.allow_retry_connect = dec.allow_retry_connect;
    stream.max_retries = min(route.retry_idempotent_on_connect_fail, 255);
    stream.tried_target_mask = core::shl_sat_u64(1, dec.target_idx as u32) as u16;
    stream.max_body_bytes = route.max_body_bytes;
    stream.req_start_ns = now_ns;
    stream.deadline_ns = dataplane_internal::calc_deadline_ns(
        now_ns, h3_stream_resolve_timeout(snap, stream, dataplane::PoolTimeoutKind.Connect),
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
        close_h3_stream_slot(w, snap, s_idx, dataplane::UpstreamEndMode.CloseSocket, now_ns);
        return -1, false;
    }
    stream.h3_conn_slot = conn_slot;
    if conn_slot < w.h3_conns.len {
        w.h3_conns[conn_slot].active_streams += 1;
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
    let li: i64 = conn.listener_idx;
    guard li >= 0 && li < snap.listeners.len else {
        send_and_log_h3_local_status(
            w, snap, ep_slot, conn_slot, ev.stream_id, "", "",
            rfc::STATUS_SERVICE_UNAVAILABLE, "Service Unavailable", false, -1, -1,
            "listener_removed", now_ns,
        );
        return true;
    }

    var req_head = dataplane::ProxyRequestHead { .. };
    var req_arena = http::OverflowArena { .. };
    defer {
        dataplane::reset_proxy_request_head(req_head);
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

    guard li >= 0 && li < snap.listeners.len else { return true; }
    let lcfg .= snap.listeners[li];
    let _ = dataplane_internal::evaluate_request_core_spill(
        snap, w.limiters, lcfg, req_head, req_arena, now_ns, dec,
    );
    if dec.action != dataplane::CoreAction.ForwardUpstream {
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

fn queue_h3_req_data_slice(
    w:         dataplane::WorkerRuntime&,
    snap:      state::RuntimeSnapshot&,
    ep_slot:   i32,
    conn_slot: i32,
    s_idx:     i32,
    stream_id: u64,
    data:      const u8[:],
    now_ns:    u64,
) -> bool {
    guard data.len > 0 else { return true; }
    let si: i64 = s_idx;
    guard si >= 0 && si < w.h3_streams.len else { return false; }
    let stream .= w.h3_streams[si];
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
        close_h3_stream_slot(w, snap, s_idx, dataplane::UpstreamEndMode.AbortFailure, now_ns);
        return false;
    }
    stream.req_body_bytes = next_bytes;
    return true;
}

fn handle_h3_req_data_event(
    w:         dataplane::WorkerRuntime&,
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
    guard s_idx < w.h3_streams.len else { return true; }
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
    w:         dataplane::WorkerRuntime&,
    snap:      state::RuntimeSnapshot&,
    dec:       dataplane::CoreDecision&,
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
                close_h3_stream_slot(w, snap, s_idx, dataplane::UpstreamEndMode.CloseSocket, now_ns);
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
    w:         dataplane::WorkerRuntime&,
    snap:      state::RuntimeSnapshot&,
    dec:       dataplane::CoreDecision&,
    ep_slot:   i32,
    conn_slot: i32,
    now_ns:    u64,
) {
    var ev = http3::H3EdgeEventView { .. };
    var hit_limit = true;
    for _ in H3_MAX_EVENTS_PER_TICK {
        guard conn_slot >= 0 && conn_slot < w.h3_conns.len &&
            w.h3_conns[conn_slot].in_use && w.h3_conns[conn_slot].h3_opened else {
            return;
        }
        if !http3::h3_edge_poll_event_view(w.h3_conns[conn_slot].h3_sess, ev) {
            hit_limit = false;
            break;
        }
        guard dispatch_h3_session_event(w, snap, dec, ep_slot, conn_slot, ev, now_ns) else {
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
    now_ns:  u64,
) {
    let ei: i64 = ep_slot;
    guard ei >= 0 && ei < w.h3_listeners.len else { return; }
    let l .= w.h3_listeners[ei];
    let existing = find_h3_conn_slot(w, ep_slot, conn_id);
    if existing >= 0 { return; }

    let c_idx, ok_c = alloc_h3_conn_slot(w);
    let ci: i64 = c_idx;
    guard ok_c && ci >= 0 && ci < w.h3_conns.len else {
        quic::quic_server_close_conn(l.ep, conn_id, rfc::H3_ERR_EXCESSIVE_LOAD, "busy");
        return;
    }
    let conn .= w.h3_conns[ci];
    conn.ep_slot = ep_slot;
    conn.listener_idx = l.listener_idx;
    let _ = conn.listener_name.try_set(l.listener_name[..]);
    conn.conn_id = conn_id;
    let _ = conn.peer_ip.try_set(l.last_rx_peer_ip[..]);
    conn.h3_sess = http3::h3_edge_open();
    if conn.h3_sess.slot_idx < 0 {
        conn = dataplane::H3ConnSlot { .. };
        if w.h3_active_conn_count > 0 { w.h3_active_conn_count -= 1; }
        w.free_h3_conns.push(c_idx);
        quic::quic_server_close_conn(l.ep, conn_id, rfc::H3_ERR_INTERNAL, "h3_open_fail");
        return;
    }
    conn.h3_opened = true;

    let h3_settings = fingerprint::H3Settings { .. };
    var p_ctrl: u8[..128] = [];
    var p_qenc: u8[..16]  = [];
    var p_qdec: u8[..16]  = [];
    guard quic::encode_varint(rfc::H3_STREAM_CONTROL, p_ctrl)
        && http3::encode_settings_frame(p_ctrl, h3_settings)
        && quic::encode_varint(rfc::H3_STREAM_QPACK_ENCODER, p_qenc)
        && quic::encode_varint(rfc::H3_STREAM_QPACK_DECODER, p_qdec)
        && conn.ctrl_tx.try_set(p_ctrl[..])
        && conn.qenc_tx.try_set(p_qenc[..])
        && conn.qdec_tx.try_set(p_qdec[..]) else {
        http3::h3_edge_close(conn.h3_sess);
        conn = dataplane::H3ConnSlot { .. };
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
    w:       dataplane::WorkerRuntime&,
    snap:    state::RuntimeSnapshot&,
    dec:     dataplane::CoreDecision&,
    ep_slot: i32,
    ev:      const quic::QuicServerEvent&,
    now_ns:  u64,
) {
    let c_slot = find_h3_conn_slot(w, ep_slot, ev.conn_id);
    guard ep_slot >= 0 && ep_slot < w.h3_listeners.len &&
        c_slot >= 0 && c_slot < w.h3_conns.len &&
        w.h3_conns[c_slot].in_use && w.h3_conns[c_slot].h3_opened else {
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

fn dispatch_one_quic_endpoint_event(
    w:       dataplane::WorkerRuntime&,
    snap:    state::RuntimeSnapshot&,
    dec:     dataplane::CoreDecision&,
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
    w:       dataplane::WorkerRuntime&,
    snap:    state::RuntimeSnapshot&,
    dec:     dataplane::CoreDecision&,
    ep_slot: i32,
    now_ns:  u64,
) {
    var ev = quic::QuicServerEvent { .. };
    var hit_limit = true;
    for _ in H3_MAX_EVENTS_PER_TICK {
        guard ep_slot >= 0 && ep_slot < w.h3_listeners.len else { return; }
        if !quic::quic_server_poll_event(w.h3_listeners[ep_slot].ep, ev) {
            hit_limit = false;
            break;
        }
        dispatch_one_quic_endpoint_event(w, snap, dec, ep_slot, ev, now_ns);
    }
    if hit_limit && ep_slot >= 0 && ep_slot < w.h3_listeners.len {
        w.h3_listeners[ep_slot].needs_step = true;
    }
}
