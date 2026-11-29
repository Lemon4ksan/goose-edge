// SPDX-License-Identifier: Apache-2.0

// Internal HTTP/2 session event dispatch, poller synchronization, and worker tick integration.
namespace dataplane_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import state.state;
import .types;
import .proxy_core;
import .proxy_core_internal;
import .runtime_types;
import .runtime_internal;
import .conn_io_internal;
import .h2_slab_internal;
import .h2_slot_internal;
import .h2_upstream_internal;
import .h2_relay_internal;

// ---- H2 Session Event Handling (RequestHead / Data / End / Reset / GoAway) -

fn init_h2_stream_from_decision(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    conn_idx:   i32,
    stream_id:  u32,
    req_head:   const dataplane::ProxyRequestHead&,
    end_stream: bool,
    now_ns:     u64,
) -> i32, bool {
    let ci = conn_idx as i64;
    let dpi = dec.pool_idx as i64;
    let dti = dec.target_idx as i64;
    let dri = dec.route_idx as i64;
    guard ci >= 0 && ci < w.conns.len else { return -1, false; }
    let listener_idx = w.conns[ci].listener_idx;
    guard dpi >= 0 && dpi < snap.pools.len && dri >= 0 && dri < snap.routes.len else {
        return -1, false;
    }
    let pool .= snap.pools[dpi];
    guard dti >= 0 && dti < pool.target_ids.len else { return -1, false; }
    let tid .= pool.target_ids[dti];
    let route .= snap.routes[dri];
    let stream_idx, ok_s = alloc_h2_stream_slot(w);
    let si = stream_idx as i64;
    guard ok_s && si >= 0 && si < w.h2_streams.len else { return -1, false; }
    let stream .= w.h2_streams[si];
    stream.conn_idx = conn_idx;
    stream.stream_id = stream_id;
    stream.listener_idx = listener_idx;
    stream.stage = dataplane::H2StreamStage.ConnectUpstream;
    stream.req_end_seen = end_stream;
    stream.req_end_flushed = end_stream && req_head.body_mode == proxy::StreamBodyMode.FixedLength;
    let _ = stream.req_method.try_set(req_head.method[..]);
    dataplane_internal::set_bounded_log_str(
        stream.req_path, state::strip_query_for_access_log(req_head.uri[..]),
    );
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
    stream.max_retries = route.retry_idempotent_on_connect_fail;
    stream.tried_target_mask = core::shl_sat_u64(1, dec.target_idx as u32) as u16;
    stream.max_body_bytes = route.max_body_bytes;
    stream.req_start_ns = now_ns;
    stream.deadline_ns = dataplane_internal::calc_deadline_ns(
        now_ns, h2_stream_resolve_timeout(snap, stream, dataplane::PoolTimeoutKind.Connect),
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
        close_h2_stream_slot(w, snap, stream_idx, dataplane::UpstreamEndMode.CloseSocket, now_ns);
        return -1, false;
    }
    if dpi < dataplane::TARGET_INDEX_CAP && dti < dataplane::TARGET_INDEX_CAP {
        w.target_active_conns[dpi][dti] =
            core::add_sat_i64(w.target_active_conns[dpi][dti], 1) as i32;
        stream.counted_target_active = true;
        let live_cur = dataplane::worker_live_target_conns(w, dec.pool_idx, dec.target_idx);
        dataplane_internal::sync_pool_target_active_count(snap, dec.pool_idx, dec.target_idx, live_cur);
    }
    return stream_idx, true;
}

fn send_and_log_h2_local_status(
    w:         dataplane::WorkerRuntime&,
    snap:      state::RuntimeSnapshot&,
    dec:       dataplane::CoreDecision&,
    conn_idx:  i32,
    stream_id: u32,
    method:    const u8[:],
    raw_uri:   const u8[:],
    status:    i32,
    msg:       const u8[:],
    route_idx: i32,
    pool_idx:  i32,
    err_code:  const u8[:],
    now_ns:    u64,
) {
    var l_name: u8[..64] = [];
    var cip:    u8[..64] = [];
    let has_meta = capture_h2_conn_log_meta(w, snap, conn_idx, l_name, cip);
    let ok = send_h2_local_status(w, snap, dec, conn_idx, stream_id, status, msg, now_ns);
    let b: u64 = if ok { dec.response_body.len as u64 } else { 0 };
    let ec = if ok { err_code } else { "h2_tx_err" };
    if has_meta {
        emit_h2_head_access_log(
            w, snap, l_name[..], cip[..], method, raw_uri, status,
            route_idx, pool_idx, b, ec, now_ns,
        );
    }
}

fn send_and_log_h2_local_decision(
    w:         dataplane::WorkerRuntime&,
    snap:      state::RuntimeSnapshot&,
    dec:       dataplane::CoreDecision&,
    conn_idx:  i32,
    stream_id: u32,
    req_head:  const dataplane::ProxyRequestHead&,
    now_ns:    u64,
) {
    if dec.status_code == rfc::STATUS_TOO_MANY_REQUESTS && dec.route_idx >= 0 {
        dataplane_internal::emit_slot_telemetry(
            w, dec.pool_idx, -1, now_ns, rfc::STATUS_TOO_MANY_REQUESTS,
            dataplane::TelemetryOutcomeFlag.RateLimited, 0, now_ns,
        );
    }
    var l_name: u8[..64] = [];
    var cip:    u8[..64] = [];
    let has_meta = capture_h2_conn_log_meta(w, snap, conn_idx, l_name, cip);
    let dec_st = dec.status_code;
    let dec_r = dec.route_idx;
    let dec_p = dec.pool_idx;
    let dec_act = dec.action;
    let dec_blen = dec.response_body.len as u64;
    let ok = send_h2_local_decision(w, snap, conn_idx, stream_id, dec, now_ns);
    let ec = if ok { dataplane_internal::resolve_local_err_code(dec_act, dec_st) } else { "h2_tx_err" };
    if has_meta {
        emit_h2_head_access_log(
            w, snap, l_name[..], cip[..], req_head.method[..], req_head.uri[..],
            dec_st, dec_r, dec_p, if ok { dec_blen } else { 0 }, ec, now_ns,
        );
    }
}

fn handle_h2_request_head_event(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    dec:      dataplane::CoreDecision&,
    conn_idx: i32,
    ev:       const http2::H2EdgeEventView&,
    now_ns:   u64,
) {
    let ci: i64 = conn_idx;
    guard ci >= 0 && ci < w.conns.len else { return; }
    let slot .= w.conns[ci];
    if slot.h2_goaway_sent || snap.is_draining {
        let ec: const u8[:] = if snap.is_draining { "draining" } else { "goaway" };
        send_and_log_h2_local_status(
            w, snap, dec, conn_idx, ev.stream_id, "", "",
            rfc::STATUS_SERVICE_UNAVAILABLE, "Service Unavailable", -1, -1, ec, now_ns,
        );
        return;
    }
    var req_head = dataplane::ProxyRequestHead { .. };
    var req_arena = http::OverflowArena { .. };
    defer http::reset_overflow_arena(req_arena);
    guard extract_h2_request_meta(
        ev.headers, slot.client_ip[..], ev.end_stream, req_head, req_arena,
    ) else {
        send_and_log_h2_local_status(
            w, snap, dec, conn_idx, ev.stream_id, "", "",
            rfc::STATUS_BAD_REQUEST, "Bad Request", -1, -1, "bad_request", now_ns,
        );
        return;
    }
    let li: i64 = slot.listener_idx;
    guard li >= 0 && li < snap.listeners.len else {
        send_and_log_h2_local_status(
            w, snap, dec, conn_idx, ev.stream_id, req_head.method[..], req_head.uri[..],
            rfc::STATUS_SERVICE_UNAVAILABLE, "Service Unavailable", -1, -1,
            "listener_removed", now_ns,
        );
        return;
    }
    let _ = dataplane_internal::evaluate_request_core_spill(
        snap, w.limiters, snap.listeners[li], req_head, req_arena, now_ns, dec,
    );
    if dec.action != dataplane::CoreAction.ForwardUpstream {
        send_and_log_h2_local_decision(w, snap, dec, conn_idx, ev.stream_id, req_head, now_ns);
        return;
    }
    let dec_r = dec.route_idx;
    let dec_p = dec.pool_idx;
    let sidx, ok_s = init_h2_stream_from_decision(
        w, snap, dec, conn_idx, ev.stream_id, req_head, ev.end_stream, now_ns,
    );
    guard ok_s else {
        send_and_log_h2_local_status(
            w, snap, dec, conn_idx, ev.stream_id, req_head.method[..], req_head.uri[..],
            rfc::STATUS_SERVICE_UNAVAILABLE, "Service Unavailable", dec_r, dec_p,
            "stream_limit", now_ns,
        );
        return;
    }
    begin_fresh_h2_stream_dial(w, snap, dec, sidx, now_ns);
}

fn handle_h2_request_data_event(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    dec:      dataplane::CoreDecision&,
    conn_idx: i32,
    ev:       const http2::H2EdgeEventView&,
    now_ns:   u64,
) {
    let sidx = find_h2_stream_slot(w, conn_idx, ev.stream_id);
    guard sidx >= 0 && sidx < w.h2_streams.len else { return; }
    let stream .= w.h2_streams[sidx];
    let next_total = core::add_sat_i64(stream.req_body_bytes_relayed, ev.data.len);
    if stream.max_body_bytes > 0 && next_total > stream.max_body_bytes {
        fail_h2_stream_upstream(
            w, snap, dec, sidx, rfc::STATUS_CONTENT_TOO_LARGE, "Content Too Large",
            dataplane::TelemetryOutcomeFlag.Normal, now_ns,
        );
        return;
    }
    stream.req_body_bytes_relayed = next_total;
    if ev.data.len > 0 {
        guard h2_slab_append(
            w, stream.req_body_head_slab, stream.req_body_tail_slab, stream.req_body_bytes, ev.data,
        ) else {
            fail_h2_stream_upstream(
                w, snap, dec, sidx, rfc::STATUS_INTERNAL_SERVER_ERROR, "Internal Server Error",
                dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
            );
            return;
        }
    }
    if ev.end_stream {
        stream.req_end_seen = true;
    }
}

fn dispatch_h2_session_event(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    dec:      dataplane::CoreDecision&,
    conn_idx: i32,
    slot:     dataplane::ConnSlot&,
    ev:       const http2::H2EdgeEventView&,
    now_ns:   u64,
) -> bool {
    if ev.kind == http2::H2EdgeEventKind.RequestHead {
        handle_h2_request_head_event(w, snap, dec, conn_idx, ev, now_ns);
        return true;
    }
    if ev.kind == http2::H2EdgeEventKind.RequestData {
        handle_h2_request_data_event(w, snap, dec, conn_idx, ev, now_ns);
        return true;
    }
    if ev.kind == http2::H2EdgeEventKind.RequestEnd {
        let sidx = find_h2_stream_slot(w, conn_idx, ev.stream_id);
        if sidx >= 0 && sidx < w.h2_streams.len { w.h2_streams[sidx].req_end_seen = true; }
        return true;
    }
    if ev.kind == http2::H2EdgeEventKind.StreamReset {
        let sidx = find_h2_stream_slot(w, conn_idx, ev.stream_id);
        if sidx >= 0 { close_h2_stream_slot(w, snap, sidx, dataplane::UpstreamEndMode.CloseSocket, now_ns); }
        return true;
    }
    if ev.kind == http2::H2EdgeEventKind.GoAway {
        slot.h2_goaway_sent = true;
        return true;
    }
    if ev.kind == http2::H2EdgeEventKind.ProtocolError {
        close_all_h2_streams_for_conn(w, snap, conn_idx, now_ns);
        guard drain_h2_session_or_abort(w, snap, conn_idx, now_ns) else { return false; }
        slot.h2_goaway_sent = true;
        slot.close_after_client_tx = true;
        slot.deadline_ns = dataplane_internal::calc_deadline_ns(now_ns, H2_DEFAULT_CLOSING_MS);
        return false;
    }
    return true;
}

fn handle_h2_session_events(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    dec:      dataplane::CoreDecision&,
    conn_idx: i32,
    now_ns:   u64,
) {
    guard conn_idx >= 0 && conn_idx < w.conns.len else { return; }
    let slot .= w.conns[conn_idx];
    var ev = http2::H2EdgeEventView { .. };
    var hit_limit = true;
    for _ in H2_MAX_EVENTS_PER_TICK {
        guard slot.in_use && slot.stage == dataplane::ConnStage.H2Multiplex else { return; }
        if !http2::h2_edge_poll_event_view(slot.h2_sess, ev) {
            hit_limit = false;
            break;
        }
        guard dispatch_h2_session_event(w, snap, dec, conn_idx, slot, ev, now_ns) else { return; }
    }
    if hit_limit && slot.in_use && slot.stage == dataplane::ConnStage.H2Multiplex {
        slot.h2_needs_step = true;
    }
}

// ---- Poller Sync, Event Dispatch, & Worker Tick Integration --------------

fn h2_stream_dial_or_tls_work(hs: const dataplane::H2StreamSlot&, tx_pressured: bool) -> bool {
    if hs.stage == dataplane::H2StreamStage.ConnectUpstream && hs.upstream_fd < 0 { return true; }
    if hs.stage == dataplane::H2StreamStage.SendUpstreamHead && hs.up_head_bytes > 0 &&
       hs.upstream_tx.len < hs.upstream_tx.cap {
        return true;
    }
    if hs.has_upstream_tls && hs.upstream_tls_tx.len == 0 &&
       tls::tls_endpoint_pending_wire(hs.upstream_tls) > 0 {
        return true;
    }
    if hs.has_upstream_tls && hs.upstream_rx.len < hs.upstream_rx.cap &&
       hs.upstream_tls_more_in &&
       (hs.stage == dataplane::H2StreamStage.UpstreamTlsHandshake ||
        (hs.stage == dataplane::H2StreamStage.RelayBody && !tx_pressured)) {
           return true;
       }
    return false;
}

fn h2_stream_relay_req_work(hs: const dataplane::H2StreamSlot&) -> bool {
    if hs.req_body_bytes > 0 && ring_free_space(hs.relay.c2u) > H2_CHUNK_PREFIX_RESERVE {
        return true;
    }
    if hs.req_end_seen && !hs.req_end_flushed && hs.req_body_bytes == 0 &&
       ring_free_space(hs.relay.c2u) >= H2_CHUNK_EOF_LEN {
        return true;
    }
    return proxy::relay_drain_to_upstream(hs.relay).len > 0 && hs.upstream_tx.len < hs.upstream_tx.cap;
}

fn h2_stream_resp_head_work(hs: const dataplane::H2StreamSlot&, tx_pressured: bool) -> bool {
    guard !hs.resp_head_parsed else { return false; }
    let tls_pending = hs.has_upstream_tls && hs.upstream_tls_more_in;
    let has_crlf = core::fast_find_crlfcrlf(hs.upstream_rx[..]) >= 0;
    if hs.upstream_eof && !tls_pending && !has_crlf {
        return true;
    }
    return !tx_pressured && (has_crlf || hs.upstream_rx.len >= H2_MAX_UPSTREAM_HEADER_BYTES);
}

fn h2_stream_relay_resp_work(hs: const dataplane::H2StreamSlot&, tx_pressured: bool) -> bool {
    if h2_stream_resp_head_work(hs, tx_pressured) {
        return true;
    }
    guard hs.resp_head_sent && !hs.resp_fin_sent else { return false; }
    if !hs.relay.resp_done && hs.upstream_rx.len > 0 && ring_free_space(hs.relay.u2c) > 0 {
        return true;
    }
    if h2_stream_upstream_plaintext_drained(hs) && !hs.relay.resp_done { return true; }
    let u2c_unread = hs.relay.u2c.read_pos < hs.relay.u2c.buf.len;
    return !tx_pressured && !hs.h2_send_window_stalled && (u2c_unread || hs.relay.resp_done);
}

fn h2_stream_relay_local_work(hs: const dataplane::H2StreamSlot&, tx_pressured: bool) -> bool {
    guard hs.stage == dataplane::H2StreamStage.RelayBody else { return false; }
    if h2_stream_relay_req_work(hs) { return true; }
    return h2_stream_relay_resp_work(hs, tx_pressured);
}

fn h2_stream_has_pending_local_work(hs: const dataplane::H2StreamSlot&, tx_pressured: bool) -> bool {
    if h2_stream_dial_or_tls_work(hs, tx_pressured) { return true; }
    return h2_stream_relay_local_work(hs, tx_pressured);
}

fn h2_conn_has_pending_local_work(
    w:        const dataplane::WorkerRuntime&,
    conn_idx: i32,
    slot:     const dataplane::ConnSlot&,
) -> bool {
    if slot.h2_needs_step { return true; }
    if slot.client_tls_tx.len == 0 && tls::tls_endpoint_pending_wire(slot.client_tls) > 0 {
        return true;
    }
    if slot.close_after_client_tx {
        return slot.h2_tx_bytes == 0 && !dataplane_internal::slot_has_client_tx_pending(slot);
    }
    let ingress_ok = !h2_conn_has_ingress_backpressure(w, conn_idx);
    if ingress_ok && slot.client_rx.len < slot.client_rx.cap && slot.client_tls_more_in {
        return true;
    }
    let tx_pressured = h2_conn_has_tx_backpressure(slot);
    for &hs in w.h2_streams {
        guard hs.in_use && hs.conn_idx == conn_idx else { continue; }
        if h2_stream_has_pending_local_work(hs, tx_pressured) { return true; }
    }
    return false;
}

fn h2_slot_needs_step(
    w:        const dataplane::WorkerRuntime&,
    conn_idx: i32,
    slot:     const dataplane::ConnSlot&,
    now_ns:   u64,
) -> bool {
    if slot.client_readable || slot.client_writable || slot.client_err || slot.client_hup {
        return true;
    }
    if slot.deadline_ns > 0 && now_ns >= slot.deadline_ns {
        return true;
    }
    if h2_conn_has_pending_local_work(w, conn_idx, slot) {
        return true;
    }
    for &hs in w.h2_streams {
        guard hs.in_use && hs.conn_idx == conn_idx else { continue; }
        if hs.upstream_readable || hs.upstream_writable || hs.upstream_err || hs.upstream_hup {
            return true;
        }
        if hs.deadline_ns > 0 && now_ns >= hs.deadline_ns {
            return true;
        }
    }
    return false;
}

fn h2_stream_poll_interest(stream: const dataplane::H2StreamSlot&, tx_pressured: bool) -> core::PollInterest {
    if stream.stage == dataplane::H2StreamStage.ConnectUpstream {
        return core::PollInterest.Write;
    }
    let pend_tls = if stream.has_upstream_tls {
        tls::tls_endpoint_pending_wire(stream.upstream_tls)
    } else {
        0
    };
    let want_write = stream.upstream_tx.len > 0 || stream.upstream_tls_tx.len > 0 ||
        pend_tls > 0 || stream.up_head_bytes > 0 ||
        stream.relay.c2u.read_pos < stream.relay.c2u.buf.len;
    let rx_room = stream.upstream_rx.len < stream.upstream_rx.cap &&
        (!stream.has_upstream_tls || stream.upstream_tls_rx.len < stream.upstream_tls_rx.cap);
    let want_read = !stream.upstream_eof && !tx_pressured &&
        (stream.stage == dataplane::H2StreamStage.UpstreamTlsHandshake ||
         (stream.stage == dataplane::H2StreamStage.RelayBody && rx_room));
    if want_read && want_write { return core::PollInterest.ReadWrite; }
    if want_read { return core::PollInterest.Read; }
    if want_write { return core::PollInterest.Write; }
    return core::PollInterest.None;
}

fn sync_h2_stream_upstream_poll(
    w:            dataplane::WorkerRuntime&,
    stream_idx:   i32,
    stream:       dataplane::H2StreamSlot&,
    tx_pressured: bool,
) -> bool {
    if stream.upstream_fd < 0 {
        return true;
    }
    let interest = h2_stream_poll_interest(stream, tx_pressured);
    let tag = core::shl_sat_u64(stream_idx as u64, 2) | dataplane::POLL_TAG_H2_STREAM_UPSTREAM;
    return dataplane_internal::sync_one_poll_fd(
        w.poller, stream.upstream_fd, tag, interest,
        stream.upstream_registered, stream.upstream_interest,
    );
}

fn sync_h2_conn_poll_interests(
    w:        dataplane::WorkerRuntime&,
    conn_idx: i32,
    slot:     dataplane::ConnSlot&,
) -> bool {
    let tls_pend = tls::tls_endpoint_pending_wire(slot.client_tls);
    let want_write = slot.h2_tx_bytes > 0 || slot.client_tls_tx.len > 0 || tls_pend > 0;
    let want_read = !slot.client_eof && !slot.close_after_client_tx &&
        !h2_conn_has_ingress_backpressure(w, conn_idx) &&
        slot.client_rx.len < slot.client_rx.cap &&
        slot.client_tls_rx.len < slot.client_tls_rx.cap;
    var c_interest = core::PollInterest.None;
    if want_read && want_write {
        c_interest = core::PollInterest.ReadWrite;
    } else if want_read {
        c_interest = core::PollInterest.Read;
    } else if want_write {
        c_interest = core::PollInterest.Write;
    }
    let c_tag = core::shl_sat_u64(conn_idx as u64, 2) | dataplane::POLL_TAG_CLIENT;
    let ok_c = dataplane_internal::sync_one_poll_fd(
        w.poller, slot.client_fd, c_tag, c_interest,
        slot.client_registered, slot.client_interest,
    );
    let tx_pressured = h2_conn_has_tx_backpressure(slot);
    var ok_all = ok_c;
    for si in w.h2_streams.len {
        guard si < w.h2_streams.len else { break; }
        if w.h2_streams[si].in_use && w.h2_streams[si].conn_idx == conn_idx {
            if !sync_h2_stream_upstream_poll(w, si as i32, w.h2_streams[si], tx_pressured) {
                ok_all = false;
            }
        }
    }
    return ok_all;
}

fn clear_h2_conn_stream_window_stalls(w: dataplane::WorkerRuntime&, conn_idx: i32) {
    for &hs in w.h2_streams {
        if hs.in_use && hs.conn_idx == conn_idx {
            hs.h2_send_window_stalled = false;
        }
    }
}

fn check_h2_conn_idle_or_closed(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    conn_idx: i32,
    slot:     dataplane::ConnSlot&,
    now_ns:   u64,
) -> bool {
    let client_dead = slot.client_err ||
        (slot.client_hup && slot.h2_tx_bytes == 0 && !dataplane_internal::slot_has_client_tx_pending(slot));
    if client_dead {
        close_h2_conn_and_streams(w, snap, conn_idx, now_ns);
        return false;
    }
    if slot.deadline_ns > 0 && now_ns >= slot.deadline_ns {
        if slot.close_after_client_tx || slot.h2_goaway_sent {
            close_h2_conn_and_streams(w, snap, conn_idx, now_ns);
            return false;
        }
        let _ = http2::h2_edge_send_goaway(slot.h2_sess, rfc::H2_ERR_NO_ERROR);
        guard drain_h2_session_or_abort(w, snap, conn_idx, now_ns) else { return false; }
        slot.h2_goaway_sent = true;
        slot.close_after_client_tx = true;
        slot.deadline_ns = dataplane_internal::calc_deadline_ns(now_ns, H2_DEFAULT_CLOSING_MS);
    }
    return true;
}

fn pump_h2_conn_ingress(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    conn_idx: i32,
    slot:     dataplane::ConnSlot&,
    now_ns:   u64,
) -> bool {
    guard !slot.close_after_client_tx && !h2_conn_has_ingress_backpressure(w, conn_idx) else {
        return true;
    }
    guard dataplane_internal::pump_client_rx(slot) else {
        close_h2_conn_and_streams(w, snap, conn_idx, now_ns);
        return false;
    }
    while slot.client_rx.len > 0 && !h2_conn_has_ingress_backpressure(w, conn_idx) {
        let cons, ok_feed = http2::h2_edge_feed(slot.h2_sess, slot.client_rx[..]);
        if cons > 0 {
            slot.client_rx.compact_wire_buffer(cons);
            slot.deadline_ns = dataplane_internal::calc_deadline_ns(now_ns, dataplane::CONN_DEFAULT_IDLE_MS);
            clear_h2_conn_stream_window_stalls(w, conn_idx);
        }
        if !ok_feed {
            close_all_h2_streams_for_conn(w, snap, conn_idx, now_ns);
            guard drain_h2_session_or_abort(w, snap, conn_idx, now_ns) else { return false; }
            slot.h2_goaway_sent = true;
            slot.close_after_client_tx = true;
            slot.deadline_ns = dataplane_internal::calc_deadline_ns(now_ns, H2_DEFAULT_CLOSING_MS);
            break;
        }
        if cons == 0 { break; }
    }
    return true;
}

fn finish_h2_conn_step(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    conn_idx: i32,
    slot:     dataplane::ConnSlot&,
    now_ns:   u64,
) {
    let drain_done = slot.close_after_client_tx &&
        slot.h2_tx_bytes == 0 && !dataplane_internal::slot_has_client_tx_pending(slot);
    let eof_done = slot.client_eof && slot.client_rx.len == 0 &&
        slot.h2_tx_bytes == 0 && !dataplane_internal::slot_has_client_tx_pending(slot);
    if drain_done || eof_done {
        close_h2_conn_and_streams(w, snap, conn_idx, now_ns);
        return;
    }
    slot.client_readable = false;
    slot.client_writable = false;
    slot.client_err = false;
    slot.client_hup = false;
    if !sync_h2_conn_poll_interests(w, conn_idx, slot) {
        close_h2_conn_and_streams(w, snap, conn_idx, now_ns);
    }
}

fn step_h2_multiplex_conn(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    dec:      dataplane::CoreDecision&,
    conn_idx: i32,
    now_ns:   u64,
) {
    let ci: i64 = conn_idx;
    guard ci >= 0 && ci < w.conns.len else { return; }
    let slot .= w.conns[ci];
    guard slot.in_use && slot.stage == dataplane::ConnStage.H2Multiplex else { return; }
    if slot.client_readable || slot.client_writable || slot.h2_needs_step {
        clear_h2_conn_stream_window_stalls(w, conn_idx);
    }
    slot.h2_needs_step = false;

    guard check_h2_conn_idle_or_closed(w, snap, conn_idx, slot, now_ns) else { return; }
    guard pump_h2_conn_ingress(w, snap, conn_idx, slot, now_ns) else { return; }

    handle_h2_session_events(w, snap, dec, conn_idx, now_ns);
    guard slot.in_use && slot.stage == dataplane::ConnStage.H2Multiplex else { return; }
    for si in w.h2_streams.len {
        guard si < w.h2_streams.len else { break; }
        guard w.h2_streams[si].in_use && w.h2_streams[si].conn_idx == conn_idx else { continue; }
        step_h2_stream_slot(w, snap, dec, slot, si as i32, now_ns);
        guard slot.in_use && slot.stage == dataplane::ConnStage.H2Multiplex else { return; }
    }
    guard pump_h2_tx_to_tls(w, slot) else {
        close_h2_conn_and_streams(w, snap, conn_idx, now_ns);
        return;
    }
    finish_h2_conn_step(w, snap, conn_idx, slot, now_ns);
}

fn h2_dispatch_poller_event(w: dataplane::WorkerRuntime&, ev: const core::PollReadyEvent&) {
    let si = (ev.tag >> 2) as i64;
    guard si >= 0 && si < w.h2_streams.len else { return; }
    let hs .= w.h2_streams[si];
    guard hs.in_use else { return; }
    dataplane_internal::apply_poller_side_flags(
        ev, hs.upstream_readable, hs.upstream_writable, hs.upstream_err, hs.upstream_hup,
    );
    let ci: i64 = hs.conn_idx;
    if ci >= 0 && ci < w.conns.len && w.conns[ci].in_use {
        w.conns[ci].h2_needs_step = true;
    }
}
