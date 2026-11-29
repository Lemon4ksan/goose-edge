// SPDX-License-Identifier: Apache-2.0

// Internal HTTP/2 bidirectional request/response body relay and response head translation.
namespace dataplane_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import state.state;
import .types;
import .proxy_core_internal;
import .runtime_types;
import .runtime_internal;
import .h2_slab_internal;
import .stream_shared_internal;
import .h2_slot_internal;
import .h2_upstream_internal;

// ---- H2 Stream Relay Body & Response Translation -------------------------

fn feed_one_h2_chunked_body_slice(w: dataplane::WorkerRuntime&, stream: dataplane::H2StreamSlot&) -> i32 {
    let free_sp = ring_free_space(stream.relay.c2u);
    guard free_sp > H2_CHUNK_PREFIX_RESERVE else { return 0; }
    let raw = h2_slab_peek(w, stream.req_body_head_slab);
    guard raw.len > 0 else { return 0; }
    let take = min(raw.len, free_sp - H2_CHUNK_PREFIX_RESERVE);
    guard take > 0 && take <= raw.len else { return 0; }
    var framed: u8[..16384] = [];
    (take as u64).format_u64_hex(framed, false);
    guard framed.try_append("\r\n") && framed.try_append(raw[..take])
        && framed.try_append("\r\n") else { return -1; }
    let acc, ok = proxy::relay_feed_client(stream.relay, framed[..]);
    guard ok && acc == framed.len else { return -1; }
    h2_slab_consume(
        w, stream.req_body_head_slab, stream.req_body_tail_slab, stream.req_body_bytes, take,
    );
    return 1;
}

fn drain_h2_chunked_req_body(w: dataplane::WorkerRuntime&, stream: dataplane::H2StreamSlot&) -> bool {
    while stream.req_body_bytes > 0 {
        let rc = feed_one_h2_chunked_body_slice(w, stream);
        if rc < 0 { return false; }
        if rc == 0 { break; }
    }
    if stream.req_end_seen && stream.req_body_bytes == 0 && !stream.req_end_flushed {
        guard ring_free_space(stream.relay.c2u) >= H2_CHUNK_EOF_LEN else { return true; }
        let acc, ok = proxy::relay_feed_client(stream.relay, "0\r\n\r\n");
        guard ok && acc == H2_CHUNK_EOF_LEN else { return false; }
        stream.req_end_flushed = true;
        stream.relay.req_done = true;
    }
    return true;
}

fn drain_h2_fixed_req_body(w: dataplane::WorkerRuntime&, stream: dataplane::H2StreamSlot&) -> bool {
    while stream.req_body_bytes > 0 {
        let raw = h2_slab_peek(w, stream.req_body_head_slab);
        guard raw.len > 0 else { break; }
        let acc, ok = proxy::relay_feed_client(stream.relay, raw);
        guard ok else { return false; }
        if acc == 0 { break; }
        h2_slab_consume(
            w, stream.req_body_head_slab, stream.req_body_tail_slab, stream.req_body_bytes, acc,
        );
    }
    if stream.req_end_seen && stream.req_body_bytes == 0 && !stream.req_end_flushed {
        stream.req_end_flushed = true;
    }
    return true;
}

fn drain_h2_req_body_slabs_to_relay(w: dataplane::WorkerRuntime&, stream: dataplane::H2StreamSlot&) -> bool {
    if stream.req_body_mode == proxy::StreamBodyMode.Chunked {
        return drain_h2_chunked_req_body(w, stream);
    }
    return drain_h2_fixed_req_body(w, stream);
}

// Parses an HTTP/1.x upstream response head block from `raw` using `out_arena`,
// enforcing full RFC 9112 smuggling rules and Connection-nominated stripping.
// Returns `0` (incomplete), `1` (ready), or `-1` (error), rolling back outputs on `<= 0`.
//
// Example:
//   raw = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nalpha", method = "GET"
//   returns: 1, out_meta.consumed = 38, out_meta.is_chunked = false, out_meta.content_len = 5
fn parse_h2_upstream_head(
    raw:       const u8[:],
    method:    const u8[:],
    out_hdrs:  http::HeaderMap&,
    out_arena: http::OverflowArena&,
    out_meta:  dataplane_internal::UpstreamSpillHeadMeta&,
) -> i32 {
    http::reset_for_keep_alive(out_hdrs);
    http::reset_overflow_arena(out_arena);
    out_meta = dataplane_internal::UpstreamSpillHeadMeta { .. };
    var committed = false;
    defer if !committed {
        http::reset_for_keep_alive(out_hdrs);
        http::reset_overflow_arena(out_arena);
        out_meta = dataplane_internal::UpstreamSpillHeadMeta { .. };
    };

    let hdr_end = core::fast_find_crlfcrlf(raw);
    guard hdr_end >= 0 else {
        return if raw.len < H2_MAX_UPSTREAM_HEADER_BYTES { 0 } else { -1 };
    }
    let local_end = core::add_sat_i64(hdr_end, H2_CRLF_TERM_LEN);
    guard local_end >= 0 && local_end <= raw.len &&
        local_end <= H2_MAX_UPSTREAM_HEADER_BYTES else {
        return -1;
    }

    var tmp_hdrs = http::HeaderMap { .. };
    var tmp_arena = http::OverflowArena { .. };
    defer http::reset_overflow_arena(tmp_arena);
    let perr = http::parse_response_headers_with_overflow(raw[..local_end], tmp_hdrs, tmp_arena, false);
    guard perr == http::HeaderParseError.None else { return -1; }

    guard dataplane_internal::finalize_upstream_head_spill(
        tmp_hdrs, tmp_arena, tmp_hdrs.status_code, method, local_end,
        out_hdrs, out_arena, out_meta,
    ) else { return -1; }
    committed = true;
    return 1;
}

fn append_h2_proxy_policy_headers(
    snap:         const state::RuntimeSnapshot&,
    listener_idx: i32,
    status_code:  i32,
    out_hdrs:     http::HeaderMap&,
    out_arena:    http::OverflowArena&,
) -> bool {
    let via_name = dataplane_internal::resolve_via_name(snap);
    var via_val: u8[..48] = [];
    guard via_val.try_append("1.1 ") && via_val.try_append(via_name) else { return false; }
    guard http::append_header_spill(out_hdrs, out_arena, "via", via_val[..]) else { return false; }
    if !http::has_header_spill(out_hdrs, out_arena, "server") {
        guard http::append_header_spill(out_hdrs, out_arena, "server", via_name) else {
            return false;
        }
    }
    var altsvc: u8[..64] = [];
    if listener_idx >= 0 && listener_idx < snap.listeners.len {
        dataplane_internal::format_listener_altsvc_value(snap.listeners[listener_idx], altsvc);
    }
    if !proxy::is_interim_1xx_status(status_code) && altsvc.len > 0 &&
       !http::has_header_spill(out_hdrs, out_arena, "alt-svc") {
        guard http::append_header_spill(out_hdrs, out_arena, "alt-svc", altsvc[..]) else {
            return false;
        }
    }
    return true;
}

enum RespHeadStep {
    Pending,
    FinalSent,
    InterimSent,
    Fail502,
    AbortConn,
    Invalid,
}

fn handle_h2_interim_1xx_head(
    w:          dataplane::WorkerRuntime&,
    slot:       dataplane::ConnSlot&,
    stream_idx: i32,
    meta:       const dataplane_internal::UpstreamSpillHeadMeta&,
    out_hdrs:   const http::HeaderMap&,
    out_arena:  const http::OverflowArena&,
) -> RespHeadStep {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h2_streams.len else { return RespHeadStep.Invalid; }
    let stream .= w.h2_streams[si];
    guard stream.interim_1xx_count < dataplane::CONN_MAX_INTERIM_1XX else {
        return RespHeadStep.Fail502;
    }
    if h2_conn_has_tx_backpressure(slot) {
        return RespHeadStep.Pending;
    }
    guard http2::h2_edge_send_headers_spill(
        slot.h2_sess, stream.stream_id, meta.status_code, out_hdrs, out_arena, false,
    ) else {
        return if drain_h2_session_into_slabs(w, slot) {
            RespHeadStep.Fail502
        } else {
            RespHeadStep.AbortConn
        };
    }
    stream.interim_1xx_count = core::add_sat_i64(stream.interim_1xx_count, 1) as u8;
    stream.upstream_rx.compact_wire_buffer(meta.consumed);
    guard drain_h2_session_into_slabs(w, slot) else { return RespHeadStep.AbortConn; }
    return RespHeadStep.InterimSent;
}

fn emit_final_h2_stream_resp_head(
    w:          dataplane::WorkerRuntime&,
    snap:       const state::RuntimeSnapshot&,
    slot:       dataplane::ConnSlot&,
    stream_idx: i32,
    meta:       const dataplane_internal::UpstreamSpillHeadMeta&,
    out_hdrs:   http::HeaderMap&,
    out_arena:  http::OverflowArena&,
) -> RespHeadStep {
    if h2_conn_has_tx_backpressure(slot) {
        return RespHeadStep.Pending;
    }
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h2_streams.len else { return RespHeadStep.Invalid; }
    let stream .= w.h2_streams[si];
    guard append_h2_proxy_policy_headers(
        snap, slot.listener_idx, meta.status_code, out_hdrs, out_arena,
    ) else {
        return RespHeadStep.Fail502;
    }
    let is_empty = stream.req_method[..].eq_ascii_fold("HEAD")
        || rfc::is_empty_body_status(meta.status_code)
        || (!meta.is_chunked && meta.content_len == 0);
    guard http2::h2_edge_send_headers_spill(
        slot.h2_sess, stream.stream_id, meta.status_code, out_hdrs, out_arena, is_empty,
    ) else {
        return if drain_h2_session_into_slabs(w, slot) {
            RespHeadStep.Fail502
        } else {
            RespHeadStep.AbortConn
        };
    }

    stream.upstream_rx.compact_wire_buffer(meta.consumed);
    guard drain_h2_session_into_slabs(w, slot) else { return RespHeadStep.AbortConn; }
    stream.resp_head_parsed = true;
    stream.resp_head_sent = true;
    stream.last_resp_status = meta.status_code;
    apply_stream_resp_body_framing_common(stream, meta, is_empty);
    if is_empty { stream.resp_fin_sent = true; }
    return RespHeadStep.FinalSent;
}

fn process_one_h2_stream_resp_head(
    w:          dataplane::WorkerRuntime&,
    snap:       const state::RuntimeSnapshot&,
    slot:       dataplane::ConnSlot&,
    stream_idx: i32,
    out_hdrs:   http::HeaderMap&,
    out_arena:  http::OverflowArena&,
) -> RespHeadStep {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h2_streams.len else { return RespHeadStep.Invalid; }
    let stream .= w.h2_streams[si];
    if stream.upstream_rx.len == 0 {
        return if stream_upstream_plaintext_drained(stream) {
            RespHeadStep.Fail502
        } else {
            RespHeadStep.Pending
        };
    }
    var meta = dataplane_internal::UpstreamSpillHeadMeta { .. };
    let rc = parse_h2_upstream_head(
        stream.upstream_rx[..], stream.req_method[..], out_hdrs, out_arena, meta,
    );
    if rc == 0 {
        let tls_pending = stream.has_upstream_tls && stream.upstream_tls_more_in;
        if (stream.upstream_eof && !tls_pending) ||
           stream.upstream_rx.len >= H2_MAX_UPSTREAM_HEADER_BYTES {
            return RespHeadStep.Fail502;
        }
        return RespHeadStep.Pending;
    }
    if rc < 0 || meta.status_code == rfc::STATUS_SWITCHING_PROTOCOLS {
        return RespHeadStep.Fail502;
    }
    if proxy::is_interim_1xx_status(meta.status_code) {
        return handle_h2_interim_1xx_head(w, slot, stream_idx, meta, out_hdrs, out_arena);
    }
    return emit_final_h2_stream_resp_head(w, snap, slot, stream_idx, meta, out_hdrs, out_arena);
}

fn run_h2_stream_resp_head_loop(
    w:          dataplane::WorkerRuntime&,
    snap:       const state::RuntimeSnapshot&,
    slot:       dataplane::ConnSlot&,
    stream_idx: i32,
) -> RespHeadStep {
    var out_hdrs = http::HeaderMap { .. };
    var out_arena = http::OverflowArena { .. };
    defer http::reset_overflow_arena(out_arena);

    for _ in H2_MAX_HEADER_FRAMES_PER_HEAD {
        let st = process_one_h2_stream_resp_head(w, snap, slot, stream_idx, out_hdrs, out_arena);
        if st == RespHeadStep.InterimSent { continue; }
        return st;
    }
    return RespHeadStep.Fail502;
}

fn process_h2_stream_response_head(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    slot:       dataplane::ConnSlot&,
    stream_idx: i32,
    now_ns:     u64,
) -> bool {
    let st = run_h2_stream_resp_head_loop(w, snap, slot, stream_idx);
    if st == RespHeadStep.Pending || st == RespHeadStep.FinalSent {
        return true;
    }
    if st == RespHeadStep.AbortConn {
        let si: i64 = stream_idx;
        if si >= 0 && si < w.h2_streams.len {
            close_h2_conn_and_streams(w, snap, w.h2_streams[si].conn_idx, now_ns);
        }
        return false;
    }
    if st == RespHeadStep.Fail502 {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
    }
    return false;
}

fn feed_h2_stream_upstream_resp(stream: dataplane::H2StreamSlot&, moved: bool&) -> bool {
    moved = false;
    if !stream.resp_is_chunked {
        return feed_stream_unframed_resp(stream, moved);
    }
    while stream.upstream_rx.len > 0 && !stream.relay.resp_done {
        let rc = feed_one_stream_chunked_resp_slice(stream, moved);
        if rc < 0 { return false; }
        if rc != 1 { break; }
    }
    return !stream_upstream_plaintext_drained(stream) || stream.relay.resp_done;
}

fn send_next_h2_resp_chunk(
    w:      dataplane::WorkerRuntime&,
    slot:   dataplane::ConnSlot&,
    stream: dataplane::H2StreamSlot&,
) -> i32 {
    if h2_conn_has_tx_backpressure(slot) || stream.h2_send_window_stalled {
        return 0;
    }
    let slice = proxy::relay_drain_to_client(stream.relay);
    let total_unread = max(0, stream.relay.u2c.buf.len - stream.relay.u2c.read_pos);
    let is_tail = stream.relay.resp_done && slice.len == total_unread;
    if slice.len == 0 && !is_tail { return 0; }

    let sent, ok = http2::h2_edge_send_data(
        slot.h2_sess, stream.stream_id, slice, is_tail,
    );
    if sent > 0 {
        stream.bytes_sent = core::add_sat_u64(stream.bytes_sent, sent as u64);
        let _ = proxy::relay_advance_client(stream.relay, sent);
    }
    guard ok else { return -1; }
    if sent == 0 && slice.len > 0 {
        stream.h2_send_window_stalled = true;
        return 0;
    }
    if is_tail && sent == slice.len {
        stream.resp_fin_sent = true;
        return 0;
    }
    return if sent < slice.len { 0 } else { 1 };
}

fn pump_h2_stream_resp_to_session(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   dataplane::ConnSlot&,
    stream: dataplane::H2StreamSlot&,
    now_ns: u64,
) -> bool {
    let c_idx = stream.conn_idx;
    while !stream.resp_fin_sent && !h2_conn_has_tx_backpressure(slot) &&
          !stream.h2_send_window_stalled {
        let rc = send_next_h2_resp_chunk(w, slot, stream);
        if rc < 0 {
            let _ = drain_h2_session_or_abort(w, snap, c_idx, now_ns);
            return false;
        }
        if rc == 0 { break; }
    }
    return drain_h2_session_or_abort(w, snap, c_idx, now_ns);
}

fn drain_relay_c2u_to_upstream_tx(stream: dataplane::H2StreamSlot&) -> bool {
    var activity = false;
    while stream.upstream_tx.len < stream.upstream_tx.cap {
        let to_up = proxy::relay_drain_to_upstream(stream.relay);
        guard to_up.len > 0 else { break; }
        let rem_cap = stream.upstream_tx.cap - stream.upstream_tx.len;
        let take = min(to_up.len, rem_cap);
        guard take > 0 && take <= to_up.len && stream.upstream_tx.try_append(to_up[..take]) else {
            break;
        }
        let _ = proxy::relay_advance_upstream(stream.relay, take);
        activity = true;
    }
    return activity;
}

fn flush_h2_req_body_and_io(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    stream_idx: i32,
    rx_mode:    H2RxPressure,
    activity:   bool&,
    now_ns:     u64,
) -> bool {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h2_streams.len else { return false; }
    let stream .= w.h2_streams[si];
    guard drain_h2_req_body_slabs_to_relay(w, stream) else {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_REQUEST, "Bad Request",
            dataplane::TelemetryOutcomeFlag.Normal, now_ns,
        );
        return false;
    }
    if drain_relay_c2u_to_upstream_tx(stream) { activity = true; }
    if stream.req_end_seen && !stream.req_end_flushed && stream.req_body_bytes == 0 {
        guard drain_h2_req_body_slabs_to_relay(w, stream) else {
            fail_h2_stream_upstream(
                w, snap, dec, stream_idx, rfc::STATUS_BAD_REQUEST, "Bad Request",
                dataplane::TelemetryOutcomeFlag.Normal, now_ns,
            );
            return false;
        }
        if drain_relay_c2u_to_upstream_tx(stream) { activity = true; }
    }
    let rx_ok = (rx_mode == H2RxPressure.Backpressured) || pump_stream_upstream_rx_common(stream);
    guard pump_h2_stream_tx_to_upstream(stream) && rx_ok else {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return false;
    }
    return true;
}

fn finish_h2_stream_relay(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    stream_idx: i32,
    now_ns:     u64,
) {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h2_streams.len else { return; }
    let stream .= w.h2_streams[si];
    let p_idx = stream.pool_idx;
    let t_idx = stream.target_idx;
    let orphaned = stream.indices_orphaned;
    let rstart = stream.req_start_ns;
    let sc = stream.last_resp_status;
    let can_pool = stream_can_pool_upstream_common(stream, stream.req_body_bytes == 0);
    let end_mode = if can_pool {
        dataplane::UpstreamEndMode.ReleaseToPool
    } else {
        dataplane::UpstreamEndMode.CloseSocket
    };
    emit_h2_stream_access_log(w, snap, stream, sc, 0, "", now_ns);
    close_h2_stream_slot(w, snap, stream_idx, end_mode, now_ns);
    dataplane_internal::record_stream_upstream_success(
        w, snap, p_idx, t_idx, orphaned, rstart, sc, now_ns,
    );
}

fn pump_h2_relay_resp_phase(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    slot:       dataplane::ConnSlot&,
    stream_idx: i32,
    activity:   bool&,
    now_ns:     u64,
) -> bool {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h2_streams.len else { return false; }
    let stream .= w.h2_streams[si];
    guard stream.resp_head_sent && !stream.resp_fin_sent else { return true; }
    var moved = false;
    guard feed_h2_stream_upstream_resp(stream, moved) else {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return false;
    }
    guard pump_h2_stream_resp_to_session(w, snap, slot, stream, now_ns) else {
        if si < w.h2_streams.len && w.h2_streams[si].in_use {
            fail_h2_stream_upstream(
                w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
                dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
            );
        }
        return false;
    }
    if moved { activity = true; }
    return true;
}

fn step_h2_stream_relay_body(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    slot:       dataplane::ConnSlot&,
    stream_idx: i32,
    now_ns:     u64,
) {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h2_streams.len else { return; }
    let stream .= w.h2_streams[si];
    var activity = false;
    let rx_mode = if h2_conn_has_tx_backpressure(slot) {
        H2RxPressure.Backpressured
    } else {
        H2RxPressure.Normal
    };
    guard flush_h2_req_body_and_io(w, snap, dec, stream_idx, rx_mode, activity, now_ns) else {
        return;
    }
    if !stream.resp_head_parsed {
        guard process_h2_stream_response_head(w, snap, dec, slot, stream_idx, now_ns) else {
            return;
        }
    }
    guard pump_h2_relay_resp_phase(w, snap, dec, slot, stream_idx, activity, now_ns) else {
        return;
    }
    if stream.resp_fin_sent {
        finish_h2_stream_relay(w, snap, stream_idx, now_ns);
        return;
    }
    if activity {
        let kind = if stream.disable_buffering {
            dataplane::PoolTimeoutKind.Idle
        } else {
            dataplane::PoolTimeoutKind.Read
        };
        let to_ms = dataplane_internal::resolve_pool_timeout_ms(snap, stream, kind);
        stream.deadline_ns = dataplane_internal::calc_deadline_ns(now_ns, to_ms);
    }
}

fn step_h2_stream_slot(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    slot:       dataplane::ConnSlot&,
    stream_idx: i32,
    now_ns:     u64,
) {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h2_streams.len else { return; }
    let stream .= w.h2_streams[si];
    guard stream.in_use else { return; }
    if stream.upstream_err {
        if stream.stage == dataplane::H2StreamStage.ConnectUpstream ||
           stream.stage == dataplane::H2StreamStage.UpstreamTlsHandshake {
            handle_h2_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
        } else {
            fail_h2_stream_upstream(
                w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
                dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
            );
        }
        return;
    }
    if stream.deadline_ns > 0 && now_ns >= stream.deadline_ns {
        let is_dial = stream.stage == dataplane::H2StreamStage.ConnectUpstream ||
            stream.stage == dataplane::H2StreamStage.UpstreamTlsHandshake;
        let sc = if is_dial { rfc::STATUS_BAD_GATEWAY } else { rfc::STATUS_GATEWAY_TIMEOUT };
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, sc, rfc::status_phrase(sc),
            dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return;
    }
    match stream.stage {
        ConnectUpstream => { step_h2_stream_connect(w, snap, dec, stream_idx, now_ns); },
        UpstreamTlsHandshake => { step_h2_stream_upstream_tls(w, snap, dec, stream_idx, now_ns); },
        SendUpstreamHead => { step_h2_stream_send_head(w, snap, dec, stream_idx, now_ns); },
        RelayBody => { step_h2_stream_relay_body(w, snap, dec, slot, stream_idx, now_ns); },
        _ => { close_h2_stream_slot(w, snap, stream_idx, dataplane::UpstreamEndMode.CloseSocket, now_ns); },
    }
    if si >= 0 && si < w.h2_streams.len && w.h2_streams[si].in_use {
        let st .= w.h2_streams[si];
        st.upstream_readable = false;
        st.upstream_writable = false;
        st.upstream_err = false;
        st.upstream_hup = false;
    }
}
