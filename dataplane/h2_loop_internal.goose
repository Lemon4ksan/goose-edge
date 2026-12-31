// SPDX-License-Identifier: Apache-2.0

// Internal HTTP/2 session event dispatch, poller synchronization, and worker tick integration.
namespace dataplane_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import state.state;
import .types;
import .proxy_core;
import .proxy_core_internal;
import .runtime_types;
import .runtime_internal;
import .conn_io_internal;
import .h2_slab_internal;
import .stream_shared_internal;
import .h2_slot_internal;
import .h2_upstream_internal;
import .h2_relay_internal;
import .exchange_internal;

namespace core = wing_core;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace net = wing_net;
namespace proxy = wing_proxy;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

// ---- H2 Session Event Handling (RequestHead / Data / End / Reset / GoAway) -

abortfree fn init_h2_stream_from_decision(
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
    guard ci >= 0 && ci < w.conns.len else { return -1, false; }
    let listener_idx = w.conns[ci].listener_idx;
    let stream_idx, ok_s = alloc_h2_stream_slot(w);
    let si = stream_idx as i64;
    guard ok_s && si >= 0 && si < w.h2_streams.len else { return -1, false; }
    let stream .= w.h2_streams[si];
    stream.conn_idx = conn_idx;
    stream.stream_id = stream_id;
    guard init_stream_common_metadata(
        w, snap, dec, stream, listener_idx, req_head, end_stream, now_ns,
    ) else {
        reset_h2_stream_slot(w, stream);
        w.free_h2_streams.push(stream_idx);
        return -1, false;
    }
    let req_mode = if req_head.body_mode == proxy::StreamBodyMode.Chunked {
        proxy::StreamBodyMode.RawTunnel
    } else {
        proxy::StreamBodyMode.FixedLength
    };
    stream.req_mode = req_mode;
    stream.resp_mode = proxy::StreamBodyMode.UntilEof;
    stream.req_remaining = if req_mode == proxy::StreamBodyMode.FixedLength {
        max(req_head.content_length, 0)
    } else {
        0
    };
    stream.resp_remaining = 0;
    stream.req_done = req_mode == proxy::StreamBodyMode.FixedLength && req_head.content_length <= 0;
    stream.resp_done = false;
    stream.preferred_encoding = dec.preferred_encoding;
    if !stream.req_done {
        stream.req_body_start_ns = now_ns;
        stream.req_body_window_start_ns = now_ns;
        stream.req_body_window_bytes = 0;
    }
    link_h2_stream_to_conn(w, conn_idx, stream_idx);
    let dpi = dec.pool_idx as i64;
    let dti = dec.target_idx as i64;
    if dpi >= 0 && dpi < dataplane::TARGET_INDEX_CAP &&
       dti >= 0 && dti < dataplane::TARGET_INDEX_CAP {
        w.target_active_conns[dpi][dti] =
            goose_core::add_sat_i64(w.target_active_conns[dpi][dti], 1) as i32;
        stream.counted_target_active = true;
        let live_cur = dataplane::worker_live_target_conns(w, dec.pool_idx, dec.target_idx);
        dataplane_internal::sync_pool_target_active_count(snap, dec.pool_idx, dec.target_idx, live_cur);
    }
    return stream_idx, true;
}

fn send_and_log_h2_local_status(
    w:         dataplane::WorkerRuntime&,
    snap:      const state::RuntimeSnapshot&,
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
) -> bool {
    var l_name: u8[..64] = [];
    var cip:    u8[..64] = [];
    let has_meta = capture_h2_conn_log_meta(w, snap, conn_idx, l_name, cip);
    let ok, ok_dr = send_h2_local_status(w, snap, dec, conn_idx, stream_id, status, msg);
    let b: u64 = if ok { dec.response_body.len as u64 } else { 0 };
    let ec = if ok { err_code } else { "h2_tx_err" };
    if has_meta {
        emit_h2_head_access_log(
            w, snap, l_name[..], cip[..], method, raw_uri, status,
            route_idx, pool_idx, b, ec, now_ns,
        );
    }
    return ok_dr;
}

fn send_and_log_h2_local_decision(
    w:         dataplane::WorkerRuntime&,
    snap:      const state::RuntimeSnapshot&,
    dec:       dataplane::CoreDecision&,
    conn_idx:  i32,
    stream_id: u32,
    req_head:  const dataplane::ProxyRequestHead&,
    now_ns:    u64,
) -> bool {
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
    let ok, ok_dr = send_h2_local_decision(w, conn_idx, stream_id, dec);
    let ec = if ok { dataplane_internal::resolve_local_err_code(dec_act, dec_st) } else { "h2_tx_err" };
    if has_meta {
        emit_h2_head_access_log(
            w, snap, l_name[..], cip[..], req_head.method[..], req_head.uri[..],
            dec_st, dec_r, dec_p, if ok { dec_blen } else { 0 }, ec, now_ns,
        );
    }
    return ok_dr;
}

fn eval_and_init_h2_stream(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    dec:      dataplane::CoreDecision&,
    conn_idx: i32,
    ev:       const http2::H2EdgeEventView&,
    now_ns:   u64,
) -> i32, bool {
    let ci: i64 = conn_idx;
    guard ci >= 0 && ci < w.conns.len else { return -1, true; }
    let slot .= w.conns[ci];
    dataplane::reset_proxy_request_head(w.h2_req_head_scratch);
    var req_arena = http::OverflowArena { .. };
    defer http::reset_overflow_arena(req_arena);
    guard extract_h2_request_meta(
        ev.headers, slot.client_ip[..], ev.end_stream, w.h2_req_head_scratch, req_arena,
        snap.runtime.max_uri_bytes, snap.runtime.max_header_value_bytes,
    ) else {
        let ok_dr = send_and_log_h2_local_status(
            w, snap, dec, conn_idx, ev.stream_id, "", "",
            rfc::STATUS_BAD_REQUEST, "Bad Request", -1, -1, "bad_request", now_ns,
        );
        return -1, ok_dr;
    }
    if slot.has_client_tls {
        let _ = w.h2_req_head_scratch.tls_sni.try_set(dataplane_internal::resolve_client_tls_sni(slot));
    }
    let li: i64 = slot.listener_idx;
    guard li >= 0 && li < snap.listeners.len else {
        let ok_dr = send_and_log_h2_local_status(
            w, snap, dec, conn_idx, ev.stream_id, w.h2_req_head_scratch.method[..],
            w.h2_req_head_scratch.uri[..],
            rfc::STATUS_SERVICE_UNAVAILABLE, "Service Unavailable", -1, -1,
            "listener_removed", now_ns,
        );
        return -1, ok_dr;
    }
    let spill = dataplane_internal::SpillSliceView {
        entries: req_arena.spill_entries[..],
        raw:     req_arena.spill_raw[..],
    };
    let client_cert_der = dataplane_internal::slot_client_cert_der_slice(w, slot);
    let _ = dataplane_internal::evaluate_request_core_slices(
        snap, w.limiters, snap.listeners[li], w.h2_req_head_scratch,
        spill, now_ns, dec, client_cert_der,
    );
    if dec.action != dataplane::CoreAction.ForwardUpstream {
        let ok_dr = send_and_log_h2_local_decision(
            w, snap, dec, conn_idx, ev.stream_id, w.h2_req_head_scratch, now_ns,
        );
        return -1, ok_dr;
    }
    let dec_r = dec.route_idx;
    let dec_p = dec.pool_idx;
    let dec_t = dec.target_idx;
    dataplane_internal::retry_budget_record_request(w, snap, dec_p, now_ns);
    let sidx, ok_s = init_h2_stream_from_decision(
        w, snap, dec, conn_idx, ev.stream_id, w.h2_req_head_scratch, ev.end_stream, now_ns,
    );
    guard ok_s else {
        let pi = dec_p as i64;
        if pi >= 0 && pi < snap.pools.len {
            proxy::release_upstream_connection(snap.pools[pi].cluster, dec_t);
        }
        let ok_dr = send_and_log_h2_local_status(
            w, snap, dec, conn_idx, ev.stream_id, w.h2_req_head_scratch.method[..],
            w.h2_req_head_scratch.uri[..],
            rfc::STATUS_SERVICE_UNAVAILABLE, "Service Unavailable", dec_r, dec_p,
            "stream_limit", now_ns,
        );
        return -1, ok_dr;
    }
    return sidx, true;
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
        if !send_and_log_h2_local_status(
            w, snap, dec, conn_idx, ev.stream_id, "", "",
            rfc::STATUS_SERVICE_UNAVAILABLE, "Service Unavailable", -1, -1, ec, now_ns,
        ) {
            close_h2_conn_and_streams(w, snap, conn_idx, now_ns);
        }
        return;
    }
    let sidx, ok_dr = eval_and_init_h2_stream(w, snap, dec, conn_idx, ev, now_ns);
    if !ok_dr {
        close_h2_conn_and_streams(w, snap, conn_idx, now_ns);
        return;
    }
    if sidx >= 0 {
        begin_fresh_h2_stream_dial(w, snap, dec, sidx, now_ns);
        if !send_or_queue_h2_upstream_head(w, snap, dec, sidx, now_ns) {
            close_h2_conn_and_streams(w, snap, conn_idx, now_ns);
        }
    }
}

// Writes incoming fixed-length H2 DATA payload directly to the upstream socket/TLS endpoint
// when no earlier head/body data is buffered, avoiding 4/16 KiB slab copies on 1 MiB uploads.
// Returns `(bytes_written, ok_to_spill_rest)` where `false` indicates upstream write error/EOF.
fn try_direct_h2_req_data_write(
    w:      dataplane::WorkerRuntime&,
    stream: dataplane::H2StreamSlot&,
    data:   const u8[:],
) -> i64, bool {
    guard stream.stage == dataplane::H2StreamStage.RelayBody &&
        stream.req_body_mode == proxy::StreamBodyMode.FixedLength &&
        stream.req_body_bytes == 0 &&
        stream.upstream_tx_buf_idx < 0 &&
        stream.relay_buf_idx < 0 &&
        stream.upstream_fd >= 0 &&
        data.len > 0 &&
        data.len <= stream.req_remaining else {
        return 0, true;
    }
    if !stream.has_upstream_tls {
        let n = net::tcp_send(stream.upstream_fd, data);
        if n > 0 {
            stream.upstream_wrote_any = true;
            stream.req_remaining = goose_core::sub_sat_i64(stream.req_remaining, n);
            if stream.req_remaining == 0 { stream.req_done = true; }
            return n, true;
        }
        return 0, n == -2;
    }
    let wn, st = tls::tls_endpoint_write_app(stream.upstream_tls, data);
    if wn > 0 {
        stream.upstream_wrote_any = true;
        stream.upstream_tls_wire_pending = true;
        stream.req_remaining = goose_core::sub_sat_i64(stream.req_remaining, wn);
        if stream.req_remaining == 0 { stream.req_done = true; }
        let _ = flush_stream_upstream_tls_tx(w, stream);
        return wn, true;
    }
    let ok_s = st == tls::TlsBackendStatus.Ok ||
        st == tls::TlsBackendStatus.WantWrite ||
        st == tls::TlsBackendStatus.WantRead;
    return 0, ok_s;
}

abortfree fn queue_h2_req_data_remainder(
    w:        dataplane::WorkerRuntime&,
    conn_idx: i32,
    stream:   dataplane::H2StreamSlot&,
    rem:      const u8[:],
) -> bool {
    let was_empty = stream.req_body_bytes == 0;
    guard h2_slab_append(
        w, stream.req_body_head_slab, stream.req_body_tail_slab, stream.req_body_bytes, rem,
    ) else {
        return false;
    }
    if was_empty && conn_idx >= 0 && conn_idx < w.conns.len && w.conns[conn_idx].in_use {
        w.conns[conn_idx].h2_req_body_streams =
            goose_core::add_sat_i64(w.conns[conn_idx].h2_req_body_streams, 1) as i32;
    }
    return true;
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
    let next_total = goose_core::add_sat_i64(stream.req_body_bytes_relayed, ev.data.len);
    if stream.max_body_bytes > 0 && next_total > stream.max_body_bytes {
        fail_h2_stream_upstream(
            w, snap, dec, sidx, rfc::STATUS_CONTENT_TOO_LARGE, "Content Too Large",
            dataplane::TelemetryOutcomeFlag.Normal, now_ns,
        );
        return;
    }
    if stream.req_body_mode == proxy::StreamBodyMode.FixedLength &&
        stream.req_content_length >= 0 &&
        next_total > stream.req_content_length {
        fail_h2_stream_upstream(
            w, snap, dec, sidx, rfc::STATUS_BAD_REQUEST, "Bad Request",
            dataplane::TelemetryOutcomeFlag.Normal, now_ns,
        );
        return;
    }
    stream.req_body_bytes_relayed = next_total;
    stream.req_body_window_bytes = goose_core::add_sat_i64(stream.req_body_window_bytes, ev.data.len);
    if ev.data.len > 0 {
        let written, can_spill = try_direct_h2_req_data_write(w, stream, ev.data);
        if written >= 0 && written < ev.data.len && can_spill &&
            !queue_h2_req_data_remainder(w, conn_idx, stream, ev.data[written..]) {
            fail_h2_stream_upstream(
                w, snap, dec, sidx, rfc::STATUS_INTERNAL_SERVER_ERROR, "Internal Server Error",
                dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
            );
            return;
        }
    }
    if ev.end_stream {
        stream.req_end_seen = true;
        if stream.req_body_bytes == 0 && stream.req_body_mode == proxy::StreamBodyMode.FixedLength {
            stream.req_end_flushed = true;
        }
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
        let got_ev = http2::h2_edge_poll_event_view(slot.h2_sess, ev);
        if !got_ev {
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

fn h2_stream_dial_or_tls_work(
    w:            const dataplane::WorkerRuntime&,
    hs:           const dataplane::H2StreamSlot&,
    tx_pressured: bool,
) -> bool {
    if hs.stage == dataplane::H2StreamStage.ConnectUpstream && hs.upstream_fd < 0 { return true; }
    if hs.stage == dataplane::H2StreamStage.SendUpstreamHead && hs.up_head_bytes > 0 &&
       dataplane_internal::stream_io_has_room(w, hs.upstream_tx_buf_idx) {
        return true;
    }
    if hs.has_upstream_tls &&
       dataplane_internal::tls_side_tx_len(w, hs.upstream_tls_buf_idx) == 0 &&
       hs.upstream_tls_wire_pending {
        return true;
    }
    if hs.has_upstream_tls &&
       dataplane_internal::stream_io_has_room(w, hs.upstream_rx_buf_idx) &&
       hs.upstream_tls_more_in &&
       (hs.stage == dataplane::H2StreamStage.UpstreamTlsHandshake ||
        (hs.stage == dataplane::H2StreamStage.RelayBody && !tx_pressured)) {
           return true;
       }
    return false;
}

abortfree fn h2_stream_relay_req_work(
    w:  const dataplane::WorkerRuntime&,
    hs: const dataplane::H2StreamSlot&,
) -> bool {
    if hs.req_body_mode == proxy::StreamBodyMode.FixedLength && hs.relay_buf_idx < 0 {
        let tx_busy = dataplane_internal::stream_io_len(w, hs.upstream_tx_buf_idx) > 0 ||
            (hs.has_upstream_tls && dataplane_internal::tls_side_tx_len(w, hs.upstream_tls_buf_idx) > 0);
        if hs.req_body_bytes > 0 && !tx_busy {
            return true;
        }
        return hs.req_end_seen && !hs.req_end_flushed && hs.req_body_bytes == 0;
    }
    let ri = hs.relay_buf_idx as i64;
    let c2u_free = if ri >= 0 && ri < w.relay_bufs.len {
        ring_free_space(w.relay_bufs[ri].c2u)
    } else {
        16384
    };
    if hs.req_body_bytes > 0 && c2u_free > H2_CHUNK_PREFIX_RESERVE {
        return true;
    }
    if hs.req_end_seen && !hs.req_end_flushed && hs.req_body_bytes == 0 &&
       c2u_free >= H2_CHUNK_EOF_LEN {
        return true;
    }
    if ri >= 0 && ri < w.relay_bufs.len {
        return proxy::relay_drain_to_upstream(w.relay_bufs[ri]).len > 0 &&
            dataplane_internal::stream_io_has_room(w, hs.upstream_tx_buf_idx);
    }
    return false;
}

abortfree fn h2_stream_resp_head_work(
    w:            const dataplane::WorkerRuntime&,
    hs:           const dataplane::H2StreamSlot&,
    tx_pressured: bool,
) -> bool {
    guard !hs.resp_head_parsed else { return false; }
    let tls_pending = hs.has_upstream_tls && hs.upstream_tls_more_in;
    let rbi = hs.upstream_rx_buf_idx as i64;
    var urx_len: i64 = 0;
    var has_crlf = false;
    if rbi >= 0 && rbi < w.io_16k_bufs.len {
        let urx .= w.io_16k_bufs[rbi].data;
        urx_len = urx.len;
        has_crlf = urx_len >= 4 && goose_core::fast_find_crlfcrlf(urx[..]) >= 0;
    }
    if hs.upstream_eof && !tls_pending && !has_crlf {
        return true;
    }
    return !tx_pressured && (has_crlf || urx_len >= H2_MAX_UPSTREAM_HEADER_BYTES);
}

abortfree fn h2_stream_relay_resp_work(
    w:            const dataplane::WorkerRuntime&,
    hs:           const dataplane::H2StreamSlot&,
    tx_pressured: bool,
) -> bool {
    if h2_stream_resp_head_work(w, hs, tx_pressured) {
        return true;
    }
    guard hs.resp_head_sent && !hs.resp_fin_sent else { return false; }
    let rbi = hs.upstream_rx_buf_idx as i64;
    let urx_len = if rbi >= 0 && rbi < w.io_16k_bufs.len { w.io_16k_bufs[rbi].data.len } else { 0 };
    let ri = hs.relay_buf_idx as i64;
    var has_rel = false;
    var r_done = hs.resp_done;
    var u2c_free: i64 = 16384;
    var u2c_unread = false;
    if ri >= 0 && ri < w.relay_bufs.len {
        let rel .= w.relay_bufs[ri];
        has_rel = true;
        r_done = rel.resp_done;
        u2c_free = ring_free_space(rel.u2c);
        u2c_unread = rel.u2c.read_pos < rel.u2c.buf.len;
    }
    let can_emit = !tx_pressured && !hs.h2_send_window_stalled;
    if !r_done && urx_len > 0 && (if has_rel { u2c_free > 0 && !hs.resp_chunk_stalled } else { can_emit }) {
        return true;
    }
    if stream_upstream_plaintext_drained_len(w, hs, urx_len) && !r_done { return true; }
    return can_emit && (u2c_unread || r_done);
}

fn h2_stream_relay_local_work(
    w:            const dataplane::WorkerRuntime&,
    hs:           const dataplane::H2StreamSlot&,
    tx_pressured: bool,
) -> bool {
    guard hs.stage == dataplane::H2StreamStage.RelayBody else { return false; }
    if h2_stream_relay_req_work(w, hs) { return true; }
    return h2_stream_relay_resp_work(w, hs, tx_pressured);
}

fn h2_stream_has_pending_local_work(
    w:            const dataplane::WorkerRuntime&,
    hs:           const dataplane::H2StreamSlot&,
    tx_pressured: bool,
) -> bool {
    if h2_stream_dial_or_tls_work(w, hs, tx_pressured) { return true; }
    return h2_stream_relay_local_work(w, hs, tx_pressured);
}

fn h2_conn_has_local_slot_work(
    w:        const dataplane::WorkerRuntime&,
    conn_idx: i32,
    slot:     const dataplane::ConnSlot&,
) -> bool {
    if slot.h2_needs_step { return true; }
    if dataplane_internal::tls_side_tx_len(w, slot.client_tls_buf_idx) == 0 &&
       slot.client_tls_wire_pending {
        return true;
    }
    if slot.close_after_client_tx {
        return slot.h2_tx_bytes == 0 && !dataplane_internal::slot_has_client_tx_pending(w, slot);
    }
    let ingress_ok = !h2_conn_has_ingress_backpressure(w, conn_idx);
    let crx_room = dataplane_internal::slot_client_rx_has_room(w, slot);
    return ingress_ok && crx_room && slot.client_tls_more_in;
}

abortfree fn note_h2_deadlines_and_check_local_work(
    w:        dataplane::WorkerRuntime&,
    conn_idx: i32,
    slot:     const dataplane::ConnSlot&,
) -> bool {
    dataplane_internal::note_worker_deadline(w, slot.deadline_ns);
    var has_local = h2_conn_has_local_slot_work(w, conn_idx, slot);
    let tx_pressured = h2_conn_has_tx_backpressure(slot);
    var cur = slot.h2_stream_head;
    for _ in w.h2_streams.len {
        guard cur >= 0 && cur < w.h2_streams.len else { break; }
        let hs .= w.h2_streams[cur];
        if hs.in_use {
            dataplane_internal::note_worker_deadline(w, hs.deadline_ns);
            if !has_local && h2_stream_has_pending_local_work(w, hs, tx_pressured) {
                has_local = true;
            }
        }
        cur = hs.next_on_conn;
    }
    return has_local;
}

abortfree fn h2_stream_poll_interest(
    w:            const dataplane::WorkerRuntime&,
    stream:       const dataplane::H2StreamSlot&,
    tx_pressured: bool,
) -> core::PollInterest {
    if stream.stage == dataplane::H2StreamStage.ConnectUpstream {
        return core::PollInterest.Write;
    }
    let tls_tx_pend = stream.has_upstream_tls && (
        stream.upstream_tls_wire_pending ||
        dataplane_internal::tls_side_tx_len(w, stream.upstream_tls_buf_idx) > 0
    );
    let ri = stream.relay_buf_idx as i64;
    let c2u_pend = ri >= 0 && ri < w.relay_bufs.len &&
        w.relay_bufs[ri].c2u.read_pos < w.relay_bufs[ri].c2u.buf.len;
    let up_tls_closed = stream.has_upstream_tls &&
        (stream.upstream_tls.closed || stream.upstream_tls.peer_closed);
    let app_tx_pend = !up_tls_closed && (
        dataplane_internal::stream_io_len(w, stream.upstream_tx_buf_idx) > 0 ||
        stream.up_head_bytes > 0 || c2u_pend ||
        (stream.stage == dataplane::H2StreamStage.RelayBody && stream.req_body_bytes > 0)
    );
    let want_write = tls_tx_pend || app_tx_pend;
    let rx_room = dataplane_internal::stream_io_has_room(w, stream.upstream_rx_buf_idx) &&
        (!stream.has_upstream_tls || dataplane_internal::tls_side_rx_has_room(w, stream.upstream_tls_buf_idx));
    let want_read = !stream.upstream_eof && !tx_pressured &&
        (stream.stage == dataplane::H2StreamStage.UpstreamTlsHandshake ||
         (stream.stage == dataplane::H2StreamStage.RelayBody && rx_room));
    return dataplane_internal::poll_interest_from_plan(dataplane_internal::PollPlan {
        want_read:   want_read,
        want_write:  want_write,
        local_work:  false,
        deadline_ns: stream.deadline_ns,
    });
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
    let interest = h2_stream_poll_interest(w, stream, tx_pressured);
    let tag = goose_core::shl_sat_u64(stream_idx as u64, 3) | dataplane::POLL_TAG_H2_STREAM_UPSTREAM;
    return dataplane_internal::sync_slot_upstream_poll(w, stream, tag, interest);
}

abortfree fn sync_h2_conn_poll_interests(
    w:        dataplane::WorkerRuntime&,
    conn_idx: i32,
    slot:     dataplane::ConnSlot&,
) -> bool {
    let want_write = slot.h2_tx_bytes > 0 ||
        dataplane_internal::tls_side_tx_len(w, slot.client_tls_buf_idx) > 0 ||
        slot.client_tls_wire_pending;
    let crx_room = dataplane_internal::slot_client_rx_has_room(w, slot);
    let want_read = !slot.client_eof && !slot.close_after_client_tx &&
        !h2_conn_has_ingress_backpressure(w, conn_idx) &&
        crx_room &&
        dataplane_internal::tls_side_rx_has_room(w, slot.client_tls_buf_idx);
    var c_interest = core::PollInterest.None;
    if want_read && want_write {
        c_interest = core::PollInterest.ReadWrite;
    } else if want_read {
        c_interest = core::PollInterest.Read;
    } else if want_write {
        c_interest = core::PollInterest.Write;
    }
    let c_tag = goose_core::shl_sat_u64(conn_idx as u64, 3) | dataplane::POLL_TAG_CLIENT;
    let ok_c = dataplane_internal::sync_one_poll_fd(
        w.epoll_fd, slot.client_fd, c_tag, c_interest,
        slot.client_registered, slot.client_interest,
    );
    let tx_pressured = h2_conn_has_tx_backpressure(slot);
    var ok_all = ok_c;
    var cur = slot.h2_stream_head;
    for _ in w.h2_streams.len {
        guard cur >= 0 && cur < w.h2_streams.len else { break; }
        let nxt = w.h2_streams[cur].next_on_conn;
        if w.h2_streams[cur].in_use {
            if !sync_h2_stream_upstream_poll(w, cur, w.h2_streams[cur], tx_pressured) {
                ok_all = false;
            }
        }
        cur = nxt;
    }
    return ok_all;
}

abortfree fn clear_h2_conn_stream_window_stalls(w: dataplane::WorkerRuntime&, conn_idx: i32) {
    let ci: i64 = conn_idx;
    guard ci >= 0 && ci < w.conns.len && w.conns[ci].in_use else { return; }
    guard w.conns[ci].h2_window_stalled_streams > 0 else { return; }
    w.conns[ci].h2_window_stalled_streams = 0;
    var cur = w.conns[ci].h2_stream_head;
    for _ in w.h2_streams.len {
        guard cur >= 0 && cur < w.h2_streams.len else { break; }
        let hs .= w.h2_streams[cur];
        if hs.in_use {
            hs.h2_send_window_stalled = false;
        }
        cur = hs.next_on_conn;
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
        (slot.client_hup && slot.h2_tx_bytes == 0 && !dataplane_internal::slot_has_client_tx_pending(w, slot));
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

fn feed_h2_rx_buf<B>(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    conn_idx: i32,
    slot:     dataplane::ConnSlot&,
    crx:      B&,
    fed_any:  bool&,
    now_ns:   u64,
) -> bool {
    while crx.len > 0 && !h2_conn_has_ingress_backpressure(w, conn_idx) {
        let cons, ok_feed = http2::h2_edge_feed(slot.h2_sess, crx[..]);
        if cons > 0 {
            crx.compact_wire_buffer(cons);
            slot.deadline_ns = dataplane_internal::calc_deadline_ns(now_ns, dataplane::CONN_DEFAULT_IDLE_MS);
            clear_h2_conn_stream_window_stalls(w, conn_idx);
            fed_any = true;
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

fn pump_and_feed_h2_buf<B>(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    conn_idx: i32,
    slot:     dataplane::ConnSlot&,
    crx:      B&,
    fed_any:  bool&,
    now_ns:   u64,
) -> bool {
    let was_full = crx.len >= crx.cap;
    guard feed_h2_rx_buf(w, snap, conn_idx, slot, crx, fed_any, now_ns) else { return false; }
    if was_full && crx.len < crx.cap && !slot.client_eof {
        slot.client_readable = true;
    }
    return true;
}

fn pump_h2_conn_ingress(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    conn_idx: i32,
    slot:     dataplane::ConnSlot&,
    fed_any:  bool&,
    now_ns:   u64,
) -> bool {
    fed_any = false;
    guard !slot.close_after_client_tx && !h2_conn_has_ingress_backpressure(w, conn_idx) else {
        return true;
    }
    if slot.client_readable || slot.client_hup || slot.client_tls_more_in {
        if slot.h1_buf_idx < 0 {
            guard dataplane_internal::ensure_conn_head_64k_buf(w, slot) else {
                close_h2_conn_and_streams(w, snap, conn_idx, now_ns);
                return false;
            }
        }
        guard dataplane_internal::pump_client_head_or_rx(w, slot) else {
            close_h2_conn_and_streams(w, snap, conn_idx, now_ns);
            return false;
        }
        slot.client_readable = false;
    }
    let bi = slot.h1_buf_idx as i64;
    if bi >= 0 && bi < w.h1_bufs.len {
        return pump_and_feed_h2_buf(w, snap, conn_idx, slot, w.h1_bufs[bi].client_rx, fed_any, now_ns);
    }
    let b64 = slot.head_64k_buf_idx as i64;
    guard b64 >= 0 && b64 < w.head_64k_bufs.len else { return true; }
    return pump_and_feed_h2_buf(w, snap, conn_idx, slot, w.head_64k_bufs[b64].data, fed_any, now_ns);
}

fn finish_h2_conn_step(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    conn_idx: i32,
    slot:     dataplane::ConnSlot&,
    now_ns:   u64,
) {
    let crx_empty = dataplane_internal::slot_client_rx_len(w, slot) == 0;
    let tx_pend = dataplane_internal::slot_has_client_tx_pending(w, slot);
    let drain_done = slot.close_after_client_tx && slot.h2_tx_bytes == 0 && !tx_pend;
    let eof_done = slot.client_eof && crx_empty && slot.h2_tx_bytes == 0 && !tx_pend;
    if drain_done || eof_done {
        close_h2_conn_and_streams(w, snap, conn_idx, now_ns);
        return;
    }
    dataplane_internal::release_idle_h2_conn_bufs(w, slot);
    slot.client_readable = false;
    slot.client_writable = false;
    slot.client_err = false;
    slot.client_hup = false;
    if !sync_h2_conn_poll_interests(w, conn_idx, slot) {
        close_h2_conn_and_streams(w, snap, conn_idx, now_ns);
    }
}

inline fn h2_stream_should_step(hs: const dataplane::H2StreamSlot&, now_ns: u64) -> bool {
    if hs.stage != dataplane::H2StreamStage.RelayBody {
        return true;
    }
    if hs.upstream_readable || hs.upstream_writable || hs.upstream_err || hs.upstream_hup {
        return true;
    }
    if hs.upstream_rx_buf_idx >= 0 || hs.upstream_tx_buf_idx >= 0 || hs.relay_buf_idx >= 0 {
        return true;
    }
    if hs.req_body_bytes > 0 || !hs.req_end_flushed || hs.resp_head_parsed || hs.has_upstream_tls {
        return true;
    }
    return hs.deadline_ns > 0 && now_ns >= hs.deadline_ns;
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
    for pass in 8 {
        var fed_any = false;
        guard pump_h2_conn_ingress(w, snap, conn_idx, slot, fed_any, now_ns) else { return; }
        handle_h2_session_events(w, snap, dec, conn_idx, now_ns);
        guard slot.in_use && slot.stage == dataplane::ConnStage.H2Multiplex else { return; }
        let more_rx = slot.client_readable || slot.client_tls_more_in;
        if fed_any && more_rx && !pump_h2_tx_to_tls(w, slot) {
            close_h2_conn_and_streams(w, snap, conn_idx, now_ns);
            return;
        }
        if !fed_any || !more_rx || slot.close_after_client_tx || slot.client_eof ||
            h2_conn_has_ingress_backpressure(w, conn_idx) {
            break;
        }
    }
    var cur = slot.h2_stream_head;
    let n_streams = w.h2_streams.len;
    for _ in n_streams {
        guard cur >= 0 && cur < w.h2_streams.len else { break; }
        let nxt = w.h2_streams[cur].next_on_conn;
        if w.h2_streams[cur].in_use && h2_stream_should_step(w.h2_streams[cur], now_ns) {
            step_h2_stream_slot(w, snap, dec, slot, cur, now_ns);
            guard slot.in_use && slot.stage == dataplane::ConnStage.H2Multiplex else { return; }
        }
        cur = nxt;
    }
    guard pump_h2_tx_to_tls(w, slot) else {
        close_h2_conn_and_streams(w, snap, conn_idx, now_ns);
        return;
    }
    finish_h2_conn_step(w, snap, conn_idx, slot, now_ns);
}

abortfree fn h2_dispatch_poller_event(w: dataplane::WorkerRuntime&, ev: const core::PollReadyEvent&) {
    let si = (ev.tag >> 3) as i64;
    guard si >= 0 && si < w.h2_streams.len else { return; }
    let hs .= w.h2_streams[si];
    guard hs.in_use else { return; }
    dataplane_internal::apply_poller_side_flags(
        ev, hs.upstream_readable, hs.upstream_writable, hs.upstream_err, hs.upstream_hup,
    );
    let ci: i64 = hs.conn_idx;
    if ci >= 0 && ci < w.conns.len && w.conns[ci].in_use {
        w.conns[ci].h2_needs_step = true;
        enqueue_ready_conn(w, hs.conn_idx);
    }
}
