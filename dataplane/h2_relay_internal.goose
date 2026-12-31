// SPDX-License-Identifier: Apache-2.0

// Internal HTTP/2 bidirectional request/response body relay and response head translation.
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
import .h2_slot_internal;
import .h2_upstream_internal;

namespace core = wing_core;
namespace http = wing_http;
namespace http_internal = wing_http_internal;
namespace http2 = wing_http2;
namespace net = wing_net;
namespace proxy = wing_proxy;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

// ---- H2 Stream Relay Body & Response Translation -------------------------

abortfree fn note_h2_req_body_drained(
    w:        dataplane::WorkerRuntime&,
    stream:   const dataplane::H2StreamSlot&,
    had_body: bool,
) {
    guard had_body && stream.req_body_bytes == 0 else { return; }
    let ci = stream.conn_idx as i64;
    if ci >= 0 && ci < w.conns.len && w.conns[ci].in_use && w.conns[ci].h2_req_body_streams > 0 {
        w.conns[ci].h2_req_body_streams -= 1;
    }
}

fn mark_h2_stream_window_stalled(slot: dataplane::ConnSlot&, stream: dataplane::H2StreamSlot&) {
    if !stream.h2_send_window_stalled {
        stream.h2_send_window_stalled = true;
        slot.h2_window_stalled_streams = goose_core::add_sat_i64(slot.h2_window_stalled_streams, 1) as i32;
    }
}

checkfree fn feed_one_h2_chunked_body_slice(w: dataplane::WorkerRuntime&, stream: dataplane::H2StreamSlot&) -> i32 {
    guard ensure_h2_stream_relay_buf(w, stream) else { return -1; }
    let ri = stream.relay_buf_idx as i64;
    guard ri >= 0 && ri < w.relay_bufs.len else { return -1; }
    let rel .= w.relay_bufs[ri];
    let free_sp = ring_free_space(rel.c2u);
    guard free_sp > H2_CHUNK_PREFIX_RESERVE else { return 0; }
    let raw = h2_slab_peek(w, stream.req_body_head_slab);
    guard raw.len > 0 else { return 0; }
    let take = min(raw.len, free_sp - H2_CHUNK_PREFIX_RESERVE);
    guard take > 0 && take <= raw.len else { return 0; }
    var hdr_wire: u8[..24] = [];
    (take as u64).format_u64_hex(hdr_wire, false);
    guard hdr_wire.try_append("\r\n") else { return -1; }
    let n1, o1 = proxy::relay_feed_client(rel, hdr_wire[..]);
    let n2, o2 = proxy::relay_feed_client(rel, raw[..take]);
    let n3, o3 = proxy::relay_feed_client(rel, "\r\n");
    guard o1 && o2 && o3 && n1 == hdr_wire.len && n2 == take && n3 == 2 else { return -1; }
    let had_body = stream.req_body_bytes > 0;
    h2_slab_consume(
        w, stream.req_body_head_slab, stream.req_body_tail_slab, stream.req_body_bytes, take,
    );
    note_h2_req_body_drained(w, stream, had_body);
    return 1;
}

checkfree fn drain_h2_chunked_req_body(w: dataplane::WorkerRuntime&, stream: dataplane::H2StreamSlot&) -> bool {
    while stream.req_body_bytes > 0 {
        let rc = feed_one_h2_chunked_body_slice(w, stream);
        if rc < 0 { return false; }
        if rc == 0 { break; }
    }
    if stream.req_end_seen && stream.req_body_bytes == 0 && !stream.req_end_flushed {
        guard ensure_h2_stream_relay_buf(w, stream) else { return false; }
        let ri = stream.relay_buf_idx as i64;
        guard ri >= 0 && ri < w.relay_bufs.len else { return false; }
        let rel .= w.relay_bufs[ri];
        guard ring_free_space(rel.c2u) >= H2_CHUNK_EOF_LEN else { return true; }
        let acc, ok = proxy::relay_feed_client(rel, "0\r\n\r\n");
        guard ok && acc == H2_CHUNK_EOF_LEN else { return false; }
        stream.req_end_flushed = true;
        stream.req_done = true;
        rel.req_done = true;
    }
    return true;
}

fn consume_h2_fixed_req_body(
    w:      dataplane::WorkerRuntime&,
    stream: dataplane::H2StreamSlot&,
    n:      i64,
) {
    let had_body = stream.req_body_bytes > 0;
    h2_slab_consume(
        w, stream.req_body_head_slab, stream.req_body_tail_slab, stream.req_body_bytes, n,
    );
    stream.req_remaining = goose_core::sub_sat_i64(stream.req_remaining, n);
    if stream.req_remaining == 0 { stream.req_done = true; }
    note_h2_req_body_drained(w, stream, had_body);
}

// Spills one request-body slab chunk into the upstream TX buffer after a plain-TCP EAGAIN
// so the stream keeps a real pending buffer and the poller waits for EPOLLOUT instead of spin.
checkfree fn spill_h2_fixed_req_body_to_tx(
    w:        dataplane::WorkerRuntime&,
    stream:   dataplane::H2StreamSlot&,
    activity: bool&,
) -> bool {
    guard ensure_h2_stream_tx_buf(w, stream) else { return false; }
    let tbi = stream.upstream_tx_buf_idx as i64;
    guard tbi >= 0 && tbi < w.io_16k_bufs.len else { return false; }
    let raw = h2_slab_peek(w, stream.req_body_head_slab);
    guard raw.len > 0 else { return true; }
    let utx .= w.io_16k_bufs[tbi].data;
    let space = utx.cap - utx.len;
    let take = min(min(raw.len, stream.req_remaining), space);
    guard take > 0 && take <= raw.len && utx.try_append(raw[..take]) else { return false; }
    consume_h2_fixed_req_body(w, stream, take);
    activity = true;
    return true;
}

fn drain_h2_fixed_req_body_plain_once(
    w:        dataplane::WorkerRuntime&,
    stream:   dataplane::H2StreamSlot&,
    raw:      const u8[:],
    activity: bool&,
    tx_ok:    bool&,
) -> bool {
    let n = net::tcp_send(stream.upstream_fd, raw);
    if n > 0 {
        stream.upstream_wrote_any = true;
        consume_h2_fixed_req_body(w, stream, n);
        activity = true;
        return true;
    }
    if n == -2 {
        let _ = spill_h2_fixed_req_body_to_tx(w, stream, activity);
    } else {
        tx_ok = false;
    }
    return false;
}

fn drain_h2_fixed_req_body_tls_once(
    w:        dataplane::WorkerRuntime&,
    stream:   dataplane::H2StreamSlot&,
    raw:      const u8[:],
    activity: bool&,
    tx_ok:    bool&,
) -> bool {
    let wn, st = tls::tls_endpoint_write_app(stream.upstream_tls, raw);
    if wn > 0 {
        stream.upstream_wrote_any = true;
        stream.upstream_tls_wire_pending = true;
        consume_h2_fixed_req_body(w, stream, wn);
        activity = true;
    }
    guard dataplane_internal::is_tls_rx_recoverable(st) else {
        tx_ok = false;
        return false;
    }
    if st == tls::TlsBackendStatus.WantWrite || wn == 0 {
        if !flush_stream_upstream_tls_tx(w, stream) { tx_ok = false; }
        return false;
    }
    return st == tls::TlsBackendStatus.Ok;
}

// Drains fixed-length H2 request body slabs directly to the upstream socket/TLS endpoint,
// coalescing consecutive 4 KiB slabs in `w.tx_wire_scratch` to cut syscall and TLS record overhead.
fn drain_h2_fixed_req_body_direct(
    w:        dataplane::WorkerRuntime&,
    stream:   dataplane::H2StreamSlot&,
    activity: bool&,
    tx_ok:    bool&,
) -> bool {
    while stream.req_body_bytes > 0 {
        let cap_take: i64 = if !stream.has_upstream_tls { 65536 } else { 16384 };
        let max_take = min(min(stream.req_remaining, cap_take), w.tx_wire_scratch.len);
        let use_coal = stream.req_body_bytes > H2_SLAB_BYTES && max_take > H2_SLAB_BYTES;
        if use_coal {
            let n_coal = h2_slab_peek_into(
                w, stream.req_body_head_slab, w.tx_wire_scratch[..], max_take,
            );
            guard n_coal > 0 && n_coal <= w.tx_wire_scratch.len else { break; }
            let coal_slice = w.tx_wire_scratch[..n_coal];
            let cont = if !stream.has_upstream_tls {
                drain_h2_fixed_req_body_plain_once(w, stream, coal_slice, activity, tx_ok)
            } else {
                drain_h2_fixed_req_body_tls_once(w, stream, coal_slice, activity, tx_ok)
            };
            if !cont { break; }
            continue;
        }
        let raw = h2_slab_peek(w, stream.req_body_head_slab);
        guard raw.len > 0 else { break; }
        guard raw.len <= stream.req_remaining else { return false; }
        let cont = if !stream.has_upstream_tls {
            drain_h2_fixed_req_body_plain_once(w, stream, raw, activity, tx_ok)
        } else {
            drain_h2_fixed_req_body_tls_once(w, stream, raw, activity, tx_ok)
        };
        if !cont { break; }
    }
    if stream.has_upstream_tls && stream.upstream_tls_wire_pending {
        if !flush_stream_upstream_tls_tx(w, stream) { tx_ok = false; }
    }
    return true;
}

checkfree fn drain_h2_fixed_req_body_relay(
    w:        dataplane::WorkerRuntime&,
    stream:   dataplane::H2StreamSlot&,
    activity: bool&,
) -> bool {
    let ri = stream.relay_buf_idx as i64;
    guard ri >= 0 && ri < w.relay_bufs.len else { return false; }
    let rel .= w.relay_bufs[ri];
    while stream.req_body_bytes > 0 {
        let raw = h2_slab_peek(w, stream.req_body_head_slab);
        guard raw.len > 0 else { break; }
        let acc, ok = proxy::relay_feed_client(rel, raw);
        guard ok else { return false; }
        stream.req_done = rel.req_done;
        stream.req_remaining = rel.req_remaining;
        if acc == 0 { break; }
        consume_h2_fixed_req_body(w, stream, acc);
        activity = true;
    }
    return true;
}

fn drain_h2_fixed_req_body(
    w:        dataplane::WorkerRuntime&,
    stream:   dataplane::H2StreamSlot&,
    activity: bool&,
    tx_ok:    bool&,
) -> bool {
    if stream.req_body_bytes > 0 {
        if stream.upstream_tx_buf_idx < 0 && stream.relay_buf_idx < 0 && stream.upstream_fd >= 0 {
            guard drain_h2_fixed_req_body_direct(w, stream, activity, tx_ok) else { return false; }
        } else if stream.relay_buf_idx >= 0 {
            guard drain_h2_fixed_req_body_relay(w, stream, activity) else { return false; }
        }
    }
    if stream.req_end_seen && stream.req_body_bytes == 0 && !stream.req_end_flushed {
        stream.req_end_flushed = true;
    }
    return true;
}

fn drain_h2_req_body_slabs_to_relay(
    w:        dataplane::WorkerRuntime&,
    stream:   dataplane::H2StreamSlot&,
    activity: bool&,
    tx_ok:    bool&,
) -> bool {
    if stream.req_body_bytes == 0 && stream.req_end_flushed {
        return true;
    }
    if stream.req_body_mode == proxy::StreamBodyMode.Chunked {
        return drain_h2_chunked_req_body(w, stream);
    }
    return drain_h2_fixed_req_body(w, stream, activity, tx_ok);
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
    tmp_hdrs:  http::HeaderMap&,
    out_hdrs:  http::HeaderMap&,
    out_arena: http::OverflowArena&,
    out_meta:  dataplane_internal::UpstreamSpillHeadMeta&,
) -> i32 {
    http::reset_for_keep_alive(tmp_hdrs);

    let hdr_end = goose_core::fast_find_crlfcrlf(raw);
    guard hdr_end >= 0 else {
        http::reset_for_keep_alive(out_hdrs);
        http::reset_overflow_arena(out_arena);
        out_meta = dataplane_internal::UpstreamSpillHeadMeta { .. };
        return if raw.len < H2_MAX_UPSTREAM_HEADER_BYTES { 0 } else { -1 };
    }
    let local_end = goose_core::add_sat_i64(hdr_end, H2_CRLF_TERM_LEN);
    guard local_end >= 0 && local_end <= raw.len &&
        local_end <= H2_MAX_UPSTREAM_HEADER_BYTES else {
        http::reset_for_keep_alive(out_hdrs);
        http::reset_overflow_arena(out_arena);
        out_meta = dataplane_internal::UpstreamSpillHeadMeta { .. };
        return -1;
    }

    var tmp_arena = http::OverflowArena { .. };
    defer http::reset_overflow_arena(tmp_arena);
    let perr = http::parse_response_headers_with_overflow(raw[..local_end], tmp_hdrs, tmp_arena, false);
    guard perr == http::HeaderParseError.None else {
        http::reset_for_keep_alive(out_hdrs);
        http::reset_overflow_arena(out_arena);
        out_meta = dataplane_internal::UpstreamSpillHeadMeta { .. };
        return -1;
    }

    guard dataplane_internal::finalize_upstream_head_spill(
        tmp_hdrs, tmp_arena, tmp_hdrs.status_code, method, local_end,
        out_hdrs, out_arena, out_meta,
    ) else { return -1; }
    return 1;
}

checkfree fn append_h2_proxy_policy_headers(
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

abortfree fn apply_h2_stream_resp_framing(
    w:        dataplane::WorkerRuntime&,
    stream:   dataplane::H2StreamSlot&,
    meta:     const dataplane_internal::UpstreamSpillHeadMeta&,
    is_empty: bool,
) -> bool {
    if meta.is_sse || meta.accel.disable_buffering {
        stream.disable_buffering = true;
    }
    let ka_ok = meta.keep_alive && !stream.indices_orphaned;
    if is_empty {
        stream.resp_is_chunked = false;
        stream.resp_mode = proxy::StreamBodyMode.FixedLength;
        stream.resp_remaining = 0;
        stream.resp_done = true;
        stream.upstream_keep_alive = ka_ok;
    } else if meta.is_chunked {
        stream.resp_is_chunked = true;
        stream.resp_chunk_fsm = http_internal::new_chunk_fsm_decoder();
        stream.resp_mode = proxy::StreamBodyMode.RawTunnel;
        stream.resp_remaining = 0;
        stream.resp_done = false;
        stream.upstream_keep_alive = ka_ok;
        guard ensure_h2_stream_relay_buf(w, stream) else { return false; }
    } else if meta.content_len > 0 {
        stream.resp_is_chunked = false;
        stream.resp_mode = proxy::StreamBodyMode.FixedLength;
        stream.resp_remaining = meta.content_len;
        stream.resp_done = false;
        stream.upstream_keep_alive = ka_ok;
    } else {
        stream.resp_is_chunked = false;
        stream.resp_mode = proxy::StreamBodyMode.UntilEof;
        stream.resp_remaining = 0;
        stream.resp_done = false;
        stream.upstream_keep_alive = false;
        guard ensure_h2_stream_relay_buf(w, stream) else { return false; }
    }
    let ri = stream.relay_buf_idx as i64;
    if ri >= 0 && ri < w.relay_bufs.len {
        w.relay_bufs[ri].resp_mode = stream.resp_mode;
        w.relay_bufs[ri].resp_remaining = stream.resp_remaining;
        w.relay_bufs[ri].resp_done = stream.resp_done;
    }
    return true;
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
    stream.interim_1xx_count = goose_core::add_sat_i64(stream.interim_1xx_count, 1) as u8;
    let rbi = stream.upstream_rx_buf_idx as i64;
    if rbi >= 0 && rbi < w.io_16k_bufs.len {
        w.io_16k_bufs[rbi].data.compact_wire_buffer(meta.consumed);
    }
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

    let rbi = stream.upstream_rx_buf_idx as i64;
    if rbi >= 0 && rbi < w.io_16k_bufs.len {
        w.io_16k_bufs[rbi].data.compact_wire_buffer(meta.consumed);
    }
    guard drain_h2_session_into_slabs(w, slot) else { return RespHeadStep.AbortConn; }
    stream.resp_head_parsed = true;
    stream.resp_head_sent = true;
    stream.last_resp_status = meta.status_code;
    guard apply_h2_stream_resp_framing(w, stream, meta, is_empty) else { return RespHeadStep.Fail502; }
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
    let rbi = stream.upstream_rx_buf_idx as i64;
    if rbi < 0 || rbi >= w.io_16k_bufs.len || w.io_16k_bufs[rbi].data.len == 0 {
        return if stream_upstream_plaintext_drained_len(w, stream, 0) {
            RespHeadStep.Fail502
        } else {
            RespHeadStep.Pending
        };
    }
    let urx .= w.io_16k_bufs[rbi].data;
    let urx_len = urx.len;
    var meta = dataplane_internal::UpstreamSpillHeadMeta { .. };
    let rc = parse_h2_upstream_head(
        urx[..], stream.req_method[..], w.tmp_hdrs_scratch, out_hdrs, out_arena, meta,
    );
    if rc == 0 {
        let tls_pending = stream.has_upstream_tls && stream.upstream_tls_more_in;
        if (stream.upstream_eof && !tls_pending) ||
           urx_len >= H2_MAX_UPSTREAM_HEADER_BYTES {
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
    var out_arena = http::OverflowArena { .. };
    defer http::reset_overflow_arena(out_arena);

    for _ in H2_MAX_HEADER_FRAMES_PER_HEAD {
        let st = process_one_h2_stream_resp_head(
            w, snap, slot, stream_idx, w.up_head_scratch.headers, out_arena,
        );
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

checkfree fn feed_h2_stream_upstream_resp(
    w:      dataplane::WorkerRuntime&,
    stream: dataplane::H2StreamSlot&,
    moved:  bool&,
) -> bool {
    moved = false;
    guard ensure_h2_stream_relay_buf(w, stream) else { return false; }
    let ri = stream.relay_buf_idx as i64;
    guard ri >= 0 && ri < w.relay_bufs.len else { return false; }
    let rel .= w.relay_bufs[ri];
    let rbi = stream.upstream_rx_buf_idx as i64;
    if rbi < 0 || rbi >= w.io_16k_bufs.len {
        if stream_upstream_plaintext_drained_len(w, stream, 0) && !rel.resp_done {
            guard rel.resp_mode == proxy::StreamBodyMode.UntilEof else { return false; }
            rel.resp_done = true;
            stream.resp_done = true;
            moved = true;
        }
        return true;
    }
    let urx .= w.io_16k_bufs[rbi].data;
    if !stream.resp_is_chunked {
        let ok = feed_stream_unframed_resp_buf(w, stream, urx, rel, moved);
        stream.resp_done = rel.resp_done;
        stream.resp_remaining = rel.resp_remaining;
        return ok;
    }
    while urx.len > 0 && !rel.resp_done {
        let rc = feed_one_stream_chunked_resp_slice_buf(stream, urx, rel, moved);
        if rc < 0 { return false; }
        stream.resp_chunk_stalled = (rc == 0);
        if rc != 1 { break; }
    }
    stream.resp_done = rel.resp_done;
    return !stream_upstream_plaintext_drained_len(w, stream, urx.len) || rel.resp_done;
}

checkfree fn send_next_h2_resp_chunk(
    w:      dataplane::WorkerRuntime&,
    slot:   dataplane::ConnSlot&,
    stream: dataplane::H2StreamSlot&,
) -> i32 {
    if h2_conn_has_tx_backpressure(slot) || stream.h2_send_window_stalled {
        return 0;
    }
    let ri = stream.relay_buf_idx as i64;
    guard ri >= 0 && ri < w.relay_bufs.len else { return 0; }
    let rel .= w.relay_bufs[ri];
    let slice = proxy::relay_drain_to_client(rel);
    let total_unread = max(0, rel.u2c.buf.len - rel.u2c.read_pos);
    let is_tail = rel.resp_done && slice.len == total_unread;
    if slice.len == 0 && !is_tail { return 0; }

    let sent, ok = http2::h2_edge_send_data(
        slot.h2_sess, stream.stream_id, slice, is_tail,
    );
    if sent > 0 {
        stream.bytes_sent = goose_core::add_sat_u64(stream.bytes_sent, sent as u64);
        let _ = proxy::relay_advance_client(rel, sent);
    }
    guard ok else { return -1; }
    if sent == 0 && slice.len > 0 {
        mark_h2_stream_window_stalled(slot, stream);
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

checkfree fn drain_relay_c2u_to_upstream_tx(w: dataplane::WorkerRuntime&, stream: dataplane::H2StreamSlot&) -> bool {
    let ri = stream.relay_buf_idx as i64;
    guard ri >= 0 && ri < w.relay_bufs.len else { return false; }
    let rel .= w.relay_bufs[ri];
    let first_chunk = proxy::relay_drain_to_upstream(rel);
    guard first_chunk.len > 0 else { return false; }
    guard ensure_h2_stream_tx_buf(w, stream) else { return false; }
    let tbi = stream.upstream_tx_buf_idx as i64;
    guard tbi >= 0 && tbi < w.io_16k_bufs.len else { return false; }
    let utx .= w.io_16k_bufs[tbi].data;
    var activity = false;
    while utx.len < utx.cap {
        let to_up = proxy::relay_drain_to_upstream(rel);
        guard to_up.len > 0 else { break; }
        let rem_cap = utx.cap - utx.len;
        let take = min(to_up.len, rem_cap);
        guard take > 0 && take <= to_up.len && utx.try_append(to_up[..take]) else {
            break;
        }
        let _ = proxy::relay_advance_upstream(rel, take);
        activity = true;
    }
    return activity;
}

fn pump_h2_stream_buffered_rx(w: dataplane::WorkerRuntime&, stream: dataplane::H2StreamSlot&) -> bool {
    let want_rx = stream.upstream_readable || stream.upstream_hup ||
        (stream.has_upstream_tls && stream.upstream_tls_more_in);
    guard want_rx else { return true; }
    guard ensure_h2_stream_rx_buf(w, stream) else { return false; }
    let rbi = stream.upstream_rx_buf_idx as i64;
    guard rbi >= 0 && rbi < w.io_16k_bufs.len else { return false; }
    let urx .= w.io_16k_bufs[rbi].data;
    let prev_rx = urx.len;
    let ok = pump_stream_upstream_rx_buf(w, stream, urx);
    if ok && (urx.len > prev_rx || stream.upstream_eof) {
        stream.resp_chunk_stalled = false;
    }
    return ok;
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
    var tx_ok_pre = pump_h2_stream_tx_to_upstream(w, stream);
    guard drain_h2_req_body_slabs_to_relay(w, stream, activity, tx_ok_pre) else {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_REQUEST, "Bad Request",
            dataplane::TelemetryOutcomeFlag.Normal, now_ns,
        );
        return false;
    }
    if drain_relay_c2u_to_upstream_tx(w, stream) { activity = true; }
    if stream.req_end_seen && !stream.req_end_flushed && stream.req_body_bytes == 0 {
        guard drain_h2_req_body_slabs_to_relay(w, stream, activity, tx_ok_pre) else {
            fail_h2_stream_upstream(
                w, snap, dec, stream_idx, rfc::STATUS_BAD_REQUEST, "Bad Request",
                dataplane::TelemetryOutcomeFlag.Normal, now_ns,
            );
            return false;
        }
        if drain_relay_c2u_to_upstream_tx(w, stream) { activity = true; }
    }
    let rx_ok = (rx_mode == H2RxPressure.Backpressured) || pump_h2_stream_buffered_rx(w, stream);
    let tx_ok = tx_ok_pre && pump_h2_stream_tx_to_upstream(w, stream);
    let has_rx_data = dataplane_internal::stream_io_len(w, stream.upstream_rx_buf_idx) > 0;
    guard rx_ok && (tx_ok || has_rx_data || stream.resp_head_parsed) else {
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
    let c_idx = stream.conn_idx;
    let sid = stream.stream_id;
    let req_end = stream.req_end_seen;
    let p_idx = stream.pool_idx;
    let t_idx = stream.target_idx;
    let orphaned = stream.indices_orphaned;
    let rstart = stream.req_start_ns;
    let sc = stream.last_resp_status;
    let urx_empty = dataplane_internal::stream_io_len(w, stream.upstream_rx_buf_idx) == 0;
    let utx_empty = dataplane_internal::stream_io_len(w, stream.upstream_tx_buf_idx) == 0;
    let ri = stream.relay_buf_idx as i64;
    let rings_empty = ri < 0 || ri >= w.relay_bufs.len || (
        proxy::relay_drain_to_upstream(w.relay_bufs[ri]).len == 0 &&
        proxy::relay_drain_to_client(w.relay_bufs[ri]).len == 0
    );
    let can_pool = stream_can_pool_upstream_flags(
        w,
        stream,
        StreamPoolFlags {
            req_body_empty: stream.req_body_bytes == 0,
            req_done:       stream.req_done,
            resp_done:      stream.resp_done,
            urx_empty:      urx_empty,
            utx_empty:      utx_empty,
            rings_empty:    rings_empty,
        },
    );
    let end_mode = if can_pool {
        dataplane::UpstreamEndMode.ReleaseToPool
    } else {
        dataplane::UpstreamEndMode.CloseSocket
    };
    emit_h2_stream_access_log(w, snap, stream, sc, 0, "", now_ns);
    close_h2_stream_slot(w, snap, stream_idx, end_mode, now_ns);
    // RFC 9113 Section 8.1: send RST_STREAM(NO_ERROR) when early origin response finishes before client END_STREAM.
    let ci: i64 = c_idx;
    if !req_end && ci >= 0 && ci < w.conns.len && w.conns[ci].in_use {
        let _ = http2::h2_edge_reset_stream(w.conns[ci].h2_sess, sid, rfc::H2_ERR_NO_ERROR);
        let _ = drain_h2_session_or_abort(w, snap, c_idx, now_ns);
    }
    dataplane_internal::record_stream_upstream_success(
        w, snap, p_idx, t_idx, orphaned, rstart, sc, now_ns,
    );
}

fn try_direct_h2_fixed_resp_send(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    slot:     dataplane::ConnSlot&,
    stream:   dataplane::H2StreamSlot&,
    activity: bool&,
    now_ns:   u64,
) -> i32 {
    guard !stream.resp_is_chunked &&
        stream.resp_mode == proxy::StreamBodyMode.FixedLength &&
        stream.relay_buf_idx < 0 else {
        return 0;
    }
    let rbi = stream.upstream_rx_buf_idx as i64;
    if !h2_conn_has_tx_backpressure(slot) && !stream.h2_send_window_stalled &&
        !stream.resp_done && rbi >= 0 && rbi < w.io_16k_bufs.len {
        let urx .= w.io_16k_bufs[rbi].data;
        let urx_len = urx.len;
        let take = min(urx_len, stream.resp_remaining);
        if take > 0 && take <= urx_len {
            let is_tail = take == stream.resp_remaining;
            let sent, ok = http2::h2_edge_send_data(
                slot.h2_sess, stream.stream_id, urx[..take], is_tail,
            );
            if sent > 0 {
                stream.bytes_sent = goose_core::add_sat_u64(stream.bytes_sent, sent as u64);
                urx.compact_wire_buffer(sent);
                stream.resp_remaining = goose_core::sub_sat_i64(stream.resp_remaining, sent);
                stream.resp_done = stream.resp_done || stream.resp_remaining == 0;
                activity = true;
            }
            if !ok {
                let _ = drain_h2_session_or_abort(w, snap, stream.conn_idx, now_ns);
                return -1;
            }
            if sent == 0 {
                mark_h2_stream_window_stalled(slot, stream);
            } else if is_tail && sent == take {
                stream.resp_fin_sent = true;
            }
            guard drain_h2_session_or_abort(w, snap, stream.conn_idx, now_ns) else { return -1; }
        }
    }
    let rem_urx = dataplane_internal::stream_io_len(w, stream.upstream_rx_buf_idx);
    if stream_upstream_plaintext_drained_len(w, stream, rem_urx) && !stream.resp_done {
        return -1;
    }
    if stream.resp_done && !stream.resp_fin_sent &&
        !h2_conn_has_tx_backpressure(slot) && !stream.h2_send_window_stalled {
        let _, ok_f = http2::h2_edge_send_data(slot.h2_sess, stream.stream_id, "", true);
        if !ok_f {
            let _ = drain_h2_session_or_abort(w, snap, stream.conn_idx, now_ns);
            return -1;
        }
        stream.resp_fin_sent = true;
        guard drain_h2_session_or_abort(w, snap, stream.conn_idx, now_ns) else { return -1; }
    }
    return 1;
}

checkfree fn spill_scratch_to_h2_stream_rx(
    w:      dataplane::WorkerRuntime&,
    stream: dataplane::H2StreamSlot&,
    off:    i64,
    end:    i64,
) -> bool {
    guard end > off else { return true; }
    guard ensure_h2_stream_rx_buf(w, stream) else { return false; }
    let rbi = stream.upstream_rx_buf_idx as i64;
    guard rbi >= 0 && rbi < w.io_16k_bufs.len &&
        off >= 0 && end <= w.io_scratch.len else { return false; }
    return w.io_16k_bufs[rbi].data.try_append(w.io_scratch[off..end]);
}

fn fail_h2_stream_after_drain(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    conn_idx:   i32,
    stream_idx: i32,
    now_ns:     u64,
) {
    let _ = drain_h2_session_or_abort(w, snap, conn_idx, now_ns);
    let si: i64 = stream_idx;
    if si >= 0 && si < w.h2_streams.len && w.h2_streams[si].in_use {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
    }
}

fn send_h2_fast_scratch_body(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    slot:       dataplane::ConnSlot&,
    stream:     dataplane::H2StreamSlot&,
    stream_idx: i32,
    n:          i64,
    body_off:   i64&,
    now_ns:     u64,
) -> bool {
    let start = body_off;
    let avail = n - start;
    let take = min(avail, stream.resp_remaining);
    let end = start + take;
    guard take > 0 && start >= 0 && end >= start && end <= n &&
        end <= w.io_scratch.len else { return true; }
    let is_tail = take == stream.resp_remaining;
    let scratch_slice = w.io_scratch[..];
    guard start >= 0 && start <= end && end <= scratch_slice.len else { return true; }
    let body_view = scratch_slice[start..end];
    let sent, ok_d = http2::h2_edge_send_data(
        slot.h2_sess, stream.stream_id, body_view, is_tail,
    );
    if sent > 0 {
        stream.bytes_sent = goose_core::add_sat_u64(stream.bytes_sent, sent as u64);
        body_off += sent;
        stream.resp_remaining = goose_core::sub_sat_i64(stream.resp_remaining, sent);
        stream.resp_done = stream.resp_done || stream.resp_remaining == 0;
    }
    if !ok_d {
        fail_h2_stream_after_drain(w, snap, dec, stream.conn_idx, stream_idx, now_ns);
        return false;
    }
    if sent == 0 {
        mark_h2_stream_window_stalled(slot, stream);
    } else if is_tail && sent == take {
        stream.resp_fin_sent = true;
    }
    return true;
}

fn try_send_compressed_h2_fast_resp(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    slot:       dataplane::ConnSlot&,
    stream:     dataplane::H2StreamSlot&,
    stream_idx: i32,
    meta:       const dataplane_internal::UpstreamSpillHeadMeta&,
    out_arena:  http::OverflowArena&,
    n:          i64,
    now_ns:     u64,
) -> i32 {
    let enc = stream.preferred_encoding;
    guard snap.runtime.compression.enabled &&
        enc != dataplane::ResponseEncoding.Identity &&
        meta.content_len > 0 &&
        meta.consumed >= 0 &&
        meta.consumed + meta.content_len <= n &&
        meta.consumed + meta.content_len <= w.io_scratch.len else {
        return 0;
    }
    guard dataplane_internal::is_response_compressible_spill(
        snap.runtime.compression, stream.req_method[..], meta.status_code,
        w.up_head_scratch.headers, out_arena, meta.content_len,
    ) else {
        return 0;
    }
    let body_start = meta.consumed;
    let body_end = body_start + meta.content_len;
    var comp_buf: u8[>..] = [];
    defer comp_buf.clear();
    let scratch_slice = w.io_scratch[..];
    guard body_start >= 0 && body_start <= body_end && body_end <= scratch_slice.len else {
        return 0;
    }
    let body_view = scratch_slice[body_start..body_end];
    guard dataplane_internal::compress_response_body(
        enc, snap.runtime.compression.level, body_view, comp_buf,
    ) && comp_buf.len < meta.content_len else {
        return 0;
    }
    guard dataplane_internal::apply_compressed_response_headers_spill(
        enc, comp_buf.len, w.up_head_scratch.headers, out_arena,
    ) else {
        return 0;
    }
    guard http2::h2_edge_send_headers_spill(
        slot.h2_sess, stream.stream_id, meta.status_code,
        w.up_head_scratch.headers, out_arena, false,
    ) else {
        if drain_h2_session_into_slabs(w, slot) {
            fail_h2_stream_upstream(
                w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
                dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
            );
        } else {
            close_h2_conn_and_streams(w, snap, stream.conn_idx, now_ns);
        }
        return -1;
    }
    stream.resp_head_parsed = true;
    stream.resp_head_sent = true;
    stream.last_resp_status = meta.status_code;
    guard apply_h2_stream_resp_framing(w, stream, meta, true) else {
        close_h2_conn_and_streams(w, snap, stream.conn_idx, now_ns);
        return -1;
    }
    let sent, ok_d = http2::h2_edge_send_data(slot.h2_sess, stream.stream_id, comp_buf[..], true);
    if sent > 0 {
        stream.bytes_sent = goose_core::add_sat_u64(stream.bytes_sent, sent as u64);
    }
    if !ok_d || sent != comp_buf.len {
        fail_h2_stream_after_drain(w, snap, dec, stream.conn_idx, stream_idx, now_ns);
        return -1;
    }
    stream.resp_fin_sent = true;
    if body_end < n && !spill_scratch_to_h2_stream_rx(w, stream, body_end, n) {
        fail_h2_stream_after_drain(w, snap, dec, stream.conn_idx, stream_idx, now_ns);
        return -1;
    }
    guard drain_h2_session_or_abort(w, snap, stream.conn_idx, now_ns) else { return -1; }
    return 1;
}

checkfree fn append_h2_proxy_policy_headers_no_spill(
    snap:         const state::RuntimeSnapshot&,
    listener_idx: i32,
    status_code:  i32,
    scan:         const dataplane_internal::FastH1RespScan&,
    out_hdrs:     http::HeaderMap&,
) -> bool {
    let via_name = dataplane_internal::resolve_via_name(snap);
    var via_val: u8[..48] = [];
    guard via_val.try_append("1.1 ") && via_val.try_append(via_name) else { return false; }
    guard http::append_header(out_hdrs, "via", via_val[..]) else { return false; }
    if !scan.has_server {
        guard http::append_header(out_hdrs, "server", via_name) else { return false; }
    }
    if !proxy::is_interim_1xx_status(status_code) && !scan.has_altsvc &&
       listener_idx >= 0 && listener_idx < snap.listeners.len {
        var altsvc: u8[..64] = [];
        dataplane_internal::format_listener_altsvc_value(snap.listeners[listener_idx], altsvc);
        if altsvc.len > 0 {
            guard http::append_header(out_hdrs, "alt-svc", altsvc[..]) else { return false; }
        }
    }
    return true;
}

fn build_fast_h2_resp_headers(
    snap:         const state::RuntimeSnapshot&,
    listener_idx: i32,
    status_code:  i32,
    scan:         const dataplane_internal::FastH1RespScan&,
    src_hdrs:     const http::HeaderMap&,
    out_hdrs:     http::HeaderMap&,
) -> bool {
    http::reset_for_keep_alive(out_hdrs);
    for &ent in src_hdrs.entries {
        let hn = http::entry_name(src_hdrs, ent);
        if http::is_hop_by_hop_header_name(hn) { continue; }
        let hv = http::entry_value(src_hdrs, ent);
        guard http::append_header(out_hdrs, hn, hv) else { return false; }
    }
    return append_h2_proxy_policy_headers_no_spill(snap, listener_idx, status_code, scan, out_hdrs);
}

fn send_h2_fast_no_spill_headers(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    slot:       dataplane::ConnSlot&,
    stream:     dataplane::H2StreamSlot&,
    stream_idx: i32,
    sc:         i32,
    is_empty:   bool,
    now_ns:     u64,
) -> bool {
    var sent_hdrs = http2::h2_edge_send_headers(
        slot.h2_sess, stream.stream_id, sc, w.up_head_scratch.headers, is_empty,
    );
    if !sent_hdrs {
        if !pump_h2_tx_to_tls(w, slot) {
            close_h2_conn_and_streams(w, snap, stream.conn_idx, now_ns);
            return false;
        }
        sent_hdrs = http2::h2_edge_send_headers(
            slot.h2_sess, stream.stream_id, sc, w.up_head_scratch.headers, is_empty,
        );
    }
    guard sent_hdrs else {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return false;
    }
    return true;
}

fn finish_h2_fast_scratch_send(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    slot:       dataplane::ConnSlot&,
    stream:     dataplane::H2StreamSlot&,
    stream_idx: i32,
    meta:       const dataplane_internal::UpstreamSpillHeadMeta&,
    is_empty:   bool,
    n:          i64,
    now_ns:     u64,
) -> i32 {
    stream.resp_head_parsed = true;
    stream.resp_head_sent = true;
    stream.last_resp_status = meta.status_code;
    guard apply_h2_stream_resp_framing(w, stream, meta, is_empty) else {
        close_h2_conn_and_streams(w, snap, stream.conn_idx, now_ns);
        return -1;
    }
    var body_off = meta.consumed;
    if is_empty {
        stream.resp_fin_sent = true;
    } else if !send_h2_fast_scratch_body(w, snap, dec, slot, stream, stream_idx, n, body_off, now_ns) {
        return -1;
    }
    if body_off < n && !spill_scratch_to_h2_stream_rx(w, stream, body_off, n) {
        fail_h2_stream_after_drain(w, snap, dec, stream.conn_idx, stream_idx, now_ns);
        return -1;
    }
    return 1;
}

fn try_send_fast_h2_no_spill_scratch_resp(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    slot:       dataplane::ConnSlot&,
    stream:     dataplane::H2StreamSlot&,
    stream_idx: i32,
    n:          i64,
    now_ns:     u64,
) -> i32 {
    let hdr_end = goose_core::fast_find_crlfcrlf(w.io_scratch[..n]);
    guard hdr_end >= 0 else { return 0; }
    let local_end = goose_core::add_sat_i64(hdr_end, H2_CRLF_TERM_LEN);
    guard local_end > 0 && local_end <= n && local_end <= 8192 else { return 0; }
    http::reset_for_keep_alive(w.tmp_hdrs_scratch);
    guard http::parse_response_headers(
        w.io_scratch[..local_end], w.tmp_hdrs_scratch, false,
    ) == http::HeaderParseError.None else {
        return 0;
    }
    let sc = w.tmp_hdrs_scratch.status_code;
    guard !proxy::is_interim_1xx_status(sc) && sc != rfc::STATUS_SWITCHING_PROTOCOLS &&
        !rfc::is_empty_body_status(sc) && !stream.req_method[..].eq_ascii_fold("HEAD") else {
        return 0;
    }
    let scan = dataplane_internal::scan_fast_h1_upstream_headers(w.tmp_hdrs_scratch);
    guard scan.can_fast && scan.has_cl && scan.cl_val >= 0 else { return 0; }
    guard !snap.runtime.compression.enabled ||
        stream.preferred_encoding == dataplane::ResponseEncoding.Identity else {
        return 0;
    }
    guard build_fast_h2_resp_headers(
        snap, slot.listener_idx, sc, scan, w.tmp_hdrs_scratch, w.up_head_scratch.headers,
    ) else {
        return 0;
    }
    let is_h10 = w.tmp_hdrs_scratch.http_major == 1 && w.tmp_hdrs_scratch.http_minor == 0;
    var meta = dataplane_internal::UpstreamSpillHeadMeta { .. };
    meta.status_code = sc;
    meta.consumed = local_end;
    meta.content_len = scan.cl_val;
    meta.is_sse = scan.is_sse;
    meta.keep_alive = !scan.conn_close && (!is_h10 || scan.conn_ka);
    let is_empty = meta.content_len == 0;
    guard send_h2_fast_no_spill_headers(
        w, snap, dec, slot, stream, stream_idx, meta.status_code, is_empty, now_ns,
    ) else {
        return -1;
    }
    return finish_h2_fast_scratch_send(
        w, snap, dec, slot, stream, stream_idx, meta, is_empty, n, now_ns,
    );
}

// Fast scratch-direct upstream RX + head parse + FixedLength DATA send without allocating
// an `io_16k_bufs` slot when the response completes in a single read.
// Returns `1` (handled), `0` (spilled / fall back to buffered path), or `-1` (failed/closed).
fn try_fast_h2_scratch_rx_and_send(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    slot:       dataplane::ConnSlot&,
    stream_idx: i32,
    activity:   bool&,
    now_ns:     u64,
) -> i32 {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h2_streams.len else { return -1; }
    let stream .= w.h2_streams[si];
    guard !stream.has_upstream_tls &&
        stream.upstream_rx_buf_idx < 0 &&
        stream.upstream_tx_buf_idx < 0 &&
        stream.relay_buf_idx < 0 &&
        !stream.resp_head_parsed &&
        stream.req_done &&
        stream.req_body_bytes == 0 &&
        stream.req_end_flushed &&
        !h2_conn_has_tx_backpressure(slot) else {
        return 0;
    }
    if !stream.upstream_readable && !stream.upstream_hup {
        return 1;
    }
    let n = net::tcp_recv_nonblocking_slice(stream.upstream_fd, w.io_scratch[..]);
    if n == -2 { return 1; }
    if n < 0 {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return -1;
    }
    if n == 0 {
        stream.upstream_eof = true;
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return -1;
    }
    guard n <= w.io_scratch.len else { return -1; }
    activity = true;
    let fast_no_spill = try_send_fast_h2_no_spill_scratch_resp(
        w, snap, dec, slot, stream, stream_idx, n, now_ns,
    );
    if fast_no_spill != 0 {
        return fast_no_spill;
    }
    var meta = dataplane_internal::UpstreamSpillHeadMeta { .. };
    var out_arena = http::OverflowArena { .. };
    defer http::reset_overflow_arena(out_arena);
    let rc = parse_h2_upstream_head(
        w.io_scratch[..n], stream.req_method[..], w.tmp_hdrs_scratch,
        w.up_head_scratch.headers, out_arena, meta,
    );
    if rc == 0 {
        guard spill_scratch_to_h2_stream_rx(w, stream, 0, n) else {
            fail_h2_stream_upstream(
                w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
                dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
            );
            return -1;
        }
        return 1;
    }
    if rc < 0 || meta.status_code == rfc::STATUS_SWITCHING_PROTOCOLS {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return -1;
    }
    if proxy::is_interim_1xx_status(meta.status_code) || meta.is_chunked || meta.content_len < 0 {
        guard spill_scratch_to_h2_stream_rx(w, stream, 0, n) else {
            fail_h2_stream_upstream(
                w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
                dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
            );
            return -1;
        }
        return 0;
    }
    guard append_h2_proxy_policy_headers(
        snap, slot.listener_idx, meta.status_code, w.up_head_scratch.headers, out_arena,
    ) else {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return -1;
    }
    let is_empty = stream.req_method[..].eq_ascii_fold("HEAD") ||
        rfc::is_empty_body_status(meta.status_code) || meta.content_len == 0;
    if !is_empty && snap.runtime.compression.enabled &&
        stream.preferred_encoding != dataplane::ResponseEncoding.Identity {
        let comp_rc = try_send_compressed_h2_fast_resp(
            w, snap, dec, slot, stream, stream_idx, meta, out_arena, n, now_ns,
        );
        if comp_rc != 0 { return comp_rc; }
    }
    var sent_hdrs = http2::h2_edge_send_headers_spill(
        slot.h2_sess, stream.stream_id, meta.status_code,
        w.up_head_scratch.headers, out_arena, is_empty,
    );
    if !sent_hdrs {
        if !pump_h2_tx_to_tls(w, slot) {
            close_h2_conn_and_streams(w, snap, stream.conn_idx, now_ns);
            return -1;
        }
        sent_hdrs = http2::h2_edge_send_headers_spill(
            slot.h2_sess, stream.stream_id, meta.status_code,
            w.up_head_scratch.headers, out_arena, is_empty,
        );
    }
    guard sent_hdrs else {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return -1;
    }
    return finish_h2_fast_scratch_send(
        w, snap, dec, slot, stream, stream_idx, meta, is_empty, n, now_ns,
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
    let direct_rc = try_direct_h2_fixed_resp_send(w, snap, slot, stream, activity, now_ns);
    if direct_rc > 0 { return true; }
    if direct_rc < 0 {
        if si < w.h2_streams.len && w.h2_streams[si].in_use {
            fail_h2_stream_upstream(
                w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
                dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
            );
        }
        return false;
    }
    var moved = false;
    let feed_ok = feed_h2_stream_upstream_resp(w, stream, moved);
    guard pump_h2_stream_resp_to_session(w, snap, slot, stream, now_ns) else {
        if si < w.h2_streams.len && w.h2_streams[si].in_use {
            fail_h2_stream_upstream(
                w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
                dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
            );
        }
        return false;
    }
    guard feed_ok else {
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
    let fast_rc = try_fast_h2_scratch_rx_and_send(w, snap, dec, slot, stream_idx, activity, now_ns);
    if fast_rc < 0 { return; }
    if fast_rc == 0 {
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
    }
    if stream.resp_fin_sent {
        finish_h2_stream_relay(w, snap, stream_idx, now_ns);
        return;
    }
    if activity {
        stream.deadline_ns = calc_h2_stream_relay_deadline(snap, stream, now_ns);
    }
}

fn handle_h2_stream_deadline_expired(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    stream_idx: i32,
    stream:     dataplane::H2StreamSlot&,
    now_ns:     u64,
) -> bool {
    if stream.stage == dataplane::H2StreamStage.RelayBody && !stream.req_done && !stream.req_end_seen {
        let brc = eval_req_body_budget(
            snap, stream.req_body_start_ns, stream.req_body_window_start_ns,
            stream.req_body_window_bytes, now_ns,
        );
        if brc == 0 {
            stream.deadline_ns = calc_h2_stream_relay_deadline(snap, stream, now_ns);
            return true;
        }
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_REQUEST_TIMEOUT, "Request Timeout",
            dataplane::TelemetryOutcomeFlag.Normal, now_ns,
        );
        return false;
    }
    let is_dial = stream.stage == dataplane::H2StreamStage.ConnectUpstream ||
        stream.stage == dataplane::H2StreamStage.UpstreamTlsHandshake;
    let sc = if is_dial { rfc::STATUS_BAD_GATEWAY } else { rfc::STATUS_GATEWAY_TIMEOUT };
    fail_h2_stream_upstream(
        w, snap, dec, stream_idx, sc, rfc::status_phrase(sc),
        dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
    );
    return false;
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
    let allow_drain_first = stream.stage == dataplane::H2StreamStage.RelayBody &&
        !stream.resp_done &&
        (stream.upstream_readable || dataplane_internal::stream_io_len(w, stream.upstream_rx_buf_idx) > 0);
    if stream.upstream_err && !allow_drain_first {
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
        guard handle_h2_stream_deadline_expired(w, snap, dec, stream_idx, stream, now_ns) else {
            return;
        }
    } else if stream.stage == dataplane::H2StreamStage.RelayBody && !stream.req_done && !stream.req_end_seen {
        let brc = eval_req_body_budget(
            snap, stream.req_body_start_ns, stream.req_body_window_start_ns,
            stream.req_body_window_bytes, now_ns,
        );
        if brc < 0 {
            fail_h2_stream_upstream(
                w, snap, dec, stream_idx, rfc::STATUS_REQUEST_TIMEOUT, "Request Timeout",
                dataplane::TelemetryOutcomeFlag.Normal, now_ns,
            );
            return;
        }
        if brc == 0 {
            stream.deadline_ns = calc_h2_stream_relay_deadline(snap, stream, now_ns);
        }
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
