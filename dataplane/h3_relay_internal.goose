// SPDX-License-Identifier: Apache-2.0

// Internal HTTP/3 upstream response head/body translation and bidirectional stream step driver.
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
import .h2_relay_internal;
import .h3_slot_internal;
import .h3_wire_internal;
import .h3_upstream_internal;

namespace core = wing_core;
namespace http = wing_http;
namespace http3 = wing_http3;
namespace proxy = wing_proxy;
namespace rfc = wing_rfc;

fn emit_final_h3_stream_resp_head(
    w:          dataplane::WorkerRuntime&,
    snap:       const state::RuntimeSnapshot&,
    stream_idx: i32,
    meta:       const dataplane_internal::UpstreamSpillHeadMeta&,
    out_hdrs:   http::HeaderMap&,
    out_arena:  http::OverflowArena&,
) -> RespHeadStep {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h3_streams.len else { return RespHeadStep.Invalid; }
    let stream .= w.h3_streams[si];
    let ci: i64 = stream.h3_conn_slot;
    guard ci >= 0 && ci < w.h3_conns.len && w.h3_conns[ci].in_use &&
        w.h3_conns[ci].h3_opened else {
        return RespHeadStep.Invalid;
    }
    guard append_h2_proxy_policy_headers(
        snap, stream.listener_idx, meta.status_code, out_hdrs, out_arena,
    ) else {
        return RespHeadStep.Fail502;
    }

    let is_empty = stream.req_method[..] == "HEAD" || meta.status_code == 204 ||
        meta.status_code == 304 || (!meta.is_chunked && meta.content_len == 0);
    guard ci < w.h3_conns.len && encode_h3_resp_headers_wire(
        w.h3_conns[ci].h3_sess, meta.status_code, out_hdrs, out_arena, w.h3_wire_scratch,
    ) else {
        return RespHeadStep.Fail502;
    }

    let ok_q = queue_h3_stream_tx_bytes(w, stream_idx, w.h3_wire_scratch[..], is_empty);
    w.h3_wire_scratch.clear();
    guard ok_q else { return RespHeadStep.Invalid; }

    let rxi = stream.upstream_rx_buf_idx as i64;
    let ri = stream.relay_buf_idx as i64;
    guard rxi >= 0 && rxi < w.io_16k_bufs.len && ri >= 0 && ri < w.relay_bufs.len else {
        return RespHeadStep.Invalid;
    }
    let rel .= w.relay_bufs[ri];
    w.io_16k_bufs[rxi].data.compact_wire_buffer(meta.consumed);
    stream.resp_head_parsed = true;
    stream.resp_head_sent = true;
    stream.last_resp_status = meta.status_code;
    apply_stream_resp_body_framing_common(stream, rel, meta, is_empty);
    return RespHeadStep.FinalSent;
}

fn emit_h3_interim_1xx_head(
    w:          dataplane::WorkerRuntime&,
    stream_idx: i32,
    meta:       const dataplane_internal::UpstreamSpillHeadMeta&,
    out_hdrs:   const http::HeaderMap&,
    out_arena:  const http::OverflowArena&,
) -> RespHeadStep {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h3_streams.len else { return RespHeadStep.Invalid; }
    let stream .= w.h3_streams[si];
    guard stream.interim_1xx_count < dataplane::CONN_MAX_INTERIM_1XX else {
        return RespHeadStep.Fail502;
    }
    if stream.h3_send_stalled || stream.tx_slab_bytes >= H3_STREAM_MAX_TX_SLAB_BYTES {
        return RespHeadStep.Pending;
    }
    let ci: i64 = stream.h3_conn_slot;
    guard ci >= 0 && ci < w.h3_conns.len && w.h3_conns[ci].in_use &&
        w.h3_conns[ci].h3_opened else {
        return RespHeadStep.Invalid;
    }
    guard encode_h3_resp_headers_wire(
        w.h3_conns[ci].h3_sess, meta.status_code, out_hdrs, out_arena, w.h3_wire_scratch,
    ) else {
        return RespHeadStep.Fail502;
    }
    let rxi = stream.upstream_rx_buf_idx as i64;
    guard rxi >= 0 && rxi < w.io_16k_bufs.len else { return RespHeadStep.Invalid; }
    stream.interim_1xx_count = goose_core::add_sat_i64(stream.interim_1xx_count, 1) as u8;
    w.io_16k_bufs[rxi].data.compact_wire_buffer(meta.consumed);
    let ok_q = queue_h3_stream_tx_bytes(w, stream_idx, w.h3_wire_scratch[..], false);
    w.h3_wire_scratch.clear();
    guard ok_q else { return RespHeadStep.Fail502; }
    return RespHeadStep.InterimSent;
}

fn process_one_h3_stream_resp_head(
    w:          dataplane::WorkerRuntime&,
    snap:       const state::RuntimeSnapshot&,
    stream_idx: i32,
    out_hdrs:   http::HeaderMap&,
    out_arena:  http::OverflowArena&,
) -> RespHeadStep {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h3_streams.len else { return RespHeadStep.Invalid; }
    let stream .= w.h3_streams[si];
    let rxi = stream.upstream_rx_buf_idx as i64;
    guard rxi >= 0 && rxi < w.io_16k_bufs.len else { return RespHeadStep.Invalid; }
    let urx .= w.io_16k_bufs[rxi].data;
    if urx.len == 0 {
        return if stream_upstream_plaintext_drained_len(w, stream, 0) {
            RespHeadStep.Fail502
        } else {
            RespHeadStep.Pending
        };
    }
    var meta = dataplane_internal::UpstreamSpillHeadMeta { .. };
    let rc = parse_h2_upstream_head(
        urx[..], stream.req_method[..], w.tmp_hdrs_scratch, out_hdrs, out_arena, meta,
    );
    if rc == 0 {
        let tls_pending = stream.has_upstream_tls && stream.upstream_tls_more_in;
        if (stream.upstream_eof && !tls_pending) ||
           urx.len >= H3_MAX_UPSTREAM_HEADER_BYTES {
            return RespHeadStep.Fail502;
        }
        return RespHeadStep.Pending;
    }
    if rc < 0 || meta.status_code == rfc::STATUS_SWITCHING_PROTOCOLS {
        return RespHeadStep.Fail502;
    }
    if proxy::is_interim_1xx_status(meta.status_code) {
        return emit_h3_interim_1xx_head(w, stream_idx, meta, out_hdrs, out_arena);
    }
    return emit_final_h3_stream_resp_head(w, snap, stream_idx, meta, out_hdrs, out_arena);
}

fn run_h3_stream_resp_head_loop(
    w:          dataplane::WorkerRuntime&,
    snap:       const state::RuntimeSnapshot&,
    stream_idx: i32,
) -> RespHeadStep {
    http::reset_for_keep_alive(w.up_head_scratch.headers);
    var arena = http::OverflowArena { .. };
    defer http::reset_overflow_arena(arena);

    for _ in 6 {
        let st = process_one_h3_stream_resp_head(w, snap, stream_idx, w.up_head_scratch.headers, arena);
        if st == RespHeadStep.InterimSent { continue; }
        return st;
    }
    return RespHeadStep.Pending;
}

fn process_h3_stream_response_head(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    stream_idx: i32,
    now_ns:     u64,
) -> bool {
    let st = run_h3_stream_resp_head_loop(w, snap, stream_idx);
    if st == RespHeadStep.Fail502 {
        fail_h3_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return false;
    }
    if st == RespHeadStep.Invalid {
        close_h3_stream_slot(w, snap, stream_idx, dataplane::UpstreamEndMode.CloseSocket, now_ns);
        return false;
    }
    let si: i64 = stream_idx;
    return si >= 0 && si < w.h3_streams.len && w.h3_streams[si].in_use;
}

checkfree fn feed_h3_stream_upstream_resp(
    w:      dataplane::WorkerRuntime&,
    stream: dataplane::H3StreamSlot&,
    moved:  bool&,
) -> bool {
    moved = false;
    let rxi = stream.upstream_rx_buf_idx as i64;
    let ri = stream.relay_buf_idx as i64;
    guard rxi >= 0 && rxi < w.io_16k_bufs.len && ri >= 0 && ri < w.relay_bufs.len else {
        return false;
    }
    let urx .= w.io_16k_bufs[rxi].data;
    let rel .= w.relay_bufs[ri];
    if !stream.resp_is_chunked {
        return feed_stream_unframed_resp_buf(w, stream, urx, rel, moved);
    }
    while urx.len > 0 && !rel.resp_done {
        let rc = feed_one_stream_chunked_resp_slice_buf(stream, urx, rel, moved);
        if rc < 0 { return false; }
        stream.resp_chunk_stalled = (rc == 0);
        if rc != 1 { break; }
    }
    return !stream_upstream_plaintext_drained_len(w, stream, urx.len) || rel.resp_done;
}

fn pump_h3_resp_u2c_to_tx_slabs(
    w:          dataplane::WorkerRuntime&,
    stream_idx: i32,
) -> bool {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h3_streams.len else { return false; }
    let stream .= w.h3_streams[si];
    let ri = stream.relay_buf_idx as i64;
    guard ri >= 0 && ri < w.relay_bufs.len else { return false; }
    let rel .= w.relay_bufs[ri];
    while stream.tx_slab_bytes < H3_STREAM_MAX_TX_SLAB_BYTES {
        let u2c_unread = proxy::relay_drain_to_client(rel);
        if u2c_unread.len == 0 { break; }
        w.h3_wire_scratch.clear();
        let take = min(u2c_unread.len, 4080);
        guard take > 0 && take <= u2c_unread.len else { break; }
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
        let _ = proxy::relay_advance_client(rel, take);
    }
    if rel.resp_done && proxy::incoming_slice(rel.u2c).len == 0 &&
       !stream.resp_fin_sent {
        stream.resp_fin_pending = true;
    }
    return pump_h3_stream_tx_to_quic(w, stream_idx) != H3TxFlushState.Closed;
}

fn finish_h3_stream_relay(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    stream_idx: i32,
    now_ns:     u64,
) {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h3_streams.len else { return; }
    let stream .= w.h3_streams[si];
    let p_idx = stream.pool_idx;
    let t_idx = stream.target_idx;
    let orphaned = stream.indices_orphaned;
    let rstart = stream.req_start_ns;
    let sc = stream.last_resp_status;
    let c_idx = stream.h3_conn_slot;
    let sid = stream.stream_id;
    let req_incomplete = !stream.req_end_seen;

    let ri = stream.relay_buf_idx as i64;
    var rings_empty = false;
    var r_req_done = false;
    var r_resp_done = false;
    if ri >= 0 && ri < w.relay_bufs.len {
        let rel .= w.relay_bufs[ri];
        rings_empty = proxy::relay_drain_to_upstream(rel).len == 0 &&
            proxy::relay_drain_to_client(rel).len == 0;
        r_req_done = rel.req_done;
        r_resp_done = rel.resp_done;
    }
    let can_pool = stream_can_pool_upstream_flags(
        w,
        stream,
        StreamPoolFlags {
            req_body_empty: stream.req_end_flushed && stream.req_body_bytes_queued == 0,
            req_done:       r_req_done,
            resp_done:      r_resp_done,
            urx_empty:      dataplane_internal::stream_io_len(w, stream.upstream_rx_buf_idx) == 0,
            utx_empty:      dataplane_internal::stream_io_len(w, stream.upstream_tx_buf_idx) == 0,
            rings_empty:    rings_empty,
        },
    );
    let end_mode = if can_pool {
        dataplane::UpstreamEndMode.ReleaseToPool
    } else {
        dataplane::UpstreamEndMode.CloseSocket
    };
    emit_h3_stream_access_log(w, snap, stream, sc, 0, "", now_ns);
    close_h3_stream_slot(w, snap, stream_idx, end_mode, now_ns);
    if req_incomplete && c_idx >= 0 && c_idx < w.h3_conns.len &&
       w.h3_conns[c_idx].in_use && w.h3_conns[c_idx].h3_opened {
        http3::h3_edge_reset_stream(w.h3_conns[c_idx].h3_sess, sid);
    }
    dataplane_internal::record_stream_upstream_success(
        w, snap, p_idx, t_idx, orphaned, rstart, sc, now_ns,
    );
}

fn pump_h3_c2u_upstream_phase(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    stream_idx: i32,
    req_moved:  bool&,
    now_ns:     u64,
) -> bool {
    guard stream_idx >= 0 && stream_idx < w.h3_streams.len else { return false; }
    let stream .= w.h3_streams[stream_idx];
    guard drain_h3_req_body_to_relay(w, stream, req_moved) else {
        fail_h3_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return false;
    }
    let ri = stream.relay_buf_idx as i64;
    let txi = stream.upstream_tx_buf_idx as i64;
    if ri >= 0 && ri < w.relay_bufs.len && txi >= 0 && txi < w.io_16k_bufs.len {
        let c2u_unread = proxy::relay_drain_to_upstream(w.relay_bufs[ri]);
        let utx .= w.io_16k_bufs[txi].data;
        let tx_free = utx.cap - utx.len;
        if c2u_unread.len > 0 && tx_free > 0 {
            let take = min(c2u_unread.len, tx_free);
            if take > 0 && take <= c2u_unread.len && utx.try_append(c2u_unread[..take]) {
                let _ = proxy::relay_advance_upstream(w.relay_bufs[ri], take);
                req_moved = true;
            }
        }
    }
    guard pump_h3_stream_tx_to_upstream(w, stream) else {
        fail_h3_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return false;
    }
    return true;
}

fn abort_h3_stream_post_head(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    stream_idx: i32,
    now_ns:     u64,
) {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h3_streams.len else { return; }
    let s .= w.h3_streams[si];
    guard s.in_use else { return; }
    let ci: i64 = s.h3_conn_slot;
    if ci >= 0 && ci < w.h3_conns.len && w.h3_conns[ci].in_use && w.h3_conns[ci].h3_opened {
        http3::h3_edge_reset_stream(w.h3_conns[ci].h3_sess, s.stream_id);
    }
    let sc = if s.resp_head_sent { s.last_resp_status } else { 0 };
    emit_h3_stream_access_log(w, snap, s, sc, 0, "h3_tx_abort", now_ns);
    close_h3_stream_slot(w, snap, stream_idx, dataplane::UpstreamEndMode.AbortFailure, now_ns);
}

fn pump_h3_u2c_downstream_phase(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    stream_idx: i32,
    resp_moved: bool&,
    now_ns:     u64,
) -> bool {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h3_streams.len else { return false; }
    let stream .= w.h3_streams[si];
    if !h3_stream_tx_pressured(stream) {
        guard pump_h3_stream_upstream_rx(w, stream) else {
            fail_h3_stream_upstream(
                w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
                dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
            );
            return false;
        }
    }
    if !stream.resp_head_parsed {
        guard process_h3_stream_response_head(w, snap, dec, stream_idx, now_ns) else {
            return false;
        }
        guard si < w.h3_streams.len && w.h3_streams[si].in_use else { return false; }
    }
    guard stream.resp_head_sent && !stream.resp_fin_sent else { return true; }
    guard feed_h3_stream_upstream_resp(w, stream, resp_moved) else {
        fail_h3_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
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
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    stream_idx: i32,
    now_ns:     u64,
) {
    var req_moved = false;
    guard pump_h3_c2u_upstream_phase(w, snap, dec, stream_idx, req_moved, now_ns) else { return; }
    var resp_moved = false;
    guard pump_h3_u2c_downstream_phase(w, snap, dec, stream_idx, resp_moved, now_ns) else { return; }

    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h3_streams.len else { return; }
    let stream .= w.h3_streams[si];
    if req_moved || resp_moved {
        stream.deadline_ns = calc_h3_stream_relay_deadline(snap, stream, now_ns);
    }
    let ri = stream.relay_buf_idx as i64;
    if stream.resp_fin_sent && stream.tx_slab_bytes == 0 && ri >= 0 && ri < w.relay_bufs.len &&
       w.relay_bufs[ri].resp_done && proxy::incoming_slice(w.relay_bufs[ri].u2c).len == 0 {
        finish_h3_stream_relay(w, snap, stream_idx, now_ns);
    }
}

inline fn h3_stream_is_pre_write_dial(s: const dataplane::H3StreamSlot&) -> bool {
    return s.stage == dataplane::H2StreamStage.ConnectUpstream ||
        s.stage == dataplane::H2StreamStage.UpstreamTlsHandshake ||
        (s.stage == dataplane::H2StreamStage.SendUpstreamHead && !s.upstream_wrote_any);
}

fn handle_h3_stream_deadline_expired(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    stream_idx: i32,
    stream:     dataplane::H3StreamSlot&,
    now_ns:     u64,
) -> bool {
    if stream.stage == dataplane::H2StreamStage.RelayBody && h3_stream_req_body_pending(stream) {
        let brc = eval_req_body_budget(
            snap, stream.req_body_start_ns, stream.req_body_window_start_ns,
            stream.req_body_window_bytes, now_ns,
        );
        if brc == 0 {
            stream.deadline_ns = calc_h3_stream_relay_deadline(snap, stream, now_ns);
            return true;
        }
        fail_h3_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_REQUEST_TIMEOUT, "Request Timeout",
            dataplane::TelemetryOutcomeFlag.Normal, now_ns,
        );
        return false;
    }
    if stream.stage == dataplane::H2StreamStage.ConnectUpstream ||
       stream.stage == dataplane::H2StreamStage.UpstreamTlsHandshake {
        handle_h3_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
    } else {
        fail_h3_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_GATEWAY_TIMEOUT, "Gateway Timeout",
            dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
    }
    return false;
}

fn step_h3_stream_slot(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    stream_idx: i32,
    now_ns:     u64,
) {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h3_streams.len else { return; }
    let stream .= w.h3_streams[si];
    guard stream.in_use else { return; }
    if stream.upstream_err {
        if h3_stream_is_pre_write_dial(stream) {
            handle_h3_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
        } else {
            fail_h3_stream_upstream(
                w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
                dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
            );
        }
        return;
    }
    if stream.deadline_ns > 0 && now_ns >= stream.deadline_ns {
        guard handle_h3_stream_deadline_expired(w, snap, dec, stream_idx, stream, now_ns) else {
            return;
        }
    } else if stream.stage == dataplane::H2StreamStage.RelayBody && h3_stream_req_body_pending(stream) {
        let brc = eval_req_body_budget(
            snap, stream.req_body_start_ns, stream.req_body_window_start_ns,
            stream.req_body_window_bytes, now_ns,
        );
        if brc < 0 {
            fail_h3_stream_upstream(
                w, snap, dec, stream_idx, rfc::STATUS_REQUEST_TIMEOUT, "Request Timeout",
                dataplane::TelemetryOutcomeFlag.Normal, now_ns,
            );
            return;
        }
        if brc == 0 {
            stream.deadline_ns = calc_h3_stream_relay_deadline(snap, stream, now_ns);
        }
    }
    match stream.stage {
        ConnectUpstream => { step_h3_stream_connect(w, snap, dec, stream_idx, now_ns); },
        UpstreamTlsHandshake => { step_h3_stream_upstream_tls(w, snap, dec, stream_idx, now_ns); },
        SendUpstreamHead => { step_h3_stream_send_head(w, snap, dec, stream_idx, now_ns); },
        RelayBody => { step_h3_stream_relay_body(w, snap, dec, stream_idx, now_ns); },
        _ => { close_h3_stream_slot(w, snap, stream_idx, dataplane::UpstreamEndMode.CloseSocket, now_ns); },
    }
    if si >= 0 && si < w.h3_streams.len && w.h3_streams[si].in_use {
        let st .= w.h3_streams[si];
        st.upstream_readable = false;
        st.upstream_writable = false;
        st.upstream_err = false;
        st.upstream_hup = false;
    }
}
