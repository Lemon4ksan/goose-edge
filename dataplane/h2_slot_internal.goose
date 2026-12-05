// SPDX-License-Identifier: Apache-2.0

// Internal HTTP/2 stream slot lifecycle, upstream pool parking, access logging, and local replies.
namespace dataplane_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.3.0";
import config.config;
import state.state;
import .types;
import .proxy_core;
import .proxy_core_internal;
import .runtime_types;
import .runtime_internal;
import .conn_io_internal;
import .h2_slab_internal;
import .stream_shared_internal;

namespace http2 = wing_http2;
namespace rfc = wing_rfc;

// ---- H2StreamSlot Lifecycle & Pool Management ----------------------------

fn link_h2_stream_to_conn(w: dataplane::WorkerRuntime&, conn_idx: i32, stream_idx: i32) {
    let ci: i64 = conn_idx;
    let si: i64 = stream_idx;
    guard ci >= 0 && ci < w.conns.len && si >= 0 && si < w.h2_streams.len else { return; }
    let old_head = w.conns[ci].h2_stream_head;
    w.h2_streams[si].conn_idx = conn_idx;
    w.h2_streams[si].prev_on_conn = -1;
    w.h2_streams[si].next_on_conn = old_head;
    if old_head >= 0 && old_head < w.h2_streams.len {
        w.h2_streams[old_head].prev_on_conn = stream_idx;
    }
    w.conns[ci].h2_stream_head = stream_idx;
}

fn unlink_h2_stream_from_conn(w: dataplane::WorkerRuntime&, stream_idx: i32) {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h2_streams.len else { return; }
    let c_idx = w.h2_streams[si].conn_idx;
    let prev_i = w.h2_streams[si].prev_on_conn;
    let next_i = w.h2_streams[si].next_on_conn;
    if prev_i >= 0 && prev_i < w.h2_streams.len {
        w.h2_streams[prev_i].next_on_conn = next_i;
    } else if c_idx >= 0 && c_idx < w.conns.len && w.conns[c_idx].h2_stream_head == stream_idx {
        w.conns[c_idx].h2_stream_head = next_i;
    }
    if next_i >= 0 && next_i < w.h2_streams.len {
        w.h2_streams[next_i].prev_on_conn = prev_i;
    }
    w.h2_streams[si].prev_on_conn = -1;
    w.h2_streams[si].next_on_conn = -1;
}

fn close_h2_stream_upstream(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    stream: dataplane::H2StreamSlot&,
    mode:   dataplane::UpstreamEndMode,
    now_ns: u64,
) {
    dataplane_internal::close_slot_upstream_core(w, snap, stream, mode, now_ns);
    if stream.upstream_rx_buf_idx >= 0 {
        dataplane_internal::free_stream_io_buf(w, stream.upstream_rx_buf_idx);
    }
    if stream.upstream_tx_buf_idx >= 0 {
        dataplane_internal::free_stream_io_buf(w, stream.upstream_tx_buf_idx);
    }
}

fn ensure_h2_stream_rx_buf(w: dataplane::WorkerRuntime&, stream: dataplane::H2StreamSlot&) -> bool {
    if stream.upstream_rx_buf_idx >= 0 && stream.upstream_rx_buf_idx < w.io_16k_bufs.len {
        return true;
    }
    let idx, ok = dataplane_internal::alloc_stream_io_buf(w);
    guard ok else { return false; }
    stream.upstream_rx_buf_idx = idx;
    return true;
}

fn ensure_h2_stream_tx_buf(w: dataplane::WorkerRuntime&, stream: dataplane::H2StreamSlot&) -> bool {
    if stream.upstream_tx_buf_idx >= 0 && stream.upstream_tx_buf_idx < w.io_16k_bufs.len {
        return true;
    }
    let idx, ok = dataplane_internal::alloc_stream_io_buf(w);
    guard ok else { return false; }
    stream.upstream_tx_buf_idx = idx;
    return true;
}

fn ensure_h2_stream_relay_buf(w: dataplane::WorkerRuntime&, stream: dataplane::H2StreamSlot&) -> bool {
    if stream.relay_buf_idx >= 0 && stream.relay_buf_idx < w.relay_bufs.len {
        return true;
    }
    let idx, ok = dataplane_internal::alloc_relay_buf(w);
    guard ok && idx >= 0 && idx < w.relay_bufs.len else { return false; }
    let r .= w.relay_bufs[idx];
    r.req_mode = stream.req_mode;
    r.resp_mode = stream.resp_mode;
    r.req_remaining = stream.req_remaining;
    r.resp_remaining = stream.resp_remaining;
    r.req_done = stream.req_done;
    r.resp_done = stream.resp_done;
    stream.relay_buf_idx = idx;
    return true;
}

fn reset_h2_stream_slot(w: dataplane::WorkerRuntime&, stream: dataplane::H2StreamSlot&) {
    if stream.conn_idx >= 0 && stream.conn_idx < w.conns.len && w.conns[stream.conn_idx].in_use {
        let c .= w.conns[stream.conn_idx];
        if stream.req_body_bytes > 0 && c.h2_req_body_streams > 0 {
            c.h2_req_body_streams -= 1;
        }
        if stream.h2_send_window_stalled && c.h2_window_stalled_streams > 0 {
            c.h2_window_stalled_streams -= 1;
        }
    }
    free_h2_slab_chain(
        w, stream.up_head_head_slab, stream.up_head_tail_slab, stream.up_head_bytes,
    );
    free_h2_slab_chain(
        w, stream.req_body_head_slab, stream.req_body_tail_slab, stream.req_body_bytes,
    );
    if stream.upstream_rx_buf_idx >= 0 {
        dataplane_internal::free_stream_io_buf(w, stream.upstream_rx_buf_idx);
    }
    if stream.upstream_tx_buf_idx >= 0 {
        dataplane_internal::free_stream_io_buf(w, stream.upstream_tx_buf_idx);
    }
    if stream.upstream_tls_buf_idx >= 0 {
        dataplane_internal::free_tls_side_buf(w, stream.upstream_tls_buf_idx);
    }
    if stream.relay_buf_idx >= 0 {
        dataplane_internal::free_relay_buf(w, stream.relay_buf_idx);
    }
    stream = dataplane::H2StreamSlot { .. };
}

fn find_h2_stream_slot(w: const dataplane::WorkerRuntime&, conn_idx: i32, stream_id: u32) -> i32 {
    let ci: i64 = conn_idx;
    guard ci >= 0 && ci < w.conns.len && w.conns[ci].in_use else { return -1; }
    var cur = w.conns[ci].h2_stream_head;
    var guard_steps: i64 = 0;
    while cur >= 0 && cur < w.h2_streams.len && guard_steps <= w.h2_streams.len {
        let hs .= w.h2_streams[cur];
        if hs.in_use && hs.stream_id == stream_id {
            return cur;
        }
        cur = hs.next_on_conn;
        guard_steps += 1;
    }
    return -1;
}

fn alloc_h2_stream_slot(w: dataplane::WorkerRuntime&) -> i32, bool {
    if w.free_h2_streams.len > 0 {
        let last_i = w.free_h2_streams.len - 1;
        let idx = w.free_h2_streams[last_i];
        w.free_h2_streams.resize(last_i);
        let si: i64 = idx;
        guard si >= 0 && si < w.h2_streams.len else { return -1, false; }
        w.h2_streams[si].in_use = true;
        return idx, true;
    }
    guard w.h2_streams.len < H2_STREAM_MAX_PER_WORKER else { return -1, false; }
    let idx = w.h2_streams.len as i32;
    w.h2_streams.push(dataplane::H2StreamSlot { in_use: true, .. });
    return idx, true;
}

fn resolve_upstream_fail_err_code(was_sent: bool, status_code: i32) -> const u8[:] {
    if was_sent {
        return "upstream_abort";
    }
    return match status_code {
        400 => "bad_request",
        413 => "body_too_large",
        500 => "internal_err",
        504 => "upstream_timeout",
        _ => "upstream_err",
    };
}

fn emit_h2_stream_access_log(
    w:           dataplane::WorkerRuntime&,
    snap:        const state::RuntimeSnapshot&,
    stream:      dataplane::H2StreamSlot&,
    status_code: i32,
    extra_bytes: u64,
    err_code:    const u8[:],
    now_ns:      u64,
) {
    let ci: i64 = stream.conn_idx;
    if ci >= 0 && ci < w.conns.len && w.conns[ci].in_use {
        let c .= w.conns[ci];
        emit_stream_access_log_common(
            w, snap, stream, state::AccessLogProto.Http2,
            c.listener_name[..], c.client_ip[..], status_code, extra_bytes, err_code, now_ns,
        );
        return;
    }
    emit_stream_access_log_common(
        w, snap, stream, state::AccessLogProto.Http2,
        "", "", status_code, extra_bytes, err_code, now_ns,
    );
}

fn capture_h2_conn_log_meta(
    w:            const dataplane::WorkerRuntime&,
    snap:         const state::RuntimeSnapshot&,
    conn_idx:     i32,
    out_listener: u8[..64]&,
    out_ip:       u8[..64]&,
) -> bool {
    out_listener.clear();
    out_ip.clear();
    guard conn_idx >= 0 && conn_idx < w.conns.len && w.conns[conn_idx].in_use else {
        return false;
    }
    let slot .= w.conns[conn_idx];
    let l_name = dataplane_internal::resolve_listener_name(snap, slot.listener_idx, slot.listener_name[..]);
    let _ = out_listener.try_set(l_name);
    let _ = out_ip.try_set(slot.client_ip[..]);
    return true;
}

fn emit_h2_head_access_log(
    w:           dataplane::WorkerRuntime&,
    snap:        const state::RuntimeSnapshot&,
    listener:    const u8[:],
    client_ip:   const u8[:],
    method:      const u8[:],
    raw_uri:     const u8[:],
    status_code: i32,
    route_idx:   i32,
    pool_idx:    i32,
    bytes_sent:  u64,
    err_code:    const u8[:],
    now_ns:      u64,
) {
    dataplane_internal::emit_access_log(
        w, snap, state::AccessLogProto.Http2, listener, client_ip,
        method, raw_uri, status_code,
        dataplane_internal::resolve_snapshot_route_name(snap, route_idx),
        dataplane_internal::resolve_snapshot_pool_name(snap, pool_idx),
        "", bytes_sent, now_ns, now_ns, err_code,
    );
}

fn close_h2_stream_slot(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    stream_idx: i32,
    mode:       dataplane::UpstreamEndMode,
    now_ns:     u64,
) {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h2_streams.len else { return; }
    let stream .= w.h2_streams[si];
    guard stream.in_use else { return; }
    if now_ns > 0 && !stream.access_logged && stream.req_start_ns > 0 {
        let sc = if stream.resp_head_sent { stream.last_resp_status } else { 0 };
        emit_h2_stream_access_log(w, snap, stream, sc, 0, "stream_reset", now_ns);
    }
    close_h2_stream_upstream(w, snap, stream, mode, now_ns);
    unlink_h2_stream_from_conn(w, stream_idx);
    reset_h2_stream_slot(w, stream);
    w.free_h2_streams.push(stream_idx);
}

fn close_all_h2_streams_for_conn(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    conn_idx: i32,
    now_ns:   u64,
) {
    let ci: i64 = conn_idx;
    guard ci >= 0 && ci < w.conns.len else { return; }
    var guard_steps: i64 = 0;
    while w.conns[ci].h2_stream_head >= 0 && guard_steps <= w.h2_streams.len {
        let si = w.conns[ci].h2_stream_head;
        close_h2_stream_slot(w, snap, si, dataplane::UpstreamEndMode.CloseSocket, now_ns);
        guard_steps += 1;
    }
}

fn close_h2_conn_and_streams(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    conn_idx: i32,
    now_ns:   u64,
) {
    close_all_h2_streams_for_conn(w, snap, conn_idx, now_ns);
    let ci: i64 = conn_idx;
    if ci >= 0 && ci < w.conns.len {
        let slot .= w.conns[ci];
        free_h2_slab_chain(w, slot.h2_tx_head_slab, slot.h2_tx_tail_slab, slot.h2_tx_bytes);
        if slot.h2_sess.slot_idx >= 0 {
            http2::h2_edge_close(slot.h2_sess);
        }
    }
    dataplane_internal::close_conn_slot(w, snap, conn_idx, now_ns);
}

// ---- H2 Local Response Helpers -------------------------------------------

fn drain_h2_session_or_abort(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    conn_idx: i32,
    now_ns:   u64,
) -> bool {
    guard conn_idx >= 0 && conn_idx < w.conns.len && w.conns[conn_idx].in_use else {
        return false;
    }
    if drain_h2_session_into_slabs(w, w.conns[conn_idx]) {
        return true;
    }
    close_h2_conn_and_streams(w, snap, conn_idx, now_ns);
    return false;
}

fn send_h2_local_decision(
    w:         dataplane::WorkerRuntime&,
    conn_idx:  i32,
    stream_id: u32,
    dec:       const dataplane::CoreDecision&,
) -> bool, bool {
    let ci: i64 = conn_idx;
    guard ci >= 0 && ci < w.conns.len && w.conns[ci].in_use else { return false, true; }
    let slot .= w.conns[ci];
    let has_body = dec.response_body.len > 0;
    guard http2::h2_edge_send_headers(
        slot.h2_sess, stream_id, dec.status_code, dec.response_headers, !has_body,
    ) else {
        let _ = http2::h2_edge_reset_stream(slot.h2_sess, stream_id, rfc::H2_ERR_INTERNAL_ERROR);
        return false, drain_h2_session_into_slabs(w, slot);
    }
    if has_body {
        let sent, ok_d = http2::h2_edge_send_data(
            slot.h2_sess, stream_id, dec.response_body[..], true,
        );
        guard ok_d && sent == dec.response_body.len else {
            let _ = http2::h2_edge_reset_stream(slot.h2_sess, stream_id, rfc::H2_ERR_CANCEL);
            return false, drain_h2_session_into_slabs(w, slot);
        }
    }
    let ok_dr = drain_h2_session_into_slabs(w, slot);
    return ok_dr, ok_dr;
}

fn send_h2_local_status(
    w:         dataplane::WorkerRuntime&,
    snap:      const state::RuntimeSnapshot&,
    dec:       dataplane::CoreDecision&,
    conn_idx:  i32,
    stream_id: u32,
    status:    i32,
    msg:       const u8[:],
) -> bool, bool {
    let ci: i64 = conn_idx;
    guard ci >= 0 && ci < w.conns.len else { return false, true; }
    var altsvc: u8[..64] = [];
    dataplane_internal::resolve_slot_altsvc_val(snap, w.conns[ci], altsvc);
    dataplane::reset_core_decision(dec);
    dataplane_internal::emit_error_decision(
        dec, status, msg, true, dataplane_internal::resolve_via_name(snap), 0, altsvc[..],
    );
    return send_h2_local_decision(w, conn_idx, stream_id, dec);
}
