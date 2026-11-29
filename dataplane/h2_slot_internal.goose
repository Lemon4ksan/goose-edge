// SPDX-License-Identifier: Apache-2.0

// Internal HTTP/2 stream slot lifecycle, upstream pool parking, access logging, and local replies.
namespace dataplane_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import config.config;
import state.state;
import .types;
import .proxy_core;
import .proxy_core_internal;
import .runtime_types;
import .runtime_internal;
import .conn_io_internal;
import .h2_slab_internal;

// ---- H2StreamSlot Lifecycle & Pool Management ----------------------------

fn reset_h2_stream_slot(w: dataplane::WorkerRuntime&, stream: dataplane::H2StreamSlot&) {
    free_h2_slab_chain(
        w, stream.up_head_head_slab, stream.up_head_tail_slab, stream.up_head_bytes,
    );
    free_h2_slab_chain(
        w, stream.req_body_head_slab, stream.req_body_tail_slab, stream.req_body_bytes,
    );
    core::secure_zeroize_slice(stream.upstream_rx[..]);
    core::secure_zeroize_slice(stream.upstream_tx[..]);
    core::secure_zeroize_slice(stream.upstream_tls_rx[..]);
    core::secure_zeroize_slice(stream.upstream_tls_tx[..]);
    stream.in_use = false;
    stream.conn_idx = -1;
    stream.stream_id = 0;
    stream.stage = dataplane::H2StreamStage.Idle;
    stream.upstream_fd = -1;
    stream.upstream_pool_conn_id = -1;
    stream.has_upstream_tls = false;
    stream.upstream_tls = tls::TlsEndpoint { .. };
    stream.upstream_tls_more_in = false;
    stream.upstream_use_tls = false;
    stream.upstream_registered = false;
    stream.upstream_interest = core::PollInterest.None;
    stream.upstream_readable = false;
    stream.upstream_writable = false;
    stream.upstream_err = false;
    stream.upstream_hup = false;
    stream.upstream_eof = false;
    stream.upstream_rx.clear();
    stream.upstream_tx.clear();
    stream.upstream_tls_rx.clear();
    stream.upstream_tls_tx.clear();
    stream.req_end_seen = false;
    stream.req_end_flushed = false;
    stream.req_method.clear();
    stream.req_path.clear();
    stream.relay = proxy::StreamRelayState { .. };
    stream.resp_is_chunked = false;
    stream.resp_chunk_fsm = http_internal::new_chunk_fsm_decoder();
    stream.pool_idx = -1;
    stream.target_idx = -1;
    stream.route_idx = -1;
    stream.pool_name.clear();
    stream.target_id.clear();
    stream.route_name.clear();
    stream.listener_idx = -1;
    stream.indices_orphaned = false;
    stream.counted_target_active = false;
    stream.tried_target_mask = 0;
    stream.retry_count = 0;
    stream.max_retries = 0;
    stream.interim_1xx_count = 0;
    stream.allow_retry_connect = false;
    stream.upstream_wrote_any = false;
    stream.upstream_keep_alive = false;
    stream.resp_head_parsed = false;
    stream.resp_head_sent = false;
    stream.resp_fin_sent = false;
    stream.h2_send_window_stalled = false;
    stream.pending_err_status = 0;
    stream.disable_buffering = false;
    stream.req_body_mode = proxy::StreamBodyMode.FixedLength;
    stream.req_content_length = 0;
    stream.max_body_bytes = 0;
    stream.req_body_bytes_relayed = 0;
    stream.req_start_ns = 0;
    stream.deadline_ns = 0;
    stream.last_resp_status = 0;
    stream.bytes_sent = 0;
    stream.access_logged = false;
}

fn find_h2_stream_slot(w: const dataplane::WorkerRuntime&, conn_idx: i32, stream_id: u32) -> i32 {
    for &hs, i in w.h2_streams {
        if hs.in_use && hs.conn_idx == conn_idx && hs.stream_id == stream_id {
            return i as i32;
        }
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
        reset_h2_stream_slot(w, w.h2_streams[si]);
        guard si < w.h2_streams.len else { return -1, false; }
        w.h2_streams[si].in_use = true;
        return idx, true;
    }
    guard w.h2_streams.len < H2_STREAM_MAX_PER_WORKER else { return -1, false; }
    let idx = w.h2_streams.len as i32;
    w.h2_streams.push(dataplane::H2StreamSlot { in_use: true, .. });
    return idx, true;
}

fn release_h2_stream_target_active(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    stream: dataplane::H2StreamSlot&,
) {
    guard stream.counted_target_active else { return; }
    stream.counted_target_active = false;
    if stream.indices_orphaned { return; }
    let pi: i64 = stream.pool_idx;
    let ti: i64 = stream.target_idx;
    guard pi >= 0 && pi < dataplane::TARGET_INDEX_CAP else { return; }
    guard ti >= 0 && ti < dataplane::TARGET_INDEX_CAP else { return; }
    if w.target_active_conns[pi][ti] > 0 {
        w.target_active_conns[pi][ti] =
            core::sub_sat_i64(w.target_active_conns[pi][ti], 1) as i32;
    }
    let live_cur = dataplane::worker_live_target_conns(w, stream.pool_idx, stream.target_idx);
    dataplane_internal::sync_pool_target_active_count(snap, stream.pool_idx, stream.target_idx, live_cur);
}

fn release_or_park_h2_stream_fd(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    stream: dataplane::H2StreamSlot&,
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
    let pi: i64 = stream.pool_idx;
    let ti: i64 = stream.target_idx;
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

fn close_h2_stream_upstream(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    stream: dataplane::H2StreamSlot&,
    mode:   dataplane::UpstreamEndMode,
    now_ns: u64,
) {
    if stream.upstream_registered && stream.upstream_fd >= 0 {
        let _ = net::deregister_socket(w.poller, stream.upstream_fd as i32);
    }
    stream.upstream_registered = false;
    stream.upstream_interest = core::PollInterest.None;
    if stream.has_upstream_tls {
        let _ = tls::tls_endpoint_shutdown(stream.upstream_tls);
        tls::tls_endpoint_close(stream.upstream_tls);
        stream.has_upstream_tls = false;
    }
    if stream.upstream_fd >= 0 {
        release_or_park_h2_stream_fd(w, snap, stream, mode, now_ns);
        stream.upstream_fd = -1;
    }
    release_h2_stream_target_active(w, snap, stream);
    core::secure_zeroize_slice(stream.upstream_rx[..]);
    core::secure_zeroize_slice(stream.upstream_tx[..]);
    core::secure_zeroize_slice(stream.upstream_tls_rx[..]);
    core::secure_zeroize_slice(stream.upstream_tls_tx[..]);
    stream.upstream_rx.clear();
    stream.upstream_tx.clear();
    stream.upstream_tls_rx.clear();
    stream.upstream_tls_tx.clear();
    stream.upstream_tls = tls::TlsEndpoint { .. };
    stream.upstream_eof = false;
    stream.upstream_readable = false;
    stream.upstream_writable = false;
    stream.upstream_err = false;
    stream.upstream_hup = false;
    stream.upstream_tls_more_in = false;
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
    guard !stream.access_logged else { return; }
    stream.access_logged = true;
    let ci: i64 = stream.conn_idx;
    let total_bytes = core::add_sat_u64(stream.bytes_sent, extra_bytes);
    if ci >= 0 && ci < w.conns.len && w.conns[ci].in_use {
        let c .= w.conns[ci];
        let l_name = dataplane_internal::resolve_listener_name(
            snap, stream.listener_idx, c.listener_name[..],
        );
        dataplane_internal::emit_access_log(
            w, snap, state::AccessLogProto.Http2, l_name, c.client_ip[..],
            stream.req_method[..], stream.req_path[..], status_code,
            stream.route_name[..], stream.pool_name[..], stream.target_id[..],
            total_bytes, stream.req_start_ns, now_ns, err_code,
        );
        return;
    }
    let l_name = dataplane_internal::resolve_listener_name(snap, stream.listener_idx, "");
    dataplane_internal::emit_access_log(
        w, snap, state::AccessLogProto.Http2, l_name, "",
        stream.req_method[..], stream.req_path[..], status_code,
        stream.route_name[..], stream.pool_name[..], stream.target_id[..],
        total_bytes, stream.req_start_ns, now_ns, err_code,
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
    reset_h2_stream_slot(w, stream);
    w.free_h2_streams.push(stream_idx);
}

fn close_all_h2_streams_for_conn(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    conn_idx: i32,
    now_ns:   u64,
) {
    for si in w.h2_streams.len {
        guard si < w.h2_streams.len else { break; }
        if w.h2_streams[si].in_use && w.h2_streams[si].conn_idx == conn_idx {
            close_h2_stream_slot(w, snap, si as i32, dataplane::UpstreamEndMode.CloseSocket, now_ns);
        }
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
    snap:      state::RuntimeSnapshot&,
    conn_idx:  i32,
    stream_id: u32,
    dec:       const dataplane::CoreDecision&,
    now_ns:    u64,
) -> bool {
    let ci: i64 = conn_idx;
    guard ci >= 0 && ci < w.conns.len else { return false; }
    let slot .= w.conns[ci];
    let has_body = dec.response_body.len > 0;
    guard http2::h2_edge_send_headers(
        slot.h2_sess, stream_id, dec.status_code, dec.response_headers, !has_body,
    ) else {
        let _ = http2::h2_edge_reset_stream(slot.h2_sess, stream_id, rfc::H2_ERR_INTERNAL_ERROR);
        let _ = drain_h2_session_or_abort(w, snap, conn_idx, now_ns);
        return false;
    }
    if has_body {
        let sent, ok_d = http2::h2_edge_send_data(
            slot.h2_sess, stream_id, dec.response_body[..], true,
        );
        guard ok_d && sent == dec.response_body.len else {
            let _ = http2::h2_edge_reset_stream(slot.h2_sess, stream_id, rfc::H2_ERR_CANCEL);
            let _ = drain_h2_session_or_abort(w, snap, conn_idx, now_ns);
            return false;
        }
    }
    return drain_h2_session_or_abort(w, snap, conn_idx, now_ns);
}

fn send_h2_local_status(
    w:         dataplane::WorkerRuntime&,
    snap:      state::RuntimeSnapshot&,
    dec:       dataplane::CoreDecision&,
    conn_idx:  i32,
    stream_id: u32,
    status:    i32,
    msg:       const u8[:],
    now_ns:    u64,
) -> bool {
    let ci: i64 = conn_idx;
    guard ci >= 0 && ci < w.conns.len else { return false; }
    var altsvc: u8[..64] = [];
    dataplane_internal::resolve_slot_altsvc_val(snap, w.conns[ci], altsvc);
    dataplane::reset_core_decision(dec);
    dataplane_internal::emit_error_decision(
        dec, status, msg, true, dataplane_internal::resolve_via_name(snap), 0, altsvc[..],
    );
    return send_h2_local_decision(w, snap, conn_idx, stream_id, dec, now_ns);
}
