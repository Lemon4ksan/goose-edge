// SPDX-License-Identifier: Apache-2.0

// Internal HTTP/3 upstream response head/body translation and bidirectional stream step driver.
namespace dataplane_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import state.state;
import .types;
import .proxy_core_internal;
import .runtime_types;
import .runtime_internal;
import .h2_slab_internal;
import .h2_relay_internal;
import .h3_slot_internal;
import .h3_wire_internal;
import .h3_upstream_internal;

inline fn h3_stream_upstream_plaintext_drained(s: const dataplane::H3StreamSlot&) -> bool {
    return s.upstream_eof && (!s.has_upstream_tls || !s.upstream_tls_more_in) &&
        s.upstream_tls_rx.len == 0 && s.upstream_rx.len == 0;
}

fn apply_h3_resp_body_framing(
    stream:   dataplane::H3StreamSlot&,
    meta:     const dataplane_internal::UpstreamSpillHeadMeta&,
    is_empty: bool,
) {
    if is_empty {
        stream.resp_is_chunked = false;
        stream.relay.resp_done = true;
    } else if meta.is_chunked {
        stream.resp_is_chunked = true;
        stream.resp_chunk_fsm = http_internal::new_chunk_fsm_decoder();
        stream.relay.resp_mode = proxy::StreamBodyMode.RawTunnel;
    } else if meta.content_len > 0 {
        stream.resp_is_chunked = false;
        stream.relay.resp_mode = proxy::StreamBodyMode.FixedLength;
        stream.relay.resp_remaining = meta.content_len;
    } else {
        stream.resp_is_chunked = false;
        stream.relay.resp_mode = proxy::StreamBodyMode.UntilEof;
        stream.upstream_keep_alive = false;
    }
}

fn emit_final_h3_stream_resp_head(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    stream_idx: i32,
    meta:       const dataplane_internal::UpstreamSpillHeadMeta&,
    out_hdrs:   http::HeaderMap&,
    out_arena:  http::OverflowArena&,
    now_ns:     u64,
) -> i32 {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h3_streams.len else { return -1; }
    let stream .= w.h3_streams[si];
    let ci: i64 = stream.h3_conn_slot;
    guard ci >= 0 && ci < w.h3_conns.len && w.h3_conns[ci].in_use &&
        w.h3_conns[ci].h3_opened else {
        return -1;
    }
    guard append_h2_proxy_policy_headers(
        snap, stream.listener_idx, meta.status_code, out_hdrs, out_arena,
    ) else {
        fail_h3_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return -1;
    }

    let is_empty = stream.req_method[..] == "HEAD" || meta.status_code == 204 ||
        meta.status_code == 304 || (!meta.is_chunked && meta.content_len == 0);
    guard ci < w.h3_conns.len && encode_h3_resp_headers_wire(
        w.h3_conns[ci].h3_sess, meta.status_code, out_hdrs, out_arena, w.h3_wire_scratch,
    ) else {
        fail_h3_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return -1;
    }

    stream.upstream_rx.compact_wire_buffer(meta.consumed);
    stream.resp_head_parsed = true;
    stream.resp_head_sent = true;
    stream.last_resp_status = meta.status_code;
    if meta.is_sse || meta.accel.disable_buffering { stream.disable_buffering = true; }
    let ka_ok = meta.keep_alive && !stream.upstream_use_tls && !stream.indices_orphaned;
    stream.upstream_keep_alive = ka_ok && (is_empty || meta.is_chunked || meta.content_len > 0);
    apply_h3_resp_body_framing(stream, meta, is_empty);

    let ok_q = queue_h3_stream_tx_bytes(w, stream_idx, w.h3_wire_scratch[..], is_empty);
    w.h3_wire_scratch.clear();
    guard ok_q else { return -1; }
    return if is_empty { 2 } else { 1 };
}

fn emit_h3_interim_1xx_head(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    stream_idx: i32,
    meta:       const dataplane_internal::UpstreamSpillHeadMeta&,
    out_hdrs:   const http::HeaderMap&,
    out_arena:  const http::OverflowArena&,
    now_ns:     u64,
) -> i32 {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h3_streams.len else { return -1; }
    let stream .= w.h3_streams[si];
    if stream.interim_1xx_count >= dataplane::CONN_MAX_INTERIM_1XX {
        fail_h3_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return -1;
    }
    if stream.h3_send_stalled || stream.tx_slab_bytes >= H3_STREAM_MAX_TX_SLAB_BYTES {
        return 0;
    }
    let ci: i64 = stream.h3_conn_slot;
    guard ci >= 0 && ci < w.h3_conns.len && w.h3_conns[ci].in_use &&
        w.h3_conns[ci].h3_opened else {
        return -1;
    }
    guard encode_h3_resp_headers_wire(
        w.h3_conns[ci].h3_sess, meta.status_code, out_hdrs, out_arena, w.h3_wire_scratch,
    ) else {
        fail_h3_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return -1;
    }
    stream.interim_1xx_count = core::add_sat_i64(stream.interim_1xx_count, 1) as u8;
    stream.upstream_rx.compact_wire_buffer(meta.consumed);
    let ok_q = queue_h3_stream_tx_bytes(w, stream_idx, w.h3_wire_scratch[..], false);
    w.h3_wire_scratch.clear();
    guard ok_q else {
        fail_h3_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return -1;
    }
    return 3;
}

fn process_one_h3_stream_resp_head(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    stream_idx: i32,
    out_hdrs:   http::HeaderMap&,
    out_arena:  http::OverflowArena&,
    now_ns:     u64,
) -> i32 {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h3_streams.len else { return -1; }
    let stream .= w.h3_streams[si];
    if stream.upstream_rx.len == 0 {
        if h3_stream_upstream_plaintext_drained(stream) {
            fail_h3_stream_upstream(
                w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
                dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
            );
            return -1;
        }
        return 0;
    }
    var meta = dataplane_internal::UpstreamSpillHeadMeta { .. };
    let rc = parse_h2_upstream_head(
        stream.upstream_rx[..], stream.req_method[..], out_hdrs, out_arena, meta,
    );
    if rc == 0 {
        let tls_pending = stream.has_upstream_tls && stream.upstream_tls_more_in;
        if (stream.upstream_eof && !tls_pending) ||
           stream.upstream_rx.len >= H3_MAX_UPSTREAM_HEADER_BYTES {
            fail_h3_stream_upstream(
                w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
                dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
            );
            return -1;
        }
        return 0;
    }
    if rc < 0 || meta.status_code == rfc::STATUS_SWITCHING_PROTOCOLS {
        fail_h3_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return -1;
    }
    if proxy::is_interim_1xx_status(meta.status_code) {
        return emit_h3_interim_1xx_head(
            w, snap, dec, stream_idx, meta, out_hdrs, out_arena, now_ns,
        );
    }
    return emit_final_h3_stream_resp_head(
        w, snap, dec, stream_idx, meta, out_hdrs, out_arena, now_ns,
    );
}

fn process_h3_stream_response_head(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    stream_idx: i32,
    now_ns:     u64,
) -> bool {
    var hdrs = http::HeaderMap { .. };
    var arena = http::OverflowArena { .. };
    defer http::reset_overflow_arena(arena);

    for _ in 6 {
        let rc = process_one_h3_stream_resp_head(w, snap, dec, stream_idx, hdrs, arena, now_ns);
        if rc < 0 { return false; }
        if rc == 0 || rc == 1 { break; }
        if rc == 2 { return true; }
    }
    let si: i64 = stream_idx;
    return si >= 0 && si < w.h3_streams.len && w.h3_streams[si].in_use;
}

fn feed_h3_unframed_resp(stream: dataplane::H3StreamSlot&, moved: bool&) -> bool {
    if stream.upstream_rx.len > 0 {
        let acc, ok = proxy::relay_feed_upstream(stream.relay, stream.upstream_rx[..]);
        guard ok else { return false; }
        if acc > 0 {
            stream.upstream_rx.compact_wire_buffer(acc);
            moved = true;
        }
    }
    if h3_stream_upstream_plaintext_drained(stream) && !stream.relay.resp_done {
        guard stream.relay.resp_mode == proxy::StreamBodyMode.UntilEof else { return false; }
        stream.relay.resp_done = true;
        moved = true;
    }
    return true;
}

fn feed_one_h3_chunked_resp_slice(stream: dataplane::H3StreamSlot&, moved: bool&) -> i32 {
    let free_sp = ring_free_space(stream.relay.u2c);
    guard free_sp > 0 else { return 0; }
    let take = min(stream.upstream_rx.len, free_sp);
    guard take > 0 && take <= stream.upstream_rx.len else { return 0; }
    let st, cons, chunk = http_internal::chunk_fsm_feed(
        stream.resp_chunk_fsm, stream.upstream_rx[..take],
    );
    guard st != http_internal::ChunkFsmStatus.Error else { return -1; }
    if chunk.len > 0 {
        let acc, ok = proxy::relay_feed_upstream(stream.relay, chunk);
        guard ok && acc == chunk.len else { return -1; }
        moved = true;
    }
    if cons > 0 {
        stream.upstream_rx.compact_wire_buffer(cons);
        moved = true;
    }
    if st == http_internal::ChunkFsmStatus.Complete {
        stream.relay.resp_done = true;
        stream.resp_chunk_stalled = false;
        return 2;
    }
    if cons == 0 && chunk.len == 0 {
        stream.resp_chunk_stalled = true;
        return 0;
    }
    stream.resp_chunk_stalled = false;
    return 1;
}

fn feed_h3_stream_upstream_resp(stream: dataplane::H3StreamSlot&, moved: bool&) -> bool {
    moved = false;
    if !stream.resp_is_chunked { return feed_h3_unframed_resp(stream, moved); }
    while stream.upstream_rx.len > 0 && !stream.relay.resp_done {
        let rc = feed_one_h3_chunked_resp_slice(stream, moved);
        if rc < 0 { return false; }
        if rc != 1 { break; }
    }
    if h3_stream_upstream_plaintext_drained(stream) && !stream.relay.resp_done {
        return false;
    }
    return true;
}

fn pump_h3_resp_u2c_to_tx_slabs(
    w:          dataplane::WorkerRuntime&,
    stream_idx: i32,
) -> bool {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h3_streams.len else { return false; }
    let stream .= w.h3_streams[si];
    while stream.tx_slab_bytes < H3_STREAM_MAX_TX_SLAB_BYTES {
        let u2c_unread = proxy::relay_drain_to_client(stream.relay);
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
        let _ = proxy::relay_advance_client(stream.relay, take);
    }
    if stream.relay.resp_done && proxy::incoming_slice(stream.relay.u2c).len == 0 && !stream.resp_fin_sent {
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

    let can_pool = stream.upstream_keep_alive
        && !orphaned
        && !stream.has_upstream_tls
        && !stream.upstream_use_tls
        && stream.req_end_seen
        && stream.req_end_flushed
        && stream.req_body_bytes_queued == 0
        && stream.relay.req_done
        && stream.relay.resp_done
        && !stream.upstream_eof
        && !stream.upstream_err
        && !stream.upstream_hup
        && stream.upstream_rx.len == 0
        && stream.upstream_tx.len == 0
        && stream.upstream_tls_tx.len == 0
        && stream.upstream_tls_rx.len == 0
        && proxy::relay_drain_to_upstream(stream.relay).len == 0
        && proxy::relay_drain_to_client(stream.relay).len == 0;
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
    if !orphaned && p_idx >= 0 && p_idx < snap.pools.len &&
       t_idx >= 0 && t_idx < snap.pools[p_idx].cluster.targets.len {
        proxy::record_upstream_success(snap.pools[p_idx].cluster, t_idx);
        let live_after = dataplane::worker_live_target_conns(w, p_idx, t_idx);
        dataplane_internal::emit_slot_telemetry(
            w, p_idx, t_idx, rstart, sc, dataplane::TelemetryOutcomeFlag.Normal, live_after, now_ns,
        );
    }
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
    let c2u_unread = proxy::relay_drain_to_upstream(stream.relay);
    let tx_free = stream.upstream_tx.cap - stream.upstream_tx.len;
    if c2u_unread.len > 0 && tx_free > 0 {
        let take = min(c2u_unread.len, tx_free);
        if take > 0 && take <= c2u_unread.len && stream.upstream_tx.try_append(c2u_unread[..take]) {
            let _ = proxy::relay_advance_upstream(stream.relay, take);
            req_moved = true;
        }
    }
    guard pump_h3_stream_tx_to_upstream(stream) else {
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
        guard pump_h3_stream_upstream_rx(stream) else {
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
    guard feed_h3_stream_upstream_resp(stream, resp_moved) else {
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
        let kind = if stream.disable_buffering {
            dataplane::PoolTimeoutKind.Idle
        } else {
            dataplane::PoolTimeoutKind.Read
        };
        let r_ms = h3_stream_resolve_timeout(snap, stream, kind);
        stream.deadline_ns = dataplane_internal::calc_deadline_ns(now_ns, r_ms);
    }
    if stream.resp_fin_sent && stream.tx_slab_bytes == 0 && stream.relay.resp_done &&
       proxy::incoming_slice(stream.relay.u2c).len == 0 {
        finish_h3_stream_relay(w, snap, stream_idx, now_ns);
    }
}

inline fn h3_stream_is_pre_write_dial(s: const dataplane::H3StreamSlot&) -> bool {
    return s.stage == dataplane::H2StreamStage.ConnectUpstream ||
        s.stage == dataplane::H2StreamStage.UpstreamTlsHandshake ||
        (s.stage == dataplane::H2StreamStage.SendUpstreamHead && !s.upstream_wrote_any);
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
        if stream.stage == dataplane::H2StreamStage.ConnectUpstream ||
           stream.stage == dataplane::H2StreamStage.UpstreamTlsHandshake {
            handle_h3_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
        } else {
            fail_h3_stream_upstream(
                w, snap, dec, stream_idx, rfc::STATUS_GATEWAY_TIMEOUT, "Gateway Timeout",
                dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
            );
        }
        return;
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
