// SPDX-License-Identifier: Apache-2.0

// Internal HTTP/2 per-stream upstream dial, target retry, TLS handshake, and head transmission.
namespace dataplane_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import state.state;
import .types;
import .proxy_core_internal;
import .runtime_types;
import .runtime_internal;
import .conn_io_internal;
import .h2_slab_internal;
import .h2_slot_internal;

// ---- H2 Stream Upstream Connect, TLS & Head Write ------------------------

fn h2_stream_resolve_timeout(
    snap:   const state::RuntimeSnapshot&,
    stream: const dataplane::H2StreamSlot&,
    kind:   dataplane::PoolTimeoutKind,
) -> u64 {
    return dataplane_internal::resolve_pool_timeout_ms_by_idx(snap, stream.pool_idx, stream.indices_orphaned, kind);
}

fn dispatch_h2_upstream_fail_response(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    dec:      dataplane::CoreDecision&,
    c_idx:    i32,
    sid:      u32,
    status:   i32,
    msg:      const u8[:],
    was_sent: bool,
    now_ns:   u64,
) -> bool {
    guard c_idx >= 0 && c_idx < w.conns.len && w.conns[c_idx].in_use else { return false; }
    var send_ok = false;
    if !was_sent {
        send_ok = send_h2_local_status(w, snap, dec, c_idx, sid, status, msg, now_ns);
    } else {
        let _ = http2::h2_edge_reset_stream(w.conns[c_idx].h2_sess, sid, rfc::H2_ERR_CANCEL);
        send_ok = drain_h2_session_or_abort(w, snap, c_idx, now_ns);
    }
    if send_ok && c_idx >= 0 && c_idx < w.conns.len && w.conns[c_idx].in_use {
        w.conns[c_idx].h2_needs_step = true;
    }
    return send_ok;
}

fn fail_h2_stream_upstream(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    stream_idx: i32,
    status:     i32,
    msg:        const u8[:],
    outcome:    dataplane::TelemetryOutcomeFlag,
    now_ns:     u64,
) {
    var l_name: u8[..64] = [];
    var cip:    u8[..64] = [];
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h2_streams.len else { return; }
    let c_idx = w.h2_streams[si].conn_idx;
    let sid = w.h2_streams[si].stream_id;
    let p_idx = w.h2_streams[si].pool_idx;
    let t_idx = w.h2_streams[si].target_idx;
    let orphaned = w.h2_streams[si].indices_orphaned;
    let rstart = w.h2_streams[si].req_start_ns;
    let req_done = w.h2_streams[si].req_end_seen;
    let was_sent = w.h2_streams[si].resp_head_sent;
    let last_sc = w.h2_streams[si].last_resp_status;
    let has_conn = capture_h2_conn_log_meta(w, snap, c_idx, l_name, cip);
    if !has_conn {
        let _ = l_name.try_set(
            dataplane_internal::resolve_listener_name(snap, w.h2_streams[si].listener_idx, ""),
        );
    }

    close_h2_stream_upstream(w, snap, w.h2_streams[si], dataplane::UpstreamEndMode.AbortFailure, now_ns);
    if !orphaned {
        let live_after = dataplane::worker_live_target_conns(w, p_idx, t_idx);
        dataplane_internal::emit_slot_telemetry(w, p_idx, t_idx, rstart, status, outcome, live_after, now_ns);
    }
    guard si < w.h2_streams.len else { return; }
    w.h2_streams[si].conn_idx = -1;
    let send_ok = dispatch_h2_upstream_fail_response(
        w, snap, dec, c_idx, sid, status, msg, was_sent, now_ns,
    );
    let ci: i64 = c_idx;
    if send_ok && !was_sent && !req_done && ci >= 0 && ci < w.conns.len && w.conns[ci].in_use {
        let _ = http2::h2_edge_reset_stream(w.conns[ci].h2_sess, sid, rfc::H2_ERR_NO_ERROR);
        let _ = drain_h2_session_or_abort(w, snap, c_idx, now_ns);
    }

    guard si < w.h2_streams.len else { return; }
    let st .= w.h2_streams[si];
    let log_sc = if was_sent { last_sc } else { status };
    let extra_b: u64 = if !was_sent && send_ok { msg.len as u64 } else { 0 };
    let eff_err = if send_ok {
        resolve_upstream_fail_err_code(was_sent, status)
    } else {
        "h2_tx_err"
    };
    let total_bytes = core::add_sat_u64(st.bytes_sent, extra_b);
    st.access_logged = true;
    dataplane_internal::emit_access_log(
        w, snap, state::AccessLogProto.Http2, l_name[..], cip[..],
        st.req_method[..], st.req_path[..], log_sc,
        st.route_name[..], st.pool_name[..], st.target_id[..],
        total_bytes, st.req_start_ns, now_ns, eff_err,
    );
    reset_h2_stream_slot(w, st);
    w.free_h2_streams.push(stream_idx);
}

fn unpack_h2_slab_chain(w: const dataplane::WorkerRuntime&, head: i32, out: u8[>..]&) {
    out.clear();
    var cur = head;
    while cur >= 0 {
        guard cur < w.h2_slab_meta.len && cur < w.h2_slab_data.len else { break; }
        let m .= w.h2_slab_meta[cur];
        let h: i64 = m.head;
        let t: i64 = m.tail;
        if h >= 0 && t > h && t <= H2_SLAB_BYTES {
            out.append(w.h2_slab_data[cur].bytes[h..t]);
        }
        cur = m.next;
    }
}

fn unpack_and_parse_slab_up_head(
    w:          const dataplane::WorkerRuntime&,
    head_slab:  i32,
    raw:        u8[>..]&,
    out_method: u8[..16]&,
    out_uri:    u8[>..]&,
    out_hdrs:   http::HeaderMap&,
    out_arena:  http::OverflowArena&,
) -> bool {
    out_uri.clear();
    unpack_h2_slab_chain(w, head_slab, raw);
    let crlf = core::find_crlf(raw[..]);
    guard crlf > 0 && crlf <= raw.len else { return false; }
    let method, after_m, ok_m = raw[..crlf].split_once_byte(' ');
    let uri, _, ok_u = after_m.split_once_byte(' ');
    guard ok_m && ok_u && method.len > 0 && uri.len > 0 && out_method.try_set(method) else {
        return false;
    }
    out_uri.append(uri);
    return http::parse_request_headers_with_overflow(raw[..], out_hdrs, out_arena, false) ==
        http::HeaderParseError.None;
}

fn commit_slab_retry_up_head(
    w:             dataplane::WorkerRuntime&,
    new_tgt:       const proxy::UpstreamTarget&,
    preserve_host: bool,
    method:        const u8[:],
    uri:           const u8[:],
    hdrs:          http::HeaderMap&,
    arena:         http::OverflowArena&,
    head_slab:     i32&,
    tail_slab:     i32&,
    bytes:         i64&,
) -> bool {
    guard !preserve_host else { return true; }
    var host_buf: u8[..160] = [];
    guard proxy_internal::format_upstream_authority(new_tgt.host[..], new_tgt.port, false, host_buf) else {
        return false;
    }
    guard http::set_or_replace_spill(hdrs, arena, "Host", host_buf[..]) else { return false; }

    var new_wire: u8[>..] = [];
    defer {
        core::secure_zeroize_slice(new_wire[..]);
        new_wire.clear();
    };
    guard proxy::serialize_upstream_request_spill(method, uri, hdrs, arena, "", new_wire) else {
        return false;
    }

    var n_head:  i32 = -1;
    var n_tail:  i32 = -1;
    var n_bytes: i64 = 0;
    guard h2_slab_append(w, n_head, n_tail, n_bytes, new_wire[..]) else { return false; }
    free_h2_slab_chain(w, head_slab, tail_slab, bytes);
    head_slab = n_head;
    tail_slab = n_tail;
    bytes = n_bytes;
    return true;
}

fn select_h2_retry_target(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    stream: dataplane::H2StreamSlot&,
) -> bool {
    let pi: i64 = stream.pool_idx;
    let ri: i64 = stream.route_idx;
    guard !stream.indices_orphaned
        && pi >= 0 && pi < snap.pools.len
        && ri >= 0 && ri < snap.routes.len else {
        return false;
    }
    let pool_cfg .= snap.pools[pi];
    let route_cfg .= snap.routes[ri];
    let worker_cap = dataplane_internal::calc_worker_target_cap(
        pool_cfg.max_conns_per_target, snap.runtime.workers,
    );
    var sel_cluster = proxy::UpstreamCluster { .. };
    guard dataplane_internal::init_masked_retry_cluster(
        pool_cfg, stream.tried_target_mask, worker_cap, sel_cluster,
    ) else {
        return false;
    }

    var raw:     u8[>..]  = [];
    var m_buf:   u8[..16] = [];
    var uri_buf: u8[>..]  = [];
    var hdrs = http::HeaderMap { .. };
    var arena = http::OverflowArena { .. };
    defer {
        core::secure_zeroize_slice(raw[..]);
        raw.clear();
        uri_buf.clear();
        http::reset_overflow_arena(arena);
    };
    guard unpack_and_parse_slab_up_head(
        w, stream.up_head_head_slab, raw, m_buf, uri_buf, hdrs, arena,
    ) else {
        return false;
    }
    var peer_ip: u8[..64] = [];
    let ci = stream.conn_idx as i64;
    if ci >= 0 && ci < w.conns.len && w.conns[ci].in_use {
        let conn .= w.conns[ci];
        let _ = peer_ip.try_set(conn.client_ip[..]);
    }
    var hash_key: u8[..256] = [];
    dataplane_internal::build_retry_hash_key(pool_cfg, peer_ip[..], uri_buf[..], hdrs, arena, hash_key);

    let new_idx, ok_sel = proxy::select_upstream_with_key(sel_cluster, hash_key[..]);
    let ni = new_idx as i64;
    guard ok_sel && ni >= 0 && ni < pool_cfg.cluster.targets.len && ni < pool_cfg.target_ids.len else {
        return false;
    }
    guard commit_slab_retry_up_head(
        w, pool_cfg.cluster.targets[ni], route_cfg.preserve_host,
        m_buf[..], uri_buf[..], hdrs, arena,
        stream.up_head_head_slab, stream.up_head_tail_slab, stream.up_head_bytes,
    ) else {
        proxy::release_upstream_connection(sel_cluster, new_idx);
        return false;
    }
    guard pi >= 0 && pi < snap.pools.len else { return false; }
    let pool_dst .= snap.pools[pi];
    guard ni < pool_dst.target_ids.len else { return false; }
    dataplane_internal::sync_selected_cluster_state(pool_dst.cluster, sel_cluster, new_idx);
    stream.target_idx = new_idx;
    let tid .= pool_dst.target_ids[ni];
    let _ = stream.target_id.try_set(tid[..]);
    stream.counted_target_active = true;
    stream.tried_target_mask |= core::shl_sat_u64(1, new_idx as u32) as u16;
    if pi >= 0 && pi < dataplane::TARGET_INDEX_CAP && ni < dataplane::TARGET_INDEX_CAP {
        let cur = w.target_active_conns[pi][ni];
        w.target_active_conns[pi][ni] = core::add_sat_i64(cur, 1) as i32;
    }
    return true;
}

fn handle_h2_stream_connect_failure(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    stream_idx: i32,
    now_ns:     u64,
) {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h2_streams.len else { return; }
    let stream .= w.h2_streams[si];
    let failed_pool = stream.pool_idx;
    let failed_target = stream.target_idx;
    let was_orphaned = stream.indices_orphaned;
    close_h2_stream_upstream(w, snap, stream, dataplane::UpstreamEndMode.AbortFailure, now_ns);
    if !was_orphaned && failed_pool >= 0 && failed_pool < snap.pools.len && failed_target >= 0
        && failed_target < snap.pools[failed_pool].cluster.targets.len {
        proxy::record_upstream_failure(snap.pools[failed_pool].cluster, failed_target);
    }

    let live_after = dataplane::worker_live_target_conns(w, failed_pool, failed_target);
    let can_retry = !was_orphaned
        && stream.allow_retry_connect
        && !stream.upstream_wrote_any
        && stream.retry_count < stream.max_retries;
    if can_retry {
        dataplane_internal::emit_slot_telemetry(
            w, failed_pool, failed_target, stream.req_start_ns, 0,
            dataplane::TelemetryOutcomeFlag.PassiveFailure, live_after, now_ns,
        );
        stream.retry_count = core::add_sat_i64(stream.retry_count, 1) as u8;
        if select_h2_retry_target(w, snap, stream) {
            let c_ms = h2_stream_resolve_timeout(snap, stream, dataplane::PoolTimeoutKind.Connect);
            stream.deadline_ns = dataplane_internal::calc_deadline_ns(now_ns, c_ms);
            stream.stage = dataplane::H2StreamStage.ConnectUpstream;
            return;
        }
    }

    fail_h2_stream_upstream(
        w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
        dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
    );
}

fn finish_h2_stream_tcp_connect(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    stream_idx: i32,
    target:     const proxy::UpstreamTarget&,
    write_ms:   u64,
    now_ns:     u64,
) {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h2_streams.len else { return; }
    let stream .= w.h2_streams[si];
    stream.upstream_writable = false;
    stream.upstream_use_tls = target.use_tls;
    if target.use_tls {
        let ep, ok_tls = dataplane_internal::open_client_tls_for_target(w, target);
        if !ok_tls {
            handle_h2_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
            return;
        }
        stream.has_upstream_tls = true;
        stream.upstream_tls = ep;
        stream.stage = dataplane::H2StreamStage.UpstreamTlsHandshake;
    } else {
        stream.stage = dataplane::H2StreamStage.SendUpstreamHead;
    }
    stream.deadline_ns = dataplane_internal::calc_deadline_ns(
        now_ns, if write_ms > 0 { write_ms } else { dataplane::CONN_DEFAULT_WRITE_MS },
    );
}

fn begin_fresh_h2_stream_dial(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    stream_idx: i32,
    now_ns:     u64,
) {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h2_streams.len else { return; }
    let stream .= w.h2_streams[si];
    let pi = stream.pool_idx as i64;
    let ti = stream.target_idx as i64;
    guard !stream.indices_orphaned && pi >= 0 && pi < snap.pools.len else {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return;
    }
    let cl .= snap.pools[pi].cluster;
    guard ti >= 0 && ti < cl.targets.len else {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return;
    }
    let target .= cl.targets[ti];
    stream.upstream_use_tls = target.use_tls;
    let write_ms = h2_stream_resolve_timeout(snap, stream, dataplane::PoolTimeoutKind.Write);
    let conn_ms = h2_stream_resolve_timeout(snap, stream, dataplane::PoolTimeoutKind.Connect);
    let pooled_fd, pooled_cid, pool_hit = dataplane_internal::try_acquire_pooled_upstream(w, target, now_ns);
    if pool_hit {
        stream.upstream_fd = pooled_fd;
        stream.upstream_pool_conn_id = pooled_cid;
        stream.stage = dataplane::H2StreamStage.SendUpstreamHead;
        stream.deadline_ns = dataplane_internal::calc_deadline_ns(now_ns, write_ms);
        return;
    }
    var cstate: i32 = 0;
    let fd = net::tcp_connect_begin(target.host[..], target.port, cstate);
    if fd <= 0 || cstate < 0 {
        handle_h2_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
        return;
    }
    let _ = net::tcp_set_nonblocking(fd, true);
    let _ = net::tcp_set_nodelay(fd, true);
    stream.upstream_fd = fd;
    stream.upstream_pool_conn_id = -1;
    stream.deadline_ns = dataplane_internal::calc_deadline_ns(now_ns, conn_ms);
    if cstate == 0 {
        finish_h2_stream_tcp_connect(w, snap, dec, stream_idx, target, write_ms, now_ns);
    }
}

fn step_h2_stream_connect(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    stream_idx: i32,
    now_ns:     u64,
) {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h2_streams.len else { return; }
    let stream .= w.h2_streams[si];
    if stream.upstream_fd < 0 {
        begin_fresh_h2_stream_dial(w, snap, dec, stream_idx, now_ns);
        return;
    }
    guard !stream.upstream_hup else {
        handle_h2_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
        return;
    }
    guard stream.upstream_writable else { return; }
    let poll_rc = net::tcp_connect_poll(stream.upstream_fd);
    if poll_rc < 0 {
        handle_h2_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
        return;
    }
    guard poll_rc == 0 else { return; }
    let pi = stream.pool_idx as i64;
    let ti = stream.target_idx as i64;
    guard !stream.indices_orphaned && pi >= 0 && pi < snap.pools.len else {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return;
    }
    let cl .= snap.pools[pi].cluster;
    guard ti >= 0 && ti < cl.targets.len else {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return;
    }
    let target .= cl.targets[ti];
    let write_ms = h2_stream_resolve_timeout(snap, stream, dataplane::PoolTimeoutKind.Write);
    finish_h2_stream_tcp_connect(w, snap, dec, stream_idx, target, write_ms, now_ns);
}

fn flush_h2_stream_upstream_tls_tx(stream: dataplane::H2StreamSlot&) -> bool {
    if stream.has_upstream_tls {
        guard dataplane_internal::drain_tls_to_wire_buf(
            stream.upstream_tls, stream.upstream_tls_tx,
        ) else {
            return false;
        }
    }
    return dataplane_internal::flush_raw_wire_buf(stream.upstream_fd, stream.upstream_tls_tx);
}

fn pump_h2_stream_upstream_rx(stream: dataplane::H2StreamSlot&) -> bool {
    if !stream.has_upstream_tls {
        return dataplane_internal::pump_plain_side_rx(stream.upstream_fd, stream.upstream_rx, stream.upstream_eof);
    }
    return dataplane_internal::pump_tls_side_rx(
        stream.upstream_fd, stream.upstream_tls, stream.upstream_rx,
        stream.upstream_tls_rx, stream.upstream_tls_tx, stream.upstream_eof,
        stream.upstream_tls_more_in,
    );
}

fn step_h2_stream_upstream_tls_iter(stream: dataplane::H2StreamSlot&) -> i32 {
    if !tls::tls_endpoint_is_established(stream.upstream_tls) {
        let hs = tls::tls_endpoint_step_handshake(stream.upstream_tls);
        guard flush_h2_stream_upstream_tls_tx(stream) else { return -1; }
        if stream.upstream_tls_rx.len > 0 && !pump_h2_stream_upstream_rx(stream) {
            return -1;
        }
        if !tls::tls_endpoint_is_established(stream.upstream_tls) {
            return if dataplane_internal::is_tls_rx_recoverable(hs) { 0 } else { -1 };
        }
    }
    guard flush_h2_stream_upstream_tls_tx(stream) else { return -1; }
    if stream.upstream_tls_tx.len == 0 && tls::tls_endpoint_pending_wire(stream.upstream_tls) == 0 {
        return 1;
    }
    return 0;
}

fn step_h2_stream_upstream_tls(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    stream_idx: i32,
    now_ns:     u64,
) {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h2_streams.len else { return; }
    let stream .= w.h2_streams[si];
    guard flush_h2_stream_upstream_tls_tx(stream) && pump_h2_stream_upstream_rx(stream) else {
        handle_h2_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
        return;
    }
    for _ in H2_TLS_HANDSHAKE_STEP_ITERS {
        let rc = step_h2_stream_upstream_tls_iter(stream);
        if rc == 1 {
            stream.stage = dataplane::H2StreamStage.SendUpstreamHead;
            stream.deadline_ns = dataplane_internal::calc_deadline_ns(
                now_ns, h2_stream_resolve_timeout(snap, stream, dataplane::PoolTimeoutKind.Write),
            );
            return;
        }
        if rc == 0 { break; }
        handle_h2_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
        return;
    }
    if stream.upstream_hup || dataplane_internal::is_tls_handshake_eof_stalled(
        stream.upstream_tls, stream.upstream_eof, stream.upstream_tls_rx.len,
    ) {
        handle_h2_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
    }
}

fn pump_h2_stream_tx_to_upstream(stream: dataplane::H2StreamSlot&) -> bool {
    if !stream.has_upstream_tls {
        return dataplane_internal::flush_raw_wire_buf(stream.upstream_fd, stream.upstream_tx);
    }
    while stream.upstream_tx.len > 0 && stream.upstream_tls_tx.len < H2_TLS_APP_TX_SOFT_CAP {
        let wn, st = tls::tls_endpoint_write_app(stream.upstream_tls, stream.upstream_tx[..]);
        if wn > 0 { stream.upstream_tx.compact_wire_buffer(wn); }
        if st == tls::TlsBackendStatus.WantWrite || wn == 0 { break; }
        guard st == tls::TlsBackendStatus.Ok else { return false; }
    }
    return flush_h2_stream_upstream_tls_tx(stream);
}

fn feed_h2_up_head_slabs_to_tx(w: dataplane::WorkerRuntime&, stream: dataplane::H2StreamSlot&) {
    while stream.up_head_bytes > 0 && stream.upstream_tx.len < stream.upstream_tx.cap {
        let chunk = h2_slab_peek(w, stream.up_head_head_slab);
        guard chunk.len > 0 else { break; }
        let rem_cap = stream.upstream_tx.cap - stream.upstream_tx.len;
        let take = min(chunk.len, rem_cap);
        guard take > 0 && take <= chunk.len && stream.upstream_tx.try_append(chunk[..take]) else {
            break;
        }
        h2_slab_consume(
            w, stream.up_head_head_slab, stream.up_head_tail_slab, stream.up_head_bytes, take,
        );
    }
}

fn step_h2_stream_send_head(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    stream_idx: i32,
    now_ns:     u64,
) {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h2_streams.len else { return; }
    let stream .= w.h2_streams[si];
    feed_h2_up_head_slabs_to_tx(w, stream);
    guard pump_h2_stream_tx_to_upstream(stream) else {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return;
    }
    if stream.up_head_bytes == 0 {
        stream.upstream_wrote_any = true;
    }
    let pending_tls = if stream.has_upstream_tls {
        core::add_sat_i64(
            tls::tls_endpoint_pending_wire(stream.upstream_tls), stream.upstream_tls_tx.len,
        )
    } else {
        0
    };
    if stream.up_head_bytes == 0 && stream.upstream_tx.len == 0 && pending_tls == 0 {
        stream.stage = dataplane::H2StreamStage.RelayBody;
        let kind = if stream.disable_buffering {
            dataplane::PoolTimeoutKind.Idle
        } else {
            dataplane::PoolTimeoutKind.Read
        };
        let to_ms = h2_stream_resolve_timeout(snap, stream, kind);
        stream.deadline_ns = dataplane_internal::calc_deadline_ns(now_ns, to_ms);
    }
}
