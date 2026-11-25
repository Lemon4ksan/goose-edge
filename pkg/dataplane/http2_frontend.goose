// SPDX-License-Identifier: Apache-2.0

// HTTP/2 (ALPN "h2") multiplexed edge frontend and per-stream upstream HTTP/1.x relay.
namespace dataplane;

const H2_STREAM_MAX_PER_WORKER:     i64 = 1024;
const H2_SLAB_BYTES:                i64 = 4096;
const H2_MAX_REQ_STAGING_PRESSURE:  i64 = 32768;
const H2_DEFAULT_CLIENT_READ_MS:    u64 = 15000;
const H2_DEFAULT_CLOSING_MS:        u64 = 5000;
const H2_MAX_UPSTREAM_HEADER_BYTES: i64 = 16384;

// ---- Shared 4 KiB Linked Slab FIFO (Worker-Owned) ------------------------

fn alloc_h2_slab(w: WorkerRuntime&) -> i32, bool {
    if w.free_h2_slabs.len > 0 {
        let last_i = core::sub_sat_i64(w.free_h2_slabs.len, 1);
        let idx = w.free_h2_slabs[last_i];
        w.free_h2_slabs.resize(last_i);
        w.h2_slab_meta[idx] = H2TxSlabMeta { .. };
        return idx, true;
    }
    let idx = w.h2_slab_meta.len as i32;
    w.h2_slab_data.push(H2TxSlabData { .. });
    w.h2_slab_meta.push(H2TxSlabMeta { .. });
    return idx, true;
}

fn free_h2_slab_chain(
    w:     WorkerRuntime&,
    head:  i32&,
    tail:  i32&,
    bytes: i64&,
) {
    var cur = head;
    while cur >= 0 && cur < w.h2_slab_meta.len {
        let nxt = w.h2_slab_meta[cur].next;
        core::secure_zeroize_slice(w.h2_slab_data[cur].bytes[..]);
        w.h2_slab_meta[cur] = H2TxSlabMeta { .. };
        w.free_h2_slabs.push(cur);
        cur = nxt;
    }
    head = -1;
    tail = -1;
    bytes = 0;
}

fn h2_slab_append(
    w:     WorkerRuntime&,
    head:  i32&,
    tail:  i32&,
    total: i64&,
    src:   const u8[:],
) -> bool {
    guard src.len > 0 else { return true; }
    var off: i64 = 0;
    while off < src.len {
        if tail < 0 || w.h2_slab_meta[tail].tail >= H2_SLAB_BYTES {
            let sid, ok = alloc_h2_slab(w);
            guard ok else { return false; }
            if tail >= 0 {
                w.h2_slab_meta[tail].next = sid;
            } else {
                head = sid;
            }
            tail = sid;
        }
        let m .= w.h2_slab_meta[tail];
        let t_off = m.tail as i64;
        let take = min(H2_SLAB_BYTES - t_off, src.len - off);
        for i in take {
            w.h2_slab_data[tail].bytes[t_off + i] = src[off + i];
        }
        m.tail = (t_off + take) as u16;
        total = core::add_sat_i64(total, take);
        off += take;
    }
    return true;
}

fn h2_slab_peek(w: const WorkerRuntime&, head: i32) -> const u8[:] {
    guard head >= 0 && head < w.h2_slab_meta.len else { return ""; }
    let m .= w.h2_slab_meta[head];
    let h = m.head as i64;
    let t = m.tail as i64;
    guard h >= 0 && t > h && t <= H2_SLAB_BYTES else { return ""; }
    return w.h2_slab_data[head].bytes[h..t];
}

fn h2_slab_consume(
    w:     WorkerRuntime&,
    head:  i32&,
    tail:  i32&,
    total: i64&,
    n:     i64,
) {
    var rem = n;
    while rem > 0 && head >= 0 && head < w.h2_slab_meta.len {
        let cur = head;
        let avail: i64 = (w.h2_slab_meta[cur].tail as i64) - w.h2_slab_meta[cur].head;
        let take = min(avail, rem);
        w.h2_slab_meta[cur].head = (w.h2_slab_meta[cur].head + take) as u16;
        total = core::sub_sat_i64(total, take);
        rem -= take;
        if w.h2_slab_meta[cur].head >= w.h2_slab_meta[cur].tail {
            let nxt = w.h2_slab_meta[cur].next;
            core::secure_zeroize_slice(w.h2_slab_data[cur].bytes[..]);
            w.h2_slab_meta[cur] = H2TxSlabMeta { .. };
            w.free_h2_slabs.push(cur);
            head = nxt;
            if head < 0 { tail = -1; }
        }
    }
}

// ---- RFC 9113 Request Header Translation ---------------------------------

// Returns true for HTTP/1.x hop-by-hop headers forbidden on HTTP/2 (RFC 9113 Section 8.2.2).
fn is_h2_hop_by_hop_header(name: const u8[:]) -> bool {
    return name.eq_ascii_fold("connection")
        || name.eq_ascii_fold("keep-alive")
        || name.eq_ascii_fold("proxy-connection")
        || name.eq_ascii_fold("transfer-encoding")
        || name.eq_ascii_fold("te")
        || name.eq_ascii_fold("trailer")
        || name.eq_ascii_fold("upgrade");
}

struct H2PseudoAccum {
    seen_method:    bool = false,
    seen_scheme:    bool = false,
    seen_authority: bool = false,
    seen_path:      bool = false,
    has_cl:         bool = false,
    parsed_cl:      i64  = -1,
}

fn apply_h2_authority_pseudo(
    val:      const u8[:],
    acc:      H2PseudoAccum&,
    out_head: ProxyRequestHead&,
) -> bool {
    guard !acc.seen_authority && val.len > 0 else { return false; }
    if out_head.host.len > 0 {
        guard out_head.host[..].eq_ascii_fold(val) else { return false; }
    } else {
        guard out_head.host.try_set(val) else { return false; }
    }
    acc.seen_authority = true;
    return true;
}

fn apply_h2_pseudo_field(
    name:     const u8[:],
    val:      const u8[:],
    acc:      H2PseudoAccum&,
    out_head: ProxyRequestHead&,
) -> bool {
    if name == ":method" {
        guard !acc.seen_method && val.len > 0 && out_head.method.try_set(val) else { return false; }
        acc.seen_method = true;
        return true;
    }
    if name == ":scheme" {
        guard !acc.seen_scheme && val.len > 0 && out_head.scheme.try_set(val) else { return false; }
        acc.seen_scheme = true;
        return true;
    }
    if name == ":authority" {
        return apply_h2_authority_pseudo(val, acc, out_head);
    }
    if name == ":path" {
        guard !acc.seen_path && val.len > 0 && out_head.uri.try_set(val) else { return false; }
        acc.seen_path = true;
        return true;
    }
    return false;
}

fn apply_h2_regular_field(
    name:      const u8[:],
    val:       const u8[:],
    acc:       H2PseudoAccum&,
    out_head:  ProxyRequestHead&,
    out_arena: http::OverflowArena&,
) -> bool {
    if is_h2_hop_by_hop_header(name) {
        return true;
    }
    if name.eq_ascii_fold("host") {
        if out_head.host.len == 0 {
            return out_head.host.try_set(val);
        }
        return out_head.host[..].eq_ascii_fold(val);
    }
    if name.eq_ascii_fold("content-length") {
        let cl_u64, ok_cl = val.parse_u64_dec();
        guard ok_cl && cl_u64 <= 0x7FFFFFFFFFFFFFFF else { return false; }
        let cl_i64 = cl_u64 as i64;
        if acc.has_cl && acc.parsed_cl != cl_i64 { return false; }
        acc.has_cl = true;
        acc.parsed_cl = cl_i64;
    }
    return http::append_header_spill(out_head.headers, out_arena, name, val);
}

fn apply_h2_header_view_entry(
    ev_hdrs:   const http::HeaderView&,
    entry:     http::HeaderEntry,
    acc:       H2PseudoAccum&,
    out_head:  ProxyRequestHead&,
    out_arena: http::OverflowArena&,
) -> bool {
    let hn = http::header_view_name(ev_hdrs, entry);
    let hv = http::header_view_value(ev_hdrs, entry);
    if hn.len > 0 && hn[0] == ':' {
        return apply_h2_pseudo_field(hn, hv, acc, out_head);
    }
    return apply_h2_regular_field(hn, hv, acc, out_head, out_arena);
}

// Translates a decoded HTTP/2 `HeaderView` into a protocol-neutral `ProxyRequestHead`
// and overflow header arena (up to 64 KiB), stripping RFC 9113 hop-by-hop fields.
//
// Example:
//   ev_hdrs = [":method": "GET", ":scheme": "https", ":authority": "a.test", ":path": "/x"]
//   returns: true, out_head = { method: "GET", host: "a.test", uri: "/x", body_mode: FixedLength }
fn extract_h2_request_meta(
    ev_hdrs:    const http::HeaderView&,
    client_ip:  const u8[:],
    end_stream: bool,
    out_head:   ProxyRequestHead&,
    out_arena:  http::OverflowArena&,
) -> bool {
    reset_proxy_request_head(out_head);
    http::reset_overflow_arena(out_arena);
    var committed = false;
    defer if !committed {
        reset_proxy_request_head(out_head);
        http::reset_overflow_arena(out_arena);
    };

    guard out_head.client_ip.try_set(client_ip) else { return false; }
    var acc = H2PseudoAccum { .. };
    for &entry in ev_hdrs.entries {
        guard apply_h2_header_view_entry(ev_hdrs, entry, acc, out_head, out_arena) else {
            return false;
        }
    }
    guard acc.seen_method && acc.seen_scheme && acc.seen_path && out_head.host.len > 0 else {
        return false;
    }
    out_head.keep_alive = true;
    out_head.is_http10 = false;
    out_head.is_ws_upgrade = false;
    if end_stream {
        guard !acc.has_cl || acc.parsed_cl == 0 else { return false; }
        out_head.body_mode = proxy::StreamBodyMode.FixedLength;
        out_head.content_length = 0;
    } else if acc.has_cl {
        out_head.body_mode = proxy::StreamBodyMode.FixedLength;
        out_head.content_length = acc.parsed_cl;
    } else {
        out_head.body_mode = proxy::StreamBodyMode.Chunked;
        out_head.content_length = 0;
    }
    committed = true;
    return true;
}

// ---- H2 Session Wire Draining & TLS App Pumping --------------------------

fn drain_h2_session_into_slabs(w: WorkerRuntime&, slot: ConnSlot&) -> bool {
    guard slot.h2_sess.slot_idx >= 0 else { return true; }
    w.h2_drain_scratch.clear();
    let n = http2::h2_edge_drain_wire(slot.h2_sess, w.h2_drain_scratch);
    guard n > 0 else { return true; }
    let ok = h2_slab_append(
        w, slot.h2_tx_head_slab, slot.h2_tx_tail_slab, slot.h2_tx_bytes, w.h2_drain_scratch[..n],
    );
    core::secure_zeroize_slice(w.h2_drain_scratch[..]);
    w.h2_drain_scratch.clear();
    return ok;
}

fn pump_one_h2_tx_slab_to_tls(w: WorkerRuntime&, slot: ConnSlot&) -> i32 {
    guard drain_tls_to_wire_buf(slot.client_tls, slot.client_tls_tx) else { return -1; }
    guard flush_raw_wire_buf(slot.client_fd, slot.client_tls_tx) else { return -1; }
    guard slot.h2_tx_bytes > 0 else { return 0; }
    let chunk = h2_slab_peek(w, slot.h2_tx_head_slab);
    guard chunk.len > 0 else { return 0; }
    let wn, st = tls::tls_endpoint_write_app(slot.client_tls, chunk);
    if wn > 0 {
        h2_slab_consume(w, slot.h2_tx_head_slab, slot.h2_tx_tail_slab, slot.h2_tx_bytes, wn);
    }
    if st == tls::TlsBackendStatus.WantWrite || wn == 0 {
        return 0;
    }
    return if st == tls::TlsBackendStatus.Ok { 1 } else { -1 };
}

fn pump_h2_tx_to_tls(w: WorkerRuntime&, slot: ConnSlot&) -> bool {
    guard drain_h2_session_into_slabs(w, slot) else { return false; }
    for _ in 8 {
        let rc = pump_one_h2_tx_slab_to_tls(w, slot);
        if rc < 0 { return false; }
        if rc == 0 { break; }
    }
    guard drain_tls_to_wire_buf(slot.client_tls, slot.client_tls_tx) else { return false; }
    return flush_raw_wire_buf(slot.client_fd, slot.client_tls_tx);
}

fn h2_conn_has_active_streams(w: const WorkerRuntime&, conn_idx: i32) -> bool {
    for &hs in w.h2_streams {
        if hs.in_use && hs.conn_idx == conn_idx { return true; }
    }
    return false;
}

fn h2_conn_has_ingress_backpressure(w: const WorkerRuntime&, conn_idx: i32) -> bool {
    for &hs in w.h2_streams {
        guard hs.in_use && hs.conn_idx == conn_idx else { continue; }
        if hs.req_body_bytes >= H2_MAX_REQ_STAGING_PRESSURE {
            return true;
        }
    }
    return false;
}

// ---- H2StreamSlot Lifecycle & Pool Management ----------------------------

fn reset_h2_stream_slot(w: WorkerRuntime&, stream: H2StreamSlot&) {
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
    stream.stage = H2StreamStage.Idle;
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
    stream.pending_err_status = 0;
    stream.disable_buffering = false;
    stream.req_body_mode = proxy::StreamBodyMode.FixedLength;
    stream.req_content_length = 0;
    stream.max_body_bytes = 0;
    stream.req_body_bytes_relayed = 0;
    stream.req_start_ns = 0;
    stream.deadline_ns = 0;
    stream.last_resp_status = 0;
}

fn find_h2_stream_slot(w: const WorkerRuntime&, conn_idx: i32, stream_id: u32) -> i32 {
    for &hs, i in w.h2_streams {
        if hs.in_use && hs.conn_idx == conn_idx && hs.stream_id == stream_id {
            return i as i32;
        }
    }
    return -1;
}

fn alloc_h2_stream_slot(w: WorkerRuntime&) -> i32, bool {
    if w.free_h2_streams.len > 0 {
        let last_i = core::sub_sat_i64(w.free_h2_streams.len, 1);
        let idx = w.free_h2_streams[last_i];
        w.free_h2_streams.resize(last_i);
        reset_h2_stream_slot(w, w.h2_streams[idx]);
        w.h2_streams[idx].in_use = true;
        return idx, true;
    }
    guard w.h2_streams.len < H2_STREAM_MAX_PER_WORKER else { return -1, false; }
    let idx = w.h2_streams.len as i32;
    w.h2_streams.push(H2StreamSlot { in_use: true, .. });
    return idx, true;
}

fn release_h2_stream_target_active(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    stream: H2StreamSlot&,
) {
    guard stream.counted_target_active else { return; }
    stream.counted_target_active = false;
    if stream.indices_orphaned { return; }
    guard stream.pool_idx >= 0 && stream.pool_idx < TARGET_INDEX_CAP else { return; }
    guard stream.target_idx >= 0 && stream.target_idx < TARGET_INDEX_CAP else { return; }
    if w.target_active_conns[stream.pool_idx][stream.target_idx] > 0 {
        w.target_active_conns[stream.pool_idx][stream.target_idx] =
            core::sub_sat_i64(w.target_active_conns[stream.pool_idx][stream.target_idx], 1) as i32;
    }
    let live_cur = worker_live_target_conns(w, stream.pool_idx, stream.target_idx);
    sync_pool_target_active_count(snap, stream.pool_idx, stream.target_idx, live_cur);
}

fn release_or_park_h2_stream_fd(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    stream: H2StreamSlot&,
    mode:   UpstreamEndMode,
    now_ns: u64,
) {
    if stream.upstream_pool_conn_id >= 0 {
        if mode == UpstreamEndMode.ReleaseToPool {
            let _ = net::release_connection(
                w.upstream_pool, stream.upstream_pool_conn_id, now_ns as i64,
            );
        } else {
            let _ = net::close_pooled_connection(w.upstream_pool, stream.upstream_pool_conn_id);
        }
        stream.upstream_pool_conn_id = -1;
        return;
    }
    let can_park = mode == UpstreamEndMode.ReleaseToPool
        && !stream.indices_orphaned
        && !stream.upstream_use_tls
        && !stream.has_upstream_tls
        && stream.pool_idx >= 0
        && stream.pool_idx < snap.pools.len
        && stream.target_idx >= 0
        && stream.target_idx < snap.pools[stream.pool_idx].cluster.targets.len;
    if !can_park {
        net::tcp_close(stream.upstream_fd);
        return;
    }
    let _ = net::reclaim_idle_origin_groups(w.upstream_pool);
    let key = proxy_internal::build_upstream_pool_key(
        snap.pools[stream.pool_idx].cluster.targets[stream.target_idx],
    );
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
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    stream: H2StreamSlot&,
    mode:   UpstreamEndMode,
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
}

fn close_h2_stream_slot(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    stream_idx: i32,
    mode:       UpstreamEndMode,
    now_ns:     u64,
) {
    guard stream_idx >= 0 && stream_idx < w.h2_streams.len else { return; }
    let stream .= w.h2_streams[stream_idx];
    guard stream.in_use else { return; }
    close_h2_stream_upstream(w, snap, stream, mode, now_ns);
    reset_h2_stream_slot(w, stream);
    w.free_h2_streams.push(stream_idx);
}

fn close_all_h2_streams_for_conn(
    w:        WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    conn_idx: i32,
    now_ns:   u64,
) {
    for si in w.h2_streams.len {
        if w.h2_streams[si].in_use && w.h2_streams[si].conn_idx == conn_idx {
            close_h2_stream_slot(w, snap, si as i32, UpstreamEndMode.CloseSocket, now_ns);
        }
    }
}

fn close_h2_conn_and_streams(
    w:        WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    conn_idx: i32,
    now_ns:   u64,
) {
    close_all_h2_streams_for_conn(w, snap, conn_idx, now_ns);
    if conn_idx >= 0 && conn_idx < w.conns.len {
        let slot .= w.conns[conn_idx];
        free_h2_slab_chain(w, slot.h2_tx_head_slab, slot.h2_tx_tail_slab, slot.h2_tx_bytes);
        if slot.h2_sess.slot_idx >= 0 {
            http2::h2_edge_close(slot.h2_sess);
        }
    }
    close_conn_slot(w, snap, conn_idx, now_ns);
}

// ---- H2 Local Response Helpers -------------------------------------------

fn send_h2_local_decision(
    w:         WorkerRuntime&,
    slot:      ConnSlot&,
    stream_id: u32,
    dec:       const CoreDecision&,
) -> bool {
    let has_body = dec.response_body.len > 0;
    guard http2::h2_edge_send_headers(
        slot.h2_sess, stream_id, dec.status_code, dec.response_headers, !has_body,
    ) else {
        return false;
    }
    if has_body {
        let sent, ok_d = http2::h2_edge_send_data(
            slot.h2_sess, stream_id, dec.response_body[..], true,
        );
        guard ok_d && sent == dec.response_body.len else {
            let _ = http2::h2_edge_reset_stream(slot.h2_sess, stream_id, rfc::H2_ERR_CANCEL);
            return drain_h2_session_into_slabs(w, slot);
        }
    }
    return drain_h2_session_into_slabs(w, slot);
}

fn send_h2_local_status(
    w:         WorkerRuntime&,
    snap:      const state::RuntimeSnapshot&,
    dec:       CoreDecision&,
    slot:      ConnSlot&,
    stream_id: u32,
    status:    i32,
    msg:       const u8[:],
) -> bool {
    var altsvc: u8[..64] = [];
    resolve_slot_altsvc_val(snap, slot, altsvc);
    reset_core_decision(dec);
    emit_error_decision(dec, status, msg, true, resolve_via_name(snap), 0, altsvc[..]);
    return send_h2_local_decision(w, slot, stream_id, dec);
}

// ---- H2 Stream Upstream Connect, TLS & Head Write ------------------------

fn h2_stream_resolve_timeout(
    snap:   const state::RuntimeSnapshot&,
    stream: const H2StreamSlot&,
    kind:   PoolTimeoutKind,
) -> u64 {
    return resolve_pool_timeout_ms_by_idx(snap, stream.pool_idx, stream.indices_orphaned, kind);
}

fn fail_h2_stream_upstream(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        CoreDecision&,
    stream_idx: i32,
    status:     i32,
    msg:        const u8[:],
    outcome:    TelemetryOutcomeFlag,
    now_ns:     u64,
) {
    let stream .= w.h2_streams[stream_idx];
    let c_idx = stream.conn_idx;
    let sid = stream.stream_id;
    let p_idx = stream.pool_idx;
    let t_idx = stream.target_idx;
    let orphaned = stream.indices_orphaned;
    let rstart = stream.req_start_ns;
    let was_sent = stream.resp_head_sent;

    close_h2_stream_upstream(w, snap, stream, UpstreamEndMode.AbortFailure, now_ns);
    if !orphaned {
        let live_after = worker_live_target_conns(w, p_idx, t_idx);
        emit_slot_telemetry(w, p_idx, t_idx, rstart, status, outcome, live_after, now_ns);
    }
    if c_idx >= 0 && c_idx < w.conns.len && w.conns[c_idx].in_use {
        let slot .= w.conns[c_idx];
        if !was_sent {
            let _ = send_h2_local_status(w, snap, dec, slot, sid, status, msg);
        } else {
            let _ = http2::h2_edge_reset_stream(slot.h2_sess, sid, rfc::H2_ERR_CANCEL);
            let _ = drain_h2_session_into_slabs(w, slot);
        }
        slot.h2_needs_step = true;
    }
    reset_h2_stream_slot(w, stream);
    w.free_h2_streams.push(stream_idx);
}

fn finish_h2_stream_tcp_connect(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        CoreDecision&,
    stream_idx: i32,
    target:     const proxy::UpstreamTarget&,
    write_ms:   u64,
    now_ns:     u64,
) {
    let stream .= w.h2_streams[stream_idx];
    stream.upstream_writable = false;
    if target.use_tls {
        let ep, ok_tls = open_client_tls_for_target(w, target);
        if !ok_tls {
            fail_h2_stream_upstream(
                w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
                TelemetryOutcomeFlag.PassiveFailure, now_ns,
            );
            return;
        }
        stream.has_upstream_tls = true;
        stream.upstream_tls = ep;
        stream.stage = H2StreamStage.UpstreamTlsHandshake;
    } else {
        stream.stage = H2StreamStage.SendUpstreamHead;
    }
    stream.deadline_ns = calc_deadline_ns(
        now_ns, if write_ms > 0 { write_ms } else { CONN_DEFAULT_WRITE_MS },
    );
}

fn begin_fresh_h2_stream_dial(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        CoreDecision&,
    stream_idx: i32,
    now_ns:     u64,
) {
    let stream .= w.h2_streams[stream_idx];
    guard !stream.indices_orphaned
        && stream.pool_idx >= 0 && stream.pool_idx < snap.pools.len
        && stream.target_idx >= 0
        && stream.target_idx < snap.pools[stream.pool_idx].cluster.targets.len else {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return;
    }
    let target .= snap.pools[stream.pool_idx].cluster.targets[stream.target_idx];
    let write_ms = h2_stream_resolve_timeout(snap, stream, PoolTimeoutKind.Write);
    let conn_ms = h2_stream_resolve_timeout(snap, stream, PoolTimeoutKind.Connect);
    let pooled_fd, pooled_cid, pool_hit = try_acquire_pooled_upstream(w, target, now_ns);
    if pool_hit {
        stream.upstream_fd = pooled_fd;
        stream.upstream_pool_conn_id = pooled_cid;
        stream.stage = H2StreamStage.SendUpstreamHead;
        stream.deadline_ns = calc_deadline_ns(now_ns, write_ms);
        return;
    }
    var cstate: i32 = 0;
    let fd = net::tcp_connect_begin(target.host[..], target.port, cstate);
    if fd <= 0 || cstate < 0 {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return;
    }
    let _ = net::tcp_set_nonblocking(fd, true);
    let _ = net::tcp_set_nodelay(fd, true);
    stream.upstream_fd = fd;
    stream.upstream_pool_conn_id = -1;
    stream.deadline_ns = calc_deadline_ns(now_ns, conn_ms);
    if cstate == 0 {
        finish_h2_stream_tcp_connect(w, snap, dec, stream_idx, target, write_ms, now_ns);
    }
}

fn step_h2_stream_connect(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        CoreDecision&,
    stream_idx: i32,
    now_ns:     u64,
) {
    let stream .= w.h2_streams[stream_idx];
    if stream.upstream_fd < 0 {
        begin_fresh_h2_stream_dial(w, snap, dec, stream_idx, now_ns);
        return;
    }
    guard !stream.upstream_hup else {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return;
    }
    guard stream.upstream_writable else { return; }
    let poll_rc = net::tcp_connect_poll(stream.upstream_fd);
    if poll_rc < 0 {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return;
    }
    guard poll_rc == 0 else { return; }
    if stream.indices_orphaned || stream.pool_idx < 0 || stream.pool_idx >= snap.pools.len {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return;
    }
    let target .= snap.pools[stream.pool_idx].cluster.targets[stream.target_idx];
    let write_ms = h2_stream_resolve_timeout(snap, stream, PoolTimeoutKind.Write);
    finish_h2_stream_tcp_connect(w, snap, dec, stream_idx, target, write_ms, now_ns);
}

fn flush_h2_stream_upstream_tls_tx(stream: H2StreamSlot&) -> bool {
    while stream.has_upstream_tls && tls::tls_endpoint_pending_wire(stream.upstream_tls) > 0
        && stream.upstream_tls_tx.len < stream.upstream_tls_tx.cap {
        let free_cap = core::sub_sat_i64(stream.upstream_tls_tx.cap, stream.upstream_tls_tx.len);
        guard free_cap > 0 else { break; }
        var tmp: u8[8192] = [0; 8192];
        let want = min(8192, free_cap);
        let n, st = tls::tls_endpoint_drain_wire(stream.upstream_tls, tmp[..want]);
        if n > 0 {
            guard stream.upstream_tls_tx.try_append(tmp[..n]) else { return false; }
        }
        guard st == tls::TlsBackendStatus.Ok || st == tls::TlsBackendStatus.WantRead else {
            return false;
        }
        if n == 0 { break; }
    }
    return flush_raw_wire_buf(stream.upstream_fd, stream.upstream_tls_tx);
}

fn pump_h2_stream_upstream_rx(stream: H2StreamSlot&) -> bool {
    if !stream.has_upstream_tls {
        return pump_plain_side_rx(stream.upstream_fd, stream.upstream_rx, stream.upstream_eof);
    }
    return pump_tls_side_rx(
        stream.upstream_fd, stream.upstream_tls, stream.upstream_rx,
        stream.upstream_tls_rx, stream.upstream_tls_tx, stream.upstream_eof,
        stream.upstream_tls_more_in,
    );
}

fn step_h2_stream_upstream_tls_iter(stream: H2StreamSlot&) -> i32 {
    if !tls::tls_endpoint_is_established(stream.upstream_tls) {
        let hs = tls::tls_endpoint_step_handshake(stream.upstream_tls);
        guard flush_h2_stream_upstream_tls_tx(stream) else { return -1; }
        if stream.upstream_tls_rx.len > 0 && !pump_h2_stream_upstream_rx(stream) {
            return -1;
        }
        if !tls::tls_endpoint_is_established(stream.upstream_tls) {
            return if is_tls_rx_recoverable(hs) { 0 } else { -1 };
        }
    }
    guard flush_h2_stream_upstream_tls_tx(stream) else { return -1; }
    if stream.upstream_tls_tx.len == 0 && tls::tls_endpoint_pending_wire(stream.upstream_tls) == 0 {
        return 1;
    }
    return 0;
}

fn step_h2_stream_upstream_tls(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        CoreDecision&,
    stream_idx: i32,
    now_ns:     u64,
) {
    let stream .= w.h2_streams[stream_idx];
    guard flush_h2_stream_upstream_tls_tx(stream) && pump_h2_stream_upstream_rx(stream) else {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return;
    }
    for _ in 6 {
        let rc = step_h2_stream_upstream_tls_iter(stream);
        if rc == 1 {
            stream.stage = H2StreamStage.SendUpstreamHead;
            stream.deadline_ns = calc_deadline_ns(
                now_ns, h2_stream_resolve_timeout(snap, stream, PoolTimeoutKind.Write),
            );
            return;
        }
        if rc == 0 { break; }
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return;
    }
}

fn pump_h2_stream_tx_to_upstream(stream: H2StreamSlot&) -> bool {
    if !stream.has_upstream_tls {
        return flush_raw_wire_buf(stream.upstream_fd, stream.upstream_tx);
    }
    while stream.upstream_tx.len > 0 && stream.upstream_tls_tx.len < 16384 {
        let wn, st = tls::tls_endpoint_write_app(stream.upstream_tls, stream.upstream_tx[..]);
        if wn > 0 { stream.upstream_tx.compact_wire_buffer(wn); }
        if st == tls::TlsBackendStatus.WantWrite || wn == 0 { break; }
        guard st == tls::TlsBackendStatus.Ok else { return false; }
    }
    return flush_h2_stream_upstream_tls_tx(stream);
}

fn feed_h2_up_head_slabs_to_tx(w: WorkerRuntime&, stream: H2StreamSlot&) {
    while stream.up_head_bytes > 0 && stream.upstream_tx.len < stream.upstream_tx.cap {
        let chunk = h2_slab_peek(w, stream.up_head_head_slab);
        guard chunk.len > 0 else { break; }
        let rem_cap = core::sub_sat_i64(stream.upstream_tx.cap, stream.upstream_tx.len);
        let take = min(chunk.len, rem_cap);
        guard take > 0 && stream.upstream_tx.try_append(chunk[..take]) else { break; }
        h2_slab_consume(
            w, stream.up_head_head_slab, stream.up_head_tail_slab, stream.up_head_bytes, take,
        );
    }
}

fn step_h2_stream_send_head(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        CoreDecision&,
    stream_idx: i32,
    now_ns:     u64,
) {
    let stream .= w.h2_streams[stream_idx];
    feed_h2_up_head_slabs_to_tx(w, stream);
    guard pump_h2_stream_tx_to_upstream(stream) else {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            TelemetryOutcomeFlag.PassiveFailure, now_ns,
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
        stream.stage = H2StreamStage.RelayBody;
        let kind = if stream.disable_buffering { PoolTimeoutKind.Idle } else { PoolTimeoutKind.Read };
        stream.deadline_ns = calc_deadline_ns(now_ns, h2_stream_resolve_timeout(snap, stream, kind));
    }
}

// ---- H2 Stream Relay Body & Response Translation -------------------------

fn ring_free_space(ring: const proxy::StreamRing&) -> i64 {
    let unread = core::sub_sat_i64(ring.buf.len, ring.read_pos);
    return core::sub_sat_i64(ring.buf.cap, unread);
}

fn feed_one_h2_chunked_body_slice(w: WorkerRuntime&, stream: H2StreamSlot&) -> i32 {
    let free_sp = ring_free_space(stream.relay.c2u);
    guard free_sp > 16 else { return 0; }
    let raw = h2_slab_peek(w, stream.req_body_head_slab);
    guard raw.len > 0 else { return 0; }
    let take = min(raw.len, core::sub_sat_i64(free_sp, 16));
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

fn drain_h2_chunked_req_body(w: WorkerRuntime&, stream: H2StreamSlot&) -> bool {
    while stream.req_body_bytes > 0 {
        let rc = feed_one_h2_chunked_body_slice(w, stream);
        if rc < 0 { return false; }
        if rc == 0 { break; }
    }
    if stream.req_end_seen && stream.req_body_bytes == 0 && !stream.req_end_flushed {
        guard ring_free_space(stream.relay.c2u) >= 5 else { return true; }
        let acc, ok = proxy::relay_feed_client(stream.relay, "0\r\n\r\n");
        guard ok && acc == 5 else { return false; }
        stream.req_end_flushed = true;
        stream.relay.req_done = true;
    }
    return true;
}

fn drain_h2_fixed_req_body(w: WorkerRuntime&, stream: H2StreamSlot&) -> bool {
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

fn drain_h2_req_body_slabs_to_relay(w: WorkerRuntime&, stream: H2StreamSlot&) -> bool {
    if stream.req_body_mode == proxy::StreamBodyMode.Chunked {
        return drain_h2_chunked_req_body(w, stream);
    }
    return drain_h2_fixed_req_body(w, stream);
}

fn append_h2_safe_resp_header(
    hn:        const u8[:],
    hv:        const u8[:],
    out_hdrs:  http::HeaderMap&,
    out_arena: http::OverflowArena&,
) -> bool {
    if hn.len > 0 && hn[0] == ':' { return true; }
    if is_h2_hop_by_hop_header(hn) { return true; }
    return http::append_header_spill(out_hdrs, out_arena, hn, hv);
}

fn copy_fast_h2_upstream_head(
    tmp_hdrs:    const http::HeaderMap&,
    status_code: i32,
    method:      const u8[:],
    local_end:   i64,
    out_hdrs:    http::HeaderMap&,
    out_arena:   http::OverflowArena&,
    out_chunked: bool&,
    out_cl:      i64&,
    out_ka:      bool&,
) -> bool {
    let empty_hints = http::EarlyHintsResponse { .. };
    var up_res = proxy::UpstreamHeadResult { .. };
    guard proxy::finalize_upstream_head(
        tmp_hdrs, status_code, method, empty_hints, false, local_end, up_res,
    ) else {
        return false;
    }
    out_chunked = up_res.is_chunked;
    out_cl = up_res.content_length;
    out_ka = up_res.keep_alive;
    for &e in up_res.headers.entries {
        guard append_h2_safe_resp_header(
            http::entry_name(up_res.headers, e),
            http::entry_value(up_res.headers, e),
            out_hdrs,
            out_arena,
        ) else { return false; }
    }
    return true;
}

fn copy_spill_h2_upstream_head(
    tmp_hdrs:    const http::HeaderMap&,
    tmp_arena:   const http::OverflowArena&,
    out_hdrs:    http::HeaderMap&,
    out_arena:   http::OverflowArena&,
    out_chunked: bool&,
    out_cl:      i64&,
    out_ka:      bool&,
) -> bool {
    let te_val = http::get_header_spill(tmp_hdrs, tmp_arena, "transfer-encoding");
    let cl_val = http::get_header_spill(tmp_hdrs, tmp_arena, "content-length");
    out_chunked = te_val.contains_fold("chunked");
    out_cl = -1;
    if !out_chunked && cl_val.len > 0 {
        let parsed_cl, ok_cl = cl_val.parse_u64_dec();
        guard ok_cl && parsed_cl <= 0x7FFFFFFFFFFFFFFF else { return false; }
        out_cl = parsed_cl as i64;
    }
    let conn_val = http::get_header_spill(tmp_hdrs, tmp_arena, "connection");
    out_ka = !conn_val.contains_fold("close");
    let total = http::header_count_spill(tmp_hdrs, tmp_arena);
    for idx in total {
        let ent, ok_e = http::header_entry_at_spill(tmp_hdrs, tmp_arena, idx);
        guard ok_e else { return false; }
        guard append_h2_safe_resp_header(
            http::entry_name_spill(tmp_hdrs, tmp_arena, ent),
            http::entry_value_spill(tmp_hdrs, tmp_arena, ent),
            out_hdrs,
            out_arena,
        ) else { return false; }
    }
    return true;
}

// Parses an HTTP/1.x upstream response head block from `raw` using `out_arena`,
// stripping hop-by-hop fields and returning `0` (incomplete), `1` (ready), or `-1` (error).
//
// Example:
//   raw = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nalpha", method = "GET"
//   returns: 1, consumed = 38, is_chunked = false, content_length = 5
fn parse_h2_upstream_head(
    raw:          const u8[:],
    method:       const u8[:],
    out_hdrs:     http::HeaderMap&,
    out_arena:    http::OverflowArena&,
    out_status:   i32&,
    out_consumed: i64&,
    out_chunked:  bool&,
    out_cl:       i64&,
    out_ka:       bool&,
) -> i32 {
    http::reset_for_keep_alive(out_hdrs);
    http::reset_overflow_arena(out_arena);
    let hdr_end = core::fast_find_crlfcrlf(raw);
    guard hdr_end >= 0 else {
        return if raw.len < H2_MAX_UPSTREAM_HEADER_BYTES { 0 } else { -1 };
    }
    let local_end = core::add_sat_i64(hdr_end, 4);
    guard local_end <= H2_MAX_UPSTREAM_HEADER_BYTES else { return -1; }

    var tmp_hdrs = http::HeaderMap { .. };
    var tmp_arena = http::OverflowArena { .. };
    defer http::reset_overflow_arena(tmp_arena);
    let perr = http::parse_response_headers_with_overflow(raw[..local_end], tmp_hdrs, tmp_arena, false);
    guard perr == http::HeaderParseError.None else { return -1; }

    out_status = tmp_hdrs.status_code;
    out_consumed = local_end;
    if tmp_arena.spill_entries.len == 0 && tmp_arena.spill_raw.len == 0 {
        return if copy_fast_h2_upstream_head(
            tmp_hdrs, out_status, method, local_end, out_hdrs, out_arena,
            out_chunked, out_cl, out_ka,
        ) { 1 } else { -1 };
    }
    return if copy_spill_h2_upstream_head(
        tmp_hdrs, tmp_arena, out_hdrs, out_arena, out_chunked, out_cl, out_ka,
    ) { 1 } else { -1 };
}

fn append_h2_proxy_policy_headers(
    snap:        const state::RuntimeSnapshot&,
    slot:        const ConnSlot&,
    status_code: i32,
    out_hdrs:    http::HeaderMap&,
    out_arena:   http::OverflowArena&,
) -> bool {
    let via_name = resolve_via_name(snap);
    var via_val: u8[..48] = [];
    guard via_val.try_append("1.1 ") && via_val.try_append(via_name) else { return false; }
    guard http::append_header_spill(out_hdrs, out_arena, "via", via_val[..]) else { return false; }
    if !http::has_header_spill(out_hdrs, out_arena, "server") {
        guard http::append_header_spill(out_hdrs, out_arena, "server", via_name) else {
            return false;
        }
    }
    var altsvc: u8[..64] = [];
    resolve_slot_altsvc_val(snap, slot, altsvc);
    if !proxy::is_interim_1xx_status(status_code) && altsvc.len > 0 &&
       !http::has_header_spill(out_hdrs, out_arena, "alt-svc") {
        guard http::append_header_spill(out_hdrs, out_arena, "alt-svc", altsvc[..]) else {
            return false;
        }
    }
    return true;
}

fn handle_h2_interim_1xx_head(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        CoreDecision&,
    slot:       ConnSlot&,
    stream_idx: i32,
    sc:         i32,
    consumed:   i64,
    out_hdrs:   const http::HeaderMap&,
    out_arena:  const http::OverflowArena&,
    now_ns:     u64,
) -> i32 {
    let stream .= w.h2_streams[stream_idx];
    if stream.interim_1xx_count >= CONN_MAX_INTERIM_1XX {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return -1;
    }
    guard http2::h2_edge_send_headers_spill(
        slot.h2_sess, stream.stream_id, sc, out_hdrs, out_arena, false,
    ) else {
        let _ = drain_h2_session_into_slabs(w, slot);
        return 0;
    }
    stream.interim_1xx_count = core::add_sat_i64(stream.interim_1xx_count, 1) as u8;
    stream.upstream_rx.compact_wire_buffer(consumed);
    let _ = drain_h2_session_into_slabs(w, slot);
    return 2;
}

fn init_h2_stream_resp_mode(
    stream:     H2StreamSlot&,
    is_empty:   bool,
    is_chunked: bool,
    cl:         i64,
    up_ka:      bool,
) {
    let ka_ok = up_ka && !stream.upstream_use_tls && !stream.indices_orphaned;
    if is_empty {
        stream.resp_fin_sent = true;
        stream.relay.resp_done = true;
        stream.upstream_keep_alive = ka_ok;
        return;
    }
    if is_chunked {
        stream.resp_is_chunked = true;
        stream.resp_chunk_fsm = http_internal::new_chunk_fsm_decoder();
        stream.relay.resp_mode = proxy::StreamBodyMode.RawTunnel;
        stream.relay.resp_done = false;
        stream.upstream_keep_alive = ka_ok;
        return;
    }
    if cl > 0 {
        stream.resp_is_chunked = false;
        stream.relay.resp_mode = proxy::StreamBodyMode.FixedLength;
        stream.relay.resp_remaining = cl;
        stream.relay.resp_done = false;
        stream.upstream_keep_alive = ka_ok;
        return;
    }
    stream.resp_is_chunked = false;
    stream.relay.resp_mode = proxy::StreamBodyMode.UntilEof;
    stream.relay.resp_done = false;
    stream.upstream_keep_alive = false;
}

fn process_one_h2_stream_resp_head(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        CoreDecision&,
    slot:       ConnSlot&,
    stream_idx: i32,
    out_hdrs:   http::HeaderMap&,
    out_arena:  http::OverflowArena&,
    now_ns:     u64,
) -> i32 {
    let stream .= w.h2_streams[stream_idx];
    guard stream.upstream_rx.len > 0 else { return 0; }
    var sc:       i32 = 0;
    var consumed: i64 = 0;
    var is_chunked = false;
    var cl: i64 = -1;
    var up_ka = false;
    let rc = parse_h2_upstream_head(
        stream.upstream_rx[..], stream.req_method[..],
        out_hdrs, out_arena, sc, consumed, is_chunked, cl, up_ka,
    );
    if rc == 0 { return 0; }
    if rc < 0 || sc == rfc::STATUS_SWITCHING_PROTOCOLS {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return -1;
    }
    if proxy::is_interim_1xx_status(sc) {
        return handle_h2_interim_1xx_head(
            w, snap, dec, slot, stream_idx, sc, consumed, out_hdrs, out_arena, now_ns,
        );
    }
    guard append_h2_proxy_policy_headers(snap, slot, sc, out_hdrs, out_arena) else {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return -1;
    }
    let is_empty = stream.req_method[..].eq_ascii_fold("HEAD")
        || rfc::is_empty_body_status(sc)
        || (!is_chunked && cl == 0);
    guard http2::h2_edge_send_headers_spill(
        slot.h2_sess, stream.stream_id, sc, out_hdrs, out_arena, is_empty,
    ) else {
        let _ = drain_h2_session_into_slabs(w, slot);
        return 0;
    }

    stream.upstream_rx.compact_wire_buffer(consumed);
    let _ = drain_h2_session_into_slabs(w, slot);
    stream.resp_head_parsed = true;
    stream.resp_head_sent = true;
    stream.last_resp_status = sc;
    init_h2_stream_resp_mode(stream, is_empty, is_chunked, cl, up_ka);
    return 1;
}

fn process_h2_stream_response_head(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        CoreDecision&,
    slot:       ConnSlot&,
    stream_idx: i32,
    now_ns:     u64,
) -> bool {
    var out_hdrs = http::HeaderMap { .. };
    var out_arena = http::OverflowArena { .. };
    defer http::reset_overflow_arena(out_arena);

    for _ in 6 {
        let rc = process_one_h2_stream_resp_head(
            w, snap, dec, slot, stream_idx, out_hdrs, out_arena, now_ns,
        );
        if rc < 0 { return false; }
        if rc == 2 { continue; }
        return true;
    }
    return true;
}

fn feed_h2_unframed_upstream_resp(stream: H2StreamSlot&, moved: bool&) -> bool {
    if stream.upstream_rx.len > 0 {
        let acc, ok = proxy::relay_feed_upstream(stream.relay, stream.upstream_rx[..]);
        guard ok else { return false; }
        if acc > 0 {
            stream.upstream_rx.compact_wire_buffer(acc);
            moved = true;
        }
    }
    if stream.upstream_eof && stream.upstream_rx.len == 0 &&
       stream.relay.resp_mode == proxy::StreamBodyMode.UntilEof {
        stream.relay.resp_done = true;
    }
    return true;
}

fn feed_one_h2_chunked_resp_slice(stream: H2StreamSlot&, moved: bool&) -> i32 {
    let free_sp = ring_free_space(stream.relay.u2c);
    guard free_sp > 0 else { return 0; }
    let take = min(stream.upstream_rx.len, free_sp);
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
        return 2;
    }
    return if cons == 0 && chunk.len == 0 { 0 } else { 1 };
}

fn feed_h2_chunked_upstream_resp(stream: H2StreamSlot&, moved: bool&) -> bool {
    while stream.upstream_rx.len > 0 && !stream.relay.resp_done {
        let rc = feed_one_h2_chunked_resp_slice(stream, moved);
        if rc < 0 { return false; }
        if rc != 1 { break; }
    }
    return true;
}

fn feed_h2_stream_upstream_resp(stream: H2StreamSlot&, moved: bool&) -> bool {
    moved = false;
    if !stream.resp_is_chunked {
        return feed_h2_unframed_upstream_resp(stream, moved);
    }
    return feed_h2_chunked_upstream_resp(stream, moved);
}

fn send_next_h2_resp_chunk(w: WorkerRuntime&, slot: ConnSlot&, stream: H2StreamSlot&) -> i32 {
    let slice = proxy::relay_drain_to_client(stream.relay);
    let total_unread = core::sub_sat_i64(stream.relay.u2c.buf.len, stream.relay.u2c.read_pos);
    let is_tail = stream.relay.resp_done && slice.len == total_unread;
    if slice.len == 0 && !is_tail { return 0; }

    let sent, ok = http2::h2_edge_send_data(
        slot.h2_sess, stream.stream_id, slice, is_tail,
    );
    if sent > 0 {
        let _ = proxy::relay_advance_client(stream.relay, sent);
    }
    guard ok else { return -1; }
    if is_tail && sent == slice.len {
        stream.resp_fin_sent = true;
        return 0;
    }
    return if sent < slice.len { 0 } else { 1 };
}

fn pump_h2_stream_resp_to_session(w: WorkerRuntime&, slot: ConnSlot&, stream: H2StreamSlot&) -> bool {
    while !stream.resp_fin_sent {
        let rc = send_next_h2_resp_chunk(w, slot, stream);
        if rc < 0 {
            guard drain_h2_session_into_slabs(w, slot) else { return false; }
            return false;
        }
        if rc == 0 { break; }
    }
    return drain_h2_session_into_slabs(w, slot);
}

fn drain_relay_c2u_to_upstream_tx(stream: H2StreamSlot&) -> bool {
    var activity = false;
    while stream.upstream_tx.len < stream.upstream_tx.cap {
        let to_up = proxy::relay_drain_to_upstream(stream.relay);
        guard to_up.len > 0 else { break; }
        let rem_cap = core::sub_sat_i64(stream.upstream_tx.cap, stream.upstream_tx.len);
        let take = min(to_up.len, rem_cap);
        guard take > 0 && stream.upstream_tx.try_append(to_up[..take]) else { break; }
        let _ = proxy::relay_advance_upstream(stream.relay, take);
        activity = true;
    }
    return activity;
}

fn finish_h2_stream_relay(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    stream_idx: i32,
    now_ns:     u64,
) {
    let stream .= w.h2_streams[stream_idx];
    if !stream.indices_orphaned {
        let live_after = worker_live_target_conns(w, stream.pool_idx, stream.target_idx);
        emit_slot_telemetry(
            w, stream.pool_idx, stream.target_idx, stream.req_start_ns,
            stream.last_resp_status, TelemetryOutcomeFlag.Normal, live_after, now_ns,
        );
    }
    let can_pool = stream.req_end_seen && stream.req_body_bytes == 0 && stream.relay.req_done
        && stream.upstream_keep_alive && !stream.upstream_eof && !stream.indices_orphaned;
    let end_mode = if can_pool {
        UpstreamEndMode.ReleaseToPool
    } else {
        UpstreamEndMode.CloseSocket
    };
    close_h2_stream_slot(w, snap, stream_idx, end_mode, now_ns);
}

fn step_h2_stream_relay_body(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        CoreDecision&,
    slot:       ConnSlot&,
    stream_idx: i32,
    now_ns:     u64,
) {
    let stream .= w.h2_streams[stream_idx];
    guard drain_h2_req_body_slabs_to_relay(w, stream) else {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_REQUEST, "Bad Request",
            TelemetryOutcomeFlag.Normal, now_ns,
        );
        return;
    }
    var activity = drain_relay_c2u_to_upstream_tx(stream);
    guard pump_h2_stream_tx_to_upstream(stream) && pump_h2_stream_upstream_rx(stream) else {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return;
    }

    if !stream.resp_head_parsed {
        guard process_h2_stream_response_head(w, snap, dec, slot, stream_idx, now_ns) else {
            return;
        }
    }
    if stream.resp_head_sent && !stream.resp_fin_sent {
        var moved = false;
        guard feed_h2_stream_upstream_resp(stream, moved) else {
            fail_h2_stream_upstream(
                w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
                TelemetryOutcomeFlag.PassiveFailure, now_ns,
            );
            return;
        }
        let ok_send = pump_h2_stream_resp_to_session(w, slot, stream);
        let _ = ok_send;
        if moved { activity = true; }
    }

    if stream.resp_fin_sent {
        finish_h2_stream_relay(w, snap, stream_idx, now_ns);
        return;
    }
    if activity {
        let kind = if stream.disable_buffering { PoolTimeoutKind.Idle } else { PoolTimeoutKind.Read };
        stream.deadline_ns = calc_deadline_ns(now_ns, h2_stream_resolve_timeout(snap, stream, kind));
    }
}

fn step_h2_stream_slot(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        CoreDecision&,
    slot:       ConnSlot&,
    stream_idx: i32,
    now_ns:     u64,
) {
    let stream .= w.h2_streams[stream_idx];
    guard stream.in_use else { return; }
    if stream.upstream_err {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return;
    }
    if stream.deadline_ns > 0 && now_ns >= stream.deadline_ns {
        let sc = if stream.stage == H2StreamStage.ConnectUpstream ||
                    stream.stage == H2StreamStage.UpstreamTlsHandshake {
            rfc::STATUS_BAD_GATEWAY
        } else {
            rfc::STATUS_GATEWAY_TIMEOUT
        };
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, sc, rfc::status_phrase(sc),
            TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return;
    }
    match stream.stage {
        ConnectUpstream => { step_h2_stream_connect(w, snap, dec, stream_idx, now_ns); },
        UpstreamTlsHandshake => { step_h2_stream_upstream_tls(w, snap, dec, stream_idx, now_ns); },
        SendUpstreamHead => { step_h2_stream_send_head(w, snap, dec, stream_idx, now_ns); },
        RelayBody => { step_h2_stream_relay_body(w, snap, dec, slot, stream_idx, now_ns); },
        _ => { close_h2_stream_slot(w, snap, stream_idx, UpstreamEndMode.CloseSocket, now_ns); },
    }
    if stream_idx < w.h2_streams.len && w.h2_streams[stream_idx].in_use {
        let st .= w.h2_streams[stream_idx];
        st.upstream_readable = false;
        st.upstream_writable = false;
        st.upstream_err = false;
        st.upstream_hup = false;
    }
}

// ---- H2 Session Event Handling (RequestHead / Data / End / Reset / GoAway) -

fn init_h2_stream_from_decision(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        CoreDecision&,
    conn_idx:   i32,
    stream_id:  u32,
    req_head:   const ProxyRequestHead&,
    end_stream: bool,
    now_ns:     u64,
) -> i32, bool {
    let stream_idx, ok_s = alloc_h2_stream_slot(w);
    guard ok_s else { return -1, false; }
    let stream .= w.h2_streams[stream_idx];
    stream.conn_idx = conn_idx;
    stream.stream_id = stream_id;
    stream.listener_idx = w.conns[conn_idx].listener_idx;
    stream.stage = H2StreamStage.ConnectUpstream;
    stream.req_end_seen = end_stream;
    stream.req_end_flushed = end_stream && req_head.body_mode == proxy::StreamBodyMode.FixedLength;
    let _ = stream.req_method.try_set(req_head.method[..]);
    stream.req_body_mode = req_head.body_mode;
    stream.req_content_length = req_head.content_length;
    stream.pool_idx = dec.pool_idx;
    stream.target_idx = dec.target_idx;
    stream.route_idx = dec.route_idx;
    let _ = stream.pool_name.try_set(snap.pools[dec.pool_idx].name[..]);
    let _ = stream.target_id.try_set(snap.pools[dec.pool_idx].target_ids[dec.target_idx][..]);
    let _ = stream.route_name.try_set(snap.routes[dec.route_idx].name[..]);
    stream.disable_buffering = dec.disable_buffering;
    stream.allow_retry_connect = dec.allow_retry_connect;
    stream.max_retries = snap.routes[dec.route_idx].retry_idempotent_on_connect_fail;
    stream.max_body_bytes = snap.routes[dec.route_idx].max_body_bytes;
    stream.req_start_ns = now_ns;
    stream.deadline_ns = calc_deadline_ns(
        now_ns, h2_stream_resolve_timeout(snap, stream, PoolTimeoutKind.Connect),
    );

    let req_mode = if req_head.body_mode == proxy::StreamBodyMode.Chunked {
        proxy::StreamBodyMode.RawTunnel
    } else {
        proxy::StreamBodyMode.FixedLength
    };
    stream.relay = proxy::relay_init(req_mode, req_head.content_length, proxy::StreamBodyMode.UntilEof, 0);
    guard h2_slab_append(
        w, stream.up_head_head_slab, stream.up_head_tail_slab, stream.up_head_bytes, dec.upstream_head[..],
    ) else {
        close_h2_stream_slot(w, snap, stream_idx, UpstreamEndMode.CloseSocket, now_ns);
        return -1, false;
    }
    if dec.pool_idx < TARGET_INDEX_CAP && dec.target_idx < TARGET_INDEX_CAP {
        w.target_active_conns[dec.pool_idx][dec.target_idx] =
            core::add_sat_i64(w.target_active_conns[dec.pool_idx][dec.target_idx], 1) as i32;
        stream.counted_target_active = true;
        let live_cur = worker_live_target_conns(w, dec.pool_idx, dec.target_idx);
        sync_pool_target_active_count(snap, dec.pool_idx, dec.target_idx, live_cur);
    }
    return stream_idx, true;
}

fn handle_h2_request_head_event(
    w:        WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    dec:      CoreDecision&,
    conn_idx: i32,
    ev:       const http2::H2EdgeEventView&,
    now_ns:   u64,
) {
    let slot .= w.conns[conn_idx];
    if slot.h2_goaway_sent || snap.is_draining {
        let _ = send_h2_local_status(
            w, snap, dec, slot, ev.stream_id, rfc::STATUS_SERVICE_UNAVAILABLE, "Service Unavailable",
        );
        return;
    }
    var req_head = ProxyRequestHead { .. };
    var req_arena = http::OverflowArena { .. };
    defer http::reset_overflow_arena(req_arena);
    guard extract_h2_request_meta(
        ev.headers, slot.client_ip[..], ev.end_stream, req_head, req_arena,
    ) else {
        let _ = send_h2_local_status(
            w, snap, dec, slot, ev.stream_id, rfc::STATUS_BAD_REQUEST, "Bad Request",
        );
        return;
    }
    guard slot.listener_idx >= 0 && slot.listener_idx < snap.listeners.len else { return; }
    let _ = evaluate_request_core_spill(
        snap, w.limiters, snap.listeners[slot.listener_idx], req_head, req_arena, now_ns, dec,
    );
    if dec.action != CoreAction.ForwardUpstream {
        let _ = send_h2_local_decision(w, slot, ev.stream_id, dec);
        return;
    }
    let sidx, ok_s = init_h2_stream_from_decision(
        w, snap, dec, conn_idx, ev.stream_id, req_head, ev.end_stream, now_ns,
    );
    guard ok_s else {
        let _ = send_h2_local_status(
            w, snap, dec, slot, ev.stream_id, rfc::STATUS_SERVICE_UNAVAILABLE, "Service Unavailable",
        );
        return;
    }
    begin_fresh_h2_stream_dial(w, snap, dec, sidx, now_ns);
}

fn handle_h2_request_data_event(
    w:        WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    dec:      CoreDecision&,
    conn_idx: i32,
    ev:       const http2::H2EdgeEventView&,
    now_ns:   u64,
) {
    let sidx = find_h2_stream_slot(w, conn_idx, ev.stream_id);
    guard sidx >= 0 else { return; }
    let stream .= w.h2_streams[sidx];
    let next_total = core::add_sat_i64(stream.req_body_bytes_relayed, ev.data.len);
    if stream.max_body_bytes > 0 && next_total > stream.max_body_bytes {
        fail_h2_stream_upstream(
            w, snap, dec, sidx, rfc::STATUS_CONTENT_TOO_LARGE, "Content Too Large",
            TelemetryOutcomeFlag.Normal, now_ns,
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
                TelemetryOutcomeFlag.PassiveFailure, now_ns,
            );
            return;
        }
    }
    if ev.end_stream {
        stream.req_end_seen = true;
    }
}

fn dispatch_h2_session_event(
    w:        WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    dec:      CoreDecision&,
    conn_idx: i32,
    slot:     ConnSlot&,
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
        if sidx >= 0 { w.h2_streams[sidx].req_end_seen = true; }
        return true;
    }
    if ev.kind == http2::H2EdgeEventKind.StreamReset {
        let sidx = find_h2_stream_slot(w, conn_idx, ev.stream_id);
        if sidx >= 0 { close_h2_stream_slot(w, snap, sidx, UpstreamEndMode.CloseSocket, now_ns); }
        return true;
    }
    if ev.kind == http2::H2EdgeEventKind.GoAway {
        slot.h2_goaway_sent = true;
        return true;
    }
    if ev.kind == http2::H2EdgeEventKind.ProtocolError {
        close_all_h2_streams_for_conn(w, snap, conn_idx, now_ns);
        let _ = drain_h2_session_into_slabs(w, slot);
        slot.h2_goaway_sent = true;
        slot.close_after_client_tx = true;
        slot.deadline_ns = calc_deadline_ns(now_ns, H2_DEFAULT_CLOSING_MS);
        return false;
    }
    return true;
}

fn handle_h2_session_events(
    w:        WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    dec:      CoreDecision&,
    conn_idx: i32,
    now_ns:   u64,
) {
    let slot .= w.conns[conn_idx];
    var ev = http2::H2EdgeEventView { .. };
    for _ in 64 {
        guard http2::h2_edge_poll_event_view(slot.h2_sess, ev) else { break; }
        guard dispatch_h2_session_event(w, snap, dec, conn_idx, slot, ev, now_ns) else { return; }
    }
}

// ---- Poller Sync, Event Dispatch, & Worker Tick Integration --------------

fn h2_stream_has_pending_local_work(hs: const H2StreamSlot&) -> bool {
    if hs.stage == H2StreamStage.ConnectUpstream && hs.upstream_fd < 0 { return true; }
    if hs.stage == H2StreamStage.SendUpstreamHead && hs.up_head_bytes > 0 { return true; }
    if hs.upstream_tx.len > 0 || hs.upstream_tls_tx.len > 0 || hs.upstream_tls_rx.len > 0 {
        return true;
    }
    if hs.req_body_bytes > 0 && ring_free_space(hs.relay.c2u) > 16 { return true; }
    return !hs.resp_head_sent && hs.upstream_rx.len > 0;
}

fn h2_conn_has_pending_local_work(
    w:        const WorkerRuntime&,
    conn_idx: i32,
    slot:     const ConnSlot&,
) -> bool {
    if slot.h2_needs_step || slot.h2_tx_bytes > 0 || slot.client_tls_tx.len > 0 ||
       slot.client_tls_rx.len > 0 || slot.client_tls_more_in {
        return true;
    }
    if slot.close_after_client_tx {
        return slot.h2_tx_bytes == 0 && !slot_has_client_tx_pending(slot);
    }
    if slot.client_rx.len > 0 && !h2_conn_has_ingress_backpressure(w, conn_idx) {
        return true;
    }
    for &hs in w.h2_streams {
        guard hs.in_use && hs.conn_idx == conn_idx else { continue; }
        if h2_stream_has_pending_local_work(hs) { return true; }
    }
    return false;
}

fn h2_slot_needs_step(
    w:        const WorkerRuntime&,
    conn_idx: i32,
    slot:     const ConnSlot&,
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

fn sync_h2_stream_upstream_poll(
    w:          WorkerRuntime&,
    stream_idx: i32,
    stream:     H2StreamSlot&,
) -> bool {
    if stream.upstream_fd < 0 {
        return true;
    }
    var interest = core::PollInterest.None;
    if stream.stage == H2StreamStage.ConnectUpstream {
        interest = core::PollInterest.Write;
    } else {
        let pend_tls = if stream.has_upstream_tls {
            tls::tls_endpoint_pending_wire(stream.upstream_tls)
        } else {
            0
        };
        let want_write = stream.upstream_tx.len > 0 || stream.upstream_tls_tx.len > 0 ||
            pend_tls > 0 || stream.up_head_bytes > 0 ||
            (stream.relay.c2u.buf.len - stream.relay.c2u.read_pos) > 0;
        let want_read = stream.stage == H2StreamStage.UpstreamTlsHandshake ||
            (stream.stage == H2StreamStage.RelayBody && !stream.upstream_eof &&
             stream.upstream_rx.len < stream.upstream_rx.cap &&
             (!stream.has_upstream_tls || stream.upstream_tls_rx.len < stream.upstream_tls_rx.cap));
        if want_read && want_write {
            interest = core::PollInterest.ReadWrite;
        } else if want_read {
            interest = core::PollInterest.Read;
        } else if want_write {
            interest = core::PollInterest.Write;
        }
    }
    let tag = core::shl_sat_u64(stream_idx as u64, 2) | POLL_TAG_H2_STREAM_UPSTREAM;
    return sync_one_poll_fd(
        w.poller, stream.upstream_fd, tag, interest,
        stream.upstream_registered, stream.upstream_interest,
    );
}

fn sync_h2_conn_poll_interests(
    w:        WorkerRuntime&,
    conn_idx: i32,
    slot:     ConnSlot&,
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
    let c_tag = core::shl_sat_u64(conn_idx as u64, 2) | POLL_TAG_CLIENT;
    let ok_c = sync_one_poll_fd(
        w.poller, slot.client_fd, c_tag, c_interest,
        slot.client_registered, slot.client_interest,
    );
    var ok_all = ok_c;
    for si in w.h2_streams.len {
        if w.h2_streams[si].in_use && w.h2_streams[si].conn_idx == conn_idx {
            if !sync_h2_stream_upstream_poll(w, si as i32, w.h2_streams[si]) {
                ok_all = false;
            }
        }
    }
    return ok_all;
}

fn check_h2_conn_idle_or_closed(
    w:        WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    conn_idx: i32,
    slot:     ConnSlot&,
    now_ns:   u64,
) -> bool {
    let client_dead = slot.client_err ||
        (slot.client_hup && slot.h2_tx_bytes == 0 && !slot_has_client_tx_pending(slot));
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
        let _ = drain_h2_session_into_slabs(w, slot);
        slot.h2_goaway_sent = true;
        slot.close_after_client_tx = true;
        slot.deadline_ns = calc_deadline_ns(now_ns, H2_DEFAULT_CLOSING_MS);
    }
    return true;
}

fn pump_h2_conn_ingress(
    w:        WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    conn_idx: i32,
    slot:     ConnSlot&,
    now_ns:   u64,
) -> bool {
    guard !slot.close_after_client_tx && !h2_conn_has_ingress_backpressure(w, conn_idx) else {
        return true;
    }
    guard pump_client_rx(slot) else {
        close_h2_conn_and_streams(w, snap, conn_idx, now_ns);
        return false;
    }
    while slot.client_rx.len > 0 && !h2_conn_has_ingress_backpressure(w, conn_idx) {
        let cons, ok_feed = http2::h2_edge_feed(slot.h2_sess, slot.client_rx[..]);
        if cons > 0 {
            slot.client_rx.compact_wire_buffer(cons);
            slot.deadline_ns = calc_deadline_ns(now_ns, CONN_DEFAULT_IDLE_MS);
        }
        if !ok_feed {
            close_all_h2_streams_for_conn(w, snap, conn_idx, now_ns);
            let _ = drain_h2_session_into_slabs(w, slot);
            slot.h2_goaway_sent = true;
            slot.close_after_client_tx = true;
            slot.deadline_ns = calc_deadline_ns(now_ns, H2_DEFAULT_CLOSING_MS);
            break;
        }
        if cons == 0 { break; }
    }
    return true;
}

fn finish_h2_conn_step(
    w:        WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    conn_idx: i32,
    slot:     ConnSlot&,
    now_ns:   u64,
) {
    let drain_done = slot.close_after_client_tx &&
        slot.h2_tx_bytes == 0 && !slot_has_client_tx_pending(slot);
    let eof_done = slot.client_eof && slot.client_rx.len == 0 &&
        slot.h2_tx_bytes == 0 && !slot_has_client_tx_pending(slot);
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
    w:        WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    dec:      CoreDecision&,
    conn_idx: i32,
    now_ns:   u64,
) {
    let slot .= w.conns[conn_idx];
    guard slot.in_use && slot.stage == ConnStage.H2Multiplex else { return; }
    slot.h2_needs_step = false;

    guard check_h2_conn_idle_or_closed(w, snap, conn_idx, slot, now_ns) else { return; }
    guard pump_h2_conn_ingress(w, snap, conn_idx, slot, now_ns) else { return; }

    handle_h2_session_events(w, snap, dec, conn_idx, now_ns);
    for si in w.h2_streams.len {
        if w.h2_streams[si].in_use && w.h2_streams[si].conn_idx == conn_idx {
            step_h2_stream_slot(w, snap, dec, slot, si as i32, now_ns);
        }
    }
    guard pump_h2_tx_to_tls(w, slot) else {
        close_h2_conn_and_streams(w, snap, conn_idx, now_ns);
        return;
    }
    finish_h2_conn_step(w, snap, conn_idx, slot, now_ns);
}

fn h2_dispatch_poller_event(w: WorkerRuntime&, ev: const core::PollReadyEvent&) {
    let stream_idx = (ev.tag >> 2) as i32;
    guard stream_idx >= 0 && stream_idx < w.h2_streams.len else { return; }
    let hs .= w.h2_streams[stream_idx];
    guard hs.in_use else { return; }
    apply_poller_side_flags(
        ev, hs.upstream_readable, hs.upstream_writable, hs.upstream_err, hs.upstream_hup,
    );
    if hs.conn_idx >= 0 && hs.conn_idx < w.conns.len && w.conns[hs.conn_idx].in_use {
        w.conns[hs.conn_idx].h2_needs_step = true;
    }
}
