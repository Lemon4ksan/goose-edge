// SPDX-License-Identifier: Apache-2.0

// HTTP/2 (ALPN "h2") multiplexed edge frontend and per-stream upstream HTTP/1.x relay.
namespace dataplane;

const H2_STREAM_MAX_PER_WORKER:      i64 = 1024;
const H2_SLAB_BYTES:                 i64 = 4096;
const H2_MAX_REQ_STAGING_PRESSURE:   i64 = 32768;
const H2_MAX_CONN_TX_SLAB_BYTES:     i64 = 262144;
const H2_MAX_WORKER_TX_SLABS:        i64 = 4096;
const H2_TX_SLAB_PUMP_ITERS:         i64 = 16;
const H2_DEFAULT_CLIENT_READ_MS:     u64 = 15000;
const H2_DEFAULT_CLOSING_MS:         u64 = 5000;
const H2_MAX_UPSTREAM_HEADER_BYTES:  i64 = 16384;
const H2_MAX_EVENTS_PER_TICK:        i64 = 64;
const H2_CHUNK_PREFIX_RESERVE:       i64 = 16;
const H2_CHUNK_EOF_LEN:              i64 = 5;
const H2_TLS_APP_TX_SOFT_CAP:        i64 = 16384;
const H2_TLS_WIRE_CHUNK:             i64 = 8192;
const H2_TLS_HANDSHAKE_STEP_ITERS:   i64 = 6;
const H2_MAX_HEADER_FRAMES_PER_HEAD: i64 = 6;
const H2_CRLF_TERM_LEN:              i64 = 4;

enum H2RespFinishPolicy {
    EmptyBody,
    StreamBody,
}

enum H2RxPressure {
    Normal,
    Backpressured,
}

// ---- Shared 4 KiB Linked Slab FIFO (Worker-Owned) ------------------------

fn alloc_h2_slab(w: WorkerRuntime&) -> i32, bool {
    if w.free_h2_slabs.len > 0 {
        let last_i = core::sub_sat_i64(w.free_h2_slabs.len, 1);
        let idx = w.free_h2_slabs[last_i];
        w.free_h2_slabs.resize(last_i);
        w.h2_slab_meta[idx] = H2TxSlabMeta { .. };
        return idx, true;
    }
    guard w.h2_slab_meta.len < H2_MAX_WORKER_TX_SLABS else { return -1, false; }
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

fn rollback_h2_slab_append(
    w:           WorkerRuntime&,
    head:        i32&,
    tail:        i32&,
    total:       i64&,
    saved_head:  i32,
    saved_tail:  i32,
    saved_total: i64,
    saved_pos:   u16,
) {
    if saved_tail >= 0 {
        var extra_head = w.h2_slab_meta[saved_tail].next;
        var dummy_tail:  i32 = -1;
        var dummy_bytes: i64 = 0;
        free_h2_slab_chain(w, extra_head, dummy_tail, dummy_bytes);
        w.h2_slab_meta[saved_tail].next = -1;
        w.h2_slab_meta[saved_tail].tail = saved_pos;
    } else {
        free_h2_slab_chain(w, head, tail, total);
    }
    head = saved_head;
    tail = saved_tail;
    total = saved_total;
}

fn ensure_h2_tail_slab(
    w:    WorkerRuntime&,
    head: i32&,
    tail: i32&,
) -> bool {
    if tail >= 0 && w.h2_slab_meta[tail].tail < H2_SLAB_BYTES {
        return true;
    }
    let sid, ok = alloc_h2_slab(w);
    guard ok else { return false; }
    if tail >= 0 {
        w.h2_slab_meta[tail].next = sid;
    } else {
        head = sid;
    }
    tail = sid;
    return true;
}

fn h2_slab_append(
    w:     WorkerRuntime&,
    head:  i32&,
    tail:  i32&,
    total: i64&,
    src:   const u8[:],
) -> bool {
    guard src.len > 0 else { return true; }
    let saved_head = head;
    let saved_tail = tail;
    let saved_total = total;
    let saved_pos: u16 = if saved_tail >= 0 { w.h2_slab_meta[saved_tail].tail } else { 0 };
    var off: i64 = 0;
    while off < src.len {
        if !ensure_h2_tail_slab(w, head, tail) {
            rollback_h2_slab_append(
                w, head, tail, total, saved_head, saved_tail, saved_total, saved_pos,
            );
            return false;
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

inline fn h2_conn_has_tx_backpressure(slot: const ConnSlot&) -> bool {
    return slot.h2_tx_bytes >= H2_MAX_CONN_TX_SLAB_BYTES;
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
        guard !acc.seen_path && router::is_valid_match_uri(val) && out_head.uri.try_set(val) else {
            return false;
        }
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
    guard slot.client_tls_tx.len == 0 && slot.h2_tx_bytes > 0 else { return 0; }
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
    var iters: i64 = 0;
    while iters < H2_TX_SLAB_PUMP_ITERS {
        let rc = pump_one_h2_tx_slab_to_tls(w, slot);
        if rc < 0 { return false; }
        if rc == 0 { break; }
        iters = core::add_sat_i64(iters, 1);
    }
    guard drain_tls_to_wire_buf(slot.client_tls, slot.client_tls_tx) else { return false; }
    guard flush_raw_wire_buf(slot.client_fd, slot.client_tls_tx) else { return false; }
    if iters == H2_TX_SLAB_PUMP_ITERS && slot.h2_tx_bytes > 0 && slot.client_tls_tx.len == 0 {
        slot.h2_needs_step = true;
    }
    return true;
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
    w:           WorkerRuntime&,
    snap:        const state::RuntimeSnapshot&,
    stream:      H2StreamSlot&,
    status_code: i32,
    extra_bytes: u64,
    err_code:    const u8[:],
    now_ns:      u64,
) {
    guard !stream.access_logged else { return; }
    stream.access_logged = true;
    let has_conn = stream.conn_idx >= 0 &&
        stream.conn_idx < w.conns.len &&
        w.conns[stream.conn_idx].in_use;
    let c_ip:    const u8[:] = if has_conn { w.conns[stream.conn_idx].client_ip[..] } else { "" };
    let c_lname: const u8[:] = if has_conn { w.conns[stream.conn_idx].listener_name[..] } else { "" };
    let l_name = resolve_listener_name(snap, stream.listener_idx, c_lname);
    let total_bytes = core::add_sat_u64(stream.bytes_sent, extra_bytes);
    emit_access_log(
        w, snap, state::AccessLogProto.Http2, l_name, c_ip,
        stream.req_method[..], stream.req_path[..], status_code,
        stream.route_name[..], stream.pool_name[..], stream.target_id[..],
        total_bytes, stream.req_start_ns, now_ns, err_code,
    );
}

fn capture_h2_conn_log_meta(
    w:            const WorkerRuntime&,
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
    let l_name = resolve_listener_name(snap, slot.listener_idx, slot.listener_name[..]);
    let _ = out_listener.try_set(l_name);
    let _ = out_ip.try_set(slot.client_ip[..]);
    return true;
}

fn emit_h2_head_access_log(
    w:           WorkerRuntime&,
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
    emit_access_log(
        w, snap, state::AccessLogProto.Http2, listener, client_ip,
        method, raw_uri, status_code,
        resolve_snapshot_route_name(snap, route_idx),
        resolve_snapshot_pool_name(snap, pool_idx),
        "", bytes_sent, now_ns, now_ns, err_code,
    );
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
    if now_ns > 0 && !stream.access_logged && stream.req_start_ns > 0 {
        let sc = if stream.resp_head_sent { stream.last_resp_status } else { 0 };
        emit_h2_stream_access_log(w, snap, stream, sc, 0, "stream_reset", now_ns);
    }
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

fn drain_h2_session_or_abort(
    w:        WorkerRuntime&,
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
    w:         WorkerRuntime&,
    snap:      state::RuntimeSnapshot&,
    conn_idx:  i32,
    stream_id: u32,
    dec:       const CoreDecision&,
    now_ns:    u64,
) -> bool {
    let slot .= w.conns[conn_idx];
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
    w:         WorkerRuntime&,
    snap:      state::RuntimeSnapshot&,
    dec:       CoreDecision&,
    conn_idx:  i32,
    stream_id: u32,
    status:    i32,
    msg:       const u8[:],
    now_ns:    u64,
) -> bool {
    var altsvc: u8[..64] = [];
    resolve_slot_altsvc_val(snap, w.conns[conn_idx], altsvc);
    reset_core_decision(dec);
    emit_error_decision(dec, status, msg, true, resolve_via_name(snap), 0, altsvc[..]);
    return send_h2_local_decision(w, snap, conn_idx, stream_id, dec, now_ns);
}

// ---- H2 Stream Upstream Connect, TLS & Head Write ------------------------

fn h2_stream_resolve_timeout(
    snap:   const state::RuntimeSnapshot&,
    stream: const H2StreamSlot&,
    kind:   PoolTimeoutKind,
) -> u64 {
    return resolve_pool_timeout_ms_by_idx(snap, stream.pool_idx, stream.indices_orphaned, kind);
}

fn dispatch_h2_upstream_fail_response(
    w:        WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    dec:      CoreDecision&,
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
    if send_ok && w.conns[c_idx].in_use {
        w.conns[c_idx].h2_needs_step = true;
    }
    return send_ok;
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
    var l_name: u8[..64] = [];
    var cip:    u8[..64] = [];
    let c_idx = w.h2_streams[stream_idx].conn_idx;
    let sid = w.h2_streams[stream_idx].stream_id;
    let p_idx = w.h2_streams[stream_idx].pool_idx;
    let t_idx = w.h2_streams[stream_idx].target_idx;
    let orphaned = w.h2_streams[stream_idx].indices_orphaned;
    let rstart = w.h2_streams[stream_idx].req_start_ns;
    let req_done = w.h2_streams[stream_idx].req_end_seen;
    let was_sent = w.h2_streams[stream_idx].resp_head_sent;
    let last_sc = w.h2_streams[stream_idx].last_resp_status;
    let has_conn = capture_h2_conn_log_meta(w, snap, c_idx, l_name, cip);
    if !has_conn {
        let _ = l_name.try_set(
            resolve_listener_name(snap, w.h2_streams[stream_idx].listener_idx, ""),
        );
    }

    close_h2_stream_upstream(w, snap, w.h2_streams[stream_idx], UpstreamEndMode.AbortFailure, now_ns);
    if !orphaned {
        let live_after = worker_live_target_conns(w, p_idx, t_idx);
        emit_slot_telemetry(w, p_idx, t_idx, rstart, status, outcome, live_after, now_ns);
    }
    w.h2_streams[stream_idx].conn_idx = -1;
    let send_ok = dispatch_h2_upstream_fail_response(
        w, snap, dec, c_idx, sid, status, msg, was_sent, now_ns,
    );
    if send_ok && !was_sent && !req_done && c_idx >= 0 && c_idx < w.conns.len && w.conns[c_idx].in_use {
        let _ = http2::h2_edge_reset_stream(w.conns[c_idx].h2_sess, sid, rfc::H2_ERR_NO_ERROR);
        let _ = drain_h2_session_or_abort(w, snap, c_idx, now_ns);
    }

    let st .= w.h2_streams[stream_idx];
    let log_sc = if was_sent { last_sc } else { status };
    let extra_b: u64 = if !was_sent && send_ok { msg.len as u64 } else { 0 };
    let eff_err = if send_ok {
        resolve_upstream_fail_err_code(was_sent, status)
    } else {
        "h2_tx_err"
    };
    let total_bytes = core::add_sat_u64(st.bytes_sent, extra_b);
    st.access_logged = true;
    emit_access_log(
        w, snap, state::AccessLogProto.Http2, l_name[..], cip[..],
        st.req_method[..], st.req_path[..], log_sc,
        st.route_name[..], st.pool_name[..], st.target_id[..],
        total_bytes, st.req_start_ns, now_ns, eff_err,
    );
    reset_h2_stream_slot(w, st);
    w.free_h2_streams.push(stream_idx);
}

fn unpack_h2_slab_chain(w: const WorkerRuntime&, head: i32, out: u8[>..]&) {
    out.clear();
    var cur = head;
    while cur >= 0 && cur < w.h2_slab_meta.len {
        let m .= w.h2_slab_meta[cur];
        let h = m.head as i64;
        let t = m.tail as i64;
        if h >= 0 && t > h && t <= H2_SLAB_BYTES {
            out.append(w.h2_slab_data[cur].bytes[h..t]);
        }
        cur = m.next;
    }
}

fn unpack_and_parse_slab_up_head(
    w:          const WorkerRuntime&,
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
    guard crlf > 0 else { return false; }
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
    w:             WorkerRuntime&,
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
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    stream: H2StreamSlot&,
) -> bool {
    guard !stream.indices_orphaned
        && stream.pool_idx >= 0 && stream.pool_idx < snap.pools.len
        && stream.route_idx >= 0 && stream.route_idx < snap.routes.len else {
        return false;
    }
    let pool_cfg .= snap.pools[stream.pool_idx];
    let route_cfg .= snap.routes[stream.route_idx];
    let worker_cap = calc_worker_target_cap(pool_cfg.max_conns_per_target, snap.runtime.workers);
    var sel_cluster = proxy::UpstreamCluster { .. };
    guard init_masked_retry_cluster(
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
    if stream.conn_idx >= 0 && stream.conn_idx < w.conns.len && w.conns[stream.conn_idx].in_use {
        let _ = peer_ip.try_set(w.conns[stream.conn_idx].client_ip[..]);
    }
    var hash_key: u8[..256] = [];
    build_retry_hash_key(pool_cfg, peer_ip[..], uri_buf[..], hdrs, arena, hash_key);

    let new_idx, ok_sel = proxy::select_upstream_with_key(sel_cluster, hash_key[..]);
    guard ok_sel && new_idx >= 0 && new_idx < pool_cfg.cluster.targets.len else {
        return false;
    }
    guard commit_slab_retry_up_head(
        w, pool_cfg.cluster.targets[new_idx], route_cfg.preserve_host,
        m_buf[..], uri_buf[..], hdrs, arena,
        stream.up_head_head_slab, stream.up_head_tail_slab, stream.up_head_bytes,
    ) else {
        proxy::release_upstream_connection(sel_cluster, new_idx);
        return false;
    }
    sync_selected_cluster_state(snap.pools[stream.pool_idx].cluster, sel_cluster, new_idx);
    stream.target_idx = new_idx;
    let _ = stream.target_id.try_set(pool_cfg.target_ids[new_idx][..]);
    stream.counted_target_active = true;
    stream.tried_target_mask |= core::shl_sat_u64(1, new_idx as u32) as u16;
    if stream.pool_idx < TARGET_INDEX_CAP && new_idx < TARGET_INDEX_CAP {
        let cur = w.target_active_conns[stream.pool_idx][new_idx];
        w.target_active_conns[stream.pool_idx][new_idx] = core::add_sat_i64(cur, 1) as i32;
    }
    return true;
}

fn handle_h2_stream_connect_failure(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        CoreDecision&,
    stream_idx: i32,
    now_ns:     u64,
) {
    let stream .= w.h2_streams[stream_idx];
    let failed_pool = stream.pool_idx;
    let failed_target = stream.target_idx;
    let was_orphaned = stream.indices_orphaned;
    close_h2_stream_upstream(w, snap, stream, UpstreamEndMode.AbortFailure, now_ns);
    if !was_orphaned && failed_pool >= 0 && failed_pool < snap.pools.len && failed_target >= 0
        && failed_target < snap.pools[failed_pool].cluster.targets.len {
        proxy::record_upstream_failure(snap.pools[failed_pool].cluster, failed_target);
    }

    let live_after = worker_live_target_conns(w, failed_pool, failed_target);
    let can_retry = !was_orphaned
        && stream.allow_retry_connect
        && !stream.upstream_wrote_any
        && stream.retry_count < stream.max_retries;
    if can_retry {
        emit_slot_telemetry(
            w, failed_pool, failed_target, stream.req_start_ns, 0,
            TelemetryOutcomeFlag.PassiveFailure, live_after, now_ns,
        );
        stream.retry_count = core::add_sat_i64(stream.retry_count, 1) as u8;
        if select_h2_retry_target(w, snap, stream) {
            let c_ms = h2_stream_resolve_timeout(snap, stream, PoolTimeoutKind.Connect);
            stream.deadline_ns = calc_deadline_ns(now_ns, c_ms);
            stream.stage = H2StreamStage.ConnectUpstream;
            return;
        }
    }

    fail_h2_stream_upstream(
        w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
        TelemetryOutcomeFlag.PassiveFailure, now_ns,
    );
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
    stream.upstream_use_tls = target.use_tls;
    if target.use_tls {
        let ep, ok_tls = open_client_tls_for_target(w, target);
        if !ok_tls {
            handle_h2_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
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
    stream.upstream_use_tls = target.use_tls;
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
        handle_h2_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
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
    let valid_tgt = !stream.indices_orphaned
        && stream.pool_idx >= 0 && stream.pool_idx < snap.pools.len
        && stream.target_idx >= 0
        && stream.target_idx < snap.pools[stream.pool_idx].cluster.targets.len;
    if !valid_tgt {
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
        let want = min(H2_TLS_WIRE_CHUNK, free_cap);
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
        handle_h2_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
        return;
    }
    for _ in H2_TLS_HANDSHAKE_STEP_ITERS {
        let rc = step_h2_stream_upstream_tls_iter(stream);
        if rc == 1 {
            stream.stage = H2StreamStage.SendUpstreamHead;
            stream.deadline_ns = calc_deadline_ns(
                now_ns, h2_stream_resolve_timeout(snap, stream, PoolTimeoutKind.Write),
            );
            return;
        }
        if rc == 0 { break; }
        handle_h2_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
        return;
    }
    if stream.upstream_hup ||
       is_tls_handshake_eof_stalled(stream.upstream_tls, stream.upstream_eof, stream.upstream_tls_rx.len) {
        handle_h2_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
    }
}

fn pump_h2_stream_tx_to_upstream(stream: H2StreamSlot&) -> bool {
    if !stream.has_upstream_tls {
        return flush_raw_wire_buf(stream.upstream_fd, stream.upstream_tx);
    }
    while stream.upstream_tx.len > 0 && stream.upstream_tls_tx.len < H2_TLS_APP_TX_SOFT_CAP {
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
    guard free_sp > H2_CHUNK_PREFIX_RESERVE else { return 0; }
    let raw = h2_slab_peek(w, stream.req_body_head_slab);
    guard raw.len > 0 else { return 0; }
    let take = min(raw.len, core::sub_sat_i64(free_sp, H2_CHUNK_PREFIX_RESERVE));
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
        guard ring_free_space(stream.relay.c2u) >= H2_CHUNK_EOF_LEN else { return true; }
        let acc, ok = proxy::relay_feed_client(stream.relay, "0\r\n\r\n");
        guard ok && acc == H2_CHUNK_EOF_LEN else { return false; }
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
    out_meta:  UpstreamSpillHeadMeta&,
) -> i32 {
    http::reset_for_keep_alive(out_hdrs);
    http::reset_overflow_arena(out_arena);
    out_meta = UpstreamSpillHeadMeta { .. };
    var committed = false;
    defer if !committed {
        http::reset_for_keep_alive(out_hdrs);
        http::reset_overflow_arena(out_arena);
        out_meta = UpstreamSpillHeadMeta { .. };
    };

    let hdr_end = core::fast_find_crlfcrlf(raw);
    guard hdr_end >= 0 else {
        return if raw.len < H2_MAX_UPSTREAM_HEADER_BYTES { 0 } else { -1 };
    }
    let local_end = core::add_sat_i64(hdr_end, H2_CRLF_TERM_LEN);
    guard local_end <= H2_MAX_UPSTREAM_HEADER_BYTES else { return -1; }

    var tmp_hdrs = http::HeaderMap { .. };
    var tmp_arena = http::OverflowArena { .. };
    defer http::reset_overflow_arena(tmp_arena);
    let perr = http::parse_response_headers_with_overflow(raw[..local_end], tmp_hdrs, tmp_arena, false);
    guard perr == http::HeaderParseError.None else { return -1; }

    guard finalize_upstream_head_spill(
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
    if listener_idx >= 0 && listener_idx < snap.listeners.len {
        format_listener_altsvc_value(snap.listeners[listener_idx], altsvc);
    }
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
    meta:       const UpstreamSpillHeadMeta&,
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
    if h2_conn_has_tx_backpressure(slot) {
        return 0;
    }
    let c_idx = stream.conn_idx;
    guard http2::h2_edge_send_headers_spill(
        slot.h2_sess, stream.stream_id, meta.status_code, out_hdrs, out_arena, false,
    ) else {
        if drain_h2_session_or_abort(w, snap, c_idx, now_ns) {
            fail_h2_stream_upstream(
                w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
                TelemetryOutcomeFlag.PassiveFailure, now_ns,
            );
        }
        return -1;
    }
    stream.interim_1xx_count = core::add_sat_i64(stream.interim_1xx_count, 1) as u8;
    stream.upstream_rx.compact_wire_buffer(meta.consumed);
    guard drain_h2_session_or_abort(w, snap, c_idx, now_ns) else { return -1; }
    return 2;
}

fn init_h2_stream_resp_mode(
    stream: H2StreamSlot&,
    policy: H2RespFinishPolicy,
    meta:   const UpstreamSpillHeadMeta&,
) {
    if meta.is_sse || meta.accel.disable_buffering {
        stream.disable_buffering = true;
    }
    let ka_ok = meta.keep_alive && !stream.upstream_use_tls && !stream.indices_orphaned;
    if policy == H2RespFinishPolicy.EmptyBody {
        stream.resp_fin_sent = true;
        stream.relay.resp_done = true;
        stream.upstream_keep_alive = ka_ok;
        return;
    }
    if meta.is_chunked {
        stream.resp_is_chunked = true;
        stream.resp_chunk_fsm = http_internal::new_chunk_fsm_decoder();
        stream.relay.resp_mode = proxy::StreamBodyMode.RawTunnel;
        stream.relay.resp_done = false;
        stream.upstream_keep_alive = ka_ok;
        return;
    }
    if meta.content_len > 0 {
        stream.resp_is_chunked = false;
        stream.relay.resp_mode = proxy::StreamBodyMode.FixedLength;
        stream.relay.resp_remaining = meta.content_len;
        stream.relay.resp_done = false;
        stream.upstream_keep_alive = ka_ok;
        return;
    }
    stream.resp_is_chunked = false;
    stream.relay.resp_mode = proxy::StreamBodyMode.UntilEof;
    stream.relay.resp_done = false;
    stream.upstream_keep_alive = false;
}

fn emit_final_h2_stream_resp_head(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        CoreDecision&,
    slot:       ConnSlot&,
    stream_idx: i32,
    meta:       const UpstreamSpillHeadMeta&,
    out_hdrs:   http::HeaderMap&,
    out_arena:  http::OverflowArena&,
    now_ns:     u64,
) -> i32 {
    if h2_conn_has_tx_backpressure(slot) {
        return 0;
    }
    let stream .= w.h2_streams[stream_idx];
    let c_idx = stream.conn_idx;
    guard append_h2_proxy_policy_headers(snap, slot.listener_idx, meta.status_code, out_hdrs, out_arena) else {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return -1;
    }
    let is_empty = stream.req_method[..].eq_ascii_fold("HEAD")
        || rfc::is_empty_body_status(meta.status_code)
        || (!meta.is_chunked && meta.content_len == 0);
    guard http2::h2_edge_send_headers_spill(
        slot.h2_sess, stream.stream_id, meta.status_code, out_hdrs, out_arena, is_empty,
    ) else {
        if drain_h2_session_or_abort(w, snap, c_idx, now_ns) {
            fail_h2_stream_upstream(
                w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
                TelemetryOutcomeFlag.PassiveFailure, now_ns,
            );
        }
        return -1;
    }

    stream.upstream_rx.compact_wire_buffer(meta.consumed);
    guard drain_h2_session_or_abort(w, snap, c_idx, now_ns) else { return -1; }
    stream.resp_head_parsed = true;
    stream.resp_head_sent = true;
    stream.last_resp_status = meta.status_code;
    let fin_pol = if is_empty { H2RespFinishPolicy.EmptyBody } else { H2RespFinishPolicy.StreamBody };
    init_h2_stream_resp_mode(stream, fin_pol, meta);
    return 1;
}

inline fn h2_stream_upstream_plaintext_drained(hs: const H2StreamSlot&) -> bool {
    guard hs.upstream_eof && hs.upstream_rx.len == 0 else { return false; }
    if hs.has_upstream_tls && hs.upstream_tls_more_in {
        return false;
    }
    return true;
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
    if stream.upstream_rx.len == 0 {
        if h2_stream_upstream_plaintext_drained(stream) {
            fail_h2_stream_upstream(
                w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
                TelemetryOutcomeFlag.PassiveFailure, now_ns,
            );
            return -1;
        }
        return 0;
    }
    var meta = UpstreamSpillHeadMeta { .. };
    let rc = parse_h2_upstream_head(
        stream.upstream_rx[..], stream.req_method[..], out_hdrs, out_arena, meta,
    );
    if rc == 0 {
        let tls_pending = stream.has_upstream_tls && stream.upstream_tls_more_in;
        if (stream.upstream_eof && !tls_pending) ||
           stream.upstream_rx.len >= H2_MAX_UPSTREAM_HEADER_BYTES {
            fail_h2_stream_upstream(
                w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
                TelemetryOutcomeFlag.PassiveFailure, now_ns,
            );
            return -1;
        }
        return 0;
    }
    if rc < 0 || meta.status_code == rfc::STATUS_SWITCHING_PROTOCOLS {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return -1;
    }
    if proxy::is_interim_1xx_status(meta.status_code) {
        return handle_h2_interim_1xx_head(
            w, snap, dec, slot, stream_idx, meta, out_hdrs, out_arena, now_ns,
        );
    }
    return emit_final_h2_stream_resp_head(
        w, snap, dec, slot, stream_idx, meta, out_hdrs, out_arena, now_ns,
    );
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

    for _ in H2_MAX_HEADER_FRAMES_PER_HEAD {
        let rc = process_one_h2_stream_resp_head(
            w, snap, dec, slot, stream_idx, out_hdrs, out_arena, now_ns,
        );
        if rc < 0 { return false; }
        if rc == 2 { continue; }
        return true;
    }
    fail_h2_stream_upstream(
        w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
        TelemetryOutcomeFlag.PassiveFailure, now_ns,
    );
    return false;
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
    if h2_stream_upstream_plaintext_drained(stream) && !stream.relay.resp_done {
        guard stream.relay.resp_mode == proxy::StreamBodyMode.UntilEof else { return false; }
        stream.relay.resp_done = true;
        moved = true;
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
    if h2_stream_upstream_plaintext_drained(stream) && !stream.relay.resp_done {
        return false;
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
    if h2_conn_has_tx_backpressure(slot) || stream.h2_send_window_stalled {
        return 0;
    }
    let slice = proxy::relay_drain_to_client(stream.relay);
    let total_unread = core::sub_sat_i64(stream.relay.u2c.buf.len, stream.relay.u2c.read_pos);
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
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   ConnSlot&,
    stream: H2StreamSlot&,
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

fn flush_h2_req_body_and_io(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        CoreDecision&,
    stream_idx: i32,
    rx_mode:    H2RxPressure,
    activity:   bool&,
    now_ns:     u64,
) -> bool {
    let stream .= w.h2_streams[stream_idx];
    guard drain_h2_req_body_slabs_to_relay(w, stream) else {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_REQUEST, "Bad Request",
            TelemetryOutcomeFlag.Normal, now_ns,
        );
        return false;
    }
    if drain_relay_c2u_to_upstream_tx(stream) { activity = true; }
    if stream.req_end_seen && !stream.req_end_flushed && stream.req_body_bytes == 0 {
        guard drain_h2_req_body_slabs_to_relay(w, stream) else {
            fail_h2_stream_upstream(
                w, snap, dec, stream_idx, rfc::STATUS_BAD_REQUEST, "Bad Request",
                TelemetryOutcomeFlag.Normal, now_ns,
            );
            return false;
        }
        if drain_relay_c2u_to_upstream_tx(stream) { activity = true; }
    }
    let rx_ok = (rx_mode == H2RxPressure.Backpressured) || pump_h2_stream_upstream_rx(stream);
    guard pump_h2_stream_tx_to_upstream(stream) && rx_ok else {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return false;
    }
    return true;
}

fn finish_h2_stream_relay(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    stream_idx: i32,
    now_ns:     u64,
) {
    let stream .= w.h2_streams[stream_idx];
    let p_idx = stream.pool_idx;
    let t_idx = stream.target_idx;
    let orphaned = stream.indices_orphaned;
    let rstart = stream.req_start_ns;
    let sc = stream.last_resp_status;
    let can_pool = stream.upstream_keep_alive
        && !orphaned
        && !stream.has_upstream_tls
        && !stream.upstream_use_tls
        && stream.req_end_seen
        && stream.req_body_bytes == 0
        && stream.relay.req_done
        && stream.relay.resp_done
        && !stream.upstream_eof
        && !stream.upstream_err
        && !stream.upstream_hup
        && stream.upstream_rx.len == 0
        && stream.upstream_tx.len == 0
        && proxy::relay_drain_to_upstream(stream.relay).len == 0
        && proxy::relay_drain_to_client(stream.relay).len == 0;
    let end_mode = if can_pool {
        UpstreamEndMode.ReleaseToPool
    } else {
        UpstreamEndMode.CloseSocket
    };
    emit_h2_stream_access_log(w, snap, stream, sc, 0, "", now_ns);
    close_h2_stream_slot(w, snap, stream_idx, end_mode, now_ns);
    if !orphaned && p_idx >= 0 && p_idx < snap.pools.len &&
       t_idx >= 0 && t_idx < snap.pools[p_idx].cluster.targets.len {
        proxy::record_upstream_success(snap.pools[p_idx].cluster, t_idx);
        let live_after = worker_live_target_conns(w, p_idx, t_idx);
        emit_slot_telemetry(
            w, p_idx, t_idx, rstart, sc, TelemetryOutcomeFlag.Normal, live_after, now_ns,
        );
    }
}

fn pump_h2_relay_resp_phase(
    w:          WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        CoreDecision&,
    slot:       ConnSlot&,
    stream_idx: i32,
    activity:   bool&,
    now_ns:     u64,
) -> bool {
    let stream .= w.h2_streams[stream_idx];
    guard stream.resp_head_sent && !stream.resp_fin_sent else { return true; }
    var moved = false;
    guard feed_h2_stream_upstream_resp(stream, moved) else {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return false;
    }
    guard pump_h2_stream_resp_to_session(w, snap, slot, stream, now_ns) else {
        if w.h2_streams[stream_idx].in_use {
            fail_h2_stream_upstream(
                w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
                TelemetryOutcomeFlag.PassiveFailure, now_ns,
            );
        }
        return false;
    }
    if moved { activity = true; }
    return true;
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
        if stream.stage == H2StreamStage.ConnectUpstream ||
           stream.stage == H2StreamStage.UpstreamTlsHandshake {
            handle_h2_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
        } else {
            fail_h2_stream_upstream(
                w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
                TelemetryOutcomeFlag.PassiveFailure, now_ns,
            );
        }
        return;
    }
    if stream.deadline_ns > 0 && now_ns >= stream.deadline_ns {
        let is_dial = stream.stage == H2StreamStage.ConnectUpstream ||
            stream.stage == H2StreamStage.UpstreamTlsHandshake;
        let sc = if is_dial { rfc::STATUS_BAD_GATEWAY } else { rfc::STATUS_GATEWAY_TIMEOUT };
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
    set_bounded_log_str(stream.req_path, state::strip_query_for_access_log(req_head.uri[..]));
    stream.bytes_sent = 0;
    stream.access_logged = false;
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
    stream.tried_target_mask = core::shl_sat_u64(1, dec.target_idx as u32) as u16;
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
        stream.req_start_ns = 0;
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

fn send_and_log_h2_local_status(
    w:         WorkerRuntime&,
    snap:      state::RuntimeSnapshot&,
    dec:       CoreDecision&,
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
    w:         WorkerRuntime&,
    snap:      state::RuntimeSnapshot&,
    dec:       CoreDecision&,
    conn_idx:  i32,
    stream_id: u32,
    req_head:  const ProxyRequestHead&,
    now_ns:    u64,
) {
    if dec.status_code == rfc::STATUS_TOO_MANY_REQUESTS && dec.route_idx >= 0 {
        emit_slot_telemetry(
            w, dec.pool_idx, -1, now_ns, rfc::STATUS_TOO_MANY_REQUESTS,
            TelemetryOutcomeFlag.RateLimited, 0, now_ns,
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
    let ec = if ok { resolve_local_err_code(dec_act, dec_st) } else { "h2_tx_err" };
    if has_meta {
        emit_h2_head_access_log(
            w, snap, l_name[..], cip[..], req_head.method[..], req_head.uri[..],
            dec_st, dec_r, dec_p, if ok { dec_blen } else { 0 }, ec, now_ns,
        );
    }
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
        let ec: const u8[:] = if snap.is_draining { "draining" } else { "goaway" };
        send_and_log_h2_local_status(
            w, snap, dec, conn_idx, ev.stream_id, "", "",
            rfc::STATUS_SERVICE_UNAVAILABLE, "Service Unavailable", -1, -1, ec, now_ns,
        );
        return;
    }
    var req_head = ProxyRequestHead { .. };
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
    guard slot.listener_idx >= 0 && slot.listener_idx < snap.listeners.len else {
        send_and_log_h2_local_status(
            w, snap, dec, conn_idx, ev.stream_id, req_head.method[..], req_head.uri[..],
            rfc::STATUS_SERVICE_UNAVAILABLE, "Service Unavailable", -1, -1,
            "listener_removed", now_ns,
        );
        return;
    }
    let _ = evaluate_request_core_spill(
        snap, w.limiters, snap.listeners[slot.listener_idx], req_head, req_arena, now_ns, dec,
    );
    if dec.action != CoreAction.ForwardUpstream {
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
        guard drain_h2_session_or_abort(w, snap, conn_idx, now_ns) else { return false; }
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
    var processed: i64 = 0;
    while processed < H2_MAX_EVENTS_PER_TICK {
        guard slot.in_use && slot.stage == ConnStage.H2Multiplex else { return; }
        guard http2::h2_edge_poll_event_view(slot.h2_sess, ev) else { break; }
        guard dispatch_h2_session_event(w, snap, dec, conn_idx, slot, ev, now_ns) else { return; }
        processed = core::add_sat_i64(processed, 1);
    }
    if processed == H2_MAX_EVENTS_PER_TICK && slot.in_use && slot.stage == ConnStage.H2Multiplex {
        slot.h2_needs_step = true;
    }
}

// ---- Poller Sync, Event Dispatch, & Worker Tick Integration --------------

fn h2_stream_dial_or_tls_work(hs: const H2StreamSlot&, tx_pressured: bool) -> bool {
    if hs.stage == H2StreamStage.ConnectUpstream && hs.upstream_fd < 0 { return true; }
    if hs.stage == H2StreamStage.SendUpstreamHead && hs.up_head_bytes > 0 &&
       hs.upstream_tx.len < hs.upstream_tx.cap {
        return true;
    }
    if hs.has_upstream_tls && hs.upstream_tls_tx.len == 0 &&
       tls::tls_endpoint_pending_wire(hs.upstream_tls) > 0 {
        return true;
    }
    if hs.has_upstream_tls && hs.upstream_rx.len < hs.upstream_rx.cap &&
       hs.upstream_tls_more_in &&
       (hs.stage == H2StreamStage.UpstreamTlsHandshake ||
        (hs.stage == H2StreamStage.RelayBody && !tx_pressured)) {
           return true;
       }
    return false;
}

fn h2_stream_relay_req_work(hs: const H2StreamSlot&) -> bool {
    if hs.req_body_bytes > 0 && ring_free_space(hs.relay.c2u) > H2_CHUNK_PREFIX_RESERVE {
        return true;
    }
    if hs.req_end_seen && !hs.req_end_flushed && hs.req_body_bytes == 0 &&
       ring_free_space(hs.relay.c2u) >= H2_CHUNK_EOF_LEN {
        return true;
    }
    return proxy::relay_drain_to_upstream(hs.relay).len > 0 && hs.upstream_tx.len < hs.upstream_tx.cap;
}

fn h2_stream_resp_head_work(hs: const H2StreamSlot&, tx_pressured: bool) -> bool {
    guard !hs.resp_head_parsed else { return false; }
    let tls_pending = hs.has_upstream_tls && hs.upstream_tls_more_in;
    let has_crlf = core::fast_find_crlfcrlf(hs.upstream_rx[..]) >= 0;
    if hs.upstream_eof && !tls_pending && !has_crlf {
        return true;
    }
    return !tx_pressured && (has_crlf || hs.upstream_rx.len >= H2_MAX_UPSTREAM_HEADER_BYTES);
}

fn h2_stream_relay_resp_work(hs: const H2StreamSlot&, tx_pressured: bool) -> bool {
    if h2_stream_resp_head_work(hs, tx_pressured) {
        return true;
    }
    guard hs.resp_head_sent && !hs.resp_fin_sent else { return false; }
    if !hs.relay.resp_done && hs.upstream_rx.len > 0 && ring_free_space(hs.relay.u2c) > 0 {
        return true;
    }
    if h2_stream_upstream_plaintext_drained(hs) && !hs.relay.resp_done { return true; }
    let u2c_unread = core::sub_sat_i64(hs.relay.u2c.buf.len, hs.relay.u2c.read_pos) > 0;
    return !tx_pressured && !hs.h2_send_window_stalled && (u2c_unread || hs.relay.resp_done);
}

fn h2_stream_relay_local_work(hs: const H2StreamSlot&, tx_pressured: bool) -> bool {
    guard hs.stage == H2StreamStage.RelayBody else { return false; }
    if h2_stream_relay_req_work(hs) { return true; }
    return h2_stream_relay_resp_work(hs, tx_pressured);
}

fn h2_stream_has_pending_local_work(hs: const H2StreamSlot&, tx_pressured: bool) -> bool {
    if h2_stream_dial_or_tls_work(hs, tx_pressured) { return true; }
    return h2_stream_relay_local_work(hs, tx_pressured);
}

fn h2_conn_has_pending_local_work(
    w:        const WorkerRuntime&,
    conn_idx: i32,
    slot:     const ConnSlot&,
) -> bool {
    if slot.h2_needs_step { return true; }
    if slot.client_tls_tx.len == 0 && tls::tls_endpoint_pending_wire(slot.client_tls) > 0 {
        return true;
    }
    if slot.close_after_client_tx {
        return slot.h2_tx_bytes == 0 && !slot_has_client_tx_pending(slot);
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

fn h2_stream_poll_interest(stream: const H2StreamSlot&, tx_pressured: bool) -> core::PollInterest {
    if stream.stage == H2StreamStage.ConnectUpstream {
        return core::PollInterest.Write;
    }
    let pend_tls = if stream.has_upstream_tls {
        tls::tls_endpoint_pending_wire(stream.upstream_tls)
    } else {
        0
    };
    let want_write = stream.upstream_tx.len > 0 || stream.upstream_tls_tx.len > 0 ||
        pend_tls > 0 || stream.up_head_bytes > 0 ||
        core::sub_sat_i64(stream.relay.c2u.buf.len, stream.relay.c2u.read_pos) > 0;
    let rx_room = stream.upstream_rx.len < stream.upstream_rx.cap &&
        (!stream.has_upstream_tls || stream.upstream_tls_rx.len < stream.upstream_tls_rx.cap);
    let want_read = !stream.upstream_eof && !tx_pressured &&
        (stream.stage == H2StreamStage.UpstreamTlsHandshake ||
         (stream.stage == H2StreamStage.RelayBody && rx_room));
    if want_read && want_write { return core::PollInterest.ReadWrite; }
    if want_read { return core::PollInterest.Read; }
    if want_write { return core::PollInterest.Write; }
    return core::PollInterest.None;
}

fn sync_h2_stream_upstream_poll(
    w:            WorkerRuntime&,
    stream_idx:   i32,
    stream:       H2StreamSlot&,
    tx_pressured: bool,
) -> bool {
    if stream.upstream_fd < 0 {
        return true;
    }
    let interest = h2_stream_poll_interest(stream, tx_pressured);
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
    let tx_pressured = h2_conn_has_tx_backpressure(slot);
    var ok_all = ok_c;
    for si in w.h2_streams.len {
        if w.h2_streams[si].in_use && w.h2_streams[si].conn_idx == conn_idx {
            if !sync_h2_stream_upstream_poll(w, si as i32, w.h2_streams[si], tx_pressured) {
                ok_all = false;
            }
        }
    }
    return ok_all;
}

fn clear_h2_conn_stream_window_stalls(w: WorkerRuntime&, conn_idx: i32) {
    for &hs in w.h2_streams {
        if hs.in_use && hs.conn_idx == conn_idx {
            hs.h2_send_window_stalled = false;
        }
    }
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
        guard drain_h2_session_or_abort(w, snap, conn_idx, now_ns) else { return false; }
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
            clear_h2_conn_stream_window_stalls(w, conn_idx);
        }
        if !ok_feed {
            close_all_h2_streams_for_conn(w, snap, conn_idx, now_ns);
            guard drain_h2_session_or_abort(w, snap, conn_idx, now_ns) else { return false; }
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
    if slot.client_readable || slot.client_writable || slot.h2_needs_step {
        clear_h2_conn_stream_window_stalls(w, conn_idx);
    }
    slot.h2_needs_step = false;

    guard check_h2_conn_idle_or_closed(w, snap, conn_idx, slot, now_ns) else { return; }
    guard pump_h2_conn_ingress(w, snap, conn_idx, slot, now_ns) else { return; }

    handle_h2_session_events(w, snap, dec, conn_idx, now_ns);
    guard slot.in_use && slot.stage == ConnStage.H2Multiplex else { return; }
    for si in w.h2_streams.len {
        guard w.h2_streams[si].in_use && w.h2_streams[si].conn_idx == conn_idx else { continue; }
        step_h2_stream_slot(w, snap, dec, slot, si as i32, now_ns);
        guard slot.in_use && slot.stage == ConnStage.H2Multiplex else { return; }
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
