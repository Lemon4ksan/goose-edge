// SPDX-License-Identifier: Apache-2.0

// Internal HTTP/3 upstream dial, retry, TLS handshake, head write, and request body framing.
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
import .h2_upstream_internal;
import .h2_relay_internal;
import .h3_slot_internal;
import .h3_wire_internal;

// ---- Upstream Dial, TLS, Send Head, Retry & Body Relay ------------------

fn select_h3_retry_target(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    stream: dataplane::H3StreamSlot&,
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
    let hci = stream.h3_conn_slot as i64;
    if hci >= 0 && hci < w.h3_conns.len && w.h3_conns[hci].in_use {
        let conn .= w.h3_conns[hci];
        let _ = peer_ip.try_set(conn.peer_ip[..]);
    }
    var hash_key: u8[..256] = [];
    dataplane_internal::build_retry_hash_key(pool_cfg, peer_ip[..], uri_buf[..], hdrs, arena, hash_key);

    let new_idx, ok_sel = proxy::select_upstream_with_key(sel_cluster, hash_key[..]);
    let ni = new_idx as i64;
    guard ok_sel && ni >= 0 && ni < pool_cfg.cluster.targets.len && ni < pool_cfg.target_ids.len else {
        return false;
    }
    stream.up_head_sent_off = 0;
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
    add_h3_target_active(w, snap, stream.pool_idx, new_idx, 1);
    return true;
}

fn handle_h3_stream_connect_failure(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    stream_idx: i32,
    now_ns:     u64,
) {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h3_streams.len else { return; }
    let stream .= w.h3_streams[si];
    let fail_pool = stream.pool_idx;
    let fail_tgt = stream.target_idx;
    let fpi: i64 = fail_pool;
    let fti: i64 = fail_tgt;
    let was_orphaned = stream.indices_orphaned;
    close_h3_stream_upstream(w, snap, stream, dataplane::UpstreamEndMode.AbortFailure, now_ns);
    if !was_orphaned && fpi >= 0 && fpi < snap.pools.len &&
       fti >= 0 && fti < snap.pools[fpi].cluster.targets.len {
        proxy::record_upstream_failure(snap.pools[fpi].cluster, fail_tgt);
    }

    let can_retry = !was_orphaned && stream.allow_retry_connect &&
        !stream.upstream_wrote_any && stream.retry_count < stream.max_retries;
    if can_retry {
        let live_after = dataplane::worker_live_target_conns(w, fail_pool, fail_tgt);
        stream.retry_count = core::add_sat_i64(stream.retry_count, 1) as u8;
        if select_h3_retry_target(w, snap, stream) {
            dataplane_internal::emit_slot_telemetry(
                w, fail_pool, fail_tgt, stream.req_start_ns, 0,
                dataplane::TelemetryOutcomeFlag.PassiveFailure, live_after, now_ns,
            );
            let c_ms = h3_stream_resolve_timeout(snap, stream, dataplane::PoolTimeoutKind.Connect);
            stream.deadline_ns = dataplane_internal::calc_deadline_ns(now_ns, c_ms);
            stream.stage = dataplane::H2StreamStage.ConnectUpstream;
            return;
        }
    }
    fail_h3_stream_upstream(
        w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
        dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
    );
}

fn finish_h3_stream_tcp_connect(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    stream_idx: i32,
    target:     const proxy::UpstreamTarget&,
    write_ms:   u64,
    now_ns:     u64,
) {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h3_streams.len else { return; }
    let stream .= w.h3_streams[si];
    stream.upstream_writable = false;
    stream.upstream_use_tls = target.use_tls;
    let eff_ms = if write_ms > 0 { write_ms } else { dataplane::CONN_DEFAULT_WRITE_MS };
    stream.deadline_ns = dataplane_internal::calc_deadline_ns(now_ns, eff_ms);
    if target.use_tls {
        let ep, ok_tls = dataplane_internal::open_client_tls_for_target(w, target);
        guard ok_tls else {
            handle_h3_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
            return;
        }
        stream.upstream_tls = ep;
        stream.has_upstream_tls = true;
        stream.stage = dataplane::H2StreamStage.UpstreamTlsHandshake;
        step_h3_stream_upstream_tls(w, snap, dec, stream_idx, now_ns);
    } else {
        stream.stage = dataplane::H2StreamStage.SendUpstreamHead;
    }
}

fn begin_fresh_h3_stream_dial(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    stream_idx: i32,
    now_ns:     u64,
) {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h3_streams.len else { return; }
    let stream .= w.h3_streams[si];
    let pi = stream.pool_idx as i64;
    let ti = stream.target_idx as i64;
    guard !stream.indices_orphaned && pi >= 0 && pi < snap.pools.len else {
        fail_h3_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return;
    }
    let cl .= snap.pools[pi].cluster;
    guard ti >= 0 && ti < cl.targets.len else {
        fail_h3_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
        return;
    }
    let target .= cl.targets[ti];
    stream.upstream_use_tls = target.use_tls;
    let write_ms = h3_stream_resolve_timeout(snap, stream, dataplane::PoolTimeoutKind.Write);
    let conn_ms = h3_stream_resolve_timeout(snap, stream, dataplane::PoolTimeoutKind.Connect);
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
        handle_h3_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
        return;
    }
    let _ = net::tcp_set_nonblocking(fd, true);
    let _ = net::tcp_set_nodelay(fd, true);
    stream.upstream_fd = fd;
    stream.upstream_pool_conn_id = -1;
    stream.deadline_ns = dataplane_internal::calc_deadline_ns(now_ns, conn_ms);
    if cstate == 0 {
        finish_h3_stream_tcp_connect(w, snap, dec, stream_idx, target, write_ms, now_ns);
    }
}

fn step_h3_stream_connect(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    stream_idx: i32,
    now_ns:     u64,
) {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h3_streams.len else { return; }
    let stream .= w.h3_streams[si];
    if stream.upstream_fd < 0 {
        begin_fresh_h3_stream_dial(w, snap, dec, stream_idx, now_ns);
        return;
    }
    guard !stream.upstream_hup else {
        handle_h3_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
        return;
    }
    guard stream.upstream_writable else { return; }
    let poll_rc = net::tcp_connect_poll(stream.upstream_fd);
    if poll_rc < 0 {
        handle_h3_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
        return;
    }
    guard poll_rc == 0 else { return; }
    let pi = stream.pool_idx as i64;
    let ti = stream.target_idx as i64;
    guard !stream.indices_orphaned && pi >= 0 && pi < snap.pools.len else {
        handle_h3_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
        return;
    }
    let cl .= snap.pools[pi].cluster;
    guard ti >= 0 && ti < cl.targets.len else {
        handle_h3_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
        return;
    }
    let target .= cl.targets[ti];
    let w_ms = h3_stream_resolve_timeout(snap, stream, dataplane::PoolTimeoutKind.Write);
    finish_h3_stream_tcp_connect(w, snap, dec, stream_idx, target, w_ms, now_ns);
}

fn step_h3_stream_upstream_tls(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    stream_idx: i32,
    now_ns:     u64,
) {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h3_streams.len else { return; }
    let stream .= w.h3_streams[si];
    for _ in 4 {
        let st = tls::tls_endpoint_step_handshake(stream.upstream_tls);
        guard dataplane_internal::drain_tls_to_wire_buf(stream.upstream_tls, stream.upstream_tls_tx) else {
            handle_h3_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
            return;
        }
        guard dataplane_internal::flush_raw_wire_buf(stream.upstream_fd, stream.upstream_tls_tx) else {
            handle_h3_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
            return;
        }
        let ok_st = st == tls::TlsBackendStatus.Ok || st == tls::TlsBackendStatus.WantRead ||
            st == tls::TlsBackendStatus.WantWrite;
        guard ok_st else {
            handle_h3_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
            return;
        }
        if tls::tls_endpoint_is_established(stream.upstream_tls) {
            stream.stage = dataplane::H2StreamStage.SendUpstreamHead;
            let w_ms = h3_stream_resolve_timeout(snap, stream, dataplane::PoolTimeoutKind.Write);
            stream.deadline_ns = dataplane_internal::calc_deadline_ns(now_ns, w_ms);
            return;
        }
        let prev_len = stream.upstream_tls_rx.len;
        guard dataplane_internal::pump_tls_side_rx(
            stream.upstream_fd, stream.upstream_tls, stream.upstream_rx, stream.upstream_tls_rx,
            stream.upstream_tls_tx, stream.upstream_eof, stream.upstream_tls_more_in,
        ) else {
            handle_h3_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
            return;
        }
        if stream.upstream_tls_rx.len == prev_len { break; }
    }
    if stream.upstream_eof && !stream.upstream_tls_more_in {
        handle_h3_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
    }
}

fn flush_h3_raw_wire_buf<B>(fd: i64, wire_buf: B&, wrote_any: bool&) -> bool {
    for _ in 4 {
        if wire_buf.len == 0 {
            return true;
        }
        let r = dataplane_internal::pump_raw_tx_slice(fd, wire_buf);
        if r == dataplane::IoSideStep.Progress {
            wrote_any = true;
            continue;
        }
        if r == dataplane::IoSideStep.ClosedOrError { return false; }
        return true;
    }
    return true;
}

fn step_h3_tls_tx_iter(stream: dataplane::H3StreamSlot&, done: bool&) -> bool {
    if stream.upstream_tx.len > 0 && tls::tls_endpoint_is_established(stream.upstream_tls) {
        let wn, wst = tls::tls_endpoint_write_app(stream.upstream_tls, stream.upstream_tx[..]);
        if wn > 0 { stream.upstream_tx.compact_wire_buffer(wn); }
        guard dataplane_internal::is_tls_rx_recoverable(wst) else { return false; }
    }
    guard dataplane_internal::drain_tls_to_wire_buf(stream.upstream_tls, stream.upstream_tls_tx) else {
        return false;
    }
    guard flush_h3_raw_wire_buf(
        stream.upstream_fd, stream.upstream_tls_tx, stream.upstream_wrote_any,
    ) else {
        return false;
    }
    done = stream.upstream_tls_tx.len > 0 || (
        stream.upstream_tx.len == 0 && tls::tls_endpoint_pending_wire(stream.upstream_tls) == 0
    );
    return true;
}

fn pump_h3_stream_tx_to_upstream(stream: dataplane::H3StreamSlot&) -> bool {
    if !stream.has_upstream_tls {
        return flush_h3_raw_wire_buf(
            stream.upstream_fd, stream.upstream_tx, stream.upstream_wrote_any,
        );
    }
    for _ in 4 {
        var done = false;
        guard step_h3_tls_tx_iter(stream, done) else { return false; }
        if done { return true; }
    }
    return true;
}

fn pump_h3_stream_upstream_rx(stream: dataplane::H3StreamSlot&) -> bool {
    guard !stream.upstream_eof else { return true; }
    let prev_rx_len = stream.upstream_rx.len;
    var ok = true;
    if !stream.has_upstream_tls {
        ok = dataplane_internal::pump_plain_side_rx(stream.upstream_fd, stream.upstream_rx, stream.upstream_eof);
    } else {
        ok = dataplane_internal::pump_tls_side_rx(
            stream.upstream_fd, stream.upstream_tls, stream.upstream_rx, stream.upstream_tls_rx,
            stream.upstream_tls_tx, stream.upstream_eof, stream.upstream_tls_more_in,
        );
    }
    if ok && (stream.upstream_rx.len > prev_rx_len || stream.upstream_eof) {
        stream.resp_chunk_stalled = false;
    }
    return ok;
}

fn copy_h3_up_head_chunk(
    chunk:  const u8[:],
    skip:   i64,
    stream: dataplane::H3StreamSlot&,
) -> i64, bool {
    guard skip >= 0 else { return skip, false; }
    if skip >= chunk.len {
        return skip - chunk.len, true;
    }
    let free_sp = stream.upstream_tx.cap - stream.upstream_tx.len;
    guard free_sp > 0 else { return skip, false; }
    let take = min(chunk.len - skip, free_sp);
    let end = skip + take;
    guard take > 0 && end >= skip && end <= chunk.len &&
        stream.upstream_tx.try_append(chunk[skip..end]) else {
        return skip, false;
    }
    stream.up_head_sent_off = core::add_sat_i64(stream.up_head_sent_off, take);
    return 0, true;
}

fn copy_h3_up_head_to_tx(w: const dataplane::WorkerRuntime&, stream: dataplane::H3StreamSlot&) {
    var skip = stream.up_head_sent_off;
    var cur = stream.up_head_head_slab;
    while cur >= 0 {
        guard cur < w.h2_slab_meta.len && cur < w.h2_slab_data.len else { break; }
        let m .= w.h2_slab_meta[cur];
        let h: i64 = m.head;
        let t: i64 = m.tail;
        if h >= 0 && t > h && t <= H2_SLAB_BYTES {
            let next_skip, ok = copy_h3_up_head_chunk(w.h2_slab_data[cur].bytes[h..t], skip, stream);
            guard ok else { return; }
            skip = next_skip;
        }
        cur = m.next;
    }
}

fn step_h3_stream_send_head(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    stream_idx: i32,
    now_ns:     u64,
) {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h3_streams.len else { return; }
    let stream .= w.h3_streams[si];
    if stream.up_head_sent_off < stream.up_head_bytes {
        copy_h3_up_head_to_tx(w, stream);
    }
    guard pump_h3_stream_tx_to_upstream(stream) else {
        if !stream.upstream_wrote_any {
            handle_h3_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
        } else {
            fail_h3_stream_upstream(
                w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
                dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
            );
        }
        return;
    }
    let tls_tx_pending = stream.has_upstream_tls
        && tls::tls_endpoint_pending_wire(stream.upstream_tls) > 0;
    if stream.up_head_sent_off >= stream.up_head_bytes && stream.upstream_tx.len == 0
       && stream.upstream_tls_tx.len == 0 && !tls_tx_pending {
        free_h2_slab_chain(
            w, stream.up_head_head_slab, stream.up_head_tail_slab, stream.up_head_bytes,
        );
        stream.up_head_sent_off = 0;
        stream.stage = dataplane::H2StreamStage.RelayBody;
        let r_ms = h3_stream_resolve_timeout(snap, stream, dataplane::PoolTimeoutKind.Read);
        stream.deadline_ns = dataplane_internal::calc_deadline_ns(now_ns, r_ms);
    }
}

fn feed_h3_chunked_req_slice(
    stream:  dataplane::H3StreamSlot&,
    payload: const u8[:],
    free_sp: i64,
) -> i32 {
    var c_wire: u8[..24] = [];
    (payload.len as u64).format_u64_hex(c_wire, false);
    guard c_wire.try_append("\r\n") else { return -1; }
    let need = c_wire.len + payload.len + 2;
    guard free_sp >= need else { return 0; }
    let n1, o1 = proxy::relay_feed_client(stream.relay, c_wire[..]);
    let n2, o2 = proxy::relay_feed_client(stream.relay, payload);
    let n3, o3 = proxy::relay_feed_client(stream.relay, "\r\n");
    guard o1 && o2 && o3 && n1 == c_wire.len && n2 == payload.len && n3 == 2 else { return -1; }
    return 1;
}

fn feed_one_h3_req_body_chunk(
    w:      dataplane::WorkerRuntime&,
    stream: dataplane::H3StreamSlot&,
    moved:  bool&,
) -> i32 {
    let free_sp = ring_free_space(stream.relay.c2u);
    let is_chunked = stream.req_body_mode == proxy::StreamBodyMode.Chunked;
    let reserve = if is_chunked { H2_CHUNK_PREFIX_RESERVE } else { 0 };
    guard free_sp > reserve else { return 0; }
    let chunk = h2_slab_peek(w, stream.req_body_head_slab);
    guard chunk.len > 0 else { return 0; }
    let take = min(chunk.len, free_sp - reserve);
    guard take > 0 && take <= chunk.len else { return 0; }
    if is_chunked {
        let rc = feed_h3_chunked_req_slice(stream, chunk[..take], free_sp);
        guard rc > 0 else { return rc; }
    } else {
        let n, ok = proxy::relay_feed_client(stream.relay, chunk[..take]);
        guard ok && n == take else { return -1; }
    }
    h2_slab_consume(
        w, stream.req_body_head_slab, stream.req_body_tail_slab,
        stream.req_body_bytes_queued, take,
    );
    stream.req_body_bytes_relayed = core::add_sat_i64(stream.req_body_bytes_relayed, take);
    moved = true;
    return 1;
}

fn flush_h3_req_body_end(stream: dataplane::H3StreamSlot&, moved: bool&) -> bool {
    guard stream.req_end_seen && stream.req_body_bytes_queued == 0 &&
        !stream.req_end_flushed else {
        return true;
    }
    if stream.req_body_mode != proxy::StreamBodyMode.Chunked {
        stream.req_end_flushed = true;
        return true;
    }
    guard ring_free_space(stream.relay.c2u) >= H2_CHUNK_EOF_LEN else { return true; }
    let n0, o0 = proxy::relay_feed_client(stream.relay, "0\r\n\r\n");
    guard o0 && n0 == H2_CHUNK_EOF_LEN else { return false; }
    stream.req_end_flushed = true;
    stream.relay.req_done = true;
    moved = true;
    return true;
}

fn drain_h3_req_body_to_relay(w: dataplane::WorkerRuntime&, stream: dataplane::H3StreamSlot&, moved: bool&) -> bool {
    moved = false;
    while stream.req_body_bytes_queued > 0 {
        let rc = feed_one_h3_req_body_chunk(w, stream, moved);
        if rc < 0 { return false; }
        if rc == 0 { break; }
    }
    return flush_h3_req_body_end(stream, moved);
}
