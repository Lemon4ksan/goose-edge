// SPDX-License-Identifier: Apache-2.0

// Internal HTTP/3 upstream dial, retry, TLS handshake, head write, and request body framing.
namespace dataplane_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import state.state;
import .types;
import .proxy_core_internal;
import .runtime_types;
import .runtime_internal;
import .conn_io_internal;
import .h2_slab_internal;
import .stream_shared_internal;
import .h2_slot_internal;
import .h2_relay_internal;
import .h3_slot_internal;
import .h3_wire_internal;
import .exchange_internal;

namespace core = wing_core;
namespace proxy = wing_proxy;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

// ---- Upstream Dial, TLS, Send Head, Retry & Body Relay ------------------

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
        dataplane_internal::record_upstream_passive_failure(
            w, snap, fail_pool, fail_tgt, now_ns,
        );
    }

    let can_retry = exchange_retry_connect_allowed(ExchangeRetryState {
        orphaned:    was_orphaned,
        allow_retry: stream.allow_retry_connect,
        wrote_any:   stream.upstream_wrote_any,
        retry_count: stream.retry_count,
        max_retries: stream.max_retries,
    });
    if can_retry {
        let live_after = dataplane::worker_live_target_conns(w, fail_pool, fail_tgt);
        var peer_ip: u8[..64] = [];
        let hci = stream.h3_conn_slot as i64;
        if hci >= 0 && hci < w.h3_conns.len && w.h3_conns[hci].in_use {
            let conn .= w.h3_conns[hci];
            let _ = peer_ip.try_set(conn.peer_ip[..]);
        }
        stream.up_head_sent_off = 0;
        if select_slab_retry_target_common(
            w, snap, stream, peer_ip[..], RetryActiveSyncMode.SyncSnapshot, now_ns,
        ) {
            stream.retry_count = goose_core::add_sat_i64(stream.retry_count, 1) as u8;
            dataplane_internal::emit_slot_telemetry(
                w, fail_pool, fail_tgt, stream.req_start_ns, 0,
                dataplane::TelemetryOutcomeFlag.PassiveFailure, live_after, now_ns,
            );
            let c_ms = dataplane_internal::resolve_pool_timeout_ms(
                snap, stream, dataplane::PoolTimeoutKind.Connect,
            );
            stream.deadline_ns = dataplane_internal::calc_deadline_ns(now_ns, c_ms);
            stream.stage = dataplane::H2StreamStage.ConnectUpstream;
            return;
        }
    }
    fail_h3_stream_upstream(
        w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
        dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
        dataplane::StreamOutlierPolicy.SkipAlreadyRecorded,
    );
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
    let res = begin_fresh_stream_dial_common(
        w, snap, w.h3_streams[si], dataplane::UpstreamOwnerKind.H3Stream, stream_idx, now_ns,
    );
    if res == StreamDialOutcome.BadTarget {
        fail_h3_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
    } else if res == StreamDialOutcome.ConnectFail {
        handle_h3_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
    } else if res == StreamDialOutcome.DialConnected && si < w.h3_streams.len &&
              w.h3_streams[si].stage == dataplane::H2StreamStage.UpstreamTlsHandshake {
        step_h3_stream_upstream_tls(w, snap, dec, stream_idx, now_ns);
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
    if w.h3_streams[si].upstream_fd < 0 {
        begin_fresh_h3_stream_dial(w, snap, dec, stream_idx, now_ns);
        return;
    }
    let st = step_stream_connect_common(w, snap, w.h3_streams[si], now_ns);
    if st == StreamConnectStep.ConnectFail || st == StreamConnectStep.BadTarget {
        handle_h3_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
    } else if st == StreamConnectStep.Ready && si < w.h3_streams.len &&
              w.h3_streams[si].stage == dataplane::H2StreamStage.UpstreamTlsHandshake {
        step_h3_stream_upstream_tls(w, snap, dec, stream_idx, now_ns);
    }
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
    let rxi = stream.upstream_rx_buf_idx as i64;
    guard rxi >= 0 && rxi < w.io_16k_bufs.len else {
        handle_h3_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
        return;
    }
    let urx .= w.io_16k_bufs[rxi].data;
    for _ in 4 {
        guard flush_stream_upstream_tls_tx(w, stream) &&
            pump_stream_upstream_rx_buf(w, stream, urx) else {
            handle_h3_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
            return;
        }
        let st = tls::tls_endpoint_step_handshake(stream.upstream_tls);
        stream.upstream_tls_wire_pending = true;
        guard flush_stream_upstream_tls_tx(w, stream) else {
            handle_h3_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
            return;
        }
        guard dataplane_internal::is_tls_rx_recoverable(st) else {
            handle_h3_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
            return;
        }
        if tls::tls_endpoint_is_established(stream.upstream_tls) {
            stream.stage = dataplane::H2StreamStage.SendUpstreamHead;
            let w_ms = dataplane_internal::resolve_pool_timeout_ms(
                snap, stream, dataplane::PoolTimeoutKind.Write,
            );
            stream.deadline_ns = dataplane_internal::calc_deadline_ns(now_ns, w_ms);
            return;
        }
        if !stream.upstream_tls_more_in && tls::tls_endpoint_pending_wire(stream.upstream_tls) == 0 {
            break;
        }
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

fn step_h3_tls_tx_iter(
    w:      dataplane::WorkerRuntime&,
    stream: dataplane::H3StreamSlot&,
    done:   bool&,
) -> bool {
    let ti = stream.upstream_tls_buf_idx as i64;
    let txi = stream.upstream_tx_buf_idx as i64;
    guard ti >= 0 && ti < w.tls_bufs.len && txi >= 0 && txi < w.io_16k_bufs.len else {
        return false;
    }
    let ttx .= w.tls_bufs[ti].tx;
    let utx .= w.io_16k_bufs[txi].data;
    if utx.len > 0 && !tls::tls_endpoint_is_established(stream.upstream_tls) {
        guard !stream.upstream_tls.closed &&
            !stream.upstream_tls.established &&
            !stream.upstream_tls.peer_closed else {
            return false;
        }
    } else if utx.len > 0 {
        let wn, wst = tls::tls_endpoint_write_app(stream.upstream_tls, utx[..]);
        if wn > 0 {
            utx.compact_wire_buffer(wn);
            stream.upstream_tls_wire_pending = true;
        }
        guard dataplane_internal::is_tls_rx_recoverable(wst) else { return false; }
    }
    if stream.upstream_tls_wire_pending {
        guard dataplane_internal::drain_tls_to_wire_buf(
            stream.upstream_tls, ttx, w.io_scratch[..], stream.upstream_tls_wire_pending,
        ) else {
            return false;
        }
    }
    guard flush_h3_raw_wire_buf(
        stream.upstream_fd, ttx, stream.upstream_wrote_any,
    ) else {
        return false;
    }
    done = ttx.len > 0 || (utx.len == 0 && !stream.upstream_tls_wire_pending);
    return true;
}

fn pump_h3_stream_tx_to_upstream(w: dataplane::WorkerRuntime&, stream: dataplane::H3StreamSlot&) -> bool {
    if !stream.has_upstream_tls {
        let txi = stream.upstream_tx_buf_idx as i64;
        guard txi >= 0 && txi < w.io_16k_bufs.len else { return false; }
        return flush_h3_raw_wire_buf(
            stream.upstream_fd, w.io_16k_bufs[txi].data, stream.upstream_wrote_any,
        );
    }
    for _ in 4 {
        var done = false;
        guard step_h3_tls_tx_iter(w, stream, done) else { return false; }
        if done { return true; }
    }
    return true;
}

fn pump_h3_stream_upstream_rx(w: dataplane::WorkerRuntime&, stream: dataplane::H3StreamSlot&) -> bool {
    guard !stream.upstream_eof else { return true; }
    let rxi = stream.upstream_rx_buf_idx as i64;
    guard rxi >= 0 && rxi < w.io_16k_bufs.len else { return false; }
    let urx .= w.io_16k_bufs[rxi].data;
    let prev_rx_len = urx.len;
    let ok = pump_stream_upstream_rx_buf(w, stream, urx);
    if ok && (urx.len > prev_rx_len || stream.upstream_eof) {
        stream.resp_chunk_stalled = false;
    }
    return ok;
}

checkfree fn copy_h3_up_head_chunk(
    chunk:  const u8[:],
    skip:   i64,
    utx:    u8[..16384]&,
    stream: dataplane::H3StreamSlot&,
) -> i64, bool {
    guard skip >= 0 else { return skip, false; }
    if skip >= chunk.len {
        return skip - chunk.len, true;
    }
    let free_sp = utx.cap - utx.len;
    guard free_sp > 0 else { return skip, false; }
    let take = min(chunk.len - skip, free_sp);
    let end = skip + take;
    guard take > 0 && end >= skip && end <= chunk.len &&
        utx.try_append(chunk[skip..end]) else {
        return skip, false;
    }
    stream.up_head_sent_off = goose_core::add_sat_i64(stream.up_head_sent_off, take);
    return 0, true;
}

checkfree fn copy_h3_up_head_to_tx(w: dataplane::WorkerRuntime&, stream: dataplane::H3StreamSlot&) {
    let txi = stream.upstream_tx_buf_idx as i64;
    guard txi >= 0 && txi < w.io_16k_bufs.len else { return; }
    var skip = stream.up_head_sent_off;
    var cur = stream.up_head_head_slab;
    while cur >= 0 {
        guard cur < w.h2_slab_meta.len && cur < w.h2_slab_data.len else { break; }
        let m .= w.h2_slab_meta[cur];
        let h: i64 = m.head;
        let t: i64 = m.tail;
        if h >= 0 && t > h && t <= H2_SLAB_BYTES {
            let next_skip, ok = copy_h3_up_head_chunk(
                w.h2_slab_data[cur].bytes[h..t], skip, w.io_16k_bufs[txi].data, stream,
            );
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
    guard pump_h3_stream_tx_to_upstream(w, stream) else {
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
    let tls_tx_pending = stream.has_upstream_tls && (
        stream.upstream_tls_wire_pending ||
        dataplane_internal::tls_side_tx_len(w, stream.upstream_tls_buf_idx) > 0
    );
    if stream.up_head_sent_off >= stream.up_head_bytes &&
       dataplane_internal::stream_io_len(w, stream.upstream_tx_buf_idx) == 0 &&
       !tls_tx_pending {
        free_h2_slab_chain(
            w, stream.up_head_head_slab, stream.up_head_tail_slab, stream.up_head_bytes,
        );
        stream.up_head_sent_off = 0;
        stream.stage = dataplane::H2StreamStage.RelayBody;
        stream.deadline_ns = calc_h3_stream_relay_deadline(snap, stream, now_ns);
    }
}

checkfree fn feed_h3_chunked_req_slice(
    rel:     proxy::StreamRelayState&,
    payload: const u8[:],
    free_sp: i64,
) -> i32 {
    var c_wire: u8[..24] = [];
    (payload.len as u64).format_u64_hex(c_wire, false);
    guard c_wire.try_append("\r\n") else { return -1; }
    let need = c_wire.len + payload.len + 2;
    guard free_sp >= need else { return 0; }
    let n1, o1 = proxy::relay_feed_client(rel, c_wire[..]);
    let n2, o2 = proxy::relay_feed_client(rel, payload);
    let n3, o3 = proxy::relay_feed_client(rel, "\r\n");
    guard o1 && o2 && o3 && n1 == c_wire.len && n2 == payload.len && n3 == 2 else { return -1; }
    return 1;
}

checkfree fn feed_one_h3_req_body_chunk(
    w:      dataplane::WorkerRuntime&,
    stream: dataplane::H3StreamSlot&,
    moved:  bool&,
) -> i32 {
    let ri = stream.relay_buf_idx as i64;
    guard ri >= 0 && ri < w.relay_bufs.len else { return -1; }
    let free_sp = ring_free_space(w.relay_bufs[ri].c2u);
    let is_chunked = stream.req_body_mode == proxy::StreamBodyMode.Chunked;
    let reserve = if is_chunked { H2_CHUNK_PREFIX_RESERVE } else { 0 };
    guard free_sp > reserve else { return 0; }
    let chunk = h2_slab_peek(w, stream.req_body_head_slab);
    guard chunk.len > 0 else { return 0; }
    let take = min(chunk.len, free_sp - reserve);
    guard take > 0 && take <= chunk.len else { return 0; }
    if is_chunked {
        let rc = feed_h3_chunked_req_slice(w.relay_bufs[ri], chunk[..take], free_sp);
        guard rc > 0 else { return rc; }
    } else {
        let n, ok = proxy::relay_feed_client(w.relay_bufs[ri], chunk[..take]);
        guard ok && n == take else { return -1; }
    }
    h2_slab_consume(
        w, stream.req_body_head_slab, stream.req_body_tail_slab,
        stream.req_body_bytes_queued, take,
    );
    stream.req_body_bytes_relayed = goose_core::add_sat_i64(stream.req_body_bytes_relayed, take);
    moved = true;
    return 1;
}

checkfree fn flush_h3_req_body_end(
    w:      dataplane::WorkerRuntime&,
    stream: dataplane::H3StreamSlot&,
    moved:  bool&,
) -> bool {
    guard stream.req_end_seen && stream.req_body_bytes_queued == 0 &&
        !stream.req_end_flushed else {
        return true;
    }
    if stream.req_body_mode != proxy::StreamBodyMode.Chunked {
        stream.req_end_flushed = true;
        return true;
    }
    let ri = stream.relay_buf_idx as i64;
    guard ri >= 0 && ri < w.relay_bufs.len else { return false; }
    let rel .= w.relay_bufs[ri];
    guard ring_free_space(rel.c2u) >= H2_CHUNK_EOF_LEN else { return true; }
    let n0, o0 = proxy::relay_feed_client(rel, "0\r\n\r\n");
    guard o0 && n0 == H2_CHUNK_EOF_LEN else { return false; }
    stream.req_end_flushed = true;
    rel.req_done = true;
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
    return flush_h3_req_body_end(w, stream, moved);
}
