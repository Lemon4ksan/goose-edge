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
import .stream_shared_internal;
import .h2_slot_internal;

// ---- H2 Stream Upstream Connect, TLS & Head Write ------------------------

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
        let ok_s, ok_dr = send_h2_local_status(w, snap, dec, c_idx, sid, status, msg);
        if !ok_dr {
            close_h2_conn_and_streams(w, snap, c_idx, now_ns);
        }
        send_ok = ok_s;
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

    dataplane_internal::close_slot_upstream(
        w, snap, w.h2_streams[si], dataplane::UpstreamEndMode.AbortFailure, now_ns,
    );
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
    dataplane_internal::close_slot_upstream(w, snap, stream, dataplane::UpstreamEndMode.AbortFailure, now_ns);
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
        var peer_ip: u8[..64] = [];
        let ci = stream.conn_idx as i64;
        if ci >= 0 && ci < w.conns.len && w.conns[ci].in_use {
            let conn .= w.conns[ci];
            let _ = peer_ip.try_set(conn.client_ip[..]);
        }
        if select_slab_retry_target_common(
            w, snap, stream, peer_ip[..], RetryActiveSyncMode.WorkerOnly,
        ) {
            let c_ms = dataplane_internal::resolve_pool_timeout_ms(
                snap, stream, dataplane::PoolTimeoutKind.Connect,
            );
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

fn begin_fresh_h2_stream_dial(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    dec:        dataplane::CoreDecision&,
    stream_idx: i32,
    now_ns:     u64,
) {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h2_streams.len else { return; }
    let res = begin_fresh_stream_dial_common(w, snap, w.h2_streams[si], now_ns);
    if res == StreamDialOutcome.BadTarget {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
    } else if res == StreamDialOutcome.ConnectFail {
        handle_h2_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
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
    if w.h2_streams[si].upstream_fd < 0 {
        begin_fresh_h2_stream_dial(w, snap, dec, stream_idx, now_ns);
        return;
    }
    let st = step_stream_connect_common(w, snap, w.h2_streams[si], now_ns);
    if st == StreamConnectStep.ConnectFail {
        handle_h2_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
    } else if st == StreamConnectStep.BadTarget {
        fail_h2_stream_upstream(
            w, snap, dec, stream_idx, rfc::STATUS_BAD_GATEWAY, "Bad Gateway",
            dataplane::TelemetryOutcomeFlag.PassiveFailure, now_ns,
        );
    }
}

fn step_h2_stream_upstream_tls_iter(stream: dataplane::H2StreamSlot&) -> i32 {
    if !tls::tls_endpoint_is_established(stream.upstream_tls) {
        let hs = tls::tls_endpoint_step_handshake(stream.upstream_tls);
        guard flush_stream_upstream_tls_tx(stream) else { return -1; }
        if stream.upstream_tls_rx.len > 0 && !pump_stream_upstream_rx_common(stream) {
            return -1;
        }
        if !tls::tls_endpoint_is_established(stream.upstream_tls) {
            return if dataplane_internal::is_tls_rx_recoverable(hs) { 0 } else { -1 };
        }
    }
    guard flush_stream_upstream_tls_tx(stream) else { return -1; }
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
    guard flush_stream_upstream_tls_tx(stream) && pump_stream_upstream_rx_common(stream) else {
        handle_h2_stream_connect_failure(w, snap, dec, stream_idx, now_ns);
        return;
    }
    for _ in H2_TLS_HANDSHAKE_STEP_ITERS {
        let rc = step_h2_stream_upstream_tls_iter(stream);
        if rc == 1 {
            stream.stage = dataplane::H2StreamStage.SendUpstreamHead;
            stream.deadline_ns = dataplane_internal::calc_deadline_ns(
                now_ns,
                dataplane_internal::resolve_pool_timeout_ms(
                    snap, stream, dataplane::PoolTimeoutKind.Write,
                ),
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
    return flush_stream_upstream_tls_tx(stream);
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
        let to_ms = dataplane_internal::resolve_pool_timeout_ms(snap, stream, kind);
        stream.deadline_ns = dataplane_internal::calc_deadline_ns(now_ns, to_ms);
    }
}
