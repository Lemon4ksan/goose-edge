// SPDX-License-Identifier: Apache-2.0

// Internal streaming body/WS/TCP relay stages, poll interest sync, and connection step dispatcher.
namespace dataplane_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.5.0";
import state.state;
import .types;
import .proxy_core_internal;
import .runtime_types;
import .runtime_internal;
import .conn_io_internal;
import .conn_fsm;
import .conn_upstream_internal;
import .stream_shared_internal;
import .h2_slot_internal;

namespace core = wing_core;
namespace http = wing_http;
namespace http_internal = wing_http_internal;
namespace net = wing_net;
namespace proxy = wing_proxy;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

fn drain_relay_to_upstream_buf<B>(
    rel: proxy::StreamRelayState&,
    utx: B&,
) -> bool {
    for _ in 2 {
        let d = proxy::relay_drain_to_upstream(rel);
        let space = utx.cap - utx.len;
        if d.len == 0 || space <= 0 {
            break;
        }
        let step = min(d.len, space);
        guard step > 0 && step <= d.len else { break; }
        guard utx.try_append(d[..step]) else { return false; };
        let _ = proxy::relay_advance_upstream(rel, step);
    }
    return true;
}

fn drain_relay_to_upstream_tx(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) -> bool {
    let ri = slot.relay_buf_idx as i64;
    guard ri >= 0 && ri < w.relay_bufs.len else { return true; }
    let tbi = slot.tunnel_buf_idx as i64;
    if tbi >= 0 && tbi < w.tunnel_bufs.len {
        return drain_relay_to_upstream_buf(
            w.relay_bufs[ri], w.tunnel_bufs[tbi].upstream_tx,
        );
    }
    let bi = slot.h1_buf_idx as i64;
    guard bi >= 0 && bi < w.h1_bufs.len else { return true; }
    return drain_relay_to_upstream_buf(w.relay_bufs[ri], w.h1_bufs[bi].upstream_tx);
}

fn drain_relay_to_client_buf<B>(
    rel:   proxy::StreamRelayState&,
    ctx:   B&,
    added: i64&,
) -> bool {
    for _ in 2 {
        let d = proxy::relay_drain_to_client(rel);
        let space = ctx.cap - ctx.len;
        if d.len == 0 || space <= 0 {
            break;
        }
        let step = min(d.len, space);
        guard step > 0 && step <= d.len else { break; }
        guard ctx.try_append(d[..step]) else { return false; };
        added += step;
        let _ = proxy::relay_advance_client(rel, step);
    }
    return true;
}

fn drain_relay_to_client_tx(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) -> bool {
    let ri = slot.relay_buf_idx as i64;
    guard ri >= 0 && ri < w.relay_bufs.len else { return true; }
    var added: i64 = 0;
    let tbi = slot.tunnel_buf_idx as i64;
    let ok = if tbi >= 0 && tbi < w.tunnel_bufs.len {
        drain_relay_to_client_buf(
            w.relay_bufs[ri], w.tunnel_bufs[tbi].client_tx, added,
        )
    } else {
        let bi = slot.h1_buf_idx as i64;
        if bi >= 0 && bi < w.h1_bufs.len {
            drain_relay_to_client_buf(w.relay_bufs[ri], w.h1_bufs[bi].client_tx, added)
        } else {
            true
        }
    };
    if added > 0 {
        slot.bytes_sent = core::add_sat_u64(slot.bytes_sent, added as u64);
    }
    return ok;
}

fn abort_client_body_with_local_status(
    w:           dataplane::WorkerRuntime&,
    snap:        state::RuntimeSnapshot&,
    dec:         dataplane::CoreDecision&,
    slot:        dataplane::ConnSlot&,
    status_code: i32,
    msg:         const u8[:],
    now_ns:      u64,
) {
    let p_idx = slot.pool_idx;
    let t_idx = slot.target_idx;
    let orphaned = slot.indices_orphaned;
    close_slot_upstream(w, snap, slot, dataplane::UpstreamEndMode.AbortFailure, now_ns);
    if !slot.resp_head_sent {
        let _ = queue_slot_local_error(w, snap, dec, slot, status_code, msg);
        let ec: const u8[:] = if status_code == 413 {
            "body_too_large"
        } else if status_code == 408 {
            "request_timeout"
        } else if status_code == 504 {
            "upstream_timeout"
        } else {
            "bad_request"
        };
        emit_h1_slot_access_log(w, snap, slot, status_code, ec, now_ns);
        if !orphaned {
            let live_after = dataplane::worker_live_target_conns(w, p_idx, t_idx);
            emit_slot_telemetry(
                w, p_idx, t_idx, slot.req_start_ns, status_code,
                dataplane::TelemetryOutcomeFlag.Normal, live_after, now_ns,
            );
        }
        slot.close_after_client_tx = true;
        if status_code == 408 || status_code == 413 {
            slot.client_linger_closing = true;
        }
    } else {
        emit_h1_slot_access_log(w, snap, slot, slot.last_resp_status, "client_body_err", now_ns);
    }
    enter_closing_stage(slot, now_ns);
}

fn try_direct_fixed_tls_body(
    w:     dataplane::WorkerRuntime&,
    slot:  dataplane::ConnSlot&,
    chunk: const u8[:],
) -> i64, bool {
    let wn, st = tls::tls_endpoint_write_app(slot.upstream_tls, chunk);
    if wn > 0 {
        slot.upstream_wrote_any = true;
        slot.upstream_tls_wire_pending = true;
        let _ = flush_stream_upstream_tls_tx(w, slot);
        return wn, true;
    }
    let ok = st == tls::TlsBackendStatus.Ok ||
        st == tls::TlsBackendStatus.WantWrite ||
        st == tls::TlsBackendStatus.WantRead;
    if !ok {
        slot.upstream_write_closed = true;
    }
    return 0, ok;
}

// Streams fixed-length H1 request body bytes directly from `client_rx` to the upstream socket
// or TLS endpoint, bypassing `StreamRelayState.c2u` and `upstream_tx` copies on 1 MiB uploads.
// Returns `1` (ok), `0` (not applicable), or `-1` (413 body too large).
fn try_direct_fixed_client_body(
    w:     dataplane::WorkerRuntime&,
    slot:  dataplane::ConnSlot&,
    moved: bool&,
) -> i32 {
    guard slot.req_mode == proxy::StreamBodyMode.FixedLength && !slot.req_done else { return 0; }
    let ri = slot.relay_buf_idx as i64;
    if ri >= 0 && ri < w.relay_bufs.len {
        if proxy::relay_drain_to_upstream(w.relay_bufs[ri]).len > 0 {
            return 0;
        }
        slot.req_remaining = w.relay_bufs[ri].req_remaining;
        slot.req_done = w.relay_bufs[ri].req_done;
        guard !slot.req_done else { return 1; }
    }
    let bi = slot.h1_buf_idx as i64;
    guard bi >= 0 && bi < w.h1_bufs.len else { return 1; }
    let h1 .= w.h1_bufs[bi];
    guard h1.client_rx.len > 0 && slot.req_remaining > 0 else { return 1; }
    let take = min(h1.client_rx.len, slot.req_remaining);
    guard take > 0 && take <= h1.client_rx.len else { return 1; }
    let next_total = core::add_sat_i64(slot.req_body_bytes_relayed, take);
    if slot.max_body_bytes > 0 && next_total > slot.max_body_bytes {
        return -1;
    }
    var sent: i64 = 0;
    if !slot.has_upstream_tls && h1.upstream_tx.len == 0 &&
        slot.upstream_fd >= 0 && !slot.upstream_write_closed {
        let n = net::tcp_send(slot.upstream_fd, h1.client_rx[..take]);
        if n > 0 {
            sent = n;
            slot.upstream_wrote_any = true;
        } else if n == -2 {
            let copy_n = min(take, h1.upstream_tx.cap);
            if copy_n > 0 && copy_n <= h1.client_rx.len &&
                h1.upstream_tx.try_append(h1.client_rx[..copy_n]) {
                sent = copy_n;
            }
        } else {
            slot.upstream_write_closed = true;
            return 1;
        }
    } else if slot.has_upstream_tls && h1.upstream_tx.len == 0 &&
        slot.upstream_fd >= 0 && !slot.upstream_write_closed {
        let wn, ok_tls = try_direct_fixed_tls_body(w, slot, h1.client_rx[..take]);
        guard ok_tls else { return 1; }
        sent = wn;
        if sent == 0 {
            let copy_n = min(take, h1.upstream_tx.cap);
            if copy_n > 0 && copy_n <= h1.client_rx.len &&
                h1.upstream_tx.try_append(h1.client_rx[..copy_n]) {
                sent = copy_n;
            }
        }
    } else if !slot.upstream_write_closed {
        let space = h1.upstream_tx.cap - h1.upstream_tx.len;
        let copy_n = min(take, space);
        if copy_n > 0 && h1.upstream_tx.try_append(h1.client_rx[..copy_n]) {
            sent = copy_n;
        }
    }
    guard sent > 0 else { return 1; }
    h1.client_rx.compact_wire_buffer(sent);
    slot.req_remaining = core::sub_sat_i64(slot.req_remaining, sent);
    slot.req_body_bytes_relayed = core::add_sat_i64(slot.req_body_bytes_relayed, sent);
    if slot.req_remaining == 0 {
        slot.req_done = true;
    }
    if ri >= 0 && ri < w.relay_bufs.len {
        w.relay_bufs[ri].req_remaining = slot.req_remaining;
        w.relay_bufs[ri].req_done = slot.req_done;
    }
    moved = true;
    return 1;
}

fn accept_fed_client_body(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) -> i32 {
    let ri = slot.relay_buf_idx as i64;
    let bi = slot.h1_buf_idx as i64;
    guard ri >= 0 && ri < w.relay_bufs.len && bi >= 0 && bi < w.h1_bufs.len else { return 1; }
    let rel .= w.relay_bufs[ri];
    let crx .= w.h1_bufs[bi].client_rx;
    guard !rel.req_done && crx.len > 0 else { return 1; };
    let acc, ok_f = proxy::relay_feed_client(rel, crx[..]);
    guard ok_f else { return 0; };
    slot.req_done = rel.req_done;
    slot.req_remaining = rel.req_remaining;
    guard acc > 0 else { return 1; };
    crx.compact_wire_buffer(acc);
    if rel.req_mode == proxy::StreamBodyMode.Chunked {
        slot.req_body_bytes_relayed = core::sub_sat_i64(
            rel.req_chunk_fsm.total_read,
            rel.req_chunk_fsm.total_overhead,
        );
    } else {
        slot.req_body_bytes_relayed = core::add_sat_i64(slot.req_body_bytes_relayed, acc);
    }
    if slot.max_body_bytes > 0 && slot.req_body_bytes_relayed > slot.max_body_bytes {
        return -1;
    }
    return 1;
}

fn relay_client_body_slice(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    moved:  bool&,
    now_ns: u64,
) -> bool {
    if slot.upstream_write_closed {
        return true;
    }
    let bi = slot.h1_buf_idx as i64;
    let utx_len = if bi >= 0 && bi < w.h1_bufs.len { w.h1_bufs[bi].upstream_tx.len } else { 0 };
    let uttx_len = tls_side_tx_len(w, slot.upstream_tls_buf_idx);
    if slot.req_done && slot.relay_buf_idx < 0 && utx_len == 0 && uttx_len == 0 {
        return true;
    }
    let direct_rc = try_direct_fixed_client_body(w, slot, moved);
    if direct_rc < 0 {
        abort_client_body_with_local_status(w, snap, dec, slot, 413, "Content Too Large", now_ns);
        return false;
    }
    if direct_rc == 0 {
        let rx_before = if bi >= 0 && bi < w.h1_bufs.len { w.h1_bufs[bi].client_rx.len } else { 0 };
        let body_rc = accept_fed_client_body(w, slot);
        let rx_after = if bi >= 0 && bi < w.h1_bufs.len { w.h1_bufs[bi].client_rx.len } else { 0 };
        if rx_after != rx_before {
            moved = true;
        }
        if body_rc == 0 {
            abort_client_body_with_local_status(w, snap, dec, slot, 400, "Bad Request", now_ns);
            return false;
        }
        if body_rc < 0 {
            abort_client_body_with_local_status(w, snap, dec, slot, 413, "Content Too Large", now_ns);
            return false;
        }
    }
    let ri = slot.relay_buf_idx as i64;
    let is_req_done = if direct_rc > 0 {
        slot.req_done
    } else if ri >= 0 && ri < w.relay_bufs.len {
        w.relay_bufs[ri].req_done
    } else {
        slot.req_done
    };
    slot.req_done = is_req_done;
    let rx_cur = if bi >= 0 && bi < w.h1_bufs.len { w.h1_bufs[bi].client_rx.len } else { 0 };
    if slot.client_eof && rx_cur == 0 && !is_req_done && !slot.resp_head_parsed {
        abort_client_body_with_local_status(w, snap, dec, slot, 400, "Bad Request", now_ns);
        return false;
    }
    let c2u_before = if ri >= 0 && ri < w.relay_bufs.len {
        proxy::relay_drain_to_upstream(w.relay_bufs[ri]).len
    } else {
        0
    };
    guard drain_relay_to_upstream_tx(w, slot) else { return false; };
    let utx_before = if bi >= 0 && bi < w.h1_bufs.len { w.h1_bufs[bi].upstream_tx.len } else { 0 };
    let uttx_before = tls_side_tx_len(w, slot.upstream_tls_buf_idx);
    if !flush_upstream_tx(w, slot) {
        // Origin may have replied early and closed its socket; allow response RX to finish.
        slot.upstream_write_closed = true;
        return true;
    }
    let utx_after = if bi >= 0 && bi < w.h1_bufs.len { w.h1_bufs[bi].upstream_tx.len } else { 0 };
    let utx_changed = utx_after != utx_before ||
        tls_side_tx_len(w, slot.upstream_tls_buf_idx) != uttx_before;
    guard drain_relay_to_upstream_tx(w, slot) else { return false; };
    let c2u_after = if ri >= 0 && ri < w.relay_bufs.len {
        proxy::relay_drain_to_upstream(w.relay_bufs[ri]).len
    } else {
        0
    };
    if utx_changed || c2u_after != c2u_before {
        moved = true;
    }
    return true;
}

fn finish_relay_upstream_accounting(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   dataplane::ConnSlot&,
    up_end: dataplane::UpstreamEndMode,
    now_ns: u64,
) {
    let p_idx = slot.pool_idx;
    let t_idx = slot.target_idx;
    let orphaned = slot.indices_orphaned;
    let resp_status = slot.last_resp_status;
    let req_start = slot.req_start_ns;
    close_slot_upstream(w, snap, slot, up_end, now_ns);
    if !slot.access_logged {
        let pi = p_idx as i64;
        let ti = t_idx as i64;
        if !orphaned && pi >= 0 && pi < snap.pools.len &&
            ti >= 0 && ti < snap.pools[pi].cluster.targets.len {
            proxy::record_upstream_success(snap.pools[pi].cluster, t_idx);
            let is_5xx = resp_status >= 500 && resp_status <= 599;
            if is_5xx || (resp_status >= 100 && resp_status < 500) {
                record_pool_target_outlier_result(w, snap, p_idx, t_idx, is_5xx, now_ns);
            }
            let live_after = dataplane::worker_live_target_conns(w, p_idx, t_idx);
            emit_slot_telemetry(
                w, p_idx, t_idx, req_start, resp_status,
                dataplane::TelemetryOutcomeFlag.Normal, live_after, now_ns,
            );
        }
        emit_h1_slot_access_log(w, snap, slot, resp_status, "", now_ns);
    }
}

fn complete_relay_exchange(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) {
    let bi = slot.h1_buf_idx as i64;
    let urx_empty = bi < 0 || bi >= w.h1_bufs.len || w.h1_bufs[bi].upstream_rx.len == 0;
    let utx_empty = bi < 0 || bi >= w.h1_bufs.len || w.h1_bufs[bi].upstream_tx.len == 0;
    let ri = slot.relay_buf_idx as i64;
    let rel_empty = ri < 0 || ri >= w.relay_bufs.len || (
        proxy::relay_drain_to_upstream(w.relay_bufs[ri]).len == 0 &&
        proxy::relay_drain_to_client(w.relay_bufs[ri]).len == 0
    );
    let up_tls_clean = tls_side_rx_len(w, slot.upstream_tls_buf_idx) == 0 &&
        tls_side_tx_len(w, slot.upstream_tls_buf_idx) == 0 &&
        !slot.upstream_tls_more_in &&
        !slot.upstream_tls_wire_pending;
    let can_pool_up = slot.upstream_keep_alive &&
        !slot.indices_orphaned &&
        slot.req_done &&
        slot.resp_done &&
        !slot.upstream_eof &&
        !slot.upstream_err &&
        !slot.upstream_hup &&
        !slot.upstream_write_closed &&
        urx_empty &&
        utx_empty &&
        up_tls_clean &&
        rel_empty;
    let up_end = if can_pool_up {
        dataplane::UpstreamEndMode.ReleaseToPool
    } else {
        dataplane::UpstreamEndMode.CloseSocket
    };
    finish_relay_upstream_accounting(w, snap, slot, up_end, now_ns);
    if slot.client_keep_alive && slot.req_done && !slot.client_eof && !slot.client_err {
        let idle_ms = resolve_pool_timeout_ms(snap, slot, dataplane::PoolTimeoutKind.Idle);
        reset_slot_request_state(w, slot);
        release_idle_conn_h1_buf_if_empty(w, slot);
        slot.stage = dataplane::ConnStage.KeepAliveIdle;
        slot.deadline_ns = calc_deadline_ns(now_ns, idle_ms);
    } else {
        if !slot.req_done {
            slot.client_linger_closing = true;
        }
        enter_closing_stage(slot, now_ns);
    }
}

fn feed_relay_upstream_resp(
    w:     dataplane::WorkerRuntime&,
    slot:  dataplane::ConnSlot&,
    moved: bool&,
) -> bool {
    if slot.relay_buf_idx < 0 {
        let ridx, ok_r = alloc_relay_buf(w);
        let ri_new = ridx as i64;
        guard ok_r && ri_new >= 0 && ri_new < w.relay_bufs.len else { return false; }
        slot.relay_buf_idx = ridx;
        let rnew .= w.relay_bufs[ri_new];
        init_relay_buf_in_place(
            rnew, slot.req_mode, slot.req_remaining, slot.resp_mode, slot.resp_remaining,
        );
        rnew.req_done = slot.req_done;
        rnew.resp_done = slot.resp_done;
    }
    let ri = slot.relay_buf_idx as i64;
    let bi = slot.h1_buf_idx as i64;
    guard ri >= 0 && ri < w.relay_bufs.len && bi >= 0 && bi < w.h1_bufs.len else { return false; }
    let rel .= w.relay_bufs[ri];
    let urx .= w.h1_bufs[bi].upstream_rx;
    if !rel.resp_done && urx.len > 0 {
        let acc, ok_u = proxy::relay_feed_upstream(rel, urx[..]);
        guard ok_u else { return false; };
        if acc > 0 {
            urx.compact_wire_buffer(acc);
            moved = true;
        }
    }
    if slot.upstream_eof && urx.len == 0 && !rel.resp_done {
        guard rel.resp_mode == proxy::StreamBodyMode.UntilEof else { return false; };
        rel.resp_done = true;
        moved = true;
    }
    slot.resp_done = rel.resp_done;
    return true;
}

fn try_direct_fixed_resp_copy(
    w:     dataplane::WorkerRuntime&,
    slot:  dataplane::ConnSlot&,
    moved: bool&,
) -> bool {
    guard slot.resp_mode == proxy::StreamBodyMode.FixedLength &&
        slot.relay_buf_idx < 0 else {
        return false;
    }
    let bi = slot.h1_buf_idx as i64;
    guard bi >= 0 && bi < w.h1_bufs.len else { return true; }
    let urx .= w.h1_bufs[bi].upstream_rx;
    let ctx .= w.h1_bufs[bi].client_tx;
    if !slot.resp_done && urx.len > 0 {
        let space = ctx.cap - ctx.len;
        let take = min(min(urx.len, slot.resp_remaining), space);
        if take > 0 && take <= urx.len {
            if !ctx.try_append(urx[..take]) { return false; }
            urx.compact_wire_buffer(take);
            slot.resp_remaining = core::sub_sat_i64(slot.resp_remaining, take);
            slot.bytes_sent = core::add_sat_u64(slot.bytes_sent, take as u64);
            if slot.resp_remaining == 0 {
                slot.resp_done = true;
            }
            moved = true;
        }
    }
    return true;
}

fn pump_relay_upstream_to_client(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    moved:  bool&,
    now_ns: u64,
) -> bool {
    let bi = slot.h1_buf_idx as i64;
    if try_direct_fixed_resp_copy(w, slot, moved) {
        let urx_len = if bi >= 0 && bi < w.h1_bufs.len { w.h1_bufs[bi].upstream_rx.len } else { 0 };
        if slot.upstream_eof && urx_len == 0 && !slot.resp_done {
            fail_exchange_with_502(w, snap, dec, slot, now_ns);
            return false;
        }
        let ctx_before = if bi >= 0 && bi < w.h1_bufs.len { w.h1_bufs[bi].client_tx.len } else { 0 };
        let cttx_before = tls_side_tx_len(w, slot.client_tls_buf_idx);
        if !flush_client_tx(w, slot) {
            fail_exchange_client_write(w, snap, slot, now_ns);
            return false;
        }
        let ctx_after = if bi >= 0 && bi < w.h1_bufs.len { w.h1_bufs[bi].client_tx.len } else { 0 };
        if ctx_after != ctx_before || tls_side_tx_len(w, slot.client_tls_buf_idx) != cttx_before {
            moved = true;
        }
        if !slot.resp_done && bi >= 0 && bi < w.h1_bufs.len &&
            w.h1_bufs[bi].upstream_rx.len > 0 && w.h1_bufs[bi].client_tx.len < w.h1_bufs[bi].client_tx.cap {
            let _ = try_direct_fixed_resp_copy(w, slot, moved);
            if !flush_client_tx(w, slot) {
                fail_exchange_client_write(w, snap, slot, now_ns);
                return false;
            }
        }
        return true;
    }
    if !feed_relay_upstream_resp(w, slot, moved) {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }
    let ri = slot.relay_buf_idx as i64;
    let u2c_before = if ri >= 0 && ri < w.relay_bufs.len {
        proxy::relay_drain_to_client(w.relay_bufs[ri]).len
    } else {
        0
    };
    let ok_dr = drain_relay_to_client_tx(w, slot);
    let ctx_before = if bi >= 0 && bi < w.h1_bufs.len { w.h1_bufs[bi].client_tx.len } else { 0 };
    let cttx_before = tls_side_tx_len(w, slot.client_tls_buf_idx);
    let ok_fl = ok_dr && flush_client_tx(w, slot);
    let ctx_after = if bi >= 0 && bi < w.h1_bufs.len { w.h1_bufs[bi].client_tx.len } else { 0 };
    let ctx_changed = ctx_after != ctx_before ||
        tls_side_tx_len(w, slot.client_tls_buf_idx) != cttx_before;
    if !ok_fl || !drain_relay_to_client_tx(w, slot) {
        fail_exchange_client_write(w, snap, slot, now_ns);
        return false;
    }
    let u2c_after = if ri >= 0 && ri < w.relay_bufs.len {
        proxy::relay_drain_to_client(w.relay_bufs[ri]).len
    } else {
        0
    };
    if ctx_changed || u2c_after != u2c_before {
        moved = true;
    }
    return true;
}

fn relay_body_upstream_stalled(
    w:    const dataplane::WorkerRuntime&,
    slot: const dataplane::ConnSlot&,
) -> bool {
    let bi = slot.h1_buf_idx as i64;
    guard bi >= 0 && bi < w.h1_bufs.len else { return false; }
    let h1 .= w.h1_bufs[bi];
    if h1.upstream_tx.len >= h1.upstream_tx.cap { return true; }
    if slot.has_upstream_tls && (
        tls_side_tx_len(w, slot.upstream_tls_buf_idx) > 0 || slot.upstream_tls_wire_pending
    ) {
        return true;
    }
    return slot_client_rx_full(w, slot);
}

fn advance_relay_body_clock_on_stall(
    w:      const dataplane::WorkerRuntime&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) -> bool {
    let stalled = relay_body_upstream_stalled(w, slot);
    let last = slot.req_body_last_tick_ns;
    if last > 0 && now_ns > last && stalled {
        let delta = now_ns - last;
        // Pause the rate window while the upstream is backpressured; absolute body timeout
        // still runs so a dead origin yields 504.
        slot.req_body_window_start_ns = core::add_sat_u64(
            slot.req_body_window_start_ns, delta,
        );
    }
    slot.req_body_last_tick_ns = now_ns;
    return stalled;
}

inline fn calc_relay_activity_deadline(
    snap:   const state::RuntimeSnapshot&,
    slot:   const dataplane::ConnSlot&,
    now_ns: u64,
) -> u64 {
    let r_ms = resolve_pool_timeout_ms(snap, slot, dataplane::PoolTimeoutKind.Read);
    let w_ms = resolve_pool_timeout_ms(snap, slot, dataplane::PoolTimeoutKind.Write);
    var base_dl = slot.req_body_base_deadline_ns;
    if base_dl == 0 {
        base_dl = calc_deadline_ns(now_ns, max(r_ms, w_ms));
    }
    if slot.req_body_draining {
        return min(base_dl, calc_deadline_ns(now_ns, dataplane::CONN_DEFAULT_CLOSE_MS));
    }
    if !slot.req_done && !slot.is_ws_upgrade && !slot.is_tcp_stream {
        return clamp_req_body_deadline_ns(
            snap, base_dl, slot.req_body_start_ns, slot.req_body_window_start_ns,
        );
    }
    return base_dl;
}

// Attempts single-shot gzip/zstd compression for a complete buffered HTTP/1.1 Content-Length response.
// Returns `1` (compressed & queued), `0` (pass through uncompressed), or `2` (wait for full body).
fn try_compress_h1_upstream_resp(
    w:     dataplane::WorkerRuntime&,
    snap:  state::RuntimeSnapshot&,
    slot:  dataplane::ConnSlot&,
    moved: bool&,
) -> i32 {
    guard snap.runtime.compression.enabled && !slot.is_ws_upgrade else { return 0; }
    let bi = slot.h1_buf_idx as i64;
    guard bi >= 0 && bi < w.h1_bufs.len else { return 0; }
    let h1 .= w.h1_bufs[bi];
    let ae = http::get_header(h1.req_head.headers, "accept-encoding");
    let enc = negotiate_response_encoding(snap.runtime.compression, ae);
    guard enc != dataplane::ResponseEncoding.Identity else { return 0; }
    guard h1.upstream_rx.len > 0 else { return 0; }
    let n = parse_upstream_head_for_worker(
        h1.upstream_rx[..], h1.req_head.method[..], w.tmp_hdrs_scratch,
        w.empty_hints_scratch, w.up_head_scratch,
    );
    guard n == 1 && !w.up_head_scratch.is_upgrade_101 &&
        !proxy::is_interim_1xx_status(w.up_head_scratch.status_code) &&
        !w.up_head_scratch.is_chunked &&
        w.up_head_scratch.content_length > 0 else {
        return 0;
    }
    let body_off = w.up_head_scratch.body_offset;
    let cl = w.up_head_scratch.content_length;
    let total_needed = core::add_sat_i64(body_off, cl);
    guard body_off >= 0 && cl > 0 && total_needed >= body_off &&
        total_needed <= h1.upstream_rx.cap else {
        return 0;
    }
    if h1.upstream_rx.len < total_needed {
        return if slot.upstream_eof { 0 } else { 2 };
    }
    guard total_needed <= h1.upstream_rx.len else { return 0; }
    var empty_arena = http::OverflowArena { .. };
    defer http::reset_overflow_arena(empty_arena);
    guard is_response_compressible_spill(
        snap.runtime.compression, h1.req_head.method[..], w.up_head_scratch.status_code,
        w.up_head_scratch.headers, empty_arena, cl,
    ) else {
        return 0;
    }
    var comp_buf: u8[>..] = [];
    defer comp_buf.clear();
    guard compress_response_body(
        enc, snap.runtime.compression.level, h1.upstream_rx[body_off..total_needed], comp_buf,
    ) && comp_buf.len < cl else {
        return 0;
    }
    guard apply_compressed_response_headers_spill(
        enc, comp_buf.len, w.up_head_scratch.headers, empty_arena,
    ) && empty_arena.spill_entries.len == 0 && empty_arena.spill_raw.len == 0 else {
        return 0;
    }
    w.up_head_scratch.content_length = comp_buf.len;
    slot.upstream_keep_alive = w.up_head_scratch.keep_alive && !slot.indices_orphaned;
    var altsvc: u8[..64] = [];
    resolve_slot_altsvc_val(snap, slot, altsvc);
    let tx_before = h1.client_tx.len;
    guard serialize_proxy_response_head(
        w.up_head_scratch, h1.req_head, resolve_via_name(snap), slot.client_keep_alive,
        h1.client_tx, altsvc[..],
    ) && h1.client_tx.try_append(comp_buf[..]) else {
        h1.client_tx.resize(tx_before);
        return 0;
    }
    h1.upstream_rx.compact_wire_buffer(total_needed);
    let queued = core::sub_sat_i64(h1.client_tx.len, tx_before);
    slot.bytes_sent = core::add_sat_u64(slot.bytes_sent, queued as u64);
    slot.last_resp_status = w.up_head_scratch.status_code;
    slot.resp_head_parsed = true;
    slot.resp_head_sent = true;
    slot.resp_mode = proxy::StreamBodyMode.FixedLength;
    slot.resp_remaining = 0;
    slot.resp_done = true;
    let ri = slot.relay_buf_idx as i64;
    if ri >= 0 && ri < w.relay_bufs.len {
        w.relay_bufs[ri].resp_mode = proxy::StreamBodyMode.FixedLength;
        w.relay_bufs[ri].resp_remaining = 0;
        w.relay_bufs[ri].resp_done = true;
    }
    moved = true;
    return 1;
}

fn pump_relay_client_rx_side(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   dataplane::ConnSlot&,
    moved:  bool&,
    now_ns: u64,
) -> bool {
    let pre_total_rx = slot_client_rx_len(w, slot);
    let pre_ctrx = tls_side_rx_len(w, slot.client_tls_buf_idx);
    if !pump_client_rx(w, slot) {
        let sc = if slot.resp_head_sent { slot.last_resp_status } else { 0 };
        emit_h1_slot_access_log(w, snap, slot, sc, "client_read_err", now_ns);
        close_slot_upstream(w, snap, slot, dataplane::UpstreamEndMode.AbortFailure, now_ns);
        enter_closing_stage(slot, now_ns);
        return false;
    }
    let post_total_rx = slot_client_rx_len(w, slot);
    if post_total_rx > pre_total_rx && slot.stage == dataplane::ConnStage.RelayBody &&
        !slot.req_done && !slot.req_body_draining {
        slot.req_body_window_bytes = core::add_sat_i64(
            slot.req_body_window_bytes, post_total_rx - pre_total_rx,
        );
    }
    if post_total_rx != pre_total_rx ||
        tls_side_rx_len(w, slot.client_tls_buf_idx) != pre_ctrx {
        moved = true;
    }
    return true;
}

fn pump_relay_upstream_rx_side(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    moved:  bool&,
    now_ns: u64,
) -> bool {
    let pre_urx = slot_upstream_rx_len(w, slot);
    let pre_utrx = tls_side_rx_len(w, slot.upstream_tls_buf_idx);
    if !pump_upstream_rx(w, slot) {
        if slot.resp_head_parsed && slot.resp_done {
            close_slot_upstream(w, snap, slot, dataplane::UpstreamEndMode.CloseSocket, now_ns);
            return true;
        }
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }
    if slot_upstream_rx_len(w, slot) != pre_urx ||
        tls_side_rx_len(w, slot.upstream_tls_buf_idx) != pre_utrx {
        moved = true;
    }
    return true;
}

fn pump_relay_rx_sides(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    moved:  bool&,
    now_ns: u64,
) -> bool {
    if !slot.req_done || slot.client_readable {
        guard pump_relay_client_rx_side(w, snap, slot, moved, now_ns) else { return false; };
    }
    guard !slot.req_body_draining else { return true; }
    return pump_relay_upstream_rx_side(w, snap, dec, slot, moved, now_ns);
}

fn pump_relay_upstream_head_phase(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    moved:  bool&,
    now_ns: u64,
) -> bool {
    if slot.resp_head_parsed {
        return true;
    }
    let comp_rc = try_compress_h1_upstream_resp(w, snap, slot, moved);
    if comp_rc != 0 {
        return true;
    }
    let bi = slot.h1_buf_idx as i64;
    let pre_1xx = slot.interim_1xx_count;
    let mid_urx = if bi >= 0 && bi < w.h1_bufs.len { w.h1_bufs[bi].upstream_rx.len } else { 0 };
    let mid_ctx = if bi >= 0 && bi < w.h1_bufs.len { w.h1_bufs[bi].client_tx.len } else { 0 };
    guard process_upstream_response_head(w, snap, dec, slot, now_ns) else { return false; };
    if slot.stage == dataplane::ConnStage.WsTunnel {
        return false;
    }
    let post_bi = slot.h1_buf_idx as i64;
    let post_urx = if post_bi >= 0 && post_bi < w.h1_bufs.len { w.h1_bufs[post_bi].upstream_rx.len } else { 0 };
    let post_ctx = if post_bi >= 0 && post_bi < w.h1_bufs.len { w.h1_bufs[post_bi].client_tx.len } else { 0 };
    if slot.resp_head_parsed || slot.interim_1xx_count != pre_1xx ||
        post_urx != mid_urx || post_ctx != mid_ctx {
        moved = true;
    }
    return true;
}

fn discard_buffered_client_body_once(
    w:     dataplane::WorkerRuntime&,
    slot:  dataplane::ConnSlot&,
    moved: bool&,
) -> bool {
    let bi = slot.h1_buf_idx as i64;
    guard bi >= 0 && bi < w.h1_bufs.len else { return true; }
    let crx .= w.h1_bufs[bi].client_rx;
    guard crx.len > 0 && !slot.req_done else { return true; }
    if slot.req_mode == proxy::StreamBodyMode.FixedLength {
        let take = min(crx.len, slot.req_remaining);
        if take > 0 && take <= crx.len {
            crx.compact_wire_buffer(take);
            slot.req_remaining = core::sub_sat_i64(slot.req_remaining, take);
            slot.req_body_drained = core::add_sat_i64(slot.req_body_drained, take);
            if slot.req_remaining == 0 {
                slot.req_done = true;
            }
            moved = true;
        }
        return true;
    }
    let ri = slot.relay_buf_idx as i64;
    guard ri >= 0 && ri < w.relay_bufs.len else { return false; }
    let rel .= w.relay_bufs[ri];
    while crx.len > 0 && !slot.req_done {
        let st, cons, _ = http_internal::chunk_fsm_feed(rel.req_chunk_fsm, crx[..]);
        guard st != http_internal::ChunkFsmStatus.Error else { return false; }
        if cons > 0 {
            crx.compact_wire_buffer(cons);
            slot.req_body_drained = core::add_sat_i64(slot.req_body_drained, cons);
            moved = true;
        }
        if st == http_internal::ChunkFsmStatus.Complete {
            slot.req_done = true;
            rel.req_done = true;
            break;
        }
        if cons == 0 { break; }
    }
    return true;
}

// Drains and discards remaining client POST body after an early origin response so keep-alive
// survives up to `early_response_drain_bytes`, or falls back to orderly shutdown without RST.
fn step_early_resp_client_body_drain(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) {
    let drain_limit = if snap.runtime.early_response_drain_bytes > 0 {
        snap.runtime.early_response_drain_bytes
    } else {
        1048576
    };
    var moved = false;
    for _ in 8 {
        var step_moved = false;
        if !discard_buffered_client_body_once(w, slot, step_moved) {
            slot.client_linger_closing = true;
            enter_closing_stage(slot, now_ns);
            return;
        }
        if step_moved { moved = true; }
        if slot.req_done {
            complete_relay_exchange(w, snap, slot, now_ns);
            return;
        }
        if slot.req_body_drained > drain_limit || slot.client_eof {
            slot.client_linger_closing = true;
            enter_closing_stage(slot, now_ns);
            return;
        }
        let bi = slot.h1_buf_idx as i64;
        let pre_len = if bi >= 0 && bi < w.h1_bufs.len { w.h1_bufs[bi].client_rx.len } else { 0 };
        if !pump_client_rx(w, slot) {
            enter_closing_stage(slot, now_ns);
            return;
        }
        let post_len = if bi >= 0 && bi < w.h1_bufs.len { w.h1_bufs[bi].client_rx.len } else { 0 };
        if post_len == pre_len && !slot.client_eof {
            break;
        }
        moved = true;
    }
    // Defense(slow-drain): do not refresh deadline on trickled bytes after early origin response.
}

fn begin_or_complete_relay_done(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) {
    if slot.req_done {
        complete_relay_exchange(w, snap, slot, now_ns);
        return;
    }
    finish_relay_upstream_accounting(w, snap, slot, dataplane::UpstreamEndMode.CloseSocket, now_ns);
    let drain_limit = if snap.runtime.early_response_drain_bytes > 0 {
        snap.runtime.early_response_drain_bytes
    } else {
        1048576
    };
    let within_limit = slot.req_mode != proxy::StreamBodyMode.FixedLength ||
        slot.req_remaining <= drain_limit;
    if slot.client_keep_alive && within_limit && !slot.client_eof && !slot.client_err {
        slot.req_body_draining = true;
        slot.req_body_drained = 0;
        slot.deadline_ns = calc_deadline_ns(now_ns, dataplane::CONN_DEFAULT_CLOSE_MS);
        step_early_resp_client_body_drain(w, snap, slot, now_ns);
        return;
    }
    slot.client_linger_closing = true;
    enter_closing_stage(slot, now_ns);
}

fn init_relay_body_rate_state(
    w:      dataplane::WorkerRuntime&,
    snap:   const state::RuntimeSnapshot&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) {
    slot.req_body_start_ns = now_ns;
    slot.req_body_window_start_ns = now_ns;
    slot.req_body_last_tick_ns = now_ns;
    let r_ms = resolve_pool_timeout_ms(snap, slot, dataplane::PoolTimeoutKind.Read);
    let w_ms = resolve_pool_timeout_ms(snap, slot, dataplane::PoolTimeoutKind.Write);
    slot.req_body_base_deadline_ns = calc_deadline_ns(now_ns, max(r_ms, w_ms));
    let initial_rx = slot_client_rx_len(w, slot);
    slot.req_body_window_bytes = if slot.req_mode == proxy::StreamBodyMode.FixedLength {
        min(initial_rx, max(slot.req_remaining, 0))
    } else if slot.req_mode == proxy::StreamBodyMode.Chunked {
        initial_rx
    } else {
        0
    };
    slot.deadline_ns = calc_relay_activity_deadline(snap, slot, now_ns);
}

fn relay_response_completed(
    w:    dataplane::WorkerRuntime&,
    slot: dataplane::ConnSlot&,
) -> bool {
    let ri = slot.relay_buf_idx as i64;
    var u_drain_rem: i64 = 0;
    var is_resp_done = slot.resp_done;
    if ri >= 0 && ri < w.relay_bufs.len {
        let rel .= w.relay_bufs[ri];
        u_drain_rem = proxy::relay_drain_to_client(rel).len;
        is_resp_done = rel.resp_done;
    }
    slot.resp_done = is_resp_done;
    return slot.resp_head_parsed && is_resp_done && u_drain_rem == 0 &&
        !slot_has_client_tx_pending(w, slot);
}

// Runs one relay pass; returns 1 to continue, 0 on no progress/exhausted, -1 when slot is done.
fn relay_body_pass_step(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    pass:   i64,
    moved:  bool&,
    now_ns: u64,
) -> i32 {
    var pass_moved = false;
    guard pump_relay_rx_sides(w, snap, dec, slot, pass_moved, now_ns) else { return -1; };
    guard relay_client_body_slice(w, snap, dec, slot, pass_moved, now_ns) else { return -1; };
    guard pump_relay_upstream_head_phase(w, snap, dec, slot, pass_moved, now_ns) else {
        return -1;
    };
    if slot.resp_head_parsed {
        guard pump_relay_upstream_to_client(w, snap, dec, slot, pass_moved, now_ns) else {
            return -1;
        };
    }
    if pass_moved { moved = true; }
    if relay_response_completed(w, slot) {
        begin_or_complete_relay_done(w, snap, slot, now_ns);
        return -1;
    }
    if !pass_moved || (pass > 0 && slot.resp_head_parsed && slot.resp_done) {
        return 0;
    }
    return 1;
}

fn step_stage_relay_body(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) {
    if slot.req_body_draining {
        step_early_resp_client_body_drain(w, snap, slot, now_ns);
        return;
    }
    if !slot.req_done && slot.req_body_start_ns == 0 {
        init_relay_body_rate_state(w, snap, slot, now_ns);
    }
    if !slot.req_done {
        let _ = advance_relay_body_clock_on_stall(w, slot, now_ns);
        let brc = eval_req_body_budget(
            snap, slot.req_body_start_ns, slot.req_body_window_start_ns,
            slot.req_body_window_bytes, now_ns,
        );
        if brc < 0 {
            abort_client_body_with_local_status(w, snap, dec, slot, 408, "Request Timeout", now_ns);
            return;
        }
        if brc == 0 {
            slot.deadline_ns = calc_relay_activity_deadline(snap, slot, now_ns);
        }
    }
    var moved = false;
    for pass in 4 {
        let rc = relay_body_pass_step(w, snap, dec, slot, pass, moved, now_ns);
        if rc < 0 { return; }
        if rc == 0 { break; }
    }
    if moved {
        let r_ms = resolve_pool_timeout_ms(snap, slot, dataplane::PoolTimeoutKind.Read);
        let w_ms = resolve_pool_timeout_ms(snap, slot, dataplane::PoolTimeoutKind.Write);
        slot.req_body_base_deadline_ns = calc_deadline_ns(now_ns, max(r_ms, w_ms));
        slot.deadline_ns = calc_relay_activity_deadline(snap, slot, now_ns);
    }
}

fn feed_tunnel_side_inputs_buf<B>(
    rel:     proxy::StreamRelayState&,
    io:      B&,
    fed_any: bool&,
) -> bool {
    if io.client_rx.len > 0 {
        let acc, ok_fc = proxy::relay_feed_client(rel, io.client_rx[..]);
        guard ok_fc else { return false; };
        if acc > 0 {
            io.client_rx.compact_wire_buffer(acc);
            fed_any = true;
        }
    }
    if io.upstream_rx.len > 0 {
        let acc_u, ok_fu = proxy::relay_feed_upstream(rel, io.upstream_rx[..]);
        guard ok_fu else { return false; };
        if acc_u > 0 {
            io.upstream_rx.compact_wire_buffer(acc_u);
            fed_any = true;
        }
    }
    return true;
}

fn feed_tunnel_side_inputs(
    w:       dataplane::WorkerRuntime&,
    slot:    dataplane::ConnSlot&,
    fed_any: bool&,
) -> bool {
    let ri = slot.relay_buf_idx as i64;
    guard ri >= 0 && ri < w.relay_bufs.len else { return false; }
    let tbi = slot.tunnel_buf_idx as i64;
    if tbi >= 0 && tbi < w.tunnel_bufs.len {
        return feed_tunnel_side_inputs_buf(w.relay_bufs[ri], w.tunnel_bufs[tbi], fed_any);
    }
    let bi = slot.h1_buf_idx as i64;
    guard bi >= 0 && bi < w.h1_bufs.len else { return false; }
    return feed_tunnel_side_inputs_buf(w.relay_bufs[ri], w.h1_bufs[bi], fed_any);
}

fn close_ws_tunnel_and_sync(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   dataplane::ConnSlot&,
    mode:   dataplane::UpstreamEndMode,
    now_ns: u64,
) {
    let p_idx = slot.pool_idx;
    let t_idx = slot.target_idx;
    let orphaned = slot.indices_orphaned;
    let fallback_sc: i32 = if slot.is_tcp_stream { 200 } else { 101 };
    let ws_sc = if slot.last_resp_status > 0 { slot.last_resp_status } else { fallback_sc };
    let abort_code: const u8[:] = if slot.is_tcp_stream { "tcp_abort" } else { "ws_abort" };
    let ws_ec: const u8[:] = if mode == dataplane::UpstreamEndMode.AbortFailure {
        abort_code
    } else {
        ""
    };
    emit_h1_slot_access_log(w, snap, slot, ws_sc, ws_ec, now_ns);
    close_slot_upstream(w, snap, slot, mode, now_ns);
    if !orphaned {
        emit_slot_telemetry(
            w, p_idx, t_idx, 0, 0, dataplane::TelemetryOutcomeFlag.Normal,
            dataplane::worker_live_target_conns(w, p_idx, t_idx), now_ns,
        );
    }
    enter_closing_stage(slot, now_ns);
}

inline fn is_ws_tunnel_eof(w: const dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) -> bool {
    let ri = slot.relay_buf_idx as i64;
    let c2u_empty = ri < 0 || ri >= w.relay_bufs.len ||
        proxy::relay_drain_to_upstream(w.relay_bufs[ri]).len == 0;
    let u2c_empty = ri < 0 || ri >= w.relay_bufs.len ||
        proxy::relay_drain_to_client(w.relay_bufs[ri]).len == 0;
    let u_empty = !slot_has_upstream_tx_pending(w, slot) && c2u_empty;
    let c_empty = !slot_has_client_tx_pending(w, slot) && u2c_empty;
    if slot.is_tcp_stream {
        if slot.client_eof && u_empty && !slot.tcp_upstream_shutwr && slot.upstream_fd >= 0 {
            let _ = net::tcp_shutdown(slot.upstream_fd, net::SHUT_WR);
            slot.tcp_upstream_shutwr = true;
        }
        if slot.upstream_eof && c_empty && !slot.tcp_client_shutwr && slot.client_fd >= 0 {
            let _ = net::tcp_shutdown(slot.client_fd, net::SHUT_WR);
            slot.tcp_client_shutwr = true;
        }
        return slot.upstream_eof && c_empty && slot.client_eof && u_empty;
    }
    return (slot.upstream_eof && c_empty) || (slot.client_eof && u_empty);
}

fn step_stage_ws_tunnel(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) {
    let ri = slot.relay_buf_idx as i64;
    let tbi = slot.tunnel_buf_idx as i64;
    let bi = slot.h1_buf_idx as i64;
    let has_io = (tbi >= 0 && tbi < w.tunnel_bufs.len) ||
        (bi >= 0 && bi < w.h1_bufs.len);
    guard has_io && ri >= 0 && ri < w.relay_bufs.len else {
        close_ws_tunnel_and_sync(w, snap, slot, dataplane::UpstreamEndMode.CloseSocket, now_ns);
        return;
    }
    let rel .= w.relay_bufs[ri];
    let pre_crx = slot_client_rx_len(w, slot);
    let pre_urx = slot_upstream_rx_len(w, slot);
    let pre_c2u = proxy::relay_drain_to_upstream(rel).len;
    let pre_u2c = proxy::relay_drain_to_client(rel).len;
    let pre_utx = slot_upstream_tx_len(w, slot);
    let pre_ctx = slot_client_tx_len(w, slot);
    var fed_any = false;
    guard pump_client_rx(w, slot) &&
        pump_upstream_rx(w, slot) &&
        feed_tunnel_side_inputs(w, slot, fed_any) else {
        close_ws_tunnel_and_sync(w, snap, slot, dataplane::UpstreamEndMode.CloseSocket, now_ns);
        return;
    }

    let ok_tx = drain_relay_to_upstream_tx(w, slot) &&
        drain_relay_to_client_tx(w, slot) &&
        flush_upstream_tx(w, slot) &&
        flush_client_tx(w, slot) &&
        drain_relay_to_upstream_tx(w, slot) &&
        drain_relay_to_client_tx(w, slot);
    if !ok_tx || is_ws_tunnel_eof(w, slot) {
        close_ws_tunnel_and_sync(w, snap, slot, dataplane::UpstreamEndMode.CloseSocket, now_ns);
        return;
    }
    let moved = fed_any ||
        slot_client_rx_len(w, slot) != pre_crx ||
        slot_upstream_rx_len(w, slot) != pre_urx ||
        proxy::relay_drain_to_upstream(rel).len != pre_c2u ||
        proxy::relay_drain_to_client(rel).len != pre_u2c ||
        slot_upstream_tx_len(w, slot) != pre_utx ||
        slot_client_tx_len(w, slot) != pre_ctx;
    if moved {
        let idle_ms = resolve_pool_timeout_ms(snap, slot, dataplane::PoolTimeoutKind.Idle);
        slot.deadline_ns = calc_deadline_ns(now_ns, idle_ms);
    }
}

fn desired_upstream_poll_interest(
    w:    const dataplane::WorkerRuntime&,
    slot: const dataplane::ConnSlot&,
) -> core::PollInterest {
    if slot.upstream_fd < 0 {
        return core::PollInterest.None;
    }
    if slot.stage == dataplane::ConnStage.ConnectUpstream {
        return core::PollInterest.Write;
    }
    let want_write = slot_has_upstream_tx_pending(w, slot);
    if slot.stage == dataplane::ConnStage.SendUpstreamHead {
        return if want_write { core::PollInterest.Write } else { core::PollInterest.None };
    }
    let urx_room = slot_upstream_rx_has_room(w, slot);
    let want_read = !slot.upstream_eof &&
        urx_room &&
        (!slot.has_upstream_tls || tls_side_rx_has_room(w, slot.upstream_tls_buf_idx));
    if want_read && want_write { return core::PollInterest.ReadWrite; }
    if want_read { return core::PollInterest.Read; }
    if want_write { return core::PollInterest.Write; }
    return core::PollInterest.None;
}

fn sync_conn_poll_interests(
    w:        dataplane::WorkerRuntime&,
    conn_idx: i32,
    slot:     dataplane::ConnSlot&,
) -> bool, bool {
    let c_tag = core::shl_sat_u64(conn_idx as u64, 3) | dataplane::POLL_TAG_CLIENT;
    let u_tag = core::shl_sat_u64(conn_idx as u64, 3) | dataplane::POLL_TAG_H1_UPSTREAM;
    let ok_c = sync_one_poll_fd(
        w.epoll_fd, slot.client_fd, c_tag, dataplane::desired_client_poll_interest(w, slot),
        slot.client_registered, slot.client_interest,
    );
    let ok_u = sync_slot_upstream_poll(w, slot, u_tag, desired_upstream_poll_interest(w, slot));
    return ok_c, ok_u;
}

fn step_stage_keepalive_idle(
    w:      dataplane::WorkerRuntime&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) {
    if !pump_client_head_or_rx(w, slot) {
        enter_closing_stage(slot, now_ns);
        return;
    }
    if slot_client_rx_len(w, slot) > 0 {
        slot.stage = dataplane::ConnStage.ReadClientHead;
        slot.deadline_ns = calc_deadline_ns(now_ns, dataplane::CONN_DEFAULT_READ_MS);
    } else if slot.client_eof {
        enter_closing_stage(slot, now_ns);
    } else {
        release_idle_conn_h1_buf_if_empty(w, slot);
    }
}

fn dispatch_slot_stage(
    w:           dataplane::WorkerRuntime&,
    snap:        state::RuntimeSnapshot&,
    dec:         dataplane::CoreDecision&,
    conn_idx:    i32,
    slot:        dataplane::ConnSlot&,
    just_pumped: bool,
    now_ns:      u64,
) {
    match slot.stage {
        ReadProxyV2 => { step_stage_read_proxy_v2(w, snap, slot, now_ns); },
        SniPeek => { step_stage_sni_peek(w, snap, slot, now_ns); },
        TlsHandshake => { step_stage_tls_handshake(w, snap, slot, now_ns); },
        ReadClientHead => {
            let has_rx = slot_client_rx_len(w, slot) > 0;
            if just_pumped && has_rx {
                step_stage_read_client_head(w, snap, dec, slot, now_ns);
            } else if pump_client_head_or_rx(w, slot) {
                step_stage_read_client_head(w, snap, dec, slot, now_ns);
            } else {
                enter_closing_stage(slot, now_ns);
            }
        },
        ConnectUpstream => { step_stage_connect_upstream(w, snap, dec, conn_idx, slot, now_ns); },
        UpstreamTlsHandshake => { step_stage_upstream_tls_handshake(w, snap, dec, slot, now_ns); },
        SendUpstreamHead => { step_stage_send_upstream_head(w, snap, dec, slot, now_ns); },
        RelayBody => { step_stage_relay_body(w, snap, dec, slot, now_ns); },
        WsTunnel => { step_stage_ws_tunnel(w, snap, slot, now_ns); },
        KeepAliveIdle => { step_stage_keepalive_idle(w, slot, now_ns); },
        H2Multiplex => { return; },
        Closing => { return; },
    }
}

fn step_client_linger_close(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    conn_idx: i32,
    slot:     dataplane::ConnSlot&,
    now_ns:   u64,
) -> bool {
    if !slot.tcp_client_shutwr {
        if slot.has_client_tls {
            let _ = tls::tls_endpoint_shutdown(slot.client_tls);
            slot.client_tls_wire_pending = true;
            let _ = flush_client_tx(w, slot);
        }
        if !slot_has_client_tx_pending(w, slot) && slot.client_fd >= 0 {
            let _ = net::tcp_shutdown(slot.client_fd, net::SHUT_WR);
        }
        slot.tcp_client_shutwr = true;
        slot.deadline_ns = calc_deadline_ns(now_ns, 500);
    }
    if slot.client_fd >= 0 {
        for _ in 4 {
            let n = net::tcp_recv_nonblocking_slice(slot.client_fd, w.io_scratch[..]);
            if n == 0 || (n < 0 && n != -2) {
                close_conn_slot(w, snap, conn_idx, now_ns);
                return true;
            }
            if n == -2 { break; }
        }
    }
    if slot.deadline_ns > 0 && now_ns >= slot.deadline_ns {
        close_conn_slot(w, snap, conn_idx, now_ns);
        return true;
    }
    return false;
}

fn finish_closing_slot(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    conn_idx: i32,
    slot:     dataplane::ConnSlot&,
    now_ns:   u64,
) -> bool {
    if slot_has_client_tx_pending(w, slot) {
        return false;
    }
    if slot.reenter_keepalive && !slot.client_eof && !slot.client_err {
        reset_slot_request_state(w, slot);
        release_idle_conn_h1_buf_if_empty(w, slot);
        slot.stage = dataplane::ConnStage.KeepAliveIdle;
        slot.deadline_ns = calc_deadline_ns(now_ns, dataplane::CONN_DEFAULT_IDLE_MS);
        return false;
    }
    if slot.client_linger_closing && !slot.client_eof && !slot.client_err {
        return step_client_linger_close(w, snap, conn_idx, slot, now_ns);
    }
    close_conn_slot(w, snap, conn_idx, now_ns);
    return true;
}

fn handle_slot_upstream_socket_error(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) {
    if slot.stage == dataplane::ConnStage.ConnectUpstream ||
        slot.stage == dataplane::ConnStage.UpstreamTlsHandshake ||
        (slot.stage == dataplane::ConnStage.SendUpstreamHead && !slot.upstream_wrote_any) {
        handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
        return;
    }
    if slot.stage == dataplane::ConnStage.WsTunnel {
        close_ws_tunnel_and_sync(w, snap, slot, dataplane::UpstreamEndMode.AbortFailure, now_ns);
        return;
    }
    if slot.stage == dataplane::ConnStage.RelayBody &&
        (slot.req_body_draining || (slot.resp_head_parsed && slot.resp_done)) {
        close_slot_upstream(w, snap, slot, dataplane::UpstreamEndMode.CloseSocket, now_ns);
        return;
    }
    if slot.stage == dataplane::ConnStage.RelayBody ||
        slot.stage == dataplane::ConnStage.SendUpstreamHead {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
    }
}

inline fn is_client_hup_fatal(w: const dataplane::WorkerRuntime&, slot: const dataplane::ConnSlot&) -> bool {
    guard slot.client_hup else { return false; };
    let crx_full = slot_client_rx_full(w, slot);
    return !slot.client_readable ||
        crx_full ||
        slot.stage == dataplane::ConnStage.Closing ||
        slot.stage == dataplane::ConnStage.TlsHandshake ||
        slot.stage == dataplane::ConnStage.KeepAliveIdle ||
        slot.client_eof;
}

inline fn is_upstream_hup_fatal(w: const dataplane::WorkerRuntime&, slot: const dataplane::ConnSlot&) -> bool {
    guard slot.upstream_hup else { return false; };
    let urx_full = !slot_upstream_rx_has_room(w, slot);
    return !slot.upstream_readable ||
        urx_full ||
        slot.stage == dataplane::ConnStage.ConnectUpstream ||
        slot.stage == dataplane::ConnStage.UpstreamTlsHandshake ||
        slot.upstream_eof;
}

fn handle_slot_deadline_expired(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    dec:      dataplane::CoreDecision&,
    conn_idx: i32,
    slot:     dataplane::ConnSlot&,
    now_ns:   u64,
) -> bool {
    if slot.stage == dataplane::ConnStage.Closing {
        close_conn_slot(w, snap, conn_idx, now_ns);
        return false;
    }
    if slot.stage == dataplane::ConnStage.ConnectUpstream ||
        slot.stage == dataplane::ConnStage.UpstreamTlsHandshake {
        handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
        return true;
    }
    if slot.stage == dataplane::ConnStage.RelayBody && slot.req_body_draining {
        slot.client_linger_closing = true;
        enter_closing_stage(slot, now_ns);
        return true;
    }
    if slot.stage == dataplane::ConnStage.RelayBody && !slot.req_done &&
        !slot.is_ws_upgrade && !slot.is_tcp_stream {
        let stalled = advance_relay_body_clock_on_stall(w, slot, now_ns);
        slot.deadline_ns = calc_relay_activity_deadline(snap, slot, now_ns);
        if now_ns < slot.deadline_ns {
            return true;
        }
        if stalled {
            abort_client_body_with_local_status(
                w, snap, dec, slot, 504, "Gateway Timeout", now_ns,
            );
            return true;
        }
        let brc = eval_req_body_budget(
            snap, slot.req_body_start_ns, slot.req_body_window_start_ns,
            slot.req_body_window_bytes, now_ns,
        );
        if brc == 0 {
            slot.deadline_ns = calc_relay_activity_deadline(snap, slot, now_ns);
            return true;
        }
        abort_client_body_with_local_status(w, snap, dec, slot, 408, "Request Timeout", now_ns);
        return true;
    }
    emit_h1_abort_access_log(w, snap, slot, "timeout", now_ns);
    close_slot_upstream(w, snap, slot, dataplane::UpstreamEndMode.AbortFailure, now_ns);
    enter_closing_stage(slot, now_ns);
    return true;
}

fn check_slot_pre_step_conditions(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    dec:      dataplane::CoreDecision&,
    conn_idx: i32,
    slot:     dataplane::ConnSlot&,
    now_ns:   u64,
) -> bool {
    if slot.client_err || is_client_hup_fatal(w, slot) {
        close_conn_slot(w, snap, conn_idx, now_ns);
        return false;
    }
    if slot.upstream_err || is_upstream_hup_fatal(w, slot) {
        let has_urx = slot_upstream_rx_len(w, slot) > 0;
        let allow_drain_first = slot.stage == dataplane::ConnStage.RelayBody &&
            !slot.resp_done &&
            (slot.upstream_readable || has_urx);
        if !allow_drain_first {
            handle_slot_upstream_socket_error(w, snap, dec, slot, now_ns);
        }
    }
    guard slot.deadline_ns > 0 && now_ns >= slot.deadline_ns else { return true; };
    return handle_slot_deadline_expired(w, snap, dec, conn_idx, slot, now_ns);
}

fn clear_slot_poll_ready_flags(slot: dataplane::ConnSlot&) {
    slot.client_readable = false;
    slot.client_writable = false;
    slot.client_err = false;
    slot.client_hup = false;
    slot.upstream_readable = false;
    slot.upstream_writable = false;
    slot.upstream_err = false;
    slot.upstream_hup = false;
}

fn sync_slot_polls_or_handle_error(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    dec:      dataplane::CoreDecision&,
    conn_idx: i32,
    slot:     dataplane::ConnSlot&,
    now_ns:   u64,
) {
    let ok_c, ok_u = sync_conn_poll_interests(w, conn_idx, slot);
    if !ok_c {
        close_conn_slot(w, snap, conn_idx, now_ns);
        return;
    }
    guard !ok_u else { return; };
    handle_slot_upstream_socket_error(w, snap, dec, slot, now_ns);
    let ok_c2, _ = sync_conn_poll_interests(w, conn_idx, slot);
    if !ok_c2 {
        close_conn_slot(w, snap, conn_idx, now_ns);
    }
}

fn step_conn_slot(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    dec:      dataplane::CoreDecision&,
    conn_idx: i32,
    now_ns:   u64,
) {
    let ci = conn_idx as i64;
    guard ci >= 0 && ci < w.conns.len else { return; }
    let slot .= w.conns[ci];
    guard slot.in_use else { return; };
    guard check_slot_pre_step_conditions(w, snap, dec, conn_idx, slot, now_ns) else { return; };

    var just_pumped = false;
    for _ in 5 {
        let prev_stage = slot.stage;
        dispatch_slot_stage(w, snap, dec, conn_idx, slot, just_pumped, now_ns);
        just_pumped = prev_stage == dataplane::ConnStage.KeepAliveIdle &&
            slot.stage == dataplane::ConnStage.ReadClientHead;
        let retry_dial = slot.stage == dataplane::ConnStage.ConnectUpstream && slot.upstream_fd < 0;
        let urx_empty = slot_upstream_rx_len(w, slot) == 0;
        let crx_empty = slot_client_rx_len(w, slot) == 0;
        let just_sent_head = prev_stage == dataplane::ConnStage.SendUpstreamHead &&
            slot.stage == dataplane::ConnStage.RelayBody &&
            urx_empty && slot.req_done;
        if (slot.stage == prev_stage && !retry_dial) ||
            just_sent_head ||
            slot.stage == dataplane::ConnStage.Closing ||
            (slot.stage == dataplane::ConnStage.KeepAliveIdle && crx_empty) {
            break;
        }
    }

    if !flush_client_tx(w, slot) {
        close_conn_slot(w, snap, conn_idx, now_ns);
        return;
    }
    if slot.stage == dataplane::ConnStage.Closing && finish_closing_slot(w, snap, conn_idx, slot, now_ns) {
        return;
    }
    clear_slot_poll_ready_flags(slot);
    sync_slot_polls_or_handle_error(w, snap, dec, conn_idx, slot, now_ns);
}
