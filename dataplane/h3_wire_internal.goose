// SPDX-License-Identifier: Apache-2.0

// Internal QUIC SNI, unidirectional stream preambles, GOAWAY, H3 framing, and local error replies.
namespace dataplane_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import wing from "github.com/Lemon4ksan/goose-wing@v0.7.0";
import state.state;
import .types;
import .runtime_types;
import .runtime_internal;
import .h2_slab_internal;
import .h2_slot_internal;
import .h2_relay_internal;
import .h3_slot_internal;

namespace core = wing_core;
namespace http = wing_http;
namespace http3 = wing_http3;
namespace proxy = wing_proxy;
namespace quic = wing_quic;
namespace server = wing_server;

// ---- QUIC SNI, Server Preambles, GOAWAY & H3 Wire Encoding ---------------

fn resolve_h3_sni_creds(
    snap:         const state::RuntimeSnapshot&,
    listener_idx: i32,
    sni:          const u8[:],
) -> server::SniCredentials, bool {
    if sni.len > 0 {
        let creds, ok = server::resolve_sni_registry(snap.sni, sni);
        if ok && creds.cert_pem.len > 0 && creds.key_pem.len > 0 {
            return creds, true;
        }
    }
    let def_creds, ok_d = state::resolve_default_listener_cert(snap, listener_idx);
    if ok_d && def_creds.cert_pem.len > 0 && def_creds.key_pem.len > 0 {
        return def_creds, true;
    }
    return server::SniCredentials { .. }, false;
}

fn flush_h3_uni_buf<B>(
    ep:        quic::QuicServerEndpoint&,
    conn_id:   u64,
    stream_id: u64,
    buf:       B&,
    off:       i32&,
) -> bool {
    let off_i: i64 = off;
    guard off_i >= 0 && off_i < buf.len else {
        buf.clear();
        off = 0;
        return true;
    }
    let wn, ok = quic::quic_server_stream_write(ep, conn_id, stream_id, buf[off_i..], false);
    guard ok else { return false; }
    off += wn as i32;
    if off >= buf.len {
        buf.clear();
        off = 0;
    }
    return true;
}

fn pump_h3_conn_uni_tx(ep: quic::QuicServerEndpoint&, conn: dataplane::H3ConnSlot&) -> bool {
    guard conn.in_use else { return false; }
    guard flush_h3_uni_buf(ep, conn.conn_id, H3_CTRL_UNI_SID, conn.ctrl_tx, conn.ctrl_tx_off) else {
        return false;
    }
    guard flush_h3_uni_buf(ep, conn.conn_id, H3_QENC_UNI_SID, conn.qenc_tx, conn.qenc_tx_off) else {
        return false;
    }
    return flush_h3_uni_buf(ep, conn.conn_id, H3_QDEC_UNI_SID, conn.qdec_tx, conn.qdec_tx_off);
}

fn compact_uni_ctrl_buf(conn: dataplane::H3ConnSlot&) {
    if conn.ctrl_tx_off > 0 && conn.ctrl_tx_off < conn.ctrl_tx.len {
        conn.ctrl_tx.compact_wire_buffer(conn.ctrl_tx_off);
        conn.ctrl_tx_off = 0;
    } else if conn.ctrl_tx_off >= conn.ctrl_tx.len {
        conn.ctrl_tx.clear();
        conn.ctrl_tx_off = 0;
    }
}

fn trigger_h3_conn_goaway(
    w:         dataplane::WorkerRuntime&,
    ep_slot:   i32,
    conn_slot: i32,
) {
    let ei = ep_slot as i64;
    let ci = conn_slot as i64;
    guard ei >= 0 && ei < w.h3_listeners.len && w.h3_listeners[ei].in_use else {
        return;
    }
    guard ci >= 0 && ci < w.h3_conns.len && w.h3_conns[ci].in_use else {
        return;
    }
    let l .= w.h3_listeners[ei];
    let conn .= w.h3_conns[ci];
    conn.draining = true;
    guard !conn.goaway_sent else { return; }
    var gw: u8[..32] = [];
    guard http3::h3_edge_encode_goaway(conn.next_goaway_id, gw) else { return; }
    compact_uni_ctrl_buf(conn);
    guard conn.ctrl_tx.try_append(gw[..]) else { return; }
    conn.goaway_sent = true;
    let _ = flush_h3_uni_buf(
        l.ep, conn.conn_id, H3_CTRL_UNI_SID, conn.ctrl_tx, conn.ctrl_tx_off,
    );
}

// Encodes HTTP/3 response HEADERS frame into `out_wire` and clears `out_wire` on failure.
//
// Example:
//   status_code = 200, hdrs = {"content-type": "text/plain"}, out_wire = []
//   returns: true, out_wire contains length-prefixed HTTP/3 HEADERS frame
fn encode_h3_resp_headers_wire(
    sess:        http3::H3EdgeSession&,
    status_code: i32,
    hdrs:        const http::HeaderMap&,
    arena:       const http::OverflowArena&,
    out_wire:    u8[>..]&,
) -> bool {
    out_wire.clear();
    var committed = false;
    defer if !committed { out_wire.clear(); };
    guard http3::h3_edge_encode_response_headers_spill(
        sess, status_code, hdrs, arena, out_wire,
    ) else {
        return false;
    }
    committed = true;
    return true;
}

fn pump_one_h3_tx_slab_chunk(
    w:      dataplane::WorkerRuntime&,
    ep:     quic::QuicServerEndpoint&,
    stream: dataplane::H3StreamSlot&,
) -> i32 {
    let chunk = h2_slab_peek(w, stream.tx_head_slab);
    guard chunk.len > 0 else { return 2; }
    let is_last = chunk.len == stream.tx_slab_bytes && stream.resp_fin_pending;
    let wn, ok = quic::quic_server_stream_write(ep, stream.conn_id, stream.stream_id, chunk, is_last);
    guard ok else { return -1; }
    if wn > 0 {
        stream.bytes_sent = goose_core::add_sat_u64(stream.bytes_sent, wn as u64);
        h2_slab_consume(w, stream.tx_head_slab, stream.tx_tail_slab, stream.tx_slab_bytes, wn);
        stream.h3_send_stalled = false;
    }
    if wn < chunk.len {
        stream.h3_send_stalled = true;
        return 0;
    }
    if is_last {
        stream.resp_fin_sent = true;
        stream.resp_fin_pending = false;
        return 2;
    }
    return 1;
}

fn pump_h3_stream_tx_to_quic(
    w:          dataplane::WorkerRuntime&,
    stream_idx: i32,
) -> H3TxFlushState {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h3_streams.len else { return H3TxFlushState.Closed; }
    let stream .= w.h3_streams[si];
    let ei: i64 = stream.ep_slot;
    guard ei >= 0 && ei < w.h3_listeners.len && w.h3_listeners[ei].in_use else {
        return H3TxFlushState.Closed;
    }
    let ep .= w.h3_listeners[ei].ep;
    while stream.tx_slab_bytes > 0 {
        let rc = pump_one_h3_tx_slab_chunk(w, ep, stream);
        if rc < 0 { return H3TxFlushState.Closed; }
        if rc == 0 { return H3TxFlushState.Stalled; }
        if rc == 2 { return H3TxFlushState.Drained; }
    }
    if stream.resp_fin_pending && !stream.resp_fin_sent {
        let _, ok_f = quic::quic_server_stream_write(ep, stream.conn_id, stream.stream_id, "", true);
        guard ok_f else { return H3TxFlushState.Closed; }
        stream.resp_fin_sent = true;
        stream.resp_fin_pending = false;
    }
    return H3TxFlushState.Drained;
}

fn queue_h3_stream_tx_bytes(
    w:          dataplane::WorkerRuntime&,
    stream_idx: i32,
    bytes:      const u8[:],
    set_fin:    bool,
) -> bool {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h3_streams.len else { return false; }
    let stream .= w.h3_streams[si];
    if bytes.len > 0 {
        guard h2_slab_append(
            w, stream.tx_head_slab, stream.tx_tail_slab, stream.tx_slab_bytes, bytes,
        ) else {
            return false;
        }
    }
    if set_fin { stream.resp_fin_pending = true; }
    let fst = pump_h3_stream_tx_to_quic(w, stream_idx);
    return fst != H3TxFlushState.Closed;
}

fn fail_send_h3_local_response(w: dataplane::WorkerRuntime&, sess: http3::H3EdgeSession&, stream_id: u64) -> i64 {
    w.h3_wire_scratch.clear();
    http3::h3_edge_reset_stream(sess, stream_id);
    return -1;
}

fn send_h3_local_response(
    w:           dataplane::WorkerRuntime&,
    snap:        const state::RuntimeSnapshot&,
    ep_slot:     i32,
    conn_slot:   i32,
    stream_id:   u64,
    status_code: i32,
    hdrs:        http::HeaderMap&,
    arena:       http::OverflowArena&,
    body:        const u8[:],
    is_head:     bool,
) -> i64 {
    let ei: i64 = ep_slot;
    let ci: i64 = conn_slot;
    guard ei >= 0 && ei < w.h3_listeners.len && w.h3_listeners[ei].in_use else {
        return -1;
    }
    guard ci >= 0 && ci < w.h3_conns.len && w.h3_conns[ci].in_use else {
        return -1;
    }
    let conn .= w.h3_conns[ci];
    guard conn.h3_opened else { return -1; }

    guard append_h2_proxy_policy_headers(snap, conn.listener_idx, status_code, hdrs, arena) else {
        return fail_send_h3_local_response(w, conn.h3_sess, stream_id);
    }
    var cl_buf: u8[..24] = [];
    let body_sz = if is_head { 0 } else { body.len };
    body_sz.format_i64_dec(cl_buf);
    guard http::set_or_replace_spill(hdrs, arena, "content-length", cl_buf[..]) else {
        return fail_send_h3_local_response(w, conn.h3_sess, stream_id);
    }

    guard encode_h3_resp_headers_wire(
        conn.h3_sess, status_code, hdrs, arena, w.h3_wire_scratch,
    ) else {
        return fail_send_h3_local_response(w, conn.h3_sess, stream_id);
    }
    if !is_head && body.len > 0 {
        guard http3::h3_edge_encode_data_frame(body, w.h3_wire_scratch) else {
            return fail_send_h3_local_response(w, conn.h3_sess, stream_id);
        }
    }
    guard ei < w.h3_listeners.len else { return -1; }
    let l .= w.h3_listeners[ei];
    let wn, ok_w = quic::quic_server_stream_write(
        l.ep, conn.conn_id, stream_id, w.h3_wire_scratch[..], true,
    );
    let sent_all = ok_w && wn == w.h3_wire_scratch.len;
    w.h3_wire_scratch.clear();
    if !sent_all {
        http3::h3_edge_reset_stream(conn.h3_sess, stream_id);
        return -1;
    }
    l.needs_step = true;
    return wn;
}

fn send_h3_local_status(
    w:           dataplane::WorkerRuntime&,
    snap:        const state::RuntimeSnapshot&,
    ep_slot:     i32,
    conn_slot:   i32,
    stream_id:   u64,
    status_code: i32,
    body:        const u8[:],
    is_head:     bool,
) -> i64 {
    http::reset_for_keep_alive(w.tmp_hdrs_scratch);
    var arena = http::OverflowArena { .. };
    defer http::reset_overflow_arena(arena);
    guard http::append_header_spill(
        w.tmp_hdrs_scratch, arena, "content-type", "text/plain; charset=utf-8",
    ) else {
        if conn_slot >= 0 && conn_slot < w.h3_conns.len && w.h3_conns[conn_slot].h3_opened {
            http3::h3_edge_reset_stream(w.h3_conns[conn_slot].h3_sess, stream_id);
        }
        return -1;
    }
    return send_h3_local_response(
        w, snap, ep_slot, conn_slot, stream_id, status_code, w.tmp_hdrs_scratch, arena, body, is_head,
    );
}

fn send_h3_local_decision(
    w:         dataplane::WorkerRuntime&,
    snap:      const state::RuntimeSnapshot&,
    ep_slot:   i32,
    conn_slot: i32,
    stream_id: u64,
    dec:       const dataplane::CoreDecision&,
    is_head:   bool,
) -> i64 {
    http::reset_for_keep_alive(w.tmp_hdrs_scratch);
    var arena = http::OverflowArena { .. };
    defer http::reset_overflow_arena(arena);
    for &ent in dec.response_headers.entries {
        let nm = http::entry_name(dec.response_headers, ent);
        let vl = http::entry_value(dec.response_headers, ent);
        guard http::append_header_spill(w.tmp_hdrs_scratch, arena, nm, vl) else {
            if conn_slot >= 0 && conn_slot < w.h3_conns.len && w.h3_conns[conn_slot].h3_opened {
                http3::h3_edge_reset_stream(w.h3_conns[conn_slot].h3_sess, stream_id);
            }
            return -1;
        }
    }
    return send_h3_local_response(
        w, snap, ep_slot, conn_slot, stream_id, dec.status_code,
        w.tmp_hdrs_scratch, arena, dec.response_body[..], is_head,
    );
}

fn finalize_h3_upstream_failure_response(
    w:           dataplane::WorkerRuntime&,
    snap:        const state::RuntimeSnapshot&,
    dec:         dataplane::CoreDecision&,
    stream:      dataplane::H3StreamSlot&,
    status_code: i32,
    phrase:      const u8[:],
    now_ns:      u64,
) {
    let ep_slot = stream.ep_slot;
    let c_idx = stream.h3_conn_slot;
    let sid = stream.stream_id;
    let resp_sent = stream.resp_head_sent;
    let is_head = stream.req_method[..] == "HEAD";
    var sent_n: i64 = 0;
    let ci = c_idx as i64;
    let ei = ep_slot as i64;
    if ci >= 0 && ci < w.h3_conns.len && w.h3_conns[ci].in_use && w.h3_conns[ci].h3_opened {
        if !resp_sent {
            if dec.response_headers.entries.len > 0 { dec.response_headers.clear(); }
            sent_n = send_h3_local_status(w, snap, ep_slot, c_idx, sid, status_code, phrase, is_head);
            if sent_n >= 0 && ei >= 0 && ei < w.h3_listeners.len {
                w.h3_listeners[ei].needs_step = true;
            }
        } else {
            http3::h3_edge_reset_stream(w.h3_conns[ci].h3_sess, sid);
        }
    }
    let log_sc = if resp_sent { stream.last_resp_status } else { status_code };
    let extra_b: u64 = if !resp_sent && sent_n > 0 { sent_n as u64 } else { 0 };
    emit_h3_stream_access_log(
        w, snap, stream, log_sc, extra_b,
        resolve_upstream_fail_err_code(resp_sent, status_code), now_ns,
    );
}

fn fail_h3_stream_upstream(
    w:           dataplane::WorkerRuntime&,
    snap:        state::RuntimeSnapshot&,
    dec:         dataplane::CoreDecision&,
    stream_idx:  i32,
    status_code: i32,
    phrase:      const u8[:],
    outcome:     dataplane::TelemetryOutcomeFlag,
    now_ns:      u64,
    out_pol:     dataplane::StreamOutlierPolicy = dataplane::StreamOutlierPolicy.RecordPassive,
) {
    let si: i64 = stream_idx;
    guard si >= 0 && si < w.h3_streams.len else { return; }
    let stream .= w.h3_streams[si];
    let p_idx = stream.pool_idx;
    let t_idx = stream.target_idx;
    let pi: i64 = p_idx;
    let ti: i64 = t_idx;
    let orphaned = stream.indices_orphaned;
    let rstart = stream.req_start_ns;
    let was_counted = stream.counted_target_active;

    close_h3_stream_upstream(w, snap, stream, dataplane::UpstreamEndMode.AbortFailure, now_ns);
    if !orphaned && pi >= 0 && pi < snap.pools.len &&
       ti >= 0 && ti < snap.pools[pi].cluster.targets.len {
        if was_counted && out_pol == dataplane::StreamOutlierPolicy.RecordPassive {
            dataplane_internal::record_upstream_passive_failure(w, snap, p_idx, t_idx, now_ns);
        }
        let live_after = dataplane::worker_live_target_conns(w, p_idx, t_idx);
        dataplane_internal::emit_slot_telemetry(w, p_idx, t_idx, rstart, status_code, outcome, live_after, now_ns);
    }
    finalize_h3_upstream_failure_response(w, snap, dec, stream, status_code, phrase, now_ns);
    close_h3_stream_slot(w, snap, stream_idx, dataplane::UpstreamEndMode.AbortFailure, now_ns);
}
