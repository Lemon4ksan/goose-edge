// SPDX-License-Identifier: Apache-2.0

// Internal HTTP/3 constants, poller helpers, slot lifecycle, target accounting, and access logs.
namespace dataplane_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import config.config;
import state.state;
import .types;
import .proxy_core;
import .runtime_types;
import .runtime_internal;
import .h2_slab_internal;
import .stream_shared_internal;
import .exchange_internal;

namespace core = wing_core;
namespace http3 = wing_http3;
namespace net = wing_net;
namespace proxy = wing_proxy;
namespace quic = wing_quic;
namespace rfc = wing_rfc;

const H3_ALPN_WIRE:                 const u8[:] = "\x02h3";
const H3_MAX_CONNS_PER_LISTENER:    i32         = 64;
const H3_IDLE_TIMEOUT_MS:           u64         = 30000;
const H3_DRAIN_GRACE_NS:            u64         = 50000000;
const H3_RX_DGRAM_BUDGET:           i32         = 32;
const H3_TX_DGRAM_BUDGET:           i32         = 64;
const H3_STREAM_MAX_TX_SLAB_BYTES:  i64         = 262144;
const H3_MAX_UPSTREAM_HEADER_BYTES: i64         = 16384;
const H3_MAX_EVENTS_PER_TICK:       i64         = 64;
const H3_CTRL_UNI_SID:              u64         = 3;
const H3_QENC_UNI_SID:              u64         = 7;
const H3_QDEC_UNI_SID:              u64         = 11;
const H3_TLS_ALERT_UNRECOGNIZED:    u64         = 112;

enum H3TxFlushState {
    Drained,
    Stalled,
    Closed,
}

// ---- Listener Registration & Poller Dispatch ----------------------------

abortfree fn h3_sync_listener_poll(w: dataplane::WorkerRuntime&, ep_slot: i32) {
    guard ep_slot >= 0 && ep_slot < w.h3_listeners.len else { return; }
    let l .= w.h3_listeners[ep_slot];
    guard l.in_use && l.udp_fd >= 0 else { return; }
    let want = if l.tx_pending && l.tx_blocked {
        core::PollInterest.ReadWrite
    } else {
        core::PollInterest.Read
    };
    let tag = ((ep_slot as u64) << 3) | dataplane::POLL_TAG_H3;
    let _ = dataplane_internal::sync_one_poll_fd(
        w.epoll_fd, l.udp_fd, tag, want, l.udp_poll_registered, l.udp_poll_interest,
    );
}

fn h3_stream_wants_upstream_read(
    w:      const dataplane::WorkerRuntime&,
    stream: const dataplane::H3StreamSlot&,
) -> bool {
    guard stream.stage == dataplane::H2StreamStage.RelayBody && !stream.upstream_eof else { return false; }
    let paused = stream.h3_send_stalled || stream.tx_slab_bytes >= H3_STREAM_MAX_TX_SLAB_BYTES;
    let tls_room = !stream.has_upstream_tls ||
        dataplane_internal::tls_side_rx_has_room(w, stream.upstream_tls_buf_idx);
    return !paused && dataplane_internal::stream_io_has_room(w, stream.upstream_rx_buf_idx) && tls_room;
}

abortfree fn h3_stream_wants_upstream_write(
    w:      const dataplane::WorkerRuntime&,
    stream: const dataplane::H3StreamSlot&,
) -> bool {
    let pend = stream.has_upstream_tls && (
        stream.upstream_tls_wire_pending ||
        dataplane_internal::tls_side_tx_len(w, stream.upstream_tls_buf_idx) > 0
    );
    let head_unsent = goose_core::sub_sat_i64(stream.up_head_bytes, stream.up_head_sent_off) > 0;
    let body_eof_pend = stream.req_end_seen && !stream.req_end_flushed &&
        stream.req_body_bytes_queued == 0;
    let ri = stream.relay_buf_idx as i64;
    let c2u_has = ri >= 0 && ri < w.relay_bufs.len &&
        proxy::incoming_slice(w.relay_bufs[ri].c2u).len > 0;
    return dataplane_internal::stream_io_len(w, stream.upstream_tx_buf_idx) > 0 || pend ||
        head_unsent || c2u_has || stream.req_body_bytes_queued > 0 || body_eof_pend;
}

fn h3_handshake_poll_interest(
    w:      const dataplane::WorkerRuntime&,
    stream: const dataplane::H3StreamSlot&,
) -> core::PollInterest {
    let want_wr = stream.has_upstream_tls && (
        stream.upstream_tls_wire_pending ||
        dataplane_internal::tls_side_tx_len(w, stream.upstream_tls_buf_idx) > 0
    );
    let want_rd = !stream.upstream_eof &&
        (!stream.has_upstream_tls || dataplane_internal::tls_side_rx_has_room(w, stream.upstream_tls_buf_idx));
    return dataplane_internal::poll_interest_from_plan(dataplane_internal::PollPlan {
        want_read:   want_rd,
        want_write:  want_wr,
        local_work:  false,
        deadline_ns: stream.deadline_ns,
    });
}

fn h3_relay_poll_interest(
    w:      const dataplane::WorkerRuntime&,
    stream: const dataplane::H3StreamSlot&,
) -> core::PollInterest {
    let want_rd = h3_stream_wants_upstream_read(w, stream);
    let want_wr = h3_stream_wants_upstream_write(w, stream);
    return dataplane_internal::poll_interest_from_plan(dataplane_internal::PollPlan {
        want_read:   want_rd,
        want_write:  want_wr,
        local_work:  false,
        deadline_ns: stream.deadline_ns,
    });
}

fn h3_desired_stream_upstream_interest(
    w:      const dataplane::WorkerRuntime&,
    stream: const dataplane::H3StreamSlot&,
) -> core::PollInterest {
    guard stream.in_use && stream.upstream_fd >= 0 else { return core::PollInterest.None; }
    return match stream.stage {
        ConnectUpstream => core::PollInterest.ReadWrite,
        UpstreamTlsHandshake => h3_handshake_poll_interest(w, stream),
        SendUpstreamHead => h3_relay_poll_interest(w, stream),
        RelayBody => h3_relay_poll_interest(w, stream),
        _ => core::PollInterest.None,
    };
}

abortfree fn h3_sync_stream_upstream_poll(w: dataplane::WorkerRuntime&, stream_idx: i32) {
    guard stream_idx >= 0 && stream_idx < w.h3_streams.len else { return; }
    let s .= w.h3_streams[stream_idx];
    let want = h3_desired_stream_upstream_interest(w, s);
    let tag = ((stream_idx as u64) << 3) | dataplane::POLL_TAG_H3_UPSTREAM_SUB | dataplane::POLL_TAG_H3;
    let _ = dataplane_internal::sync_slot_upstream_poll(w, s, tag, want);
}

abortfree fn h3_dispatch_poller_event(w: dataplane::WorkerRuntime&, ev: const core::PollReadyEvent&) {
    let sub = (ev.tag >> 2) & 1;
    let slot = (ev.tag >> 3) as i64;
    if sub == 0 {
        guard slot >= 0 && slot < w.h3_listeners.len && w.h3_listeners[slot].in_use else {
            return;
        }
        let l .= w.h3_listeners[slot];
        l.udp_poll_ready |= ev.events;
        if (ev.events & core::POLL_WRITE) != 0 && l.tx_blocked {
            l.tx_blocked = false;
        }
        l.needs_step = true;
        return;
    }
    guard slot >= 0 && slot < w.h3_streams.len && w.h3_streams[slot].in_use else { return; }
    let s .= w.h3_streams[slot];
    if (ev.events & core::POLL_READ) != 0 { s.upstream_readable = true; }
    if (ev.events & core::POLL_WRITE) != 0 { s.upstream_writable = true; }
    if (ev.events & core::POLL_ERROR) != 0 { s.upstream_err = true; }
    if (ev.events & core::POLL_HANGUP) != 0 { s.upstream_hup = true; }
}

// ---- Slot Lifecycle & Target Accounting ---------------------------------

abortfree fn reset_h3_stream_slot(w: dataplane::WorkerRuntime&, stream: dataplane::H3StreamSlot&) {
    free_h2_slab_chain(w, stream.up_head_head_slab, stream.up_head_tail_slab, stream.up_head_bytes);
    free_h2_slab_chain(w, stream.req_body_head_slab, stream.req_body_tail_slab, stream.req_body_bytes_queued);
    free_h2_slab_chain(w, stream.tx_head_slab, stream.tx_tail_slab, stream.tx_slab_bytes);
    if stream.upstream_tls_buf_idx >= 0 {
        dataplane_internal::free_tls_side_buf(w, stream.upstream_tls_buf_idx);
    }
    let rxi = stream.upstream_rx_buf_idx as i64;
    if rxi >= 0 && rxi < w.io_16k_bufs.len {
        let rbuf .= w.io_16k_bufs[rxi].data;
        core::secure_zeroize_slice(rbuf[..]);
        dataplane_internal::free_stream_io_buf(w, stream.upstream_rx_buf_idx);
    }
    let txi = stream.upstream_tx_buf_idx as i64;
    if txi >= 0 && txi < w.io_16k_bufs.len {
        let tbuf .= w.io_16k_bufs[txi].data;
        core::secure_zeroize_slice(tbuf[..]);
        dataplane_internal::free_stream_io_buf(w, stream.upstream_tx_buf_idx);
    }
    if stream.relay_buf_idx >= 0 {
        dataplane_internal::free_relay_buf(w, stream.relay_buf_idx);
    }
    stream = dataplane::H3StreamSlot { .. };
}

const H3_STREAM_MAX_PER_WORKER: i64 = 1024;
const H3_CONN_MAX_PER_WORKER:   i64 = 256;

abortfree fn alloc_h3_stream_slot(w: dataplane::WorkerRuntime&) -> i32, bool {
    if w.free_h3_streams.len > 0 {
        let last = w.free_h3_streams.len - 1;
        let idx = w.free_h3_streams[last];
        w.free_h3_streams.resize(last);
        let si = idx as i64;
        guard si >= 0 && si < w.h3_streams.len else { return -1, false; }
        w.h3_streams[si].in_use = true;
        return idx, true;
    }
    guard w.h3_streams.len < H3_STREAM_MAX_PER_WORKER else { return -1, false; }
    let idx = w.h3_streams.len as i32;
    w.h3_streams.push(dataplane::H3StreamSlot { in_use: true, .. });
    return idx, true;
}

fn find_h3_stream_slot(w: const dataplane::WorkerRuntime&, h3_conn_slot: i32, stream_id: u64) -> i32 {
    for &s, i in w.h3_streams {
        if s.in_use && s.h3_conn_slot == h3_conn_slot && s.stream_id == stream_id {
            return i as i32;
        }
    }
    return -1;
}

abortfree fn alloc_h3_conn_slot(w: dataplane::WorkerRuntime&) -> i32, bool {
    if w.free_h3_conns.len > 0 {
        let last = w.free_h3_conns.len - 1;
        let idx = w.free_h3_conns[last];
        w.free_h3_conns.resize(last);
        let ci: i64 = idx;
        guard ci >= 0 && ci < w.h3_conns.len else { return -1, false; }
        w.h3_conns[ci] = dataplane::H3ConnSlot { in_use: true, .. };
        w.h3_active_conn_count = goose_core::add_sat_i64(w.h3_active_conn_count, 1) as i32;
        return idx, true;
    }
    guard w.h3_conns.len < H3_CONN_MAX_PER_WORKER else { return -1, false; }
    let idx = w.h3_conns.len as i32;
    w.h3_conns.push(dataplane::H3ConnSlot { in_use: true, .. });
    w.h3_active_conn_count = goose_core::add_sat_i64(w.h3_active_conn_count, 1) as i32;
    return idx, true;
}

fn find_h3_conn_slot(w: const dataplane::WorkerRuntime&, ep_slot: i32, conn_id: u64) -> i32 {
    for &c, i in w.h3_conns {
        if c.in_use && c.ep_slot == ep_slot && c.conn_id == conn_id {
            return i as i32;
        }
    }
    return -1;
}

abortfree fn add_h3_target_active(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    pool_idx:   i32,
    target_idx: i32,
    delta:      i32,
) {
    let pi: i64 = pool_idx;
    let ti: i64 = target_idx;
    guard pi >= 0 && pi < dataplane::TARGET_INDEX_CAP &&
        ti >= 0 && ti < dataplane::TARGET_INDEX_CAP else {
        return;
    }
    let cur = w.target_active_conns[pi][ti];
    let next_v = max(0, (cur as i64) + delta) as i32;
    w.target_active_conns[pi][ti] = next_v;
    let live_cur = dataplane::worker_live_target_conns(w, pool_idx, target_idx);
    dataplane_internal::sync_pool_target_active_count(snap, pool_idx, target_idx, live_cur);
}

fn close_h3_stream_upstream(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    stream: dataplane::H3StreamSlot&,
    mode:   dataplane::UpstreamEndMode,
    now_ns: u64,
) {
    dataplane_internal::close_slot_upstream_core(w, snap, stream, mode, now_ns);
    let rxi = stream.upstream_rx_buf_idx as i64;
    if rxi >= 0 && rxi < w.io_16k_bufs.len {
        w.io_16k_bufs[rxi].data.clear();
    }
    let txi = stream.upstream_tx_buf_idx as i64;
    if txi >= 0 && txi < w.io_16k_bufs.len {
        w.io_16k_bufs[txi].data.clear();
    }
    stream.up_head_sent_off = 0;
}

checkfree fn emit_h3_stream_access_log(
    w:           dataplane::WorkerRuntime&,
    snap:        const state::RuntimeSnapshot&,
    stream:      dataplane::H3StreamSlot&,
    status_code: i32,
    extra_bytes: u64,
    err_code:    const u8[:],
    now_ns:      u64,
) {
    let ci: i64 = stream.h3_conn_slot;
    if ci >= 0 && ci < w.h3_conns.len && w.h3_conns[ci].in_use {
        let c .= w.h3_conns[ci];
        emit_stream_access_log_common(
            w, snap, stream, state::AccessLogProto.Http3,
            c.listener_name[..], c.peer_ip[..], status_code, extra_bytes, err_code, now_ns,
        );
        return;
    }
    emit_stream_access_log_common(
        w, snap, stream, state::AccessLogProto.Http3,
        "", "", status_code, extra_bytes, err_code, now_ns,
    );
}

checkfree fn emit_h3_head_access_log(
    w:           dataplane::WorkerRuntime&,
    snap:        const state::RuntimeSnapshot&,
    conn_slot:   i32,
    method:      const u8[:],
    raw_uri:     const u8[:],
    status_code: i32,
    route_idx:   i32,
    pool_idx:    i32,
    sent_n:      i64,
    err_code:    const u8[:],
    now_ns:      u64,
) {
    let ci:      i64 = conn_slot;
    let bytes_u: u64 = if sent_n > 0 { sent_n as u64 } else { 0 };
    let r_name = dataplane_internal::resolve_snapshot_route_name(snap, route_idx);
    let p_name = dataplane_internal::resolve_snapshot_pool_name(snap, pool_idx);
    if ci >= 0 && ci < w.h3_conns.len && w.h3_conns[ci].in_use {
        let c .= w.h3_conns[ci];
        let l_name = dataplane_internal::resolve_listener_name(
            snap, c.listener_idx, c.listener_name[..],
        );
        dataplane_internal::emit_access_log(
            w, snap, state::AccessLogProto.Http3, l_name, c.peer_ip[..],
            method, raw_uri, status_code, r_name, p_name, "", bytes_u, now_ns, now_ns, err_code,
        );
        return;
    }
    let l_name = dataplane_internal::resolve_listener_name(snap, -1, "");
    dataplane_internal::emit_access_log(
        w, snap, state::AccessLogProto.Http3, l_name, "",
        method, raw_uri, status_code, r_name, p_name, "", bytes_u, now_ns, now_ns, err_code,
    );
}

fn close_h3_stream_slot(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    stream_idx: i32,
    mode:       dataplane::UpstreamEndMode,
    now_ns:     u64,
) {
    guard stream_idx >= 0 && stream_idx < w.h3_streams.len else { return; }
    let stream .= w.h3_streams[stream_idx];
    guard stream.in_use else { return; }
    if now_ns > 0 && !stream.access_logged && stream.req_start_ns > 0 {
        let sc = if stream.resp_head_sent { stream.last_resp_status } else { 0 };
        emit_h3_stream_access_log(w, snap, stream, sc, 0, "stream_reset", now_ns);
    }
    let c_idx = stream.h3_conn_slot;
    close_h3_stream_upstream(w, snap, stream, mode, now_ns);
    if c_idx >= 0 && c_idx < w.h3_conns.len && w.h3_conns[c_idx].in_use {
        if w.h3_conns[c_idx].active_streams > 0 {
            w.h3_conns[c_idx].active_streams -= 1;
        }
        if stream.req_start_ns > 0 {
            w.h3_conns[c_idx].completed_reqs =
                goose_core::add_sat_u64(w.h3_conns[c_idx].completed_reqs, 1) as u32;
        }
    }
    reset_h3_stream_slot(w, stream);
    w.free_h3_streams.push(stream_idx);
}

fn close_all_h3_streams_for_conn(
    w:         dataplane::WorkerRuntime&,
    snap:      state::RuntimeSnapshot&,
    conn_slot: i32,
    now_ns:    u64,
) {
    for i in w.h3_streams.len {
        guard i < w.h3_streams.len else { break; }
        let s .= w.h3_streams[i];
        if s.in_use && s.h3_conn_slot == conn_slot {
            if s.ep_slot >= 0 && s.ep_slot < w.h3_listeners.len &&
               conn_slot >= 0 && conn_slot < w.h3_conns.len && w.h3_conns[conn_slot].h3_opened {
                http3::h3_edge_reset_stream(w.h3_conns[conn_slot].h3_sess, s.stream_id);
            }
            close_h3_stream_slot(w, snap, i as i32, dataplane::UpstreamEndMode.CloseSocket, now_ns);
        }
    }
}

fn close_h3_conn_and_streams(
    w:               dataplane::WorkerRuntime&,
    snap:            state::RuntimeSnapshot&,
    ep_slot:         i32,
    conn_slot:       i32,
    skip_quic_close: bool,
    app_err:         u64,
    reason:          const u8[:],
    now_ns:          u64,
) {
    let ci: i64 = conn_slot;
    let ei: i64 = ep_slot;
    guard ci >= 0 && ci < w.h3_conns.len else { return; }
    let conn .= w.h3_conns[ci];
    guard conn.in_use else { return; }
    let cid = conn.conn_id;
    close_all_h3_streams_for_conn(w, snap, conn_slot, now_ns);
    if conn.h3_opened {
        http3::h3_edge_close(conn.h3_sess);
        conn.h3_opened = false;
    }
    if !skip_quic_close && ei >= 0 && ei < w.h3_listeners.len && w.h3_listeners[ei].in_use {
        let l .= w.h3_listeners[ei];
        quic::quic_server_close_conn(l.ep, cid, app_err, reason);
        l.needs_step = true;
    }
    h3_slot_release_tracked_ip(w, conn);
    conn = dataplane::H3ConnSlot { .. };
    if w.h3_active_conn_count > 0 { w.h3_active_conn_count -= 1; }
    w.free_h3_conns.push(conn_slot);
}

fn close_h3_listener_slot(
    w:            dataplane::WorkerRuntime&,
    snap:         state::RuntimeSnapshot&,
    ep_slot:      i32,
    close_err:    u64,
    close_reason: const u8[:],
) {
    guard ep_slot >= 0 && ep_slot < w.h3_listeners.len else { return; }
    let l .= w.h3_listeners[ep_slot];
    guard l.in_use else { return; }
    for ci in w.h3_conns.len {
        guard ci < w.h3_conns.len else { break; }
        if w.h3_conns[ci].in_use && w.h3_conns[ci].ep_slot == ep_slot {
            close_h3_conn_and_streams(
                w, snap, ep_slot, ci as i32, false, close_err, close_reason, 0,
            );
        }
    }
    if l.udp_poll_registered && l.udp_fd >= 0 {
        let _ = net::epoll_del(w.epoll_fd, l.udp_fd);
    }
    l.udp_poll_registered = false;
    l.udp_poll_interest = core::PollInterest.None;
    quic::quic_server_close(l.ep);
    if l.udp_fd >= 0 {
        net::tcp_close(l.udp_fd);
    }
    core::secure_zeroize_slice(l.tx_pkt[..]);
    l = dataplane::H3ListenerSlot { .. };
}

fn h3_close_all_listeners(w: dataplane::WorkerRuntime&, empty_snap: state::RuntimeSnapshot&) {
    for ei in w.h3_listeners.len {
        guard ei < w.h3_listeners.len else { break; }
        if w.h3_listeners[ei].in_use {
            close_h3_listener_slot(w, empty_snap, ei as i32, rfc::H3_ERR_NO_ERROR, "shutdown");
        }
    }
    for si in w.h3_streams.len {
        guard si < w.h3_streams.len else { break; }
        if w.h3_streams[si].in_use {
            close_h3_stream_slot(w, empty_snap, si as i32, dataplane::UpstreamEndMode.CloseSocket, 0);
        }
        guard si < w.h3_streams.len else { break; }
        reset_h3_stream_slot(w, w.h3_streams[si]);
    }
    core::secure_zeroize_slice(w.h3_udp_rx_buf[..]);
    core::secure_zeroize_slice(w.h3_wire_scratch[..]);
    w.h3_listeners.clear();
    w.h3_conns.clear();
    w.free_h3_conns.clear();
    w.h3_streams.clear();
    w.free_h3_streams.clear();
    w.h3_wire_scratch.clear();
    w.h3_active_conn_count = 0;
}

fn h3_reconcile_listeners_on_snapshot(w: dataplane::WorkerRuntime&, snap: state::RuntimeSnapshot&) {
    for ei in w.h3_listeners.len {
        guard ei < w.h3_listeners.len else { break; }
        let l .= w.h3_listeners[ei];
        guard l.in_use else { continue; }
        let new_li = dataplane_internal::find_snapshot_listener_idx(snap, l.listener_name[..]);
        let valid = new_li >= 0 && new_li < snap.listeners.len &&
            config::listener_allows_h3(snap.listeners[new_li]);
        if !valid {
            close_h3_listener_slot(w, snap, ei as i32, rfc::H3_ERR_NO_ERROR, "listener_removed");
            continue;
        }
        l.listener_idx = new_li;
        for &c in w.h3_conns {
            if c.in_use && c.ep_slot == (ei as i32) {
                c.listener_idx = new_li;
            }
        }
    }
}

abortfree fn remap_one_h3_stream(
    w:    dataplane::WorkerRuntime&,
    snap: const state::RuntimeSnapshot&,
    hs:   dataplane::H3StreamSlot&,
) {
    let hci = hs.h3_conn_slot as i64;
    hs.listener_idx = if hci >= 0 && hci < w.h3_conns.len && w.h3_conns[hci].in_use {
        w.h3_conns[hci].listener_idx
    } else {
        -1
    };
    dataplane_internal::remap_slot_pool_target_indices(w, snap, hs, false);
}

fn h3_remap_streams_on_snapshot(w: dataplane::WorkerRuntime&, snap: const state::RuntimeSnapshot&) {
    for &hs in w.h3_streams {
        guard hs.in_use else { continue; }
        remap_one_h3_stream(w, snap, hs);
    }
}

abortfree inline fn h3_stream_has_tx_headroom(
    w: const dataplane::WorkerRuntime&,
    s: const dataplane::H3StreamSlot&,
) -> bool {
    if !dataplane_internal::stream_io_has_room(w, s.upstream_tx_buf_idx) { return false; }
    let ti = s.upstream_tls_buf_idx as i64;
    if s.has_upstream_tls && ti >= 0 && ti < w.tls_bufs.len &&
        w.tls_bufs[ti].tx.len >= w.tls_bufs[ti].tx.cap {
        return false;
    }
    return true;
}

inline fn h3_stream_tx_pressured(s: const dataplane::H3StreamSlot&) -> bool {
    return s.h3_send_stalled || s.tx_slab_bytes >= H3_STREAM_MAX_TX_SLAB_BYTES;
}
