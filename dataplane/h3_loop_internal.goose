// SPDX-License-Identifier: Apache-2.0

// Internal HTTP/3 UDP listener RX/TX pump, poll timer clamping, and worker tick stepper.
namespace dataplane_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import state.state;
import .types;
import .runtime_types;
import .runtime_internal;
import .h2_slab_internal;
import .stream_shared_internal;
import .h2_relay_internal;
import .h3_slot_internal;
import .h3_wire_internal;
import .h3_relay_internal;
import .h3_events_internal;

namespace core = wing_core;
namespace net = wing_net;
namespace proxy = wing_proxy;
namespace quic = wing_quic;
namespace rfc = wing_rfc;

// ---- UDP Loop, Timer Clamping & Tick Stepper ----------------------------

fn clear_ep_stream_send_stalls(w: dataplane::WorkerRuntime&, ep_slot: i32) -> bool {
    var woke = false;
    for &s in w.h3_streams {
        if s.in_use && s.ep_slot == ep_slot && s.h3_send_stalled {
            s.h3_send_stalled = false;
            woke = true;
        }
    }
    return woke;
}

fn pump_h3_listener_rx(
    w:       dataplane::WorkerRuntime&,
    snap:    state::RuntimeSnapshot&,
    dec:     dataplane::CoreDecision&,
    ep_slot: i32,
    now_ns:  u64,
) -> bool {
    let ei: i64 = ep_slot;
    guard ei >= 0 && ei < w.h3_listeners.len else { return false; }
    let l .= w.h3_listeners[ei];
    guard l.in_use && l.udp_fd >= 0 else { return false; }

    var peer_ip:  u8[64] = [0; 64];
    var peer_len: i32    = 0;
    var peer_pt:  u16    = 0;
    var rx_cnt:   i32    = 0;
    for _ in H3_RX_DGRAM_BUDGET {
        let nr = net::udp_recvfrom_dual(
            l.udp_fd, w.h3_udp_rx_buf[..], peer_ip[..], peer_len, peer_pt,
        );
        if nr <= 0 { break; }
        let plen: i64 = peer_len;
        let nr_i: i64 = nr;
        if plen > 0 && plen <= peer_ip.len && nr_i <= w.h3_udp_rx_buf.len {
            let _ = l.last_rx_peer_ip.try_set(peer_ip[..plen]);
            let _ = quic::quic_server_feed_datagram(
                l.ep, w.h3_udp_rx_buf[..nr_i], peer_ip[..plen], peer_pt, now_ns,
            );
            dispatch_quic_endpoint_events(w, snap, dec, ep_slot, now_ns);
        }
        rx_cnt += 1;
    }
    if rx_cnt == H3_RX_DGRAM_BUDGET { l.needs_step = true; }
    return rx_cnt > 0;
}

abortfree fn send_pending_h3_udp_pkt(l: dataplane::H3ListenerSlot&) -> bool {
    guard l.tx_pending else { return true; }
    let sent = net::udp_sendto_dual(l.udp_fd, l.tx_pkt[..], l.tx_peer_ip[..], l.tx_peer_port);
    if sent == l.tx_pkt.len as i32 {
        l.tx_pending = false;
        l.tx_blocked = false;
        return true;
    }
    if sent == -2 {
        l.tx_blocked = true;
        return false;
    }
    l.tx_pending = false;
    l.tx_blocked = false;
    return true;
}

fn pump_h3_listener_tx(w: dataplane::WorkerRuntime&, ep_slot: i32, now_ns: u64) -> bool {
    let ei: i64 = ep_slot;
    guard ei >= 0 && ei < w.h3_listeners.len else { return false; }
    let l .= w.h3_listeners[ei];
    guard l.in_use && l.udp_fd >= 0 else { return false; }
    guard send_pending_h3_udp_pkt(l) else { return false; }

    var sent_cnt: i32 = 0;
    for _ in H3_TX_DGRAM_BUDGET {
        guard quic::quic_server_poll_transmit(
            l.ep, now_ns, l.tx_pkt, l.tx_peer_ip, l.tx_peer_port,
        ) else {
            break;
        }
        l.tx_pending = true;
        guard send_pending_h3_udp_pkt(l) else { break; }
        sent_cnt += 1;
    }
    if sent_cnt > 0 && clear_ep_stream_send_stalls(w, ep_slot) {
        l.needs_step = true;
    }
    if sent_cnt == H3_TX_DGRAM_BUDGET { l.needs_step = true; }
    return sent_cnt > 0;
}

fn step_h3_conn_drain_and_uni(
    w:         dataplane::WorkerRuntime&,
    snap:      state::RuntimeSnapshot&,
    ep_slot:   i32,
    conn_slot: i32,
    now_ns:    u64,
) {
    let ci: i64 = conn_slot;
    let ei: i64 = ep_slot;
    guard ci >= 0 && ci < w.h3_conns.len && ei >= 0 && ei < w.h3_listeners.len else { return; }
    let conn .= w.h3_conns[ci];
    guard conn.in_use && conn.ep_slot == ep_slot else { return; }
    if snap.is_draining && !conn.goaway_sent {
        trigger_h3_conn_goaway(w, ep_slot, conn_slot);
    }
    guard ei < w.h3_listeners.len else { return; }
    let _ = pump_h3_conn_uni_tx(w.h3_listeners[ei].ep, conn);
    if conn.draining && conn.active_streams == 0 {
        if conn.drain_close_at_ns == 0 {
            conn.drain_close_at_ns = goose_core::add_sat_u64(now_ns, H3_DRAIN_GRACE_NS);
        } else if now_ns >= conn.drain_close_at_ns {
            close_h3_conn_and_streams(
                w, snap, ep_slot, conn_slot, false, rfc::H3_ERR_NO_ERROR, "drain", now_ns,
            );
        }
    }
}

fn step_one_h3_listener_stream(
    w:       dataplane::WorkerRuntime&,
    snap:    state::RuntimeSnapshot&,
    dec:     dataplane::CoreDecision&,
    ep_slot: i32,
    si:      i32,
    now_ns:  u64,
) {
    step_h3_stream_slot(w, snap, dec, si, now_ns);
    let si_i: i64 = si;
    guard si_i >= 0 && si_i < w.h3_streams.len else { return; }
    let s .= w.h3_streams[si_i];
    guard s.in_use && s.ep_slot == ep_slot else { return; }
    if (s.tx_slab_bytes > 0 || s.resp_fin_pending) &&
       pump_h3_stream_tx_to_quic(w, si) == H3TxFlushState.Closed {
        abort_h3_stream_post_head(w, snap, si, now_ns);
        return;
    }
    if s.in_use && s.ep_slot == ep_slot && s.upstream_fd >= 0 {
        h3_sync_stream_upstream_poll(w, si);
    }
}

fn step_h3_listener_streams(
    w:       dataplane::WorkerRuntime&,
    snap:    state::RuntimeSnapshot&,
    dec:     dataplane::CoreDecision&,
    ep_slot: i32,
    now_ns:  u64,
) -> i64 {
    var work: i64 = 0;
    for si in w.h3_streams.len {
        guard si < w.h3_streams.len else { break; }
        let s .= w.h3_streams[si];
        guard s.in_use && s.ep_slot == ep_slot else { continue; }
        step_one_h3_listener_stream(w, snap, dec, ep_slot, si as i32, now_ns);
        work += 1;
    }
    return work;
}

fn step_h3_listener_conns(
    w:       dataplane::WorkerRuntime&,
    snap:    state::RuntimeSnapshot&,
    ep_slot: i32,
    now_ns:  u64,
) {
    for ci in w.h3_conns.len {
        guard ci < w.h3_conns.len else { break; }
        if w.h3_conns[ci].in_use && w.h3_conns[ci].ep_slot == ep_slot {
            step_h3_conn_drain_and_uni(w, snap, ep_slot, ci as i32, now_ns);
        }
    }
}

fn step_h3_listener(
    w:       dataplane::WorkerRuntime&,
    snap:    state::RuntimeSnapshot&,
    dec:     dataplane::CoreDecision&,
    ep_slot: i32,
    now_ns:  u64,
) -> i64 {
    guard ep_slot >= 0 && ep_slot < w.h3_listeners.len else { return 0; }
    let l .= w.h3_listeners[ep_slot];
    guard l.in_use else { return 0; }
    l.needs_step = false;
    var work: i64 = 0;

    if pump_h3_listener_rx(w, snap, dec, ep_slot, now_ns) {
        work += 1;
    }
    let q_dl = quic::quic_server_next_timeout_ns(l.ep);
    if q_dl > 0 && now_ns >= q_dl {
        quic::quic_server_on_timeout(l.ep, now_ns);
        dispatch_quic_endpoint_events(w, snap, dec, ep_slot, now_ns);
        work += 1;
    }
    work += step_h3_listener_streams(w, snap, dec, ep_slot, now_ns);
    step_h3_listener_conns(w, snap, ep_slot, now_ns);
    if pump_h3_listener_tx(w, ep_slot, now_ns) {
        work += 1;
    }
    l.udp_poll_ready = 0;
    h3_sync_listener_poll(w, ep_slot);
    return work;
}

fn h3_step_listeners(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    now_ns: u64,
) -> i64 {
    var stepped: i64 = 0;
    for ei in w.h3_listeners.len {
        guard ei < w.h3_listeners.len else { break; }
        if w.h3_listeners[ei].in_use {
            stepped += step_h3_listener(w, snap, dec, ei as i32, now_ns);
        }
    }
    return stepped;
}

abortfree fn h3_stream_resp_head_work(
    w: const dataplane::WorkerRuntime&,
    s: const dataplane::H3StreamSlot&,
) -> bool {
    guard !s.resp_head_parsed else { return false; }
    guard !h3_stream_tx_pressured(s) else { return false; }
    let rxi = s.upstream_rx_buf_idx as i64;
    guard rxi >= 0 && rxi < w.io_16k_bufs.len else { return false; }
    let urx .= w.io_16k_bufs[rxi].data;
    if goose_core::fast_find_crlfcrlf(urx[..]) >= 0 { return true; }
    if urx.len >= H3_MAX_UPSTREAM_HEADER_BYTES { return true; }
    return stream_upstream_plaintext_drained_len(w, s, urx.len);
}

abortfree fn h3_stream_dial_or_tls_work(
    w: const dataplane::WorkerRuntime&,
    s: const dataplane::H3StreamSlot&,
) -> bool {
    if s.stage == dataplane::H2StreamStage.ConnectUpstream {
        return s.upstream_fd < 0 || s.upstream_writable;
    }
    if s.stage == dataplane::H2StreamStage.UpstreamTlsHandshake {
        if s.upstream_eof && !s.upstream_tls_more_in { return true; }
        if s.upstream_tls_more_in && dataplane_internal::stream_io_has_room(w, s.upstream_rx_buf_idx) {
            return true;
        }
        let ti = s.upstream_tls_buf_idx as i64;
        if s.has_upstream_tls && ti >= 0 && ti < w.tls_bufs.len &&
           w.tls_bufs[ti].tx.len < w.tls_bufs[ti].tx.cap &&
           s.upstream_tls_wire_pending {
            return true;
        }
        return false;
    }
    if s.stage == dataplane::H2StreamStage.SendUpstreamHead {
        return s.up_head_sent_off < s.up_head_bytes && h3_stream_has_tx_headroom(w, s);
    }
    return false;
}

abortfree fn h3_stream_req_body_work(
    w: const dataplane::WorkerRuntime&,
    s: const dataplane::H3StreamSlot&,
) -> bool {
    let ri = s.relay_buf_idx as i64;
    guard ri >= 0 && ri < w.relay_bufs.len else { return false; }
    let c2u_free = ring_free_space(w.relay_bufs[ri].c2u);
    let min_body_free = if s.req_body_mode == proxy::StreamBodyMode.Chunked {
        H2_CHUNK_PREFIX_RESERVE
    } else {
        0
    };
    if s.req_body_bytes_queued > 0 && c2u_free > min_body_free { return true; }
    if proxy::incoming_slice(w.relay_bufs[ri].c2u).len > 0 && h3_stream_has_tx_headroom(w, s) {
        return true;
    }
    guard s.req_end_seen && !s.req_end_flushed && s.req_body_bytes_queued == 0 else {
        return false;
    }
    return s.req_body_mode != proxy::StreamBodyMode.Chunked || c2u_free >= H2_CHUNK_EOF_LEN;
}

abortfree fn h3_stream_resp_body_work(
    w:         const dataplane::WorkerRuntime&,
    s:         const dataplane::H3StreamSlot&,
    pressured: bool,
) -> bool {
    guard s.resp_head_sent && !s.resp_fin_sent else { return false; }
    let ri = s.relay_buf_idx as i64;
    guard ri >= 0 && ri < w.relay_bufs.len else { return false; }
    let rel .= w.relay_bufs[ri];
    let rx_len = dataplane_internal::stream_io_len(w, s.upstream_rx_buf_idx);
    if !rel.resp_done && rx_len > 0 && !s.resp_chunk_stalled &&
       ring_free_space(rel.u2c) > 0 {
        return true;
    }
    if !rel.resp_done && stream_upstream_plaintext_drained_len(w, s, rx_len) {
        return true;
    }
    return !pressured && (proxy::incoming_slice(rel.u2c).len > 0 || rel.resp_done);
}

fn h3_stream_has_relay_body_work(
    w: const dataplane::WorkerRuntime&,
    s: const dataplane::H3StreamSlot&,
) -> bool {
    guard s.stage == dataplane::H2StreamStage.RelayBody else { return false; }
    if h3_stream_req_body_work(w, s) { return true; }
    let pressured = h3_stream_tx_pressured(s);
    if !pressured && s.has_upstream_tls && s.upstream_tls_more_in &&
       dataplane_internal::stream_io_has_room(w, s.upstream_rx_buf_idx) {
        return true;
    }
    if h3_stream_resp_head_work(w, s) { return true; }
    return h3_stream_resp_body_work(w, s, pressured);
}

fn h3_stream_has_pending_local_work(
    w: const dataplane::WorkerRuntime&,
    s: const dataplane::H3StreamSlot&,
) -> bool {
    guard s.in_use else { return false; }
    if s.upstream_err || s.upstream_hup { return true; }
    return h3_stream_dial_or_tls_work(w, s) || h3_stream_has_relay_body_work(w, s);
}

fn min_h3_listener_deadline_ms(
    w:      const dataplane::WorkerRuntime&,
    now_ns: u64,
    min_ms: i64&,
) -> bool {
    for &l in w.h3_listeners {
        guard l.in_use else { continue; }
        let udp_tx_blocked = l.tx_pending && l.tx_blocked;
        if l.needs_step || (l.tx_pending && !l.tx_blocked) {
            min_ms = 0;
            return false;
        }
        if !udp_tx_blocked {
            let q_dl = quic::quic_server_next_timeout_ns(l.ep);
            if !dataplane_internal::clamp_deadline_poll_ms(q_dl, now_ns, min_ms) { return false; }
        }
    }
    return true;
}

fn min_h3_conn_deadline_ms(
    w:      const dataplane::WorkerRuntime&,
    now_ns: u64,
    min_ms: i64&,
) -> bool {
    for &c in w.h3_conns {
        guard c.in_use else { continue; }
        if !dataplane_internal::clamp_deadline_poll_ms(c.drain_close_at_ns, now_ns, min_ms) { return false; }
    }
    return true;
}

fn min_h3_stream_deadline_ms(
    w:      const dataplane::WorkerRuntime&,
    now_ns: u64,
    min_ms: i64&,
) -> bool {
    for &s in w.h3_streams {
        guard s.in_use else { continue; }
        if h3_stream_has_pending_local_work(w, s) {
            min_ms = 0;
            return false;
        }
        if !dataplane_internal::clamp_deadline_poll_ms(s.deadline_ns, now_ns, min_ms) { return false; }
    }
    return true;
}

fn calc_h3_effective_poll_timeout_ms(
    w:      const dataplane::WorkerRuntime&,
    now_ns: u64,
    min_ms: i64&,
) -> bool {
    guard min_h3_listener_deadline_ms(w, now_ns, min_ms) else { return false; }
    guard min_h3_conn_deadline_ms(w, now_ns, min_ms) else { return false; }
    return min_h3_stream_deadline_ms(w, now_ns, min_ms);
}
