// SPDX-License-Identifier: Apache-2.0

// Internal acceptor and multiplexed dataplane worker event-loop thread actors.
namespace gateway_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import config.config;
import state.state;
import dataplane.dataplane;
import .types_internal;

namespace core = wing_core;
namespace net = wing_net;

// ---- Acceptor & Multiplexed Dataplane Worker Threads -----------------------

checkfree fn dispatch_accepted_conn(
    args:      const AcceptorArgs&,
    rr_cursor: u64&,
    cfd:       i64,
) {
    guard (cfd as u64) <= FD_PACK_MASK else {
        net::tcp_close(cfd);
        return;
    }
    let num_workers = args.num_workers;
    guard num_workers > 0 else {
        net::tcp_close(cfd);
        return;
    }
    let w_idx = (rr_cursor % (num_workers as u64)) as i64;
    rr_cursor = goose_core::add_sat_u64(rr_cursor, 1);
    guard w_idx >= 0 && w_idx < config::MAX_WORKERS else {
        net::tcp_close(cfd);
        return;
    }
    let packed = ((args.listener_idx as u64) << 48) | ((cfd as u64) & FD_PACK_MASK);
    if !core::spsc_push(args.worker_rings[w_idx], packed) {
        net::tcp_close(cfd);
    }
}

thread_fn acceptor_thread(args: AcceptorArgs) {
    guard args.listener_fd > 0 &&
        args.listener_idx >= 0 &&
        args.listener_idx < config::MAX_LISTENERS &&
        args.num_workers > 0 &&
        args.num_workers <= config::MAX_WORKERS else {
        return;
    }
    var stop_val = 0 as u64;
    var rr_cursor = 0 as u64;
    while !core::spsc_pop(args.stop_ring, stop_val) && !net::shutdown_requested() {
        let cfd = net::tcp_accept(args.listener_fd, ACCEPTOR_POLL_TIMEOUT_MS);
        if cfd < 0 {
            sleep_ms(10);
            continue;
        }
        if cfd == 0 { continue; }
        if core::spsc_count(args.stop_ring) > 0 || net::shutdown_requested() {
            net::tcp_close(cfd);
            break;
        }
        dispatch_accepted_conn(args, rr_cursor, cfd);
    }
}

abortfree fn count_pending_accept_fds(args: const WorkerArgs&) -> i32 {
    let l_cnt = min(args.num_listeners, config::MAX_LISTENERS as i32);
    var pending: i64 = 0;
    for li in (config::MAX_LISTENERS as i64) {
        if li >= l_cnt { break; }
        pending += core::spsc_count(args.accept_rings[li]);
    }
    return min(pending, 0x7FFFFFFF) as! i32;
}

abortfree fn count_worker_inflight_conns(w: const dataplane::WorkerRuntime&) -> i32 {
    var total: i32 = 0;
    for &slot, i in w.conns {
        if !slot.in_use { continue; }
        let bi = slot.h1_buf_idx as i64;
        let crx_empty = dataplane::slot_client_rx_is_empty(w, slot);
        let ctx_empty = bi < 0 || bi >= w.h1_bufs.len || w.h1_bufs[bi].client_tx.len == 0;
        let cti = slot.client_tls_buf_idx as i64;
        let ctrx_empty = cti < 0 || cti >= w.tls_bufs.len || w.tls_bufs[cti].rx.len == 0;
        let cttx_empty = cti < 0 || cti >= w.tls_bufs.len || w.tls_bufs[cti].tx.len == 0;
        if slot.stage == dataplane::ConnStage.KeepAliveIdle &&
           crx_empty &&
           ctx_empty &&
           slot.upstream_fd < 0 &&
           (!slot.has_client_tls ||
            (ctrx_empty &&
             cttx_empty &&
             !slot.client_tls_more_in &&
             !slot.client_tls_wire_pending)) {
               continue;
           }
        if slot.stage == dataplane::ConnStage.H2Multiplex &&
           !dataplane::h2_conn_has_active_streams(w, i as i32) &&
           slot.h2_tx_bytes == 0 &&
           crx_empty &&
           ctrx_empty &&
           !slot.client_tls_more_in &&
           cttx_empty &&
           !slot.client_tls_wire_pending {
            continue;
        }
        total += 1;
    }
    return total + dataplane::count_inflight_h3_conns(w);
}

inline fn unpack_and_accept_conn(
    w:      dataplane::WorkerRuntime&,
    snap:   const state::RuntimeSnapshot&,
    packed: u64,
    now_ns: u64,
) {
    let l_idx = ((packed >> 48) & 0xFFFF) as i32;
    let cfd = (packed & FD_PACK_MASK) as i64;
    guard cfd > 0 else { return; }
    var peer_ip: u8[..64] = [];
    net::tcp_get_peer_ip(cfd, peer_ip);
    if !dataplane::worker_accept_conn(w, snap, cfd, l_idx, peer_ip[..], now_ns) {
        net::tcp_close(cfd);
    }
}

inline fn accept_from_ring(
    w:       dataplane::WorkerRuntime&,
    snap:    const state::RuntimeSnapshot&,
    ring:    const core::SpscRing&,
    max_pop: i64,
    now_ns:  u64,
) {
    for _ in max_pop {
        var packed = 0 as u64;
        if !core::spsc_pop(ring, packed) { break; }
        unpack_and_accept_conn(w, snap, packed, now_ns);
    }
}

fn accept_worker_connections(
    w:            dataplane::WorkerRuntime&,
    snap:         const state::RuntimeSnapshot&,
    args:         const WorkerArgs&,
    max_per_ring: i64,
) {
    guard w.has_snapshot else { return; }
    let l_cnt = min(args.num_listeners, config::MAX_LISTENERS as i32);
    let now_ns = core::as_nanos(core::monotonic_now());
    for li in (config::MAX_LISTENERS as i64) {
        if li >= l_cnt { break; }
        accept_from_ring(w, snap, args.accept_rings[li], max_per_ring, now_ns);
    }
}

inline fn handle_worker_drain_check(
    w:       dataplane::WorkerRuntime&,
    snap:    const state::RuntimeSnapshot&,
    args:    const WorkerArgs&,
    rx_wire: const u8[:],
) {
    let dreq, ok_dr = decode_drain_check_req(rx_wire);
    guard ok_dr else { return; }
    var live: i32 = 0;
    if dreq.pool_idx >= 0 && dreq.target_idx >= 0 {
        live = dataplane::worker_live_target_conns(w, dreq.pool_idx, dreq.target_idx);
    } else {
        accept_worker_connections(w, snap, args, ACCEPTOR_RING_CAP);
        let inflight = count_worker_inflight_conns(w) as i64;
        let pending = count_pending_accept_fds(args) as i64;
        live = min(goose_core::add_sat_i64(inflight, pending), 0x7FFFFFFF) as! i32;
    }
    let _ = qput(state::DrainCheckAck {
        req_id:       dreq.req_id,
        worker_id:    w.worker_id,
        active_conns: live,
    });
}

abortfree fn attach_pending_worker_h3_listeners(
    w:    dataplane::WorkerRuntime&,
    snap: const state::RuntimeSnapshot&,
    args: WorkerArgs&,
) {
    for li in (config::MAX_LISTENERS as i64) {
        if li >= snap.listeners.len { break; }
        let ufd = args.h3_udp_fds[li];
        if ufd <= 0 { continue; }
        args.h3_udp_fds[li] = -1;
        if !dataplane::worker_attach_h3_listener(w, snap, ufd, li as i32) {
            net::tcp_close(ufd);
        }
    }
}

fn process_worker_coord_messages(
    w:       dataplane::WorkerRuntime&,
    snap:    state::RuntimeSnapshot&,
    args:    WorkerArgs&,
    rx_tag:  u32&,
    rx_wire: u8[>..]&,
) {
    for _ in 32 {
        if !state::spsc_try_recv_framed_msg(args.coord_ring, rx_tag, rx_wire) {
            break;
        }
        if rx_tag == state::SPSC_MSG_SNAPSHOT {
            if state::decode_runtime_snapshot(rx_wire[..], snap) {
                dataplane::worker_reconcile_snapshot(w, snap);
                attach_pending_worker_h3_listeners(w, snap, args);
            } else {
                w.has_snapshot = false;
            }
        } else if rx_tag == state::SPSC_MSG_DRAIN_CHECK_REQ {
            handle_worker_drain_check(w, snap, args, rx_wire[..]);
        }
    }
}

abortfree fn drain_unused_accept_rings(args: const WorkerArgs&) {
    let l_cnt = min(args.num_listeners, config::MAX_LISTENERS as i32);
    for li in (config::MAX_LISTENERS as i64) {
        if li >= l_cnt { break; }
        while true {
            var packed = 0 as u64;
            if !core::spsc_pop(args.accept_rings[li], packed) { break; }
            let cfd = (packed & FD_PACK_MASK) as i64;
            if cfd > 0 { net::tcp_close(cfd); }
        }
    }
}

fn flush_worker_telemetry(
    w:         dataplane::WorkerRuntime&,
    telem_buf: state::TelemetryBatch[>..]&,
) {
    let n = dataplane::worker_drain_telemetry(w, telem_buf);
    guard n > 0 else { return; }
    for &tb in telem_buf {
        let _ = qput(tb);
    }
    telem_buf.clear();
}

fn flush_worker_access_logs(
    w:       dataplane::WorkerRuntime&,
    log_buf: state::AccessLogEntry[>..]&,
) {
    let n = dataplane::worker_drain_access_logs(w, log_buf);
    guard n > 0 else { return; }
    for &entry in log_buf {
        let _ = qput(entry);
    }
    log_buf.clear();
}

abortfree fn drain_unused_h3_udp_fds(args: WorkerArgs&) {
    for li in (config::MAX_LISTENERS as i64) {
        if args.h3_udp_fds[li] > 0 {
            net::tcp_close(args.h3_udp_fds[li]);
            args.h3_udp_fds[li] = -1;
        }
    }
}

thread_fn dataplane_worker_thread(args: WorkerArgs) {
    var local_args = args;
    var snap = state::RuntimeSnapshot { .. };
    defer state::zeroize_runtime_snapshot(snap);

    var w = dataplane::WorkerRuntime { .. };
    var dec = dataplane::CoreDecision { .. };
    defer dataplane::reset_core_decision(dec);
    guard dataplane::worker_init(w, local_args.worker_id) else {
        drain_unused_accept_rings(local_args);
        drain_unused_h3_udp_fds(local_args);
        state::spsc_discard_framed_rx(local_args.coord_ring);
        return;
    }
    defer {
        drain_unused_accept_rings(local_args);
        drain_unused_h3_udp_fds(local_args);
        state::spsc_discard_framed_rx(local_args.coord_ring);
        state::zeroize_runtime_snapshot(snap);
        dataplane::worker_close_with_snap(w, snap);
    };
    w.upstream_insecure_skip_verify = local_args.upstream_insecure;

    var rx_tag:    u32                        = 0;
    var rx_wire:   u8[>..]                    = [];
    var telem_buf: state::TelemetryBatch[>..] = [];
    var log_buf:   state::AccessLogEntry[>..] = [];
    var stop_val = 0 as u64;
    var last_telem_flush_ns = 0 as u64;
    defer core::secure_zeroize_slice(rx_wire[..]);

    while !core::spsc_pop(local_args.stop_ring, stop_val) {
        accept_worker_connections(w, snap, local_args, 256);
        process_worker_coord_messages(w, snap, local_args, rx_tag, rx_wire);
        let step_ns = core::as_nanos(core::monotonic_now());
        let _ = dataplane::worker_step_once(w, snap, dec, WORKER_POLL_TIMEOUT_MS, step_ns);
        if w.telem_urgent || w.telem_queue.len >= 16 ||
            (step_ns >= last_telem_flush_ns &&
             (step_ns - last_telem_flush_ns) >= WORKER_TELEM_FLUSH_NS) {
                flush_worker_telemetry(w, telem_buf);
                w.telem_urgent = false;
                last_telem_flush_ns = step_ns;
            }
        if w.access_log_queue.len > 0 {
            flush_worker_access_logs(w, log_buf);
        }
    }
    flush_worker_telemetry(w, telem_buf);
    flush_worker_access_logs(w, log_buf);
}
