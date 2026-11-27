// SPDX-License-Identifier: Apache-2.0

// Internal streaming body/WS/TCP relay stages, poll interest sync, and connection step dispatcher.
namespace dataplane_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import pkg.state.state;
import .types;
import .runtime_types;
import .runtime_internal;
import .conn_io_internal;
import .conn_fsm;
import .conn_upstream_internal;

fn drain_relay_to_upstream_tx(slot: dataplane::ConnSlot&) -> bool {
    for _ in 2 {
        let d = proxy::relay_drain_to_upstream(slot.relay);
        let space = core::sub_sat_i64(slot.upstream_tx.cap, slot.upstream_tx.len);
        if d.len == 0 || space <= 0 {
            break;
        }
        let step = min(d.len, space);
        guard step > 0 && step <= d.len else { break; }
        guard slot.upstream_tx.try_append(d[..step]) else { return false; };
        let _ = proxy::relay_advance_upstream(slot.relay, step);
    }
    return true;
}

fn drain_relay_to_client_tx(slot: dataplane::ConnSlot&) -> bool {
    for _ in 2 {
        let d = proxy::relay_drain_to_client(slot.relay);
        let space = core::sub_sat_i64(slot.client_tx.cap, slot.client_tx.len);
        if d.len == 0 || space <= 0 {
            break;
        }
        let step = min(d.len, space);
        guard step > 0 && step <= d.len else { break; }
        guard slot.client_tx.try_append(d[..step]) else { return false; };
        slot.bytes_sent = core::add_sat_u64(slot.bytes_sent, step as u64);
        let _ = proxy::relay_advance_client(slot.relay, step);
    }
    return true;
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
        let _ = queue_slot_local_error(snap, dec, slot, status_code, msg);
        let ec: const u8[:] = if status_code == 413 { "body_too_large" } else { "bad_request" };
        emit_h1_slot_access_log(w, snap, slot, status_code, ec, now_ns);
        if !orphaned {
            let live_after = dataplane::worker_live_target_conns(w, p_idx, t_idx);
            emit_slot_telemetry(
                w, p_idx, t_idx, slot.req_start_ns, status_code,
                dataplane::TelemetryOutcomeFlag.Normal, live_after, now_ns,
            );
        }
        slot.close_after_client_tx = true;
    } else {
        emit_h1_slot_access_log(w, snap, slot, slot.last_resp_status, "client_body_err", now_ns);
    }
    enter_closing_stage(slot, now_ns);
}

fn accept_fed_client_body(slot: dataplane::ConnSlot&) -> i32 {
    guard !slot.relay.req_done && slot.client_rx.len > 0 else { return 1; };
    let acc, ok_f = proxy::relay_feed_client(slot.relay, slot.client_rx[..]);
    guard ok_f else { return 0; };
    guard acc > 0 else { return 1; };
    slot.client_rx.compact_wire_buffer(acc);
    if slot.relay.req_mode == proxy::StreamBodyMode.Chunked {
        slot.req_body_bytes_relayed = core::sub_sat_i64(
            slot.relay.req_chunk_fsm.total_read,
            slot.relay.req_chunk_fsm.total_overhead,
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
    let rx_before = slot.client_rx.len;
    let body_rc = accept_fed_client_body(slot);
    if slot.client_rx.len != rx_before {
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
    if slot.client_eof && slot.client_rx.len == 0 && !slot.relay.req_done && !slot.resp_head_parsed {
        abort_client_body_with_local_status(w, snap, dec, slot, 400, "Bad Request", now_ns);
        return false;
    }
    let c2u_before = proxy::relay_drain_to_upstream(slot.relay).len;
    guard drain_relay_to_upstream_tx(slot) else { return false; };
    let utx_before = slot.upstream_tx.len;
    let uttx_before = slot.upstream_tls_tx.len;
    guard flush_upstream_tx(slot) else { return false; };
    let utx_changed = slot.upstream_tx.len != utx_before || slot.upstream_tls_tx.len != uttx_before;
    guard drain_relay_to_upstream_tx(slot) else { return false; };
    if utx_changed || proxy::relay_drain_to_upstream(slot.relay).len != c2u_before {
        moved = true;
    }
    return true;
}

fn complete_relay_exchange(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) {
    let p_idx = slot.pool_idx;
    let t_idx = slot.target_idx;
    let orphaned = slot.indices_orphaned;
    let resp_status = slot.last_resp_status;
    let req_start = slot.req_start_ns;
    let can_pool_up = slot.upstream_keep_alive &&
        !orphaned &&
        !slot.has_upstream_tls &&
        !slot.upstream_use_tls &&
        slot.relay.req_done &&
        slot.relay.resp_done &&
        !slot.upstream_eof &&
        !slot.upstream_err &&
        !slot.upstream_hup &&
        slot.upstream_rx.len == 0 &&
        slot.upstream_tx.len == 0 &&
        proxy::relay_drain_to_upstream(slot.relay).len == 0 &&
        proxy::relay_drain_to_client(slot.relay).len == 0;
    let up_end = if can_pool_up {
        dataplane::UpstreamEndMode.ReleaseToPool
    } else {
        dataplane::UpstreamEndMode.CloseSocket
    };
    close_slot_upstream(w, snap, slot, up_end, now_ns);
    let pi = p_idx as i64;
    let ti = t_idx as i64;
    if !orphaned && pi >= 0 && pi < snap.pools.len &&
        ti >= 0 && ti < snap.pools[pi].cluster.targets.len {
        proxy::record_upstream_success(snap.pools[pi].cluster, t_idx);
        let live_after = dataplane::worker_live_target_conns(w, p_idx, t_idx);
        emit_slot_telemetry(
            w, p_idx, t_idx, req_start, resp_status,
            dataplane::TelemetryOutcomeFlag.Normal, live_after, now_ns,
        );
    }
    emit_h1_slot_access_log(w, snap, slot, resp_status, "", now_ns);
    if slot.client_keep_alive && slot.relay.req_done && !slot.client_eof && !slot.client_err {
        let idle_ms = resolve_pool_timeout_ms(snap, slot, dataplane::PoolTimeoutKind.Idle);
        reset_slot_request_state(slot);
        slot.stage = dataplane::ConnStage.KeepAliveIdle;
        slot.deadline_ns = calc_deadline_ns(now_ns, idle_ms);
    } else {
        enter_closing_stage(slot, now_ns);
    }
}

fn feed_relay_upstream_resp(slot: dataplane::ConnSlot&, moved: bool&) -> bool {
    if !slot.relay.resp_done && slot.upstream_rx.len > 0 {
        let acc, ok_u = proxy::relay_feed_upstream(slot.relay, slot.upstream_rx[..]);
        guard ok_u else { return false; };
        if acc > 0 {
            slot.upstream_rx.compact_wire_buffer(acc);
            moved = true;
        }
    }
    if slot.upstream_eof && slot.upstream_rx.len == 0 && !slot.relay.resp_done {
        guard slot.relay.resp_mode == proxy::StreamBodyMode.UntilEof else { return false; };
        slot.relay.resp_done = true;
        moved = true;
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
    if !feed_relay_upstream_resp(slot, moved) {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }
    let u2c_before = proxy::relay_drain_to_client(slot.relay).len;
    let ok_dr = drain_relay_to_client_tx(slot);
    let ctx_before = slot.client_tx.len;
    let cttx_before = slot.client_tls_tx.len;
    let ok_fl = ok_dr && flush_client_tx(slot);
    let ctx_changed = slot.client_tx.len != ctx_before || slot.client_tls_tx.len != cttx_before;
    if !ok_fl || !drain_relay_to_client_tx(slot) {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }
    if ctx_changed || proxy::relay_drain_to_client(slot.relay).len != u2c_before {
        moved = true;
    }
    return true;
}

inline fn calc_relay_activity_deadline(
    snap:   const state::RuntimeSnapshot&,
    slot:   const dataplane::ConnSlot&,
    now_ns: u64,
) -> u64 {
    let r_ms = resolve_pool_timeout_ms(snap, slot, dataplane::PoolTimeoutKind.Read);
    let w_ms = resolve_pool_timeout_ms(snap, slot, dataplane::PoolTimeoutKind.Write);
    return calc_deadline_ns(now_ns, max(r_ms, w_ms));
}

fn pump_relay_rx_sides(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    moved:  bool&,
    now_ns: u64,
) -> bool {
    let pre_crx = slot.client_rx.len;
    let pre_ctrx = slot.client_tls_rx.len;
    if !pump_client_rx(slot) {
        let sc = if slot.resp_head_sent { slot.last_resp_status } else { 0 };
        emit_h1_slot_access_log(w, snap, slot, sc, "client_read_err", now_ns);
        close_slot_upstream(w, snap, slot, dataplane::UpstreamEndMode.AbortFailure, now_ns);
        enter_closing_stage(slot, now_ns);
        return false;
    }
    if slot.client_rx.len != pre_crx || slot.client_tls_rx.len != pre_ctrx {
        moved = true;
    }
    let pre_urx = slot.upstream_rx.len;
    let pre_utrx = slot.upstream_tls_rx.len;
    if !pump_upstream_rx(slot) {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }
    if slot.upstream_rx.len != pre_urx || slot.upstream_tls_rx.len != pre_utrx {
        moved = true;
    }
    return true;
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
    let pre_1xx = slot.interim_1xx_count;
    let mid_urx = slot.upstream_rx.len;
    let mid_ctx = slot.client_tx.len;
    guard process_upstream_response_head(w, snap, dec, slot, now_ns) else { return false; };
    if slot.stage == dataplane::ConnStage.WsTunnel {
        return false;
    }
    if slot.resp_head_parsed || slot.interim_1xx_count != pre_1xx ||
        slot.upstream_rx.len != mid_urx || slot.client_tx.len != mid_ctx {
        moved = true;
    }
    return true;
}

fn step_stage_relay_body(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) {
    var moved = false;
    guard pump_relay_rx_sides(w, snap, dec, slot, moved, now_ns) else { return; };
    guard relay_client_body_slice(w, snap, dec, slot, moved, now_ns) else { return; };
    guard pump_relay_upstream_head_phase(w, snap, dec, slot, moved, now_ns) else { return; };
    if slot.resp_head_parsed {
        guard pump_relay_upstream_to_client(w, snap, dec, slot, moved, now_ns) else { return; };
    }
    let u_drain_rem = proxy::relay_drain_to_client(slot.relay).len;
    if slot.resp_head_parsed && slot.relay.resp_done &&
        u_drain_rem == 0 && !slot_has_client_tx_pending(slot) {
        complete_relay_exchange(w, snap, slot, now_ns);
        return;
    }
    if moved {
        slot.deadline_ns = calc_relay_activity_deadline(snap, slot, now_ns);
    }
}

fn feed_tunnel_side_inputs(slot: dataplane::ConnSlot&, fed_any: bool&) -> bool {
    if slot.client_rx.len > 0 {
        let acc, ok_fc = proxy::relay_feed_client(slot.relay, slot.client_rx[..]);
        guard ok_fc else { return false; };
        if acc > 0 {
            slot.client_rx.compact_wire_buffer(acc);
            fed_any = true;
        }
    }
    if slot.upstream_rx.len > 0 {
        let acc_u, ok_fu = proxy::relay_feed_upstream(slot.relay, slot.upstream_rx[..]);
        guard ok_fu else { return false; };
        if acc_u > 0 {
            slot.upstream_rx.compact_wire_buffer(acc_u);
            fed_any = true;
        }
    }
    return true;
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

inline fn maybe_shutdown_tcp_half_close(
    slot:    dataplane::ConnSlot&,
    u_empty: bool,
    c_empty: bool,
) {
    guard slot.is_tcp_stream else { return; }
    if slot.client_eof && u_empty && !slot.tcp_upstream_shutwr && slot.upstream_fd >= 0 {
        let _ = net::tcp_shutdown(slot.upstream_fd, net::SHUT_WR);
        slot.tcp_upstream_shutwr = true;
    }
    if slot.upstream_eof && c_empty && !slot.tcp_client_shutwr && slot.client_fd >= 0 {
        let _ = net::tcp_shutdown(slot.client_fd, net::SHUT_WR);
        slot.tcp_client_shutwr = true;
    }
}

inline fn is_ws_tunnel_eof(slot: dataplane::ConnSlot&) -> bool {
    let u_empty = !slot_has_upstream_tx_pending(slot) &&
        proxy::relay_drain_to_upstream(slot.relay).len == 0;
    let c_empty = !slot_has_client_tx_pending(slot) &&
        proxy::relay_drain_to_client(slot.relay).len == 0;
    maybe_shutdown_tcp_half_close(slot, u_empty, c_empty);
    if slot.is_tcp_stream {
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
    let pre_crx = slot.client_rx.len;
    let pre_urx = slot.upstream_rx.len;
    let pre_c2u = proxy::relay_drain_to_upstream(slot.relay).len;
    let pre_u2c = proxy::relay_drain_to_client(slot.relay).len;
    let pre_utx = slot.upstream_tx.len;
    let pre_ctx = slot.client_tx.len;
    var fed_any = false;
    guard pump_client_rx(slot) &&
        pump_upstream_rx(slot) &&
        feed_tunnel_side_inputs(slot, fed_any) else {
        close_ws_tunnel_and_sync(w, snap, slot, dataplane::UpstreamEndMode.CloseSocket, now_ns);
        return;
    }

    let ok_tx = drain_relay_to_upstream_tx(slot) &&
        drain_relay_to_client_tx(slot) &&
        flush_upstream_tx(slot) &&
        flush_client_tx(slot) &&
        drain_relay_to_upstream_tx(slot) &&
        drain_relay_to_client_tx(slot);
    if !ok_tx || is_ws_tunnel_eof(slot) {
        close_ws_tunnel_and_sync(w, snap, slot, dataplane::UpstreamEndMode.CloseSocket, now_ns);
        return;
    }
    let moved = fed_any ||
        slot.client_rx.len != pre_crx ||
        slot.upstream_rx.len != pre_urx ||
        proxy::relay_drain_to_upstream(slot.relay).len != pre_c2u ||
        proxy::relay_drain_to_client(slot.relay).len != pre_u2c ||
        slot.upstream_tx.len != pre_utx ||
        slot.client_tx.len != pre_ctx;
    if moved {
        let idle_ms = resolve_pool_timeout_ms(snap, slot, dataplane::PoolTimeoutKind.Idle);
        slot.deadline_ns = calc_deadline_ns(now_ns, idle_ms);
    }
}

fn desired_upstream_poll_interest(slot: const dataplane::ConnSlot&) -> core::PollInterest {
    if slot.upstream_fd < 0 {
        return core::PollInterest.None;
    }
    if slot.stage == dataplane::ConnStage.ConnectUpstream {
        return core::PollInterest.Write;
    }
    let want_write = slot_has_upstream_tx_pending(slot);
    if slot.stage == dataplane::ConnStage.SendUpstreamHead {
        return if want_write { core::PollInterest.Write } else { core::PollInterest.None };
    }
    let want_read = !slot.upstream_eof &&
        slot.upstream_rx.len < slot.upstream_rx.cap &&
        (!slot.has_upstream_tls || slot.upstream_tls_rx.len < slot.upstream_tls_rx.cap);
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
    let c_tag = core::shl_sat_u64(conn_idx as u64, 2) | dataplane::POLL_TAG_CLIENT;
    let u_tag = core::shl_sat_u64(conn_idx as u64, 2) | dataplane::POLL_TAG_H1_UPSTREAM;
    let ok_c = sync_one_poll_fd(
        w.poller, slot.client_fd, c_tag, dataplane::desired_client_poll_interest(slot),
        slot.client_registered, slot.client_interest,
    );
    let ok_u = sync_one_poll_fd(
        w.poller, slot.upstream_fd, u_tag, desired_upstream_poll_interest(slot),
        slot.upstream_registered, slot.upstream_interest,
    );
    return ok_c, ok_u;
}

fn step_stage_keepalive_idle(slot: dataplane::ConnSlot&, now_ns: u64) {
    if !pump_client_rx(slot) {
        enter_closing_stage(slot, now_ns);
    } else if slot.client_rx.len > 0 {
        slot.stage = dataplane::ConnStage.ReadClientHead;
        slot.deadline_ns = calc_deadline_ns(now_ns, dataplane::CONN_DEFAULT_READ_MS);
    } else if slot.client_eof {
        enter_closing_stage(slot, now_ns);
    }
}

fn dispatch_slot_stage(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) {
    match slot.stage {
        TlsHandshake => { step_stage_tls_handshake(snap, slot, now_ns); },
        ReadClientHead => {
            if pump_client_rx(slot) {
                step_stage_read_client_head(w, snap, dec, slot, now_ns);
            } else {
                enter_closing_stage(slot, now_ns);
            }
        },
        ConnectUpstream => { step_stage_connect_upstream(w, snap, dec, slot, now_ns); },
        UpstreamTlsHandshake => { step_stage_upstream_tls_handshake(w, snap, dec, slot, now_ns); },
        SendUpstreamHead => { step_stage_send_upstream_head(w, snap, dec, slot, now_ns); },
        RelayBody => { step_stage_relay_body(w, snap, dec, slot, now_ns); },
        WsTunnel => { step_stage_ws_tunnel(w, snap, slot, now_ns); },
        KeepAliveIdle => { step_stage_keepalive_idle(slot, now_ns); },
        H2Multiplex => { return; },
        Closing => { return; },
    }
}

fn finish_closing_slot(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    conn_idx: i32,
    slot:     dataplane::ConnSlot&,
    now_ns:   u64,
) -> bool {
    if slot_has_client_tx_pending(slot) {
        return false;
    }
    if slot.reenter_keepalive && !slot.client_eof && !slot.client_err {
        reset_slot_request_state(slot);
        slot.stage = dataplane::ConnStage.KeepAliveIdle;
        slot.deadline_ns = calc_deadline_ns(now_ns, dataplane::CONN_DEFAULT_IDLE_MS);
        return false;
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
    if slot.stage == dataplane::ConnStage.RelayBody ||
        slot.stage == dataplane::ConnStage.SendUpstreamHead {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
    }
}

inline fn is_client_hup_fatal(slot: const dataplane::ConnSlot&) -> bool {
    guard slot.client_hup else { return false; };
    return !slot.client_readable ||
        slot.client_rx.len >= slot.client_rx.cap ||
        slot.stage == dataplane::ConnStage.Closing ||
        slot.stage == dataplane::ConnStage.TlsHandshake ||
        slot.stage == dataplane::ConnStage.KeepAliveIdle ||
        slot.client_eof;
}

inline fn is_upstream_hup_fatal(slot: const dataplane::ConnSlot&) -> bool {
    guard slot.upstream_hup else { return false; };
    return !slot.upstream_readable ||
        slot.upstream_rx.len >= slot.upstream_rx.cap ||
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
    if slot.client_err || is_client_hup_fatal(slot) {
        close_conn_slot(w, snap, conn_idx, now_ns);
        return false;
    }
    if slot.upstream_err || is_upstream_hup_fatal(slot) {
        handle_slot_upstream_socket_error(w, snap, dec, slot, now_ns);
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

    for _ in 4 {
        let prev_stage = slot.stage;
        dispatch_slot_stage(w, snap, dec, slot, now_ns);
        let retry_dial = slot.stage == dataplane::ConnStage.ConnectUpstream && slot.upstream_fd < 0;
        if (slot.stage == prev_stage && !retry_dial) || slot.stage == dataplane::ConnStage.Closing {
            break;
        }
    }

    if !flush_client_tx(slot) {
        close_conn_slot(w, snap, conn_idx, now_ns);
        return;
    }
    if slot.stage == dataplane::ConnStage.Closing && finish_closing_slot(w, snap, conn_idx, slot, now_ns) {
        return;
    }
    clear_slot_poll_ready_flags(slot);
    sync_slot_polls_or_handle_error(w, snap, dec, conn_idx, slot, now_ns);
}
