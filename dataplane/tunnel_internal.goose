// SPDX-License-Identifier: Apache-2.0

// L4 tunnel state machine entry helpers for TCP streams and SNI passthrough.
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
import .conn_fsm;
import .tunnel_buf_internal;
import .relay_io_internal;

namespace core = wing_core;
namespace net = wing_net;
namespace proxy = wing_proxy;

abortfree fn enter_sni_passthrough_tunnel(
    w:      dataplane::WorkerRuntime&,
    snap:   const state::RuntimeSnapshot&,
    slot:   dataplane::ConnSlot&,
    route:  const config::SniPassthroughRoute&,
    now_ns: u64,
) -> bool {
    let li = slot.listener_idx as i64;
    guard !snap.is_draining && li >= 0 && li < snap.listeners.len else { return false; }
    let p_idx = state::find_snapshot_pool_index(snap, route.pool[..]);
    let pi = p_idx as i64;
    guard pi >= 0 && pi < snap.pools.len else { return false; }
    let pool .= snap.pools[pi];
    let now_ms = calc_eff_now_ms(now_ns);
    let worker_cap = calc_worker_target_cap(pool.max_conns_per_target, snap.runtime.workers);
    guard has_selectable_target_masked(pool.cluster, 0, worker_cap, now_ms) else { return false; }
    guard li < snap.listeners.len && pi < snap.pools.len else { return false; }
    slot.is_tcp_stream = true;
    slot.send_proxy_v2 = route.proxy_protocol_v2;
    slot.tcp_dst_port = snap.listeners[li].bind_port;
    slot.pool_idx = p_idx;
    slot.target_idx = -1;
    slot.route_idx = -1;
    slot.indices_orphaned = false;
    let pool_name = snap.pools[pi].name;
    let _ = slot.pool_name.try_set(pool_name[..]);
    slot.upstream_keep_alive = false;
    slot.client_keep_alive = false;
    slot.allow_retry_connect = true;
    slot.max_retries = 2;
    slot.req_start_ns = now_ns;
    retry_budget_record_request(w, snap, p_idx, now_ns);
    let c_ms = resolve_pool_timeout_ms_by_idx(snap, p_idx, false, dataplane::PoolTimeoutKind.Connect);
    slot.deadline_ns = calc_deadline_ns(now_ns, c_ms);
    slot.stage = dataplane::ConnStage.ConnectUpstream;
    return true;
}

fn enter_tcp_stream_tunnel(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) {
    slot.upstream_keep_alive = false;
    slot.client_keep_alive = false;
    if slot.send_proxy_v2 {
        var pp2: u8[..64] = [];
        guard dataplane::encode_proxy_protocol_v2(slot.client_ip[..], slot.tcp_dst_port, pp2) &&
            append_tcp_dir_buf(w, slot.tcp_c2u_buf_idx, pp2[..]) else {
            emit_h1_slot_access_log(w, snap, slot, 502, "proxy_v2_overflow", now_ns);
            close_slot_upstream(w, snap, slot, dataplane::UpstreamEndMode.AbortFailure, now_ns);
            enter_closing_stage(slot, now_ns);
            return;
        }
    }
    slot.resp_head_parsed = true;
    slot.resp_head_sent = true;
    slot.last_resp_status = 200;
    slot.req_mode = proxy::StreamBodyMode.RawTunnel;
    slot.resp_mode = proxy::StreamBodyMode.RawTunnel;
    let pi = slot.pool_idx as i64;
    let ti = slot.target_idx as i64;
    if !slot.indices_orphaned && pi >= 0 && pi < snap.pools.len &&
        ti >= 0 && ti < snap.pools[pi].cluster.targets.len {
        proxy::record_upstream_success(snap.pools[pi].cluster, slot.target_idx);
        record_pool_target_outlier_result(w, snap, slot.pool_idx, slot.target_idx, false, now_ns);
        let live = dataplane::worker_live_target_conns(w, slot.pool_idx, slot.target_idx);
        emit_slot_telemetry(
            w, slot.pool_idx, slot.target_idx, slot.req_start_ns, 200,
            dataplane::TelemetryOutcomeFlag.Normal, live, now_ns,
        );
    }
    slot.stage = dataplane::ConnStage.WsTunnel;
    let idle_ms = resolve_pool_timeout_ms(snap, slot, dataplane::PoolTimeoutKind.Idle);
    slot.deadline_ns = calc_deadline_ns(now_ns, idle_ms);
}

fn pump_tcp_dir_direct_step(
    w:         dataplane::WorkerRuntime&,
    src_fd:    i64,
    dst_fd:    i64,
    dir_buf:   i32&,
    src_eof:   bool&,
    wrote_any: bool&,
    moved:     bool&,
    out_added: i64&,
    done:      bool&,
) -> bool {
    guard !src_eof && dir_buf < 0 else {
        done = true;
        return true;
    }
    let chunk_cap = min(16384, w.io_scratch.len);
    guard chunk_cap > 0 && chunk_cap <= w.io_scratch.len else { return false; }
    let n = net::tcp_recv_nonblocking_slice(src_fd, w.io_scratch[..chunk_cap]);
    if n == -2 {
        done = true;
        return true;
    }
    if n == 0 {
        src_eof = true;
        done = true;
        return true;
    }
    guard n > 0 && n <= chunk_cap && n <= w.io_scratch.len else { return false; }
    moved = true;
    let wn = net::tcp_send(dst_fd, w.io_scratch[..n]);
    if wn == n {
        wrote_any = true;
        out_added += wn;
        return true;
    }
    if wn > 0 && wn < n {
        wrote_any = true;
        out_added += wn;
        done = true;
        return append_tcp_dir_buf(w, dir_buf, w.io_scratch[wn..n]);
    }
    if wn == -2 {
        done = true;
        return append_tcp_dir_buf(w, dir_buf, w.io_scratch[..n]);
    }
    return false;
}

fn pump_tcp_dir_direct(
    w:         dataplane::WorkerRuntime&,
    src_fd:    i64,
    dst_fd:    i64,
    dir_buf:   i32&,
    src_eof:   bool&,
    wrote_any: bool&,
    moved:     bool&,
) -> i64, bool {
    var added: i64 = 0;
    var done = false;
    var ok = true;
    for _ in 4 {
        ok = pump_tcp_dir_direct_step(
            w, src_fd, dst_fd, dir_buf, src_eof, wrote_any, moved, added, done,
        );
        if !ok || done { break; }
    }
    return added, ok;
}

fn step_stage_tcp_tunnel(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) {
    var moved = false;
    var u2c_wrote = false;
    let _, ok_c2u_f = flush_tcp_dir_buf(
        w, slot.upstream_fd, slot.tcp_c2u_buf_idx, slot.upstream_wrote_any, moved,
    );
    guard ok_c2u_f else {
        close_ws_tunnel_and_sync(w, snap, slot, dataplane::UpstreamEndMode.CloseSocket, now_ns);
        return;
    }
    if slot.tcp_c2u_buf_idx < 0 {
        guard flush_tcp_head_buf(w, slot, moved) else {
            close_ws_tunnel_and_sync(w, snap, slot, dataplane::UpstreamEndMode.CloseSocket, now_ns);
            return;
        }
    }
    if slot.tcp_c2u_buf_idx < 0 && slot.head_4k_buf_idx < 0 && slot.head_64k_buf_idx < 0 {
        let _, ok_c2u = pump_tcp_dir_direct(
            w, slot.client_fd, slot.upstream_fd, slot.tcp_c2u_buf_idx,
            slot.client_eof, slot.upstream_wrote_any, moved,
        );
        guard ok_c2u else {
            close_ws_tunnel_and_sync(w, snap, slot, dataplane::UpstreamEndMode.CloseSocket, now_ns);
            return;
        }
    }
    let u2c_flushed, ok_u2c_f = flush_tcp_dir_buf(
        w, slot.client_fd, slot.tcp_u2c_buf_idx, u2c_wrote, moved,
    );
    if u2c_flushed > 0 {
        slot.bytes_sent = goose_core::add_sat_u64(slot.bytes_sent, u2c_flushed as u64);
    }
    guard ok_u2c_f else {
        close_ws_tunnel_and_sync(w, snap, slot, dataplane::UpstreamEndMode.CloseSocket, now_ns);
        return;
    }
    if slot.tcp_u2c_buf_idx < 0 {
        let u2c_sent, ok_u2c = pump_tcp_dir_direct(
            w, slot.upstream_fd, slot.client_fd, slot.tcp_u2c_buf_idx,
            slot.upstream_eof, u2c_wrote, moved,
        );
        if u2c_sent > 0 {
            slot.bytes_sent = goose_core::add_sat_u64(slot.bytes_sent, u2c_sent as u64);
        }
        guard ok_u2c else {
            close_ws_tunnel_and_sync(w, snap, slot, dataplane::UpstreamEndMode.CloseSocket, now_ns);
            return;
        }
    }
    let u_empty = tcp_c2u_pending_len(w, slot) == 0;
    let c_empty = tcp_dir_buf_len(w, slot.tcp_u2c_buf_idx) == 0;
    if slot.client_eof && u_empty && !slot.tcp_upstream_shutwr && slot.upstream_fd >= 0 {
        let _ = net::tcp_shutdown(slot.upstream_fd, net::SHUT_WR);
        slot.tcp_upstream_shutwr = true;
    }
    if slot.upstream_eof && c_empty && !slot.tcp_client_shutwr && slot.client_fd >= 0 {
        let _ = net::tcp_shutdown(slot.client_fd, net::SHUT_WR);
        slot.tcp_client_shutwr = true;
    }
    if slot.client_eof && u_empty && slot.upstream_eof && c_empty {
        close_ws_tunnel_and_sync(w, snap, slot, dataplane::UpstreamEndMode.CloseSocket, now_ns);
        return;
    }
    if moved {
        let idle_ms = resolve_pool_timeout_ms(snap, slot, dataplane::PoolTimeoutKind.Idle);
        slot.deadline_ns = calc_deadline_ns(now_ns, idle_ms);
    }
}

checkfree fn feed_tunnel_side_inputs(
    w:       dataplane::WorkerRuntime&,
    slot:    dataplane::ConnSlot&,
    fed_any: bool&,
) -> bool {
    let ri = slot.relay_buf_idx as i64;
    guard ri >= 0 && ri < w.relay_bufs.len else { return false; }
    let bi = slot.h1_buf_idx as i64;
    guard bi >= 0 && bi < w.h1_bufs.len else { return false; }
    let rel .= w.relay_bufs[ri];
    let io .= w.h1_bufs[bi];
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

abortfree inline fn is_ws_tunnel_eof(w: const dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) -> bool {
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
    if slot.is_tcp_stream {
        step_stage_tcp_tunnel(w, snap, slot, now_ns);
        return;
    }
    let ri = slot.relay_buf_idx as i64;
    let bi = slot.h1_buf_idx as i64;
    guard bi >= 0 && bi < w.h1_bufs.len && ri >= 0 && ri < w.relay_bufs.len else {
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

abortfree fn init_tcp_stream_accept_slot(
    w:            dataplane::WorkerRuntime&,
    snap:         const state::RuntimeSnapshot&,
    slot:         dataplane::ConnSlot&,
    listener_idx: i32,
    now_ns:       u64,
) -> bool {
    let li = listener_idx as i64;
    guard !snap.is_draining && li >= 0 && li < snap.listeners.len else {
        return false;
    }
    let lcfg .= snap.listeners[li];
    let p_idx = state::find_snapshot_pool_index(snap, lcfg.tcp_pool[..]);
    let pi = p_idx as i64;
    guard pi >= 0 && pi < snap.pools.len else { return false; }
    let pool .= snap.pools[pi];
    let now_ms = calc_eff_now_ms(now_ns);
    let worker_cap = calc_worker_target_cap(pool.max_conns_per_target, snap.runtime.workers);
    guard has_selectable_target_masked(pool.cluster, 0, worker_cap, now_ms) else { return false; }

    slot.is_tcp_stream = true;
    slot.send_proxy_v2 = lcfg.proxy_protocol_v2;
    slot.tcp_dst_port = lcfg.bind_port;
    slot.pool_idx = p_idx;
    slot.target_idx = -1;
    slot.route_idx = -1;
    slot.indices_orphaned = false;
    let _ = slot.pool_name.try_set(pool.name[..]);
    slot.upstream_keep_alive = false;
    slot.client_keep_alive = false;
    slot.allow_retry_connect = true;
    slot.max_retries = 2;
    slot.req_start_ns = now_ns;
    retry_budget_record_request(w, snap, p_idx, now_ns);
    let c_ms = resolve_pool_timeout_ms_by_idx(snap, p_idx, false, dataplane::PoolTimeoutKind.Connect);
    slot.deadline_ns = calc_deadline_ns(now_ns, c_ms);
    slot.stage = dataplane::ConnStage.ConnectUpstream;
    return true;
}

checkfree fn select_tcp_stream_target(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) -> bool {
    let pi = slot.pool_idx as i64;
    guard !slot.indices_orphaned && pi >= 0 && pi < snap.pools.len else {
        return false;
    }
    let pool_cfg .= snap.pools[pi];
    let worker_cap = calc_worker_target_cap(pool_cfg.max_conns_per_target, snap.runtime.workers);
    var hash_key: u8[..64] = [];
    if pool_cfg.cluster.policy == proxy::LbPolicy.ConsistentHash {
        let key_in: const u8[:] = if slot.client_ip.len > 0 { slot.client_ip[..] } else { "unknown" };
        let _ = hash_key.try_set(key_in);
    }
    let now_ms = calc_eff_now_ms(now_ns);
    let chosen, ok_sel = select_masked_cluster_target(
        pool_cfg.cluster, slot.tried_target_mask, worker_cap, hash_key[..], now_ms,
    );
    let ti = chosen as i64;
    guard ok_sel && ti >= 0 && ti < pool_cfg.cluster.targets.len &&
        ti < pool_cfg.target_ids.len else {
        return false;
    }

    slot.target_idx = chosen;
    let tid .= pool_cfg.target_ids[ti];
    let _ = slot.target_id.try_set(tid[..]);
    slot.counted_target_active = true;
    slot.tried_target_mask |= goose_core::shl_sat_u64(1, chosen as u32) as u16;
    if pi < dataplane::TARGET_INDEX_CAP && ti < dataplane::TARGET_INDEX_CAP {
        let cur = w.target_active_conns[pi][ti];
        let nxt = goose_core::add_sat_i64(cur, 1) as i32;
        w.target_active_conns[pi][ti] = nxt;
        sync_pool_target_active_count(snap, slot.pool_idx, chosen, nxt);
        emit_slot_telemetry(
            w, slot.pool_idx, chosen, slot.req_start_ns, 0,
            dataplane::TelemetryOutcomeFlag.Normal, nxt, now_ns,
        );
    }
    return true;
}

checkfree fn try_select_tcp_stream_retry(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) -> bool {
    free_tcp_tunnel_bufs(w, slot);
    let bi = slot.h1_buf_idx as i64;
    if bi >= 0 && bi < w.h1_bufs.len { w.h1_bufs[bi].upstream_tx.clear(); }
    slot.target_idx = -1;
    return select_tcp_stream_target(w, snap, slot, now_ns);
}
