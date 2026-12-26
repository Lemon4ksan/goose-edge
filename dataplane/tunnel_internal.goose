// SPDX-License-Identifier: Apache-2.0

// L4 tunnel state machine entry helpers for TCP streams and SNI passthrough.
namespace dataplane_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import wing from "github.com/Lemon4ksan/goose-wing@v0.7.0";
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

fn enter_sni_passthrough_tunnel(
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
    guard ensure_conn_tunnel_buf(w, slot) else { return false; }
    let tbi = slot.tunnel_buf_idx as i64;
    let b4 = slot.head_4k_buf_idx as i64;
    let b64 = slot.head_64k_buf_idx as i64;
    guard tbi >= 0 && tbi < w.tunnel_bufs.len else { return false; }
    if b64 >= 0 && b64 < w.head_64k_bufs.len && w.head_64k_bufs[b64].data.len > 0 {
        drain_head_64k_spill_into_buf(w, slot, w.tunnel_bufs[tbi].client_rx);
    } else if b4 >= 0 && b4 < w.head_4k_bufs.len && w.head_4k_bufs[b4].data.len > 0 {
        let src = w.head_4k_bufs[b4].data[..];
        guard w.tunnel_bufs[tbi].client_rx.try_append(src) else { return false; }
        free_head_4k_buf(w, slot.head_4k_buf_idx);
    }
    guard li < snap.listeners.len && pi < snap.pools.len && tbi < w.tunnel_bufs.len else { return false; }
    slot.is_tcp_stream = true;
    slot.send_proxy_v2 = route.proxy_protocol_v2;
    slot.tcp_dst_port = snap.listeners[li].bind_port;
    slot.pool_idx = p_idx;
    slot.target_idx = -1;
    slot.route_idx = -1;
    slot.indices_orphaned = false;
    let _ = slot.pool_name.try_set(snap.pools[pi].name[..]);
    let _ = w.tunnel_bufs[tbi].req_head.method.try_set("TCP");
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
    guard ensure_conn_tunnel_buf(w, slot) else {
        close_slot_upstream(w, snap, slot, dataplane::UpstreamEndMode.AbortFailure, now_ns);
        enter_closing_stage(slot, now_ns);
        return;
    }
    let tbi = slot.tunnel_buf_idx as i64;
    if slot.send_proxy_v2 {
        guard tbi >= 0 && tbi < w.tunnel_bufs.len && dataplane::encode_proxy_protocol_v2(
            slot.client_ip[..], slot.tcp_dst_port, w.tunnel_bufs[tbi].upstream_tx,
        ) else {
            emit_h1_slot_access_log(w, snap, slot, 502, "proxy_v2_overflow", now_ns);
            close_slot_upstream(w, snap, slot, dataplane::UpstreamEndMode.AbortFailure, now_ns);
            enter_closing_stage(slot, now_ns);
            return;
        }
    }
    let ridx, ok_r = alloc_relay_buf(w);
    guard ok_r && ridx >= 0 && ridx < w.relay_bufs.len else {
        close_slot_upstream(w, snap, slot, dataplane::UpstreamEndMode.AbortFailure, now_ns);
        enter_closing_stage(slot, now_ns);
        return;
    }
    slot.relay_buf_idx = ridx;
    slot.resp_head_parsed = true;
    slot.resp_head_sent = true;
    slot.last_resp_status = 200;
    slot.req_mode = proxy::StreamBodyMode.RawTunnel;
    slot.resp_mode = proxy::StreamBodyMode.RawTunnel;
    init_relay_buf_in_place(
        w.relay_bufs[ridx], proxy::StreamBodyMode.RawTunnel, 0, proxy::StreamBodyMode.RawTunnel, 0,
    );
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

fn init_tcp_stream_accept_slot(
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
    guard ensure_conn_tunnel_buf(w, slot) else { return false; }
    let tbi = slot.tunnel_buf_idx as i64;
    guard tbi >= 0 && tbi < w.tunnel_bufs.len else { return false; }

    slot.is_tcp_stream = true;
    slot.send_proxy_v2 = lcfg.proxy_protocol_v2;
    slot.tcp_dst_port = lcfg.bind_port;
    slot.pool_idx = p_idx;
    slot.target_idx = -1;
    slot.route_idx = -1;
    slot.indices_orphaned = false;
    let _ = slot.pool_name.try_set(pool.name[..]);
    let _ = w.tunnel_bufs[tbi].req_head.method.try_set("TCP");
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

fn select_tcp_stream_target(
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

fn try_select_tcp_stream_retry(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) -> bool {
    let tbi = slot.tunnel_buf_idx as i64;
    if tbi >= 0 && tbi < w.tunnel_bufs.len { w.tunnel_bufs[tbi].upstream_tx.clear(); }
    let bi = slot.h1_buf_idx as i64;
    if bi >= 0 && bi < w.h1_bufs.len { w.h1_bufs[bi].upstream_tx.clear(); }
    slot.target_idx = -1;
    return select_tcp_stream_target(w, snap, slot, now_ns);
}
