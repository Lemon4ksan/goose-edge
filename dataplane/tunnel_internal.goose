// SPDX-License-Identifier: Apache-2.0

// L4 tunnel state machine entry helpers for TCP streams and SNI passthrough.
namespace dataplane_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.5.0";
import state.state;
import .types;
import .proxy_core_internal;
import .runtime_types;
import .runtime_internal;
import .conn_fsm;
import .tunnel_buf_internal;

namespace core = wing_core;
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
