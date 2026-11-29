// SPDX-License-Identifier: Apache-2.0

// Internal H1/TLS handshake, core dispatch, upstream connect, and response head parsing FSM stages.
namespace dataplane_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import config.config;
import state.state;
import .types;
import .http1_frontend;
import .proxy_core_internal;
import .proxy_core;
import .runtime_types;
import .runtime_internal;
import .conn_io_internal;
import .conn_fsm;

fn apply_server_sni_credentials(
    snap: const state::RuntimeSnapshot&,
    slot: dataplane::ConnSlot&,
) -> bool {
    let sni = tls::tls_endpoint_client_sni(slot.client_tls);
    var creds, ok = server::resolve_sni_registry(snap.sni, sni[..]);
    let li = slot.listener_idx as i64;
    if !ok && li >= 0 && li < snap.listeners.len {
        let d_creds, d_ok = state::resolve_default_listener_cert(snap, slot.listener_idx);
        creds = d_creds;
        ok = d_ok;
    }
    guard ok else { return false; };
    let set_st = tls::tls_endpoint_set_server_credentials_pem(
        slot.client_tls, creds.cert_pem, creds.key_pem,
    );
    return set_st == tls::TlsBackendStatus.Ok;
}

fn step_server_tls_handshake_iter(
    snap: const state::RuntimeSnapshot&,
    slot: dataplane::ConnSlot&,
) -> i32 {
    let hs = tls::tls_endpoint_step_handshake(slot.client_tls);
    if hs == tls::TlsBackendStatus.NeedSniCredentials {
        if !apply_server_sni_credentials(snap, slot) {
            let _ = drain_tls_to_wire_buf(slot.client_tls, slot.client_tls_tx);
            return -1;
        }
        return 2;
    }
    guard drain_tls_to_wire_buf(slot.client_tls, slot.client_tls_tx) &&
        flush_raw_wire_buf(slot.client_fd, slot.client_tls_tx) else {
        return -1;
    }
    if slot.client_tls_rx.len > 0 && !pump_client_rx(slot) {
        return -1;
    }
    if tls::tls_endpoint_is_established(slot.client_tls) {
        return 1;
    }
    return if is_tls_rx_recoverable(hs) { 0 } else { -1 };
}

fn maybe_enter_h2_multiplex(
    snap:   const state::RuntimeSnapshot&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) -> bool {
    let li = slot.listener_idx as i64;
    guard li >= 0 && li < snap.listeners.len else { return false; }
    guard snap.listeners[li].enable_h2 else { return false; }
    let alpn = tls::tls_endpoint_selected_alpn(slot.client_tls);
    guard alpn[..] == "h2" else { return false; }
    let sess = http2::h2_edge_open(
        dataplane::H2_EDGE_MAX_STREAMS_CAP, dataplane::H2_EDGE_INIT_WINDOW_BYTES,
    );
    guard sess.slot_idx >= 0 else {
        enter_closing_stage(slot, now_ns);
        return true;
    }
    slot.stage = dataplane::ConnStage.H2Multiplex;
    slot.h2_sess = sess;
    slot.h2_needs_step = true;
    slot.deadline_ns = calc_deadline_ns(now_ns, dataplane::CONN_DEFAULT_READ_MS);
    return true;
}

fn step_stage_tls_handshake(
    snap:   state::RuntimeSnapshot&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) {
    guard flush_raw_wire_buf(slot.client_fd, slot.client_tls_tx) && pump_client_rx(slot) else {
        enter_closing_stage(slot, now_ns);
        return;
    }
    for _ in 6 {
        let rc = step_server_tls_handshake_iter(snap, slot);
        if rc == 2 { continue; }
        if rc == 1 {
            if !maybe_enter_h2_multiplex(snap, slot, now_ns) {
                slot.stage = dataplane::ConnStage.ReadClientHead;
                slot.deadline_ns = calc_deadline_ns(now_ns, dataplane::CONN_DEFAULT_READ_MS);
            }
            return;
        }
        if rc == 0 { break; }
        enter_closing_stage(slot, now_ns);
        return;
    }
    if is_tls_handshake_eof_stalled(slot.client_tls, slot.client_eof, slot.client_tls_rx.len) {
        enter_closing_stage(slot, now_ns);
    }
}

fn handle_non_forward_decision(
    w:      dataplane::WorkerRuntime&,
    snap:   const state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) {
    let keep_clean_local = slot.req_head.keep_alive &&
        !snap.is_draining &&
        dec.status_code < 400 &&
        slot.req_head.body_mode == proxy::StreamBodyMode.FixedLength &&
        slot.req_head.content_length == 0;
    let r_name = resolve_snapshot_route_name(snap, dec.route_idx);
    let p_name = resolve_snapshot_pool_name(snap, dec.pool_idx);
    let l_name = resolve_listener_name(snap, slot.listener_idx, slot.listener_name[..]);
    guard slot.client_tx.try_append(dec.response_wire[..]) else {
        slot.access_logged = true;
        emit_access_log(
            w, snap, state::AccessLogProto.Http1, l_name, slot.client_ip[..],
            slot.req_head.method[..], slot.req_head.uri[..], dec.status_code,
            r_name, p_name, "", slot.bytes_sent, slot.req_start_ns, now_ns, "tx_overflow",
        );
        enter_closing_stage(slot, now_ns);
        return;
    }
    slot.bytes_sent = core::add_sat_u64(slot.bytes_sent, dec.response_wire.len as u64);
    slot.access_logged = true;
    emit_access_log(
        w, snap, state::AccessLogProto.Http1, l_name, slot.client_ip[..],
        slot.req_head.method[..], slot.req_head.uri[..], dec.status_code,
        r_name, p_name, "", slot.bytes_sent, slot.req_start_ns, now_ns,
        resolve_local_err_code(dec.action, dec.status_code),
    );
    if dec.status_code == 429 && dec.route_idx >= 0 {
        emit_slot_telemetry(
            w, dec.pool_idx, -1, slot.req_start_ns, 429,
            dataplane::TelemetryOutcomeFlag.RateLimited, 0, now_ns,
        );
    }
    slot.reenter_keepalive = keep_clean_local;
    slot.close_after_client_tx = !keep_clean_local;
    enter_closing_stage(slot, now_ns);
}

fn dispatch_forward_upstream(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) {
    if snap.is_draining {
        let live_cur = dataplane::worker_live_target_conns(w, dec.pool_idx, dec.target_idx);
        sync_pool_target_active_count(snap, dec.pool_idx, dec.target_idx, live_cur);
        let _ = queue_slot_local_error(snap, dec, slot, 503, "Service Unavailable");
        let l_name = resolve_listener_name(snap, slot.listener_idx, slot.listener_name[..]);
        slot.access_logged = true;
        emit_access_log(
            w, snap, state::AccessLogProto.Http1, l_name, slot.client_ip[..],
            slot.req_head.method[..], slot.req_head.uri[..], 503,
            resolve_snapshot_route_name(snap, dec.route_idx),
            resolve_snapshot_pool_name(snap, dec.pool_idx),
            "", slot.bytes_sent, slot.req_start_ns, now_ns, "draining",
        );
        slot.close_after_client_tx = true;
        enter_closing_stage(slot, now_ns);
        return;
    }
    let pi = dec.pool_idx as i64;
    let ri = dec.route_idx as i64;
    let ti = dec.target_idx as i64;
    guard pi >= 0 && pi < snap.pools.len && ri >= 0 && ri < snap.routes.len else {
        let _ = queue_slot_local_error(snap, dec, slot, 502, "Bad Gateway");
        emit_h1_slot_access_log(w, snap, slot, 502, "bad_gateway", now_ns);
        slot.close_after_client_tx = true;
        enter_closing_stage(slot, now_ns);
        return;
    }
    let pool_ref .= snap.pools[pi];
    guard ti >= 0 && ti < pool_ref.target_ids.len else {
        let _ = queue_slot_local_error(snap, dec, slot, 502, "Bad Gateway");
        emit_h1_slot_access_log(w, snap, slot, 502, "bad_gateway", now_ns);
        slot.close_after_client_tx = true;
        enter_closing_stage(slot, now_ns);
        return;
    }
    let rcfg .= snap.routes[ri];
    let tid .= pool_ref.target_ids[ti];
    slot.pool_idx = dec.pool_idx;
    slot.target_idx = dec.target_idx;
    slot.route_idx = dec.route_idx;
    slot.indices_orphaned = false;
    let _ = slot.pool_name.try_set(pool_ref.name[..]);
    let _ = slot.target_id.try_set(tid[..]);
    let _ = slot.route_name.try_set(rcfg.name[..]);
    slot.counted_target_active = true;
    slot.tried_target_mask = core::shl_sat_u64(1, dec.target_idx as u32) as u16;
    if pi < dataplane::TARGET_INDEX_CAP && ti < dataplane::TARGET_INDEX_CAP {
        let cur = w.target_active_conns[pi][ti];
        w.target_active_conns[pi][ti] = core::add_sat_i64(cur, 1) as i32;
    }

    slot.max_body_bytes = rcfg.max_body_bytes;
    if slot.req_head.body_mode == proxy::StreamBodyMode.FixedLength &&
        slot.max_body_bytes > 0 &&
        slot.req_head.content_length > slot.max_body_bytes {
        release_slot_target_active(w, snap, slot);
        let live_after = dataplane::worker_live_target_conns(w, slot.pool_idx, slot.target_idx);
        let _ = queue_slot_local_error(snap, dec, slot, 413, "Content Too Large");
        emit_h1_slot_access_log(w, snap, slot, 413, "body_too_large", now_ns);
        emit_slot_telemetry(
            w, slot.pool_idx, slot.target_idx, slot.req_start_ns, 413,
            dataplane::TelemetryOutcomeFlag.Normal, live_after, now_ns,
        );
        slot.close_after_client_tx = true;
        enter_closing_stage(slot, now_ns);
        return;
    }

    guard slot.upstream_tx.try_append(dec.upstream_head[..]) else {
        release_slot_target_active(w, snap, slot);
        emit_h1_slot_access_log(w, snap, slot, 502, "upstream_tx_full", now_ns);
        enter_closing_stage(slot, now_ns);
        return;
    }
    slot.allow_retry_connect = dec.allow_retry_connect;
    slot.max_retries = rcfg.retry_idempotent_on_connect_fail;
    slot.retry_count = 0;
    slot.interim_1xx_count = 0;
    slot.upstream_wrote_any = false;
    slot.resp_head_parsed = false;
    slot.resp_head_sent = false;
    slot.client_keep_alive = slot.req_head.keep_alive && !snap.is_draining;
    slot.upstream_keep_alive = false;
    slot.is_ws_upgrade = dec.is_ws_upgrade;
    slot.disable_buffering = dec.disable_buffering;
    slot.req_body_bytes_relayed = 0;
    slot.relay = proxy::relay_init(
        slot.req_head.body_mode, slot.req_head.content_length, proxy::StreamBodyMode.UntilEof, 0,
    );
    let c_ms = resolve_pool_timeout_ms(snap, slot, dataplane::PoolTimeoutKind.Connect);
    slot.deadline_ns = calc_deadline_ns(now_ns, c_ms);
    slot.stage = dataplane::ConnStage.ConnectUpstream;
}

fn step_stage_read_client_head(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) {
    let li = slot.listener_idx as i64;
    if li < 0 || li >= snap.listeners.len {
        enter_closing_stage(slot, now_ns);
        return;
    }
    if slot.client_rx.len == 0 && slot.client_eof {
        enter_closing_stage(slot, now_ns);
        return;
    }
    var body_off: i64 = 0;
    let parse_rc = dataplane::parse_http1_request_head(
        slot.client_rx[..],
        snap.runtime.max_header_bytes,
        slot.client_ip[..],
        slot.has_client_tls,
        slot.req_head,
        body_off,
    );
    if parse_rc == dataplane::H1_PARSE_INCOMPLETE {
        if slot.client_eof {
            enter_closing_stage(slot, now_ns);
        }
        return;
    }
    if parse_rc == dataplane::H1_PARSE_ERROR {
        let sc = if slot.req_head.error_status > 0 { slot.req_head.error_status } else { 400 };
        let _ = queue_slot_local_error(snap, dec, slot, sc, rfc::status_phrase(sc));
        emit_h1_slot_access_log(
            w, snap, slot, sc, resolve_local_err_code(dataplane::CoreAction.RespondError, sc), now_ns,
        );
        slot.close_after_client_tx = true;
        enter_closing_stage(slot, now_ns);
        return;
    }

    slot.client_rx.compact_wire_buffer(body_off);
    slot.req_start_ns = now_ns;
    dataplane::reset_core_decision(dec);
    guard li < snap.listeners.len else {
        enter_closing_stage(slot, now_ns);
        return;
    }
    let _ = dataplane::evaluate_request_core(
        snap, w.limiters, snap.listeners[li], slot.req_head, now_ns, dec,
    );
    if dec.action != dataplane::CoreAction.ForwardUpstream {
        handle_non_forward_decision(w, snap, dec, slot, now_ns);
        return;
    }
    dispatch_forward_upstream(w, snap, dec, slot, now_ns);
}

fn init_tcp_stream_accept_slot(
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
    let worker_cap = calc_worker_target_cap(pool.max_conns_per_target, snap.runtime.workers);
    guard has_selectable_target(pool.cluster, worker_cap) else { return false; }

    slot.is_tcp_stream = true;
    slot.send_proxy_v2 = lcfg.proxy_protocol_v2;
    slot.tcp_dst_port = lcfg.bind_port;
    slot.pool_idx = p_idx;
    slot.target_idx = -1;
    slot.route_idx = -1;
    slot.indices_orphaned = false;
    let _ = slot.pool_name.try_set(pool.name[..]);
    let _ = slot.req_head.method.try_set("TCP");
    slot.upstream_keep_alive = false;
    slot.client_keep_alive = false;
    slot.allow_retry_connect = true;
    slot.max_retries = 2;
    slot.req_start_ns = now_ns;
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
    var sel_cluster = proxy::UpstreamCluster { .. };
    guard init_masked_retry_cluster(
        pool_cfg, slot.tried_target_mask, worker_cap, sel_cluster,
    ) else {
        return false;
    }

    var hash_key: u8[..64] = [];
    if sel_cluster.policy == proxy::LbPolicy.ConsistentHash {
        let key_in: const u8[:] = if slot.client_ip.len > 0 { slot.client_ip[..] } else { "unknown" };
        let _ = hash_key.try_set(key_in);
    }
    let chosen, ok_sel = proxy::select_upstream_with_key(sel_cluster, hash_key[..]);
    let ti = chosen as i64;
    guard ok_sel && ti >= 0 && ti < pool_cfg.cluster.targets.len &&
        ti < pool_cfg.target_ids.len else {
        return false;
    }

    sync_selected_cluster_state(pool_cfg.cluster, sel_cluster, chosen);
    slot.target_idx = chosen;
    let tid .= pool_cfg.target_ids[ti];
    let _ = slot.target_id.try_set(tid[..]);
    slot.counted_target_active = true;
    slot.tried_target_mask |= core::shl_sat_u64(1, chosen as u32) as u16;
    if pi < dataplane::TARGET_INDEX_CAP && ti < dataplane::TARGET_INDEX_CAP {
        let cur = w.target_active_conns[pi][ti];
        let nxt = core::add_sat_i64(cur, 1) as i32;
        w.target_active_conns[pi][ti] = nxt;
        sync_pool_target_active_count(snap, slot.pool_idx, chosen, nxt);
        emit_slot_telemetry(
            w, slot.pool_idx, chosen, slot.req_start_ns, 0,
            dataplane::TelemetryOutcomeFlag.Normal, nxt, now_ns,
        );
    }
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
        guard dataplane::encode_proxy_protocol_v2(
            slot.client_ip[..], slot.tcp_dst_port, slot.upstream_tx,
        ) else {
            emit_h1_slot_access_log(w, snap, slot, 502, "proxy_v2_overflow", now_ns);
            close_slot_upstream(w, snap, slot, dataplane::UpstreamEndMode.AbortFailure, now_ns);
            enter_closing_stage(slot, now_ns);
            return;
        }
    }
    slot.resp_head_parsed = true;
    slot.resp_head_sent = true;
    slot.last_resp_status = 200;
    slot.relay = proxy::relay_init(
        proxy::StreamBodyMode.RawTunnel, 0, proxy::StreamBodyMode.RawTunnel, 0,
    );
    let pi = slot.pool_idx as i64;
    let ti = slot.target_idx as i64;
    if !slot.indices_orphaned && pi >= 0 && pi < snap.pools.len &&
        ti >= 0 && ti < snap.pools[pi].cluster.targets.len {
        proxy::record_upstream_success(snap.pools[pi].cluster, slot.target_idx);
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

fn handle_upstream_connect_failure(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) {
    let failed_pool = slot.pool_idx;
    let failed_target = slot.target_idx;
    let was_orphaned = slot.indices_orphaned;
    close_slot_upstream(w, snap, slot, dataplane::UpstreamEndMode.AbortFailure, now_ns);
    let pi = failed_pool as i64;
    let ti = failed_target as i64;
    if !was_orphaned && pi >= 0 && pi < snap.pools.len &&
        ti >= 0 && ti < snap.pools[pi].cluster.targets.len {
        proxy::record_upstream_failure(snap.pools[pi].cluster, failed_target);
    }

    let live_after = dataplane::worker_live_target_conns(w, failed_pool, failed_target);
    let can_retry = !was_orphaned &&
        slot.allow_retry_connect &&
        !slot.upstream_wrote_any &&
        slot.retry_count < slot.max_retries;
    if can_retry {
        emit_slot_telemetry(
            w, failed_pool, failed_target, slot.req_start_ns, 0,
            dataplane::TelemetryOutcomeFlag.PassiveFailure, live_after, now_ns,
        );
        slot.retry_count = core::add_sat_u64(slot.retry_count, 1) as u8;
        let retry_ok = if slot.is_tcp_stream {
            slot.upstream_tx.clear();
            slot.target_idx = -1;
            select_tcp_stream_target(w, snap, slot, now_ns)
        } else {
            dataplane::select_retry_upstream_target(w, snap, slot, now_ns)
        };
        if retry_ok {
            let c_ms = resolve_pool_timeout_ms(snap, slot, dataplane::PoolTimeoutKind.Connect);
            slot.deadline_ns = calc_deadline_ns(now_ns, c_ms);
            slot.stage = dataplane::ConnStage.ConnectUpstream;
            return;
        }
    }

    if !was_orphaned {
        emit_slot_telemetry(
            w, failed_pool, failed_target, slot.req_start_ns, 502,
            dataplane::TelemetryOutcomeFlag.PassiveFailure, live_after, now_ns,
        );
    }
    emit_h1_slot_access_log(w, snap, slot, 502, "upstream_connect_fail", now_ns);
    if !slot.is_tcp_stream {
        let _ = queue_slot_local_error(snap, dec, slot, 502, "Bad Gateway");
        slot.close_after_client_tx = true;
    }
    enter_closing_stage(slot, now_ns);
}

fn finish_upstream_tcp_connect(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    dec:      dataplane::CoreDecision&,
    slot:     dataplane::ConnSlot&,
    target:   const proxy::UpstreamTarget&,
    write_ms: u64,
    now_ns:   u64,
) {
    slot.upstream_writable = false;
    if slot.is_tcp_stream {
        enter_tcp_stream_tunnel(w, snap, slot, now_ns);
        return;
    }
    if target.use_tls {
        let ep, ok_tls = open_client_tls_for_target(w, target);
        if !ok_tls {
            handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
            return;
        }
        slot.has_upstream_tls = true;
        slot.upstream_tls = ep;
        slot.stage = dataplane::ConnStage.UpstreamTlsHandshake;
    } else {
        slot.stage = dataplane::ConnStage.SendUpstreamHead;
    }
    slot.deadline_ns = calc_deadline_ns(
        now_ns, if write_ms > 0 { write_ms } else { dataplane::CONN_DEFAULT_WRITE_MS },
    );
}

fn begin_fresh_upstream_dial(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    dec:      dataplane::CoreDecision&,
    slot:     dataplane::ConnSlot&,
    target:   const proxy::UpstreamTarget&,
    write_ms: u64,
    now_ns:   u64,
) {
    if !slot.is_tcp_stream {
        let pooled_fd, pooled_cid, pool_hit = try_acquire_pooled_upstream(w, target, now_ns);
        if pool_hit {
            slot.upstream_fd = pooled_fd;
            slot.upstream_pool_conn_id = pooled_cid;
            slot.stage = dataplane::ConnStage.SendUpstreamHead;
            slot.deadline_ns = calc_deadline_ns(
                now_ns, if write_ms > 0 { write_ms } else { dataplane::CONN_DEFAULT_WRITE_MS },
            );
            return;
        }
    }
    var cstate: i32 = 0;
    let fd = net::tcp_connect_begin(target.host[..], target.port, cstate);
    if fd <= 0 || cstate < 0 {
        handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
        return;
    }
    let _ = net::tcp_set_nonblocking(fd, true);
    let _ = net::tcp_set_nodelay(fd, true);
    slot.upstream_fd = fd;
    slot.upstream_pool_conn_id = -1;
    if cstate == 0 {
        finish_upstream_tcp_connect(w, snap, dec, slot, target, write_ms, now_ns);
    }
}

fn step_stage_connect_upstream(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) {
    let pi = slot.pool_idx as i64;
    guard !slot.indices_orphaned && pi >= 0 && pi < snap.pools.len else {
        handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
        return;
    }
    if slot.is_tcp_stream && slot.target_idx < 0 {
        guard select_tcp_stream_target(w, snap, slot, now_ns) else {
            emit_h1_slot_access_log(w, snap, slot, 503, "no_target", now_ns);
            enter_closing_stage(slot, now_ns);
            return;
        }
    }
    guard pi < snap.pools.len else {
        handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
        return;
    }
    let pool_cfg .= snap.pools[pi];
    let ti = slot.target_idx as i64;
    guard ti >= 0 && ti < pool_cfg.cluster.targets.len else {
        handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
        return;
    }
    let target .= pool_cfg.cluster.targets[ti];
    let w_ms = pool_cfg.timeouts.write_ms;
    slot.upstream_use_tls = target.use_tls;

    if slot.upstream_fd < 0 {
        begin_fresh_upstream_dial(w, snap, dec, slot, target, w_ms, now_ns);
        return;
    }
    if slot.upstream_err || slot.upstream_hup {
        handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
        return;
    }
    if slot.upstream_writable {
        let poll_rc = net::tcp_connect_poll(slot.upstream_fd);
        if poll_rc < 0 {
            handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
        } else if poll_rc == 0 {
            finish_upstream_tcp_connect(w, snap, dec, slot, target, w_ms, now_ns);
        }
    }
}

fn step_upstream_tls_handshake_iter(slot: dataplane::ConnSlot&) -> i32 {
    if !tls::tls_endpoint_is_established(slot.upstream_tls) {
        let hs = tls::tls_endpoint_step_handshake(slot.upstream_tls);
        guard flush_upstream_tls_handshake_tx(slot) else { return -1; };
        if slot.upstream_tls_rx.len > 0 && !pump_upstream_rx(slot) {
            return -1;
        }
        if !tls::tls_endpoint_is_established(slot.upstream_tls) {
            return if is_tls_rx_recoverable(hs) { 0 } else { -1 };
        }
    }
    guard flush_upstream_tls_handshake_tx(slot) else { return -1; };
    if slot.upstream_tls_tx.len == 0 && tls::tls_endpoint_pending_wire(slot.upstream_tls) == 0 {
        return 1;
    }
    return 0;
}

fn step_stage_upstream_tls_handshake(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) {
    guard flush_upstream_tls_handshake_tx(slot) && pump_upstream_rx(slot) else {
        handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
        return;
    }
    for _ in 6 {
        let rc = step_upstream_tls_handshake_iter(slot);
        if rc == 1 {
            let w_ms = resolve_pool_timeout_ms(snap, slot, dataplane::PoolTimeoutKind.Write);
            slot.deadline_ns = calc_deadline_ns(now_ns, w_ms);
            slot.stage = dataplane::ConnStage.SendUpstreamHead;
            return;
        }
        if rc == 0 { break; }
        handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
        return;
    }
    if is_tls_handshake_eof_stalled(slot.upstream_tls, slot.upstream_eof, slot.upstream_tls_rx.len) {
        handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
    }
}

fn step_stage_send_upstream_head(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) {
    guard flush_upstream_tx(slot) else {
        let p_idx = slot.pool_idx;
        let t_idx = slot.target_idx;
        let orphaned = slot.indices_orphaned;
        close_slot_upstream(w, snap, slot, dataplane::UpstreamEndMode.AbortFailure, now_ns);
        if !orphaned {
            let live_after = dataplane::worker_live_target_conns(w, p_idx, t_idx);
            emit_slot_telemetry(
                w, p_idx, t_idx, slot.req_start_ns, 502,
                dataplane::TelemetryOutcomeFlag.PassiveFailure, live_after, now_ns,
            );
        }
        let _ = queue_slot_local_error(snap, dec, slot, 502, "Bad Gateway");
        emit_h1_slot_access_log(w, snap, slot, 502, "upstream_write_fail", now_ns);
        slot.close_after_client_tx = true;
        enter_closing_stage(slot, now_ns);
        return;
    }
    let pending_wire = if slot.has_upstream_tls {
        core::add_sat_i64(slot.upstream_tls_tx.len, tls::tls_endpoint_pending_wire(slot.upstream_tls))
    } else {
        0
    };
    if slot.upstream_tx.len == 0 && pending_wire == 0 {
        let r_ms = resolve_pool_timeout_ms(snap, slot, dataplane::PoolTimeoutKind.Read);
        slot.deadline_ns = calc_deadline_ns(now_ns, r_ms);
        slot.stage = dataplane::ConnStage.RelayBody;
    }
}

fn fail_exchange_with_502(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) {
    let p_idx = slot.pool_idx;
    let t_idx = slot.target_idx;
    let orphaned = slot.indices_orphaned;
    close_slot_upstream(w, snap, slot, dataplane::UpstreamEndMode.AbortFailure, now_ns);
    let pi = p_idx as i64;
    let ti = t_idx as i64;
    if !orphaned && pi >= 0 && pi < snap.pools.len &&
        ti >= 0 && ti < snap.pools[pi].cluster.targets.len {
        proxy::record_upstream_failure(snap.pools[pi].cluster, t_idx);
        let live_after = dataplane::worker_live_target_conns(w, p_idx, t_idx);
        emit_slot_telemetry(
            w, p_idx, t_idx, slot.req_start_ns, 502,
            dataplane::TelemetryOutcomeFlag.PassiveFailure, live_after, now_ns,
        );
    }
    if !slot.resp_head_sent {
        let _ = queue_slot_local_error(snap, dec, slot, 502, "Bad Gateway");
        emit_h1_slot_access_log(w, snap, slot, 502, "upstream_err", now_ns);
        slot.close_after_client_tx = true;
    } else {
        emit_h1_slot_access_log(w, snap, slot, slot.last_resp_status, "upstream_abort", now_ns);
    }
    enter_closing_stage(slot, now_ns);
}

// Parses a single HTTP/1.x upstream response head block using a local `OverflowArena`
// so multi-threaded workers never touch the global `EMPTY_OVERFLOW_ARENA`.
// Returns `1` on a complete 1xx or final head, `0` when incomplete, or `-1` on error.
//
// Example:
//   raw = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", method = "GET"
//   returns: 1, out_res.status_code = 200, out_res.body_offset = 38
fn parse_upstream_head_for_worker(
    raw:     const u8[:],
    method:  const u8[:],
    out_res: proxy::UpstreamHeadResult&,
) -> i32 {
    out_res = proxy::UpstreamHeadResult { .. };
    var tmp_hdrs = http::HeaderMap { .. };
    var tmp_arena = http::OverflowArena { .. };
    defer http::reset_overflow_arena(tmp_arena);

    let hdr_end = core::fast_find_crlfcrlf(raw);
    guard hdr_end >= 0 else {
        return if raw.len <= 16384 { 0 } else { -1 };
    }
    let local_end = core::add_sat_i64(hdr_end, 4);
    guard local_end > 0 && local_end <= raw.len && local_end <= 16384 else { return -1; };

    let err = http::parse_response_headers_with_overflow(
        raw[..local_end], tmp_hdrs, tmp_arena, false,
    );
    guard err == http::HeaderParseError.None &&
        tmp_arena.spill_entries.len == 0 &&
        tmp_arena.spill_raw.len == 0 else {
        out_res = proxy::UpstreamHeadResult { .. };
        return -1;
    }
    let sc = tmp_hdrs.status_code;
    if proxy::is_interim_1xx_status(sc) {
        // RFC 9112 Section 6.3: Message Body Length - 1xx responses MUST NOT carry TE or CL.
        guard !http::has_header(tmp_hdrs, "transfer-encoding") &&
            !http::has_header(tmp_hdrs, "content-length") else {
            return -1;
        }
        out_res.status_code = sc;
        out_res.headers = tmp_hdrs;
        out_res.body_offset = local_end;
        return 1;
    }

    let empty_hints = http::EarlyHintsResponse { .. };
    guard proxy::finalize_upstream_head(
        tmp_hdrs, sc, method, empty_hints, false, local_end, out_res,
    ) else {
        out_res = proxy::UpstreamHeadResult { .. };
        return -1;
    }
    return 1;
}

fn enter_ws_tunnel_stage(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    up_res: const proxy::UpstreamHeadResult&,
    now_ns: u64,
) -> bool {
    slot.client_keep_alive = false;
    slot.upstream_keep_alive = false;
    var altsvc: u8[..64] = [];
    resolve_slot_altsvc_val(snap, slot, altsvc);
    let tx_before = slot.client_tx.len;
    guard serialize_proxy_response_head(
        up_res, slot.req_head, dec, resolve_via_name(snap), false, slot.client_tx, altsvc[..],
    ) else {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }
    let hdr_bytes = core::sub_sat_i64(slot.client_tx.len, tx_before);
    slot.bytes_sent = core::add_sat_u64(slot.bytes_sent, hdr_bytes as u64);
    slot.resp_head_parsed = true;
    slot.resp_head_sent = true;
    slot.relay = proxy::relay_init(
        proxy::StreamBodyMode.RawTunnel, 0, proxy::StreamBodyMode.RawTunnel, 0,
    );
    if !slot.indices_orphaned {
        let live = dataplane::worker_live_target_conns(w, slot.pool_idx, slot.target_idx);
        emit_slot_telemetry(
            w, slot.pool_idx, slot.target_idx, slot.req_start_ns, 101,
            dataplane::TelemetryOutcomeFlag.Normal, live, now_ns,
        );
    }
    slot.stage = dataplane::ConnStage.WsTunnel;
    let idle_ms = resolve_pool_timeout_ms(snap, slot, dataplane::PoolTimeoutKind.Idle);
    slot.deadline_ns = calc_deadline_ns(now_ns, idle_ms);
    return true;
}

fn setup_final_upstream_relay(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    up_res: const proxy::UpstreamHeadResult&,
    now_ns: u64,
) -> bool {
    let is_head = slot.req_head.method[..].eq_ascii_fold("HEAD");
    let is_empty = rfc::is_empty_body_status(up_res.status_code);
    var r_mode = proxy::StreamBodyMode.UntilEof;
    var r_len: i64 = 0;
    if is_head || is_empty {
        r_mode = proxy::StreamBodyMode.FixedLength;
    } else if up_res.is_chunked {
        r_mode = proxy::StreamBodyMode.Chunked;
    } else if up_res.content_length >= 0 {
        r_mode = proxy::StreamBodyMode.FixedLength;
        r_len = up_res.content_length;
    } else {
        slot.client_keep_alive = false;
        slot.upstream_keep_alive = false;
    }
    if r_mode != proxy::StreamBodyMode.UntilEof {
        slot.upstream_keep_alive = up_res.keep_alive && !slot.upstream_use_tls && !slot.indices_orphaned;
    }
    var altsvc: u8[..64] = [];
    resolve_slot_altsvc_val(snap, slot, altsvc);
    let tx_before = slot.client_tx.len;
    guard serialize_proxy_response_head(
        up_res, slot.req_head, dec, resolve_via_name(snap), slot.client_keep_alive,
        slot.client_tx, altsvc[..],
    ) else {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }
    let hdr_bytes = core::sub_sat_i64(slot.client_tx.len, tx_before);
    slot.bytes_sent = core::add_sat_u64(slot.bytes_sent, hdr_bytes as u64);
    slot.resp_head_parsed = true;
    slot.resp_head_sent = true;
    slot.relay.resp_mode = r_mode;
    slot.relay.resp_remaining = if r_mode == proxy::StreamBodyMode.FixedLength { r_len } else { 0 };
    slot.relay.resp_done = r_mode == proxy::StreamBodyMode.FixedLength && r_len == 0;
    return true;
}

fn apply_parsed_upstream_head(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    up_res: const proxy::UpstreamHeadResult&,
    now_ns: u64,
) -> bool {
    if up_res.is_upgrade_101 && !slot.is_ws_upgrade {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }

    slot.upstream_rx.compact_wire_buffer(up_res.body_offset);
    slot.last_resp_status = up_res.status_code;
    if up_res.is_upgrade_101 || up_res.is_sse || up_res.accel.disable_buffering {
        slot.disable_buffering = true;
    }
    if up_res.is_upgrade_101 {
        return enter_ws_tunnel_stage(w, snap, dec, slot, up_res, now_ns);
    }
    return setup_final_upstream_relay(w, snap, dec, slot, up_res, now_ns);
}

fn forward_interim_1xx_head(
    w:            dataplane::WorkerRuntime&,
    snap:         state::RuntimeSnapshot&,
    dec:          dataplane::CoreDecision&,
    slot:         dataplane::ConnSlot&,
    raw_head_len: i64,
    now_ns:       u64,
) -> bool {
    guard slot.interim_1xx_count < dataplane::CONN_MAX_INTERIM_1XX else {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }
    guard raw_head_len >= 0 && raw_head_len <= slot.upstream_rx.len else {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }
    slot.interim_1xx_count = core::add_sat_u64(slot.interim_1xx_count, 1) as u8;
    guard slot.client_tx.try_append(slot.upstream_rx[..raw_head_len]) else {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }
    slot.bytes_sent = core::add_sat_u64(slot.bytes_sent, raw_head_len as u64);
    slot.upstream_rx.compact_wire_buffer(raw_head_len);
    guard flush_client_tx(slot) else {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }
    return true;
}

fn try_parse_next_upstream_head(
    w:       dataplane::WorkerRuntime&,
    snap:    state::RuntimeSnapshot&,
    dec:     dataplane::CoreDecision&,
    slot:    dataplane::ConnSlot&,
    out_res: proxy::UpstreamHeadResult&,
    now_ns:  u64,
) -> i32 {
    if slot.upstream_rx.len == 0 {
        if slot.upstream_eof {
            fail_exchange_with_502(w, snap, dec, slot, now_ns);
            return -1;
        }
        return 0;
    }
    let n = parse_upstream_head_for_worker(
        slot.upstream_rx[..], slot.req_head.method[..], out_res,
    );
    if n == 0 {
        if slot.upstream_eof || slot.upstream_rx.len >= slot.upstream_rx.cap {
            fail_exchange_with_502(w, snap, dec, slot, now_ns);
            return -1;
        }
        return 0;
    }
    if n < 0 {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return -1;
    }
    return 1;
}

fn process_upstream_response_head(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) -> bool {
    for _ in 6 {
        var up_res = proxy::UpstreamHeadResult { .. };
        let rc = try_parse_next_upstream_head(w, snap, dec, slot, up_res, now_ns);
        if rc <= 0 {
            return rc == 0;
        }
        if proxy::is_interim_1xx_status(up_res.status_code) {
            guard forward_interim_1xx_head(w, snap, dec, slot, up_res.body_offset, now_ns) else {
                return false;
            }
            continue;
        }
        return apply_parsed_upstream_head(w, snap, dec, slot, up_res, now_ns);
    }
    fail_exchange_with_502(w, snap, dec, slot, now_ns);
    return false;
}
