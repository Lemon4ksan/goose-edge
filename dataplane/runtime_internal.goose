// SPDX-License-Identifier: Apache-2.0

// Internal shared dataplane runtime helpers: snapshot lookups, timers, telemetry, access logs, and slots.
namespace dataplane_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import state.state;
import .types;
import .runtime_types;

fn find_snapshot_listener_idx(snap: const state::RuntimeSnapshot&, name: const u8[:]) -> i32 {
    for &l, i in snap.listeners {
        if l.name[..] == name {
            return i as i32;
        }
    }
    return -1;
}

fn find_snapshot_pool_target_idx(pool: const state::SnapshotPool&, tid: const u8[:]) -> i32 {
    for &id, i in pool.target_ids {
        if id[..] == tid {
            return i as i32;
        }
    }
    return -1;
}

fn find_snapshot_route_idx(snap: const state::RuntimeSnapshot&, name: const u8[:]) -> i32 {
    for &r, i in snap.routes {
        if r.name[..] == name {
            return i as i32;
        }
    }
    return -1;
}

inline fn apply_poller_side_flags(
    ev:       const core::PollReadyEvent&,
    readable: bool&,
    writable: bool&,
    errored:  bool&,
    hup:      bool&,
) {
    if (ev.events & core::POLL_READ) != 0 || ev.is_eof { readable = true; }
    if (ev.events & core::POLL_WRITE) != 0 { writable = true; }
    if (ev.events & core::POLL_ERROR) != 0 { errored = true; }
    if (ev.events & core::POLL_HANGUP) != 0 { hup = true; }
}

fn clamp_deadline_poll_ms(deadline_ns: u64, now_ns: u64, min_ms: i64&) -> bool {
    if deadline_ns == 0 { return true; }
    if now_ns >= deadline_ns { return false; }
    let rem_ns = core::sub_sat_u64(deadline_ns, now_ns);
    let ceil_ns = core::add_sat_u64(rem_ns, 999999);
    let rem_ms = core::mulhi_u64(ceil_ns, dataplane::NS_TO_MS_MULHI_RECIP) as i64;
    if rem_ms < min_ms { min_ms = rem_ms; }
    return true;
}

fn calc_deadline_ns(now_ns: u64, timeout_ms: u64) -> u64 {
    if timeout_ms == 0 {
        return 0;
    }
    return core::add_sat_u64(now_ns, core::mul_sat_u64(timeout_ms, 1000000));
}

fn default_pool_timeout_ms(kind: dataplane::PoolTimeoutKind) -> u64 {
    match kind {
        Connect => { return dataplane::CONN_DEFAULT_CONNECT_MS; },
        Read => { return dataplane::CONN_DEFAULT_READ_MS; },
        Write => { return dataplane::CONN_DEFAULT_WRITE_MS; },
        Idle => { return dataplane::CONN_DEFAULT_IDLE_MS; },
    }
}

fn resolve_pool_timeout_ms_by_idx(
    snap:             const state::RuntimeSnapshot&,
    pool_idx:         i32,
    indices_orphaned: bool,
    kind:             dataplane::PoolTimeoutKind,
) -> u64 {
    let dflt = default_pool_timeout_ms(kind);
    let pi = pool_idx as i64;
    guard !indices_orphaned && pi >= 0 && pi < snap.pools.len else {
        return dflt;
    }
    let to .= snap.pools[pi].timeouts;
    let raw: u64 = match kind {
        Connect => to.connect_ms,
        Read => to.read_ms,
        Write => to.write_ms,
        Idle => to.idle_ms,
    };
    return if raw > 0 { raw } else { dflt };
}

fn resolve_pool_timeout_ms<S>(
    snap: const state::RuntimeSnapshot&,
    slot: const S&,
    kind: dataplane::PoolTimeoutKind,
) -> u64 {
    return resolve_pool_timeout_ms_by_idx(snap, slot.pool_idx, slot.indices_orphaned, kind);
}

fn calc_elapsed_rtt_us_clamped(start_ns: u64, now_ns: u64) -> u64 {
    if start_ns == 0 {
        return 0;
    }
    // Shift by 10 (1024 ns/unit) keeps telemetry RTT branch- and division-free.
    return core::sub_sat_u64(now_ns, start_ns) >> 10;
}

fn slot_deregister_client(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) {
    if slot.client_registered && slot.client_fd >= 0 {
        let _ = net::deregister_socket(w.poller, slot.client_fd as i32);
    }
    slot.client_registered = false;
    slot.client_interest = core::PollInterest.None;
}

fn slot_deregister_upstream<S>(w: dataplane::WorkerRuntime&, slot: S&) {
    if slot.upstream_registered && slot.upstream_fd >= 0 {
        let _ = net::deregister_socket(w.poller, slot.upstream_fd as i32);
    }
    slot.upstream_registered = false;
    slot.upstream_interest = core::PollInterest.None;
}

fn sync_pool_target_active_count(
    snap:     state::RuntimeSnapshot&,
    pool_idx: i32,
    t_idx:    i32,
    new_val:  i32,
) {
    let pi = pool_idx as i64;
    guard pi >= 0 && pi < snap.pools.len else { return; };
    let cl .= snap.pools[pi].cluster;
    let ti = t_idx as i64;
    guard ti >= 0 && ti < cl.targets.len else { return; };
    cl.targets[ti].active_conns = max(0, new_val);
}

fn release_slot_target_active<S>(
    w:    dataplane::WorkerRuntime&,
    snap: state::RuntimeSnapshot&,
    slot: S&,
) {
    guard slot.counted_target_active else { return; };
    slot.counted_target_active = false;
    guard !slot.indices_orphaned else { return; };
    let p_idx = slot.pool_idx;
    let t_idx = slot.target_idx;
    let pi = p_idx as i64;
    let ti = t_idx as i64;
    guard pi >= 0 && pi < dataplane::TARGET_INDEX_CAP else { return; };
    guard ti >= 0 && ti < dataplane::TARGET_INDEX_CAP else { return; };
    let cur = w.target_active_conns[pi][ti];
    let nxt = max(0, core::sub_sat_i64(cur, 1)) as i32;
    w.target_active_conns[pi][ti] = nxt;
    sync_pool_target_active_count(snap, p_idx, t_idx, nxt);
}

fn release_or_park_upstream_fd<S>(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   S&,
    mode:   dataplane::UpstreamEndMode,
    now_ns: u64,
) {
    if slot.upstream_pool_conn_id >= 0 {
        if mode == dataplane::UpstreamEndMode.ReleaseToPool {
            let _ = net::release_connection(
                w.upstream_pool, slot.upstream_pool_conn_id, now_ns as i64,
            );
        } else {
            let _ = net::close_pooled_connection(w.upstream_pool, slot.upstream_pool_conn_id);
        }
        slot.upstream_pool_conn_id = -1;
        return;
    }
    let pi = slot.pool_idx as i64;
    let ti = slot.target_idx as i64;
    guard mode == dataplane::UpstreamEndMode.ReleaseToPool
        && !slot.indices_orphaned
        && !slot.upstream_use_tls
        && !slot.has_upstream_tls
        && pi >= 0
        && pi < snap.pools.len else {
        net::tcp_close(slot.upstream_fd);
        return;
    }
    let cl .= snap.pools[pi].cluster;
    guard ti >= 0 && ti < cl.targets.len else {
        net::tcp_close(slot.upstream_fd);
        return;
    }
    let key = proxy_internal::build_upstream_pool_key(cl.targets[ti]);
    let _ = net::reclaim_idle_origin_groups(w.upstream_pool);
    let cid = net::register_connection(
        w.upstream_pool,
        key,
        net::NegotiatedProtocol.Http11,
        net::Transport.Tcp { fd: slot.upstream_fd },
        "",
        1,
        now_ns as i64,
        net::RespectLimits.Disabled,
    );
    if cid > 0 {
        let _ = net::release_connection(w.upstream_pool, cid, now_ns as i64);
    } else {
        net::tcp_close(slot.upstream_fd);
    }
}

fn close_slot_upstream<S>(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   S&,
    mode:   dataplane::UpstreamEndMode,
    now_ns: u64,
) {
    slot_deregister_upstream(w, slot);
    if slot.has_upstream_tls {
        let _ = tls::tls_endpoint_shutdown(slot.upstream_tls);
        tls::tls_endpoint_close(slot.upstream_tls);
        slot.has_upstream_tls = false;
    }
    if slot.upstream_fd >= 0 {
        release_or_park_upstream_fd(w, snap, slot, mode, now_ns);
        slot.upstream_fd = -1;
    }
    release_slot_target_active(w, snap, slot);
    core::secure_zeroize_slice(slot.upstream_rx[..]);
    core::secure_zeroize_slice(slot.upstream_tx[..]);
    core::secure_zeroize_slice(slot.upstream_tls_rx[..]);
    core::secure_zeroize_slice(slot.upstream_tls_tx[..]);
    slot.upstream_rx.clear();
    slot.upstream_tx.clear();
    slot.upstream_tls_rx.clear();
    slot.upstream_tls_tx.clear();
    slot.upstream_tls = tls::TlsEndpoint { .. };
    slot.upstream_eof = false;
    slot.upstream_readable = false;
    slot.upstream_writable = false;
    slot.upstream_err = false;
    slot.upstream_hup = false;
    slot.upstream_tls_more_in = false;
}

fn emit_slot_telemetry(
    w:            dataplane::WorkerRuntime&,
    pool_idx:     i32,
    target_idx:   i32,
    req_start_ns: u64,
    status_code:  i32,
    outcome:      dataplane::TelemetryOutcomeFlag,
    active_snap:  i32,
    now_ns:       u64,
) {
    guard pool_idx >= 0 else { return; };
    let is_status = status_code > 0 || outcome != dataplane::TelemetryOutcomeFlag.Normal;
    let req_delta: u64 = if is_status { 1 } else { 0 };
    let s2:        u64 = if status_code >= 200 && status_code < 300 { 1 } else { 0 };
    let s4:        u64 = if status_code >= 400 && status_code < 500 { 1 } else { 0 };
    let s5:        u64 = if status_code >= 500 { 1 } else { 0 };
    let rl:        u64 = if outcome == dataplane::TelemetryOutcomeFlag.RateLimited { 1 } else { 0 };
    let raw_us = calc_elapsed_rtt_us_clamped(req_start_ns, now_ns);
    let batch = state::TelemetryBatch {
        worker_id:             w.worker_id,
        pool_idx:              pool_idx,
        target_idx:            target_idx,
        requests_delta:        req_delta,
        status_2xx_delta:      s2,
        status_4xx_delta:      s4,
        status_5xx_delta:      s5,
        rate_limited_delta:    rl,
        active_conns_snapshot: active_snap,
        last_rtt_us:           min(raw_us, 0xFFFFFFFF) as u32,
        passive_failure:       outcome == dataplane::TelemetryOutcomeFlag.PassiveFailure,
    };
    guard w.telem_queue.len < 4096 else { return; };
    w.telem_queue.push(batch);
}

fn set_bounded_log_str<B>(dst: B&, src: const u8[:]) {
    let take = min(src.len, dst.cap);
    guard take > 0 && take <= src.len else {
        dst.clear();
        return;
    }
    let _ = dst.try_set(src[..take]);
}

fn resolve_listener_name(
    snap:         const state::RuntimeSnapshot&,
    listener_idx: i32,
    cached:       const u8[:],
) -> const u8[:] {
    let li = listener_idx as i64;
    if li >= 0 && li < snap.listeners.len {
        let l .= snap.listeners[li];
        return l.name[..];
    }
    return cached;
}

fn resolve_snapshot_route_name(
    snap:      const state::RuntimeSnapshot&,
    route_idx: i32,
) -> const u8[:] {
    let ri = route_idx as i64;
    if ri >= 0 && ri < snap.routes.len {
        let r .= snap.routes[ri];
        return r.name[..];
    }
    return "";
}

fn resolve_snapshot_pool_name(
    snap:     const state::RuntimeSnapshot&,
    pool_idx: i32,
) -> const u8[:] {
    let pi = pool_idx as i64;
    if pi >= 0 && pi < snap.pools.len {
        let p .= snap.pools[pi];
        return p.name[..];
    }
    return "";
}

fn resolve_local_err_code(action: dataplane::CoreAction, status_code: i32) -> const u8[:] {
    if action == dataplane::CoreAction.ServeAcme ||
        action == dataplane::CoreAction.RedirectHttps ||
        status_code < 400 {
        return "";
    }
    return match status_code {
        400 => "bad_request",
        404 => "no_route",
        405 => "method_not_allowed",
        413 => "body_too_large",
        417 => "expect_failed",
        429 => "rate_limited",
        431 => "hdr_too_large",
        500 => "internal_err",
        502 => "bad_gateway",
        503 => "unavailable",
        504 => "gateway_timeout",
        _ => "local_error",
    };
}

// Appends one structured access-log entry to `w.access_log_queue` if permitted by `log_level`
// and queue capacity (< 1024). Drops silently on full queue to avoid dataplane backpressure.
fn emit_access_log(
    w:            dataplane::WorkerRuntime&,
    snap:         const state::RuntimeSnapshot&,
    proto:        state::AccessLogProto,
    listener:     const u8[:],
    client_ip:    const u8[:],
    method:       const u8[:],
    raw_uri:      const u8[:],
    status_code:  i32,
    route:        const u8[:],
    pool:         const u8[:],
    target:       const u8[:],
    bytes_sent:   u64,
    req_start_ns: u64,
    now_ns:       u64,
    err_code:     const u8[:],
) {
    guard state::should_emit_access_log(
        snap.runtime.log_level[..], status_code, err_code.len > 0,
    ) else {
        return;
    }
    guard w.access_log_queue.len < dataplane::MAX_WORKER_ACCESS_LOG_QUEUE else { return; }

    let clean_path = state::strip_query_for_access_log(raw_uri);
    let lat_us = calc_elapsed_rtt_us_clamped(req_start_ns, now_ns);
    var entry = state::AccessLogEntry {
        ts_sec:      core::now().unix(),
        worker_id:   w.worker_id,
        proto:       proto,
        status_code: status_code,
        latency_us:  min(lat_us, 0xFFFFFFFF) as u32,
        bytes_sent:  bytes_sent,
        ..
    };
    set_bounded_log_str(entry.client_ip, client_ip);
    set_bounded_log_str(entry.listener, listener);
    set_bounded_log_str(entry.method, method);
    set_bounded_log_str(entry.path, clean_path);
    set_bounded_log_str(entry.route, route);
    set_bounded_log_str(entry.pool, pool);
    set_bounded_log_str(entry.target, target);
    set_bounded_log_str(entry.err_code, err_code);
    w.access_log_queue.push(entry);
}

fn emit_h1_slot_access_log(
    w:           dataplane::WorkerRuntime&,
    snap:        const state::RuntimeSnapshot&,
    slot:        dataplane::ConnSlot&,
    status_code: i32,
    err_code:    const u8[:],
    now_ns:      u64,
) {
    guard !slot.access_logged else { return; }
    slot.access_logged = true;
    let l_name = resolve_listener_name(snap, slot.listener_idx, slot.listener_name[..]);
    let proto = if slot.is_tcp_stream {
        state::AccessLogProto.Tcp
    } else {
        state::AccessLogProto.Http1
    };
    emit_access_log(
        w, snap, proto, l_name, slot.client_ip[..],
        slot.req_head.method[..], slot.req_head.uri[..], status_code,
        slot.route_name[..], slot.pool_name[..], slot.target_id[..],
        slot.bytes_sent, slot.req_start_ns, now_ns, err_code,
    );
}

fn emit_h1_abort_access_log(
    w:        dataplane::WorkerRuntime&,
    snap:     const state::RuntimeSnapshot&,
    slot:     dataplane::ConnSlot&,
    err_code: const u8[:],
    now_ns:   u64,
) {
    guard slot.req_start_ns > 0 && !slot.access_logged else { return; }
    let sc = if slot.resp_head_sent { slot.last_resp_status } else { 0 };
    emit_h1_slot_access_log(w, snap, slot, sc, err_code, now_ns);
}

fn reset_slot_request_state(slot: dataplane::ConnSlot&) {
    dataplane::reset_proxy_request_head(slot.req_head);
    slot.relay = proxy::StreamRelayState { .. };
    slot.pool_idx = -1;
    slot.target_idx = -1;
    slot.route_idx = -1;
    slot.pool_name.clear();
    slot.target_id.clear();
    slot.route_name.clear();
    slot.indices_orphaned = false;
    slot.counted_target_active = false;
    slot.tried_target_mask = 0;
    slot.retry_count = 0;
    slot.max_retries = 0;
    slot.interim_1xx_count = 0;
    slot.allow_retry_connect = false;
    slot.upstream_wrote_any = false;
    slot.upstream_tls_more_in = false;
    slot.upstream_hup = false;
    slot.resp_head_parsed = false;
    slot.resp_head_sent = false;
    slot.client_keep_alive = true;
    slot.upstream_keep_alive = false;
    slot.close_after_client_tx = false;
    slot.reenter_keepalive = false;
    slot.is_ws_upgrade = false;
    slot.is_tcp_stream = false;
    slot.send_proxy_v2 = false;
    slot.tcp_dst_port = 0;
    slot.tcp_client_shutwr = false;
    slot.tcp_upstream_shutwr = false;
    slot.disable_buffering = false;
    slot.max_body_bytes = 0;
    slot.req_body_bytes_relayed = 0;
    slot.req_start_ns = 0;
    slot.last_resp_status = 0;
    slot.bytes_sent = 0;
    slot.access_logged = false;
}

fn reset_conn_slot_all(slot: dataplane::ConnSlot&) {
    core::secure_zeroize_slice(slot.client_rx[..]);
    core::secure_zeroize_slice(slot.client_tx[..]);
    core::secure_zeroize_slice(slot.client_tls_rx[..]);
    core::secure_zeroize_slice(slot.client_tls_tx[..]);
    core::secure_zeroize_slice(slot.upstream_rx[..]);
    core::secure_zeroize_slice(slot.upstream_tx[..]);
    core::secure_zeroize_slice(slot.upstream_tls_rx[..]);
    core::secure_zeroize_slice(slot.upstream_tls_tx[..]);
    slot = dataplane::ConnSlot { .. };
}

fn remap_slot_pool_target_indices<S>(
    w:             dataplane::WorkerRuntime&,
    snap:          const state::RuntimeSnapshot&,
    slot:          S&,
    is_tcp_stream: bool,
) {
    guard slot.pool_name.len > 0 else { return; }
    let p_idx = state::find_snapshot_pool_index(snap, slot.pool_name[..]);
    let t_idx = if p_idx >= 0 && p_idx < snap.pools.len {
        find_snapshot_pool_target_idx(snap.pools[p_idx], slot.target_id[..])
    } else {
        -1
    };
    let r_idx = if slot.route_name.len > 0 {
        find_snapshot_route_idx(snap, slot.route_name[..])
    } else {
        -1
    };
    if p_idx < 0 || t_idx < 0 {
        slot.pool_idx = -1;
        slot.target_idx = -1;
        slot.route_idx = -1;
        slot.indices_orphaned = true;
        slot.counted_target_active = false;
        slot.upstream_keep_alive = false;
        slot.allow_retry_connect = false;
        slot.tried_target_mask = 0;
        return;
    }
    slot.indices_orphaned = false;
    slot.pool_idx = p_idx;
    slot.target_idx = t_idx;
    slot.route_idx = r_idx;
    if !is_tcp_stream && r_idx < 0 {
        slot.allow_retry_connect = false;
    }
    slot.tried_target_mask = core::shl_sat_u64(1, t_idx as u32) as u16;
    if slot.counted_target_active && p_idx < dataplane::TARGET_INDEX_CAP &&
       t_idx < dataplane::TARGET_INDEX_CAP {
        w.target_active_conns[p_idx][t_idx] =
            core::add_sat_i64(w.target_active_conns[p_idx][t_idx], 1) as i32;
    }
}

fn record_stream_upstream_success(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    p_idx:    i32,
    t_idx:    i32,
    orphaned: bool,
    rstart:   u64,
    sc:       i32,
    now_ns:   u64,
) {
    let pi: i64 = p_idx;
    let ti: i64 = t_idx;
    guard !orphaned && pi >= 0 && pi < snap.pools.len else { return; }
    let cl .= snap.pools[pi].cluster;
    guard ti >= 0 && ti < cl.targets.len else { return; }
    proxy::record_upstream_success(cl, t_idx);
    let live_after = dataplane::worker_live_target_conns(w, p_idx, t_idx);
    emit_slot_telemetry(
        w, p_idx, t_idx, rstart, sc, dataplane::TelemetryOutcomeFlag.Normal, live_after, now_ns,
    );
}

fn alloc_conn_slot(w: dataplane::WorkerRuntime&) -> i32, bool {
    if w.free_slots.len > 0 {
        let last_i = w.free_slots.len - 1;
        let idx = w.free_slots[last_i];
        w.free_slots.resize(last_i);
        let ii = idx as i64;
        guard ii >= 0 && ii < w.conns.len else { return -1, false; }
        let slot .= w.conns[ii];
        reset_conn_slot_all(slot);
        slot.in_use = true;
        w.active_conn_count = core::add_sat_i64(w.active_conn_count, 1) as i32;
        return idx, true;
    }
    guard w.conns.len < dataplane::MAX_WORKER_CONN_SLOTS else {
        return -1, false;
    }
    let idx = w.conns.len as i32;
    w.conns.push(dataplane::ConnSlot { in_use: true, .. });
    w.active_conn_count = core::add_sat_i64(w.active_conn_count, 1) as i32;
    return idx, true;
}

fn release_aborted_accept_slot(w: dataplane::WorkerRuntime&, conn_idx: i32) {
    let ci = conn_idx as i64;
    guard ci >= 0 && ci < w.conns.len else { return; }
    let slot .= w.conns[ci];
    slot_deregister_client(w, slot);
    if slot.has_client_tls {
        tls::tls_endpoint_close(slot.client_tls);
        slot.has_client_tls = false;
    }
    slot.client_fd = -1;
    reset_conn_slot_all(slot);
    w.active_conn_count = max(0, core::sub_sat_i64(w.active_conn_count, 1)) as i32;
    w.free_slots.push(conn_idx);
}

fn close_conn_slot(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    conn_idx: i32,
    now_ns:   u64,
) {
    let ci = conn_idx as i64;
    guard ci >= 0 && ci < w.conns.len else { return; };
    let slot .= w.conns[ci];
    guard slot.in_use else { return; };

    let sync_ws = slot.counted_target_active &&
        (slot.is_ws_upgrade || slot.is_tcp_stream) &&
        slot.resp_head_sent &&
        !slot.indices_orphaned;
    if now_ns > 0 && slot.stage != dataplane::ConnStage.KeepAliveIdle {
        let close_err: const u8[:] = if slot.stage == dataplane::ConnStage.WsTunnel {
            ""
        } else {
            "conn_closed"
        };
        emit_h1_abort_access_log(w, snap, slot, close_err, now_ns);
    }
    let p_idx = slot.pool_idx;
    let t_idx = slot.target_idx;
    close_slot_upstream(w, snap, slot, dataplane::UpstreamEndMode.CloseSocket, now_ns);
    if sync_ws {
        let live_after = dataplane::worker_live_target_conns(w, p_idx, t_idx);
        emit_slot_telemetry(
            w, p_idx, t_idx, 0, 0, dataplane::TelemetryOutcomeFlag.Normal, live_after, now_ns,
        );
    }
    slot_deregister_client(w, slot);
    if slot.has_client_tls {
        let _ = tls::tls_endpoint_shutdown(slot.client_tls);
        tls::tls_endpoint_close(slot.client_tls);
        slot.has_client_tls = false;
    }
    if slot.h2_sess.slot_idx >= 0 {
        http2::h2_edge_close(slot.h2_sess);
    }
    if slot.client_fd >= 0 {
        net::tcp_close(slot.client_fd);
        slot.client_fd = -1;
    }
    reset_conn_slot_all(slot);
    w.active_conn_count = max(0, core::sub_sat_i64(w.active_conn_count, 1)) as i32;
    w.free_slots.push(conn_idx);
}

inline fn resolve_via_name(snap: const state::RuntimeSnapshot&) -> const u8[:] {
    return if snap.runtime.via_pseudonym.len > 0 {
        snap.runtime.via_pseudonym[..]
    } else {
        "goose-edge"
    };
}

inline fn enter_closing_stage(slot: dataplane::ConnSlot&, now_ns: u64) {
    slot.stage = dataplane::ConnStage.Closing;
    slot.deadline_ns = calc_deadline_ns(now_ns, dataplane::CONN_DEFAULT_CLOSE_MS);
}

fn sync_one_poll_fd(
    poller:     net::Poller&,
    fd:         i64,
    tag:        u64,
    want:       core::PollInterest,
    registered: bool&,
    current:    core::PollInterest&,
) -> bool {
    guard fd >= 0 else { return true; };
    if want == core::PollInterest.None {
        if registered {
            let _ = net::deregister_socket(poller, fd as i32);
            registered = false;
            current = core::PollInterest.None;
        }
        return true;
    }
    if !registered {
        if net::register_socket(poller, fd as i32, tag, want) {
            registered = true;
            current = want;
            return true;
        }
        return false;
    }
    if current != want {
        if net::modify_socket(poller, fd as i32, tag, want) {
            current = want;
            return true;
        }
        return false;
    }
    return true;
}

fn try_acquire_pooled_upstream(
    w:      dataplane::WorkerRuntime&,
    target: const proxy::UpstreamTarget&,
    now_ns: u64,
) -> i64, i32, bool {
    guard !target.use_tls else { return -1, -1, false; };
    let key = proxy_internal::build_upstream_pool_key(target);
    for _ in 4 {
        let cid, hit = net::acquire_pooled_connection(
            w.upstream_pool, key, "", now_ns as i64, false,
        );
        guard hit && cid > 0 else { return -1, -1, false; };
        let pidx = net::find_connection_index(w.upstream_pool, cid) as i64;
        if pidx < 0 || pidx >= w.upstream_pool.conns.len {
            let _ = net::close_pooled_connection(w.upstream_pool, cid);
            continue;
        }
        var fd: i64 = -1;
        match w.upstream_pool.conns[pidx].transport {
            Tcp t => { fd = t.fd; },
            _ => { fd = -1; },
        }
        if fd <= 0 {
            let _ = net::close_pooled_connection(w.upstream_pool, cid);
            continue;
        }
        var peek_b: u8[1] = [0];
        if net::tcp_recv_peek(fd, peek_b[..]) == -2 {
            return fd, cid, true;
        }
        let _ = net::close_pooled_connection(w.upstream_pool, cid);
    }
    return -1, -1, false;
}
