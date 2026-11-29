// SPDX-License-Identifier: Apache-2.0

// Internal edge request policy, routing, rate limiting, and upstream head preparation helpers.
namespace dataplane_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import config.config;
import router.router;
import state.state;
import acme_mgr.acme_mgr;
import .types;

const H3_ALTSVC_MAX_AGE_SEC: u32 = 86400;

struct UpstreamSpillHeadMeta {
    status_code: i32                         = 0,
    consumed:    i64                         = 0,
    is_chunked:  bool                        = false,
    content_len: i64                         = -1,
    keep_alive:  bool                        = false,
    is_sse:      bool                        = false,
    accel:       proxy::UpstreamAccelControl = proxy::UpstreamAccelControl { .. },
}

fn build_https_redirect_location(
    norm_host: const u8[:],
    uri:       const u8[:],
    out_loc:   u8[..2400]&,
) -> bool {
    var committed = false;
    defer if !committed { out_loc.clear(); };
    out_loc.clear();
    guard norm_host.len > 0 && router::is_valid_match_uri(uri) else { return false; }
    guard out_loc.try_append("https://") else { return false; }
    if norm_host.contains_byte(':') {
        guard out_loc.try_push('[') &&
            out_loc.try_append(norm_host) &&
            out_loc.try_push(']') else {
            return false;
        }
    } else {
        guard out_loc.try_append(norm_host) else { return false; }
    }
    guard out_loc.try_append(uri) else { return false; }
    committed = true;
    return true;
}

fn format_listener_altsvc_value(listener_cfg: const config::ListenerConfig&, out: u8[..64]&) {
    out.clear();
    guard listener_cfg.protocol == config::ListenerProtocol.Https && listener_cfg.enable_h3 else {
        return;
    }
    http::format_altsvc_header(out, "h3", listener_cfg.bind_port, H3_ALTSVC_MAX_AGE_SEC, false);
}

fn finalize_local_response(
    status_code: i32,
    action:      dataplane::CoreAction,
    body:        const u8[:],
    keep_alive:  bool,
    via_name:    const u8[:],
    out_dec:     dataplane::CoreDecision&,
    altsvc_val:  const u8[:] = "",
) {
    out_dec.action = action;
    out_dec.status_code = status_code;
    if altsvc_val.len > 0 && !http::has_header(out_dec.response_headers, "alt-svc") {
        http::set_header(out_dec.response_headers, "Alt-Svc", altsvc_val);
    }
    out_dec.response_body.clear();
    if body.len > 0 {
        out_dec.response_body.append(body);
    }
    out_dec.response_wire.clear();
    let status_line = rfc::status_line_h1(status_code);
    if status_line.len > 0 {
        out_dec.response_wire.append(status_line);
    } else {
        out_dec.response_wire.append("HTTP/1.1 ");
        (status_code as u64).format_u64_dec(out_dec.response_wire);
        out_dec.response_wire.push(' ');
        out_dec.response_wire.append(rfc::status_phrase(status_code));
        out_dec.response_wire.append("\r\n");
    }
    if via_name.len > 0 {
        out_dec.response_wire.append("Server: ");
        out_dec.response_wire.append(via_name);
        out_dec.response_wire.append("\r\n");
    }
    out_dec.response_wire.append(server::get_cached_http_date_header(0));
    let is_empty_status = rfc::is_empty_body_status(status_code);
    if !is_empty_status {
        out_dec.response_wire.append("Content-Length: ");
        (out_dec.response_body.len as u64).format_u64_dec(out_dec.response_wire);
        out_dec.response_wire.append("\r\n");
    }
    for &e in out_dec.response_headers.entries {
        out_dec.response_wire.append(http::entry_name(out_dec.response_headers, e));
        out_dec.response_wire.append(": ");
        out_dec.response_wire.append(http::entry_value(out_dec.response_headers, e));
        out_dec.response_wire.append("\r\n");
    }
    let conn_tail: const u8[:] = if keep_alive {
        rfc::HTTP1_CONN_KEEP_ALIVE
    } else {
        "Connection: close\r\n\r\n"
    };
    out_dec.response_wire.append(conn_tail);
    if out_dec.response_body.len > 0 && !is_empty_status {
        out_dec.response_wire.append(out_dec.response_body[..]);
    }
}

fn emit_local_body_decision(
    out_dec:         dataplane::CoreDecision&,
    action:          dataplane::CoreAction,
    status_code:     i32,
    content_type:    const u8[:],
    body:            const u8[:],
    keep_alive:      bool,
    via_name:        const u8[:],
    retry_after_sec: u64,
    altsvc_val:      const u8[:] = "",
) {
    if out_dec.response_headers.entries.len > 0 {
        http::reset_for_keep_alive(out_dec.response_headers);
    }
    http::set_header(out_dec.response_headers, "Content-Type", content_type);
    http::set_header(out_dec.response_headers, "Cache-Control", "no-store");
    if retry_after_sec > 0 {
        var ra_buf: u8[..24] = [];
        retry_after_sec.format_u64_dec(ra_buf);
        http::set_header(out_dec.response_headers, "Retry-After", ra_buf[..]);
    }
    finalize_local_response(status_code, action, body, keep_alive, via_name, out_dec, altsvc_val);
}

fn emit_error_decision(
    out_dec:         dataplane::CoreDecision&,
    status_code:     i32,
    message:         const u8[:],
    keep_alive:      bool,
    via_name:        const u8[:],
    retry_after_sec: u64,
    altsvc_val:      const u8[:] = "",
) {
    emit_local_body_decision(
        out_dec, dataplane::CoreAction.RespondError, status_code, "text/plain",
        message, keep_alive, via_name, retry_after_sec, altsvc_val,
    );
}

fn wants_html_error_page(
    uri:   const u8[:],
    hdrs:  const http::HeaderMap&,
    arena: const http::OverflowArena&,
) -> bool {
    let path, _, _ = uri.partition_byte('?');
    if path.starts_with("/v1/") || path == "/v1" || path.starts_with("/webhook/") || path == "/healthz" {
        return false;
    }
    let acc = http::get_header_spill(hdrs, arena, "accept");
    return acc.contains_fold("text/html");
}

fn emit_gateway_error_decision(
    snap:        const state::RuntimeSnapshot&,
    head:        const dataplane::ProxyRequestHead&,
    req_arena:   const http::OverflowArena&,
    out_dec:     dataplane::CoreDecision&,
    status_code: i32,
    message:     const u8[:],
    keep_alive:  bool,
    via_name:    const u8[:],
    altsvc_val:  const u8[:] = "",
) {
    let is_maint = status_code == rfc::STATUS_SERVICE_UNAVAILABLE ||
        status_code == rfc::STATUS_BAD_GATEWAY ||
        status_code == rfc::STATUS_GATEWAY_TIMEOUT;
    if is_maint && snap.maintenance_html.len > 0 &&
        wants_html_error_page(head.uri[..], head.headers, req_arena) {
        emit_local_body_decision(
            out_dec, dataplane::CoreAction.RespondError, status_code, "text/html; charset=utf-8",
            snap.maintenance_html[..], keep_alive, via_name, 5, altsvc_val,
        );
        return;
    }
    emit_error_decision(out_dec, status_code, message, keep_alive, via_name, 0, altsvc_val);
}

fn emit_acme_decision(
    out_dec:    dataplane::CoreDecision&,
    key_auth:   const u8[:],
    keep_alive: bool,
    via_name:   const u8[:],
    altsvc_val: const u8[:] = "",
) {
    emit_local_body_decision(
        out_dec, dataplane::CoreAction.ServeAcme, rfc::STATUS_OK, "text/plain",
        key_auth, keep_alive, via_name, 0, altsvc_val,
    );
}

fn emit_redirect_decision(
    out_dec:    dataplane::CoreDecision&,
    location:   const u8[:],
    keep_alive: bool,
    via_name:   const u8[:],
    altsvc_val: const u8[:] = "",
) {
    if out_dec.response_headers.entries.len > 0 {
        http::reset_for_keep_alive(out_dec.response_headers);
    }
    http::set_header(out_dec.response_headers, "Location", location);
    http::set_header(out_dec.response_headers, "Cache-Control", "no-store");
    finalize_local_response(
        rfc::STATUS_PERMANENT_REDIRECT, dataplane::CoreAction.RedirectHttps, "",
        keep_alive, via_name, out_dec, altsvc_val,
    );
}

fn resolve_snapshot_pool_idx(
    snap:      const state::RuntimeSnapshot&,
    route_idx: i32,
    pool_name: const u8[:],
) -> i32 {
    let ri = route_idx as i64;
    if ri >= 0 && ri < snap.route_pool_indices.len {
        let cached: i64 = snap.route_pool_indices[ri];
        if cached >= 0 && cached < snap.pools.len {
            return cached as i32;
        }
    }
    return state::find_snapshot_pool_index(snap, pool_name);
}

fn ensure_route_rate_limiter(
    limiters:  security::EdgeRateLimiter[>..]&,
    route_idx: i32,
    cfg:       const config::RateLimitConfig&,
) -> bool {
    guard route_idx >= 0 else { return false; }
    let idx = route_idx as i64;
    while limiters.len <= idx {
        let empty = security::EdgeRateLimiter { .. };
        limiters.push(empty);
    }
    guard idx >= 0 && idx < limiters.len else { return false; }
    let rl .= limiters[idx];
    if rl.arena_slot < 0 || rl.generation == 0 {
        rl = security::new_edge_rate_limiter(cfg.rps, cfg.burst);
        return rl.arena_slot >= 0;
    }
    let expected = security::new_gcra_config(cfg.rps, cfg.burst);
    if rl.config.emission_interval_ns != expected.emission_interval_ns ||
        rl.config.tau_ns != expected.tau_ns {
        rl.config = expected;
    }
    return true;
}

fn calc_ceil_div_u64(n: u64, d: u64) -> u64 {
    guard d > 0 && n > 0 else { return 0; }
    return ((n - 1) / d) + 1;
}

fn calc_worker_target_cap(max_conns_per_target: i32, workers: i32) -> i32 {
    if max_conns_per_target <= 0 {
        return 0;
    }
    if workers <= 1 {
        return max_conns_per_target;
    }
    let q = calc_ceil_div_u64(max_conns_per_target as u64, workers as u64);
    return q as i32;
}

fn has_selectable_target(cluster: const proxy::UpstreamCluster&, worker_cap: i32) -> bool {
    guard cluster.targets.len > 0 && !cluster.circuit_open else { return false; }
    for &t in cluster.targets {
        if t.is_healthy && !t.draining && (worker_cap <= 0 || t.active_conns < worker_cap) {
            return true;
        }
    }
    return false;
}

fn mask_saturated_targets(cluster: proxy::UpstreamCluster&, worker_cap: i32) {
    guard worker_cap > 0 else { return; }
    for &t in cluster.targets {
        if t.active_conns >= worker_cap {
            t.draining = true;
        }
    }
}

fn sync_selected_cluster_state(
    dst:   proxy::UpstreamCluster&,
    src:   const proxy::UpstreamCluster&,
    t_idx: i32,
) {
    dst.rr_index = src.rr_index;
    dst.rng_state = src.rng_state;
    for &t, i in dst.targets {
        if i < src.targets.len {
            t.wrr_current_weight = src.targets[i].wrr_current_weight;
        }
    }
    let ti = t_idx as i64;
    if ti >= 0 && ti < dst.targets.len && ti < src.targets.len {
        dst.targets[ti].active_conns = src.targets[ti].active_conns;
        dst.targets[ti].total_requests = src.targets[ti].total_requests;
    }
}

fn build_route_proxy_config(
    rt_cfg:   const config::RuntimeConfig&,
    pool:     const state::SnapshotPool&,
    rt:       const config::RouteConfig&,
    allow_ws: bool,
    via_name: const u8[:],
) -> proxy::Config {
    var cfg = proxy::Config {
        preserve_host:               rt.preserve_host,
        trust_incoming_xff:          rt_cfg.trust_xff,
        max_active_conns_per_target: calc_worker_target_cap(pool.max_conns_per_target, rt_cfg.workers),
        enable_rate_limiting:        false,
        upgrade_policy: if allow_ws {
            proxy::UpgradePolicy.AllowWebSocket
        } else {
            proxy::UpgradePolicy.Strip
        },
        ..
    };
    let _ = cfg.via_pseudonym.try_set(via_name);
    return cfg;
}

fn build_forwarded_input_headers(
    head:        const dataplane::ProxyRequestHead&,
    fwd_headers: http::HeaderMap&,
    fwd_arena:   http::OverflowArena&,
) -> bool {
    if !http::has_header_spill(fwd_headers, fwd_arena, "Host") && head.host.len > 0 {
        guard http::append_header_spill(fwd_headers, fwd_arena, "Host", head.host[..]) else {
            return false;
        }
    }
    guard head.body_mode == proxy::StreamBodyMode.Chunked else { return true; }
    let has_te = http::has_header_spill(fwd_headers, fwd_arena, "transfer-encoding");
    let has_cl = http::has_header_spill(fwd_headers, fwd_arena, "content-length");
    guard !has_te && !has_cl else { return true; }
    return http::append_header_spill(fwd_headers, fwd_arena, "Transfer-Encoding", "chunked");
}

fn clone_spill_header_map(
    src_hdrs:  const http::HeaderMap&,
    src_arena: const http::OverflowArena&,
    dst_hdrs:  http::HeaderMap&,
    dst_arena: http::OverflowArena&,
) -> bool {
    let total = http::header_count_spill(src_hdrs, src_arena);
    for idx in total {
        let ent, ok_e = http::header_entry_at_spill(src_hdrs, src_arena, idx);
        guard ok_e else { return false; }
        let sn = http::entry_name_spill(src_hdrs, src_arena, ent);
        let sv = http::entry_value_spill(src_hdrs, src_arena, ent);
        guard http::append_header_spill(dst_hdrs, dst_arena, sn, sv) else { return false; }
    }
    return true;
}

fn init_masked_retry_cluster(
    pool_cfg:          const state::SnapshotPool&,
    tried_target_mask: u16,
    worker_cap:        i32,
    out_cluster:       proxy::UpstreamCluster&,
) -> bool {
    out_cluster = pool_cfg.cluster;
    for i in out_cluster.targets.len {
        let bit = core::shl_sat_u64(1, i as u32) as u16;
        if (tried_target_mask & bit) != 0 {
            out_cluster.targets[i].is_healthy = false;
        }
    }
    mask_saturated_targets(out_cluster, worker_cap);
    return has_selectable_target(out_cluster, worker_cap);
}

fn build_retry_hash_key(
    pool_cfg: const state::SnapshotPool&,
    peer_ip:  const u8[:],
    uri:      const u8[:],
    hdrs:     const http::HeaderMap&,
    arena:    const http::OverflowArena&,
    out_key:  u8[..256]&,
) {
    out_key.clear();
    guard pool_cfg.cluster.policy == proxy::LbPolicy.ConsistentHash else { return; }
    let _ = router::extract_hash_key(pool_cfg.hash_key, peer_ip, uri, hdrs, out_key);
    let has_spill = arena.spill_raw.len > 0 || arena.spill_entries.len > 0;
    if out_key.len == 0 && has_spill && pool_cfg.hash_key.kind == config::HashKeyKind.Header {
        let hv = http::get_header_spill(hdrs, arena, pool_cfg.hash_key.param[..]);
        let _ = out_key.try_set(hv);
    }
}

fn needs_forwarded_header_synthesis(
    head:      const dataplane::ProxyRequestHead&,
    req_arena: const http::OverflowArena&,
) -> bool {
    if !http::has_header_spill(head.headers, req_arena, "Host") && head.host.len > 0 {
        return true;
    }
    guard head.body_mode == proxy::StreamBodyMode.Chunked else { return false; }
    return !http::has_header_spill(head.headers, req_arena, "transfer-encoding") &&
        !http::has_header_spill(head.headers, req_arena, "content-length");
}

fn prepare_forwarded_headers(
    head:        const dataplane::ProxyRequestHead&,
    req_arena:   const http::OverflowArena&,
    fwd_headers: http::HeaderMap&,
    fwd_arena:   http::OverflowArena&,
) -> i32 {
    if req_arena.spill_raw.len > 0 || req_arena.spill_entries.len > 0 {
        guard clone_spill_header_map(head.headers, req_arena, fwd_headers, fwd_arena) else {
            return rfc::STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE;
        }
    } else {
        fwd_headers = head.headers;
    }
    guard build_forwarded_input_headers(head, fwd_headers, fwd_arena) else {
        return rfc::STATUS_BAD_REQUEST;
    }
    return 0;
}

fn prepare_proxy_head_with_synth_headers(
    rp:            proxy::ReverseProxy&,
    head:          const dataplane::ProxyRequestHead&,
    req_arena:     const http::OverflowArena&,
    rewritten_uri: const u8[:],
    eff_scheme:    const u8[:],
    hash_key:      const u8[:],
    eff_now:       u64,
    out_dec:       dataplane::CoreDecision&,
) -> i32, i32 {
    var fwd_headers = http::HeaderMap { .. };
    var fwd_arena = http::OverflowArena { .. };
    defer http::reset_overflow_arena(fwd_arena);
    let prep_err = prepare_forwarded_headers(head, req_arena, fwd_headers, fwd_arena);
    guard prep_err == 0 else { return -1, prep_err; }
    let t_idx, ok_prep = proxy::prepare_proxy_head_with_key_at_spill(
        rp, head.method[..], rewritten_uri, fwd_headers, fwd_arena,
        head.client_ip[..], eff_scheme, hash_key, out_dec.upstream_head, eff_now,
    );
    return if ok_prep && t_idx >= 0 { t_idx } else { -1 }, 0;
}

fn prepare_route_upstream(
    snap:          state::RuntimeSnapshot&,
    pool_idx:      i32,
    rt:            const config::RouteConfig&,
    rewritten_uri: const u8[:],
    head:          const dataplane::ProxyRequestHead&,
    req_arena:     const http::OverflowArena&,
    eff_scheme:    const u8[:],
    via_name:      const u8[:],
    eff_now:       u64,
    out_dec:       dataplane::CoreDecision&,
) -> i32, i32 {
    let pi = pool_idx as i64;
    guard pi >= 0 && pi < snap.pools.len else { return -1, rfc::STATUS_SERVICE_UNAVAILABLE; }
    let pool .= snap.pools[pi];
    let worker_cap = calc_worker_target_cap(pool.max_conns_per_target, snap.runtime.workers);
    guard has_selectable_target(pool.cluster, worker_cap) else {
        return -1, rfc::STATUS_SERVICE_UNAVAILABLE;
    }

    var hash_key: u8[..256] = [];
    build_retry_hash_key(pool, head.client_ip[..], head.uri[..], head.headers, req_arena, hash_key);

    let allow_ws = rt.allow_websocket && head.is_ws_upgrade;
    var rp = proxy::ReverseProxy {
        cluster: pool.cluster,
        config:  build_route_proxy_config(snap.runtime, pool, rt, allow_ws, via_name),
        ..
    };
    mask_saturated_targets(rp.cluster, worker_cap);
    var chosen: i32 = -1;
    if needs_forwarded_header_synthesis(head, req_arena) {
        let s_idx, prep_err = prepare_proxy_head_with_synth_headers(
            rp, head, req_arena, rewritten_uri, eff_scheme, hash_key[..], eff_now, out_dec,
        );
        guard prep_err == 0 else { return -1, prep_err; }
        chosen = s_idx;
    } else {
        let t_idx, ok_prep = proxy::prepare_proxy_head_with_key_at_spill(
            rp, head.method[..], rewritten_uri, head.headers, req_arena,
            head.client_ip[..], eff_scheme, hash_key[..], out_dec.upstream_head, eff_now,
        );
        chosen = if ok_prep && t_idx >= 0 { t_idx } else { -1 };
    }
    sync_selected_cluster_state(pool.cluster, rp.cluster, chosen);

    if chosen >= 0 {
        return chosen, rfc::STATUS_OK;
    }
    if rp.total_overloaded > 0 || !has_selectable_target(pool.cluster, worker_cap) {
        return -1, rfc::STATUS_SERVICE_UNAVAILABLE;
    }
    return -1, rfc::STATUS_BAD_GATEWAY;
}

fn try_match_acme_http01(
    snap:     const state::RuntimeSnapshot&,
    head:     const dataplane::ProxyRequestHead&,
    via_name: const u8[:],
    out_dec:  dataplane::CoreDecision&,
) -> bool {
    guard head.method[..].eq_ascii_fold("GET") else { return false; }
    let path_only, _, _ = head.uri[..].partition_byte('?');
    if snap.acme_challenges.len > 0 {
        var key_auth: u8[..256] = [];
        if auth::find_acme_challenge(snap.acme_challenges[..], path_only, key_auth) {
            emit_acme_decision(out_dec, key_auth[..], head.keep_alive, via_name);
            return true;
        }
    }
    if snap.acme_storage_dir.len > 0 {
        let tok, is_acme = path_only.strip_prefix(rfc::ACME_HTTP01_PREFIX[..]);
        if is_acme && acme_mgr::is_valid_acme_challenge_token(tok) {
            var file_key_auth: u8[..512] = [];
            if acme_mgr::load_http01_challenge_file(snap.acme_storage_dir[..], tok, file_key_auth) {
                emit_acme_decision(out_dec, file_key_auth[..], head.keep_alive, via_name);
                return true;
            }
        }
    }
    return false;
}

fn try_handle_pre_route_policy(
    snap:         const state::RuntimeSnapshot&,
    listener_cfg: const config::ListenerConfig&,
    head:         const dataplane::ProxyRequestHead&,
    norm_host:    const u8[:],
    via_name:     const u8[:],
    out_dec:      dataplane::CoreDecision&,
) -> bool {
    guard listener_cfg.protocol == config::ListenerProtocol.Http else { return false; }
    if try_match_acme_http01(snap, head, via_name, out_dec) {
        return true;
    }
    guard listener_cfg.redirect_to_https else { return false; }
    var loc_buf: u8[..2400] = [];
    guard build_https_redirect_location(norm_host, head.uri[..], loc_buf) else {
        emit_error_decision(
            out_dec, rfc::STATUS_BAD_REQUEST, "redirect URI too large", false, via_name, 0,
        );
        return true;
    }
    emit_redirect_decision(out_dec, loc_buf[..], head.keep_alive, via_name);
    return true;
}

fn check_route_rate_limit_allowed(
    limiters:   security::EdgeRateLimiter[>..]&,
    route_idx:  i32,
    rt_cfg:     const config::RateLimitConfig&,
    head:       const dataplane::ProxyRequestHead&,
    eff_now:    u64,
    via_name:   const u8[:],
    altsvc_val: const u8[:],
    out_dec:    dataplane::CoreDecision&,
) -> bool {
    guard rt_cfg.enabled else { return true; }
    let ri = route_idx as i64;
    guard ensure_route_rate_limiter(limiters, route_idx, rt_cfg) else {
        emit_error_decision(
            out_dec, rfc::STATUS_INTERNAL_SERVER_ERROR, "rate limiter unavailable", false,
            via_name, 0, altsvc_val,
        );
        return false;
    }
    guard ri >= 0 && ri < limiters.len else {
        emit_error_decision(
            out_dec, rfc::STATUS_INTERNAL_SERVER_ERROR, "rate limiter unavailable", false,
            via_name, 0, altsvc_val,
        );
        return false;
    }
    let rl_key: const u8[:] = if head.client_ip.len > 0 { head.client_ip[..] } else { "unknown" };
    let rl_dec = security::check_edge_rate_limit(limiters[ri], rl_key, 1, eff_now);
    if rl_dec.allowed {
        return true;
    }
    let retry_sec = max(
        calc_ceil_div_u64(rl_dec.retry_after_ns, dataplane::NS_PER_SECOND),
        dataplane::DEFAULT_RETRY_AFTER_SEC,
    );
    emit_error_decision(
        out_dec, rfc::STATUS_TOO_MANY_REQUESTS, "rate limit exceeded", head.keep_alive, via_name,
        retry_sec, altsvc_val,
    );
    return false;
}

fn dispatch_matched_route(
    snap:          state::RuntimeSnapshot&,
    limiters:      security::EdgeRateLimiter[>..]&,
    listener_cfg:  const config::ListenerConfig&,
    route_idx:     i32,
    pool_idx:      i32,
    rewritten_uri: const u8[:],
    head:          const dataplane::ProxyRequestHead&,
    req_arena:     const http::OverflowArena&,
    via_name:      const u8[:],
    altsvc_val:    const u8[:],
    eff_now:       u64,
    out_dec:       dataplane::CoreDecision&,
) -> bool {
    let ri = route_idx as i64;
    guard ri >= 0 && ri < snap.routes.len else { return false; }
    let rt .= snap.routes[ri];
    guard check_route_rate_limit_allowed(
        limiters, route_idx, rt.rate_limit, head, eff_now, via_name, altsvc_val, out_dec,
    ) else {
        out_dec.route_idx = route_idx;
        out_dec.pool_idx = pool_idx;
        return true;
    }
    if rt.max_body_bytes > 0 && head.content_length > rt.max_body_bytes {
        out_dec.route_idx = route_idx;
        out_dec.pool_idx = pool_idx;
        emit_error_decision(
            out_dec, rfc::STATUS_CONTENT_TOO_LARGE, "request entity too large", false, via_name, 0,
            altsvc_val,
        );
        return true;
    }

    let fallback_scheme: const u8[:] = if listener_cfg.protocol == config::ListenerProtocol.Https {
        "https"
    } else {
        "http"
    };
    let eff_scheme: const u8[:] = if head.scheme.len > 0 { head.scheme[..] } else { fallback_scheme };
    let target_idx, err_st = prepare_route_upstream(
        snap, pool_idx, rt, rewritten_uri, head, req_arena, eff_scheme, via_name, eff_now, out_dec,
    );
    guard target_idx >= 0 else {
        out_dec.route_idx = route_idx;
        out_dec.pool_idx = pool_idx;
        let msg: const u8[:] = if err_st == rfc::STATUS_SERVICE_UNAVAILABLE {
            "no healthy upstream targets"
        } else {
            "upstream request preparation failed"
        };
        emit_gateway_error_decision(
            snap, head, req_arena, out_dec, err_st, msg, false, via_name, altsvc_val,
        );
        return true;
    }

    out_dec.action = dataplane::CoreAction.ForwardUpstream;
    out_dec.status_code = rfc::STATUS_OK;
    out_dec.pool_idx = pool_idx;
    out_dec.target_idx = target_idx;
    out_dec.route_idx = route_idx;
    out_dec.disable_buffering = rt.disable_response_buffering;
    out_dec.is_ws_upgrade = rt.allow_websocket && head.is_ws_upgrade;
    out_dec.allow_retry_connect = (rt.retry_idempotent_on_connect_fail > 0) &&
        rfc::is_idempotent_method(head.method[..]);
    return true;
}

// Evaluates policy, routing, rate limits, body limits, and upstream target selection on a
// protocol-neutral `ProxyRequestHead` and overflow header arena, populating `out_dec`.
//
// Example:
//   listener_cfg = { protocol: Http, redirect_to_https: true }, head = { method: "GET", uri: "/app", host: "a.test" }
//   returns: true, out_dec.action = CoreAction.RedirectHttps, out_dec.status_code = 308
fn evaluate_request_core_spill(
    snap:         state::RuntimeSnapshot&,
    limiters:     security::EdgeRateLimiter[>..]&,
    listener_cfg: const config::ListenerConfig&,
    head:         const dataplane::ProxyRequestHead&,
    req_arena:    const http::OverflowArena&,
    now_ns:       u64,
    out_dec:      dataplane::CoreDecision&,
) -> bool {
    dataplane::reset_core_decision(out_dec);
    let eff_now = if now_ns > 0 { now_ns } else { core::as_nanos(core::monotonic_now()) };
    let via_name: const u8[:] = if snap.runtime.via_pseudonym.len > 0 {
        snap.runtime.via_pseudonym[..]
    } else {
        "goose-edge"
    };
    var altsvc_buf: u8[..64] = [];
    format_listener_altsvc_value(listener_cfg, altsvc_buf);
    let altsvc = altsvc_buf[..];

    var norm_host: u8[..255] = [];
    guard !head.method[..].eq_ascii_fold("CONNECT") else {
        emit_error_decision(
            out_dec, rfc::STATUS_METHOD_NOT_ALLOWED, "connect method not allowed", false,
            via_name, 0, altsvc,
        );
        return true;
    }
    let path, query, has_query = head.uri[..].split_once_byte('?');
    guard head.method.len > 0 &&
        path.len > 0 && path[0] == '/' &&
        router_internal::validate_match_uri_parts(path, query, has_query) &&
        router::normalize_host_header(head.host[..], norm_host) else {
        emit_error_decision(
            out_dec, rfc::STATUS_BAD_REQUEST, "invalid request or host", false, via_name, 0, altsvc,
        );
        return true;
    }
    if try_handle_pre_route_policy(snap, listener_cfg, head, norm_host[..], via_name, out_dec) {
        return true;
    }

    var r_match = router::RouteMatch { .. };
    guard router::match_route_validated(
        snap.routes[..], norm_host[..], path, query, has_query, r_match,
    ) && r_match.route_idx >= 0 && r_match.route_idx < snap.routes.len else {
        emit_error_decision(
            out_dec, rfc::STATUS_NOT_FOUND, "no matching route", head.keep_alive, via_name, 0, altsvc,
        );
        return true;
    }

    let ri = r_match.route_idx as i64;
    guard ri >= 0 && ri < snap.routes.len else { return false; }
    let rcfg .= snap.routes[ri];
    let pool_idx = resolve_snapshot_pool_idx(snap, r_match.route_idx, rcfg.pool[..]);
    guard pool_idx >= 0 && pool_idx < snap.pools.len else {
        emit_gateway_error_decision(
            snap, head, req_arena, out_dec, rfc::STATUS_SERVICE_UNAVAILABLE,
            "upstream pool unavailable", false, via_name, altsvc,
        );
        return true;
    }
    return dispatch_matched_route(
        snap, limiters, listener_cfg, r_match.route_idx, pool_idx, r_match.rewritten_uri[..], head,
        req_arena, via_name, altsvc, eff_now, out_dec,
    );
}

inline fn compute_upstream_keep_alive_spill(
    raw_hdrs:  const http::HeaderMap&,
    raw_arena: const http::OverflowArena&,
    sc:        i32,
) -> bool {
    guard sc != rfc::STATUS_SWITCHING_PROTOCOLS else { return false; }
    guard !http::is_token_in_connection_header_spill(raw_hdrs, raw_arena, "close") else {
        return false;
    }
    if raw_hdrs.http_major == 1 && raw_hdrs.http_minor == 0 {
        return http::is_token_in_connection_header_spill(raw_hdrs, raw_arena, "keep-alive");
    }
    return true;
}

fn has_rogue_empty_status_framing_spill(
    method:    const u8[:],
    sc:        i32,
    raw_hdrs:  const http::HeaderMap&,
    raw_arena: const http::OverflowArena&,
) -> bool {
    let empty_pair = sc == rfc::STATUS_NO_CONTENT || sc == rfc::STATUS_NOT_MODIFIED;
    guard !method.eq_ascii_fold("HEAD") && empty_pair else { return false; }
    if http::has_header_spill(raw_hdrs, raw_arena, "transfer-encoding") {
        return true;
    }
    let cl = http::get_header_spill(raw_hdrs, raw_arena, "content-length").trim_lws();
    guard cl.len > 0 else { return false; }
    let cl_val, ok_cl = http::validate_content_length_value(cl);
    return !ok_cl || cl_val > 0;
}

fn resolve_upstream_head_cl_spill(
    raw_hdrs:  const http::HeaderMap&,
    raw_arena: const http::OverflowArena&,
    sc:        i32,
    out_meta:  UpstreamSpillHeadMeta&,
) -> bool {
    let cl_raw = http::get_header_spill(raw_hdrs, raw_arena, "content-length");
    let cl_val, ok_cl = http::validate_content_length_value(cl_raw);
    guard ok_cl && cl_val >= 0 else { return false; }
    out_meta.content_len = cl_val;
    out_meta.is_chunked = false;
    out_meta.keep_alive = compute_upstream_keep_alive_spill(raw_hdrs, raw_arena, sc);
    return true;
}

fn resolve_upstream_head_framing_spill(
    raw_hdrs:  const http::HeaderMap&,
    raw_arena: const http::OverflowArena&,
    sc:        i32,
    method:    const u8[:],
    out_meta:  UpstreamSpillHeadMeta&,
) -> bool {
    let has_te = http::has_header_spill(raw_hdrs, raw_arena, "transfer-encoding");
    let has_cl = http::has_header_spill(raw_hdrs, raw_arena, "content-length");
    // RFC 9112 Section 6.3: Message Body Length - reject co-present Transfer-Encoding and Content-Length.
    guard !(has_te && has_cl) else { return false; }
    let is_h10 = raw_hdrs.http_major == 1 && raw_hdrs.http_minor == 0;
    // RFC 9112 Section 6.1: Transfer-Encoding - reject Transfer-Encoding on HTTP/1.0 responses.
    guard !(is_h10 && has_te) else { return false; }
    let is_1xx = sc >= rfc::STATUS_CONTINUE && sc < rfc::STATUS_OK;
    // RFC 9112 Section 6.1: Transfer-Encoding - 1xx responses MUST NOT carry TE or CL.
    guard !(is_1xx && (has_te || has_cl)) else { return false; }

    if method.eq_ascii_fold("HEAD") || rfc::is_empty_body_status(sc) {
        out_meta.content_len = 0;
        out_meta.is_chunked = false;
        let rogue = has_rogue_empty_status_framing_spill(method, sc, raw_hdrs, raw_arena);
        out_meta.keep_alive = !rogue && compute_upstream_keep_alive_spill(raw_hdrs, raw_arena, sc);
        return true;
    }
    if has_te {
        out_meta.is_chunked = true;
        out_meta.content_len = -1;
        out_meta.keep_alive = compute_upstream_keep_alive_spill(raw_hdrs, raw_arena, sc);
        return true;
    }
    if has_cl {
        return resolve_upstream_head_cl_spill(raw_hdrs, raw_arena, sc, out_meta);
    }
    out_meta.content_len = -1;
    out_meta.is_chunked = false;
    out_meta.keep_alive = false;
    return true;
}

fn append_filtered_location_spill(
    raw_hdrs:     const http::HeaderMap&,
    raw_arena:    const http::OverflowArena&,
    entry_idx:    i64,
    name:         const u8[:],
    val:          const u8[:],
    out_hdrs:     http::HeaderMap&,
    out_arena:    http::OverflowArena&,
    first_loc_at: i64&,
) -> bool {
    let clean_loc = val.trim_lws();
    if first_loc_at >= 0 {
        let prev_ent, ok_p = http::header_entry_at_spill(raw_hdrs, raw_arena, first_loc_at);
        guard ok_p else { return false; }
        let prev_loc = http::entry_value_spill(raw_hdrs, raw_arena, prev_ent).trim_lws();
        return clean_loc == prev_loc;
    }
    first_loc_at = entry_idx;
    var loc_buf: u8[..2048] = [];
    let rewritten, ok_loc = proxy::try_rewrite_upstream_url(clean_loc, "", "", loc_buf);
    guard ok_loc else { return false; }
    return http::append_header_spill(out_hdrs, out_arena, name, rewritten);
}

fn append_filtered_special_resp_header_spill(
    raw_hdrs:     const http::HeaderMap&,
    raw_arena:    const http::OverflowArena&,
    entry_idx:    i64,
    name:         const u8[:],
    val:          const u8[:],
    out_hdrs:     http::HeaderMap&,
    out_arena:    http::OverflowArena&,
    first_loc_at: i64&,
) -> bool {
    if name.eq_ascii_fold("content-length") {
        if http::has_header_spill(out_hdrs, out_arena, "content-length") { return true; }
        return proxy_internal::append_canonical_content_length_spill(
            out_hdrs, out_arena, name, val,
        );
    }
    if name.eq_ascii_fold("location") {
        return append_filtered_location_spill(
            raw_hdrs, raw_arena, entry_idx, name, val, out_hdrs, out_arena, first_loc_at,
        );
    }
    if name.eq_ascii_fold("content-location") {
        var cloc_buf: u8[..2048] = [];
        let rewritten, ok_cl = proxy::try_rewrite_upstream_url(val.trim_lws(), "", "", cloc_buf);
        guard ok_cl else { return false; }
        return http::append_header_spill(out_hdrs, out_arena, name, rewritten);
    }
    return http::append_header_spill(out_hdrs, out_arena, name, val);
}

fn filter_single_upstream_resp_entry_spill(
    raw_hdrs:     const http::HeaderMap&,
    raw_arena:    const http::OverflowArena&,
    entry_idx:    i64,
    out_hdrs:     http::HeaderMap&,
    out_arena:    http::OverflowArena&,
    accel:        proxy::UpstreamAccelControl&,
    first_loc_at: i64&,
) -> bool {
    let entry, ok_e = http::header_entry_at_spill(raw_hdrs, raw_arena, entry_idx);
    guard ok_e else { return false; }
    let name = http::entry_name_spill(raw_hdrs, raw_arena, entry);
    let val = http::entry_value_spill(raw_hdrs, raw_arena, entry);
    if name == ":status" { return true; }
    guard http::is_valid_header_name(name) && http::is_valid_header_value(val) else {
        return false;
    }
    if name.starts_with_fold("x-accel-") {
        return proxy::parse_x_accel_control_header(name, val, accel);
    }
    if name.eq_ascii_fold(rfc::HEADER_INCREMENTAL) {
        let is_inc, ok_inc = http::parse_incremental_header(val);
        if ok_inc && is_inc {
            accel.incremental_preferred = true;
            accel.disable_buffering = true;
        }
    }
    if http::is_hop_by_hop_header_name(name) ||
        http::is_token_in_connection_header_spill(raw_hdrs, raw_arena, name) {
        return true;
    }
    return append_filtered_special_resp_header_spill(
        raw_hdrs, raw_arena, entry_idx, name, val, out_hdrs, out_arena, first_loc_at,
    );
}

fn finalize_upstream_head_spill(
    raw_hdrs:    const http::HeaderMap&,
    raw_arena:   const http::OverflowArena&,
    sc:          i32,
    method:      const u8[:],
    body_offset: i64,
    out_hdrs:    http::HeaderMap&,
    out_arena:   http::OverflowArena&,
    out_meta:    UpstreamSpillHeadMeta&,
) -> bool {
    http::reset_for_keep_alive(out_hdrs);
    http::reset_overflow_arena(out_arena);
    out_meta = UpstreamSpillHeadMeta { .. };
    var committed = false;
    defer if !committed {
        http::reset_for_keep_alive(out_hdrs);
        http::reset_overflow_arena(out_arena);
        out_meta = UpstreamSpillHeadMeta { .. };
    };

    guard proxy_internal::has_consistent_framing_headers_slices(
        raw_hdrs, raw_arena.spill_entries[..], raw_arena.spill_raw[..],
    ) else {
        return false;
    }
    guard resolve_upstream_head_framing_spill(raw_hdrs, raw_arena, sc, method, out_meta) else {
        return false;
    }

    var first_loc_at: i64 = -1;
    let total = http::header_count_spill(raw_hdrs, raw_arena);
    for idx in total {
        guard filter_single_upstream_resp_entry_spill(
            raw_hdrs, raw_arena, idx, out_hdrs, out_arena, out_meta.accel, first_loc_at,
        ) else {
            return false;
        }
    }
    if proxy::is_sse_content_type(http::get_header_spill(out_hdrs, out_arena, "content-type")) {
        out_meta.is_sse = true;
        out_meta.accel.disable_buffering = true;
    }
    out_meta.status_code = sc;
    out_meta.consumed = body_offset;
    committed = true;
    return true;
}
