// SPDX-License-Identifier: Apache-2.0

// Route and runtime validation for goose-edge configuration.
namespace config_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import .types;
import .validate_core_internal;
import .validate_pools_internal;

namespace core = wing_core;

abortfree inline fn pool_exists(pools: const config::PoolConfig[:], name: const u8[:]) -> bool {
    for &p in pools {
        if p.name[..] == name { return true; }
    }
    return false;
}

abortfree fn validate_single_route(
    rt:    const config::RouteConfig&,
    pools: const config::PoolConfig[:],
) -> bool {
    guard rt.name.len > 0 && rt.host.len > 0 && rt.pool.len > 0 else { return false; }
    guard rt.path_prefix.len > 0 && rt.path_prefix[0] == '/' else { return false; }
    if rt.strip_prefix.len > 0 && rt.strip_prefix[0] != '/' { return false; }
    guard pool_exists(pools, rt.pool[..]) && rt.max_body_bytes >= 0 else { return false; }
    if rt.rate_limit.enabled && (rt.rate_limit.rps <= 0 || rt.rate_limit.burst <= 0) {
        return false;
    }
    return rt.retry_idempotent_on_connect_fail <= config::MAX_RETRY_CONNECT_FAIL;
}

fn validate_routes(
    routes: const config::RouteConfig[:],
    pools:  const config::PoolConfig[:],
) -> bool {
    guard routes.len > 0 && routes.len <= config::MAX_ROUTES else { return false; }
    for &rt in routes {
        guard validate_single_route(rt, pools) else { return false; }
    }
    return true;
}

fn validate_runtime_limits(rt: const config::RuntimeConfig&) -> bool {
    guard rt.max_conns_per_worker >= 1 &&
        rt.max_conns_per_worker <= config::MAX_CONNS_PER_WORKER_LIMIT else {
        return false;
    }
    guard rt.max_conns_per_ip >= 0 &&
        rt.max_conns_per_ip <= config::MAX_CONNS_PER_WORKER_LIMIT else {
        return false;
    }
    guard rt.max_header_bytes >= 1 &&
        rt.max_header_bytes <= config::MAX_HEADER_BYTES_LIMIT else {
        return false;
    }
    guard rt.max_uri_bytes >= 1 && rt.max_uri_bytes <= config::MAX_URI_BYTES_LIMIT else {
        return false;
    }
    guard rt.max_header_value_bytes >= 1 &&
        rt.max_header_value_bytes <= config::MAX_HEADER_VALUE_BYTES_LIMIT else {
        return false;
    }
    guard rt.tls_handshake_timeout_ms >= config::MIN_TLS_HANDSHAKE_TIMEOUT_MS &&
        rt.tls_handshake_timeout_ms <= config::MAX_TLS_HANDSHAKE_TIMEOUT_MS else {
        return false;
    }
    guard rt.min_body_rate_bps <= config::MAX_BODY_RATE_BPS_LIMIT &&
        rt.body_rate_window_ms >= config::MIN_BODY_RATE_WINDOW_MS &&
        rt.body_rate_window_ms <= config::MAX_BODY_RATE_WINDOW_MS &&
        rt.max_body_timeout_ms <= config::MAX_BODY_TIMEOUT_MS_LIMIT else {
        return false;
    }
    guard rt.early_response_drain_bytes >= 0 &&
        rt.early_response_drain_bytes <= config::MAX_EARLY_RESPONSE_DRAIN_BYTES else {
        return false;
    }
    guard rt.compression.min_bytes >= 0 &&
        rt.compression.level >= config::MIN_COMPRESSION_LEVEL &&
        rt.compression.level <= config::MAX_COMPRESSION_LEVEL else {
        return false;
    }
    return true;
}

abortfree fn validate_runtime(rt: const config::RuntimeConfig&) -> bool {
    if rt.node_id.len > 0 {
        guard is_valid_node_id(rt.node_id[..]) else { return false; }
    }
    guard rt.workers >= config::MIN_WORKERS && rt.workers <= config::MAX_WORKERS else {
        return false;
    }
    guard rt.drain_timeout_sec >= 1 && validate_runtime_limits(rt) else { return false; }
    guard rt.via_pseudonym.len > 0 && is_valid_log_level(rt.log_level[..]) else {
        return false;
    }
    for b in rt.via_pseudonym[..] {
        guard goose_core::is_tchar(b) else { return false; }
    }
    for b in rt.log_path[..] {
        guard b >= 0x20 && b != 0x7F else { return false; }
    }
    for b in rt.maintenance_html_file[..] {
        guard b >= 0x20 && b != 0x7F else { return false; }
    }
    return true;
}

abortfree fn listener_name_exists(listeners: const config::ListenerConfig[:], name: const u8[:]) -> bool {
    for &l in listeners {
        if l.name[..] == name { return true; }
    }
    return false;
}

abortfree fn validate_sni_passthrough_routes(cfg: const config::EdgeConfig&) -> bool {
    guard cfg.sni_passthrough.len <= config::MAX_SNI_PASSTHROUGH_ROUTES else { return false; }
    for &pt in cfg.sni_passthrough {
        guard is_valid_sni_passthrough_domain(pt.domain[..]) else { return false; }
        guard pt.pool.len > 0 && pool_exists(cfg.pools[..], pt.pool[..]) else { return false; }
        if pt.listener_name.len > 0 {
            guard listener_name_exists(cfg.listeners[..], pt.listener_name[..]) else {
                return false;
            }
        }
    }
    return true;
}

abortfree fn validate_tcp_listener_pool_ref(
    l:     const config::ListenerConfig&,
    pools: const config::PoolConfig[:],
) -> bool {
    return l.tcp_pool.len == 0 || pool_exists(pools, l.tcp_pool[..]);
}

abortfree fn validate_tcp_listeners_and_routes(cfg: const config::EdgeConfig&) -> bool {
    guard validate_sni_passthrough_routes(cfg) else { return false; }
    var has_l7_listener = false;
    for &l in cfg.listeners {
        if l.protocol == config::ListenerProtocol.Tcp {
            guard validate_tcp_listener_pool_ref(l, cfg.pools[..]) else { return false; }
        } else {
            has_l7_listener = true;
        }
    }
    if has_l7_listener || cfg.routes.len > 0 {
        return validate_routes(cfg.routes[..], cfg.pools[..]);
    }
    return true;
}
