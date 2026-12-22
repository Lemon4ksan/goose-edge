// SPDX-License-Identifier: Apache-2.0

// Internal JSON parsers for upstream pools, routes, and runtime settings in goose-edge.
namespace config_internal;

import std;
import json;
import wing from "github.com/Lemon4ksan/goose-wing@v0.5.0";
import .types;
import .parse_json_internal;

namespace proxy = wing_proxy;

// Parses a health-check probe mode (`"http"` or `"tcp"`).
//
// Example:
//   raw = "tcp"
//   returns: config::HealthCheckMode.Tcp, true
fn parse_health_check_mode(raw: const u8[:]) -> config::HealthCheckMode, bool {
    if raw.eq_ascii_fold("http") { return config::HealthCheckMode.Http, true; }
    if raw.eq_ascii_fold("tcp") { return config::HealthCheckMode.Tcp, true; }
    return config::HealthCheckMode.Http, false;
}

// Parses a load-balancing policy name into `proxy::LbPolicy`.
//
// Example:
//   raw = "p2c"
//   returns: proxy::LbPolicy.RandomTwoChoice, true
fn parse_lb_policy(raw: const u8[:]) -> proxy::LbPolicy, bool {
    if raw.eq_ascii_fold("round_robin") { return proxy::LbPolicy.RoundRobin, true; }
    if raw.eq_ascii_fold("least_conn") { return proxy::LbPolicy.LeastConnections, true; }
    if raw.eq_ascii_fold("p2c") { return proxy::LbPolicy.RandomTwoChoice, true; }
    if raw.eq_ascii_fold("weighted_rr") { return proxy::LbPolicy.WeightedRoundRobin, true; }
    if raw.eq_ascii_fold("consistent_hash") { return proxy::LbPolicy.ConsistentHash, true; }
    return proxy::LbPolicy.RoundRobin, false;
}

// Parses pool `timeouts` JSON object fields into `to`.
//
// Example:
//   r = `{"connect_ms":1000,"read_ms":5000}`
//   returns: had_err = false, to.connect_ms = 1000
inline fn parse_pool_timeouts(r: json::Reader&, to: config::PoolTimeouts&, had_err: bool&) {
    guard json::peek(r) == '{' else {
        json::skip(r);
        had_err = true;
        return;
    }
    json::each_member(r) { key =>
        if key == "connect_ms" {
            to.connect_ms = read_json_i64_bounded(r, 0, 3600000, had_err) as! u64;
        } else if key == "read_ms" {
            to.read_ms = read_json_i64_bounded(r, 0, 86400000, had_err) as! u64;
        } else if key == "write_ms" {
            to.write_ms = read_json_i64_bounded(r, 0, 86400000, had_err) as! u64;
        } else if key == "idle_ms" {
            to.idle_ms = read_json_i64_bounded(r, 0, 86400000, had_err) as! u64;
        } else {
            json::skip(r);
        }
    };
}

// Parses `outlier_detection` JSON configuration fields into `od`.
//
// Example:
//   r = `{"enabled":true,"consecutive_5xx":5,"base_ejection_ms":30000,"max_ejection_percent":50}`
//   returns: had_err = false, od.consecutive_5xx = 5
inline fn parse_outlier_detection(
    r:       json::Reader&,
    od:      config::OutlierDetectionConfig&,
    had_err: bool&,
) {
    guard json::peek(r) == '{' else {
        json::skip(r);
        had_err = true;
        return;
    }
    json::each_member(r) { key =>
        if key == "enabled" {
            od.enabled = read_json_bool_val(r, had_err);
        } else if key == "consecutive_5xx" {
            od.consecutive_5xx = read_json_i64_bounded(r, 0, 10000, had_err) as! i32;
        } else if key == "base_ejection_ms" {
            od.base_ejection_ms = read_json_i64_bounded(r, 0, 86400000, had_err) as! u64;
        } else if key == "max_ejection_percent" {
            od.max_ejection_percent = read_json_i64_bounded(r, 0, 100, had_err) as! i32;
        } else {
            json::skip(r);
        }
    };
}

// Parses `retry_budget` JSON configuration fields into `rb`.
//
// Example:
//   r = `{"enabled":true,"max_retry_percent":20,"min_concurrency":3,"window_ms":10000}`
//   returns: had_err = false, rb.max_retry_percent = 20
inline fn parse_retry_budget(
    r:       json::Reader&,
    rb:      config::RetryBudgetConfig&,
    had_err: bool&,
) {
    guard json::peek(r) == '{' else {
        json::skip(r);
        had_err = true;
        return;
    }
    json::each_member(r) { key =>
        if key == "enabled" {
            rb.enabled = read_json_bool_val(r, had_err);
        } else if key == "max_retry_percent" {
            rb.max_retry_percent = read_json_i64_bounded(r, 0, 100, had_err) as! i32;
        } else if key == "min_concurrency" {
            rb.min_concurrency = read_json_i64_bounded(r, 0, 10000, had_err) as! i32;
        } else if key == "window_ms" {
            rb.window_ms = read_json_i64_bounded(r, 0, 3600000, had_err) as! u64;
        } else {
            json::skip(r);
        }
    };
}

// Parses `health_check` JSON configuration fields into `hc`.
//
// Example:
//   r = `{"enabled":true,"path":"/healthz","interval_ms":3000}`
//   returns: had_err = false, hc.path = "/healthz"
inline fn parse_health_check(r: json::Reader&, hc: config::HealthCheckConfig&, had_err: bool&) {
    guard json::peek(r) == '{' else {
        json::skip(r);
        had_err = true;
        return;
    }
    json::each_member(r) { key =>
        if key == "enabled" {
            hc.enabled = read_json_bool_val(r, had_err);
        } else if key == "mode" {
            var m_buf: u8[..16] = [];
            read_json_str(r, m_buf, had_err);
            let m, ok_m = parse_health_check_mode(m_buf[..]);
            if ok_m { hc.mode = m; } else { had_err = true; }
        } else if key == "path" {
            read_json_str(r, hc.path, had_err);
        } else if key == "interval_ms" {
            hc.interval_ms = read_json_i64_bounded(r, 0, 3600000, had_err) as! u64;
        } else if key == "timeout_ms" {
            hc.timeout_ms = read_json_i64_bounded(r, 0, 3600000, had_err) as! u64;
        } else if key == "healthy_threshold" {
            hc.healthy_threshold = read_json_i64_bounded(r, 0, 1000, had_err) as! u32;
        } else if key == "unhealthy_threshold" {
            hc.unhealthy_threshold = read_json_i64_bounded(r, 0, 1000, had_err) as! u32;
        } else if key == "expected_status" {
            hc.expected_status = read_json_i64_bounded(r, 0, 599, had_err) as! u16;
        } else {
            json::skip(r);
        }
    };
}

// Parses one upstream target JSON object and appends it to `pool.targets`.
//
// Example:
//   r = `{"id":"n1","host":"127.0.0.1","port":8081}`
//   returns: had_err = false, pool.targets.len = 1
inline fn parse_target_item(r: json::Reader&, pool: config::PoolConfig&, had_err: bool&) {
    guard json::peek(r) == '{' else {
        json::skip(r);
        had_err = true;
        return;
    }
    var t = config::TargetConfig { .. };
    json::each_member(r) { key =>
        if key == "id" {
            read_json_str(r, t.id, had_err);
        } else if key == "host" {
            read_json_str(r, t.host, had_err);
        } else if key == "port" {
            t.port = read_json_i64_bounded(r, 0, 65535, had_err) as! u16;
        } else if key == "weight" {
            t.weight = read_json_i64_bounded(r, 0, 65535, had_err) as! u16;
        } else if key == "use_tls" {
            t.use_tls = read_json_bool_val(r, had_err);
        } else if key == "sni_host" {
            read_json_str(r, t.sni_host, had_err);
        } else {
            json::skip(r);
        }
    };
    if !pool.targets.try_push(t) { had_err = true; }
}

// Parses a `targets` JSON array into `pool.targets`.
//
// Example:
//   r = `[{"id":"n1","host":"127.0.0.1","port":8081}]`
//   returns: had_err = false, pool.targets.len = 1
inline fn parse_targets_arr(r: json::Reader&, pool: config::PoolConfig&, had_err: bool&) {
    guard json::peek(r) == '[' else {
        json::skip(r);
        had_err = true;
        return;
    }
    pool.targets.clear();
    json::each_element(r) {
        parse_target_item(r, pool, had_err);
    };
}

// Parses a pool `discovery` JSON configuration object into `disc`.
//
// Example:
//   r = `{"enabled":true,"hostname":"api.internal","port":8080}`
//   returns: had_err = false, disc.enabled = true, disc.port = 8080
inline fn parse_dns_discovery(
    r:       json::Reader&,
    disc:    config::DnsDiscoveryConfig&,
    had_err: bool&,
) {
    guard json::peek(r) == '{' else {
        json::skip(r);
        had_err = true;
        return;
    }
    json::each_member(r) { key =>
        if key == "enabled" {
            disc.enabled = read_json_bool_val(r, had_err);
        } else if key == "hostname" {
            read_json_str(r, disc.hostname, had_err);
        } else if key == "port" {
            disc.port = read_json_i64_bounded(r, 0, 65535, had_err) as! u16;
        } else if key == "interval_ms" {
            disc.interval_ms = read_json_i64_bounded(r, 0, 86400000, had_err) as! u64;
        } else if key == "weight" {
            disc.weight = read_json_i64_bounded(r, 0, 65535, had_err) as! u16;
        } else if key == "use_tls" {
            disc.use_tls = read_json_bool_val(r, had_err);
        } else if key == "sni_host" {
            read_json_str(r, disc.sni_host, had_err);
        } else {
            json::skip(r);
        }
    };
}

// Parses a pool `policy` JSON string value into `pool.policy`.
//
// Example:
//   r = `"round_robin"`
//   returns: had_err = false, pool.policy = RoundRobin
inline fn parse_pool_policy(r: json::Reader&, pool: config::PoolConfig&, had_err: bool&) {
    var p_buf: u8[..32] = [];
    read_json_str(r, p_buf, had_err);
    let pol, ok = parse_lb_policy(p_buf[..]);
    if ok { pool.policy = pol; } else { had_err = true; }
}

// Parses a pool `hash_key_source` JSON string value into `pool.hash_key`.
//
// Example:
//   r = `"header:X-Tenant-Id"`
//   returns: had_err = false, pool.hash_key.kind = Header
inline fn parse_pool_hash_key(r: json::Reader&, pool: config::PoolConfig&, had_err: bool&) {
    var hk_buf: u8[..160] = [];
    read_json_str(r, hk_buf, had_err);
    let spec, ok = config::parse_hash_key_source(hk_buf[..]);
    if ok { pool.hash_key = spec; } else { had_err = true; }
}

// Parses a single upstream pool JSON object member `key` into `pool`.
//
// Example:
//   key = "policy", r = `"round_robin"`
//   returns: had_err = false, pool.policy = RoundRobin
inline fn parse_pool_member(
    key:     const u8[:],
    r:       json::Reader&,
    pool:    config::PoolConfig&,
    had_err: bool&,
) {
    if key == "name" {
        read_json_str(r, pool.name, had_err);
    } else if key == "policy" {
        parse_pool_policy(r, pool, had_err);
    } else if key == "hash_key_source" {
        parse_pool_hash_key(r, pool, had_err);
    } else if key == "max_fails" {
        pool.max_fails = read_json_i64_bounded(r, 0, 10000, had_err) as! i32;
    } else if key == "max_conns_per_target" {
        pool.max_conns_per_target = read_json_i64_bounded(r, 0, 1000000, had_err) as! i32;
    } else if key == "timeouts" {
        parse_pool_timeouts(r, pool.timeouts, had_err);
    } else if key == "health_check" {
        parse_health_check(r, pool.health_check, had_err);
    } else if key == "outlier_detection" {
        parse_outlier_detection(r, pool.outlier_detection, had_err);
    } else if key == "retry_budget" {
        parse_retry_budget(r, pool.retry_budget, had_err);
    } else if key == "discovery" {
        parse_dns_discovery(r, pool.discovery, had_err);
    } else if key == "dynamic_targets" {
        pool.dynamic_targets = read_json_bool_val(r, had_err);
    } else if key == "targets" {
        parse_targets_arr(r, pool, had_err);
    } else {
        json::skip(r);
    }
}

// Parses one pool JSON object and appends it to `out.pools`.
//
// Example:
//   r = `{"name":"app","policy":"round_robin","targets":[]}`
//   returns: had_err = false, out.pools.len = 1
inline fn parse_pool_item(r: json::Reader&, out: config::EdgeConfig&, had_err: bool&) {
    guard json::peek(r) == '{' else {
        json::skip(r);
        had_err = true;
        return;
    }
    guard out.pools.len < config::MAX_POOLS else {
        json::skip(r);
        had_err = true;
        return;
    }
    out.pools.push(config::PoolConfig { .. });
    let pool .= out.pools[out.pools.len - 1];
    json::each_member(r) { key =>
        parse_pool_member(key, r, pool, had_err);
    };
}

// Parses the top-level `pools` JSON array into `out.pools`.
//
// Example:
//   r = `[{"name":"app","targets":[{"id":"a1","host":"127.0.0.1","port":8081}]}]`
//   returns: had_err = false, out.pools.len = 1
fn parse_pools_arr(r: json::Reader&, out: config::EdgeConfig&, had_err: bool&) {
    guard json::peek(r) == '[' else {
        json::skip(r);
        had_err = true;
        return;
    }
    out.pools.clear();
    json::each_element(r) {
        parse_pool_item(r, out, had_err);
    };
}

// Parses a route `rate_limit` JSON object (`enabled`, `rps`, `burst`) into `rl`.
//
// Example:
//   r = `{"rps":100,"burst":20}`
//   returns: had_err = false, rl.enabled = true, rl.rps = 100
inline fn parse_rate_limit(r: json::Reader&, rl: config::RateLimitConfig&, had_err: bool&) {
    guard json::peek(r) == '{' else {
        json::skip(r);
        had_err = true;
        return;
    }
    var has_explicit_enabled = false;
    json::each_member(r) { key =>
        if key == "enabled" {
            has_explicit_enabled = true;
            rl.enabled = read_json_bool_val(r, had_err);
        } else if key == "rps" {
            rl.rps = read_json_i64_bounded(r, 0, 10000000, had_err) as! u64;
        } else if key == "burst" {
            rl.burst = read_json_i64_bounded(r, 0, 10000000, had_err) as! u64;
        } else {
            json::skip(r);
        }
    };
    if !has_explicit_enabled && (rl.rps > 0 || rl.burst > 0) {
        rl.enabled = true;
    }
}

// Parses a single route JSON object member `key` into `rt`.
//
// Example:
//   key = "pool", r = `"app"`
//   returns: had_err = false, rt.pool = "app"
inline fn parse_route_member(
    key:     const u8[:],
    r:       json::Reader&,
    rt:      config::RouteConfig&,
    had_err: bool&,
) {
    if key == "name" {
        read_json_str(r, rt.name, had_err);
    } else if key == "host" {
        read_json_str(r, rt.host, had_err);
    } else if key == "path_prefix" {
        read_json_str(r, rt.path_prefix, had_err);
    } else if key == "strip_prefix" {
        read_json_str(r, rt.strip_prefix, had_err);
    } else if key == "pool" {
        read_json_str(r, rt.pool, had_err);
    } else if key == "preserve_host" {
        rt.preserve_host = read_json_bool_val(r, had_err);
    } else if key == "allow_websocket" {
        rt.allow_websocket = read_json_bool_val(r, had_err);
    } else if key == "disable_response_buffering" {
        rt.disable_response_buffering = read_json_bool_val(r, had_err);
    } else if key == "max_body_bytes" {
        rt.max_body_bytes = read_json_i64_bounded(r, 0, 1073741824, had_err);
    } else if key == "rate_limit" {
        parse_rate_limit(r, rt.rate_limit, had_err);
    } else if key == "retry_idempotent_on_connect_fail" {
        rt.retry_idempotent_on_connect_fail = read_json_i64_bounded(r, 0, 255, had_err) as! u8;
    } else {
        json::skip(r);
    }
}

// Parses one route JSON object and appends it to `out.routes`.
//
// Example:
//   r = `{"name":"web","host":"*","path_prefix":"/","pool":"app"}`
//   returns: had_err = false, out.routes.len = 1
inline fn parse_route_item(r: json::Reader&, out: config::EdgeConfig&, had_err: bool&) {
    guard json::peek(r) == '{' else {
        json::skip(r);
        had_err = true;
        return;
    }
    guard out.routes.len < config::MAX_ROUTES else {
        json::skip(r);
        had_err = true;
        return;
    }
    out.routes.push(config::RouteConfig { .. });
    let rt .= out.routes[out.routes.len - 1];
    json::each_member(r) { key =>
        parse_route_member(key, r, rt, had_err);
    };
}

// Parses the top-level `routes` JSON array into `out.routes`.
//
// Example:
//   r = `[{"name":"web","host":"*","path_prefix":"/","pool":"app"}]`
//   returns: had_err = false, out.routes.len = 1
fn parse_routes_arr(r: json::Reader&, out: config::EdgeConfig&, had_err: bool&) {
    guard json::peek(r) == '[' else {
        json::skip(r);
        had_err = true;
        return;
    }
    out.routes.clear();
    json::each_element(r) {
        parse_route_item(r, out, had_err);
    };
}

// Parses `runtime.compression` JSON object fields into `comp`.
//
// Example:
//   r = `{"enabled":true,"gzip":true,"zstd":true,"min_bytes":1024,"level":3}`
//   returns: had_err = false, comp.enabled = true
inline fn parse_compression_obj(
    r:       json::Reader&,
    comp:    config::CompressionConfig&,
    had_err: bool&,
) {
    guard json::peek(r) == '{' else {
        json::skip(r);
        had_err = true;
        return;
    }
    json::each_member(r) { key =>
        if key == "enabled" {
            comp.enabled = read_json_bool_val(r, had_err);
        } else if key == "gzip" {
            comp.gzip = read_json_bool_val(r, had_err);
        } else if key == "zstd" {
            comp.zstd = read_json_bool_val(r, had_err);
        } else if key == "min_bytes" {
            comp.min_bytes = read_json_i64_bounded(r, 0, 1048576, had_err);
        } else if key == "level" {
            comp.level = read_json_i64_bounded(r, 0, 22, had_err) as! i32;
        } else {
            json::skip(r);
        }
    };
}

// Parses runtime connection/header/body-timeout/compression limit keys into `rt`.
//
// Example:
//   key = "max_header_bytes", r = `32768` -> returns true, rt.max_header_bytes = 32768
inline fn parse_runtime_limit_member(
    key:     const u8[:],
    r:       json::Reader&,
    rt:      config::RuntimeConfig&,
    had_err: bool&,
) -> bool {
    if key == "max_conns_per_worker" {
        rt.max_conns_per_worker = read_json_i64_bounded(r, 0, 1000000, had_err) as! i32;
        return true;
    }
    if key == "max_conns_per_ip" {
        rt.max_conns_per_ip = read_json_i64_bounded(r, 0, 1000000, had_err) as! i32;
        return true;
    }
    if key == "max_header_bytes" {
        rt.max_header_bytes = read_json_i64_bounded(r, 0, 1048576, had_err);
        return true;
    }
    if key == "max_uri_bytes" {
        rt.max_uri_bytes = read_json_i64_bounded(r, 0, 1048576, had_err);
        return true;
    }
    if key == "max_header_value_bytes" {
        rt.max_header_value_bytes = read_json_i64_bounded(r, 0, 1048576, had_err);
        return true;
    }
    if key == "tls_handshake_timeout_ms" {
        rt.tls_handshake_timeout_ms = read_json_i64_bounded(r, 0, 3600000, had_err) as! u64;
        return true;
    }
    if key == "min_body_rate_bps" {
        rt.min_body_rate_bps = read_json_i64_bounded(r, 0, 1048576000, had_err) as! u64;
        return true;
    }
    if key == "body_rate_window_ms" {
        rt.body_rate_window_ms = read_json_i64_bounded(r, 0, 3600000, had_err) as! u64;
        return true;
    }
    if key == "max_body_timeout_ms" {
        rt.max_body_timeout_ms = read_json_i64_bounded(r, 0, 86400000, had_err) as! u64;
        return true;
    }
    if key == "early_response_drain_bytes" {
        rt.early_response_drain_bytes = read_json_i64_bounded(r, 0, 1073741824, had_err);
        return true;
    }
    if key == "compression" {
        parse_compression_obj(r, rt.compression, had_err);
        return true;
    }
    return false;
}

// Parses the `runtime` JSON configuration object into `rt`.
//
// Example:
//   r = `{"workers":2,"via_pseudonym":"goose-edge"}`
//   returns: had_err = false, rt.workers = 2
fn parse_runtime_obj(r: json::Reader&, rt: config::RuntimeConfig&, had_err: bool&) {
    guard json::peek(r) == '{' else {
        json::skip(r);
        had_err = true;
        return;
    }
    json::each_member(r) { key =>
        if parse_runtime_limit_member(key, r, rt, had_err) {
        } else if key == "node_id" {
            read_json_str(r, rt.node_id, had_err);
        } else if key == "workers" {
            rt.workers = read_json_i64_bounded(r, 0, 1024, had_err) as! i32;
        } else if key == "drain_timeout_sec" {
            rt.drain_timeout_sec = read_json_i64_bounded(r, 0, 86400, had_err) as! i32;
        } else if key == "trust_xff" {
            rt.trust_xff = read_json_bool_val(r, had_err);
        } else if key == "via_pseudonym" {
            read_json_str(r, rt.via_pseudonym, had_err);
        } else if key == "log_level" {
            read_json_str(r, rt.log_level, had_err);
        } else if key == "log_path" {
            read_json_str(r, rt.log_path, had_err);
        } else if key == "maintenance_html_file" {
            read_json_str(r, rt.maintenance_html_file, had_err);
        } else {
            json::skip(r);
        }
    };
}
