// SPDX-License-Identifier: Apache-2.0

// Internal JSON parsers for upstream pools in goose-edge.
namespace config_internal;

import std;
import json;
import wing from "github.com/Lemon4ksan/goose-wing@v0.6.0";
import .types;
import .parse_primitives_internal;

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
