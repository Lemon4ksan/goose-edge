// SPDX-License-Identifier: Apache-2.0

// Internal JSON parsers for routes and runtime settings in goose-edge.
namespace config_internal;

import std;
import json;
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import .types;
import .parse_primitives_internal;

namespace core = wing_core;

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

inline fn parse_compression_member(
    key:     const u8[:],
    r:       json::Reader&,
    comp:    config::CompressionConfig&,
    had_err: bool&,
) {
    if key == "enabled" {
        comp.enabled = read_json_bool_val(r, had_err);
    } else if key == "gzip" {
        comp.gzip = read_json_bool_val(r, had_err);
    } else if key == "brotli" {
        comp.brotli = read_json_bool_val(r, had_err);
    } else if key == "zstd" {
        comp.zstd = read_json_bool_val(r, had_err);
    } else if key == "min_bytes" {
        comp.min_bytes = read_json_i64_bounded(r, 0, 1048576, had_err);
    } else if key == "level" {
        comp.level = read_json_i64_bounded(r, 0, 22, had_err) as! i32;
    } else {
        json::skip(r);
    }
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
        parse_compression_member(key, r, comp, had_err);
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
