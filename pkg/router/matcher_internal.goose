// SPDX-License-Identifier: Apache-2.0

// Internal router host matching, URI safety checks, and hash-key helpers.
namespace router_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import pkg.config.config;

const HOST_TIER_NONE:     i32 = 0;
const HOST_TIER_CATCHALL: i32 = 1;
const HOST_TIER_WILDCARD: i32 = 2;
const HOST_TIER_EXACT:    i32 = 3;

fn is_valid_port_str(port_str: const u8[:]) -> bool {
    guard port_str.len > 0 && port_str.len <= 5 else { return false; }
    let port, ok = port_str.parse_u32_dec();
    return ok && port >= 1 && port <= 65535;
}

inline fn is_valid_domain_char(b: u8) -> bool {
    if b <= 0x20 || b >= 0x7F { return false; }
    return b != '/' && b != '\\' && b != '@' && b != '?' && b != '#' &&
        b != '[' && b != ']' && b != ':' && b != '*';
}

fn normalize_bracketed_ipv6(raw_host: const u8[:], out_host: u8[..255]&) -> bool {
    let close_idx = raw_host.index_of_byte(']');
    guard close_idx > 1 && close_idx < raw_host.len else { return false; }
    let inner = raw_host[1..close_idx];
    let rest = raw_host[close_idx + 1..];
    if rest.len > 0 {
        guard rest[0] == ':' && is_valid_port_str(rest[1..]) else { return false; }
    }
    let ip, ok = core::parse_ip_addr(inner);
    guard ok && ip.family == core::IpFamily.V6 else { return false; }
    return core::format_ip_addr(ip, out_host);
}

fn classify_host_match(route_host: const u8[:], norm_host: const u8[:]) -> i32 {
    if route_host == "*" {
        return HOST_TIER_CATCHALL;
    }
    var pat = route_host.trim_end_byte('.');
    guard pat.len > 0 else { return HOST_TIER_NONE; }
    if pat.len > 2 && pat[0] == '*' && pat[1] == '.' {
        let suffix = pat[1..];
        if norm_host.len > suffix.len && norm_host.ends_with_fold(suffix) {
            return HOST_TIER_WILDCARD;
        }
        return HOST_TIER_NONE;
    }
    if pat.len >= 2 && pat[0] == '[' && pat[pat.len - 1] == ']' {
        pat = pat[1..^1];
    }
    if norm_host.eq_ascii_fold(pat) {
        return HOST_TIER_EXACT;
    }
    return HOST_TIER_NONE;
}

fn matches_path_prefix(path: const u8[:], prefix: const u8[:]) -> bool {
    guard prefix.len > 0 && prefix[0] == '/' else { return false; }
    if prefix.len == 1 {
        return path.len > 0 && path[0] == '/';
    }
    guard path.len >= prefix.len && path.starts_with(prefix) else { return false; }
    if prefix[prefix.len - 1] == '/' {
        return true;
    }
    if path.len == prefix.len {
        return true;
    }
    return path[prefix.len] == '/';
}

fn is_forbidden_encoded_byte(hi: i32, lo: i32, is_path: bool) -> bool {
    let val = (hi << 4) | lo;
    if val == 0x00 || val == 0x0A || val == 0x0D { return true; }
    return is_path && (val == 0x2F || val == 0x5C);
}

fn is_dot_segment_encoded(seg: const u8[:]) -> bool {
    var dots: i64 = 0;
    var i:    i64 = 0;
    while i < seg.len {
        if seg[i] == '.' {
            dots += 1;
            i += 1;
            continue;
        }
        let is_pct_dot = seg[i] == '%' && i + 2 < seg.len &&
            seg[i + 1] == '2' && (seg[i + 2] == 'e' || seg[i + 2] == 'E');
        guard is_pct_dot else { return false; }
        dots += 1;
        i += 3;
    }
    return dots == 1 || dots == 2;
}

fn has_safe_uri_encoding(s: const u8[:], is_path: bool) -> bool {
    var i: i64 = 0;
    while i < s.len {
        if is_path && s[i] == '\\' { return false; }
        if s[i] != '%' {
            i += 1;
            continue;
        }
        guard i + 2 < s.len else { return false; }
        let hi = core::hex_digit_to_val(s[i + 1]);
        let lo = core::hex_digit_to_val(s[i + 2]);
        guard hi >= 0 && lo >= 0 && !is_forbidden_encoded_byte(hi, lo, is_path) else {
            return false;
        }
        i += 3;
    }
    return true;
}

fn has_no_dot_segments(path: const u8[:]) -> bool {
    var pos: i64 = 1;
    while pos <= path.len {
        guard pos >= 0 && pos <= path.len else { break; }
        let rel = path[pos..].index_of_byte('/');
        var end = path.len;
        if rel >= 0 && pos + rel <= path.len {
            end = pos + rel;
        }
        guard end >= pos && end <= path.len else { break; }
        if is_dot_segment_encoded(path[pos..end]) { return false; }
        if rel < 0 { break; }
        pos = end + 1;
    }
    return true;
}

fn select_best_route_idx(
    routes:    const config::RouteConfig[:],
    norm_host: const u8[:],
    path:      const u8[:],
) -> i64 {
    var best_idx:    i64 = -1;
    var best_tier:   i32 = HOST_TIER_NONE;
    var best_pfx_ln: i64 = -1;
    for &rt, i in routes {
        let tier = classify_host_match(rt.host[..], norm_host);
        if tier == HOST_TIER_NONE || !matches_path_prefix(path, rt.path_prefix[..]) {
            continue;
        }
        let pfx_len = rt.path_prefix.len;
        if tier > best_tier || (tier == best_tier && pfx_len > best_pfx_ln) {
            best_idx = i;
            best_tier = tier;
            best_pfx_ln = pfx_len;
        }
    }
    return best_idx;
}

fn copy_hash_key(val: const u8[:], out_key: u8[..256]&) -> bool {
    guard val.len > 0 else { return false; }
    guard out_key.try_set(val) else {
        out_key.clear();
        return false;
    }
    return true;
}

// Extracts query parameter `param` from `uri` into `out_key`. Clears `out_key` on miss.
//
// Example:
//   param = "shard", uri = "/items?shard=s3"
//   returns: true, out_key = "s3"
fn extract_query_hash_key(param: const u8[:], uri: const u8[:], out_key: u8[..256]&) -> bool {
    guard param.len > 0 else { return false; }
    let _, raw_query, has_query = uri.split_once_byte('?');
    guard has_query && raw_query.len > 0 else { return false; }
    let m = core::get_query_param_fast(raw_query, param, out_key);
    guard m == core::QueryParamMatch.Value && out_key.len > 0 else {
        out_key.clear();
        return false;
    }
    return true;
}

// Extracts the normalized path (before `?` or `#`) from `uri` into `out_key`.
//
// Example:
//   uri = "/v1/users?page=2"
//   returns: true, out_key = "/v1/users"
fn extract_path_hash_key(uri: const u8[:], out_key: u8[..256]&) -> bool {
    let path_only, _, _ = uri.split_once_byte('?');
    let clean_path, _, _ = path_only.split_once_byte('#');
    return copy_hash_key(clean_path, out_key);
}
