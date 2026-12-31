// SPDX-License-Identifier: Apache-2.0

// Internal router host matching, URI safety checks, and hash-key helpers.
namespace router_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import config.config;

namespace core = wing_core;

const HOST_TIER_NONE:     i32 = 0;
const HOST_TIER_CATCHALL: i32 = 1;
const HOST_TIER_WILDCARD: i32 = 2;
const HOST_TIER_EXACT:    i32 = 3;

// ASCII 0x21..0x7E excluding '/', '\\', '@', '?', '#', '[', ']', ':', '*'.
const VALID_HOST_LO: u64 = 0x7BFF7BF600000000;
const VALID_HOST_HI: u64 = 0x7FFFFFFFC7FFFFFE;

fn is_valid_port_str(port_str: const u8[:]) -> bool {
    guard port_str.len > 0 && port_str.len <= 5 else { return false; }
    let port, ok = port_str.parse_u32_dec();
    return ok && port >= 1 && port <= 65535;
}

inline fn is_valid_domain_char(b: u8) -> bool {
    if b < 64 { return ((VALID_HOST_LO >> b) & 1) != 0; }
    return b < 128 && ((VALID_HOST_HI >> (b - 64)) & 1) != 0;
}

checkfree fn normalize_bracketed_ipv6(raw_host: const u8[:], out_host: u8[..255]&) -> bool {
    let close_idx = raw_host.index_of_byte(']');
    guard close_idx > 1 && close_idx < raw_host.len else { return false; }
    let inner = raw_host[1..close_idx];
    let rest = raw_host[close_idx + 1..];
    if rest.len > 0 {
        guard rest[0] == ':' && is_valid_port_str(rest[1..]) else { return false; }
    }
    let ip, ok = url::parse_ip_addr(inner);
    guard ok && ip.family == url::IpFamily.V6 else { return false; }
    return url::format_ip_addr(ip, out_host);
}

abortfree fn classify_host_match(route_host: const u8[:], norm_host: const u8[:]) -> i32 {
    if route_host == "*" { return HOST_TIER_CATCHALL; }
    var pat = route_host.trim_end_byte('.');
    guard pat.len > 0 else { return HOST_TIER_NONE; }
    if pat.len > 2 && pat[0] == '*' && pat[1] == '.' {
        let suffix = pat[1..];
        return if norm_host.len > suffix.len && norm_host.ends_with_fold(suffix) {
            HOST_TIER_WILDCARD
        } else {
            HOST_TIER_NONE
        };
    }
    if pat.len >= 2 && pat[0] == '[' && pat[pat.len - 1] == ']' { pat = pat[1..^1]; }
    return if norm_host.eq_ascii_fold(pat) { HOST_TIER_EXACT } else { HOST_TIER_NONE };
}

abortfree fn matches_path_prefix(path: const u8[:], prefix: const u8[:]) -> bool {
    guard prefix.len > 0 && prefix[0] == '/' else { return false; }
    if prefix.len == 1 { return path.len > 0 && path[0] == '/'; }
    let plen = prefix.len;
    guard path.len >= plen && path[plen - 1] == prefix[plen - 1] &&
        path[plen - 2] == prefix[plen - 2] else {
        return false;
    }
    if path.len > plen && prefix[plen - 1] != '/' && path[plen] != '/' {
        return false;
    }
    return path.starts_with(prefix);
}

abortfree inline fn is_pct_dot_at(seg: const u8[:], off: i64) -> bool {
    guard off >= 0 && off + 2 < seg.len else { return false; }
    return seg[off] == '%' && seg[off + 1] == '2' && ((seg[off + 2] | 0x20) == 'e');
}

abortfree fn is_dot_segment_encoded(seg: const u8[:]) -> bool {
    return match seg.len {
        1 => seg[0] == '.',
        2 => seg[0] == '.' && seg[1] == '.',
        3 => is_pct_dot_at(seg, 0),
        4 => (seg[0] == '.' && is_pct_dot_at(seg, 1)) || (is_pct_dot_at(seg, 0) && seg[3] == '.'),
        6 => is_pct_dot_at(seg, 0) && is_pct_dot_at(seg, 3),
        _ => false,
    };
}

abortfree fn is_valid_pct_escape(s: const u8[:], i: i64, is_path: bool) -> bool {
    guard i + 2 < s.len else { return false; }
    let hi = goose_core::hex_digit_to_val(s[i + 1]);
    let lo = goose_core::hex_digit_to_val(s[i + 2]);
    guard hi >= 0 && lo >= 0 else { return false; }
    let val = (hi << 4) | lo;
    return val != 0x00 && val != 0x0A && val != 0x0D && (!is_path || (val != 0x2F && val != 0x5C));
}

abortfree fn validate_uri_part(s: const u8[:], is_path: bool) -> bool {
    var skip:        i64  = 0;
    var seg_start:   i64  = 1;
    var seg_suspect: bool = false;
    for b, i in s {
        if skip > 0 {
            skip -= 1;
            continue;
        }
        guard b > 0x20 && b != 0x7F && b != '#' else { return false; }
        if is_path && b == '\\' { return false; }
        if is_path && b == '/' && i > 0 {
            guard !seg_suspect || seg_start < 0 || seg_start > i ||
                !is_dot_segment_encoded(s[seg_start..i]) else {
                return false;
            }
            seg_start = i + 1;
            seg_suspect = false;
            continue;
        }
        if is_path && b == '.' { seg_suspect = true; }
        if b == '%' {
            guard is_valid_pct_escape(s, i, is_path) else { return false; }
            seg_suspect = true;
            skip = 2;
        }
    }
    if is_path && seg_suspect && seg_start >= 0 && seg_start <= s.len {
        return !is_dot_segment_encoded(s[seg_start..]);
    }
    return true;
}

abortfree fn validate_match_uri_parts(path: const u8[:], query: const u8[:], has_query: bool) -> bool {
    guard path.len > 0 && path[0] == '/' else { return false; }
    guard validate_uri_part(path, true) else { return false; }
    return !has_query || validate_uri_part(query, false);
}

abortfree fn select_best_route_idx(
    routes:    const config::RouteConfig[:],
    norm_host: const u8[:],
    path:      const u8[:],
) -> i64 {
    var best_idx:    i64 = -1;
    var best_tier:   i32 = HOST_TIER_NONE;
    var best_pfx_ln: i64 = -1;
    for &rt, i in routes {
        let pfx_len = rt.path_prefix.len;
        let tier = if rt.host.len == 1 && rt.host[0] == '*' {
            HOST_TIER_CATCHALL
        } else {
            classify_host_match(rt.host[..], norm_host)
        };
        if tier == HOST_TIER_NONE || tier < best_tier ||
            (tier == best_tier && pfx_len <= best_pfx_ln) {
            continue;
        }
        if !matches_path_prefix(path, rt.path_prefix[..]) {
            continue;
        }
        best_idx = i;
        best_tier = tier;
        best_pfx_ln = pfx_len;
    }
    return best_idx;
}

fn copy_hash_key(val: const u8[:], out_key: u8[..256]&) -> bool {
    guard val.len > 0 && out_key.try_set(val) else {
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
    let m = url::get_query_param(raw_query, param, out_key);
    guard m == url::QueryParamMatch.Value && out_key.len > 0 else {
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
