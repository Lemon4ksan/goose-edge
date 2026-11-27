// SPDX-License-Identifier: Apache-2.0

// Host header normalization, host/path-prefix route matching, and URI rewriting.
namespace router;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import pkg.config.config;

const HOST_TIER_NONE:     i32 = 0;
const HOST_TIER_CATCHALL: i32 = 1;
const HOST_TIER_WILDCARD: i32 = 2;
const HOST_TIER_EXACT:    i32 = 3;

struct RouteMatch {
    route_idx:     i32        = -1,
    pool_idx:      i32        = -1,
    rewritten_uri: u8[..2048] = [],
}

inline fn reset_route_match(out_match: RouteMatch&) {
    out_match.route_idx = -1;
    out_match.pool_idx = -1;
    out_match.rewritten_uri.clear();
}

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
    guard close_idx > 1 else { return false; }
    let inner = raw_host[1..close_idx];
    let rest = raw_host[close_idx + 1..];
    if rest.len > 0 {
        guard rest[0] == ':' && is_valid_port_str(rest[1..]) else { return false; }
    }
    let ip, ok = core::parse_ip_addr(inner);
    guard ok && ip.family == core::IpFamily.V6 else { return false; }
    return core::format_ip_addr(ip, out_host);
}

// Normalizes an HTTP `Host` header value by lowercasing ASCII, stripping
// optional `:port`, stripping at most one trailing dot, and unbracketing IPv6
// literals. Rejects empty hosts, invalid ports, whitespace/control chars, `/`,
// `@`, `*`, double dots, and unbracketed IPv6 literals. Clears `out_host` on failure.
//
// Example:
//   raw_host = "API.Example.COM.:443"
//   returns: true, out_host = "api.example.com"
fn normalize_host_header(raw_host: const u8[:], out_host: u8[..255]&) -> bool {
    out_host.clear();
    guard raw_host.len > 0 else { return false; }

    if raw_host[0] == '[' {
        return normalize_bracketed_ipv6(raw_host, out_host);
    }

    let first_colon = raw_host.index_of_byte(':');
    let last_colon = raw_host.last_index_of_byte(':');
    guard first_colon == last_colon else { return false; }

    var host_part = raw_host;
    if first_colon >= 0 {
        host_part = raw_host[..first_colon];
        guard is_valid_port_str(raw_host[first_colon + 1..]) else { return false; }
    }

    let trimmed_host, _ = host_part.strip_suffix(".");
    host_part = trimmed_host;
    guard host_part.len > 0 && host_part.len <= out_host.cap else { return false; }
    guard host_part[0] != '.' && host_part[host_part.len - 1] != '.' else { return false; }

    var prev_dot = false;
    for b in host_part {
        guard is_valid_domain_char(b) else {
            out_host.clear();
            return false;
        }
        if b == '.' {
            guard !prev_dot else {
                out_host.clear();
                return false;
            }
            prev_dot = true;
        } else {
            prev_dot = false;
        }
        out_host.push(core::to_lower_ascii_byte(b));
    }
    return true;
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
    guard path.starts_with(prefix) else { return false; }
    if prefix[prefix.len - 1] == '/' {
        return true;
    }
    return path.len == prefix.len || path[prefix.len] == '/';
}

fn rewrite_route_uri(
    path:         const u8[:],
    query:        const u8[:],
    has_query:    bool,
    strip_prefix: const u8[:],
    out_uri:      u8[..2048]&,
) -> bool {
    out_uri.clear();
    var rest = path;
    let clean_strip = strip_prefix.trim_end_byte('/');
    if clean_strip.len > 0 && matches_path_prefix(path, clean_strip) {
        rest = path[clean_strip.len..];
    }

    let trimmed_rest = rest.trim_start_byte('/');
    guard out_uri.try_push('/') && out_uri.try_append(trimmed_rest) else {
        out_uri.clear();
        return false;
    }
    if has_query {
        guard out_uri.try_push('?') && out_uri.try_append(query) else {
            out_uri.clear();
            return false;
        }
    }
    return true;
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
        let rel = path[pos..].index_of_byte('/');
        let end = if rel >= 0 { pos + rel } else { path.len };
        if is_dot_segment_encoded(path[pos..end]) { return false; }
        if rel < 0 { break; }
        pos = end + 1;
    }
    return true;
}

fn is_valid_match_uri(uri: const u8[:]) -> bool {
    guard uri.len > 0 && uri[0] == '/' else { return false; }
    guard core::swar_find_ctl(uri) == uri.len && !uri.contains_byte(0x7F) else { return false; }
    guard !uri.contains_byte(' ') && !uri.contains_byte('#') else { return false; }
    let path, query, has_query = uri.split_once_byte('?');
    guard has_safe_uri_encoding(path, true) && has_no_dot_segments(path) else { return false; }
    return !has_query || has_safe_uri_encoding(query, false);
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

// Selects the highest-precedence matching route (exact host > wildcard `*.dom`
// > `*`, then longest segment-aware `path_prefix`) and writes the rewritten
// query-preserving URI into `out_match`. Leaves `out_match.pool_idx = -1`.
//
// Example:
//   host_hdr = "api.example.com:443", uri = "/api/v1?a=1", strip_prefix = "/api"
//   returns: true, out_match.rewritten_uri = "/v1?a=1"
fn match_route(
    routes:    const config::RouteConfig[:],
    host_hdr:  const u8[:],
    uri:       const u8[:],
    out_match: RouteMatch&,
) -> bool {
    reset_route_match(out_match);
    guard is_valid_match_uri(uri) else { return false; }

    var norm_host: u8[..255] = [];
    guard normalize_host_header(host_hdr, norm_host) else { return false; }

    let path, query, has_query = uri.split_once_byte('?');
    guard path.len > 0 && path[0] == '/' else { return false; }

    let best_idx = select_best_route_idx(routes, norm_host[..], path);
    guard best_idx >= 0 else { return false; }
    let winner .= routes[best_idx];
    guard rewrite_route_uri(path, query, has_query, winner.strip_prefix[..], out_match.rewritten_uri) else {
        reset_route_match(out_match);
        return false;
    }
    out_match.route_idx = best_idx as i32;
    out_match.pool_idx = -1;
    return true;
}
