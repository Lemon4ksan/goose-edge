// SPDX-License-Identifier: Apache-2.0

// Public host normalization, route matching, and URI rewriting for goose-edge.
namespace router;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import config.config;
import .matcher_internal;

namespace core = wing_core;

struct RouteMatch {
    route_idx:     i32        = -1,
    pool_idx:      i32        = -1,
    rewritten_uri: u8[..8192] = [],
}

inline fn reset_route_match(out_match: RouteMatch&) {
    out_match.route_idx = -1;
    out_match.pool_idx = -1;
    out_match.rewritten_uri.clear();
}

// Normalizes an HTTP `Host` header value by lowercasing ASCII, stripping
// optional `:port`, stripping at most one trailing dot, and unbracketing IPv6
// literals. Rejects empty hosts, invalid ports, whitespace/control chars, `/`,
// `@`, `*`, double dots, and unbracketed IPv6 literals. Clears `out_host` on failure.
//
// Example:
//   raw_host = "API.Example.COM.:443"
//   returns: true, out_host = "api.example.com"
checkfree fn normalize_host_header(raw_host: const u8[:], out_host: u8[..255]&) -> bool {
    out_host.clear();
    guard raw_host.len > 0 else { return false; }

    if raw_host[0] == '[' {
        return router_internal::normalize_bracketed_ipv6(raw_host, out_host);
    }

    let first_colon = raw_host.index_of_byte(':');
    var host_part = raw_host;
    if first_colon >= 0 && first_colon < raw_host.len {
        let port_part = raw_host[first_colon + 1..];
        guard router_internal::is_valid_port_str(port_part) else {
            return false;
        }
        host_part = raw_host[..first_colon];
    }

    let trimmed_host, _ = host_part.strip_suffix(".");
    host_part = trimmed_host;
    guard host_part.len > 0 && host_part.len <= out_host.cap else { return false; }
    guard host_part[0] != '.' && host_part[host_part.len - 1] != '.' else { return false; }

    var committed = false;
    defer if !committed { out_host.clear(); };
    var prev_dot = false;
    for b in host_part {
        guard router_internal::is_valid_domain_char(b) else { return false; }
        guard !(b == '.' && prev_dot) else { return false; }
        prev_dot = (b == '.');
        guard out_host.len < out_host.cap else { return false; }
        out_host.push(goose_core::ascii_to_lower(b));
    }
    committed = true;
    return true;
}

checkfree fn rewrite_route_uri(
    path:         const u8[:],
    query:        const u8[:],
    has_query:    bool,
    strip_prefix: const u8[:],
    out_uri:      u8[..8192]&,
) -> bool {
    out_uri.clear();
    var rest = path;
    let clean_strip = strip_prefix.trim_end_byte('/');
    if clean_strip.len > 0 && path.len >= clean_strip.len &&
        router_internal::matches_path_prefix(path, clean_strip) {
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

abortfree fn is_valid_match_uri(uri: const u8[:]) -> bool {
    guard uri.len > 0 && uri[0] == '/' else { return false; }
    let path, query, has_query = uri.split_once_byte('?');
    return router_internal::validate_match_uri_parts(path, query, has_query);
}

fn match_route_validated(
    routes:    const config::RouteConfig[:],
    norm_host: const u8[:],
    path:      const u8[:],
    query:     const u8[:],
    has_query: bool,
    out_match: RouteMatch&,
) -> bool {
    let best_idx = router_internal::select_best_route_idx(routes, norm_host, path);
    guard best_idx >= 0 && best_idx < routes.len else { return false; }
    let winner .= routes[best_idx];
    guard rewrite_route_uri(
        path, query, has_query, winner.strip_prefix[..], out_match.rewritten_uri,
    ) else {
        reset_route_match(out_match);
        return false;
    }
    out_match.route_idx = best_idx as i32;
    out_match.pool_idx = -1;
    return true;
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
    guard uri.len > 0 && uri[0] == '/' else { return false; }
    let path, query, has_query = uri.split_once_byte('?');
    guard router_internal::validate_match_uri_parts(path, query, has_query) else { return false; }

    var norm_host: u8[..255] = [];
    guard normalize_host_header(host_hdr, norm_host) else { return false; }
    return match_route_validated(routes, norm_host[..], path, query, has_query, out_match);
}

// Selects the highest-precedence L4 SNI passthrough route matching `sni_host` for `listener_name`
// (exact domain match beats wildcard `*.domain`). Returns the route index, or `-1` on no match.
//
// Example:
//   routes = [{ domain: "pass.example.com", pool: "raw" }], sni_host = "PASS.example.com."
//   returns: 0
abortfree fn match_sni_passthrough_route(
    routes:        const config::SniPassthroughRoute[:],
    listener_name: const u8[:],
    sni_host:      const u8[:],
) -> i64 {
    let clean_sni = sni_host.trim_end_byte('.');
    guard clean_sni.len > 0 && clean_sni.len <= config::MAX_DOMAIN_NAME_LEN else { return -1; }
    var best_idx:  i64 = -1;
    var best_tier: i32 = router_internal::HOST_TIER_NONE;
    for &rt, i in routes {
        if rt.listener_name.len > 0 && rt.listener_name[..] != listener_name {
            continue;
        }
        let tier = router_internal::classify_host_match(rt.domain[..], clean_sni);
        if tier > best_tier && tier >= router_internal::HOST_TIER_WILDCARD {
            best_idx = i;
            best_tier = tier;
            if tier == router_internal::HOST_TIER_EXACT {
                return best_idx;
            }
        }
    }
    return best_idx;
}
