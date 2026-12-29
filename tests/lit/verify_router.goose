// SPDX-License-Identifier: Apache-2.0
// RUN: goose build --offline -O0 --cc gcc %s -o %t.exe
// RUN: %t.exe | %FileCheck %s
// CHECK: EDGE_ROUTER_OK

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import cli from "Lemon4ksan/goose-cli@v0.1.0";
import goose_path from "Lemon4ksan/goose-path@v0.1.0";
import wing from "github.com/Lemon4ksan/goose-wing@v0.8.0";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import edge from "../..";

namespace http = wing_http;

fn make_route(
    name:         const u8[:],
    host:         const u8[:],
    path_prefix:  const u8[:],
    strip_prefix: const u8[:],
    pool:         const u8[:],
) -> config::RouteConfig {
    var rt = config::RouteConfig { .. };
    assert(rt.name.try_set(name));
    assert(rt.host.try_set(host));
    assert(rt.path_prefix.try_set(path_prefix));
    assert(rt.strip_prefix.try_set(strip_prefix));
    assert(rt.pool.try_set(pool));
    return rt;
}

fn test_normalize_host() {
    var out: u8[..255] = [];

    assert(router::normalize_host_header("API.Example.COM.:443", out));
    assert(out[..] == "api.example.com");

    assert(router::normalize_host_header("example.com", out));
    assert(out[..] == "example.com");

    assert(!router::normalize_host_header("example.com..:8080", out));
    assert(out.len == 0);

    assert(router::normalize_host_header("[::1]:8443", out));
    assert(out[..] == "::1");

    assert(router::normalize_host_header("[::1]", out));
    assert(out[..] == "::1");

    assert(router::normalize_host_header("[2001:DB8::1]:443", out));
    assert(out[..] == "2001:db8::1");

    assert(router::normalize_host_header("[2001:0db8:0000:0000::0001]:443", out));
    assert(out[..] == "2001:db8::1");

    assert(!router::normalize_host_header("*.example.com", out));
    assert(out.len == 0);

    // Negative cases must return false and clear out_host
    assert(out.try_set("stale.example.com"));
    assert(!router::normalize_host_header("", out));
    assert(out.len == 0);

    assert(out.try_set("stale.example.com"));
    assert(!router::normalize_host_header(".", out));
    assert(out.len == 0);

    assert(!router::normalize_host_header(":443", out));
    assert(!router::normalize_host_header("example.com:", out));
    assert(!router::normalize_host_header("example.com:0", out));
    assert(!router::normalize_host_header("example.com:70000", out));
    assert(!router::normalize_host_header("example.com:abc", out));
    assert(!router::normalize_host_header("user@example.com", out));
    assert(!router::normalize_host_header("example.com/path", out));
    assert(!router::normalize_host_header("bad host", out));
    assert(!router::normalize_host_header("bad\r\nhost", out));
    assert(!router::normalize_host_header("[::1", out));
    assert(!router::normalize_host_header("::1", out));
    assert(!router::normalize_host_header("[not-ipv6]", out));
    assert(!router::normalize_host_header(".example.com", out));
    assert(!router::normalize_host_header("a..b", out));
    assert(out.len == 0);
}

fn make_test_routes() -> config::RouteConfig[..8] {
    var routes: config::RouteConfig[..8] = [];
    assert(routes.try_push(make_route("catch-all", "*", "/", "", "fallback")));
    assert(routes.try_push(make_route("wild-api", "*.example.com", "/api", "/api", "wild-api")));
    assert(routes.try_push(make_route("wild-v2", "*.example.com", "/api/v2", "/api/v2", "wild-v2")));
    assert(routes.try_push(make_route("exact-api", "api.example.com", "/api", "/api", "exact-api")));
    assert(routes.try_push(make_route("exact-v1", "api.example.com", "/api/v1", "/api", "exact-v1")));
    assert(routes.try_push(make_route("v6-route", "[::1]", "/ipv6", "", "v6-pool")));
    return routes;
}

fn test_route_matching_positive(routes: const config::RouteConfig[:]) {
    var m = router::RouteMatch { .. };

    // Exact host + longest prefix wins over wildcard and catch-all; query preserved
    assert(router::match_route(routes, "API.Example.COM.:443", "/api/v1?a=1", m));
    assert(m.route_idx == 4);
    assert(m.pool_idx == -1);
    assert(m.rewritten_uri[..] == "/v1?a=1");

    // strip_prefix "/api" rewrites "/api" -> "/" and "/api/" -> "/"
    assert(router::match_route(routes, "api.example.com", "/api", m));
    assert(m.route_idx == 3);
    assert(m.rewritten_uri[..] == "/");

    assert(router::match_route(routes, "api.example.com", "/api/", m));
    assert(m.route_idx == 3);
    assert(m.rewritten_uri[..] == "/");

    // Double-slash open-redirect guard after strip_prefix
    assert(router::match_route(routes, "api.example.com", "/api//evil.com", m));
    assert(m.route_idx == 3);
    assert(m.rewritten_uri[..] == "/evil.com");

    assert(router::match_route(routes, "api.example.com", "/api///evil.com?next=1", m));
    assert(m.route_idx == 3);
    assert(m.rewritten_uri[..] == "/evil.com?next=1");

    // Segment boundary: "/api2" must NOT match "/api"; falls back to catch-all "/"
    assert(router::match_route(routes, "api.example.com", "/api2", m));
    assert(m.route_idx == 0);
    assert(m.rewritten_uri[..] == "/api2");

    // Wildcard host matches multi-label and single-label subdomains
    assert(router::match_route(routes, "sub.example.com:8443", "/api/v2/items?limit=10", m));
    assert(m.route_idx == 2);
    assert(m.rewritten_uri[..] == "/items?limit=10");

    assert(router::match_route(routes, "a.b.example.com", "/api/users", m));
    assert(m.route_idx == 1);
    assert(m.rewritten_uri[..] == "/users");

    // Bare apex domain does NOT match "*.example.com"
    assert(router::match_route(routes, "example.com", "/api/users", m));
    assert(m.route_idx == 0);
    assert(m.rewritten_uri[..] == "/api/users");

    // IPv6 host match
    assert(router::match_route(routes, "[::1]:8443", "/ipv6/status", m));
    assert(m.route_idx == 5);
    assert(m.rewritten_uri[..] == "/ipv6/status");
}

fn test_route_matching_negative(routes: const config::RouteConfig[:]) {
    var m = router::RouteMatch { .. };

    assert(!router::match_route(routes, "bad/host", "/api", m));
    assert(m.route_idx == -1 && m.pool_idx == -1 && m.rewritten_uri.len == 0);

    assert(router::match_route(routes, "api.example.com", "/api", m));
    assert(!router::match_route(routes, "api.example.com", "no-leading-slash", m));
    assert(m.route_idx == -1 && m.pool_idx == -1 && m.rewritten_uri.len == 0);

    assert(!router::match_route(routes, "api.example.com", "/bad\r\npath", m));
    assert(m.route_idx == -1 && m.pool_idx == -1 && m.rewritten_uri.len == 0);

    assert(!router::match_route(routes, "api.example.com", "/bad path", m));
    assert(!router::match_route(routes, "api.example.com", "/api#frag", m));
    assert(!router::match_route(routes, "api.example.com", "/a%00b", m));
    assert(!router::match_route(routes, "api.example.com", "/../../etc/passwd", m));
    assert(!router::match_route(routes, "api.example.com", "/%2e%2e/etc/passwd", m));
    assert(!router::match_route(routes, "api.example.com", "/a/%2E/b", m));
    assert(!router::match_route(routes, "api.example.com", "/a/..", m));
    assert(!router::match_route(routes, "api.example.com", "/a%5cb", m));
    assert(!router::match_route(routes, "api.example.com", "/a%2fb", m));
    assert(!router::match_route(routes, "api.example.com", "/a\\b", m));
    assert(!router::match_route(routes, "api.example.com", "/bad%2", m));
    assert(!router::match_route(routes, "api.example.com", "/a?x=%00", m));
    assert(router::match_route(routes, "api.example.com", "/v1.2/foo..bar/baz?b=hello%20world", m));
    assert(m.route_idx == 0 && m.rewritten_uri[..] == "/v1.2/foo..bar/baz?b=hello%20world");
    router::reset_route_match(m);
    assert(m.route_idx == -1 && m.pool_idx == -1 && m.rewritten_uri.len == 0);

    // No match when no catch-all exists
    var strict_routes: config::RouteConfig[..2] = [];
    assert(strict_routes.try_push(make_route("only-api", "api.example.com", "/api", "", "p1")));
    assert(!router::match_route(strict_routes[..], "other.example.com", "/api", m));
    assert(m.route_idx == -1 && m.pool_idx == -1 && m.rewritten_uri.len == 0);

    // 3000-byte URI succeeds under raised 8192-byte rewritten_uri limit (Section 5)
    var mid_uri: u8[..3008] = [];
    assert(mid_uri.try_push('/'));
    for _ in 2999 {
        assert(mid_uri.try_push('a'));
    }
    assert(router::match_route(routes, "api.example.com", mid_uri[..], m));
    assert(m.rewritten_uri.len == 3000);

    // Over-capacity rewritten_uri (> 8192 bytes) fails and resets out_match
    var huge_uri: u8[..8200] = [];
    assert(huge_uri.try_push('/'));
    for _ in 8192 {
        assert(huge_uri.try_push('a'));
    }
    assert(router::match_route(routes, "api.example.com", "/api", m));
    assert(!router::match_route(routes, "api.example.com", huge_uri[..], m));
    assert(m.route_idx == -1 && m.pool_idx == -1 && m.rewritten_uri.len == 0);
}

fn fill_repeat_bytes(count: i64, ch: u8) -> u8[..260] {
    var out: u8[..260] = [];
    for _ in count {
        assert(out.try_push(ch));
    }
    return out;
}

fn test_extract_hash_key_ip_and_header() {
    var hdrs = http::HeaderMap { .. };
    assert(http::append_header(hdrs, "x-tenant-id", "tenant-42"));
    assert(http::append_header(hdrs, "X-Empty", ""));
    let long_val = fill_repeat_bytes(257, 'v');
    assert(http::append_header(hdrs, "X-Too-Long", long_val[..]));

    var key: u8[..256] = [];

    // 1. client_ip
    let ip_spec = config::HashKeySpec { kind: config::HashKeyKind.ClientIp, .. };
    assert(router::extract_hash_key(ip_spec, "203.0.113.5", "/v1", hdrs, key));
    assert(key[..] == "203.0.113.5");
    assert(!router::extract_hash_key(ip_spec, "", "/v1", hdrs, key));
    assert(key.len == 0);

    let long_ip = fill_repeat_bytes(257, '1');
    assert(!router::extract_hash_key(ip_spec, long_ip[..], "/v1", hdrs, key));
    assert(key.len == 0);

    // 2. header:X-Tenant-Id (case-insensitive) and >256B overflow rejection
    var hdr_spec = config::HashKeySpec { kind: config::HashKeyKind.Header, .. };
    assert(hdr_spec.param.try_set("X-Tenant-Id"));
    assert(router::extract_hash_key(hdr_spec, "1.2.3.4", "/v1", hdrs, key));
    assert(key[..] == "tenant-42");

    var missing_hdr = config::HashKeySpec { kind: config::HashKeyKind.Header, .. };
    assert(missing_hdr.param.try_set("X-Missing"));
    assert(!router::extract_hash_key(missing_hdr, "1.2.3.4", "/v1", hdrs, key));
    assert(key.len == 0);

    var empty_hdr = config::HashKeySpec { kind: config::HashKeyKind.Header, .. };
    assert(empty_hdr.param.try_set("X-Empty"));
    assert(!router::extract_hash_key(empty_hdr, "1.2.3.4", "/v1", hdrs, key));
    assert(key.len == 0);

    var long_hdr = config::HashKeySpec { kind: config::HashKeyKind.Header, .. };
    assert(long_hdr.param.try_set("X-Too-Long"));
    assert(!router::extract_hash_key(long_hdr, "1.2.3.4", "/v1", hdrs, key));
    assert(key.len == 0);
}

fn test_extract_hash_key_query_and_path() {
    let hdrs = http::HeaderMap { .. };
    var key: u8[..256] = [];

    // 3. query:shard and >256B value truncation/overflow rejection
    var q_spec = config::HashKeySpec { kind: config::HashKeyKind.Query, .. };
    assert(q_spec.param.try_set("shard"));
    assert(router::extract_hash_key(q_spec, "1.2.3.4", "/items?foo=1&shard=s3&bar=2", hdrs, key));
    assert(key[..] == "s3");
    assert(router::extract_hash_key(q_spec, "1.2.3.4", "/items?shard=team%2D1", hdrs, key));
    assert(key[..] == "team-1");

    var q_long_uri: u8[..300] = [];
    assert(q_long_uri.try_set("/items?shard="));
    let long_q = fill_repeat_bytes(257, 'q');
    assert(q_long_uri.try_append(long_q[..]));
    assert(!router::extract_hash_key(q_spec, "1.2.3.4", q_long_uri[..], hdrs, key));
    assert(key.len == 0);

    assert(!router::extract_hash_key(q_spec, "1.2.3.4", "/items?foo=1", hdrs, key));
    assert(key.len == 0);
    assert(!router::extract_hash_key(q_spec, "1.2.3.4", "/items?shard", hdrs, key));
    assert(key.len == 0);
    assert(!router::extract_hash_key(q_spec, "1.2.3.4", "/items?shard=", hdrs, key));
    assert(key.len == 0);
    assert(!router::extract_hash_key(q_spec, "1.2.3.4", "/items", hdrs, key));
    assert(key.len == 0);

    // 4. path (strips ?query)
    let path_spec = config::HashKeySpec { kind: config::HashKeyKind.Path, .. };
    assert(router::extract_hash_key(path_spec, "1.2.3.4", "/v1/orders?page=2", hdrs, key));
    assert(key[..] == "/v1/orders");
    assert(!router::extract_hash_key(path_spec, "1.2.3.4", "", hdrs, key));
    assert(key.len == 0);

    // 5. none
    let none_spec = config::HashKeySpec { kind: config::HashKeyKind.None, .. };
    assert(!router::extract_hash_key(none_spec, "1.2.3.4", "/v1", hdrs, key));
    assert(key.len == 0);
}

fn main() {
    test_normalize_host();
    let routes = make_test_routes();
    test_route_matching_positive(routes[..]);
    test_route_matching_negative(routes[..]);
    test_extract_hash_key_ip_and_header();
    test_extract_hash_key_query_and_path();
    print("EDGE_ROUTER_OK\n");
}
