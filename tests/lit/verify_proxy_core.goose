// SPDX-License-Identifier: Apache-2.0
// RUN: goose build --offline -O0 --cc gcc %s -o %t.exe
// RUN: %t.exe | %FileCheck %s
// CHECK: EDGE_PROXY_CORE_OK

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import cli from "Lemon4ksan/goose-cli@v0.1.0";
import goose_path from "Lemon4ksan/goose-path@v0.1.0";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import edge from "../..";

namespace auth = wing_auth;
namespace core = wing_core;
namespace http = wing_http;
namespace proxy = wing_proxy;
namespace security = wing_security;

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

struct ListenerTestOpts {
    redirect_to_https: bool = false,
    acme_enabled:      bool = false,
}

fn make_listener(
    name:     const u8[:],
    port:     u16,
    protocol: config::ListenerProtocol,
    opts:     ListenerTestOpts = ListenerTestOpts { .. },
) -> config::ListenerConfig {
    var lst = config::ListenerConfig {
        bind_port:         port,
        protocol:          protocol,
        redirect_to_https: opts.redirect_to_https,
        acme_enabled:      opts.acme_enabled,
        ..
    };
    assert(lst.name.try_set(name));
    assert(lst.bind_host.try_set("127.0.0.1"));
    return lst;
}

fn make_pool(
    name:     const u8[:],
    policy:   proxy::LbPolicy,
    hash_knd: config::HashKeyKind,
    hash_hdr: const u8[:],
) -> state::SnapshotPool {
    var sp = state::SnapshotPool {
        cluster: proxy::new_upstream_cluster(policy, 3),
        ..
    };
    assert(sp.name.try_set(name));
    sp.hash_key.kind = hash_knd;
    assert(sp.hash_key.param.try_set(hash_hdr));
    return sp;
}

fn add_pool_target(
    sp:      state::SnapshotPool&,
    id:      const u8[:],
    host:    const u8[:],
    port:    u16,
    healthy: bool = true,
) {
    assert(proxy::add_upstream_target_tls(sp.cluster, host, port, 10, false, ""));
    let idx = sp.cluster.targets.len - 1;
    sp.cluster.targets[idx].is_healthy = healthy;
    if !healthy {
        sp.cluster.targets[idx].health_state = proxy::UpstreamHealthState.Down;
    }
    var tid: u8[..64] = [];
    assert(tid.try_set(id));
    assert(sp.target_ids.try_push(tid));
}

fn wire_snapshot_routes(snap: state::RuntimeSnapshot&) {
    snap.route_pool_indices.clear();
    for &rt in snap.routes {
        let p_idx = state::find_snapshot_pool_index(snap, rt.pool[..]);
        assert(snap.route_pool_indices.try_push(p_idx));
    }
}

fn release_limiters(limiters: security::EdgeRateLimiter[>..]&) {
    for &lim in limiters {
        if lim.arena_slot >= 0 {
            security::release_edge_rate_limiter(lim);
        }
    }
    limiters.clear();
}

fn test_h1_request_head_parsing() {
    var head = dataplane::ProxyRequestHead { .. };
    var body_off: i64 = 0;

    // Incomplete frames return 0.
    assert(dataplane::parse_http1_request_head("", 8192, "10.0.0.1", false, head, body_off) == 0);
    assert(dataplane::parse_http1_request_head("\r", 8192, "10.0.0.1", false, head, body_off) == 0);
    assert(dataplane::parse_http1_request_head("\r\n", 8192, "10.0.0.1", false, head, body_off) == 0);
    let partial_h1: const u8[:] = "GET / HTTP/1.1\r\nHost: a\r\n";
    assert(dataplane::parse_http1_request_head(partial_h1, 8192, "10.0.0.1", false, head, body_off) == 0);

    // Malformed preambles return -1 (400).
    let lead_sp_h1: const u8[:] = " GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    assert(dataplane::parse_http1_request_head(lead_sp_h1, 8192, "10.0.0.1", false, head, body_off) == -1);
    assert(head.error_status == 400);
    assert(dataplane::parse_http1_request_head("\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n", 8192, "10.0.0.1", false, head, body_off) == -1);
    assert(head.error_status == 400);

    // Basic HTTP/1.1 GET keeps connection alive and tracks scheme/client_ip/offset.
    let raw_get: const u8[:] = "GET /app?x=1 HTTP/1.1\r\nHost: Example.COM:8080\r\nUser-Agent: unit\r\n\r\n";
    assert(dataplane::parse_http1_request_head(raw_get, 8192, "10.0.0.2", true, head, body_off) == 1);
    assert(head.method[..] == "GET");
    assert(head.uri[..] == "/app?x=1");
    assert(head.host[..] == "Example.COM:8080");
    assert(head.scheme[..] == "https");
    assert(head.client_ip[..] == "10.0.0.2");
    assert(head.keep_alive);
    assert(!head.is_ws_upgrade);
    assert(head.body_mode == proxy::StreamBodyMode.FixedLength);
    assert(head.content_length == 0);
    assert(body_off == raw_get.len);

    // HTTP/1.1 Connection: close.
    let raw_close: const u8[:] = "GET /bye HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n";
    assert(dataplane::parse_http1_request_head(raw_close, 8192, "10.0.0.2", false, head, body_off) == 1);
    assert(head.scheme[..] == "http");
    assert(!head.keep_alive);

    // HTTP/1.0 default close and explicit keep-alive.
    let raw_10: const u8[:] = "GET /old HTTP/1.0\r\nHost: old.test\r\n\r\n";
    assert(dataplane::parse_http1_request_head(raw_10, 8192, "10.0.0.2", false, head, body_off) == 1);
    assert(!head.keep_alive);

    let raw_10_ka: const u8[:] = "GET /old HTTP/1.0\r\nHost: old.test\r\nConnection: keep-alive\r\n\r\n";
    assert(dataplane::parse_http1_request_head(raw_10_ka, 8192, "10.0.0.2", false, head, body_off) == 1);
    assert(head.keep_alive);

    // Oversize header limit -> -1 with 431 (complete and incomplete partial).
    assert(dataplane::parse_http1_request_head(raw_get, 32, "10.0.0.2", false, head, body_off) == -1);
    assert(head.error_status == 431);
    let partial_big: const u8[:] = "GET /a HTTP/1.1\r\nHost: example.com\r\nX-Pad: 0123456789";
    assert(dataplane::parse_http1_request_head(partial_big, 40, "10.0.0.2", false, head, body_off) == -1);
    assert(head.error_status == 431);

    // Transfer-Encoding + Content-Length smuggling (both orders) -> -1 with 400.
    let smuggle_te_cl: const u8[:] = "POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n";
    assert(dataplane::parse_http1_request_head(smuggle_te_cl, 8192, "10.0.0.2", false, head, body_off) == -1);
    assert(head.error_status == 400);

    let smuggle_cl_te: const u8[:] = "POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n";
    assert(dataplane::parse_http1_request_head(smuggle_cl_te, 8192, "10.0.0.2", false, head, body_off) == -1);
    assert(head.error_status == 400);

    let bad_te_10: const u8[:] = "POST / HTTP/1.0\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n";
    assert(dataplane::parse_http1_request_head(bad_te_10, 8192, "10.0.0.2", false, head, body_off) == -1);
    assert(head.error_status == 400);

    let bad_te_combo: const u8[:] = "POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: gzip, chunked\r\n\r\n";
    assert(dataplane::parse_http1_request_head(bad_te_combo, 8192, "10.0.0.2", false, head, body_off) == -1);
    assert(head.error_status == 400);

    // Missing Host in HTTP/1.1, empty Host, bad Host, trailing colon, duplicate Host -> 400.
    assert(dataplane::parse_http1_request_head("GET / HTTP/1.1\r\nUser-Agent: x\r\n\r\n", 8192, "1.1.1.1", false, head, body_off) == -1);
    assert(head.error_status == 400);
    let bad_empty_h: const u8[:] = "GET / HTTP/1.1\r\nHost: \r\n\r\n";
    assert(dataplane::parse_http1_request_head(bad_empty_h, 8192, "1.1.1.1", false, head, body_off) == -1);
    assert(head.error_status == 400);
    assert(dataplane::parse_http1_request_head("GET / HTTP/1.1\r\nHost: bad/host\r\n\r\n", 8192, "1.1.1.1", false, head, body_off) == -1);
    assert(head.error_status == 400);
    assert(dataplane::parse_http1_request_head("GET / HTTP/1.1\r\nHost: a.test:\r\n\r\n", 8192, "1.1.1.1", false, head, body_off) == -1);
    assert(head.error_status == 400);
    assert(dataplane::parse_http1_request_head("GET / HTTP/1.1\r\nHost: a.test\r\nHost: b.test\r\n\r\n", 8192, "1.1.1.1", false, head, body_off) == -1);
    assert(head.error_status == 400);

    // Conflicting Content-Length, obs-fold, bare LF/CR, and protected Connection tokens -> 400.
    assert(dataplane::parse_http1_request_head("POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n", 8192, "1.1.1.1", false, head, body_off) == -1);
    assert(head.error_status == 400);
    assert(dataplane::parse_http1_request_head("GET / HTTP/1.1\r\nHost: a.test\r\nX-Fold: a\r\n b\r\n\r\n", 8192, "1.1.1.1", false, head, body_off) == -1);
    assert(head.error_status == 400);
    assert(dataplane::parse_http1_request_head("GET / HTTP/1.1\nHost: a.test\r\n\r\n", 8192, "1.1.1.1", false, head, body_off) == -1);
    assert(head.error_status == 400);
    assert(dataplane::parse_http1_request_head("GET / HTTP/1.1\r\nHost: a.test\n\r\n", 8192, "1.1.1.1", false, head, body_off) == -1);
    assert(head.error_status == 400);
    assert(dataplane::parse_http1_request_head("GET / HTTP/1.1\r\nHost: a.test\r\nX-Bad: a\rb\r\n\r\n", 8192, "1.1.1.1", false, head, body_off) == -1);
    assert(head.error_status == 400);
    assert(dataplane::parse_http1_request_head("GET / HTTP/1.1\r\nHost: a.test\r\nConnection: host\r\n\r\n", 8192, "1.1.1.1", false, head, body_off) == -1);
    assert(head.error_status == 400);
    assert(dataplane::parse_http1_request_head("GET / HTTP/1.1\r\nHost: a.test\r\nConnection: content-length\r\n\r\n", 8192, "1.1.1.1", false, head, body_off) == -1);
    assert(head.error_status == 400);

    // Unsupported CONNECT authority-form and OPTIONS * targets rejected upfront -> 400.
    assert(dataplane::parse_http1_request_head("CONNECT attacker.com:443 HTTP/1.1\r\nHost: attacker.com:443\r\n\r\n", 8192, "1.1.1.1", false, head, body_off) == -1);
    assert(head.error_status == 400);
    assert(dataplane::parse_http1_request_head("OPTIONS * HTTP/1.1\r\nHost: edge.test\r\n\r\n", 8192, "1.1.1.1", false, head, body_off) == -1);
    assert(head.error_status == 400);

    // Chunked & fixed-length POST body offsets.
    let chunked_post: const u8[:] = "POST /up HTTP/1.1\r\nHost: api.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    assert(dataplane::parse_http1_request_head(chunked_post, 8192, "10.0.0.3", false, head, body_off) == 1);
    assert(head.body_mode == proxy::StreamBodyMode.Chunked);
    assert(chunked_post[body_off..] == "5\r\nhello\r\n0\r\n\r\n");

    let cl_post: const u8[:] = "POST /up HTTP/1.1\r\nHost: api.test\r\nContent-Length: 5\r\n\r\nhello";
    assert(dataplane::parse_http1_request_head(cl_post, 8192, "10.0.0.3", false, head, body_off) == 1);
    assert(head.body_mode == proxy::StreamBodyMode.FixedLength);
    assert(head.content_length == 5);
    assert(cl_post[body_off..] == "hello");

    // Expect: 100-continue accepted; unsupported Expect returns -1 (417).
    let raw_exp: const u8[:] = "POST /up HTTP/1.1\r\nHost: api.test\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n";
    assert(dataplane::parse_http1_request_head(raw_exp, 8192, "10.0.0.3", false, head, body_off) == 1);
    assert(head.expect_continue);

    let raw_bad_exp: const u8[:] = "POST /up HTTP/1.1\r\nHost: api.test\r\nExpect: unsupported\r\n\r\n";
    assert(dataplane::parse_http1_request_head(raw_bad_exp, 8192, "10.0.0.3", false, head, body_off) == -1);
    assert(head.error_status == 417 && head.host.len == 0);

    // WebSocket upgrade detection; Upgrade + non-zero Content-Length is NOT a valid WS upgrade.
    let raw_ws: const u8[:] = "GET /ws HTTP/1.1\r\nHost: ws.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    assert(dataplane::parse_http1_request_head(raw_ws, 8192, "10.0.0.4", false, head, body_off) == 1);
    assert(head.is_ws_upgrade);
    assert(head.keep_alive);

    let raw_ws_body: const u8[:] = "GET /ws HTTP/1.1\r\nHost: ws.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nContent-Length: 5\r\n\r\nhello";
    assert(dataplane::parse_http1_request_head(raw_ws_body, 8192, "10.0.0.4", false, head, body_off) == 1);
    assert(!head.is_ws_upgrade);
}

fn test_invalid_uri_and_connect_rejects(
    snap:     state::RuntimeSnapshot&,
    limiters: security::EdgeRateLimiter[>..]&,
) {
    var dec = dataplane::CoreDecision { .. };
    let bad_uris: const u8[:][8] = [
        ".attacker.com:443", "*", "/bad\r\nInjected: 1",
        "/a%00b", "/../../etc/passwd", "/%2e%2e/etc/passwd", "/a%5cb", "/a?x=%00",
    ];
    for u in bad_uris {
        var u_head = dataplane::ProxyRequestHead { .. };
        assert(u_head.method.try_set("GET"));
        assert(u_head.uri.try_set(u));
        assert(u_head.host.try_set("example.com"));
        assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], u_head, 1000000000, dec));
        assert(dec.action == dataplane::CoreAction.RespondError);
        assert(dec.status_code == 400);
        assert(!http::has_header(dec.response_headers, "connection"));
    }

    var conn_head = dataplane::ProxyRequestHead { .. };
    assert(conn_head.method.try_set("CONNECT"));
    assert(conn_head.uri.try_set("/"));
    assert(conn_head.host.try_set("example.com"));
    assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], conn_head, 1000000000, dec));
    assert(dec.action == dataplane::CoreAction.RespondError && dec.status_code == 405);
}

fn test_acme_before_https_redirect() {
    var snap = state::RuntimeSnapshot { .. };
    snap.runtime.workers = 1;
    assert(snap.runtime.via_pseudonym.try_set("goose-edge"));

    let lst = make_listener(
        "http-redir", 80, config::ListenerProtocol.Http,
        ListenerTestOpts { redirect_to_https: true, acme_enabled: true },
    );
    snap.listeners.push(lst);

    var ch = auth::AcmeChallenge { .. };
    assert(ch.token.try_set("LoqXcYV8q5ONbJQxbmR7SC"));
    assert(ch.key_auth.try_set("LoqXcYV8q5ONbJQxbmR7SC.NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"));
    assert(snap.acme_challenges.try_push(ch));

    var limiters: security::EdgeRateLimiter[>..] = [];
    defer release_limiters(limiters);

    // Valid ACME challenge MUST return 200 ServeAcme even when redirect_to_https == true.
    var head = dataplane::ProxyRequestHead { .. };
    var body_off: i64 = 0;
    let raw_acme: const u8[:] = "GET /.well-known/acme-challenge/LoqXcYV8q5ONbJQxbmR7SC HTTP/1.1\r\nHost: example.com\r\n\r\n";
    assert(dataplane::parse_http1_request_head(raw_acme, 8192, "198.51.100.1", false, head, body_off) == 1);

    var dec = dataplane::CoreDecision { .. };
    assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], head, 1000000000, dec));
    assert(dec.action == dataplane::CoreAction.ServeAcme);
    assert(dec.status_code == 200);
    assert(dec.response_body[..] == "LoqXcYV8q5ONbJQxbmR7SC.NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs");
    assert(goose_core::contains(dec.response_wire[..], "HTTP/1.1 200 OK\r\n"));
    assert(goose_core::contains(dec.response_wire[..], "text/plain"));
    assert(goose_core::contains(dec.response_wire[..], "LoqXcYV8q5ONbJQxbmR7SC.NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"));

    // Regular HTTP request on redirect_to_https listener returns 308 Permanent Redirect.
    let raw_app: const u8[:] = "GET /app?x=1 HTTP/1.1\r\nHost: example.com\r\n\r\n";
    assert(dataplane::parse_http1_request_head(raw_app, 8192, "198.51.100.1", false, head, body_off) == 1);
    assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], head, 1000000000, dec));
    assert(dec.action == dataplane::CoreAction.RedirectHttps);
    assert(dec.status_code == 308);
    assert(goose_core::contains(dec.response_wire[..], "HTTP/1.1 308 Permanent Redirect\r\n"));
    assert(goose_core::contains(dec.response_wire[..], "Location: https://example.com/app?x=1\r\n"));
    assert(http::get_header(dec.response_headers, "Location") == "https://example.com/app?x=1");

    // Unknown ACME token on redirect listener is redirected instead of matched.
    let raw_unknown_acme: const u8[:] = "GET /.well-known/acme-challenge/OtherValidToken1234567890 HTTP/1.1\r\nHost: example.com\r\n\r\n";
    assert(dataplane::parse_http1_request_head(raw_unknown_acme, 8192, "198.51.100.1", false, head, body_off) == 1);
    assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], head, 1000000000, dec));
    assert(dec.action == dataplane::CoreAction.RedirectHttps);
    assert(dec.status_code == 308);

    // IPv6 host keeps brackets in Location URL; Connection: close stays out of response_headers for H2/H3.
    let raw_v6: const u8[:] = "GET /v6 HTTP/1.1\r\nHost: [::1]:8080\r\nConnection: close\r\n\r\n";
    assert(dataplane::parse_http1_request_head(raw_v6, 8192, "::1", false, head, body_off) == 1);
    assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], head, 1000000000, dec));
    assert(dec.action == dataplane::CoreAction.RedirectHttps);
    assert(http::get_header(dec.response_headers, "Location") == "https://[::1]/v6");
    assert(!http::has_header(dec.response_headers, "connection"));
    assert(goose_core::contains(dec.response_wire[..], "Connection: close\r\n"));

    // POST to ACME challenge path must NOT return ServeAcme.
    let raw_post_acme: const u8[:] = "POST /.well-known/acme-challenge/LoqXcYV8q5ONbJQxbmR7SC HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n";
    assert(dataplane::parse_http1_request_head(raw_post_acme, 8192, "198.51.100.1", false, head, body_off) == 1);
    assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], head, 1000000000, dec));
    assert(dec.action == dataplane::CoreAction.RedirectHttps);

    // Non-origin-form or CTL uri and CONNECT in protocol-neutral ProxyRequestHead reject before redirect.
    test_invalid_uri_and_connect_rejects(snap, limiters);
}

fn test_rate_limit_body_limit_and_errors() {
    var snap = state::RuntimeSnapshot { .. };
    snap.runtime.workers = 1;
    assert(snap.runtime.via_pseudonym.try_set("goose-edge"));

    let lst = make_listener("http-main", 8080, config::ListenerProtocol.Http);
    snap.listeners.push(lst);

    var p_ok = make_pool("up-ok", proxy::LbPolicy.RoundRobin, config::HashKeyKind.ClientIp, "");
    add_pool_target(p_ok, "b1", "127.0.0.1", 19101, true);
    snap.pools.push(p_ok);

    var p_down = make_pool("up-down", proxy::LbPolicy.RoundRobin, config::HashKeyKind.ClientIp, "");
    add_pool_target(p_down, "d1", "127.0.0.1", 19102, false);
    snap.pools.push(p_down);

    var rt_rl = make_route("limited", "*", "/limited", "", "up-ok");
    rt_rl.max_body_bytes = 16;
    rt_rl.rate_limit = config::RateLimitConfig { enabled: true, rps: 1, burst: 0 };
    snap.routes.push(rt_rl);

    let rt_down = make_route("down", "*", "/down", "", "up-down");
    snap.routes.push(rt_down);
    wire_snapshot_routes(snap);

    var limiters: security::EdgeRateLimiter[>..] = [];
    defer release_limiters(limiters);

    var head = dataplane::ProxyRequestHead { .. };
    var body_off: i64 = 0;
    var dec = dataplane::CoreDecision { .. };

    // First request within GCRA quota forwards upstream.
    let raw_ok: const u8[:] = "GET /limited/item HTTP/1.1\r\nHost: edge.test\r\n\r\n";
    assert(dataplane::parse_http1_request_head(raw_ok, 8192, "203.0.113.5", false, head, body_off) == 1);
    assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], head, 2000000000, dec));
    assert(dec.action == dataplane::CoreAction.ForwardUpstream);

    // Immediate second request from same client IP hits 429 with Retry-After.
    assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], head, 2000001000, dec));
    assert(dec.action == dataplane::CoreAction.RespondError);
    assert(dec.status_code == 429);
    assert(http::has_header(dec.response_headers, "Retry-After"));
    assert(goose_core::contains(dec.response_wire[..], "429 Too Many Requests"));
    assert(goose_core::contains(dec.response_wire[..], "Retry-After:"));

    // Different client IP at same timestamp still passes.
    assert(dataplane::parse_http1_request_head(raw_ok, 8192, "203.0.113.6", false, head, body_off) == 1);
    assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], head, 2000001000, dec));
    assert(dec.action == dataplane::CoreAction.ForwardUpstream);

    // POST exceeding max_body_bytes (16) -> 413 Content Too Large.
    let raw_big: const u8[:] = "POST /limited/up HTTP/1.1\r\nHost: edge.test\r\nContent-Length: 17\r\n\r\n0123456789abcdefg";
    assert(dataplane::parse_http1_request_head(raw_big, 8192, "203.0.113.7", false, head, body_off) == 1);
    assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], head, 2000002000, dec));
    assert(dec.action == dataplane::CoreAction.RespondError);
    assert(dec.status_code == 413);
    assert(goose_core::contains(dec.response_wire[..], "HTTP/1.1 413 "));

    // POST within max_body_bytes (16) -> ForwardUpstream.
    let raw_fit: const u8[:] = "POST /limited/up HTTP/1.1\r\nHost: edge.test\r\nContent-Length: 16\r\n\r\n0123456789abcdef";
    assert(dataplane::parse_http1_request_head(raw_fit, 8192, "203.0.113.8", false, head, body_off) == 1);
    assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], head, 2000002000, dec));
    assert(dec.action == dataplane::CoreAction.ForwardUpstream);

    // Route miss -> 404.
    let raw_miss: const u8[:] = "GET /missing HTTP/1.1\r\nHost: edge.test\r\n\r\n";
    assert(dataplane::parse_http1_request_head(raw_miss, 8192, "203.0.113.8", false, head, body_off) == 1);
    assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], head, 2000003000, dec));
    assert(dec.action == dataplane::CoreAction.RespondError);
    assert(dec.status_code == 404);

    // Unhealthy pool -> 503.
    let raw_down: const u8[:] = "GET /down HTTP/1.1\r\nHost: edge.test\r\n\r\n";
    assert(dataplane::parse_http1_request_head(raw_down, 8192, "203.0.113.8", false, head, body_off) == 1);
    assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], head, 2000004000, dec));
    assert(dec.action == dataplane::CoreAction.RespondError);
    assert(dec.status_code == 503);

    // Protocol-neutral empty or malformed host -> 400.
    var bad_head = dataplane::ProxyRequestHead { .. };
    assert(bad_head.method.try_set("GET"));
    assert(bad_head.uri.try_set("/limited"));
    assert(bad_head.client_ip.try_set("203.0.113.8"));
    assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], bad_head, 2000005000, dec));
    assert(dec.action == dataplane::CoreAction.RespondError);
    assert(dec.status_code == 400);
    assert(!http::has_header(dec.response_headers, "connection"));
    assert(goose_core::contains(dec.response_wire[..], "Connection: close\r\n"));

    // Per-worker target concurrency cap ceil(10 / 3) == 4 (3 already active above).
    snap.runtime.workers = 3;
    snap.pools[0].max_conns_per_target = 10;
    let raw_cap: const u8[:] = "GET /limited/cap HTTP/1.1\r\nHost: edge.test\r\n\r\n";
    assert(dataplane::parse_http1_request_head(raw_cap, 8192, "203.0.113.9", false, head, body_off) == 1);
    assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], head, 2000006000, dec));
    assert(dec.action == dataplane::CoreAction.ForwardUpstream);

    assert(dataplane::parse_http1_request_head(raw_cap, 8192, "203.0.113.10", false, head, body_off) == 1);
    assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], head, 2000006000, dec));
    assert(dec.action == dataplane::CoreAction.RespondError);
    assert(dec.status_code == 503);
    assert(!http::has_header(dec.response_headers, "connection"));

    proxy::release_upstream_connection(snap.pools[0].cluster, 0);
    assert(dataplane::parse_http1_request_head(raw_cap, 8192, "203.0.113.11", false, head, body_off) == 1);
    assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], head, 2000006000, dec));
    assert(dec.action == dataplane::CoreAction.ForwardUpstream);
}

fn test_multi_target_worker_cap_failover() {
    var snap = state::RuntimeSnapshot { .. };
    snap.runtime.workers = 2;
    assert(snap.runtime.via_pseudonym.try_set("goose-edge"));

    let lst = make_listener("http-rr", 8080, config::ListenerProtocol.Http);
    snap.listeners.push(lst);

    var p_rr = make_pool("rr-pool", proxy::LbPolicy.RoundRobin, config::HashKeyKind.None, "");
    p_rr.max_conns_per_target = 4; // worker_cap = ceil(4 / 2) == 2
    add_pool_target(p_rr, "t0", "127.0.0.1", 19301, true);
    add_pool_target(p_rr, "t1", "127.0.0.1", 19302, true);
    p_rr.cluster.targets[0].active_conns = 2; // Target 0 saturated, Target 1 idle.
    p_rr.cluster.targets[1].active_conns = 0;
    snap.pools.push(p_rr);

    let rt = make_route("rr", "*", "/", "", "rr-pool");
    snap.routes.push(rt);
    wire_snapshot_routes(snap);

    var limiters: security::EdgeRateLimiter[>..] = [];
    defer release_limiters(limiters);

    var head = dataplane::ProxyRequestHead { .. };
    var body_off: i64 = 0;
    let raw: const u8[:] = "GET /work HTTP/1.1\r\nHost: svc.test\r\n\r\n";
    assert(dataplane::parse_http1_request_head(raw, 8192, "198.51.100.7", false, head, body_off) == 1);

    // Must fail over to Target 1 without poisoning Target 0's draining flag.
    var dec = dataplane::CoreDecision { .. };
    assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], head, 4000000000, dec));
    assert(dec.action == dataplane::CoreAction.ForwardUpstream);
    assert(dec.target_idx == 1);
    assert(!snap.pools[0].cluster.targets[0].draining);
    assert(snap.pools[0].cluster.targets[1].active_conns == 1);

    // Second request also hits Target 1 -> active_conns == 2; third hits 503.
    assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], head, 4000000100, dec));
    assert(dec.action == dataplane::CoreAction.ForwardUpstream);
    assert(dec.target_idx == 1);
    assert(snap.pools[0].cluster.targets[1].active_conns == 2);

    assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], head, 4000000200, dec));
    assert(dec.action == dataplane::CoreAction.RespondError);
    assert(dec.status_code == 503);
    assert(!snap.pools[0].cluster.targets[0].draining);
    assert(!snap.pools[0].cluster.targets[1].draining);
}

fn test_consistent_hash_distribution(
    snap:     state::RuntimeSnapshot&,
    limiters: security::EdgeRateLimiter[>..]&,
) {
    var head = dataplane::ProxyRequestHead { .. };
    var body_off: i64 = 0;
    var dec = dataplane::CoreDecision { .. };
    var saw_t0 = false;
    var saw_t1 = false;
    var k: i64 = 0;
    while k < 32 {
        var req_k: u8[..256] = [];
        assert(req_k.try_set("GET /api/k HTTP/1.1\r\nHost: edge.test\r\nX-Key: shard-"));
        k.format_i64_dec(req_k);
        assert(req_k.try_append("\r\n\r\n"));
        assert(dataplane::parse_http1_request_head(req_k[..], 8192, "192.0.2.10", true, head, body_off) == 1);
        assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], head, 3000000600, dec));
        let first_t = dec.target_idx;
        assert(first_t == 0 || first_t == 1);
        assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], head, 3000000700, dec));
        assert(dec.target_idx == first_t);
        if first_t == 0 { saw_t0 = true; } else { saw_t1 = true; }
        k += 1;
    }
    assert(saw_t0 && saw_t1);
}

fn test_consistent_hash_and_overflow_spill(
    snap:     state::RuntimeSnapshot&,
    limiters: security::EdgeRateLimiter[>..]&,
) {
    test_consistent_hash_distribution(snap, limiters);

    var dec = dataplane::CoreDecision { .. };

    // Protocol-neutral ProxyRequestHead (as constructed by H2/H3 frontends) works without raw H1 bytes.
    var h2_head = dataplane::ProxyRequestHead { .. };
    assert(h2_head.method.try_set("GET"));
    assert(h2_head.uri.try_set("/strict"));
    assert(h2_head.host.try_set("edge.test"));
    assert(h2_head.scheme.try_set("https"));
    assert(h2_head.client_ip.try_set("198.51.100.42"));
    assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], h2_head, 3000000800, dec));
    assert(dec.action == dataplane::CoreAction.ForwardUpstream);
    assert(goose_core::contains(dec.upstream_head[..], "\r\nHost: edge.test\r\n"));
    assert(goose_core::contains(dec.upstream_head[..], "X-Forwarded-Proto: https\r\n"));

    // H2/H3 streaming POST/PUT/PATCH with body_mode == Chunked must preserve Transfer-Encoding: chunked.
    let stream_methods: const u8[:][3] = ["POST", "PUT", "PATCH"];
    for sm in stream_methods {
        var h3_stream = dataplane::ProxyRequestHead { .. };
        assert(h3_stream.method.try_set(sm));
        assert(h3_stream.uri.try_set("/api/upload"));
        assert(h3_stream.host.try_set("edge.test"));
        assert(h3_stream.scheme.try_set("https"));
        assert(h3_stream.client_ip.try_set("198.51.100.43"));
        h3_stream.body_mode = proxy::StreamBodyMode.Chunked;
        assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], h3_stream, 3000000900, dec));
        assert(dec.action == dataplane::CoreAction.ForwardUpstream);
        assert(goose_core::contains(dec.upstream_head[..], "Transfer-Encoding: chunked\r\n"));
        assert(!goose_core::contains(dec.upstream_head[..], "Content-Length: 0"));
    }

    // Near-8 KiB ingress header map spills safely into OverflowArena when adding Via / X-Forwarded-*.
    var big_head = dataplane::ProxyRequestHead { .. };
    assert(big_head.method.try_set("GET"));
    assert(big_head.uri.try_set("/strict"));
    assert(big_head.host.try_set("edge.test"));
    assert(big_head.scheme.try_set("https"));
    assert(big_head.client_ip.try_set("198.51.100.44"));
    var pad_val: u8[..240] = [];
    for _ in 230 { assert(pad_val.try_push('a')); }
    var hi: i64 = 0;
    while hi < 31 {
        var hn: u8[..32] = [];
        assert(hn.try_set("X-Pad-"));
        hi.format_i64_dec(hn);
        assert(http::append_header(big_head.headers, hn[..], pad_val[..]));
        hi += 1;
    }
    assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], big_head, 3000001000, dec));
    assert(dec.action == dataplane::CoreAction.ForwardUpstream);
    assert(goose_core::contains(dec.upstream_head[..], "X-Forwarded-Proto: https\r\n"));
    assert(goose_core::contains(dec.upstream_head[..], "Via: 1.1 goose-edge\r\n"));

    // Max-Forwards on spilled OPTIONS decrements (>0) and halts at zero (RFC 9110 Section 7.6.2).
    assert(big_head.method.try_set("OPTIONS"));
    assert(http::append_header(big_head.headers, "Max-Forwards", "2"));
    assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], big_head, 3000001001, dec));
    assert(dec.action == dataplane::CoreAction.ForwardUpstream);
    assert(goose_core::contains(dec.upstream_head[..], "Max-Forwards: 1\r\n"));

    var zero_head = dataplane::ProxyRequestHead { .. };
    assert(zero_head.method.try_set("OPTIONS"));
    assert(zero_head.uri.try_set("/strict"));
    assert(zero_head.host.try_set("edge.test"));
    assert(zero_head.scheme.try_set("https"));
    assert(zero_head.client_ip.try_set("198.51.100.44"));
    assert(http::append_header(zero_head.headers, "Max-Forwards", "0"));
    assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], zero_head, 3000001002, dec));
    assert(dec.action == dataplane::CoreAction.RespondError);
}

fn test_max_fails_retry_mask_preserves_health() {
    var snap = state::RuntimeSnapshot { .. };
    snap.runtime.workers = 1;
    assert(snap.runtime.via_pseudonym.try_set("goose-edge"));
    snap.listeners.push(make_listener("http-mf", 8080, config::ListenerProtocol.Http));

    var p_rr = state::SnapshotPool {
        cluster: proxy::new_upstream_cluster(proxy::LbPolicy.RoundRobin, 2),
        ..
    };
    assert(p_rr.name.try_set("mf2-pool"));
    p_rr.max_conns_per_target = 16;
    add_pool_target(p_rr, "t0", "127.0.0.1", 19401, true);
    add_pool_target(p_rr, "t1", "127.0.0.1", 19402, true);
    snap.pools.push(p_rr);
    snap.routes.push(make_route("all", "*", "/", "", "mf2-pool"));
    wire_snapshot_routes(snap);

    var w = dataplane::WorkerRuntime { .. };
    w.h1_bufs.push(dataplane::H1ConnBufs { .. });
    var slot = dataplane::ConnSlot {
        in_use: true, h1_buf_idx: 0, pool_idx: 0, target_idx: 0, route_idx: 0, ..
    };
    assert(w.h1_bufs[0].req_head.method.try_set("GET"));
    assert(w.h1_bufs[0].req_head.uri.try_set("/ping"));
    assert(w.h1_bufs[0].req_head.host.try_set("svc.test"));
    assert(w.h1_bufs[0].req_head.scheme.try_set("http"));
    assert(w.h1_bufs[0].req_head.client_ip.try_set("127.0.0.1"));
    slot.tried_target_mask = 1;

    proxy::record_upstream_failure(snap.pools[0].cluster, 0);
    assert(snap.pools[0].cluster.targets[0].is_healthy);
    assert(dataplane::select_retry_upstream_target(w, snap, slot, 5000000000));
    assert(slot.target_idx == 1);
    assert(snap.pools[0].cluster.targets[0].is_healthy);

    proxy::record_upstream_failure(snap.pools[0].cluster, 0);
    assert(!snap.pools[0].cluster.targets[0].is_healthy);
}

fn test_empty_pool_returns_503() {
    var snap = state::RuntimeSnapshot { .. };
    snap.runtime.workers = 1;
    assert(snap.runtime.via_pseudonym.try_set("goose-edge"));
    snap.listeners.push(make_listener("http-empty", 8080, config::ListenerProtocol.Http));

    let p_empty = make_pool("empty-pool", proxy::LbPolicy.RoundRobin, config::HashKeyKind.None, "");
    snap.pools.push(p_empty);
    snap.routes.push(make_route("empty", "*", "/empty", "", "empty-pool"));
    snap.routes.push(make_route("api", "*", "/v1", "", "empty-pool"));
    wire_snapshot_routes(snap);

    var limiters: security::EdgeRateLimiter[>..] = [];
    defer release_limiters(limiters);

    var head = dataplane::ProxyRequestHead { .. };
    var body_off: i64 = 0;
    let raw: const u8[:] = "GET /empty/item HTTP/1.1\r\nHost: svc.test\r\n\r\n";
    assert(dataplane::parse_http1_request_head(raw, 8192, "198.51.100.8", false, head, body_off) == 1);

    var dec = dataplane::CoreDecision { .. };
    assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], head, 6000000000, dec));
    assert(dec.action == dataplane::CoreAction.RespondError);
    assert(dec.status_code == 503);
    assert(dec.pool_idx == 0 && dec.target_idx == -1);
    assert(goose_core::contains(dec.response_wire[..], "HTTP/1.1 503 Service Unavailable\r\n"));

    // Branded HTML maintenance page on browser `Accept: text/html` (skipped for JSON and `/v1/*`).
    assert(snap.maintenance_html.try_set("<!doctype html><html><body>MAINT_OK</body></html>"));
    let raw_html: const u8[:] = "GET /empty/item HTTP/1.1\r\nHost: svc.test\r\nAccept: text/html,application/xhtml+xml\r\n\r\n";
    assert(dataplane::parse_http1_request_head(raw_html, 8192, "198.51.100.8", false, head, body_off) == 1);
    assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], head, 6000000001, dec));
    assert(dec.status_code == 503);
    assert(goose_core::contains(dec.response_wire[..], "Content-Type: text/html; charset=utf-8\r\n"));
    assert(goose_core::contains(dec.response_wire[..], "Retry-After: 5\r\n"));
    assert(goose_core::contains(dec.response_wire[..], "MAINT_OK"));

    let raw_json: const u8[:] = "GET /empty/item HTTP/1.1\r\nHost: svc.test\r\nAccept: application/json\r\n\r\n";
    assert(dataplane::parse_http1_request_head(raw_json, 8192, "198.51.100.8", false, head, body_off) == 1);
    assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], head, 6000000002, dec));
    assert(dec.status_code == 503);
    assert(!goose_core::contains(dec.response_wire[..], "MAINT_OK"));

    let raw_api: const u8[:] = "GET /v1/schedule HTTP/1.1\r\nHost: svc.test\r\nAccept: text/html\r\n\r\n";
    assert(dataplane::parse_http1_request_head(raw_api, 8192, "198.51.100.8", false, head, body_off) == 1);
    assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], head, 6000000003, dec));
    assert(dec.status_code == 503);
    assert(!goose_core::contains(dec.response_wire[..], "MAINT_OK"));
}

fn test_ws_upgrade_policy(
    snap:     state::RuntimeSnapshot&,
    limiters: security::EdgeRateLimiter[>..]&,
) {
    var head = dataplane::ProxyRequestHead { .. };
    var body_off: i64 = 0;
    var dec = dataplane::CoreDecision { .. };

    let raw_ws_allow: const u8[:] = "GET /ws/chat HTTP/1.1\r\nHost: edge.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    assert(dataplane::parse_http1_request_head(raw_ws_allow, 8192, "192.0.2.10", true, head, body_off) == 1);
    assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], head, 3000000400, dec));
    assert(dec.action == dataplane::CoreAction.ForwardUpstream);
    assert(dec.is_ws_upgrade);
    assert(goose_core::contains(dec.upstream_head[..], "Upgrade: websocket\r\n"));
    assert(goose_core::contains(dec.upstream_head[..], "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"));

    let raw_ws_strip: const u8[:] = "GET /api/chat HTTP/1.1\r\nHost: edge.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    assert(dataplane::parse_http1_request_head(raw_ws_strip, 8192, "192.0.2.10", true, head, body_off) == 1);
    assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], head, 3000000500, dec));
    assert(dec.action == dataplane::CoreAction.ForwardUpstream);
    assert(!dec.is_ws_upgrade);
    assert(!goose_core::contains(dec.upstream_head[..], "Upgrade: websocket"));

    let raw_ws_body: const u8[:] = "GET /ws/chat HTTP/1.1\r\nHost: edge.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nContent-Length: 5\r\n\r\nhello";
    assert(dataplane::parse_http1_request_head(raw_ws_body, 8192, "192.0.2.10", true, head, body_off) == 1);
    assert(!head.is_ws_upgrade);
    assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], head, 3000000550, dec));
    assert(dec.action == dataplane::CoreAction.ForwardUpstream);
    assert(!dec.is_ws_upgrade);
    assert(!goose_core::contains(dec.upstream_head[..], "Upgrade: websocket"));
    assert(!goose_core::contains(dec.upstream_head[..], "Sec-WebSocket-Key"));
}

fn test_retry_idempotent_methods(
    snap:     state::RuntimeSnapshot&,
    limiters: security::EdgeRateLimiter[>..]&,
) {
    var head = dataplane::ProxyRequestHead { .. };
    var body_off: i64 = 0;
    var dec = dataplane::CoreDecision { .. };
    let idem_methods: const u8[:][4] = ["HEAD", "OPTIONS", "PUT", "DELETE"];
    for m in idem_methods {
        var r_idem: u8[..256] = [];
        assert(r_idem.try_set(m));
        assert(r_idem.try_append(" /api/ping HTTP/1.1\r\nHost: edge.test\r\n\r\n"));
        assert(dataplane::parse_http1_request_head(r_idem[..], 8192, "192.0.2.10", true, head, body_off) == 1);
        assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], head, 3000000100, dec));
        assert(dec.action == dataplane::CoreAction.ForwardUpstream);
        assert(dec.allow_retry_connect);
    }
}

fn test_retry_ws_preserve_host_and_consistent_hash() {
    var snap = state::RuntimeSnapshot { .. };
    snap.runtime.workers = 1;
    snap.runtime.trust_xff = false;
    assert(snap.runtime.via_pseudonym.try_set("goose-edge"));

    let lst = make_listener("https-main", 443, config::ListenerProtocol.Https);
    snap.listeners.push(lst);

    var p_ch = make_pool("hash-pool", proxy::LbPolicy.ConsistentHash, config::HashKeyKind.Header, "X-Key");
    add_pool_target(p_ch, "n0", "127.0.0.1", 19201, true);
    add_pool_target(p_ch, "n1", "127.0.0.1", 19202, true);
    snap.pools.push(p_ch);

    var rt_api = make_route("api", "edge.test", "/api", "/api", "hash-pool");
    rt_api.preserve_host = false;
    rt_api.allow_websocket = false;
    rt_api.disable_response_buffering = true;
    rt_api.retry_idempotent_on_connect_fail = 1;
    snap.routes.push(rt_api);

    var rt_no_retry = make_route("no-retry", "edge.test", "/strict", "", "hash-pool");
    rt_no_retry.preserve_host = true;
    rt_no_retry.retry_idempotent_on_connect_fail = 0;
    snap.routes.push(rt_no_retry);

    var rt_ws = make_route("ws", "edge.test", "/ws", "", "hash-pool");
    rt_ws.allow_websocket = true;
    snap.routes.push(rt_ws);

    wire_snapshot_routes(snap);

    var limiters: security::EdgeRateLimiter[>..] = [];
    defer release_limiters(limiters);

    var head = dataplane::ProxyRequestHead { .. };
    var body_off: i64 = 0;
    var dec = dataplane::CoreDecision { .. };

    // GET sets allow_retry_connect == true, strips /api, replaces spoofed XFF, injects Via.
    let raw_get: const u8[:] = "GET /api/v1/users?active=1 HTTP/1.1\r\nHost: edge.test\r\nX-Forwarded-For: 9.9.9.9\r\nX-Key: user-a\r\n\r\n";
    assert(dataplane::parse_http1_request_head(raw_get, 8192, "192.0.2.10", true, head, body_off) == 1);
    assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], head, 3000000000, dec));
    assert(dec.action == dataplane::CoreAction.ForwardUpstream);
    assert(dec.allow_retry_connect);
    assert(dec.disable_buffering);
    assert(!dec.is_ws_upgrade);
    assert(goose_core::starts_with(dec.upstream_head[..], "GET /v1/users?active=1 HTTP/1.1\r\n"));
    assert(goose_core::contains(dec.upstream_head[..], "X-Forwarded-For: 192.0.2.10\r\n"));
    assert(!goose_core::contains(dec.upstream_head[..], "9.9.9.9"));
    assert(goose_core::contains(dec.upstream_head[..], "Via: 1.1 goose-edge\r\n"));
    assert(goose_core::contains(dec.upstream_head[..], "X-Forwarded-Proto: https\r\n"));
    assert(goose_core::contains(dec.upstream_head[..], "\r\nX-Forwarded-Host: edge.test\r\n"));
    assert(!goose_core::contains(dec.upstream_head[..], "\r\nHost: edge.test\r\n"));
    assert(goose_core::contains(dec.upstream_head[..], "\r\nHost: 127.0.0.1:1920"));

    // Idempotent PUT/HEAD/OPTIONS/DELETE all enable allow_retry_connect; POST disables it.
    test_retry_idempotent_methods(snap, limiters);

    let raw_post: const u8[:] = "POST /api/orders HTTP/1.1\r\nHost: edge.test\r\nContent-Length: 2\r\n\r\n{}";
    assert(dataplane::parse_http1_request_head(raw_post, 8192, "192.0.2.10", true, head, body_off) == 1);
    assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], head, 3000000200, dec));
    assert(dec.action == dataplane::CoreAction.ForwardUpstream);
    assert(!dec.allow_retry_connect);

    // retry_idempotent_on_connect_fail == 0 disables connect retry even for GET; preserve_host keeps Host.
    let raw_strict: const u8[:] = "GET /strict HTTP/1.1\r\nHost: edge.test\r\n\r\n";
    assert(dataplane::parse_http1_request_head(raw_strict, 8192, "192.0.2.10", true, head, body_off) == 1);
    assert(dataplane::evaluate_request_core(snap, limiters, snap.listeners[0], head, 3000000300, dec));
    assert(dec.action == dataplane::CoreAction.ForwardUpstream);
    assert(!dec.allow_retry_connect);
    assert(goose_core::contains(dec.upstream_head[..], "\r\nHost: edge.test\r\n"));

    // WebSocket upgrade preserved when allow_websocket == true, stripped when false.
    test_ws_upgrade_policy(snap, limiters);

    test_consistent_hash_and_overflow_spill(snap, limiters);
}

fn main() {
    test_h1_request_head_parsing();
    test_acme_before_https_redirect();
    test_rate_limit_body_limit_and_errors();
    test_multi_target_worker_cap_failover();
    test_retry_ws_preserve_host_and_consistent_hash();
    test_max_fails_retry_mask_preserves_health();
    test_empty_pool_returns_503();
    print("EDGE_PROXY_CORE_OK\n");
}
