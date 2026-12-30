// SPDX-License-Identifier: Apache-2.0

// Hot-path RDTSC cycle benchmark suite for goose-edge Pareto SLOC/evolve tracking.
// RUN: goose build --offline -O2 --include %prof_hook -o %t.exe %s
// RUN: %t.exe
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import cli from "Lemon4ksan/goose-cli@v0.1.0";
import goose_path from "Lemon4ksan/goose-path@v0.1.0";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import edge from "..";

namespace core = wing_core;
namespace security = wing_security;

fn bench_make_route(
    name:         const u8[:],
    host:         const u8[:],
    path_prefix:  const u8[:],
    strip_prefix: const u8[:],
    pool:         const u8[:],
) -> config::RouteConfig {
    var rt = config::RouteConfig { .. };
    let _ = rt.name.try_set(name);
    let _ = rt.host.try_set(host);
    let _ = rt.path_prefix.try_set(path_prefix);
    let _ = rt.strip_prefix.try_set(strip_prefix);
    let _ = rt.pool.try_set(pool);
    return rt;
}

fn bench_setup_routes() -> config::RouteConfig[..8] {
    var routes: config::RouteConfig[..8] = [];
    let _ = routes.try_push(bench_make_route("catch-all", "*", "/", "", "fallback"));
    let _ = routes.try_push(bench_make_route("wild-api", "*.example.com", "/api", "/api", "app"));
    let _ = routes.try_push(bench_make_route("wild-v2", "*.example.com", "/api/v2", "/api/v2", "app"));
    let _ = routes.try_push(bench_make_route("exact-api", "api.example.com", "/api", "/api", "app"));
    let _ = routes.try_push(bench_make_route("exact-v1", "api.example.com", "/api/v1", "/api", "app"));
    return routes;
}

fn bench_build_sample_config(cfg: config::EdgeConfig&) {
    let raw = "{\"listeners\":[{\"name\":\"http-in\",\"bind_host\":\"127.0.0.1\",\"bind_port\":8080,\"protocol\":\"http\"}],\"control\":{\"bearer_token\":\"0123456789abcdef\"},\"pools\":[{\"name\":\"app\",\"policy\":\"round_robin\",\"targets\":[{\"id\":\"t1\",\"host\":\"127.0.0.1\",\"port\":3001,\"weight\":1},{\"id\":\"t2\",\"host\":\"127.0.0.1\",\"port\":3002,\"weight\":2}]}],\"routes\":[{\"name\":\"api-v1\",\"host\":\"api.example.com\",\"path_prefix\":\"/api/v1\",\"strip_prefix\":\"/api\",\"pool\":\"app\"},{\"name\":\"root\",\"host\":\"*\",\"path_prefix\":\"/\",\"pool\":\"app\"}],\"runtime\":{\"workers\":4,\"max_conns_per_worker\":256}}";
    assert(config::parse_config_json(raw, cfg));
    assert(config::validate_config(cfg));
}

fn main() {
    var suite = lit::new_bench_suite("goose-edge Hot-Path RDTSC Suite", 20);

    lit::bench(suite, "Router_Match_Exact_Strip") { b =>
        let routes = bench_setup_routes();
        var m = router::RouteMatch { .. };
        let uri = "/api/v1/users/42?page=2&limit=50";
        lit::bench_set_bytes(b, uri.len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            let _ = router::match_route(routes[..], "API.Example.COM.:443", uri, m);
        }
    };

    lit::bench(suite, "H1_Parse_Request_Head") { b =>
        let raw = "GET /api/v1/users/42?page=2 HTTP/1.1\r\nHost: api.example.com:443\r\nUser-Agent: goose-bench/1.0\r\nAccept: application/json\r\nConnection: keep-alive\r\n\r\n";
        var head = dataplane::ProxyRequestHead { .. };
        var body_off: i64 = 0;
        lit::bench_set_bytes(b, raw.len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            let _ = dataplane::parse_http1_request_head(
                raw, 8192, "10.0.0.5", true, head, body_off,
            );
        }
    };

    lit::bench(suite, "ProxyCore_Evaluate_Forward") { b =>
        var cfg = config::EdgeConfig { .. };
        bench_build_sample_config(cfg);
        var st = state::CoordinatorState { .. };
        assert(state::init_coordinator_state(cfg, 1700000000, st));
        var snap = state::RuntimeSnapshot { .. };
        assert(state::build_runtime_snapshot(st, snap));
        var limiters: security::EdgeRateLimiter[>..] = [];
        let raw = "GET /api/v1/users/42 HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: goose-bench/1.0\r\nConnection: keep-alive\r\n\r\n";
        var head = dataplane::ProxyRequestHead { .. };
        var body_off: i64 = 0;
        assert(dataplane::parse_http1_request_head(raw, 8192, "10.0.0.5", false, head, body_off) == 1);
        var dec = dataplane::CoreDecision { .. };
        lit::bench_set_bytes(b, raw.len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            let _ = dataplane::evaluate_request_core(
                snap, limiters, snap.listeners[0], head, 1000000000, dec,
            );
        }
    };

    lit::bench(suite, "ProxyCore_Evaluate_Error") { b =>
        var cfg = config::EdgeConfig { .. };
        bench_build_sample_config(cfg);
        var st = state::CoordinatorState { .. };
        assert(state::init_coordinator_state(cfg, 1700000000, st));
        var snap = state::RuntimeSnapshot { .. };
        assert(state::build_runtime_snapshot(st, snap));
        snap.routes.clear();
        snap.route_pool_indices.clear();
        var limiters: security::EdgeRateLimiter[>..] = [];
        let raw = "GET /missing HTTP/1.1\r\nHost: api.example.com\r\nConnection: keep-alive\r\n\r\n";
        var head = dataplane::ProxyRequestHead { .. };
        var body_off: i64 = 0;
        assert(dataplane::parse_http1_request_head(raw, 8192, "10.0.0.5", false, head, body_off) == 1);
        var dec = dataplane::CoreDecision { .. };
        lit::bench_set_bytes(b, raw.len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            let _ = dataplane::evaluate_request_core(
                snap, limiters, snap.listeners[0], head, 1000000000, dec,
            );
        }
    };

    lit::bench(suite, "Snapshot_Encode_Decode") { b =>
        var cfg = config::EdgeConfig { .. };
        bench_build_sample_config(cfg);
        var st = state::CoordinatorState { .. };
        assert(state::init_coordinator_state(cfg, 1700000000, st));
        var snap = state::RuntimeSnapshot { .. };
        assert(state::build_runtime_snapshot(st, snap));
        var decoded = state::RuntimeSnapshot { .. };
        var wire: u8[>..] = [];
        assert(state::encode_runtime_snapshot(snap, wire));
        lit::bench_set_bytes(b, wire.len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            let _ = state::encode_runtime_snapshot(snap, wire);
            let _ = state::decode_runtime_snapshot(wire[..], decoded);
        }
    };

    lit::bench(suite, "Spsc_Send_Recv_Frame") { b =>
        var ring, ok_r = core::spsc_init(1024);
        assert(ok_r);
        defer core::spsc_close(ring);
        var payload: u8[256] = [0x5A; 256];
        var rx_tag:  u32     = 0;
        var rx_buf:  u8[>..] = [];
        lit::bench_set_bytes(b, 256);
        lit::bench_reset_timer(b);
        for _ in b.n {
            let _ = state::spsc_send_framed_msg(ring, 7, payload[..]);
            let _ = state::spsc_try_recv_framed_msg(ring, rx_tag, rx_buf);
        }
    };

    lit::bench(suite, "ProxyV2_Encode_IPv4") { b =>
        var out: u8[..16384] = [];
        lit::bench_set_bytes(b, 28);
        lit::bench_reset_timer(b);
        for _ in b.n {
            out.clear();
            let _ = dataplane::encode_proxy_protocol_v2("203.0.113.10", 1080, out);
        }
    };

    lit::bench(suite, "Metrics_Render_Prom_Status") { b =>
        var cfg = config::EdgeConfig { .. };
        bench_build_sample_config(cfg);
        var st = state::CoordinatorState { .. };
        assert(state::init_coordinator_state(cfg, 1700000000, st));
        var out: u8[>..] = [];
        lit::bench_reset_timer(b);
        for _ in b.n {
            state::render_prometheus_metrics(st, 1700000100, out);
            state::render_status_json(st, 1700000100, out);
        }
    };

    lit::bench(suite, "AccessLog_Format_NDJSON") { b =>
        var entry = state::AccessLogEntry {
            ts_sec:      1700000100,
            worker_id:   1,
            proto:       state::AccessLogProto.Http2,
            status_code: 200,
            latency_us:  420,
            bytes_sent:  16384,
            ..
        };
        let _ = entry.listener.try_set("https-in");
        let _ = entry.client_ip.try_set("203.0.113.10");
        let _ = entry.method.try_set("GET");
        let _ = entry.path.try_set("/api/v1/users/42");
        let _ = entry.route.try_set("api-v1");
        let _ = entry.pool.try_set("app");
        let _ = entry.target.try_set("t1");
        var out: u8[>..] = [];
        lit::bench_reset_timer(b);
        for _ in b.n {
            out.clear();
            state::format_access_log_json_line(entry, out);
        }
    };

    lit::finish_bench_suite(suite);
}
