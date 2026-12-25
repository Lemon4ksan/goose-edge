// SPDX-License-Identifier: Apache-2.0
// RUN: goose build --offline -O0 --cc gcc %s -o %t.exe
// RUN: %t.exe | %FileCheck %s
// CHECK: SNAPSHOT_ROUNDTRIP_OK
// CHECK: PROXY_CORE_CLIENT_CERT_OK
// CHECK: LIVE_MTLS_OK
// CHECK: LIVE_OUTLIER_OK
// CHECK: LIVE_RETRY_BUDGET_OK

import std;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.5.0";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import edge from "../..";

namespace core = wing_core;
namespace http = wing_http;
namespace net = wing_net;
namespace proxy = wing_proxy;
namespace security = wing_security;
namespace tls = wing_tls;

// Encodes `der` into PEM with `label` and appends it to `out`.
fn append_pem_block(label: const u8[:], der: const u8[:], out: u8[>..]&) {
    out.append("-----BEGIN ");
    out.append(label);
    out.append("-----\n");
    var b64: u8[>..] = [];
    core::base64_encode(der, b64);
    var pos: i64 = 0;
    while pos < b64.len {
        let end = min(pos + 64, b64.len);
        out.append(b64[pos..end]);
        out.push('\n');
        pos = end;
    }
    out.append("-----END ");
    out.append(label);
    out.append("-----\n");
}

// Builds a self-signed Ed25519 certificate + PKCS#8 key PEM pair (and optional DER copy).
fn write_test_ed25519_pem_files(
    seed:      const u8[32]&,
    domain:    const u8[:],
    cert_path: const u8[:],
    key_path:  const u8[:],
    out_der:   u8[..2048]&,
) {
    out_der.clear();
    assert(tls::build_test_ed25519_cert_der(seed, domain, domain, "127.0.0.1", out_der));
    var cert_pem: u8[>..] = [];
    append_pem_block("CERTIFICATE", out_der[..], cert_pem);
    assert(write_file_atomic(cert_path, cert_pem[..]));

    var key_der: u8[>..] = [
        0x30, 0x2E, 0x02, 0x01, 0x00,
        0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70,
        0x04, 0x22, 0x04, 0x20,
    ];
    for i in 32 { key_der.push(seed[i]); }
    var key_pem: u8[>..] = [];
    append_pem_block("PRIVATE KEY", key_der[..], key_pem);
    assert(write_file_atomic(key_path, key_pem[..]));
    core::secure_zeroize_slice(key_der[..]);
    core::secure_zeroize_slice(key_pem[..]);
}

fn cleanup_files_if_exist(files: const u8[:][:]) {
    for &f in files {
        if file_exists(f) {
            let _ = delete_file(f);
        }
    }
}

fn bind_loopback_ephemeral(listen_port: u16&) -> i64 {
    let fd = net::tcp_listen("127.0.0.1", 0, 128);
    assert(fd > 0);
    let bound_port = net::tcp_getsockname_port(fd);
    assert(bound_port > 0);
    assert(net::tcp_set_nonblocking(fd, true));
    listen_port = bound_port;
    return fd;
}

fn connect_client_blocking(port: u16) -> i64 {
    var conn_state: i32 = 0;
    let fd = net::tcp_connect_begin("127.0.0.1", port, conn_state);
    if fd < 0 { return -1; }
    if conn_state == 1 {
        for _ in 3000 {
            let pr = net::tcp_connect_poll(fd);
            if pr == 0 { break; }
            if pr < 0 {
                net::tcp_close(fd);
                return -1;
            }
            core::sleep(core::millis(1));
        }
    }
    let _ = net::tcp_set_nonblocking(fd, true);
    let _ = net::tcp_set_nodelay(fd, true);
    return fd;
}

fn reserve_closed_loopback_port() -> u16 {
    var closed_port: u16 = 0;
    let fd = bind_loopback_ephemeral(closed_port);
    net::tcp_close(fd);
    return closed_port;
}

fn send_all_blocking(fd: i64, data: const u8[:]) -> bool {
    var off: i64 = 0;
    while off < data.len {
        let n = net::tcp_send(fd, data[off..]);
        if n > 0 {
            off = core::add_sat_i64(off, n);
        } else if n == -2 {
            core::sleep(core::millis(1));
        } else {
            return false;
        }
    }
    return true;
}

fn recv_some_blocking(fd: i64, dst: u8[:]) -> i64 {
    for _ in 3000 {
        let n = net::tcp_recv_nonblocking_slice(fd, dst);
        if n >= 0 { return n; }
        if n == -2 {
            core::sleep(core::millis(1));
        } else {
            return -1;
        }
    }
    return -1;
}

fn send_all_tls(tr: net::Transport&, data: const u8[:]) -> bool {
    var off: i64 = 0;
    while off < data.len {
        let n = tr.send(data[off..]);
        if n <= 0 { return false; }
        off = core::add_sat_i64(off, n);
    }
    return true;
}

fn recv_http_response_plain(fd: i64, out: u8[>..]&) -> bool {
    out.clear();
    var buf: u8[4096] = [0; 4096];
    for _ in 64 {
        let n = recv_some_blocking(fd, buf[..]);
        if n <= 0 { break; }
        out.append(buf[..n]);
        let h_pos = core::fast_find_crlfcrlf(out[..]);
        if h_pos >= 0 {
            let hdr_end = h_pos + 4;
            if out.len >= hdr_end {
                let cl_s = extract_cl_val(out[..hdr_end]);
                if cl_s >= 0 && out.len >= hdr_end + cl_s { return true; }
            }
        }
    }
    return out.len > 0;
}

fn extract_cl_val(head: const u8[:]) -> i64 {
    let idx = head.index_of_fold("\r\ncontent-length:");
    guard idx >= 0 else { return -1; }
    var cur = idx + 17;
    while cur < head.len && (head[cur] == ' ' || head[cur] == '\t') { cur += 1; }
    var val: i64 = 0;
    var digits = false;
    while cur < head.len && core::is_ascii_digit(head[cur]) {
        val = val * 10 + (head[cur] - '0');
        digits = true;
        cur += 1;
    }
    return if digits { val } else { -1 };
}

fn parse_status_line_code(resp: const u8[:]) -> i32 {
    let _, rest, ok1 = resp.split_once_byte(' ');
    guard ok1 else { return 0; }
    let code_raw = rest[..min(3, rest.len)];
    let code, ok_c = code_raw.parse_i32_dec();
    return if ok_c { code } else { 0 };
}

// ---- Test 1: Snapshot Wire Roundtrip ----------------------------------------

fn test_snapshot_wire_roundtrip() {
    let srv_c = "build/tmp_snap_mtls_srv.crt";
    let srv_k = "build/tmp_snap_mtls_srv.key";
    let sni_c = "build/tmp_snap_mtls_sni.crt";
    let sni_k = "build/tmp_snap_mtls_sni.key";
    let ca_c = "build/tmp_snap_mtls_ca.crt";
    let ca_k = "build/tmp_snap_mtls_ca.key";
    let files: const u8[:][6] = [srv_c, srv_k, sni_c, sni_k, ca_c, ca_k];
    cleanup_files_if_exist(files[..]);
    defer cleanup_files_if_exist(files[..]);

    var der_tmp: u8[..2048] = [];
    let seed0: u8[32] = [0x11; 32];
    let seed1: u8[32] = [0x22; 32];
    let seed2: u8[32] = [0x33; 32];
    write_test_ed25519_pem_files(seed0, "localhost", srv_c, srv_k, der_tmp);
    write_test_ed25519_pem_files(seed1, "sni.localhost", sni_c, sni_k, der_tmp);
    write_test_ed25519_pem_files(seed2, "client-ca", ca_c, ca_k, der_tmp);

    var j: u8[>..] = [];
    j.append("{\"listeners\":[{\"name\":\"https-in\",\"bind_host\":\"127.0.0.1\",");
    j.append("\"bind_port\":8443,\"protocol\":\"https\",\"enable_h3\":false,");
    j.append("\"tls\":{\"cert_file\":\"");
    j.append(srv_c);
    j.append("\",\"key_file\":\"");
    j.append(srv_k);
    j.append("\"},\"client_ca_file\":\"");
    j.append(ca_c);
    j.append("\",\"client_auth\":\"required\",\"client_cert_header\":true,");
    j.append("\"sni_certs\":[{\"domain\":\"sni.localhost\",\"cert_file\":\"");
    j.append(sni_c);
    j.append("\",\"key_file\":\"");
    j.append(sni_k);
    j.append("\",\"client_auth\":\"none\",\"client_cert_header\":false}]}],");
    j.append("\"control\":{\"bearer_token\":\"0123456789abcdef\"},");
    j.append("\"pools\":[{\"name\":\"app\",");
    j.append("\"outlier_detection\":{\"enabled\":true,\"consecutive_5xx\":2,");
    j.append("\"base_ejection_ms\":400,\"max_ejection_percent\":50},");
    j.append("\"retry_budget\":{\"enabled\":true,\"max_retry_percent\":25,");
    j.append("\"min_concurrency\":2,\"window_ms\":2000},");
    j.append("\"targets\":[{\"id\":\"t1\",\"host\":\"127.0.0.1\",\"port\":8080}]}],");
    j.append("\"routes\":[{\"name\":\"r\",\"host\":\"*\",\"path_prefix\":\"/\",\"pool\":\"app\"}]}");

    var cfg = config::EdgeConfig { .. };
    assert(config::parse_config_json(j[..], cfg));
    assert(config::validate_config(cfg));

    var st = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(st);
    assert(state::init_coordinator_state(cfg, 1704067200, st));

    var tx = state::RuntimeSnapshot { .. };
    var rx = state::RuntimeSnapshot { .. };
    defer {
        state::zeroize_runtime_snapshot(tx);
        state::zeroize_runtime_snapshot(rx);
    };
    assert(state::build_runtime_snapshot(st, tx));

    var wire: u8[>..] = [];
    assert(state::encode_runtime_snapshot(tx, wire));
    assert(state::decode_runtime_snapshot(wire[..], rx));

    let rl .= rx.listeners[0];
    assert(rl.client_ca_file[..] == ca_c);
    assert(rl.client_auth == config::ClientAuthMode.Required);
    assert(rl.client_cert_header);
    assert(rl.sni_certs.len == 1);
    assert(rl.sni_certs[0].has_client_auth_override);
    assert(rl.sni_certs[0].client_auth == config::ClientAuthMode.None);
    assert(rl.sni_certs[0].has_client_cert_header_override);
    assert(!rl.sni_certs[0].client_cert_header);

    let rp .= rx.pools[0];
    assert(rp.outlier_detection.enabled);
    assert(rp.outlier_detection.consecutive_5xx == 2);
    assert(rp.outlier_detection.base_ejection_ms == 400);
    assert(rp.outlier_detection.max_ejection_percent == 50);
    assert(rp.retry_budget.enabled);
    assert(rp.retry_budget.max_retry_percent == 25);
    assert(rp.retry_budget.min_concurrency == 2);
    assert(rp.retry_budget.window_ms == 2000);

    print("SNAPSHOT_ROUNDTRIP_OK\n");
}

// ---- Test 2: RFC 9440 Stripping & Verified Forwarding in proxy_core ---------

fn test_proxy_core_client_cert_strip_and_inject() {
    var snap = state::RuntimeSnapshot { .. };
    defer state::zeroize_runtime_snapshot(snap);

    var l_http = config::ListenerConfig {
        bind_port: 8080,
        protocol:  config::ListenerProtocol.Http,
        ..
    };
    assert(l_http.name.try_set("http-fe"));
    assert(l_http.bind_host.try_set("127.0.0.1"));
    snap.listeners.push(l_http);

    var pool = state::SnapshotPool { .. };
    assert(pool.name.try_set("app"));
    assert(pool.target_ids.try_push("t0"));
    assert(proxy::add_upstream_target_tls(pool.cluster, "127.0.0.1", 9001, 1, false, ""));
    snap.pools.push(pool);

    var rt = config::RouteConfig { .. };
    assert(rt.name.try_set("r"));
    assert(rt.host.try_set("*"));
    assert(rt.path_prefix.try_set("/"));
    assert(rt.pool.try_set("app"));
    snap.routes.push(rt);
    assert(snap.route_pool_indices.try_push(0));

    var limiters: security::EdgeRateLimiter[>..] = [];
    defer for &lim in limiters { security::release_edge_rate_limiter(lim); };
    var dec = dataplane::CoreDecision { .. };

    // 1. Plain HTTP fast-path GET carrying spoofed Client-Cert / Client-Cert-Chain MUST strip both.
    var h1 = dataplane::ProxyRequestHead { keep_alive: true, .. };
    assert(h1.method.try_set("GET"));
    assert(h1.uri.try_set("/hello"));
    assert(h1.host.try_set("example.com"));
    assert(http::append_header(h1.headers, "Host", "example.com"));
    assert(http::append_header(h1.headers, "Client-Cert", ":ZmFrZQ==:"));
    assert(http::append_header(h1.headers, "Client-Cert-Chain", ":YmFk:"));
    assert(http::append_header(h1.headers, "Client_Cert", ":dW5k:"));
    let spill = dataplane_internal::SpillSliceView { .. };
    assert(dataplane_internal::evaluate_request_core_slices(
        snap, limiters, snap.listeners[0], h1, spill, 1000000000, dec, "",
    ));
    assert(dec.action == dataplane::CoreAction.ForwardUpstream);
    assert(dec.upstream_head[..].index_of_fold("client-cert") < 0);
    assert(dec.upstream_head[..].index_of_fold("client_cert") < 0);

    // 2. HTTPS listener with client_cert_header = true + verified DER strips spoof & injects verified DER.
    var l_https = config::ListenerConfig {
        bind_port:          8443,
        protocol:           config::ListenerProtocol.Https,
        client_cert_header: true,
        ..
    };
    assert(l_https.name.try_set("https-fe"));
    assert(l_https.bind_host.try_set("127.0.0.1"));
    assert(l_https.client_ca_file.try_set("ca.pem"));
    l_https.client_auth = config::ClientAuthMode.Required;
    assert(h1.tls_sni.try_set("example.com"));

    assert(dataplane_internal::evaluate_request_core_slices(
        snap, limiters, l_https, h1, spill, 2000000000, dec, "verified-der",
    ));
    assert(dec.action == dataplane::CoreAction.ForwardUpstream);
    assert(dec.upstream_head[..].index_of_fold("ZmFrZQ==") < 0);
    assert(dec.upstream_head[..].index_of_fold("client-cert-chain") < 0);
    assert(dec.upstream_head[..].index_of_fold("Client-Cert: :dmVyaWZpZWQtZGVy:") >= 0);

    // 3. HTTPS listener with client_cert_header = true and EMPTY verified DER strips spoof & adds nothing.
    assert(dataplane_internal::evaluate_request_core_slices(
        snap, limiters, l_https, h1, spill, 3000000000, dec, "",
    ));
    assert(dec.upstream_head[..].index_of_fold("client-cert") < 0);

    print("PROXY_CORE_CLIENT_CERT_OK\n");
}

// ---- Shared Live Worker & Mock Upstream Helpers -----------------------------

struct TestWorkerArgs {
    listen_fd: i64            = -1,
    snap_ring: core::SpscRing = core::SpscRing { .. },
    stop_ring: core::SpscRing = core::SpscRing { .. },
}

thread_fn test_dataplane_worker(args: TestWorkerArgs) {
    var snap = state::RuntimeSnapshot { .. };
    defer state::zeroize_runtime_snapshot(snap);

    var rx_tag:  u32     = 0;
    var rx_wire: u8[>..] = [];
    while !state::spsc_try_recv_framed_msg(args.snap_ring, rx_tag, rx_wire) {
        core::sleep(core::millis(1));
    }
    assert(rx_tag == state::SPSC_MSG_SNAPSHOT);
    assert(state::decode_runtime_snapshot(rx_wire[..], snap));

    var w = dataplane::WorkerRuntime { .. };
    var dec = dataplane::CoreDecision { .. };
    assert(dataplane::worker_init(w, 0));
    defer dataplane::worker_close(w);

    var stop_val: u64 = 0;
    while !core::spsc_pop(args.stop_ring, stop_val) {
        if state::spsc_try_recv_framed_msg(args.snap_ring, rx_tag, rx_wire) {
            if rx_tag == state::SPSC_MSG_SNAPSHOT {
                assert(state::decode_runtime_snapshot(rx_wire[..], snap));
            }
        }
        let cfd = net::tcp_accept_nonblocking(args.listen_fd);
        if cfd > 0 {
            let now_ns = core::as_nanos(core::monotonic_now());
            if !dataplane::worker_accept_conn(w, snap, cfd, 0, "127.0.0.1", now_ns) {
                net::tcp_close(cfd);
            }
        }
        let step_ns = core::as_nanos(core::monotonic_now());
        let _ = dataplane::worker_step_once(w, snap, dec, 2, step_ns);
    }
}

fn push_test_snapshot(st: const state::CoordinatorState&, snap_ring: const core::SpscRing&) {
    var snap = state::RuntimeSnapshot { .. };
    defer state::zeroize_runtime_snapshot(snap);
    assert(state::build_runtime_snapshot(st, snap));
    var wire: u8[>..] = [];
    assert(state::encode_runtime_snapshot(snap, wire));
    assert(state::spsc_send_framed_msg(snap_ring, state::SPSC_MSG_SNAPSHOT, wire[..]));
}

struct HeaderEchoUpArgs {
    listen_fd: i64            = -1,
    stop_ring: core::SpscRing = core::SpscRing { .. },
}

thread_fn header_echo_upstream_worker(args: HeaderEchoUpArgs) {
    var stop_val: u64       = 0;
    var rx:       u8[16384] = [0; 16384];
    while !core::spsc_pop(args.stop_ring, stop_val) {
        let cfd = net::tcp_accept_nonblocking(args.listen_fd);
        if cfd <= 0 {
            core::sleep(core::millis(1));
            continue;
        }
        let _ = net::tcp_set_nonblocking(cfd, true);
        var total: i64 = 0;
        for _ in 64 {
            let n = recv_some_blocking(cfd, rx[total..]);
            if n <= 0 { break; }
            total = core::add_sat_i64(total, n);
            if core::fast_find_crlfcrlf(rx[..total]) >= 0 { break; }
        }
        var resp: u8[>..] = "HTTP/1.1 200 OK\r\nContent-Length: ";
        (total as u64).format_u64_dec(resp);
        resp.append("\r\nConnection: close\r\n\r\n");
        resp.append(rx[..total]);
        let _ = send_all_blocking(cfd, resp[..]);
        net::tcp_close(cfd);
    }
}

fn do_mtls_https_request(
    fe_port:   u16,
    sni_host:  const u8[:],
    ca_file:   const u8[:],
    cert_file: const u8[:],
    key_file:  const u8[:],
    extra_hdr: const u8[:],
    out_body:  u8[>..]&,
) -> bool {
    out_body.clear();
    let fd = connect_client_blocking(fe_port);
    guard fd > 0 else { return false; }

    var cfg = tls::TlsBackendConfig {
        kind:      tls::TlsBackendKind.Auto,
        is_server: false,
        ..
    };
    assert(cfg.server_name.try_set(sni_host));
    assert(cfg.ca_file.try_set(ca_file));
    if cert_file.len > 0 {
        assert(cfg.cert_pem_file.try_set(cert_file));
        assert(cfg.key_pem_file.try_set(key_file));
    }
    let alpn_h1: u8[9] = [8, 'h', 't', 't', 'p', '/', '1', '.', '1'];
    assert(cfg.alpn_wire.try_set(alpn_h1[..]));

    let slot, _, st = tls::endpoint_client_handshake_fd(fd, cfg, 3000);
    guard st == tls::TlsBackendStatus.Ok && slot >= 0 else {
        net::tcp_close(fd);
        return false;
    }
    var tr: net::Transport = net::Transport.TlsBackend { fd: fd, endpoint_slot: slot };
    defer tr.close();

    var req: u8[>..] = "GET /who HTTP/1.1\r\nHost: ";
    req.append(sni_host);
    req.append("\r\n");
    if extra_hdr.len > 0 { req.append(extra_hdr); }
    req.append("Connection: close\r\n\r\n");
    guard send_all_tls(tr, req[..]) else { return false; }

    var buf: u8[4096] = [0; 4096];
    for _ in 64 {
        let nr = tr.recv_slice(buf[..], 2000);
        if nr <= 0 { break; }
        out_body.append(buf[..nr]);
    }
    return out_body.len > 0;
}

// ---- Test 3: Live Downstream mTLS + RFC 9440 Stripping/Forwarding ---------

fn test_live_mtls_dataplane() {
    let srv_c = "build/tmp_live_mtls_srv.crt";
    let srv_k = "build/tmp_live_mtls_srv.key";
    let sni_c = "build/tmp_live_mtls_plain.crt";
    let sni_k = "build/tmp_live_mtls_plain.key";
    let ok_c = "build/tmp_live_mtls_cli_ok.crt";
    let ok_k = "build/tmp_live_mtls_cli_ok.key";
    let bad_c = "build/tmp_live_mtls_cli_bad.crt";
    let bad_k = "build/tmp_live_mtls_cli_bad.key";
    let files: const u8[:][8] = [srv_c, srv_k, sni_c, sni_k, ok_c, ok_k, bad_c, bad_k];
    cleanup_files_if_exist(files[..]);
    defer cleanup_files_if_exist(files[..]);

    var srv_der: u8[..2048] = [];
    var sni_der: u8[..2048] = [];
    var ok_der:  u8[..2048] = [];
    var bad_der: u8[..2048] = [];
    let s0: u8[32] = [0x41; 32];
    let s1: u8[32] = [0x42; 32];
    let s2: u8[32] = [0x43; 32];
    let s3: u8[32] = [0x44; 32];
    write_test_ed25519_pem_files(s0, "localhost", srv_c, srv_k, srv_der);
    write_test_ed25519_pem_files(s1, "plain.localhost", sni_c, sni_k, sni_der);
    write_test_ed25519_pem_files(s2, "client-ok", ok_c, ok_k, ok_der);
    write_test_ed25519_pem_files(s3, "client-bad", bad_c, bad_k, bad_der);

    var up_port: u16 = 0;
    let up_fd = bind_loopback_ephemeral(up_port);
    var up_stop, ok_us = core::spsc_init(16);
    assert(ok_us);
    defer core::spsc_close(up_stop);
    let up_th = thread_spawn(header_echo_upstream_worker, HeaderEchoUpArgs {
        listen_fd: up_fd, stop_ring: up_stop,
    });

    var fe_port: u16 = 0;
    let fe_fd = bind_loopback_ephemeral(fe_port);

    var j: u8[>..] = [];
    j.append("{\"listeners\":[{\"name\":\"mtls-fe\",\"bind_host\":\"127.0.0.1\",\"bind_port\":");
    fe_port.format_u64_dec(j);
    j.append(",\"protocol\":\"https\",\"enable_h2\":false,\"enable_h3\":false,");
    j.append("\"tls\":{\"cert_file\":\"");
    j.append(srv_c);
    j.append("\",\"key_file\":\"");
    j.append(srv_k);
    j.append("\"},\"client_ca_file\":\"");
    j.append(ok_c);
    j.append("\",\"client_auth\":\"required\",\"client_cert_header\":true,");
    j.append("\"sni_certs\":[{\"domain\":\"plain.localhost\",\"cert_file\":\"");
    j.append(sni_c);
    j.append("\",\"key_file\":\"");
    j.append(sni_k);
    j.append("\",\"client_auth\":\"none\",\"client_cert_header\":false}]}],");
    j.append("\"control\":{\"bearer_token\":\"0123456789abcdef\"},");
    j.append("\"pools\":[{\"name\":\"echo\",\"targets\":[{\"id\":\"u0\",");
    j.append("\"host\":\"127.0.0.1\",\"port\":");
    up_port.format_u64_dec(j);
    j.append("}]}],\"routes\":[{\"name\":\"r\",\"host\":\"*\",");
    j.append("\"path_prefix\":\"/\",\"pool\":\"echo\"}],");
    j.append("\"runtime\":{\"workers\":1,\"tls_handshake_timeout_ms\":3000}}");

    var cfg = config::EdgeConfig { .. };
    assert(config::parse_config_json(j[..], cfg));
    assert(config::validate_config(cfg));

    var st = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(st);
    assert(state::init_coordinator_state(cfg, 1704067200, st));

    var snap_ring, ok_sn = core::spsc_init(4096);
    var wk_stop, ok_ws = core::spsc_init(16);
    assert(ok_sn && ok_ws);
    defer {
        state::spsc_discard_framed_rx(snap_ring);
        core::spsc_close(snap_ring);
        core::spsc_close(wk_stop);
    };
    push_test_snapshot(st, snap_ring);
    let wk_th = thread_spawn(test_dataplane_worker, TestWorkerArgs {
        listen_fd: fe_fd, snap_ring: snap_ring, stop_ring: wk_stop,
    });

    var body: u8[>..] = [];
    // 1. Missing client cert on strict listener -> rejected.
    assert(!do_mtls_https_request(fe_port, "localhost", srv_c, "", "", "", body));
    // 2. Untrusted client cert -> rejected.
    assert(!do_mtls_https_request(fe_port, "localhost", srv_c, bad_c, bad_k, "", body));
    // 3. Trusted client cert + spoofed headers -> accepted, spoof stripped, real Client-Cert sent.
    let spoof = "Client-Cert: :ZmFrZQ==:\r\nClient-Cert-Chain: :YmFk:\r\n";
    assert(do_mtls_https_request(fe_port, "localhost", srv_c, ok_c, ok_k, spoof, body));
    assert(parse_status_line_code(body[..]) == 200);
    assert(body[..].index_of_fold("ZmFrZQ==") < 0);
    assert(body[..].index_of_fold("client-cert-chain") < 0);
    var exp_hdr: u8[..8192] = "Client-Cert: ";
    assert(http::encode_client_cert(ok_der[..], exp_hdr));
    assert(body[..].index_of_fold(exp_hdr[..]) >= 0);

    // 4. Per-SNI override (`plain.localhost` -> client_auth: none, client_cert_header: false):
    //    succeeds WITHOUT client cert and still strips spoofed Client-Cert!
    assert(do_mtls_https_request(fe_port, "plain.localhost", sni_c, "", "", spoof, body));
    assert(parse_status_line_code(body[..]) == 200);
    assert(body[..].index_of_fold("client-cert") < 0);

    let _ = core::spsc_push(wk_stop, 1);
    let _ = core::spsc_push(up_stop, 1);
    assert(thread_wait(wk_th));
    assert(thread_wait(up_th));
    net::tcp_close(fe_fd);
    net::tcp_close(up_fd);

    print("LIVE_MTLS_OK\n");
}

// ---- Test 4: Live Passive Outlier Ejection & Recovery -----------------------

struct ScriptedUpArgs {
    listen_fd: i64            = -1,
    stop_ring: core::SpscRing = core::SpscRing { .. },
    cmd_ring:  core::SpscRing = core::SpscRing { .. }, // 503 = return 503, 200 = return 200
    hits_ring: core::SpscRing = core::SpscRing { .. },
}

thread_fn scripted_status_upstream_worker(args: ScriptedUpArgs) {
    var mode_code: i32      = 200;
    var stop_val:  u64      = 0;
    var cmd_val:   u64      = 0;
    var rx:        u8[4096] = [0; 4096];
    while !core::spsc_pop(args.stop_ring, stop_val) {
        while core::spsc_pop(args.cmd_ring, cmd_val) {
            mode_code = cmd_val as i32;
        }
        let cfd = net::tcp_accept_nonblocking(args.listen_fd);
        if cfd <= 0 {
            core::sleep(core::millis(1));
            continue;
        }
        let _ = net::tcp_set_nonblocking(cfd, true);
        for _ in 32 {
            let n = recv_some_blocking(cfd, rx[..]);
            if n <= 0 || core::fast_find_crlfcrlf(rx[..n]) >= 0 { break; }
        }
        while core::spsc_pop(args.cmd_ring, cmd_val) {
            mode_code = cmd_val as i32;
        }
        let _ = core::spsc_push(args.hits_ring, 1);
        let resp: const u8[:] = if mode_code == 503 {
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 3\r\nConnection: close\r\n\r\n503"
        } else {
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
        };
        let _ = send_all_blocking(cfd, resp);
        net::tcp_close(cfd);
    }
}

fn drain_ring_count(r: const core::SpscRing&) -> i64 {
    var cnt: i64 = 0;
    var v:   u64 = 0;
    while core::spsc_pop(r, v) { cnt += 1; }
    return cnt;
}

fn send_plain_http_req(port: u16, extra_hdr: const u8[:], out_resp: u8[>..]&) -> i32 {
    let fd = connect_client_blocking(port);
    assert(fd > 0);
    defer net::tcp_close(fd);
    var req: u8[>..] = "GET /test HTTP/1.1\r\nHost: svc.test\r\n";
    if extra_hdr.len > 0 { req.append(extra_hdr); }
    req.append("Connection: close\r\n\r\n");
    assert(send_all_blocking(fd, req[..]));
    assert(recv_http_response_plain(fd, out_resp));
    return parse_status_line_code(out_resp[..]);
}

fn test_live_outlier_ejection_and_recovery() {
    var up0_port: u16 = 0;
    var up1_port: u16 = 0;
    let up0_fd = bind_loopback_ephemeral(up0_port);
    let up1_fd = bind_loopback_ephemeral(up1_port);

    var stop0, ok_s0 = core::spsc_init(16);
    var cmd0, ok_c0 = core::spsc_init(16);
    var hits0, ok_h0 = core::spsc_init(256);
    var stop1, ok_s1 = core::spsc_init(16);
    var cmd1, ok_c1 = core::spsc_init(16);
    var hits1, ok_h1 = core::spsc_init(256);
    assert(ok_s0 && ok_c0 && ok_h0 && ok_s1 && ok_c1 && ok_h1);
    defer {
        core::spsc_close(stop0);
        core::spsc_close(cmd0);
        core::spsc_close(hits0);
        core::spsc_close(stop1);
        core::spsc_close(cmd1);
        core::spsc_close(hits1);
    };

    // Start u0 returning 503 and u1 returning 200.
    let _ = core::spsc_push(cmd0, 503);
    let _ = core::spsc_push(cmd1, 200);
    let th0 = thread_spawn(scripted_status_upstream_worker, ScriptedUpArgs {
        listen_fd: up0_fd, stop_ring: stop0, cmd_ring: cmd0, hits_ring: hits0,
    });
    let th1 = thread_spawn(scripted_status_upstream_worker, ScriptedUpArgs {
        listen_fd: up1_fd, stop_ring: stop1, cmd_ring: cmd1, hits_ring: hits1,
    });

    var fe_port: u16 = 0;
    let fe_fd = bind_loopback_ephemeral(fe_port);

    var j: u8[>..] = [];
    j.append("{\"listeners\":[{\"name\":\"fe\",\"bind_host\":\"127.0.0.1\",\"bind_port\":");
    fe_port.format_u64_dec(j);
    j.append(",\"protocol\":\"http\"}],\"control\":{\"bearer_token\":\"0123456789abcdef\"},");
    j.append("\"pools\":[{\"name\":\"p\",\"policy\":\"round_robin\",");
    j.append("\"health_check\":{\"enabled\":false},");
    j.append("\"outlier_detection\":{\"enabled\":true,\"consecutive_5xx\":2,");
    j.append("\"base_ejection_ms\":350,\"max_ejection_percent\":50},");
    j.append("\"targets\":[{\"id\":\"t0\",\"host\":\"127.0.0.1\",\"port\":");
    up0_port.format_u64_dec(j);
    j.append("},{\"id\":\"t1\",\"host\":\"127.0.0.1\",\"port\":");
    up1_port.format_u64_dec(j);
    j.append("}]}],\"routes\":[{\"name\":\"r\",\"host\":\"*\",");
    j.append("\"path_prefix\":\"/\",\"pool\":\"p\"}],\"runtime\":{\"workers\":1}}");

    var cfg = config::EdgeConfig { .. };
    assert(config::parse_config_json(j[..], cfg));
    assert(config::validate_config(cfg));
    var st = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(st);
    assert(state::init_coordinator_state(cfg, 1704067200, st));

    var snap_ring, ok_sn = core::spsc_init(4096);
    var wk_stop, ok_ws = core::spsc_init(16);
    assert(ok_sn && ok_ws);
    defer {
        state::spsc_discard_framed_rx(snap_ring);
        core::spsc_close(snap_ring);
        core::spsc_close(wk_stop);
    };
    push_test_snapshot(st, snap_ring);
    let wk_th = thread_spawn(test_dataplane_worker, TestWorkerArgs {
        listen_fd: fe_fd, snap_ring: snap_ring, stop_ring: wk_stop,
    });

    var resp: u8[>..] = [];
    // Round-robin alternates: t0 (503 #1), t1 (200), t0 (503 #2 -> t0 ejected!).
    assert(send_plain_http_req(fe_port, "", resp) == 503);
    assert(send_plain_http_req(fe_port, "", resp) == 200);
    assert(send_plain_http_req(fe_port, "", resp) == 503);
    assert(drain_ring_count(hits0) == 2);
    assert(drain_ring_count(hits1) == 1);

    // Next 3 requests MUST skip ejected t0 and hit t1 only. Also make t1 return 503 to verify
    // max_ejection_percent=50 refuses to eject the remaining 1/2 target.
    let _ = core::spsc_push(cmd1, 503);
    for _ in 3 {
        assert(send_plain_http_req(fe_port, "", resp) == 503);
    }
    assert(drain_ring_count(hits0) == 0);
    assert(drain_ring_count(hits1) == 3);

    // Recovery: switch both backends to 200 and wait past base_ejection_ms (350 ms).
    let _ = core::spsc_push(cmd0, 200);
    let _ = core::spsc_push(cmd1, 200);
    core::sleep(core::millis(450));
    for _ in 4 {
        assert(send_plain_http_req(fe_port, "", resp) == 200);
    }
    let rec0 = drain_ring_count(hits0);
    let rec1 = drain_ring_count(hits1);
    assert(rec0 >= 1 && rec1 >= 1 && rec0 + rec1 == 4);

    let _ = core::spsc_push(wk_stop, 1);
    let _ = core::spsc_push(stop0, 1);
    let _ = core::spsc_push(stop1, 1);
    assert(thread_wait(wk_th));
    assert(thread_wait(th0));
    assert(thread_wait(th1));
    net::tcp_close(fe_fd);
    net::tcp_close(up0_fd);
    net::tcp_close(up1_fd);

    print("LIVE_OUTLIER_OK\n");
}

// ---- Test 5: Live Retry Budget Exhaustion & Recovery ----------------------

fn find_shard_keys_for_ketama(
    up0_port: u16,
    up1_port: u16,
    k0:       u8[..32]&,
    k1:       u8[..32]&,
) {
    var cl = proxy::new_upstream_cluster(proxy::LbPolicy.ConsistentHash, 3);
    assert(proxy::add_upstream_target_tls(cl, "127.0.0.1", up0_port, 1, false, ""));
    assert(proxy::add_upstream_target_tls(cl, "127.0.0.1", up1_port, 1, false, ""));
    proxy::build_ketama_ring(cl, cl.ketama_ring);
    var got0 = false;
    var got1 = false;
    for i in 128 {
        var cand: u8[..32] = "s-";
        (i as u64).format_u64_dec(cand);
        let idx, ok = proxy::select_upstream_with_key(cl, cand[..]);
        if ok && idx == 0 && !got0 {
            assert(k0.try_set(cand[..]));
            got0 = true;
        } else if ok && idx == 1 && !got1 {
            assert(k1.try_set(cand[..]));
            got1 = true;
        }
        if got0 && got1 { break; }
    }
    assert(got0 && got1);
}

fn test_live_retry_budget() {
    let closed_port = reserve_closed_loopback_port();
    var up1_port: u16 = 0;
    let up1_fd = bind_loopback_ephemeral(up1_port);

    var stop1, ok_s1 = core::spsc_init(16);
    var cmd1, ok_c1 = core::spsc_init(16);
    var hits1, ok_h1 = core::spsc_init(256);
    assert(ok_s1 && ok_c1 && ok_h1);
    defer {
        core::spsc_close(stop1);
        core::spsc_close(cmd1);
        core::spsc_close(hits1);
    };
    let _ = core::spsc_push(cmd1, 200);
    let th1 = thread_spawn(scripted_status_upstream_worker, ScriptedUpArgs {
        listen_fd: up1_fd, stop_ring: stop1, cmd_ring: cmd1, hits_ring: hits1,
    });

    var k_fail: u8[..32] = [];
    var k_ok:   u8[..32] = [];
    find_shard_keys_for_ketama(closed_port, up1_port, k_fail, k_ok);

    var fe_port: u16 = 0;
    let fe_fd = bind_loopback_ephemeral(fe_port);

    var j: u8[>..] = [];
    j.append("{\"listeners\":[{\"name\":\"fe\",\"bind_host\":\"127.0.0.1\",\"bind_port\":");
    fe_port.format_u64_dec(j);
    j.append(",\"protocol\":\"http\"}],\"control\":{\"bearer_token\":\"0123456789abcdef\"},");
    j.append("\"pools\":[{\"name\":\"p\",\"policy\":\"consistent_hash\",");
    j.append("\"hash_key_source\":\"header:X-Shard\",\"max_fails\":100,");
    j.append("\"health_check\":{\"enabled\":false},");
    j.append("\"retry_budget\":{\"enabled\":true,\"max_retry_percent\":25,");
    j.append("\"min_concurrency\":2,\"window_ms\":10000},");
    j.append("\"targets\":[{\"id\":\"dead0\",\"host\":\"127.0.0.1\",\"port\":");
    closed_port.format_u64_dec(j);
    j.append("},{\"id\":\"live1\",\"host\":\"127.0.0.1\",\"port\":");
    up1_port.format_u64_dec(j);
    j.append("}]}],\"routes\":[{\"name\":\"r\",\"host\":\"*\",\"path_prefix\":\"/\",");
    j.append("\"pool\":\"p\",\"retry_idempotent_on_connect_fail\":1}],\"runtime\":{\"workers\":1}}");

    var cfg = config::EdgeConfig { .. };
    assert(config::parse_config_json(j[..], cfg));
    assert(config::validate_config(cfg));
    var st = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(st);
    assert(state::init_coordinator_state(cfg, 1704067200, st));

    var snap_ring, ok_sn = core::spsc_init(4096);
    var wk_stop, ok_ws = core::spsc_init(16);
    assert(ok_sn && ok_ws);
    defer {
        state::spsc_discard_framed_rx(snap_ring);
        core::spsc_close(snap_ring);
        core::spsc_close(wk_stop);
    };
    push_test_snapshot(st, snap_ring);
    let wk_th = thread_spawn(test_dataplane_worker, TestWorkerArgs {
        listen_fd: fe_fd, snap_ring: snap_ring, stop_ring: wk_stop,
    });

    var hdr_fail: u8[..64] = "X-Shard: ";
    assert(hdr_fail.try_append(k_fail[..]) && hdr_fail.try_append("\r\n"));
    var hdr_ok: u8[..64] = "X-Shard: ";
    assert(hdr_ok.try_append(k_ok[..]) && hdr_ok.try_append("\r\n"));

    var resp: u8[>..] = [];
    // 1. First 2 failing-shard requests use min_concurrency=2 retries -> both succeed via live1.
    assert(send_plain_http_req(fe_port, hdr_fail[..], resp) == 200);
    assert(send_plain_http_req(fe_port, hdr_fail[..], resp) == 200);
    assert(drain_ring_count(hits1) == 2);

    // 2. Next failing-shard request hits budget exhaustion (3 retries would exceed 25% of 3 reqs) -> 502!
    let sc_exhaust = send_plain_http_req(fe_port, hdr_fail[..], resp);
    assert(sc_exhaust == 502);
    assert(drain_ring_count(hits1) == 0);

    // 3. Replenish budget via 9 healthy k_ok requests (total_reqs -> 12, +1 on next k_fail -> 13, 3*100 <= 13*25).
    for _ in 9 {
        assert(send_plain_http_req(fe_port, hdr_ok[..], resp) == 200);
    }
    assert(drain_ring_count(hits1) == 9);
    assert(send_plain_http_req(fe_port, hdr_fail[..], resp) == 200);
    assert(drain_ring_count(hits1) == 1);

    // 4. Deterministic sliding-window time-expiry check on WorkerRuntime.
    var rw = dataplane::WorkerRuntime { .. };
    assert(dataplane::worker_init(rw, 1));
    defer dataplane::worker_close(rw);
    var rsnap = state::RuntimeSnapshot { .. };
    defer state::zeroize_runtime_snapshot(rsnap);
    assert(state::build_runtime_snapshot(st, rsnap));
    rsnap.pools[0].retry_budget.window_ms = 1000;
    let t0_ns: u64 = 10000000000;
    dataplane_internal::retry_budget_record_request(rw, rsnap, 0, t0_ns);
    assert(dataplane_internal::retry_budget_try_consume(rw, rsnap, 0, t0_ns));
    dataplane_internal::retry_budget_record_request(rw, rsnap, 0, t0_ns);
    assert(dataplane_internal::retry_budget_try_consume(rw, rsnap, 0, t0_ns));
    dataplane_internal::retry_budget_record_request(rw, rsnap, 0, t0_ns);
    assert(!dataplane_internal::retry_budget_try_consume(rw, rsnap, 0, t0_ns));
    let t1_ns: u64 = t0_ns + 1500000000;
    dataplane_internal::retry_budget_record_request(rw, rsnap, 0, t1_ns);
    assert(dataplane_internal::retry_budget_try_consume(rw, rsnap, 0, t1_ns));

    let _ = core::spsc_push(wk_stop, 1);
    let _ = core::spsc_push(stop1, 1);
    assert(thread_wait(wk_th));
    assert(thread_wait(th1));
    net::tcp_close(fe_fd);
    net::tcp_close(up1_fd);

    print("LIVE_RETRY_BUDGET_OK\n");
}

fn test_extra_sni_mtls_propagation_and_empty_sni_guard() {
    let srv_c = "build/tmp_ex_mtls_srv.crt";
    let srv_k = "build/tmp_ex_mtls_srv.key";
    let sni_c = "build/tmp_ex_mtls_sni.crt";
    let sni_k = "build/tmp_ex_mtls_sni.key";
    let ca_c = "build/tmp_ex_mtls_ca.crt";
    let ca_k = "build/tmp_ex_mtls_ca.key";
    let files: const u8[:][6] = [srv_c, srv_k, sni_c, sni_k, ca_c, ca_k];
    cleanup_files_if_exist(files[..]);
    defer cleanup_files_if_exist(files[..]);

    var der_tmp: u8[..2048] = [];
    let seed0: u8[32] = [0x41; 32];
    let seed1: u8[32] = [0x42; 32];
    let seed2: u8[32] = [0x43; 32];
    write_test_ed25519_pem_files(seed0, "localhost", srv_c, srv_k, der_tmp);
    write_test_ed25519_pem_files(seed1, "mtls33.localhost", sni_c, sni_k, der_tmp);
    write_test_ed25519_pem_files(seed2, "client-ca", ca_c, ca_k, der_tmp);

    var j: u8[>..] = [];
    j.append("{\"listeners\":[{\"name\":\"https-ex\",\"bind_host\":\"127.0.0.1\",");
    j.append("\"bind_port\":8444,\"protocol\":\"https\",\"enable_h3\":true,");
    j.append("\"strict_sni_host\":false,\"client_auth\":\"none\",");
    j.append("\"tls\":{\"cert_file\":\"");
    j.append(srv_c);
    j.append("\",\"key_file\":\"");
    j.append(srv_k);
    j.append("\"},\"sni_certs\":[");
    for i in 32 {
        if i > 0 { j.push(','); }
        j.append("{\"domain\":\"d");
        i.format_i64_dec(j);
        j.append(".localhost\",\"cert_file\":\"");
        j.append(srv_c);
        j.append("\",\"key_file\":\"");
        j.append(srv_k);
        j.append("\"}");
    }
    j.append(",{\"domain\":\"mtls33.localhost\",\"cert_file\":\"");
    j.append(sni_c);
    j.append("\",\"key_file\":\"");
    j.append(sni_k);
    j.append("\",\"client_ca_file\":\"");
    j.append(ca_c);
    j.append("\",\"client_auth\":\"required\",\"client_cert_header\":true}]}],");
    j.append("\"control\":{\"bearer_token\":\"0123456789abcdef\"},");
    j.append("\"pools\":[{\"name\":\"app\",\"targets\":[");
    j.append("{\"id\":\"t1\",\"host\":\"127.0.0.1\",\"port\":8080}]}],");
    j.append("\"routes\":[{\"name\":\"r\",\"host\":\"*\",\"path_prefix\":\"/\",\"pool\":\"app\"}]}");

    var cfg = config::EdgeConfig { .. };
    assert(config::parse_config_json(j[..], cfg));
    assert(config::validate_config(cfg));
    assert(cfg.listeners[0].sni_certs.len == 32);
    assert(cfg.extra_sni_certs.len == 1);
    assert(!config::listener_allows_h3(cfg.listeners[0], 0, cfg.extra_sni_certs[..]));

    var st = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(st);
    assert(state::init_coordinator_state(cfg, 1704067200, st));

    var tx = state::RuntimeSnapshot { .. };
    var rx = state::RuntimeSnapshot { .. };
    defer {
        state::zeroize_runtime_snapshot(tx);
        state::zeroize_runtime_snapshot(rx);
    };
    assert(state::build_runtime_snapshot(st, tx));

    var wire: u8[>..] = [];
    assert(state::encode_runtime_snapshot(tx, wire));
    assert(state::decode_runtime_snapshot(wire[..], rx));
    assert(rx.extra_sni_certs.len == 1);
    assert(rx.extra_sni_certs[0].listener_idx == 0);
    assert(rx.extra_sni_certs[0].domain[..] == "mtls33.localhost");
    assert(rx.extra_sni_certs[0].client_ca_file[..] == ca_c);
    assert(rx.extra_sni_certs[0].has_client_auth_override);
    assert(rx.extra_sni_certs[0].client_auth == config::ClientAuthMode.Required);
    assert(rx.extra_sni_certs[0].has_client_cert_header_override);
    assert(rx.extra_sni_certs[0].client_cert_header);
    assert(!config::listener_allows_h3(rx.listeners[0], 0, rx.extra_sni_certs[..]));
    assert(dataplane_internal::listener_has_sni_mtls_override(rx, 0));
    assert(dataplane_internal::listener_has_required_sni_mtls_override(rx, 0));
    assert(dataplane_internal::resolve_effective_client_cert_header(
        rx, rx.listeners[0], 0, "mtls33.localhost",
    ));
    assert(!dataplane_internal::resolve_effective_client_cert_header(
        rx, rx.listeners[0], 0, "d0.localhost",
    ));

    var rw = dataplane::WorkerRuntime { .. };
    assert(dataplane::worker_init(rw, 0));
    defer dataplane::worker_close(rw);

    let sig_before = dataplane_internal::calc_worker_tls_ctxs_sig(rw, rx);
    rx.extra_sni_certs[0].client_cert_header = false;
    let sig_after = dataplane_internal::calc_worker_tls_ctxs_sig(rw, rx);
    assert(sig_before != sig_after);
    rx.extra_sni_certs[0].client_cert_header = true;

    let oep, ook, matched = dataplane_internal::open_sni_mtls_override_endpoint(
        rw, rx, rx.listeners[0], 0, "mtls33.localhost",
    );
    assert(matched && ook);
    tls::tls_endpoint_close(oep);

    // Empty SNI must fail closed instead of falling back to the listener's non-mTLS default.
    let eep, eok = dataplane_internal::open_server_tls_for_slot(rw, rx, 0, "");
    assert(!eok);
    if eok { tls::tls_endpoint_close(eep); }
}

fn main() {
    test_snapshot_wire_roundtrip();
    test_extra_sni_mtls_propagation_and_empty_sni_guard();
    test_proxy_core_client_cert_strip_and_inject();
    test_live_mtls_dataplane();
    test_live_outlier_ejection_and_recovery();
    test_live_retry_budget();
}
