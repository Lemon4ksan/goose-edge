// SPDX-License-Identifier: Apache-2.0
// RUN: goose build --offline -O0 --cc gcc %s -o %t.exe
// RUN: %t.exe | %FileCheck %s
// CHECK: EDGE_CONTROL_TLS_LIVE_OK

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import config from "../../pkg/config";
import state from "../../pkg/state";
import control from "../../pkg/control";

const TEST_TLS_TOKEN: const u8[:] = "control-tls-secret-token-9876543210";

fn tls_stop_cb() -> bool {
    return net::shutdown_requested();
}

struct TlsLiveExec {
    calls: i64 = 0,
}

fn control::exec_control_cmd(
    ex:        TlsLiveExec&,
    cmd:       const state::ControlCmd&,
    out_reply: state::ControlReply&,
) -> bool {
    ex.calls += 1;
    out_reply.req_id = cmd.req_id;
    out_reply.status_code = 200;
    let _ = out_reply.content_type.try_set("application/json");
    out_reply.body.clear();
    out_reply.body.append("{\"tls_live\":true}");
    return true;
}

struct TlsWorkerArgs {
    listener_fd: i64                   = -1,
    cfg:         config::ControlConfig = config::ControlConfig { .. },
}

thread_fn control_tls_server_worker(args: TlsWorkerArgs) {
    var ex = TlsLiveExec { .. };
    assert(control::serve_control_listener(args.listener_fd, args.cfg, ex, tls_stop_cb));
    assert(ex.calls == 1);
}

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

fn send_https_control_req(
    port:    u16,
    trust:   const tls::TrustAnchorStore&,
    raw_req: const u8[:],
    out_rx:  u8[..4096]&,
) {
    out_rx.clear();
    let cfd = net::tcp_connect("127.0.0.1", port, 4000);
    assert(cfd > 0);
    var cli_cfg = tls::TlsBackendConfig {
        kind:                 tls::TlsBackendKind.PureGoose,
        is_server:            false,
        insecure_skip_verify: false,
        trust_store:          trust,
        ..
    };
    assert(cli_cfg.server_name.try_set("localhost"));
    let alpn_h1: u8[9] = [8, 'h', 't', 't', 'p', '/', '1', '.', '1'];
    assert(cli_cfg.alpn_wire.try_set(alpn_h1[..]));

    let cslot, _, cst = tls::endpoint_client_handshake_fd(cfd, cli_cfg, 4000);
    assert(cst == tls::TlsBackendStatus.Ok && cslot >= 0);
    var tr: net::Transport = net::Transport.TlsBackend { fd: cfd, endpoint_slot: cslot };
    defer tr.close();
    assert(tr.send(raw_req) == raw_req.len as i32);

    var chunk: u8[1024] = [0; 1024];
    for _ in 16 {
        let nr = tr.recv_slice(chunk[..], 3000);
        if nr <= 0 { break; }
        assert(out_rx.try_append(chunk[..nr]));
    }
}

fn main() {
    net::reset_shutdown_signals();
    defer net::reset_shutdown_signals();

    let _ = make_dir("build");
    let cert_path = "build/test_ctrl_tls_live.crt";
    let key_path = "build/test_ctrl_tls_live.key";
    defer {
        let _ = delete_file(cert_path);
        let _ = delete_file(key_path);
    };

    let seed: u8[32] = [0x6B; 32];
    var cert_der: u8[..2048] = [];
    assert(tls::build_test_ed25519_cert_der(seed, "localhost", "localhost", "127.0.0.1", cert_der));
    var cert_pem: u8[>..] = [];
    append_pem_block("CERTIFICATE", cert_der[..], cert_pem);
    var key_der: u8[>..] = [
        0x30, 0x2E, 0x02, 0x01, 0x00,
        0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70,
        0x04, 0x22, 0x04, 0x20,
    ];
    for i in 32 { key_der.push(seed[i]); }
    var key_pem: u8[>..] = [];
    append_pem_block("PRIVATE KEY", key_der[..], key_pem);
    core::secure_zeroize_slice(key_der[..]);
    assert(write_file(cert_path, cert_pem[..]));
    assert(write_file(key_path, key_pem[..]));
    core::secure_zeroize_slice(key_pem[..]);

    var tls_cfg = config::ControlConfig { bind_port: 0, .. };
    assert(tls_cfg.bind_host.try_set("127.0.0.1"));
    assert(tls_cfg.bearer_token.try_set(TEST_TLS_TOKEN));
    assert(tls_cfg.tls.cert_file.try_set(cert_path));
    assert(tls_cfg.tls.key_file.try_set(key_path));

    let lfd = control::listen_control_socket(tls_cfg);
    assert(lfd > 0);
    let port = net::tcp_getsockname_port(lfd);
    assert(port > 0);

    let tid = thread_spawn(control_tls_server_worker, TlsWorkerArgs { listener_fd: lfd, cfg: tls_cfg });

    var trust = tls::TrustAnchorStore { .. };
    assert(tls::add_trust_anchor_cert_der(trust, cert_der[..]));

    // 1. Unauthenticated GET /_lb/status over TLS 1.3 -> 401 Unauthorized
    var rx: u8[..4096] = [];
    send_https_control_req(
        port,
        trust,
        "GET /_lb/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        rx,
    );
    assert(core::starts_with(rx[..], "HTTP/1.1 401 Unauthorized\r\n"));

    // 2. Authenticated GET /_lb/status over TLS 1.3 -> 200 OK
    var auth_req: u8[..512] = [];
    assert(auth_req.try_append("GET /_lb/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer "));
    assert(auth_req.try_append(TEST_TLS_TOKEN));
    assert(auth_req.try_append("\r\nConnection: close\r\n\r\n"));
    send_https_control_req(port, trust, auth_req[..], rx);
    assert(core::starts_with(rx[..], "HTTP/1.1 200 OK\r\n") && core::contains(rx[..], "\"tls_live\":true"));

    net::request_shutdown();
    assert(thread_wait(tid));
    net::tcp_close(lfd);
    print("EDGE_CONTROL_TLS_LIVE_OK\n");
}
