// SPDX-License-Identifier: Apache-2.0

// Public Control Plane HTTP/1.1 (+ optional TLS 1.3) listener and transport API.
namespace control;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.3.0";
import config.config;
import state.state;
import .handler_parse_internal;
import .handler;
import .wire_internal;

namespace core = wing_core;
namespace http = wing_http;
namespace net = wing_net;
namespace server = wing_server;
namespace tls = wing_tls;

// Default draining predicate for Control Plane executors that do not override `is_control_draining`.
inline fn is_control_draining<Exec>(_exec: const Exec&) -> bool {
    return false;
}

// Validates listener bind host, token minimum length, and TLS file pairing.
fn validate_listener_security(cfg: const config::ControlConfig&) -> bool {
    guard config::is_valid_bind_host(cfg.bind_host[..]) else { return false; }
    guard cfg.bearer_token.len >= config::MIN_CONTROL_TOKEN_LEN else { return false; }

    let has_cert = cfg.tls.cert_file.len > 0;
    let has_key = cfg.tls.key_file.len > 0;
    guard has_cert == has_key else { return false; }
    if !config::is_loopback_bind_host(cfg.bind_host[..]) && !cfg.allow_insecure_http {
        guard has_cert && has_key else { return false; }
    }
    if has_cert {
        guard control_internal::verify_tls_pem_pair(cfg.tls.cert_file[..], cfg.tls.key_file[..]) else {
            return false;
        }
    }
    return true;
}

// Validates Control Plane security policy and binds a TCP listening socket on `cfg.bind_host:cfg.bind_port`.
// Fails closed if `bearer_token` is shorter than `MIN_CONTROL_TOKEN_LEN`, TLS files are asymmetric/invalid,
// or `bind_host` is non-loopback without TLS enabled.
fn listen_control_socket(cfg: const config::ControlConfig&) -> i64 {
    guard validate_listener_security(cfg) else { return -1; }
    let fd = net::tcp_listen(cfg.bind_host[..], cfg.bind_port, 32);
    guard fd > 0 else { return -1; }
    let _ = net::tcp_set_nodelay(fd, true);
    return fd;
}

fn serve_control_connection<Exec>(
    conn_fd: i64,
    cfg:     const config::ControlConfig&,
    use_tls: bool,
    tls_cfg: const tls::TlsBackendConfig&,
    exec:    Exec&,
) {
    var tr: net::Transport = net::Transport.Disconnected;
    if use_tls {
        let slot_id, _, st = tls::endpoint_server_handshake_fd(
            conn_fd, tls_cfg, control_internal::CONTROL_RECV_TIMEOUT_MS,
        );
        guard st == tls::TlsBackendStatus.Ok && slot_id >= 0 else {
            net::tcp_close(conn_fd);
            return;
        }
        tr = net::Transport.TlsBackend { fd: conn_fd, endpoint_slot: slot_id };
    } else {
        tr = net::Transport.Tcp { fd: conn_fd };
    }
    defer {
        if !use_tls {
            control_internal::drain_and_shutdown_plain_tcp(conn_fd);
        }
        tr.close();
    };

    var in_buf:   u8[>..] = [];
    var wire_out: u8[>..] = [];
    var req = http::new_request("GET", "");
    var res = http::Response { .. };
    defer {
        core::secure_zeroize_slice(in_buf[..]);
        in_buf.clear();
        core::secure_zeroize_slice(res.body[..]);
        res.body.clear();
        core::secure_zeroize_slice(wire_out[..]);
        wire_out.clear();
        control_internal::zeroize_control_request(req);
    };

    guard control_internal::read_control_wire_request(tr, in_buf, req, wire_out) else { return; }

    let draining = is_control_draining(exec);
    dispatch_control_http(req, res, cfg.bearer_token[..], draining, exec);
    http::set_header(res, "Connection", "close");

    wire_out.clear();
    server::serialize_http1_response(res, control_internal::CONTROL_SERVER_NAME, wire_out);
    let _ = control_internal::send_all_transport(tr, wire_out[..]);
}

// Serves Control Plane HTTP/1.1 (or TLS 1.3) requests on an already-bound `listener_fd`
// until `StopFn()` returns `true`. Enforces security preconditions fail-closed.
fn serve_control_listener<Exec, StopFn: fn() -> bool>(
    listener_fd: i64,
    cfg:         const config::ControlConfig&,
    exec:        Exec&,
) -> bool {
    guard listener_fd > 0 && validate_listener_security(cfg) else { return false; }

    let use_tls = cfg.tls.cert_file.len > 0 && cfg.tls.key_file.len > 0;
    var tls_cfg = tls::TlsBackendConfig { .. };
    if use_tls {
        guard control_internal::build_control_tls_config(cfg, tls_cfg) else { return false; }
    }

    while !StopFn() {
        let conn = net::tcp_accept(listener_fd, 100);
        if conn <= 0 { continue; }
        let _ = net::tcp_set_nodelay(conn, true);
        let _ = net::tcp_set_user_timeout(conn, control_internal::CONTROL_RECV_TIMEOUT_MS);
        serve_control_connection(conn, cfg, use_tls, tls_cfg, exec);
    }
    return true;
}

// Binds `cfg.bind_host:cfg.bind_port` and serves the Control Plane HTTP/1.1 (+ optional TLS 1.3)
// accept/dispatch loop until `StopFn()` returns `true`.
fn run_control_listener<Exec, StopFn: fn() -> bool>(
    cfg:  const config::ControlConfig&,
    exec: Exec&,
) -> bool {
    let listener_fd = listen_control_socket(cfg);
    guard listener_fd > 0 else { return false; }
    defer net::tcp_close(listener_fd);
    return serve_control_listener(listener_fd, cfg, exec, StopFn);
}
