// SPDX-License-Identifier: Apache-2.0

// Isolated Control Plane HTTP/1.1 (+ optional TLS 1.3) listener and transport loop.
namespace control;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import pkg.config.config;
import pkg.state.state;
import .handler;

// Default draining predicate for Control Plane executors that do not override `is_control_draining`.
inline fn is_control_draining<Exec>(_exec: const Exec&) -> bool {
    return false;
}

fn verify_tls_pem_pair(cert_path: const u8[:], key_path: const u8[:]) -> bool {
    guard cert_path.len > 0 && key_path.len > 0 else { return false; }
    guard file_exists(cert_path) && file_exists(key_path) else { return false; }

    var cert_pem: u8[>..] = [];
    var key_pem:  u8[>..] = [];
    defer {
        core::secure_zeroize_slice(key_pem[..]);
        key_pem.clear();
        cert_pem.clear();
    };
    guard read_file(cert_path, cert_pem) && read_file(key_path, key_pem) else { return false; }

    var srv_cfg = tls::ServerHandshakeConfig { .. };
    defer tls::release_server_credentials(srv_cfg);
    return tls::load_server_credentials_pem(cert_pem[..], key_pem[..], srv_cfg);
}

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
        guard verify_tls_pem_pair(cfg.tls.cert_file[..], cfg.tls.key_file[..]) else {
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

inline fn zeroize_control_request(req: http::Request&) {
    core::secure_zeroize_slice(req.headers.raw_buf[..]);
    core::secure_zeroize_slice(req.rewind_buf[..]);
    core::secure_zeroize_slice(req.body[..]);
    http::reset_request(req);
}

fn send_all_transport(tr: net::Transport, data: const u8[:]) -> bool {
    guard data.len > 0 else { return true; }
    var off: i64 = 0;
    while off < data.len {
        let sent = tr.send(data[off..]);
        guard sent > 0 else { return false; }
        off = core::add_sat_i64(off, sent);
    }
    return true;
}

inline fn serialize_control_parse_error(
    parse_st: server::H1WireParseStatus,
    wire_out: u8[>..]&,
) {
    wire_out.clear();
    match parse_st {
        HeadersTooLarge => {
            server::serialize_headers_too_large_error(CONTROL_SERVER_NAME, wire_out);
        },
        ContentTooLarge => {
            server::serialize_content_too_large_error(CONTROL_SERVER_NAME, wire_out);
        },
        _ => {
            server::serialize_bad_request_error(CONTROL_SERVER_NAME, wire_out);
        },
    };
}

// RFC 9112 Section 9.6: Tear-down - half-closes write side and drains already-buffered
// inbound bytes non-blockingly so `tcp_close` does not emit TCP RST over a pending response.
fn drain_and_shutdown_plain_tcp(conn_fd: i64) {
    guard conn_fd > 0 else { return; }
    let _ = net::tcp_shutdown(conn_fd, net::SHUT_WR);
    guard net::tcp_set_nonblocking(conn_fd, true) else { return; }
    var sink: u8[4096] = [0; 4096];
    defer core::secure_zeroize_slice(sink[..]);
    for _ in 32 {
        let nr = net::tcp_recv_nonblocking_slice(conn_fd, sink[..]);
        if nr <= 0 { break; }
    }
}

fn send_control_parse_error_wire(
    tr:       net::Transport,
    status:   server::H1WireParseStatus,
    wire_out: u8[>..]&,
) {
    serialize_control_parse_error(status, wire_out);
    let _ = send_all_transport(tr, wire_out[..]);
}

fn try_parse_control_chunk(
    tr:       net::Transport,
    chunk:    const u8[:],
    in_buf:   u8[>..]&,
    req:      http::Request&,
    wire_out: u8[>..]&,
) -> i32 {
    let next_len = core::add_sat_i64(in_buf.len, chunk.len);
    if next_len > MAX_CONTROL_WIRE_BYTES {
        send_control_parse_error_wire(tr, server::H1WireParseStatus.ContentTooLarge, wire_out);
        return -1;
    }
    in_buf.append(chunk);
    zeroize_control_request(req);
    let parse_st, consumed = server::parse_http1_wire_request_with_limits(
        in_buf[..], req, MAX_CONTROL_HEADER_BYTES, MAX_CONTROL_BODY_BYTES,
    );
    if parse_st == server::H1WireParseStatus.Ok && consumed > 0 { return 1; }
    if parse_st == server::H1WireParseStatus.Incomplete { return 0; }
    send_control_parse_error_wire(tr, parse_st, wire_out);
    return -1;
}

fn read_control_wire_request(
    tr:       net::Transport,
    in_buf:   u8[>..]&,
    req:      http::Request&,
    wire_out: u8[>..]&,
) -> bool {
    var chunk: u8[4096] = [0; 4096];
    defer core::secure_zeroize_slice(chunk[..]);

    let dl = core::deadline_after(core::Duration { nanos: (CONTROL_RECV_TIMEOUT_MS as i64) * 1000000 });
    for _ in 64 {
        let rem_ns = dl.remaining().nanos;
        guard rem_ns > 0 else { break; }
        let rem_ms = min(div_euclid(core::add_sat_i64(rem_ns, 999999), 1000000), 0x7FFFFFFF) as! u32;
        let recvd = tr.recv_slice(chunk[..], rem_ms);
        guard recvd > 0 else { break; }
        let step_rc = try_parse_control_chunk(tr, chunk[..recvd], in_buf, req, wire_out);
        if step_rc > 0 { return true; }
        if step_rc < 0 { return false; }
    }
    if in_buf.len > 0 {
        send_control_parse_error_wire(tr, server::H1WireParseStatus.BadRequest, wire_out);
    }
    return false;
}

fn build_control_tls_config(
    cfg:     const config::ControlConfig&,
    out_cfg: tls::TlsBackendConfig&,
) -> bool {
    out_cfg = tls::TlsBackendConfig {
        kind:               tls::TlsBackendKind.PureGoose,
        min_version:        tls::TlsMinVersion.Tls13,
        is_server:          true,
        require_alpn_match: true,
        ..
    };
    let alpn_h1: u8[9] = [8, 'h', 't', 't', 'p', '/', '1', '.', '1'];
    return out_cfg.cert_pem_file.try_set(cfg.tls.cert_file[..]) &&
        out_cfg.key_pem_file.try_set(cfg.tls.key_file[..]) &&
        out_cfg.alpn_wire.try_set(alpn_h1[..]);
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
        let slot_id, _, st = tls::endpoint_server_handshake_fd(conn_fd, tls_cfg, CONTROL_RECV_TIMEOUT_MS);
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
            drain_and_shutdown_plain_tcp(conn_fd);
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
        zeroize_control_request(req);
    };

    guard read_control_wire_request(tr, in_buf, req, wire_out) else { return; }

    let draining = is_control_draining(exec);
    dispatch_control_http(req, res, cfg.bearer_token[..], draining, exec);
    http::set_header(res, "Connection", "close");

    wire_out.clear();
    server::serialize_http1_response(res, CONTROL_SERVER_NAME, wire_out);
    let _ = send_all_transport(tr, wire_out[..]);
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
        guard build_control_tls_config(cfg, tls_cfg) else { return false; }
    }

    while !StopFn() {
        let conn = net::tcp_accept(listener_fd, 100);
        if conn <= 0 { continue; }
        let _ = net::tcp_set_nodelay(conn, true);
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
