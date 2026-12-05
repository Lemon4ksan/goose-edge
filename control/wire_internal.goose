// SPDX-License-Identifier: Apache-2.0

// Internal TLS credential verification, HTTP/1.1 framing, and TCP teardown for Control Plane.
namespace control_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.3.0";
import config.config;
import .handler_parse_internal;

namespace core = wing_core;
namespace http = wing_http;
namespace net = wing_net;
namespace server = wing_server;
namespace tls = wing_tls;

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

inline fn zeroize_control_request(req: http::Request&) {
    core::secure_zeroize_slice(req.headers.raw_buf[..]);
    core::secure_zeroize_slice(req.rewind_buf[..]);
    core::secure_zeroize_slice(req.body[..]);
    http::reset_request(req);
}

fn send_all_transport(tr: net::Transport, data: const u8[:]) -> bool {
    guard data.len > 0 else { return true; }
    let dl = core::deadline_after(core::Duration { nanos: (CONTROL_RECV_TIMEOUT_MS as i64) * 1000000 });
    var rest = data;
    while rest.len > 0 {
        guard dl.remaining().nanos > 0 else { return false; }
        let sent = tr.send(rest);
        guard sent > 0 && sent <= rest.len else { return false; }
        rest = rest[sent..];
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
    for _ in 256 {
        let rem_ns = dl.remaining().nanos;
        guard rem_ns > 0 else { break; }
        let rem_ms = min(div_euclid(min(rem_ns, 0x7FFFFFFFFF000000) + 999999, 1000000), 0x7FFFFFFF) as! u32;
        let recvd = tr.recv_slice(chunk[..], rem_ms);
        guard recvd > 0 && recvd <= chunk.len else { break; }
        let step_rc = try_parse_control_chunk(tr, chunk[..recvd], in_buf, req, wire_out);
        if step_rc > 0 { return true; }
        if step_rc < 0 { return false; }
    }
    if in_buf.len > 0 {
        send_control_parse_error_wire(tr, server::H1WireParseStatus.BadRequest, wire_out);
    }
    return false;
}

// Populates a fail-closed TLS 1.3 ALPN `http/1.1` server backend config from `cfg`.
//
// Example:
//   build_control_tls_config(cfg, tls_cfg) -> true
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
