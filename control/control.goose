// SPDX-License-Identifier: Apache-2.0

// Public Control Plane HTTP/1.1 (+ optional TLS 1.3) listener and transport API.
namespace control;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import wing from "github.com/Lemon4ksan/goose-wing@v0.7.0";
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

fn dispatch_parsed_control_slot<Exec>(
    mux:      control_internal::ControlMux&,
    slot_idx: i64,
    cfg:      const config::ControlConfig&,
    req:      http::Request&,
    exec:     Exec&,
    now_ms:   i64,
) {
    guard slot_idx >= 0 && slot_idx < mux.wire_bufs.len else { return; }
    let io_buf .= mux.wire_bufs[slot_idx].data;
    core::secure_zeroize_slice(io_buf[..]);
    io_buf.clear();

    var res = http::Response { .. };
    defer {
        core::secure_zeroize_slice(res.body[..]);
        res.body.clear();
    };
    dispatch_control_http(req, res, cfg.bearer_token[..], is_control_draining(exec), exec);
    http::set_header(res, "Connection", "close");
    server::serialize_http1_response(res, control_internal::CONTROL_SERVER_NAME, io_buf);

    guard slot_idx < mux.slots.len else { return; }
    let slot .= mux.slots[slot_idx];
    slot.wire_tx_off = 0;
    slot.stage = control_internal::ControlConnStage.WriteResponse;
    slot.deadline_ms = goose_core::add_sat_i64(now_ms, control_internal::CONTROL_RECV_TIMEOUT_MS);
}

fn enter_control_parse_error(
    mux:      control_internal::ControlMux&,
    slot_idx: i64,
    parse_st: server::H1WireParseStatus,
    now_ms:   i64,
) {
    guard slot_idx >= 0 && slot_idx < mux.wire_bufs.len else { return; }
    let io_buf .= mux.wire_bufs[slot_idx].data;
    core::secure_zeroize_slice(io_buf[..]);
    io_buf.clear();
    control_internal::serialize_control_parse_error(parse_st, io_buf);
    guard slot_idx < mux.slots.len else { return; }
    let slot .= mux.slots[slot_idx];
    slot.wire_tx_off = 0;
    slot.stage = control_internal::ControlConnStage.WriteResponse;
    slot.deadline_ms = goose_core::add_sat_i64(now_ms, control_internal::CONTROL_RECV_TIMEOUT_MS);
}

fn step_control_read_request<Exec>(
    mux:      control_internal::ControlMux&,
    slot_idx: i64,
    cfg:      const config::ControlConfig&,
    exec:     Exec&,
    now_ms:   i64,
) -> bool {
    guard slot_idx >= 0 && slot_idx < mux.slots.len && slot_idx < mux.wire_bufs.len else {
        return false;
    }
    var chunk: u8[4096] = [0; 4096];
    var req = http::new_request("GET", "");
    defer {
        core::secure_zeroize_slice(chunk[..]);
        control_internal::zeroize_control_request(req);
    };
    for _ in 64 {
        let recvd = control_internal::ctrl_read_app_chunk(mux, slot_idx, chunk[..]);
        if recvd == -2 { return true; }
        if recvd < 0 { return false; }
        guard slot_idx < mux.wire_bufs.len else { return false; }
        let io_buf .= mux.wire_bufs[slot_idx].data;
        if recvd == 0 {
            guard io_buf.len > 0 else { return false; }
            enter_control_parse_error(mux, slot_idx, server::H1WireParseStatus.BadRequest, now_ms);
            return true;
        }
        guard recvd <= (chunk.len as i32) else { return false; }
        if io_buf.len > control_internal::MAX_CONTROL_WIRE_BYTES - (recvd as i64) ||
           !io_buf.try_append(chunk[..recvd]) {
            enter_control_parse_error(
                mux, slot_idx, server::H1WireParseStatus.ContentTooLarge, now_ms,
            );
            return true;
        }
        control_internal::zeroize_control_request(req);
        let parse_st, consumed = server::parse_http1_wire_request_with_limits(
            io_buf[..], req, control_internal::MAX_CONTROL_HEADER_BYTES,
            control_internal::MAX_CONTROL_BODY_BYTES,
        );
        if parse_st == server::H1WireParseStatus.Ok && consumed > 0 {
            dispatch_parsed_control_slot(mux, slot_idx, cfg, req, exec, now_ms);
            return true;
        }
        if parse_st != server::H1WireParseStatus.Incomplete {
            enter_control_parse_error(mux, slot_idx, parse_st, now_ms);
            return true;
        }
    }
    return true;
}

fn step_one_control_slot<Exec>(
    mux:      control_internal::ControlMux&,
    slot_idx: i64,
    cfg:      const config::ControlConfig&,
    exec:     Exec&,
    now_ms:   i64,
) {
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return; }
    mux.slots[slot_idx].needs_step = false;
    if mux.slots[slot_idx].stage == control_internal::ControlConnStage.TlsHandshake {
        guard control_internal::step_control_tls_handshake(mux, slot_idx) else {
            control_internal::close_control_slot(mux, slot_idx);
            return;
        }
    }
    guard slot_idx < mux.slots.len else { return; }
    if mux.slots[slot_idx].stage == control_internal::ControlConnStage.ReadRequest {
        guard step_control_read_request(mux, slot_idx, cfg, exec, now_ms) else {
            control_internal::close_control_slot(mux, slot_idx);
            return;
        }
    }
    guard slot_idx < mux.slots.len else { return; }
    if mux.slots[slot_idx].stage == control_internal::ControlConnStage.WriteResponse {
        let wrc = control_internal::step_control_write_response(mux, slot_idx);
        if wrc != 0 {
            control_internal::close_control_slot(mux, slot_idx);
            return;
        }
    }
    if !control_internal::sync_control_slot_poll(mux, slot_idx) {
        control_internal::close_control_slot(mux, slot_idx);
    }
}

fn step_control_ready_and_deadlines<Exec>(
    mux:    control_internal::ControlMux&,
    nev:    i32,
    cfg:    const config::ControlConfig&,
    exec:   Exec&,
    now_ms: i64,
) {
    for ei in (nev as i64) {
        guard ei < mux.poll_tags.len else { break; }
        let tag = mux.poll_tags[ei];
        let si = tag as i64;
        if tag != control_internal::CONTROL_POLL_TAG_LISTENER && si >= 0 && si < mux.slots.len {
            mux.slots[si].needs_step = true;
        }
    }
    for i in mux.slots.len {
        guard i < mux.slots.len else { break; }
        let s .= mux.slots[i];
        guard s.stage != control_internal::ControlConnStage.Free else { continue; }
        if s.deadline_ms > 0 && now_ms >= s.deadline_ms {
            control_internal::close_control_slot(mux, i);
            continue;
        }
        if s.needs_step {
            step_one_control_slot(mux, i, cfg, exec, now_ms);
        }
    }
}

// Serves Control Plane HTTP/1.1 (or TLS 1.3) requests on an already-bound `listener_fd`
// until `StopFn()` returns `true`. Enforces non-blocking multiplexed I/O, bounded pre-auth
// deadlines, accept-error backoff, and fail-closed socket teardown.
fn serve_control_listener<Exec, StopFn: fn() -> bool>(
    listener_fd: i64,
    cfg:         const config::ControlConfig&,
    exec:        Exec&,
) -> bool {
    guard listener_fd > 0 &&
        net::tcp_getsockname_port(listener_fd) > 0 &&
        validate_listener_security(cfg) else {
        return false;
    }

    let use_tls = cfg.tls.cert_file.len > 0 && cfg.tls.key_file.len > 0;
    var tls_cfg = tls::TlsBackendConfig { .. };
    if use_tls {
        guard control_internal::build_control_tls_config(cfg, tls_cfg) else { return false; }
    }

    var mux = control_internal::ControlMux { .. };
    mux.epfd = net::epoll_create();
    guard mux.epfd >= 0 else { return false; }
    defer {
        control_internal::close_all_control_slots(mux);
        if mux.epfd >= 0 {
            let _ = net::epoll_del(mux.epfd, listener_fd);
            net::epoll_close(mux.epfd);
            mux.epfd = -1;
        }
    };
    guard net::epoll_add(
        mux.epfd, listener_fd, net::EPOLL_READ, control_internal::CONTROL_POLL_TAG_LISTENER,
    ) else {
        return false;
    }

    var backoff_ms = control_internal::CONTROL_ACCEPT_MIN_BACKOFF;
    while !StopFn() {
        let pre_ms = (core::as_nanos(core::monotonic_now()) / 1000000) as i64;
        let poll_ms = control_internal::calc_control_poll_timeout_ms(mux, pre_ms);
        let nev = net::epoll_wait(mux.epfd, mux.poll_fds, mux.poll_tags, poll_ms);
        let now_ms = (core::as_nanos(core::monotonic_now()) / 1000000) as i64;
        var fatal_err = false;
        control_internal::accept_pending_control_conns(
            mux, listener_fd, use_tls, tls_cfg, backoff_ms, fatal_err, now_ms,
        );
        guard !fatal_err else { return false; }
        step_control_ready_and_deadlines(mux, nev, cfg, exec, now_ms);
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
