// SPDX-License-Identifier: Apache-2.0

// Internal TLS credential verification, HTTP/1.1 framing, and TCP teardown for Control Plane.
namespace control_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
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

enum ControlConnStage {
    Free,
    TlsHandshake,
    ReadRequest,
    WriteResponse,
}

struct ControlWireBuf {
    data: u8[..131072] = [],
}

struct ControlConnSlot {
    stage:       ControlConnStage   = ControlConnStage.Free,
    fd:          i64                = -1,
    registered:  bool               = false,
    interest:    core::PollInterest = core::PollInterest.None,
    use_tls:     bool               = false,
    has_tls:     bool               = false,
    tls_ep:      tls::TlsEndpoint   = tls::TlsEndpoint { .. },
    tls_tx_pend: bool               = false,
    tls_rx_pos:  i64                = 0,
    tls_rx_buf:  u8[..16640]        = [],
    tls_tx_buf:  u8[..16640]        = [],
    wire_tx_off: i64                = 0,
    accepted_ms: i64                = 0,
    deadline_ms: i64                = 0,
    needs_step:  bool               = false,
}

root struct ControlMux {
    epfd:       i64                  = -1,
    slots:      ControlConnSlot[>..] = [],
    wire_bufs:  ControlWireBuf[>..]  = [],
    io_scratch: u8[16640]            = [0; 16640],
    poll_fds:   i64[..64]            = [],
    poll_tags:  u64[..64]            = [],
}

abortfree inline fn zeroize_control_request(req: http::Request&) {
    core::secure_zeroize_slice(req.headers.raw_buf[..]);
    core::secure_zeroize_slice(req.rewind_buf[..]);
    core::secure_zeroize_slice(req.body[..]);
    http::reset_request(req);
}

inline fn serialize_control_parse_error(
    parse_st: server::H1WireParseStatus,
    wire_out: u8[..131072]&,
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

checkfree fn close_control_slot(mux: ControlMux&, slot_idx: i64) {
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return; }
    let slot .= mux.slots[slot_idx];
    guard slot.stage != ControlConnStage.Free else { return; }
    if slot.registered && slot.fd > 0 && mux.epfd >= 0 {
        let _ = net::epoll_del(mux.epfd, slot.fd);
    }
    if slot.has_tls {
        tls::tls_endpoint_close(slot.tls_ep);
        slot.has_tls = false;
    }
    if slot.fd > 0 {
        net::tcp_close(slot.fd);
        slot.fd = -1;
    }
    core::secure_zeroize_slice(slot.tls_rx_buf[..]);
    core::secure_zeroize_slice(slot.tls_tx_buf[..]);
    if slot_idx >= 0 && slot_idx < mux.wire_bufs.len {
        let wb .= mux.wire_bufs[slot_idx];
        core::secure_zeroize_slice(wb.data[..]);
        wb.data.clear();
    }
    slot = ControlConnSlot { .. };
}

fn close_all_control_slots(mux: ControlMux&) {
    for i in mux.slots.len {
        close_control_slot(mux, i);
    }
    mux.slots.clear();
    mux.wire_bufs.clear();
}

abortfree fn sync_control_slot_poll(mux: ControlMux&, slot_idx: i64) -> bool {
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return false; }
    let slot .= mux.slots[slot_idx];
    guard slot.stage != ControlConnStage.Free && slot.fd > 0 && mux.epfd >= 0 else { return true; }
    let want = if slot.stage == ControlConnStage.WriteResponse || slot.tls_tx_buf.len > 0 {
        if slot.stage == ControlConnStage.WriteResponse {
            core::PollInterest.Write
        } else {
            core::PollInterest.ReadWrite
        }
    } else {
        core::PollInterest.Read
    };
    if slot.registered && slot.interest == want { return true; }
    let flags = match want {
        Read => net::EPOLL_READ,
        Write => net::EPOLL_WRITE,
        ReadWrite => net::EPOLL_READ | net::EPOLL_WRITE,
        None => 0,
    };
    let ok = if !slot.registered {
        net::epoll_add(mux.epfd, slot.fd, flags, slot_idx as u64)
    } else {
        net::epoll_mod(mux.epfd, slot.fd, flags, slot_idx as u64)
    };
    if ok {
        slot.registered = true;
        slot.interest = want;
    }
    return ok;
}

fn find_control_slot_or_evict_pre_auth(mux: ControlMux&) -> i64 {
    for &s, i in mux.slots {
        if s.stage == ControlConnStage.Free { return i; }
    }
    if mux.slots.len < MAX_CONTROL_CONNS {
        let idx = mux.slots.len;
        mux.slots.push(ControlConnSlot { .. });
        mux.wire_bufs.push(ControlWireBuf { .. });
        return idx;
    }
    var victim:    i64 = -1;
    var oldest_ms: i64 = 0;
    for &s, i in mux.slots {
        let pre_auth = s.stage == ControlConnStage.TlsHandshake ||
            s.stage == ControlConnStage.ReadRequest;
        if pre_auth && (victim < 0 || s.accepted_ms < oldest_ms) {
            victim = i;
            oldest_ms = s.accepted_ms;
        }
    }
    if victim >= 0 {
        close_control_slot(mux, victim);
    }
    return victim;
}

fn admit_control_conn(
    mux:     ControlMux&,
    conn_fd: i64,
    use_tls: bool,
    tls_cfg: const tls::TlsBackendConfig&,
    now_ms:  i64,
) {
    guard conn_fd > 0 else { return; }
    let slot_idx = find_control_slot_or_evict_pre_auth(mux);
    guard slot_idx >= 0 && slot_idx < mux.slots.len && slot_idx < mux.wire_bufs.len else {
        net::tcp_close(conn_fd);
        return;
    }
    guard net::tcp_set_nonblocking(conn_fd, true) else {
        net::tcp_close(conn_fd);
        return;
    }
    let _ = net::tcp_set_nodelay(conn_fd, true);
    let _ = net::tcp_set_user_timeout(conn_fd, CONTROL_RECV_TIMEOUT_MS);

    if slot_idx < mux.wire_bufs.len {
        mux.wire_bufs[slot_idx].data.clear();
    }
    let slot .= mux.slots[slot_idx];
    if use_tls {
        let ep, st = tls::tls_endpoint_open(tls_cfg);
        guard st == tls::TlsBackendStatus.Ok else {
            net::tcp_close(conn_fd);
            return;
        }
        slot.has_tls = true;
        slot.tls_ep = ep;
        slot.stage = ControlConnStage.TlsHandshake;
    } else {
        slot.stage = ControlConnStage.ReadRequest;
    }
    slot.fd = conn_fd;
    slot.use_tls = use_tls;
    slot.accepted_ms = now_ms;
    slot.deadline_ms = goose_core::add_sat_i64(now_ms, CONTROL_AUTH_TIMEOUT_MS);
    slot.needs_step = true;
}

checkfree fn ctrl_tls_drain_to_buf(slot: ControlConnSlot&, scratch: u8[:]) -> bool {
    for _ in 32 {
        if slot.tls_tx_buf.len >= slot.tls_tx_buf.cap { break; }
        let avail = slot.tls_tx_buf.cap - slot.tls_tx_buf.len;
        let take = min(avail, scratch.len);
        guard take > 0 && take <= scratch.len else { break; }
        let n, st = tls::tls_endpoint_drain_wire(slot.tls_ep, scratch[..take]);
        guard st == tls::TlsBackendStatus.Ok else { return false; }
        if n <= 0 {
            slot.tls_tx_pend = false;
            break;
        }
        guard n <= scratch.len else { return false; }
        guard slot.tls_tx_buf.try_append(scratch[..n]) else { return false; }
    }
    return true;
}

fn ctrl_tls_flush_wire(slot: ControlConnSlot&, scratch: u8[:]) -> bool {
    if slot.tls_tx_pend {
        guard ctrl_tls_drain_to_buf(slot, scratch) else { return false; }
    }
    for _ in 16 {
        if slot.tls_tx_buf.len == 0 { break; }
        let wn = net::tcp_send(slot.fd, slot.tls_tx_buf[..]);
        if wn > 0 {
            slot.tls_tx_buf.compact_wire_buffer(wn);
            continue;
        }
        if wn == -2 { return true; }
        return false;
    }
    if slot.tls_tx_pend && slot.tls_tx_buf.len == 0 {
        return ctrl_tls_drain_to_buf(slot, scratch);
    }
    return true;
}

checkfree fn ctrl_tls_feed_staged(slot: ControlConnSlot&) -> bool {
    let pos = slot.tls_rx_pos;
    guard pos >= 0 && pos < slot.tls_rx_buf.len else {
        slot.tls_rx_buf.clear();
        slot.tls_rx_pos = 0;
        return true;
    }
    let fed, fst = tls::tls_endpoint_feed_wire(slot.tls_ep, slot.tls_rx_buf[pos..]);
    guard fst == tls::TlsBackendStatus.Ok || fst == tls::TlsBackendStatus.WantWrite else {
        return false;
    }
    if fed > 0 { slot.tls_rx_pos += fed; }
    if slot.tls_rx_pos >= slot.tls_rx_buf.len {
        slot.tls_rx_buf.clear();
        slot.tls_rx_pos = 0;
    }
    return true;
}

fn ctrl_tls_pull_and_feed(
    slot:     ControlConnSlot&,
    scratch:  u8[:],
    eof:      bool&,
    progress: bool&,
) -> bool {
    eof = false;
    progress = false;
    if slot.tls_rx_pos < slot.tls_rx_buf.len {
        let prev = slot.tls_rx_pos;
        guard ctrl_tls_feed_staged(slot) else { return false; }
        if slot.tls_rx_pos != prev || slot.tls_rx_buf.len == 0 { progress = true; }
        if slot.tls_rx_buf.len > 0 { return true; }
    }
    let nr = net::tcp_recv_nonblocking_slice(slot.fd, scratch[..]);
    if nr == -2 { return true; }
    if nr == 0 {
        eof = true;
        return true;
    }
    guard nr > 0 && nr <= scratch.len else { return false; }
    let fed, fst = tls::tls_endpoint_feed_wire(slot.tls_ep, scratch[..nr]);
    guard fst == tls::TlsBackendStatus.Ok || fst == tls::TlsBackendStatus.WantWrite else {
        return false;
    }
    if fed > 0 { progress = true; }
    if fed >= 0 && fed < nr {
        guard slot.tls_rx_buf.try_set(scratch[fed..nr]) else { return false; }
        slot.tls_rx_pos = 0;
    }
    return true;
}

fn step_control_tls_handshake(mux: ControlMux&, slot_idx: i64) -> bool {
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return false; }
    let slot .= mux.slots[slot_idx];
    for _ in 16 {
        let st = tls::tls_endpoint_step_handshake(slot.tls_ep);
        slot.tls_tx_pend = true;
        guard ctrl_tls_flush_wire(slot, mux.io_scratch[..]) else { return false; }
        if st == tls::TlsBackendStatus.Ok || tls::tls_endpoint_is_established(slot.tls_ep) {
            slot.stage = ControlConnStage.ReadRequest;
            return true;
        }
        if st == tls::TlsBackendStatus.WantWrite {
            if slot.tls_tx_buf.len > 0 { return true; }
            continue;
        }
        guard st == tls::TlsBackendStatus.WantRead else { return false; }
        var eof = false;
        var progress = false;
        guard ctrl_tls_pull_and_feed(slot, mux.io_scratch[..], eof, progress) && !eof else {
            return false;
        }
        if !progress { return true; }
    }
    return true;
}

fn ctrl_read_app_chunk(mux: ControlMux&, slot_idx: i64, dst: u8[:]) -> i32 {
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return -1; }
    let slot .= mux.slots[slot_idx];
    if !slot.use_tls {
        return net::tcp_recv_nonblocking_slice(slot.fd, dst);
    }
    for _ in 8 {
        let nr, st = tls::tls_endpoint_read_app(slot.tls_ep, dst);
        let _ = ctrl_tls_flush_wire(slot, mux.io_scratch[..]);
        if nr > 0 { return nr as i32; }
        if st == tls::TlsBackendStatus.Closed { return 0; }
        if st == tls::TlsBackendStatus.WantWrite {
            slot.tls_tx_pend = true;
            guard ctrl_tls_flush_wire(slot, mux.io_scratch[..]) else { return -1; }
            continue;
        }
        guard st == tls::TlsBackendStatus.WantRead else { return -1; }
        var eof = false;
        var progress = false;
        guard ctrl_tls_pull_and_feed(slot, mux.io_scratch[..], eof, progress) else { return -1; }
        if eof { return 0; }
        if !progress { return -2; }
    }
    return -2;
}

fn step_control_write_plain(mux: ControlMux&, slot_idx: i64) -> i32 {
    guard slot_idx >= 0 && slot_idx < mux.slots.len && slot_idx < mux.wire_bufs.len else {
        return -1;
    }
    let slot .= mux.slots[slot_idx];
    let wire_out .= mux.wire_bufs[slot_idx].data;
    for _ in 64 {
        let off = slot.wire_tx_off;
        if off < 0 || off >= wire_out.len { break; }
        let wn = net::tcp_send(slot.fd, wire_out[off..]);
        if wn > 0 {
            slot.wire_tx_off += wn;
            continue;
        }
        if wn == -2 { return 0; }
        return -1;
    }
    if slot.wire_tx_off < wire_out.len { return 0; }
    drain_and_shutdown_plain_tcp(slot.fd);
    return 1;
}

fn step_control_write_tls(mux: ControlMux&, slot_idx: i64) -> i32 {
    guard slot_idx >= 0 && slot_idx < mux.slots.len && slot_idx < mux.wire_bufs.len else {
        return -1;
    }
    let slot .= mux.slots[slot_idx];
    let wire_out .= mux.wire_bufs[slot_idx].data;
    for _ in 64 {
        let off = slot.wire_tx_off;
        if off < 0 || off >= wire_out.len { break; }
        let wn, st = tls::tls_endpoint_write_app(slot.tls_ep, wire_out[off..]);
        if wn > 0 {
            slot.wire_tx_off += wn;
            slot.tls_tx_pend = true;
        }
        guard ctrl_tls_flush_wire(slot, mux.io_scratch[..]) else { return -1; }
        if wn == 0 {
            guard st == tls::TlsBackendStatus.WantWrite else { return -1; }
            return 0;
        }
    }
    guard ctrl_tls_flush_wire(slot, mux.io_scratch[..]) else { return -1; }
    if slot.wire_tx_off < wire_out.len || slot.tls_tx_buf.len > 0 || slot.tls_tx_pend {
        return 0;
    }
    let _ = tls::tls_endpoint_shutdown(slot.tls_ep);
    slot.tls_tx_pend = true;
    let _ = ctrl_tls_flush_wire(slot, mux.io_scratch[..]);
    return 1;
}

fn step_control_write_response(mux: ControlMux&, slot_idx: i64) -> i32 {
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return -1; }
    if !mux.slots[slot_idx].use_tls {
        return step_control_write_plain(mux, slot_idx);
    }
    return step_control_write_tls(mux, slot_idx);
}

fn calc_control_poll_timeout_ms(mux: const ControlMux&, now_ms: i64) -> i32 {
    var min_ms: i64 = 100;
    for &s in mux.slots {
        guard s.stage != ControlConnStage.Free else { continue; }
        if s.needs_step { return 0; }
        if s.deadline_ms > 0 {
            if now_ms >= s.deadline_ms { return 0; }
            min_ms = min(min_ms, s.deadline_ms - now_ms);
        }
    }
    return min_ms as! i32;
}

fn accept_pending_control_conns(
    mux:         ControlMux&,
    listener_fd: i64,
    use_tls:     bool,
    tls_cfg:     const tls::TlsBackendConfig&,
    backoff_ms:  i64&,
    fatal_err:   bool&,
    now_ms:      i64,
) {
    fatal_err = false;
    for _ in MAX_CONTROL_CONNS {
        let conn = net::tcp_accept_nonblocking(listener_fd);
        if conn > 0 {
            backoff_ms = CONTROL_ACCEPT_MIN_BACKOFF;
            admit_control_conn(mux, conn, use_tls, tls_cfg, now_ms);
            continue;
        }
        if conn == 0 {
            backoff_ms = CONTROL_ACCEPT_MIN_BACKOFF;
            return;
        }
        if net::tcp_getsockname_port(listener_fd) == 0 {
            fatal_err = true;
            return;
        }
        sleep_ms(backoff_ms);
        backoff_ms = min(backoff_ms * 2, CONTROL_ACCEPT_MAX_BACKOFF);
        return;
    }
}

// Populates a fail-closed TLS 1.3 ALPN `http/1.1` server backend config from `cfg`.
//
// Example:
//   build_control_tls_config(cfg, tls_cfg) -> true
abortfree fn build_control_tls_config(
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
