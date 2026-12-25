// SPDX-License-Identifier: Apache-2.0

// Internal HTTP/1.x wire response serialization, non-blocking plain/TLS pumps, and poll helpers.
namespace dataplane_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.5.0";
import config.config;
import state.state;
import .types;
import .proxy_core_internal;
import .runtime_types;
import .runtime_internal;
import .tunnel_buf_internal;
import .exchange_internal;

namespace core = wing_core;
namespace http = wing_http;
namespace net = wing_net;
namespace proxy = wing_proxy;
namespace rfc = wing_rfc;
namespace server = wing_server;
namespace tls = wing_tls;

fn resolve_slot_altsvc_val(
    snap: const state::RuntimeSnapshot&,
    slot: const dataplane::ConnSlot&,
    out:  u8[..64]&,
) {
    out.clear();
    let li = slot.listener_idx as i64;
    guard li >= 0 && li < snap.listeners.len else { return; }
    format_listener_altsvc_value(snap, snap.listeners[li], slot.listener_idx, out);
}

fn queue_slot_local_error(
    w:           dataplane::WorkerRuntime&,
    snap:        const state::RuntimeSnapshot&,
    dec:         dataplane::CoreDecision&,
    slot:        dataplane::ConnSlot&,
    status_code: i32,
    message:     const u8[:],
) -> bool {
    guard ensure_conn_h1_buf(w, slot) else { return false; }
    let bi = slot.h1_buf_idx as i64;
    guard bi >= 0 && bi < w.h1_bufs.len else { return false; }
    let buf .= w.h1_bufs[bi];
    var altsvc: u8[..64] = [];
    resolve_slot_altsvc_val(snap, slot, altsvc);
    let via_name = resolve_via_name(snap);
    dataplane::reset_core_decision(dec);
    let is_maint = status_code == rfc::STATUS_SERVICE_UNAVAILABLE ||
        status_code == rfc::STATUS_BAD_GATEWAY ||
        status_code == rfc::STATUS_GATEWAY_TIMEOUT;
    if is_maint && snap.maintenance_html.len > 0 {
        let empty_spill = SpillSliceView { .. };
        emit_gateway_error_decision(
            snap, buf.req_head, empty_spill, dec, status_code, message, false, via_name, altsvc[..],
        );
    } else {
        emit_error_decision(dec, status_code, message, false, via_name, 0, altsvc[..]);
    }
    let ok = buf.client_tx.try_append(dec.response_wire[..]);
    if ok {
        slot.bytes_sent = core::add_sat_u64(slot.bytes_sent, dec.response_wire.len as u64);
    }
    return ok;
}

// Encodes listener ALPN token array into TLS length-prefixed ALPN wire bytes.
//
// Example:
//   enable_h2 = true, alpn_protocols = ["http/1.1"] -> out = "\x02h2\x08http/1.1", returns true
fn encode_listener_alpn_wire(lcfg: const config::ListenerConfig&, out: u8[..64]&) -> bool {
    out.clear();
    if lcfg.enable_h2 {
        guard out.try_push(2) && out.try_append("h2") else {
            out.clear();
            return false;
        }
    }
    for &alpn_buf in lcfg.alpn_protocols {
        let tok = alpn_buf[..];
        if tok == "h2" { continue; }
        guard tok.len > 0 && tok.len <= 255 && out.try_push(tok.len as u8) &&
            out.try_append(tok) else {
            out.clear();
            return false;
        }
    }
    if out.len == 0 || (lcfg.enable_h2 && out.len == 3) {
        return out.try_append("\x08http/1.1");
    }
    return true;
}

fn append_until_eof_header_line<B>(
    hn:  const u8[:],
    hv:  const u8[:],
    out: B&,
) -> bool {
    if hn.eq_ascii_fold("connection") ||
        hn.eq_ascii_fold("transfer-encoding") ||
        hn.eq_ascii_fold("content-length") {
        return true;
    }
    return out.try_append(hn) && out.try_append(": ") &&
        out.try_append(hv) && out.try_append("\r\n");
}

inline fn append_until_eof_preamble<B>(
    up_res:  const proxy::UpstreamHeadResult&,
    eff_via: const u8[:],
    out:     B&,
) -> bool {
    guard out.try_append("HTTP/1.1 ") else { return false; };
    guard core::sub_sat_i64(out.cap, out.len) >= 24 else { return false; };
    (up_res.status_code as u64).format_u64_dec(out);
    guard out.try_push(' ') else { return false; };
    guard out.try_append(rfc::status_phrase(up_res.status_code)) else { return false; };
    guard out.try_append("\r\nConnection: close\r\n") else { return false; };
    if !http::has_header(up_res.headers, "server") {
        guard out.try_append("Server: ") &&
            out.try_append(eff_via) &&
            out.try_append("\r\n") else {
            return false;
        }
    }
    return out.try_append("Via: 1.1 ") && out.try_append(eff_via) && out.try_append("\r\n");
}

fn serialize_until_eof_head<B>(
    up_res:     const proxy::UpstreamHeadResult&,
    via_name:   const u8[:],
    altsvc_val: const u8[:],
    out:        B&,
) -> bool {
    let eff_via: const u8[:] = if via_name.len > 0 { via_name } else { "goose-edge" };
    guard append_until_eof_preamble(up_res, eff_via, out) else { return false; };
    for &ent in up_res.headers.entries {
        let hn = http::entry_name(up_res.headers, ent);
        let hv = http::entry_value(up_res.headers, ent);
        guard append_until_eof_header_line(hn, hv, out) else { return false; };
    }
    if altsvc_val.len > 0 && !http::has_header(up_res.headers, "alt-svc") {
        guard out.try_append("Alt-Svc: ") &&
            out.try_append(altsvc_val) &&
            out.try_append("\r\n") else {
            return false;
        }
    }
    return out.try_append("\r\n");
}

inline fn append_h1_status_line_fast<B>(status_code: i32, out: B&) -> bool {
    let sl = rfc::status_line_h1(status_code);
    if sl.len > 0 {
        return out.try_append(sl);
    }
    guard out.try_append("HTTP/1.1 ") else { return false; }
    guard core::sub_sat_i64(out.cap, out.len) >= 16 else { return false; }
    (status_code as u64).format_u64_dec(out);
    return out.try_push(' ') && out.try_append(rfc::status_phrase(status_code)) &&
        out.try_append("\r\n");
}

struct FramedHeadPresence {
    has_server: bool = false,
    has_date:   bool = false,
    has_cl:     bool = false,
    has_conn:   bool = false,
    has_altsvc: bool = false,
}

// Checks whether upstream response headers already define standard proxy headers.
//
// Example:
//   hdrs = { "Server": "app", "Content-Length": "12" }
//   returns: FramedHeadPresence { has_server: true, has_cl: true, .. }
inline fn scan_framed_head_presence(hdrs: const http::HeaderMap&) -> FramedHeadPresence {
    var p = FramedHeadPresence { .. };
    for &ent in hdrs.entries {
        let hn = http::entry_name(hdrs, ent);
        if hn.len == 4 && hn.eq_ascii_fold("date") { p.has_date = true; }
        else if hn.len == 6 && hn.eq_ascii_fold("server") { p.has_server = true; }
        else if hn.len == 7 && hn.eq_ascii_fold("alt-svc") { p.has_altsvc = true; }
        else if hn.len == 10 && hn.eq_ascii_fold("connection") { p.has_conn = true; }
        else if hn.len == 14 && hn.eq_ascii_fold("content-length") { p.has_cl = true; }
    }
    return p;
}

fn serialize_framed_proxy_head<B>(
    up_res:      const proxy::UpstreamHeadResult&,
    req_head:    const dataplane::ProxyRequestHead&,
    eff_via:     const u8[:],
    conn_policy: dataplane::ClientConnPolicy,
    is_empty:    bool,
    altsvc_val:  const u8[:],
    out:         B&,
) -> bool {
    let is_head = req_head.method[..].eq_ascii_fold("HEAD");
    let emit_chunked = up_res.is_chunked && !is_head && !is_empty;
    let hdrs .= up_res.headers;
    let pres = scan_framed_head_presence(hdrs);

    guard append_h1_status_line_fast(up_res.status_code, out) else { return false; }
    if !pres.has_server {
        guard out.try_append("Server: ") && out.try_append(eff_via) && out.try_append("\r\n") else {
            return false;
        }
    }
    if !pres.has_date {
        guard out.try_append(server::get_cached_http_date_header(0)) else { return false; }
    }
    if !is_empty && !is_head && !emit_chunked && !pres.has_cl {
        let eff_len = if up_res.content_length >= 0 { up_res.content_length } else { 0 };
        guard out.try_append("Content-Length: ") &&
            core::sub_sat_i64(out.cap, out.len) >= 24 else {
            return false;
        }
        (eff_len as u64).format_u64_dec(out);
        guard out.try_append("\r\n") else { return false; }
    }
    for &ent in hdrs.entries {
        let hn = http::entry_name(hdrs, ent);
        let hv = http::entry_value(hdrs, ent);
        guard out.try_append(hn) && out.try_append(": ") &&
            out.try_append(hv) && out.try_append("\r\n") else {
            return false;
        }
    }
    if emit_chunked {
        guard out.try_append("Transfer-Encoding: chunked\r\n") else { return false; }
    }
    if up_res.is_upgrade_101 {
        return if pres.has_conn { out.try_append("\r\n") } else { out.try_append(rfc::HTTP1_CONN_KEEP_ALIVE) };
    }
    guard out.try_append("Via: 1.1 ") && out.try_append(eff_via) && out.try_append("\r\n") else {
        return false;
    }
    if altsvc_val.len > 0 && !pres.has_altsvc {
        guard out.try_append("Alt-Svc: ") && out.try_append(altsvc_val) && out.try_append("\r\n") else {
            return false;
        }
    }
    if conn_policy == dataplane::ClientConnPolicy.Close {
        return out.try_append("Connection: close\r\n\r\n");
    }
    return if !pres.has_conn { out.try_append(rfc::HTTP1_CONN_KEEP_ALIVE) } else { out.try_append("\r\n") };
}

// Serializes an HTTP/1.1 response head from parsed upstream headers for the client.
// Handles 101 Switching Protocols, Transfer-Encoding: chunked, Content-Length / HEAD,
// and close-delimited UntilEof bodies without injecting bogus Content-Length: 0.
//
// Example:
//   up_res (200 OK, is_chunked = true) -> writes HTTP/1.1 head ending with \r\n\r\n
fn serialize_proxy_response_head<B>(
    up_res:     const proxy::UpstreamHeadResult&,
    req_head:   const dataplane::ProxyRequestHead&,
    via_name:   const u8[:],
    client_ka:  bool,
    out:        B&,
    altsvc_val: const u8[:] = "",
) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    let eff_via: const u8[:] = if via_name.len > 0 { via_name } else { "goose-edge" };
    let is_empty = up_res.is_upgrade_101 || rfc::is_empty_body_status(up_res.status_code);
    let eff_altsvc: const u8[:] = if up_res.is_upgrade_101 ||
        proxy::is_interim_1xx_status(up_res.status_code) {
        ""
    } else {
        altsvc_val
    };
    if !up_res.is_chunked && up_res.content_length < 0 && !is_empty {
        guard serialize_until_eof_head(up_res, eff_via, eff_altsvc, out) else { return false; };
        committed = true;
        return true;
    }
    let conn_policy = if client_ka {
        dataplane::ClientConnPolicy.KeepAlive
    } else {
        dataplane::ClientConnPolicy.Close
    };
    guard serialize_framed_proxy_head(
        up_res, req_head, eff_via, conn_policy, is_empty, eff_altsvc, out,
    ) else {
        return false;
    }
    committed = true;
    return true;
}

fn pump_raw_tx_slice<B>(fd: i64, buf: B&) -> dataplane::IoSideStep {
    if buf.len == 0 {
        return dataplane::IoSideStep.WouldBlock;
    }
    let n = net::tcp_send(fd, buf[..]);
    if n > 0 {
        buf.compact_wire_buffer(n);
        return dataplane::IoSideStep.Progress;
    }
    return if n == -2 {
        dataplane::IoSideStep.WouldBlock
    } else {
        dataplane::IoSideStep.ClosedOrError
    };
}

fn flush_raw_wire_buf<B>(fd: i64, wire_buf: B&) -> bool {
    for _ in 4 {
        if wire_buf.len == 0 {
            return true;
        }
        let r = pump_raw_tx_slice(fd, wire_buf);
        if r == dataplane::IoSideStep.ClosedOrError { return false; }
        if r == dataplane::IoSideStep.WouldBlock { return true; }
    }
    return true;
}

fn drain_tls_to_wire_buf<W>(
    ep:           tls::TlsEndpoint&,
    wire_buf:     W&,
    scratch:      u8[:],
    wire_pending: bool&,
) -> bool {
    for _ in 4 {
        let space = wire_buf.cap - wire_buf.len;
        if space <= 0 {
            wire_pending = true;
            return true;
        }
        let want = min(space, scratch.len);
        guard want > 0 && want <= scratch.len else {
            wire_pending = true;
            return true;
        }
        let dn, st = tls::tls_endpoint_drain_wire(ep, scratch[..want]);
        if dn > 0 {
            guard dn <= scratch.len && wire_buf.try_append(scratch[..dn]) else { return false; };
        }
        if st == tls::TlsBackendStatus.WantRead || dn == 0 {
            wire_pending = false;
            return true;
        }
        if st != tls::TlsBackendStatus.Ok && st != tls::TlsBackendStatus.WantWrite {
            return false;
        }
    }
    wire_pending = true;
    return true;
}

fn is_tls_rx_recoverable(st: tls::TlsBackendStatus) -> bool {
    return st == tls::TlsBackendStatus.Ok ||
        st == tls::TlsBackendStatus.WantRead ||
        st == tls::TlsBackendStatus.WantWrite;
}

fn flush_plain_side_tx<B>(fd: i64, buf: B&) -> bool {
    for _ in 4 {
        if buf.len == 0 {
            return true;
        }
        let r = pump_raw_tx_slice(fd, buf);
        if r == dataplane::IoSideStep.ClosedOrError { return false; }
        if r == dataplane::IoSideStep.WouldBlock { return true; }
    }
    return true;
}

fn coalesce_tls_app_tx<B, W>(
    ep:           tls::TlsEndpoint&,
    app_tx:       B&,
    tls_tx:       W&,
    wire_pending: bool&,
    scratch:      u8[:],
) -> bool {
    guard app_tx.len > 0 && tls::tls_endpoint_is_established(ep) else { return true; }
    for _ in 4 {
        guard app_tx.len > 0 && (tls_tx.cap - tls_tx.len) >= 17000 else { break; }
        let wn, wst = tls::tls_endpoint_write_app(ep, app_tx[..]);
        if wn > 0 {
            app_tx.compact_wire_buffer(wn);
            wire_pending = true;
        }
        guard is_tls_rx_recoverable(wst) else { return false; }
        if wire_pending {
            guard drain_tls_to_wire_buf(ep, tls_tx, scratch, wire_pending) else { return false; }
        }
        if wn == 0 { break; }
    }
    return true;
}

fn flush_tls_side_tx<B, W>(
    fd:           i64,
    ep:           tls::TlsEndpoint&,
    app_tx:       B&,
    tls_tx:       W&,
    wire_pending: bool&,
    scratch:      u8[:],
) -> bool {
    if app_tx.len == 0 && tls_tx.len == 0 && !wire_pending {
        return true;
    }
    for _ in 4 {
        guard coalesce_tls_app_tx(ep, app_tx, tls_tx, wire_pending, scratch) else {
            return false;
        }
        if wire_pending {
            guard drain_tls_to_wire_buf(ep, tls_tx, scratch, wire_pending) else { return false; };
        }
        guard flush_raw_wire_buf(fd, tls_tx) else { return false; };
        if tls_tx.len > 0 {
            return true;
        }
        if app_tx.len == 0 && !wire_pending {
            return true;
        }
    }
    return true;
}

fn flush_upstream_tls_handshake_tx(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) -> bool {
    guard slot.upstream_fd >= 0 && slot.has_upstream_tls else { return true; };
    let ti = ensure_and_get_upstream_tls_idx(w, slot);
    guard ti >= 0 && ti < w.tls_bufs.len else { return false; };
    let tbuf .= w.tls_bufs[ti];
    if slot.upstream_tls_wire_pending {
        guard drain_tls_to_wire_buf(
            slot.upstream_tls, tbuf.tx, w.io_scratch[..], slot.upstream_tls_wire_pending,
        ) else {
            return false;
        };
    }
    return flush_raw_wire_buf(slot.upstream_fd, tbuf.tx);
}

fn flush_client_tls_tx_buf<B>(
    w:      dataplane::WorkerRuntime&,
    slot:   dataplane::ConnSlot&,
    app_tx: B&,
) -> bool {
    let has_app = app_tx.len > 0;
    if !has_app && slot.client_tls_buf_idx < 0 && !slot.client_tls_wire_pending {
        return true;
    }
    guard ensure_conn_client_tls_buf(w, slot) else { return false; }
    let ti = slot.client_tls_buf_idx as i64;
    guard ti >= 0 && ti < w.tls_bufs.len else { return false; }
    let ttx .= w.tls_bufs[ti].tx;
    return flush_tls_side_tx(
        slot.client_fd, slot.client_tls, app_tx,
        ttx, slot.client_tls_wire_pending, w.io_scratch[..],
    );
}

fn flush_client_tls_tx(
    w:    dataplane::WorkerRuntime&,
    slot: dataplane::ConnSlot&,
    bi:   i64,
) -> bool {
    let tbi = slot.tunnel_buf_idx as i64;
    if tbi >= 0 && tbi < w.tunnel_bufs.len {
        return flush_client_tls_tx_buf(w, slot, w.tunnel_bufs[tbi].client_tx);
    }
    let has_app = bi >= 0 && bi < w.h1_bufs.len && w.h1_bufs[bi].client_tx.len > 0;
    if !has_app && slot.client_tls_buf_idx < 0 && !slot.client_tls_wire_pending {
        return true;
    }
    guard ensure_conn_client_tls_buf(w, slot) else { return false; }
    let ti = slot.client_tls_buf_idx as i64;
    guard ti >= 0 && ti < w.tls_bufs.len else { return false; }
    let ttx .= w.tls_bufs[ti].tx;
    if bi >= 0 && bi < w.h1_bufs.len {
        return flush_tls_side_tx(
            slot.client_fd, slot.client_tls, w.h1_bufs[bi].client_tx,
            ttx, slot.client_tls_wire_pending, w.io_scratch[..],
        );
    }
    if slot.client_tls_wire_pending {
        guard drain_tls_to_wire_buf(
            slot.client_tls, ttx, w.io_scratch[..], slot.client_tls_wire_pending,
        ) else { return false; }
    }
    return flush_raw_wire_buf(slot.client_fd, ttx);
}

fn flush_client_tx(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) -> bool {
    let bi = slot.h1_buf_idx as i64;
    if slot.has_client_tls {
        return flush_client_tls_tx(w, slot, bi);
    }
    let tbi = slot.tunnel_buf_idx as i64;
    if tbi >= 0 && tbi < w.tunnel_bufs.len {
        return flush_plain_side_tx(slot.client_fd, w.tunnel_bufs[tbi].client_tx);
    }
    guard bi >= 0 && bi < w.h1_bufs.len else { return true; }
    return flush_plain_side_tx(slot.client_fd, w.h1_bufs[bi].client_tx);
}

fn flush_upstream_tls_tx<B>(
    w:      dataplane::WorkerRuntime&,
    slot:   dataplane::ConnSlot&,
    app_tx: B&,
) -> bool {
    if app_tx.len == 0 && slot.upstream_tls_buf_idx < 0 && !slot.upstream_tls_wire_pending {
        return true;
    }
    let ti = ensure_and_get_upstream_tls_idx(w, slot);
    guard ti >= 0 && ti < w.tls_bufs.len else { return false; }
    return flush_tls_side_tx(
        slot.upstream_fd, slot.upstream_tls, app_tx,
        w.tls_bufs[ti].tx, slot.upstream_tls_wire_pending, w.io_scratch[..],
    );
}

fn flush_upstream_tx_buf<B>(
    w:      dataplane::WorkerRuntime&,
    slot:   dataplane::ConnSlot&,
    app_tx: B&,
) -> bool {
    let prev_len = app_tx.len;
    let ok = if slot.has_upstream_tls {
        flush_upstream_tls_tx(w, slot, app_tx)
    } else {
        flush_plain_side_tx(slot.upstream_fd, app_tx)
    };
    if app_tx.len < prev_len { slot.upstream_wrote_any = true; }
    return ok;
}

fn flush_upstream_tx(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) -> bool {
    guard slot.upstream_fd >= 0 else { return true; };
    let tbi = slot.tunnel_buf_idx as i64;
    if tbi >= 0 && tbi < w.tunnel_bufs.len {
        return flush_upstream_tx_buf(w, slot, w.tunnel_bufs[tbi].upstream_tx);
    }
    let bi = slot.h1_buf_idx as i64;
    guard bi >= 0 && bi < w.h1_bufs.len else { return true; }
    return flush_upstream_tx_buf(w, slot, w.h1_bufs[bi].upstream_tx);
}

fn pump_plain_side_rx<B>(
    fd:       i64,
    app_rx:   B&,
    eof_flag: bool&,
    scratch:  u8[:],
) -> bool {
    let space = app_rx.cap - app_rx.len;
    if space <= 0 || eof_flag {
        return true;
    }
    let want = min(min(space, dataplane::CONN_WIRE_IO_CHUNK), scratch.len);
    guard want > 0 && want <= scratch.len else { return true; }
    let n = net::tcp_recv_nonblocking_slice(fd, scratch[..want]);
    if n > 0 {
        guard n <= scratch.len else { return false; }
        return app_rx.try_append(scratch[..n]);
    }
    if n == 0 {
        eof_flag = true;
        return true;
    }
    return n == -2;
}

fn read_tls_app_into_rx<B>(
    ep:       tls::TlsEndpoint&,
    app_rx:   B&,
    eof_flag: bool&,
    more_in:  bool&,
    scratch:  u8[:],
) -> bool {
    more_in = false;
    for _ in 8 {
        let plain_space = app_rx.cap - app_rx.len;
        if plain_space <= 0 {
            more_in = true;
            return true;
        }
        let want = min(min(plain_space, dataplane::CONN_WIRE_IO_CHUNK), scratch.len);
        guard want > 0 && want <= scratch.len else {
            more_in = true;
            return true;
        }
        let rn, rst = tls::tls_endpoint_read_app(ep, scratch[..want]);
        if rn > 0 {
            guard rn <= scratch.len && app_rx.try_append(scratch[..rn]) else { return false; };
            if app_rx.len >= app_rx.cap {
                more_in = true;
                return true;
            }
            continue;
        }
        if rst == tls::TlsBackendStatus.Closed {
            eof_flag = true;
            return true;
        }
        return rst == tls::TlsBackendStatus.Ok || rst == tls::TlsBackendStatus.WantRead;
    }
    more_in = true;
    return true;
}

fn pump_tls_feed_loop<R>(
    fd:           i64,
    ep:           tls::TlsEndpoint&,
    tls_rx:       R&,
    eof_flag:     bool&,
    out_stalled:  bool&,
    wire_pending: bool&,
    scratch:      u8[:],
) -> bool {
    out_stalled = false;
    for _ in 4 {
        let before_rx = tls_rx.len;
        if tls_rx.len < tls_rx.cap && !eof_flag {
            guard pump_plain_side_rx(fd, tls_rx, eof_flag, scratch) else { return false; };
        }
        guard tls_rx.len > 0 else { return true; };
        let got_new = tls_rx.len - before_rx;
        let fed, fst = tls::tls_endpoint_feed_wire(ep, tls_rx[..]);
        if fed > 0 {
            tls_rx.compact_wire_buffer(fed);
            wire_pending = true;
        }
        guard is_tls_rx_recoverable(fst) else { return false; };
        if fed == 0 {
            out_stalled = true;
            return true;
        }
        if tls_rx.len == 0 && got_new < dataplane::CONN_WIRE_IO_CHUNK {
            return true;
        }
    }
    return true;
}

fn pump_tls_established_rx<B, R, W>(
    fd:           i64,
    ep:           tls::TlsEndpoint&,
    app_rx:       B&,
    tls_rx:       R&,
    tls_tx:       W&,
    eof_flag:     bool&,
    feed_stalled: bool&,
    more_in:      bool&,
    wire_pending: bool&,
    scratch:      u8[:],
) -> bool {
    var drained = false;
    for pass in 4 {
        if pass > 0 {
            guard pump_tls_feed_loop(
                fd, ep, tls_rx, eof_flag, feed_stalled, wire_pending, scratch,
            ) else {
                return false;
            };
            if wire_pending {
                guard drain_tls_to_wire_buf(ep, tls_tx, scratch, wire_pending) else { return false; };
            }
        }
        let app_before = app_rx.len;
        guard read_tls_app_into_rx(ep, app_rx, eof_flag, more_in, scratch) else { return false; };
        drained = app_rx.len > app_before;
        if more_in || tls_rx.len == 0 || !drained || app_rx.len >= app_rx.cap {
            break;
        }
        if !feed_stalled {
            more_in = true;
            return true;
        }
    }
    if !more_in && tls_rx.len > 0 && (!feed_stalled || drained) {
        more_in = true;
    }
    return true;
}

fn pump_tls_side_rx<B, R, W>(
    fd:           i64,
    ep:           tls::TlsEndpoint&,
    app_rx:       B&,
    tls_rx:       R&,
    tls_tx:       W&,
    eof_flag:     bool&,
    more_in:      bool&,
    wire_pending: bool&,
    scratch:      u8[:],
) -> bool {
    var feed_stalled = false;
    guard pump_tls_feed_loop(fd, ep, tls_rx, eof_flag, feed_stalled, wire_pending, scratch) else {
        return false;
    };
    if wire_pending {
        guard drain_tls_to_wire_buf(ep, tls_tx, scratch, wire_pending) else { return false; };
    }
    if !tls::tls_endpoint_is_established(ep) {
        more_in = tls_rx.len > 0 && !feed_stalled;
        return true;
    }
    return pump_tls_established_rx(
        fd, ep, app_rx, tls_rx, tls_tx, eof_flag, feed_stalled, more_in, wire_pending, scratch,
    );
}

fn drain_tls_spill_from_head_64k(
    w:           dataplane::WorkerRuntime&,
    slot:        dataplane::ConnSlot&,
    out_stalled: bool&,
) -> bool {
    let ti = slot.client_tls_buf_idx as i64;
    guard ti >= 0 && ti < w.tls_bufs.len else { return false; }
    for _ in 4 {
        guard slot.head_64k_buf_idx >= 0 else { return true; }
        guard ti < w.tls_bufs.len else { return false; }
        drain_head_64k_spill_into_buf(w, slot, w.tls_bufs[ti].rx);
        guard slot.head_64k_buf_idx >= 0 else { return true; }
        guard ti < w.tls_bufs.len else { return false; }
        let rx .= w.tls_bufs[ti].rx;
        if rx.len == 0 {
            out_stalled = true;
            return true;
        }
        let fed, fst = tls::tls_endpoint_feed_wire(slot.client_tls, rx[..]);
        if fed > 0 {
            rx.compact_wire_buffer(fed);
            slot.client_tls_wire_pending = true;
        }
        guard is_tls_rx_recoverable(fst) else { return false; }
        if fed == 0 {
            out_stalled = true;
            return true;
        }
    }
    return true;
}

fn pump_client_tls_handshake_rx(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) -> bool {
    guard slot.has_client_tls else { return true; }
    guard ensure_conn_client_tls_buf(w, slot) else { return false; }
    var feed_stalled = false;
    if slot.head_64k_buf_idx >= 0 {
        guard drain_tls_spill_from_head_64k(w, slot, feed_stalled) else { return false; };
    }
    let ti = slot.client_tls_buf_idx as i64;
    guard ti >= 0 && ti < w.tls_bufs.len else { return false; }
    let tbuf .= w.tls_bufs[ti];
    // Defense(spill-order): Only read from the client socket once head_64k_buf is empty.
    if slot.head_64k_buf_idx < 0 {
        guard pump_tls_feed_loop(
            slot.client_fd, slot.client_tls, tbuf.rx,
            slot.client_eof, feed_stalled, slot.client_tls_wire_pending, w.io_scratch[..],
        ) else {
            return false;
        }
    }
    if slot.client_tls_wire_pending {
        guard drain_tls_to_wire_buf(
            slot.client_tls, tbuf.tx, w.io_scratch[..], slot.client_tls_wire_pending,
        ) else {
            return false;
        }
    }
    slot.client_tls_more_in = (tbuf.rx.len > 0 || slot.head_64k_buf_idx >= 0) && !feed_stalled;
    return true;
}

fn pump_client_into_buf<B>(
    w:      dataplane::WorkerRuntime&,
    slot:   dataplane::ConnSlot&,
    app_rx: B&,
) -> bool {
    if !slot.has_client_tls {
        return pump_plain_side_rx(slot.client_fd, app_rx, slot.client_eof, w.io_scratch[..]);
    }
    guard ensure_conn_client_tls_buf(w, slot) else { return false; }
    let ti = slot.client_tls_buf_idx as i64;
    guard ti >= 0 && ti < w.tls_bufs.len else { return false; }
    return pump_tls_side_rx(
        slot.client_fd, slot.client_tls, app_rx,
        w.tls_bufs[ti].rx, w.tls_bufs[ti].tx, slot.client_eof,
        slot.client_tls_more_in, slot.client_tls_wire_pending, w.io_scratch[..],
    );
}

fn pump_client_head_or_rx(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) -> bool {
    let bi = slot.h1_buf_idx as i64;
    if bi >= 0 && bi < w.h1_bufs.len {
        return pump_client_into_buf(w, slot, w.h1_bufs[bi].client_rx);
    }
    let b64 = slot.head_64k_buf_idx as i64;
    if b64 >= 0 && b64 < w.head_64k_bufs.len {
        return pump_client_into_buf(w, slot, w.head_64k_bufs[b64].data);
    }
    guard ensure_conn_head_4k_buf(w, slot) else { return false; }
    let b4 = slot.head_4k_buf_idx as i64;
    guard b4 >= 0 && b4 < w.head_4k_bufs.len else { return false; }
    return pump_client_into_buf(w, slot, w.head_4k_bufs[b4].data);
}

fn pump_client_rx_into<B>(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&, app_rx: B&) -> bool {
    if slot.head_64k_buf_idx >= 0 {
        drain_head_64k_spill_into_buf(w, slot, app_rx);
        if slot.head_64k_buf_idx >= 0 {
            return true;
        }
    }
    return pump_client_into_buf(w, slot, app_rx);
}

fn pump_client_rx(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) -> bool {
    if slot.is_tcp_stream {
        guard ensure_conn_tunnel_buf(w, slot) else { return false; }
        let tbi = slot.tunnel_buf_idx as i64;
        guard tbi >= 0 && tbi < w.tunnel_bufs.len else { return false; }
        return pump_client_rx_into(w, slot, w.tunnel_bufs[tbi].client_rx);
    }
    guard ensure_conn_h1_buf(w, slot) else { return false; }
    let bi = slot.h1_buf_idx as i64;
    guard bi >= 0 && bi < w.h1_bufs.len else { return false; }
    if slot.head_64k_buf_idx >= 0 {
        drain_head_64k_spill_into_buf(w, slot, w.h1_bufs[bi].client_rx);
        if slot.head_64k_buf_idx >= 0 {
            return true;
        }
    }
    guard bi >= 0 && bi < w.h1_bufs.len else { return false; }
    return pump_client_into_buf(w, slot, w.h1_bufs[bi].client_rx);
}

fn pump_upstream_rx_into<B>(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&, app_rx: B&) -> bool {
    if !slot.has_upstream_tls {
        return pump_plain_side_rx(slot.upstream_fd, app_rx, slot.upstream_eof, w.io_scratch[..]);
    }
    let ti = ensure_and_get_upstream_tls_idx(w, slot);
    guard ti >= 0 && ti < w.tls_bufs.len else { return false; }
    return pump_tls_side_rx(
        slot.upstream_fd, slot.upstream_tls, app_rx,
        w.tls_bufs[ti].rx, w.tls_bufs[ti].tx, slot.upstream_eof,
        slot.upstream_tls_more_in, slot.upstream_tls_wire_pending, w.io_scratch[..],
    );
}

fn pump_upstream_rx(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) -> bool {
    guard slot.upstream_fd >= 0 else { return true; };
    if slot.is_tcp_stream {
        guard ensure_conn_tunnel_buf(w, slot) else { return false; }
        let tbi = slot.tunnel_buf_idx as i64;
        guard tbi >= 0 && tbi < w.tunnel_bufs.len else { return false; }
        return pump_upstream_rx_into(w, slot, w.tunnel_bufs[tbi].upstream_rx);
    }
    guard ensure_conn_h1_buf(w, slot) else { return false; }
    let bi = slot.h1_buf_idx as i64;
    guard bi >= 0 && bi < w.h1_bufs.len else { return false; }
    return pump_upstream_rx_into(w, slot, w.h1_bufs[bi].upstream_rx);
}

fn reset_worker_tls_cfg_scratch(cfg: tls::TlsBackendConfig&) {
    cfg.kind = tls::TlsBackendKind.PureGoose;
    cfg.min_version = tls::TlsMinVersion.Tls13;
    cfg.is_server = false;
    cfg.defer_sni_credentials = false;
    cfg.server_name.clear();
    cfg.alpn_wire.clear();
    cfg.require_alpn_match = false;
    cfg.allow_missing_alpn = false;
    cfg.insecure_skip_verify = false;
    cfg.use_system_roots = false;
    cfg.cert_pem_file.clear();
    cfg.key_pem_file.clear();
    cfg.ca_file.clear();
    cfg.require_client_cert = false;
    cfg.enable_pq_hybrid = false;
    cfg.enable_session_tickets = false;
    cfg.trust_store = tls::TrustStoreHandle { .. };
    cfg.crl = tls::CrlHandle { .. };
}

fn release_worker_tls_ctxs(w: dataplane::WorkerRuntime&) {
    for &ctx in w.server_tls_ctxs {
        if !ctx.closed && ctx.native_id > 0 {
            tls::tls_server_ctx_close(ctx);
        }
    }
    w.server_tls_ctxs.clear();
    w.server_tls_ctxs_sig = 0;
    w.server_tls_ctxs_sig_valid = false;
    if w.has_client_tls_ctx {
        tls::tls_client_ctx_close(w.client_tls_ctx);
        w.client_tls_ctx = tls::TlsClientCtx { .. };
        w.has_client_tls_ctx = false;
    }
}

fn load_listener_sni_and_acme_certs(
    ctx:          const tls::TlsServerCtx&,
    snap:         const state::RuntimeSnapshot&,
    listener_idx: i32,
    has_default:  bool&,
    acme_enabled: bool,
) -> bool {
    var loaded_any = has_default;
    for &meta in snap.sni_certs {
        if meta.is_default || meta.domain.len == 0 { continue; }
        if meta.listener_idx >= 0 && meta.listener_idx != listener_idx { continue; }
        let creds, ok = state::extract_sni_arena_creds(
            snap.sni_cert_arena[..], snap.sni_key_arena[..], meta,
        );
        if !ok { continue; }
        let st = tls::tls_server_ctx_add_sni_cert_pem(ctx, meta.domain[..], creds.cert_pem, creds.key_pem);
        if st == tls::TlsBackendStatus.Ok {
            loaded_any = true;
            if !has_default &&
                tls::tls_server_ctx_set_default_cert_pem(ctx, creds.cert_pem, creds.key_pem) ==
                tls::TlsBackendStatus.Ok {
                has_default = true;
            }
        }
    }
    guard acme_enabled else { return loaded_any; }
    for &ameta in snap.acme_alpn_certs {
        let acreds, ok_a = state::extract_alpn_arena_creds(
            snap.sni_cert_arena[..], snap.sni_key_arena[..], ameta,
        );
        if !ok_a { continue; }
        if tls::tls_server_ctx_set_acme_cert_pem(ctx, ameta.domain[..], acreds.cert_pem, acreds.key_pem) ==
            tls::TlsBackendStatus.Ok {
            loaded_any = true;
        }
    }
    return loaded_any;
}

fn build_listener_openssl_server_ctx(
    snap:         const state::RuntimeSnapshot&,
    listener_idx: i32,
) -> tls::TlsServerCtx, bool {
    let li = listener_idx as i64;
    guard li >= 0 && li < snap.listeners.len else {
        return tls::TlsServerCtx { closed: true, .. }, false;
    }
    let lcfg .= snap.listeners[li];
    guard lcfg.protocol == config::ListenerProtocol.Https else {
        return tls::TlsServerCtx { closed: true, .. }, false;
    }
    var cfg = tls::TlsServerCtxConfig {
        min_version:            lcfg.tls_min_version,
        require_alpn_match:     true,
        enable_session_tickets: true,
        enable_pq_hybrid:       lcfg.tls_enable_mlkem,
        require_client_cert:    lcfg.client_auth == config::ClientAuthMode.Required,
        ..
    };
    if cfg.require_client_cert {
        guard lcfg.client_ca_file.len > 0 && cfg.ca_file.try_set(lcfg.client_ca_file[..]) else {
            return tls::TlsServerCtx { closed: true, .. }, false;
        }
    }
    guard encode_listener_alpn_wire(lcfg, cfg.alpn_wire) else {
        return tls::TlsServerCtx { closed: true, .. }, false;
    }
    let def_creds, has_def_arena = state::resolve_default_listener_cert(snap, listener_idx);
    var has_default = false;
    if !has_def_arena && lcfg.tls.cert_file.len > 0 && lcfg.tls.key_file.len > 0 &&
        file_exists(lcfg.tls.cert_file[..]) && file_exists(lcfg.tls.key_file[..]) {
        if cfg.cert_pem_file.try_set(lcfg.tls.cert_file[..]) &&
            cfg.key_pem_file.try_set(lcfg.tls.key_file[..]) {
            has_default = true;
        }
    }
    var ctx, st = tls::tls_server_ctx_create(cfg);
    guard st == tls::TlsBackendStatus.Ok else {
        return tls::TlsServerCtx { closed: true, .. }, false;
    }
    if has_def_arena {
        if tls::tls_server_ctx_set_default_cert_pem(ctx, def_creds.cert_pem, def_creds.key_pem) ==
            tls::TlsBackendStatus.Ok {
            has_default = true;
        }
    }
    let loaded_any = load_listener_sni_and_acme_certs(
        ctx, snap, listener_idx, has_default, lcfg.acme_enabled,
    );
    guard loaded_any && has_default else {
        tls::tls_server_ctx_close(ctx);
        return tls::TlsServerCtx { closed: true, .. }, false;
    }
    return ctx, true;
}

inline fn tls_sig_mix_u64(h: u64, v: u64) -> u64 {
    return (h ^ v) * core::FNV1A_64_PRIME;
}

inline fn tls_sig_mix_slice(h: u64, s: const u8[:]) -> u64 {
    return (h ^ core::fnv1a_64(s)) * core::FNV1A_64_PRIME;
}

inline fn tls_sig_flag(v: bool) -> u64 {
    return if v { 1 } else { 0 };
}

inline fn tls_sig_backend_rank(p: config::TlsBackendPolicy) -> u64 {
    return match p {
        Pure => 2,
        OpenSsl => 1,
        _ => 0,
    };
}

fn tls_sig_mix_alpn(h_in: u64, lcfg: const config::ListenerConfig&) -> u64 {
    var h = tls_sig_mix_u64(h_in, lcfg.alpn_protocols.len as u64);
    for &tok in lcfg.alpn_protocols {
        h = tls_sig_mix_slice(h, tok[..]);
    }
    return h;
}

fn tls_sig_mix_sni_fields(
    h_in:           u64,
    domain:         const u8[:],
    cert_file:      const u8[:],
    key_file:       const u8[:],
    client_ca_file: const u8[:],
    flags:          u64,
) -> u64 {
    var h = tls_sig_mix_slice(h_in, domain);
    h = tls_sig_mix_slice(h, cert_file);
    h = tls_sig_mix_slice(h, key_file);
    h = tls_sig_mix_slice(h, client_ca_file);
    return tls_sig_mix_u64(h, flags);
}

fn tls_sig_mix_sni_config(h_in: u64, sc: const config::SniCertConfig&) -> u64 {
    let flags = tls_sig_flag(sc.client_auth == config::ClientAuthMode.Required) |
        (tls_sig_flag(sc.has_client_auth_override) << 1) |
        (tls_sig_flag(sc.has_client_cert_header_override) << 2) |
        (tls_sig_flag(sc.client_cert_header) << 3);
    return tls_sig_mix_sni_fields(
        h_in, sc.domain[..], sc.cert_file[..], sc.key_file[..], sc.client_ca_file[..], flags,
    );
}

fn tls_sig_mix_listener(h_in: u64, lcfg: const config::ListenerConfig&) -> u64 {
    var h = tls_sig_mix_u64(h_in, tls_sig_flag(lcfg.protocol == config::ListenerProtocol.Https));
    h = tls_sig_mix_u64(h, if lcfg.tls_min_version == tls::TlsMinVersion.Tls12 { 1 } else { 2 });
    h = tls_sig_mix_u64(h, tls_sig_flag(lcfg.tls_enable_mlkem));
    h = tls_sig_mix_u64(h, tls_sig_flag(lcfg.tls_require_mlkem));
    h = tls_sig_mix_u64(h, tls_sig_backend_rank(lcfg.tls_backend));
    h = tls_sig_mix_u64(h, tls_sig_flag(lcfg.client_auth == config::ClientAuthMode.Required));
    h = tls_sig_mix_u64(h, tls_sig_flag(lcfg.enable_h2));
    h = tls_sig_mix_u64(h, tls_sig_flag(lcfg.acme_enabled));
    h = tls_sig_mix_slice(h, lcfg.client_ca_file[..]);
    h = tls_sig_mix_slice(h, lcfg.tls.cert_file[..]);
    h = tls_sig_mix_slice(h, lcfg.tls.key_file[..]);
    h = tls_sig_mix_alpn(h, lcfg);
    h = tls_sig_mix_u64(h, lcfg.sni_certs.len as u64);
    for &sc in lcfg.sni_certs {
        h = tls_sig_mix_sni_config(h, sc);
    }
    return h;
}

fn calc_worker_tls_ctxs_sig(
    w:    const dataplane::WorkerRuntime&,
    snap: const state::RuntimeSnapshot&,
) -> u64 {
    var h = core::FNV1A_64_OFFSET;
    h = tls_sig_mix_u64(h, tls_sig_flag(w.force_pure_tls));
    h = tls_sig_mix_u64(h, snap.listeners.len as u64);
    for &lcfg in snap.listeners {
        h = tls_sig_mix_listener(h, lcfg);
    }
    h = tls_sig_mix_u64(h, snap.extra_sni_certs.len as u64);
    for &ex in snap.extra_sni_certs {
        h = tls_sig_mix_u64(h, ex.listener_idx as u64);
        let flags = tls_sig_flag(ex.client_auth == config::ClientAuthMode.Required) |
            (tls_sig_flag(ex.has_client_auth_override) << 1) |
            (tls_sig_flag(ex.has_client_cert_header_override) << 2) |
            (tls_sig_flag(ex.client_cert_header) << 3);
        h = tls_sig_mix_sni_fields(
            h, ex.domain[..], ex.cert_file[..], ex.key_file[..], ex.client_ca_file[..], flags,
        );
    }
    h = tls_sig_mix_u64(h, snap.sni_certs.len as u64);
    for &meta in snap.sni_certs {
        h = tls_sig_mix_slice(h, meta.domain[..]);
        h = tls_sig_mix_u64(h, meta.cert_len as u64);
        h = tls_sig_mix_u64(h, meta.key_len as u64);
        h = tls_sig_mix_u64(h, (meta.listener_idx as u64));
        h = tls_sig_mix_u64(h, tls_sig_flag(meta.is_default));
    }
    h = tls_sig_mix_u64(h, snap.acme_alpn_certs.len as u64);
    for &am in snap.acme_alpn_certs {
        h = tls_sig_mix_slice(h, am.domain[..]);
        h = tls_sig_mix_u64(h, am.cert_len as u64);
        h = tls_sig_mix_u64(h, am.key_len as u64);
    }
    h = tls_sig_mix_slice(h, snap.sni_cert_arena[..]);
    return tls_sig_mix_slice(h, snap.sni_key_arena[..]);
}

fn reconcile_worker_server_tls_ctxs(
    w:    dataplane::WorkerRuntime&,
    snap: const state::RuntimeSnapshot&,
) {
    for &ctx in w.server_tls_ctxs {
        if !ctx.closed && ctx.native_id > 0 {
            tls::tls_server_ctx_close(ctx);
        }
    }
    w.server_tls_ctxs.clear();
    if !w.force_pure_tls && tls::tls_backend_available(tls::TlsBackendKind.SystemOpenSsl) {
        var li: i32 = 0;
        for &lcfg in snap.listeners {
            if listener_allows_openssl_server_ctx(w, lcfg) {
                let ctx, _ = build_listener_openssl_server_ctx(snap, li);
                w.server_tls_ctxs.push(ctx);
            } else {
                w.server_tls_ctxs.push(tls::TlsServerCtx { closed: true, .. });
            }
            li += 1;
        }
    }
    w.server_tls_ctxs_sig = calc_worker_tls_ctxs_sig(w, snap);
    w.server_tls_ctxs_sig_valid = true;
}

fn sync_worker_server_tls_ctxs(
    w:    dataplane::WorkerRuntime&,
    snap: const state::RuntimeSnapshot&,
) {
    let sig = calc_worker_tls_ctxs_sig(w, snap);
    if !w.server_tls_ctxs_sig_valid || sig != w.server_tls_ctxs_sig {
        reconcile_worker_server_tls_ctxs(w, snap);
    }
}

fn ensure_worker_client_tls_ctx(w: dataplane::WorkerRuntime&) -> bool {
    if w.has_client_tls_ctx && !w.client_tls_ctx.closed &&
        w.client_tls_ctx.native_id > 0 &&
        w.client_tls_ctx_insecure == w.upstream_insecure_skip_verify {
        return true;
    }
    if w.has_client_tls_ctx {
        tls::tls_client_ctx_close(w.client_tls_ctx);
        w.client_tls_ctx = tls::TlsClientCtx { .. };
        w.has_client_tls_ctx = false;
    }
    var cfg = tls::TlsClientCtxConfig {
        min_version:          tls::TlsMinVersion.Tls12,
        insecure_skip_verify: w.upstream_insecure_skip_verify,
        use_system_roots:     !w.upstream_insecure_skip_verify,
        enable_session_cache: true,
        enable_pq_hybrid:     true,
        ..
    };
    guard cfg.alpn_wire.try_set("\x08http/1.1") else { return false; }
    let ctx, st = tls::tls_client_ctx_create(cfg);
    guard st == tls::TlsBackendStatus.Ok else { return false; }
    w.client_tls_ctx = ctx;
    w.client_tls_ctx_insecure = w.upstream_insecure_skip_verify;
    w.has_client_tls_ctx = true;
    return true;
}

fn worker_has_openssl_server_ctx(
    w:            const dataplane::WorkerRuntime&,
    listener_idx: i32,
) -> bool {
    let li = listener_idx as i64;
    return !w.force_pure_tls && li >= 0 && li < w.server_tls_ctxs.len &&
        !w.server_tls_ctxs[li].closed && w.server_tls_ctxs[li].native_id > 0;
}

inline fn listener_allows_openssl_server_ctx(
    w:    const dataplane::WorkerRuntime&,
    lcfg: const config::ListenerConfig&,
) -> bool {
    if w.force_pure_tls || lcfg.tls_backend == config::TlsBackendPolicy.Pure { return false; }
    if lcfg.tls_require_mlkem && !tls::tls_openssl_supports_mlkem() { return false; }
    return true;
}

fn try_open_openssl_server_for_slot(
    w:            dataplane::WorkerRuntime&,
    snap:         const state::RuntimeSnapshot&,
    lcfg:         const config::ListenerConfig&,
    listener_idx: i32,
) -> tls::TlsEndpoint, bool {
    guard listener_allows_openssl_server_ctx(w, lcfg) else {
        return tls::TlsEndpoint { .. }, false;
    }
    if w.server_tls_ctxs.len != snap.listeners.len &&
        tls::tls_backend_available(tls::TlsBackendKind.SystemOpenSsl) {
        reconcile_worker_server_tls_ctxs(w, snap);
    }
    let li = listener_idx as i64;
    guard worker_has_openssl_server_ctx(w, listener_idx) && li < w.server_tls_ctxs.len else {
        return tls::TlsEndpoint { .. }, false;
    }
    let nep, nst = tls::tls_server_ctx_open_endpoint(w.server_tls_ctxs[li]);
    return nep, nst == tls::TlsBackendStatus.Ok;
}

fn open_sni_mtls_override_endpoint(
    w:            dataplane::WorkerRuntime&,
    snap:         const state::RuntimeSnapshot&,
    lcfg:         const config::ListenerConfig&,
    listener_idx: i32,
    sni:          const u8[:],
) -> tls::TlsEndpoint, bool, bool {
    if sni.len == 0 {
        // Defense(sni-mtls-bypass): Refuse empty-SNI fallback to the non-mTLS listener default
        // context when any inline or overflow SNI entry requires client certificates.
        let blocked = lcfg.client_auth != config::ClientAuthMode.Required &&
            config::listener_requires_mtls(lcfg, listener_idx, snap.extra_sni_certs[..]);
        return tls::TlsEndpoint { .. }, false, blocked;
    }
    var sc = config::SniCertConfig { .. };
    guard resolve_matched_sni_cert_config(snap, lcfg, listener_idx, sni, sc) &&
        sc.has_client_auth_override else {
        return tls::TlsEndpoint { .. }, false, false;
    }
    let cfg .= w.tls_cfg_scratch;
    reset_worker_tls_cfg_scratch(cfg);
    cfg.kind = if listener_allows_openssl_server_ctx(w, lcfg) {
        tls::TlsBackendKind.Auto
    } else {
        tls::TlsBackendKind.PureGoose
    };
    cfg.min_version = lcfg.tls_min_version;
    cfg.enable_pq_hybrid = lcfg.tls_enable_mlkem || lcfg.tls_require_mlkem;
    cfg.is_server = true;
    cfg.defer_sni_credentials = false;
    cfg.require_alpn_match = true;
    cfg.allow_missing_alpn = true;
    cfg.enable_session_tickets = true;
    guard cfg.cert_pem_file.try_set(sc.cert_file[..]) &&
        cfg.key_pem_file.try_set(sc.key_file[..]) &&
        encode_listener_alpn_wire(lcfg, cfg.alpn_wire) else {
        return tls::TlsEndpoint { .. }, false, true;
    }
    if sc.client_auth == config::ClientAuthMode.Required {
        let ca: const u8[:] = if sc.client_ca_file.len > 0 {
            sc.client_ca_file[..]
        } else {
            lcfg.client_ca_file[..]
        };
        guard ca.len > 0 && cfg.ca_file.try_set(ca) else {
            return tls::TlsEndpoint { .. }, false, true;
        }
        cfg.require_client_cert = true;
    }
    let ep, st = tls::tls_endpoint_open(cfg);
    cfg.trust_store = tls::TrustStoreHandle { .. };
    return ep, st == tls::TlsBackendStatus.Ok, true;
}

fn open_server_tls_for_slot(
    w:            dataplane::WorkerRuntime&,
    snap:         const state::RuntimeSnapshot&,
    listener_idx: i32,
    sni:          const u8[:] = "",
) -> tls::TlsEndpoint, bool {
    let li = listener_idx as i64;
    guard li >= 0 && li < snap.listeners.len else {
        return tls::TlsEndpoint { .. }, false;
    }
    let lcfg .= snap.listeners[li];
    guard !lcfg.tls_require_mlkem || lcfg.tls_enable_mlkem else {
        return tls::TlsEndpoint { .. }, false;
    }
    let oep, ook, matched = open_sni_mtls_override_endpoint(w, snap, lcfg, listener_idx, sni);
    if matched { return oep, ook; }
    let nep, nok = try_open_openssl_server_for_slot(w, snap, lcfg, listener_idx);
    if nok { return nep, true; }
    if !w.force_pure_tls && lcfg.tls_backend == config::TlsBackendPolicy.OpenSsl {
        return tls::TlsEndpoint { .. }, false;
    }
    if (w.force_pure_tls || lcfg.tls_backend == config::TlsBackendPolicy.Pure) &&
        lcfg.tls_min_version == tls::TlsMinVersion.Tls12 {
        return tls::TlsEndpoint { .. }, false;
    }
    let cfg .= w.tls_cfg_scratch;
    reset_worker_tls_cfg_scratch(cfg);
    cfg.min_version = lcfg.tls_min_version;
    cfg.enable_pq_hybrid = lcfg.tls_enable_mlkem || lcfg.tls_require_mlkem;
    cfg.is_server = true;
    cfg.defer_sni_credentials = true;
    cfg.require_alpn_match = true;
    cfg.allow_missing_alpn = true;
    cfg.enable_session_tickets = true;
    if lcfg.client_auth == config::ClientAuthMode.Required {
        guard lcfg.client_ca_file.len > 0 && cfg.ca_file.try_set(lcfg.client_ca_file[..]) else {
            return tls::TlsEndpoint { .. }, false;
        }
        cfg.require_client_cert = true;
    }
    guard encode_listener_alpn_wire(lcfg, cfg.alpn_wire) else {
        return tls::TlsEndpoint { .. }, false;
    }
    let ep, st = tls::tls_endpoint_open(cfg);
    cfg.trust_store = tls::TrustStoreHandle { .. };
    return ep, st == tls::TlsBackendStatus.Ok;
}

fn open_acme_alpn_tls_for_slot(w: dataplane::WorkerRuntime&) -> tls::TlsEndpoint, bool {
    let cfg .= w.tls_cfg_scratch;
    reset_worker_tls_cfg_scratch(cfg);
    cfg.is_server = true;
    cfg.defer_sni_credentials = true;
    cfg.require_alpn_match = true;
    guard cfg.alpn_wire.try_set("\x0aacme-tls/1") else {
        return tls::TlsEndpoint { .. }, false;
    }
    let ep, st = tls::tls_endpoint_open(cfg);
    cfg.trust_store = tls::TrustStoreHandle { .. };
    return ep, st == tls::TlsBackendStatus.Ok;
}

fn try_open_openssl_client_for_target(
    w:   dataplane::WorkerRuntime&,
    sni: const u8[:],
) -> tls::TlsEndpoint, bool {
    guard !w.force_pure_tls && tls::trust_store_len(w.upstream_trust_store) == 0 &&
        tls::tls_backend_available(tls::TlsBackendKind.SystemOpenSsl) &&
        ensure_worker_client_tls_ctx(w) else {
        return tls::TlsEndpoint { .. }, false;
    }
    let nep, nst = tls::tls_client_ctx_open_endpoint(w.client_tls_ctx, sni, "\x08http/1.1");
    return nep, nst == tls::TlsBackendStatus.Ok;
}

fn configure_pure_client_tls_trust(
    w:   const dataplane::WorkerRuntime&,
    cfg: tls::TlsBackendConfig&,
) {
    if tls::trust_store_len(w.upstream_trust_store) > 0 {
        cfg.trust_store = w.upstream_trust_store;
    } else if w.upstream_insecure_skip_verify {
        cfg.insecure_skip_verify = true;
    } else {
        cfg.use_system_roots = true;
    }
}

fn open_client_tls_for_target(
    w:      dataplane::WorkerRuntime&,
    target: const proxy::UpstreamTarget&,
) -> tls::TlsEndpoint, bool {
    let sni = exchange_target_sni(target);
    let nep, nok = try_open_openssl_client_for_target(w, sni);
    if nok { return nep, true; }
    let cfg .= w.tls_cfg_scratch;
    reset_worker_tls_cfg_scratch(cfg);
    configure_pure_client_tls_trust(w, cfg);
    cfg.enable_pq_hybrid = true;
    guard cfg.server_name.try_set(sni) else { return tls::TlsEndpoint { .. }, false; };
    guard cfg.alpn_wire.try_set("\x08http/1.1") else { return tls::TlsEndpoint { .. }, false; };
    let ep, st = tls::tls_endpoint_open(cfg);
    cfg.trust_store = tls::TrustStoreHandle { .. };
    return ep, st == tls::TlsBackendStatus.Ok;
}

inline fn is_tls_handshake_eof_stalled(
    ep:         const tls::TlsEndpoint&,
    eof_flag:   bool,
    tls_rx_len: i64,
) -> bool {
    return eof_flag && tls_rx_len == 0 && !tls::tls_endpoint_is_established(ep);
}

fn slot_has_client_tx_pending(
    w:    const dataplane::WorkerRuntime&,
    slot: const dataplane::ConnSlot&,
) -> bool {
    if slot_client_tx_len(w, slot) > 0 {
        return true;
    }
    return slot.has_client_tls && (
        tls_side_tx_len(w, slot.client_tls_buf_idx) > 0 || slot.client_tls_wire_pending
    );
}

fn slot_has_upstream_tx_pending(
    w:    const dataplane::WorkerRuntime&,
    slot: const dataplane::ConnSlot&,
) -> bool {
    if slot_upstream_tx_len(w, slot) > 0 {
        return true;
    }
    return slot.has_upstream_tls && (
        tls_side_tx_len(w, slot.upstream_tls_buf_idx) > 0 || slot.upstream_tls_wire_pending
    );
}

inline fn stage_pumps_client_rx(stage: dataplane::ConnStage) -> bool {
    return stage == dataplane::ConnStage.ReadProxyV2 ||
        stage == dataplane::ConnStage.SniPeek ||
        stage == dataplane::ConnStage.TlsHandshake ||
        stage == dataplane::ConnStage.ReadClientHead ||
        stage == dataplane::ConnStage.RelayBody ||
        stage == dataplane::ConnStage.WsTunnel ||
        stage == dataplane::ConnStage.KeepAliveIdle;
}

inline fn stage_pumps_upstream_rx(stage: dataplane::ConnStage) -> bool {
    return stage == dataplane::ConnStage.UpstreamTlsHandshake ||
        stage == dataplane::ConnStage.RelayBody ||
        stage == dataplane::ConnStage.WsTunnel;
}

struct TlsLocalWorkProbe {
    app_rx_has_room: bool                       = false,
    tls_tx_len:      i64                        = 0,
    wire_pending:    bool                       = false,
    more_in:         bool                       = false,
    rx_policy:       dataplane::TlsRxPumpPolicy = dataplane::TlsRxPumpPolicy.PumpRxSkipped,
}

fn tls_side_has_pending_local_work(probe: TlsLocalWorkProbe) -> bool {
    if probe.tls_tx_len == 0 && probe.wire_pending {
        return true;
    }
    guard probe.rx_policy == dataplane::TlsRxPumpPolicy.PumpRxAllowed else { return false; };
    return probe.app_rx_has_room && probe.more_in;
}

fn slot_tls_has_pending_local_work(
    w:    const dataplane::WorkerRuntime&,
    slot: const dataplane::ConnSlot&,
) -> bool {
    if slot.has_client_tls {
        let c_pol = if stage_pumps_client_rx(slot.stage) {
            dataplane::TlsRxPumpPolicy.PumpRxAllowed
        } else {
            dataplane::TlsRxPumpPolicy.PumpRxSkipped
        };
        let c_room = slot_client_rx_has_room(w, slot);
        if tls_side_has_pending_local_work(TlsLocalWorkProbe {
            app_rx_has_room: c_room,
            tls_tx_len:      tls_side_tx_len(w, slot.client_tls_buf_idx),
            wire_pending:    slot.client_tls_wire_pending,
            more_in:         slot.client_tls_more_in,
            rx_policy:       c_pol,
        }) {
            return true;
        }
    }
    guard slot.has_upstream_tls else { return false; };
    let u_pol = if stage_pumps_upstream_rx(slot.stage) {
        dataplane::TlsRxPumpPolicy.PumpRxAllowed
    } else {
        dataplane::TlsRxPumpPolicy.PumpRxSkipped
    };
    let u_room = slot_upstream_rx_has_room(w, slot);
    return tls_side_has_pending_local_work(TlsLocalWorkProbe {
        app_rx_has_room: u_room,
        tls_tx_len:      tls_side_tx_len(w, slot.upstream_tls_buf_idx),
        wire_pending:    slot.upstream_tls_wire_pending,
        more_in:         slot.upstream_tls_more_in,
        rx_policy:       u_pol,
    });
}

fn relay_buffers_have_local_work(
    w:         const dataplane::WorkerRuntime&,
    slot:      const dataplane::ConnSlot&,
    c_pending: bool,
) -> bool {
    guard slot.stage == dataplane::ConnStage.RelayBody ||
        slot.stage == dataplane::ConnStage.WsTunnel else {
        return false;
    }
    // Early-response draining must wake on client readability or its deadline, not spin
    // while waiting for the client to finish a slow body.
    guard !slot.req_body_draining else { return false; }
    let ri = slot.relay_buf_idx as i64;
    if ri >= 0 && ri < w.relay_bufs.len {
        let rel .= w.relay_bufs[ri];
        let utx_room = slot_upstream_tx_has_room(w, slot);
        if proxy::relay_drain_to_upstream(rel).len > 0 && utx_room {
            return true;
        }
        let ctx_room = slot_client_tx_has_room(w, slot);
        if proxy::relay_drain_to_client(rel).len > 0 && ctx_room {
            return true;
        }
    }
    guard slot.stage == dataplane::ConnStage.RelayBody && slot.resp_head_parsed else {
        return false;
    }
    let urx_empty = slot_upstream_rx_len(w, slot) == 0;
    var r_mode = slot.resp_mode;
    var r_done = slot.resp_done;
    var u2c_empty = true;
    if ri >= 0 && ri < w.relay_bufs.len {
        let rel .= w.relay_bufs[ri];
        r_mode = rel.resp_mode;
        r_done = rel.resp_done;
        u2c_empty = proxy::relay_drain_to_client(rel).len == 0;
    }
    if slot.upstream_eof && urx_empty &&
        r_mode == proxy::StreamBodyMode.UntilEof && !r_done {
        return true;
    }
    return r_done && u2c_empty && !c_pending;
}

inline fn try_push_be_u16<B>(out: B&, val: u16) -> bool {
    return out.try_push(((val >> 8) & 0xFF) as u8) && out.try_push((val & 0xFF) as u8);
}

fn commit_retry_upstream_target(
    w:        dataplane::WorkerRuntime&,
    pool_cfg: const state::SnapshotPool&,
    slot:     dataplane::ConnSlot&,
    new_idx:  i32,
) {
    let pi = slot.pool_idx as i64;
    let ni = new_idx as i64;
    guard pi >= 0 && ni >= 0 && ni < pool_cfg.target_ids.len else {
        return;
    }
    slot.target_idx = new_idx;
    let tid .= pool_cfg.target_ids[ni];
    let _ = slot.target_id.try_set(tid[..]);
    slot.counted_target_active = true;
    slot.tried_target_mask |= core::shl_sat_u64(1, new_idx as u32) as u16;
    if pi < dataplane::TARGET_INDEX_CAP && ni < dataplane::TARGET_INDEX_CAP {
        let cur = w.target_active_conns[pi][ni];
        w.target_active_conns[pi][ni] = core::add_sat_i64(cur, 1) as i32;
    }
}
