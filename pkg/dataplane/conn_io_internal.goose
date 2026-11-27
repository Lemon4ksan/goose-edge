// SPDX-License-Identifier: Apache-2.0

// Internal HTTP/1.x wire response serialization, non-blocking plain/TLS pumps, and poll helpers.
namespace dataplane_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import pkg.config.config;
import pkg.state.state;
import .types;
import .proxy_core_internal;
import .runtime_types;
import .runtime_internal;

fn resolve_slot_altsvc_val(
    snap: const state::RuntimeSnapshot&,
    slot: const dataplane::ConnSlot&,
    out:  u8[..64]&,
) {
    out.clear();
    let li = slot.listener_idx as i64;
    guard li >= 0 && li < snap.listeners.len else { return; }
    format_listener_altsvc_value(snap.listeners[li], out);
}

fn queue_local_error_wire(
    status_code: i32,
    message:     const u8[:],
    dec:         dataplane::CoreDecision&,
    via_name:    const u8[:],
    out_tx:      u8[..16384]&,
    altsvc_val:  const u8[:] = "",
) -> bool {
    dataplane::reset_core_decision(dec);
    emit_error_decision(dec, status_code, message, false, via_name, 0, altsvc_val);
    return out_tx.try_append(dec.response_wire[..]);
}

fn queue_slot_local_error(
    snap:        const state::RuntimeSnapshot&,
    dec:         dataplane::CoreDecision&,
    slot:        dataplane::ConnSlot&,
    status_code: i32,
    message:     const u8[:],
) -> bool {
    var altsvc: u8[..64] = [];
    resolve_slot_altsvc_val(snap, slot, altsvc);
    let via_name = resolve_via_name(snap);
    var empty_arena = http::OverflowArena { .. };
    let is_maint = status_code == rfc::STATUS_SERVICE_UNAVAILABLE ||
        status_code == rfc::STATUS_BAD_GATEWAY ||
        status_code == rfc::STATUS_GATEWAY_TIMEOUT;
    var ok = false;
    if is_maint && snap.maintenance_html.len > 0 &&
        wants_html_error_page(slot.req_head.uri[..], slot.req_head.headers, empty_arena) {
        dataplane::reset_core_decision(dec);
        emit_html_error_decision(
            dec, status_code, snap.maintenance_html[..], false, via_name, 5, altsvc[..],
        );
        ok = slot.client_tx.try_append(dec.response_wire[..]);
    } else {
        ok = queue_local_error_wire(status_code, message, dec, via_name, slot.client_tx, altsvc[..]);
    }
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

fn append_until_eof_header_line(
    hn:  const u8[:],
    hv:  const u8[:],
    out: u8[..16384]&,
) -> bool {
    if hn.eq_ascii_fold("connection") ||
        hn.eq_ascii_fold("transfer-encoding") ||
        hn.eq_ascii_fold("content-length") {
        return true;
    }
    return out.try_append(hn) && out.try_append(": ") &&
        out.try_append(hv) && out.try_append("\r\n");
}

inline fn append_until_eof_preamble(
    up_res:  const proxy::UpstreamHeadResult&,
    eff_via: const u8[:],
    out:     u8[..16384]&,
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

fn serialize_until_eof_head(
    up_res:     const proxy::UpstreamHeadResult&,
    via_name:   const u8[:],
    altsvc_val: const u8[:],
    out:        u8[..16384]&,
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

fn append_proxy_head_policy_headers(
    up_res:         const proxy::UpstreamHeadResult&,
    req_head:       const dataplane::ProxyRequestHead&,
    via_name:       const u8[:],
    conn_policy:    dataplane::ClientConnPolicy,
    chunked_policy: dataplane::ChunkedHeaderPolicy,
    altsvc_val:     const u8[:],
    headers:        http::HeaderMap&,
) -> bool {
    if chunked_policy == dataplane::ChunkedHeaderPolicy.EmitChunked {
        guard http::append_header(headers, "Transfer-Encoding", "chunked") else { return false; };
    }
    if up_res.is_upgrade_101 {
        return true;
    }
    var via_val: u8[..48] = [];
    guard via_val.try_append("1.1 ") && via_val.try_append(via_name) else { return false; };
    guard http::append_header(headers, "Via", via_val[..]) else { return false; };
    if altsvc_val.len > 0 && !http::has_header(headers, "alt-svc") {
        guard http::append_header(headers, "Alt-Svc", altsvc_val) else { return false; };
    }
    if conn_policy == dataplane::ClientConnPolicy.Close {
        return http::append_header(headers, "Connection", "close");
    }
    if req_head.is_http10 {
        return http::append_header(headers, "Connection", "keep-alive");
    }
    return true;
}

fn serialize_framed_proxy_head(
    up_res:      const proxy::UpstreamHeadResult&,
    req_head:    const dataplane::ProxyRequestHead&,
    dec:         dataplane::CoreDecision&,
    eff_via:     const u8[:],
    conn_policy: dataplane::ClientConnPolicy,
    is_empty:    bool,
    altsvc_val:  const u8[:],
    out:         u8[..16384]&,
) -> bool {
    var view = dataplane::SerializedHeadView {
        status_code: up_res.status_code, headers: up_res.headers, ..
    };
    let is_head = req_head.method[..].eq_ascii_fold("HEAD");
    let chunked_policy = if up_res.is_chunked && !is_head && !is_empty {
        dataplane::ChunkedHeaderPolicy.EmitChunked
    } else {
        dataplane::ChunkedHeaderPolicy.OmitChunked
    };
    guard append_proxy_head_policy_headers(
        up_res, req_head, eff_via, conn_policy, chunked_policy, altsvc_val, view.headers,
    ) else {
        return false;
    }

    dec.response_wire.clear();
    let eff_len = if up_res.content_length >= 0 { up_res.content_length } else { 0 };
    server::serialize_http1_headers(view, eff_via, dec.response_wire, 0, eff_len);
    guard out.try_append(dec.response_wire[..]) else { return false; };
    dec.response_wire.clear();
    return true;
}

// Serializes an HTTP/1.1 response head from parsed upstream headers for the client.
// Handles 101 Switching Protocols, Transfer-Encoding: chunked, Content-Length / HEAD,
// and close-delimited UntilEof bodies without injecting bogus Content-Length: 0.
//
// Example:
//   up_res (200 OK, is_chunked = true) -> writes HTTP/1.1 head ending with \r\n\r\n
fn serialize_proxy_response_head(
    up_res:     const proxy::UpstreamHeadResult&,
    req_head:   const dataplane::ProxyRequestHead&,
    dec:        dataplane::CoreDecision&,
    via_name:   const u8[:],
    client_ka:  bool,
    out:        u8[..16384]&,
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
        up_res, req_head, dec, eff_via, conn_policy, is_empty, eff_altsvc, out,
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

fn drain_tls_to_wire_buf(ep: tls::TlsEndpoint&, wire_buf: u8[..20480]&) -> bool {
    var scratch: u8[8192] = [0; 8192];
    for _ in 4 {
        let space = core::sub_sat_i64(wire_buf.cap, wire_buf.len);
        if space <= 0 {
            return true;
        }
        let want = min(space, 8192);
        guard want > 0 && want <= scratch.len else { return true; }
        let dn, st = tls::tls_endpoint_drain_wire(ep, scratch[..want]);
        if dn > 0 {
            guard dn <= scratch.len && wire_buf.try_append(scratch[..dn]) else { return false; };
        }
        if st == tls::TlsBackendStatus.WantRead || dn == 0 {
            return true;
        }
        if st != tls::TlsBackendStatus.Ok && st != tls::TlsBackendStatus.WantWrite {
            return false;
        }
    }
    return true;
}

fn is_tls_rx_recoverable(st: tls::TlsBackendStatus) -> bool {
    return st == tls::TlsBackendStatus.Ok ||
        st == tls::TlsBackendStatus.WantRead ||
        st == tls::TlsBackendStatus.WantWrite;
}

fn flush_plain_side_tx(fd: i64, buf: u8[..16384]&) -> bool {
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

fn flush_tls_side_tx(
    fd:     i64,
    ep:     tls::TlsEndpoint&,
    app_tx: u8[..16384]&,
    tls_tx: u8[..20480]&,
) -> bool {
    for _ in 4 {
        if app_tx.len > 0 && tls::tls_endpoint_is_established(ep) {
            let wn, wst = tls::tls_endpoint_write_app(ep, app_tx[..]);
            if wn > 0 {
                app_tx.compact_wire_buffer(wn);
            }
            guard is_tls_rx_recoverable(wst) else { return false; };
        }
        guard drain_tls_to_wire_buf(ep, tls_tx) else { return false; };
        guard flush_raw_wire_buf(fd, tls_tx) else { return false; };
        if tls_tx.len > 0 {
            return true;
        }
        if app_tx.len == 0 && tls::tls_endpoint_pending_wire(ep) == 0 {
            return true;
        }
    }
    return true;
}

fn flush_upstream_tls_handshake_tx(slot: dataplane::ConnSlot&) -> bool {
    guard slot.upstream_fd >= 0 && slot.has_upstream_tls else { return true; };
    guard drain_tls_to_wire_buf(slot.upstream_tls, slot.upstream_tls_tx) else { return false; };
    return flush_raw_wire_buf(slot.upstream_fd, slot.upstream_tls_tx);
}

fn flush_client_tx(slot: dataplane::ConnSlot&) -> bool {
    if !slot.has_client_tls {
        return flush_plain_side_tx(slot.client_fd, slot.client_tx);
    }
    return flush_tls_side_tx(slot.client_fd, slot.client_tls, slot.client_tx, slot.client_tls_tx);
}

fn flush_upstream_tx(slot: dataplane::ConnSlot&) -> bool {
    guard slot.upstream_fd >= 0 else { return true; };
    if slot.upstream_tx.len > 0 {
        slot.upstream_wrote_any = true;
    }
    if !slot.has_upstream_tls {
        return flush_plain_side_tx(slot.upstream_fd, slot.upstream_tx);
    }
    return flush_tls_side_tx(
        slot.upstream_fd, slot.upstream_tls, slot.upstream_tx, slot.upstream_tls_tx,
    );
}

fn pump_plain_side_rx(fd: i64, app_rx: u8[..16384]&, eof_flag: bool&) -> bool {
    let space = core::sub_sat_i64(app_rx.cap, app_rx.len);
    if space <= 0 || eof_flag {
        return true;
    }
    var scratch: u8[8192] = [0; 8192];
    let want = min(space, dataplane::CONN_WIRE_IO_CHUNK);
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

fn read_tls_app_into_rx(
    ep:       tls::TlsEndpoint&,
    app_rx:   u8[..16384]&,
    eof_flag: bool&,
    more_in:  bool&,
) -> bool {
    more_in = false;
    var scratch: u8[8192] = [0; 8192];
    for _ in 8 {
        let plain_space = core::sub_sat_i64(app_rx.cap, app_rx.len);
        if plain_space <= 0 {
            more_in = true;
            return true;
        }
        let want = min(plain_space, dataplane::CONN_WIRE_IO_CHUNK);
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

fn pump_tls_feed_loop(
    fd:          i64,
    ep:          tls::TlsEndpoint&,
    tls_rx:      u8[..16384]&,
    eof_flag:    bool&,
    out_stalled: bool&,
) -> bool {
    out_stalled = false;
    for _ in 4 {
        if core::sub_sat_i64(tls_rx.cap, tls_rx.len) > 0 && !eof_flag {
            guard pump_plain_side_rx(fd, tls_rx, eof_flag) else { return false; };
        }
        guard tls_rx.len > 0 else { return true; };
        let fed, fst = tls::tls_endpoint_feed_wire(ep, tls_rx[..]);
        if fed > 0 {
            tls_rx.compact_wire_buffer(fed);
        }
        guard is_tls_rx_recoverable(fst) else { return false; };
        if fed == 0 {
            out_stalled = true;
            return true;
        }
    }
    return true;
}

fn pump_tls_established_rx(
    fd:           i64,
    ep:           tls::TlsEndpoint&,
    app_rx:       u8[..16384]&,
    tls_rx:       u8[..16384]&,
    tls_tx:       u8[..20480]&,
    eof_flag:     bool&,
    feed_stalled: bool&,
    more_in:      bool&,
) -> bool {
    var drained = false;
    for pass in 4 {
        if pass > 0 {
            guard pump_tls_feed_loop(fd, ep, tls_rx, eof_flag, feed_stalled) else { return false; };
            guard drain_tls_to_wire_buf(ep, tls_tx) else { return false; };
        }
        let app_before = app_rx.len;
        guard read_tls_app_into_rx(ep, app_rx, eof_flag, more_in) else { return false; };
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

fn pump_tls_side_rx(
    fd:       i64,
    ep:       tls::TlsEndpoint&,
    app_rx:   u8[..16384]&,
    tls_rx:   u8[..16384]&,
    tls_tx:   u8[..20480]&,
    eof_flag: bool&,
    more_in:  bool&,
) -> bool {
    var feed_stalled = false;
    guard pump_tls_feed_loop(fd, ep, tls_rx, eof_flag, feed_stalled) else { return false; };
    guard drain_tls_to_wire_buf(ep, tls_tx) else { return false; };
    if !tls::tls_endpoint_is_established(ep) {
        more_in = tls_rx.len > 0 && !feed_stalled;
        return true;
    }
    return pump_tls_established_rx(
        fd, ep, app_rx, tls_rx, tls_tx, eof_flag, feed_stalled, more_in,
    );
}

fn pump_client_rx(slot: dataplane::ConnSlot&) -> bool {
    if !slot.has_client_tls {
        return pump_plain_side_rx(slot.client_fd, slot.client_rx, slot.client_eof);
    }
    return pump_tls_side_rx(
        slot.client_fd, slot.client_tls, slot.client_rx,
        slot.client_tls_rx, slot.client_tls_tx, slot.client_eof, slot.client_tls_more_in,
    );
}

fn pump_upstream_rx(slot: dataplane::ConnSlot&) -> bool {
    guard slot.upstream_fd >= 0 else { return true; };
    if !slot.has_upstream_tls {
        return pump_plain_side_rx(slot.upstream_fd, slot.upstream_rx, slot.upstream_eof);
    }
    return pump_tls_side_rx(
        slot.upstream_fd, slot.upstream_tls, slot.upstream_rx,
        slot.upstream_tls_rx, slot.upstream_tls_tx, slot.upstream_eof, slot.upstream_tls_more_in,
    );
}

fn open_server_tls_for_slot(
    snap:         const state::RuntimeSnapshot&,
    listener_idx: i32,
) -> tls::TlsEndpoint, bool {
    let li = listener_idx as i64;
    guard li >= 0 && li < snap.listeners.len else {
        return tls::TlsEndpoint { .. }, false;
    }
    var cfg = tls::TlsBackendConfig {
        kind:                   tls::TlsBackendKind.PureGoose,
        min_version:            tls::TlsMinVersion.Tls13,
        is_server:              true,
        defer_sni_credentials:  true,
        require_alpn_match:     true,
        use_system_roots:       false,
        enable_session_tickets: false,
        ..
    };
    guard encode_listener_alpn_wire(snap.listeners[li], cfg.alpn_wire) else {
        return tls::TlsEndpoint { .. }, false;
    }
    let ep, st = tls::tls_endpoint_open(cfg);
    return ep, st == tls::TlsBackendStatus.Ok;
}

fn open_client_tls_for_target(
    w:      const dataplane::WorkerRuntime&,
    target: const proxy::UpstreamTarget&,
) -> tls::TlsEndpoint, bool {
    var cfg = tls::TlsBackendConfig {
        kind:                   tls::TlsBackendKind.PureGoose,
        min_version:            tls::TlsMinVersion.Tls13,
        is_server:              false,
        enable_session_tickets: false,
        ..
    };
    if w.upstream_trust_store.anchors.len > 0 {
        cfg.trust_store = w.upstream_trust_store;
        cfg.use_system_roots = false;
    } else if w.upstream_insecure_skip_verify {
        cfg.insecure_skip_verify = true;
        cfg.use_system_roots = false;
    } else {
        cfg.use_system_roots = true;
    }
    let sni = if target.sni_host.len > 0 { target.sni_host[..] } else { target.host[..] };
    guard cfg.server_name.try_set(sni) else { return tls::TlsEndpoint { .. }, false; };
    guard cfg.alpn_wire.try_set("\x08http/1.1") else { return tls::TlsEndpoint { .. }, false; };
    let ep, st = tls::tls_endpoint_open(cfg);
    return ep, st == tls::TlsBackendStatus.Ok;
}

inline fn is_tls_handshake_eof_stalled(
    ep:         const tls::TlsEndpoint&,
    eof_flag:   bool,
    tls_rx_len: i64,
) -> bool {
    return eof_flag && tls_rx_len == 0 && !tls::tls_endpoint_is_established(ep);
}

fn slot_has_client_tx_pending(slot: const dataplane::ConnSlot&) -> bool {
    if slot.client_tx.len > 0 {
        return true;
    }
    return slot.has_client_tls && (slot.client_tls_tx.len > 0 ||
        tls::tls_endpoint_pending_wire(slot.client_tls) > 0);
}

fn slot_has_upstream_tx_pending(slot: const dataplane::ConnSlot&) -> bool {
    if slot.upstream_tx.len > 0 {
        return true;
    }
    return slot.has_upstream_tls && (slot.upstream_tls_tx.len > 0 ||
        tls::tls_endpoint_pending_wire(slot.upstream_tls) > 0);
}

inline fn stage_pumps_client_rx(stage: dataplane::ConnStage) -> bool {
    return stage == dataplane::ConnStage.TlsHandshake ||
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

fn tls_side_has_pending_local_work(
    ep:        const tls::TlsEndpoint&,
    app_rx:    const u8[..16384]&,
    tls_tx:    const u8[..20480]&,
    more_in:   bool,
    rx_policy: dataplane::TlsRxPumpPolicy,
) -> bool {
    if tls_tx.len == 0 && tls::tls_endpoint_pending_wire(ep) > 0 {
        return true;
    }
    guard rx_policy == dataplane::TlsRxPumpPolicy.PumpRxAllowed else { return false; };
    return app_rx.len < app_rx.cap && more_in;
}

fn slot_tls_has_pending_local_work(slot: const dataplane::ConnSlot&) -> bool {
    if slot.has_client_tls {
        let c_pol = if stage_pumps_client_rx(slot.stage) {
            dataplane::TlsRxPumpPolicy.PumpRxAllowed
        } else {
            dataplane::TlsRxPumpPolicy.PumpRxSkipped
        };
        if tls_side_has_pending_local_work(
            slot.client_tls, slot.client_rx, slot.client_tls_tx,
            slot.client_tls_more_in, c_pol,
        ) {
            return true;
        }
    }
    guard slot.has_upstream_tls else { return false; };
    let u_pol = if stage_pumps_upstream_rx(slot.stage) {
        dataplane::TlsRxPumpPolicy.PumpRxAllowed
    } else {
        dataplane::TlsRxPumpPolicy.PumpRxSkipped
    };
    return tls_side_has_pending_local_work(
        slot.upstream_tls, slot.upstream_rx, slot.upstream_tls_tx,
        slot.upstream_tls_more_in, u_pol,
    );
}

fn relay_buffers_have_local_work(slot: const dataplane::ConnSlot&, c_pending: bool) -> bool {
    guard slot.stage == dataplane::ConnStage.RelayBody ||
        slot.stage == dataplane::ConnStage.WsTunnel else {
        return false;
    }
    if proxy::relay_drain_to_upstream(slot.relay).len > 0 &&
        slot.upstream_tx.len < slot.upstream_tx.cap {
        return true;
    }
    if proxy::relay_drain_to_client(slot.relay).len > 0 &&
        slot.client_tx.len < slot.client_tx.cap {
        return true;
    }
    guard slot.stage == dataplane::ConnStage.RelayBody && slot.resp_head_parsed else {
        return false;
    }
    if slot.upstream_eof && slot.upstream_rx.len == 0 &&
        slot.relay.resp_mode == proxy::StreamBodyMode.UntilEof &&
        !slot.relay.resp_done {
        return true;
    }
    return slot.relay.resp_done &&
        proxy::relay_drain_to_client(slot.relay).len == 0 &&
        !c_pending;
}

inline fn try_push_be_u16(out: u8[..16384]&, val: u16) -> bool {
    return out.try_push(((val >> 8) & 0xFF) as u8) && out.try_push((val & 0xFF) as u8);
}

fn prepare_masked_retry_proxy(
    snap:       const state::RuntimeSnapshot&,
    slot:       const dataplane::ConnSlot&,
    pool_cfg:   const state::SnapshotPool&,
    route_cfg:  const config::RouteConfig&,
    worker_cap: i32,
    out_rp:     proxy::ReverseProxy&,
) -> bool {
    out_rp = proxy::new_reverse_proxy(pool_cfg.cluster.policy);
    out_rp.config = build_route_proxy_config(
        snap.runtime, pool_cfg, route_cfg, slot.is_ws_upgrade, resolve_via_name(snap),
    );
    out_rp.cluster = pool_cfg.cluster;
    for i in out_rp.cluster.targets.len {
        let bit = core::shl_sat_u64(1, i as u32) as u16;
        if (slot.tried_target_mask & bit) != 0 {
            out_rp.cluster.targets[i].is_healthy = false;
        }
    }
    mask_saturated_targets(out_rp.cluster, worker_cap);
    return has_selectable_target(out_rp.cluster, worker_cap);
}

fn commit_retry_upstream_target(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    pool_cfg: const state::SnapshotPool&,
    rp:       const proxy::ReverseProxy&,
    slot:     dataplane::ConnSlot&,
    new_idx:  i32,
) {
    let pi = slot.pool_idx as i64;
    let ni = new_idx as i64;
    guard pi >= 0 && pi < snap.pools.len &&
        ni >= 0 && ni < pool_cfg.target_ids.len else {
        return;
    }
    sync_selected_cluster_state(snap.pools[pi].cluster, rp.cluster, new_idx);
    slot.target_idx = new_idx;
    let _ = slot.target_id.try_set(pool_cfg.target_ids[ni][..]);
    slot.counted_target_active = true;
    slot.tried_target_mask |= core::shl_sat_u64(1, new_idx as u32) as u16;
    if pi < dataplane::TARGET_INDEX_CAP && ni < dataplane::TARGET_INDEX_CAP {
        let cur = w.target_active_conns[pi][ni];
        w.target_active_conns[pi][ni] = core::add_sat_i64(cur, 1) as i32;
    }
}
