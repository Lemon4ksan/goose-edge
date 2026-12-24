// SPDX-License-Identifier: Apache-2.0

// Internal H1/TLS handshake, core dispatch, upstream connect, and response head parsing FSM stages.
namespace dataplane_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.5.0";
import config.config;
import router.router;
import state.state;
import .types;
import .http1_frontend;
import .http1_parse_internal;
import .proxy_core_internal;
import .proxy_core;
import .runtime_types;
import .runtime_internal;
import .tunnel_internal;
import .exchange_internal;
import .conn_io_internal;
import .conn_fsm;

namespace core = wing_core;
namespace http = wing_http;
namespace http_internal = wing_http_internal;
namespace http2 = wing_http2;
namespace net = wing_net;
namespace proxy = wing_proxy;
namespace rfc = wing_rfc;
namespace server = wing_server;
namespace tls = wing_tls;

fn is_trusted_proxy_peer(trusted: const u8[..64][:], peer_ip: const u8[:]) -> bool {
    guard trusted.len > 0 && peer_ip.len > 0 else { return false; }
    let peer, ok_peer = core::parse_ip_addr(peer_ip);
    guard ok_peer else { return false; }
    for &entry in trusted {
        let cidr, ok_cidr = core::parse_cidr(entry[..]);
        if ok_cidr {
            if core::cidr_contains_ip(cidr, peer) { return true; }
            continue;
        }
        let ip, ok_ip = core::parse_ip_addr(entry[..]);
        if ok_ip && core::ip_addr_equals(ip, peer) { return true; }
    }
    return false;
}

fn listener_has_sni_passthrough(
    snap:          const state::RuntimeSnapshot&,
    listener_name: const u8[:],
) -> bool {
    for &r in snap.sni_passthrough {
        if r.listener_name.len == 0 || r.listener_name[..] == listener_name {
            return true;
        }
    }
    return false;
}

fn listener_has_sni_mtls_override(
    snap:         const state::RuntimeSnapshot&,
    listener_idx: i32,
) -> bool {
    let li = listener_idx as i64;
    guard li >= 0 && li < snap.listeners.len else { return false; }
    for &sc in snap.listeners[li].sni_certs {
        if sc.has_client_auth_override { return true; }
    }
    return false;
}

fn seed_tls_rx_from_head_bufs(
    w:    dataplane::WorkerRuntime&,
    slot: dataplane::ConnSlot&,
    tbi:  i32,
) -> bool {
    let b4 = slot.head_4k_buf_idx as i64;
    let b64 = slot.head_64k_buf_idx as i64;
    let ti = tbi as i64;
    guard ti >= 0 && ti < w.tls_bufs.len else { return false; }
    if b64 >= 0 && b64 < w.head_64k_bufs.len && w.head_64k_bufs[b64].data.len > 0 {
        let src .= w.head_64k_bufs[b64].data;
        let take = min(src.len, w.tls_bufs[ti].rx.cap);
        guard take > 0 && take <= src.len && w.tls_bufs[ti].rx.try_append(src[..take]) else {
            return false;
        }
        src.compact_wire_buffer(take);
        if src.len == 0 {
            free_head_64k_buf(w, slot.head_64k_buf_idx);
        }
        return true;
    }
    guard b4 >= 0 && b4 < w.head_4k_bufs.len else { return true; }
    let src .= w.head_4k_bufs[b4].data;
    guard src.len > 0 else { return true; }
    guard w.tls_bufs[ti].rx.try_append(src[..]) else { return false; }
    free_head_4k_buf(w, slot.head_4k_buf_idx);
    return true;
}

fn begin_server_tls_stage(
    w:            dataplane::WorkerRuntime&,
    snap:         const state::RuntimeSnapshot&,
    slot:         dataplane::ConnSlot&,
    listener_idx: i32,
    is_acme_alpn: bool,
    now_ns:       u64,
    sni:          const u8[:] = "",
) -> bool {
    var ep = tls::TlsEndpoint { .. };
    var ok_tls = false;
    if is_acme_alpn {
        let aep, aok = open_acme_alpn_tls_for_slot(w);
        ep = aep;
        ok_tls = aok;
    } else {
        let sep, sok = open_server_tls_for_slot(w, snap, listener_idx, sni);
        ep = sep;
        ok_tls = sok;
    }
    guard ok_tls else { return false; }
    let tbi, ok_tb = alloc_tls_side_buf(w);
    if !ok_tb {
        tls::tls_endpoint_close(ep);
        return false;
    }
    if !seed_tls_rx_from_head_bufs(w, slot, tbi) {
        var tmp_tb = tbi;
        free_tls_side_buf(w, tmp_tb);
        tls::tls_endpoint_close(ep);
        return false;
    }
    let hs_ms = if snap.runtime.tls_handshake_timeout_ms > 0 {
        snap.runtime.tls_handshake_timeout_ms
    } else {
        dataplane::CONN_DEFAULT_TLS_HANDSHAKE_MS
    };
    slot.has_client_tls = true;
    slot.is_acme_alpn_tls = is_acme_alpn;
    slot.client_tls = ep;
    slot.client_tls_buf_idx = tbi;
    slot.client_tls_wire_pending = false;
    slot.stage = dataplane::ConnStage.TlsHandshake;
    slot.deadline_ns = calc_deadline_ns(now_ns, hs_ms);
    return true;
}

fn begin_post_proxy_v2_stage(
    w:            dataplane::WorkerRuntime&,
    snap:         const state::RuntimeSnapshot&,
    slot:         dataplane::ConnSlot&,
    listener_idx: i32,
    now_ns:       u64,
) -> bool {
    let li = listener_idx as i64;
    guard li >= 0 && li < snap.listeners.len else { return false; }
    let lcfg .= snap.listeners[li];
    if lcfg.protocol == config::ListenerProtocol.Tcp {
        guard init_tcp_stream_accept_slot(w, snap, slot, listener_idx, now_ns) else { return false; }
        let b4 = slot.head_4k_buf_idx as i64;
        let bi = slot.h1_buf_idx as i64;
        if b4 >= 0 && b4 < w.head_4k_bufs.len && bi >= 0 && bi < w.h1_bufs.len &&
            w.head_4k_bufs[b4].data.len > 0 {
            let src = w.head_4k_bufs[b4].data[..];
            guard w.h1_bufs[bi].client_rx.try_append(src) else { return false; }
            free_head_4k_buf(w, slot.head_4k_buf_idx);
        }
        return true;
    }
    if lcfg.protocol == config::ListenerProtocol.Https {
        let need_acme_peek = snap.acme_alpn_certs.len > 0 &&
            !worker_has_openssl_server_ctx(w, listener_idx);
        if listener_has_sni_passthrough(snap, lcfg.name[..]) ||
            need_acme_peek ||
            listener_has_sni_mtls_override(snap, listener_idx) {
            let hs_ms = if snap.runtime.tls_handshake_timeout_ms > 0 {
                snap.runtime.tls_handshake_timeout_ms
            } else {
                dataplane::CONN_DEFAULT_TLS_HANDSHAKE_MS
            };
            slot.stage = dataplane::ConnStage.SniPeek;
            slot.deadline_ns = calc_deadline_ns(now_ns, hs_ms);
            return true;
        }
        return begin_server_tls_stage(w, snap, slot, listener_idx, false, now_ns);
    }
    slot.stage = dataplane::ConnStage.ReadClientHead;
    slot.deadline_ns = calc_deadline_ns(now_ns, dataplane::CONN_DEFAULT_READ_MS);
    return true;
}

fn apply_proxy_v2_client_ip(
    w:      dataplane::WorkerRuntime&,
    snap:   const state::RuntimeSnapshot&,
    slot:   dataplane::ConnSlot&,
    hdr:    const dataplane::ProxyV2Header&,
    now_ns: u64,
) -> bool {
    guard hdr.command == dataplane::ProxyV2Command.Proxy && hdr.has_addr && hdr.src_ip.len > 0 else {
        return true;
    }
    if snap.runtime.max_conns_per_ip > 0 {
        let workers = max(snap.runtime.workers as i64, 1);
        let ip_cap = max(1, (snap.runtime.max_conns_per_ip + workers - 1) / workers) as i32;
        let ip_hash = core::fnv1a_64(hdr.src_ip[..]);
        if ip_table_get_count(w, hdr.src_ip[..], ip_hash) >= ip_cap &&
            !evict_best_idle_conn(w, now_ns, ip_hash) {
            return false;
        }
    }
    slot_set_tracked_ip(w, slot, hdr.src_ip[..]);
    return true;
}

fn step_stage_read_proxy_v2(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) {
    guard pump_client_head_or_rx(w, slot) else {
        enter_closing_stage(slot, now_ns);
        return;
    }
    let b4 = slot.head_4k_buf_idx as i64;
    guard b4 >= 0 && b4 < w.head_4k_bufs.len else {
        if slot.client_eof { enter_closing_stage(slot, now_ns); }
        return;
    }
    var hdr = dataplane::ProxyV2Header { .. };
    let st = dataplane::parse_proxy_protocol_v2(w.head_4k_bufs[b4].data[..], hdr);
    if st == dataplane::ProxyV2ParseStatus.NeedMore {
        if slot.client_eof || w.head_4k_bufs[b4].data.len >= w.head_4k_bufs[b4].data.cap {
            enter_closing_stage(slot, now_ns);
        }
        return;
    }
    guard st == dataplane::ProxyV2ParseStatus.Ok else {
        enter_closing_stage(slot, now_ns);
        return;
    }
    w.head_4k_bufs[b4].data.compact_wire_buffer(hdr.consumed);
    if w.head_4k_bufs[b4].data.len == 0 {
        free_head_4k_buf(w, slot.head_4k_buf_idx);
    }
    guard apply_proxy_v2_client_ip(w, snap, slot, hdr, now_ns) &&
        begin_post_proxy_v2_stage(w, snap, slot, slot.listener_idx, now_ns) else {
        enter_closing_stage(slot, now_ns);
        return;
    }
}

fn enter_sni_passthrough_tunnel(
    w:      dataplane::WorkerRuntime&,
    snap:   const state::RuntimeSnapshot&,
    slot:   dataplane::ConnSlot&,
    route:  const config::SniPassthroughRoute&,
    now_ns: u64,
) -> bool {
    let li = slot.listener_idx as i64;
    guard !snap.is_draining && li >= 0 && li < snap.listeners.len else { return false; }
    let p_idx = state::find_snapshot_pool_index(snap, route.pool[..]);
    let pi = p_idx as i64;
    guard pi >= 0 && pi < snap.pools.len else { return false; }
    let pool .= snap.pools[pi];
    let now_ms = calc_eff_now_ms(now_ns);
    let worker_cap = calc_worker_target_cap(pool.max_conns_per_target, snap.runtime.workers);
    guard has_selectable_target_masked(pool.cluster, 0, worker_cap, now_ms) else { return false; }
    guard ensure_conn_tunnel_buf(w, slot) else { return false; }
    let tbi = slot.tunnel_buf_idx as i64;
    let b4 = slot.head_4k_buf_idx as i64;
    let b64 = slot.head_64k_buf_idx as i64;
    guard tbi >= 0 && tbi < w.tunnel_bufs.len else { return false; }
    if b64 >= 0 && b64 < w.head_64k_bufs.len && w.head_64k_bufs[b64].data.len > 0 {
        drain_head_64k_spill_into_buf(w, slot, w.tunnel_bufs[tbi].client_rx);
    } else if b4 >= 0 && b4 < w.head_4k_bufs.len && w.head_4k_bufs[b4].data.len > 0 {
        let src = w.head_4k_bufs[b4].data[..];
        guard w.tunnel_bufs[tbi].client_rx.try_append(src) else { return false; }
        free_head_4k_buf(w, slot.head_4k_buf_idx);
    }
    guard li < snap.listeners.len && pi < snap.pools.len && tbi < w.tunnel_bufs.len else { return false; }
    slot.is_tcp_stream = true;
    slot.send_proxy_v2 = route.proxy_protocol_v2;
    slot.tcp_dst_port = snap.listeners[li].bind_port;
    slot.pool_idx = p_idx;
    slot.target_idx = -1;
    slot.route_idx = -1;
    slot.indices_orphaned = false;
    let _ = slot.pool_name.try_set(snap.pools[pi].name[..]);
    let _ = w.tunnel_bufs[tbi].req_head.method.try_set("TCP");
    slot.upstream_keep_alive = false;
    slot.client_keep_alive = false;
    slot.allow_retry_connect = true;
    slot.max_retries = 2;
    slot.req_start_ns = now_ns;
    retry_budget_record_request(w, snap, p_idx, now_ns);
    let c_ms = resolve_pool_timeout_ms_by_idx(snap, p_idx, false, dataplane::PoolTimeoutKind.Connect);
    slot.deadline_ns = calc_deadline_ns(now_ns, c_ms);
    slot.stage = dataplane::ConnStage.ConnectUpstream;
    return true;
}

fn handle_sni_peek_need_more(
    w:       dataplane::WorkerRuntime&,
    slot:    dataplane::ConnSlot&,
    raw_len: i64,
    now_ns:  u64,
) {
    if slot.client_eof {
        enter_closing_stage(slot, now_ns);
        return;
    }
    let b4 = slot.head_4k_buf_idx as i64;
    if slot.head_64k_buf_idx < 0 && b4 >= 0 && b4 < w.head_4k_bufs.len &&
        raw_len >= w.head_4k_bufs[b4].data.cap {
        if !promote_conn_head_4k_to_64k(w, slot) {
            enter_closing_stage(slot, now_ns);
        }
        return;
    }
    let b64 = slot.head_64k_buf_idx as i64;
    if b64 >= 0 && b64 < w.head_64k_bufs.len && raw_len >= w.head_64k_bufs[b64].data.cap {
        enter_closing_stage(slot, now_ns);
    }
}

fn step_stage_sni_peek(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) {
    guard pump_client_head_or_rx(w, slot) else {
        enter_closing_stage(slot, now_ns);
        return;
    }
    let raw = peek_client_head_raw_slice(w, slot);
    let raw_len = raw.len;
    if raw_len == 0 {
        if slot.client_eof { enter_closing_stage(slot, now_ns); }
        return;
    }
    var sni_buf: u8[..255] = [];
    let sni_st = dataplane::peek_client_hello_sni_into(raw, sni_buf, w.tx_wire_scratch[..]);
    if sni_st == dataplane::ClientHelloPeekStatus.NeedMore {
        handle_sni_peek_need_more(w, slot, raw_len, now_ns);
        return;
    }
    // Defense(sni-mtls-bypass): Fail closed on malformed or over-fragmented ClientHello so
    // callers cannot skip per-SNI mTLS overrides or sni_passthrough routing via empty SNI.
    if sni_st == dataplane::ClientHelloPeekStatus.Invalid {
        enter_closing_stage(slot, now_ns);
        return;
    }
    let ok_sni = sni_st == dataplane::ClientHelloPeekStatus.Found;
    let li = slot.listener_idx as i64;
    if ok_sni && snap.sni_passthrough.len > 0 && li >= 0 && li < snap.listeners.len {
        let pt_i = router::match_sni_passthrough_route(
            snap.sni_passthrough[..], snap.listeners[li].name[..], sni_buf[..],
        );
        if pt_i >= 0 && pt_i < snap.sni_passthrough.len {
            if !enter_sni_passthrough_tunnel(w, snap, slot, snap.sni_passthrough[pt_i], now_ns) {
                enter_closing_stage(slot, now_ns);
            }
            return;
        }
    }
    var is_acme = false;
    if snap.acme_alpn_certs.len > 0 && !worker_has_openssl_server_ctx(w, slot.listener_idx) {
        let alpn_st = dataplane::peek_client_hello_is_acme_alpn_reasm(raw, w.tx_wire_scratch[..]);
        if alpn_st == dataplane::ClientHelloPeekStatus.NeedMore {
            handle_sni_peek_need_more(w, slot, raw_len, now_ns);
            return;
        }
        if alpn_st == dataplane::ClientHelloPeekStatus.Invalid {
            enter_closing_stage(slot, now_ns);
            return;
        }
        is_acme = alpn_st == dataplane::ClientHelloPeekStatus.Found;
    }
    if !begin_server_tls_stage(
        w, snap, slot, slot.listener_idx, is_acme, now_ns, if ok_sni { sni_buf[..] } else { "" },
    ) {
        enter_closing_stage(slot, now_ns);
    }
}

fn resolve_server_sni_creds(
    snap: const state::RuntimeSnapshot&,
    slot: const dataplane::ConnSlot&,
    sni:  const u8[:],
) -> server::SniCredentials, bool {
    if slot.is_acme_alpn_tls {
        return state::resolve_acme_alpn_cert(snap, sni);
    }
    let creds, ok = server::resolve_sni_registry(snap.sni, sni);
    if ok { return creds, true; }
    let li = slot.listener_idx as i64;
    guard li >= 0 && li < snap.listeners.len else {
        return server::SniCredentials { .. }, false;
    }
    return state::resolve_default_listener_cert(snap, slot.listener_idx);
}

fn apply_server_sni_credentials(
    snap: const state::RuntimeSnapshot&,
    slot: dataplane::ConnSlot&,
) -> bool {
    let sni = tls::tls_endpoint_client_sni(slot.client_tls);
    let creds, ok = resolve_server_sni_creds(snap, slot, sni[..]);
    guard ok else { return false; };
    let set_st = tls::tls_endpoint_set_server_credentials_pem(
        slot.client_tls, creds.cert_pem, creds.key_pem,
    );
    return set_st == tls::TlsBackendStatus.Ok;
}

fn step_server_tls_handshake_iter(
    w:    dataplane::WorkerRuntime&,
    snap: const state::RuntimeSnapshot&,
    slot: dataplane::ConnSlot&,
) -> i32 {
    let ti = slot.client_tls_buf_idx as i64;
    guard ti >= 0 && ti < w.tls_bufs.len else { return -1; }
    let tb .= w.tls_bufs[ti];
    let hs = tls::tls_endpoint_step_handshake(slot.client_tls);
    slot.client_tls_wire_pending = true;
    if hs == tls::TlsBackendStatus.NeedSniCredentials {
        if !apply_server_sni_credentials(snap, slot) {
            let _ = drain_tls_to_wire_buf(
                slot.client_tls, tb.tx, w.io_scratch[..], slot.client_tls_wire_pending,
            );
            return -1;
        }
        return 2;
    }
    guard drain_tls_to_wire_buf(
        slot.client_tls, tb.tx, w.io_scratch[..], slot.client_tls_wire_pending,
    ) && flush_raw_wire_buf(slot.client_fd, tb.tx) else {
        return -1;
    }
    if tb.rx.len > 0 && !pump_client_tls_handshake_rx(w, slot) {
        return -1;
    }
    if tls::tls_endpoint_is_established(slot.client_tls) {
        return 1;
    }
    return if is_tls_rx_recoverable(hs) { 0 } else { -1 };
}

fn maybe_enter_h2_multiplex(
    snap:   const state::RuntimeSnapshot&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) -> bool {
    let li = slot.listener_idx as i64;
    guard li >= 0 && li < snap.listeners.len else { return false; }
    guard snap.listeners[li].enable_h2 else { return false; }
    let alpn = tls::tls_endpoint_selected_alpn(slot.client_tls);
    guard alpn[..] == "h2" else { return false; }
    let sess = http2::h2_edge_open(
        dataplane::H2_EDGE_MAX_STREAMS_CAP, dataplane::H2_EDGE_INIT_WINDOW_BYTES,
    );
    guard sess.slot_idx >= 0 else {
        enter_closing_stage(slot, now_ns);
        return true;
    }
    slot.stage = dataplane::ConnStage.H2Multiplex;
    slot.h2_sess = sess;
    slot.h2_needs_step = true;
    slot.deadline_ns = calc_deadline_ns(now_ns, dataplane::CONN_DEFAULT_READ_MS);
    return true;
}

fn pump_server_tls_handshake_io(
    w:    dataplane::WorkerRuntime&,
    slot: dataplane::ConnSlot&,
) -> bool {
    guard ensure_conn_client_tls_buf(w, slot) else { return false; }
    let ti = slot.client_tls_buf_idx as i64;
    guard ti >= 0 && ti < w.tls_bufs.len else { return false; }
    return flush_raw_wire_buf(slot.client_fd, w.tls_bufs[ti].tx) &&
        pump_client_tls_handshake_rx(w, slot);
}

fn capture_slot_verified_client_cert(
    w:    dataplane::WorkerRuntime&,
    snap: const state::RuntimeSnapshot&,
    slot: dataplane::ConnSlot&,
) {
    let li = slot.listener_idx as i64;
    guard li >= 0 && li < snap.listeners.len else { return; }
    let lcfg .= snap.listeners[li];
    let sni = tls::tls_endpoint_client_sni(slot.client_tls);
    guard resolve_effective_client_cert_header(lcfg, sni[..]) else { return; }
    let der, ok_der = tls::tls_endpoint_peer_cert_der(slot.client_tls);
    guard ok_der && der.len > 0 && der.len <= http::CLIENT_CERT_MAX_DER_LEN else { return; }
    let _ = store_slot_client_cert_der(w, slot, der[..]);
}

fn step_stage_tls_handshake(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) {
    guard pump_server_tls_handshake_io(w, slot) else {
        enter_closing_stage(slot, now_ns);
        return;
    }
    for _ in 6 {
        let rc = step_server_tls_handshake_iter(w, snap, slot);
        if rc == 2 { continue; }
        if rc == 1 {
            slot.last_active_ns = now_ns;
            capture_slot_verified_client_cert(w, snap, slot);
            let sni = tls::tls_endpoint_client_sni(slot.client_tls);
            let _ = slot.client_tls_sni.try_set(sni[..]);
            slot.client_tls_sni_cached = true;
            if !maybe_enter_h2_multiplex(snap, slot, now_ns) {
                slot.stage = dataplane::ConnStage.ReadClientHead;
                slot.deadline_ns = calc_deadline_ns(now_ns, dataplane::CONN_DEFAULT_READ_MS);
                release_idle_client_tls_buf_if_empty(w, slot);
            }
            return;
        }
        if rc == 0 { break; }
        enter_closing_stage(slot, now_ns);
        return;
    }
    if is_tls_handshake_eof_stalled(
        slot.client_tls, slot.client_eof, tls_side_rx_len(w, slot.client_tls_buf_idx),
    ) {
        enter_closing_stage(slot, now_ns);
    }
}

fn handle_non_forward_decision(
    w:      dataplane::WorkerRuntime&,
    snap:   const state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) {
    let bi = slot.h1_buf_idx as i64;
    guard bi >= 0 && bi < w.h1_bufs.len else {
        enter_closing_stage(slot, now_ns);
        return;
    }
    let keep_clean_local = w.h1_bufs[bi].req_head.keep_alive &&
        !snap.is_draining &&
        dec.status_code < 400 &&
        w.h1_bufs[bi].req_head.body_mode == proxy::StreamBodyMode.FixedLength &&
        w.h1_bufs[bi].req_head.content_length == 0;
    let r_name = resolve_snapshot_route_name(snap, dec.route_idx);
    let p_name = resolve_snapshot_pool_name(snap, dec.pool_idx);
    let l_name = resolve_listener_name(snap, slot.listener_idx, slot.listener_name[..]);
    let h1 .= w.h1_bufs[bi];
    var m_buf:   u8[..16]  = [];
    var uri_buf: u8[..256] = [];
    if state::should_emit_access_log(snap.runtime.log_level[..], dec.status_code, true) {
        set_bounded_log_str(m_buf, h1.req_head.method[..]);
        set_bounded_log_str(uri_buf, h1.req_head.uri[..]);
    }
    guard h1.client_tx.try_append(dec.response_wire[..]) else {
        slot.access_logged = true;
        emit_access_log(
            w, snap, state::AccessLogProto.Http1, l_name, slot.client_ip[..],
            m_buf[..], uri_buf[..], dec.status_code,
            r_name, p_name, "", slot.bytes_sent, slot.req_start_ns, now_ns, "tx_overflow",
        );
        enter_closing_stage(slot, now_ns);
        return;
    }
    slot.bytes_sent = core::add_sat_u64(slot.bytes_sent, dec.response_wire.len as u64);
    slot.access_logged = true;
    emit_access_log(
        w, snap, state::AccessLogProto.Http1, l_name, slot.client_ip[..],
        m_buf[..], uri_buf[..], dec.status_code,
        r_name, p_name, "", slot.bytes_sent, slot.req_start_ns, now_ns,
        resolve_local_err_code(dec.action, dec.status_code),
    );
    if dec.status_code == 429 && dec.route_idx >= 0 {
        emit_slot_telemetry(
            w, dec.pool_idx, -1, slot.req_start_ns, 429,
            dataplane::TelemetryOutcomeFlag.RateLimited, 0, now_ns,
        );
    }
    slot.reenter_keepalive = keep_clean_local;
    slot.close_after_client_tx = !keep_clean_local;
    enter_closing_stage(slot, now_ns);
}

fn dispatch_forward_upstream(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) {
    let bi = slot.h1_buf_idx as i64;
    guard bi >= 0 && bi < w.h1_bufs.len else {
        enter_closing_stage(slot, now_ns);
        return;
    }
    let h1 .= w.h1_bufs[bi];
    if snap.is_draining {
        let live_cur = dataplane::worker_live_target_conns(w, dec.pool_idx, dec.target_idx);
        sync_pool_target_active_count(snap, dec.pool_idx, dec.target_idx, live_cur);
        let _ = queue_slot_local_error(w, snap, dec, slot, 503, "Service Unavailable");
        let l_name = resolve_listener_name(snap, slot.listener_idx, slot.listener_name[..]);
        var m_buf:   u8[..16]  = [];
        var uri_buf: u8[..256] = [];
        set_bounded_log_str(m_buf, h1.req_head.method[..]);
        set_bounded_log_str(uri_buf, h1.req_head.uri[..]);
        slot.access_logged = true;
        emit_access_log(
            w, snap, state::AccessLogProto.Http1, l_name, slot.client_ip[..],
            m_buf[..], uri_buf[..], 503,
            resolve_snapshot_route_name(snap, dec.route_idx),
            resolve_snapshot_pool_name(snap, dec.pool_idx),
            "", slot.bytes_sent, slot.req_start_ns, now_ns, "draining",
        );
        slot.close_after_client_tx = true;
        enter_closing_stage(slot, now_ns);
        return;
    }
    let pi = dec.pool_idx as i64;
    let ri = dec.route_idx as i64;
    let ti = dec.target_idx as i64;
    guard pi >= 0 && pi < snap.pools.len && ri >= 0 && ri < snap.routes.len else {
        let _ = queue_slot_local_error(w, snap, dec, slot, 502, "Bad Gateway");
        emit_h1_slot_access_log(w, snap, slot, 502, "bad_gateway", now_ns);
        slot.close_after_client_tx = true;
        enter_closing_stage(slot, now_ns);
        return;
    }
    let pool_ref .= snap.pools[pi];
    guard ti >= 0 && ti < pool_ref.target_ids.len else {
        let _ = queue_slot_local_error(w, snap, dec, slot, 502, "Bad Gateway");
        emit_h1_slot_access_log(w, snap, slot, 502, "bad_gateway", now_ns);
        slot.close_after_client_tx = true;
        enter_closing_stage(slot, now_ns);
        return;
    }
    let rcfg .= snap.routes[ri];
    let tid .= pool_ref.target_ids[ti];
    slot.pool_idx = dec.pool_idx;
    slot.target_idx = dec.target_idx;
    slot.route_idx = dec.route_idx;
    slot.indices_orphaned = false;
    let _ = slot.pool_name.try_set(pool_ref.name[..]);
    let _ = slot.target_id.try_set(tid[..]);
    let _ = slot.route_name.try_set(rcfg.name[..]);
    slot.counted_target_active = true;
    slot.tried_target_mask = core::shl_sat_u64(1, dec.target_idx as u32) as u16;
    if pi < dataplane::TARGET_INDEX_CAP && ti < dataplane::TARGET_INDEX_CAP {
        let cur = w.target_active_conns[pi][ti];
        w.target_active_conns[pi][ti] = core::add_sat_i64(cur, 1) as i32;
    }

    let req_body_mode = w.h1_bufs[bi].req_head.body_mode;
    let req_cl = w.h1_bufs[bi].req_head.content_length;
    let req_ka = w.h1_bufs[bi].req_head.keep_alive;
    slot.max_body_bytes = rcfg.max_body_bytes;
    if req_body_mode == proxy::StreamBodyMode.FixedLength &&
        slot.max_body_bytes > 0 && req_cl > slot.max_body_bytes {
        release_slot_target_active(w, snap, slot);
        let live_after = dataplane::worker_live_target_conns(w, slot.pool_idx, slot.target_idx);
        let _ = queue_slot_local_error(w, snap, dec, slot, 413, "Content Too Large");
        emit_h1_slot_access_log(w, snap, slot, 413, "body_too_large", now_ns);
        emit_slot_telemetry(
            w, slot.pool_idx, slot.target_idx, slot.req_start_ns, 413,
            dataplane::TelemetryOutcomeFlag.Normal, live_after, now_ns,
        );
        slot.close_after_client_tx = true;
        enter_closing_stage(slot, now_ns);
        return;
    }

    guard w.h1_bufs[bi].upstream_tx.try_append(dec.upstream_head[..]) else {
        release_slot_target_active(w, snap, slot);
        let live_after = dataplane::worker_live_target_conns(w, slot.pool_idx, slot.target_idx);
        let _ = queue_slot_local_error(w, snap, dec, slot, 502, "Bad Gateway");
        emit_h1_slot_access_log(w, snap, slot, 502, "upstream_tx_full", now_ns);
        emit_slot_telemetry(
            w, slot.pool_idx, slot.target_idx, slot.req_start_ns, 502,
            dataplane::TelemetryOutcomeFlag.Normal, live_after, now_ns,
        );
        slot.close_after_client_tx = true;
        enter_closing_stage(slot, now_ns);
        return;
    }
    slot.allow_retry_connect = dec.allow_retry_connect;
    retry_budget_record_request(w, snap, dec.pool_idx, now_ns);
    slot.max_retries = rcfg.retry_idempotent_on_connect_fail;
    slot.retry_count = 0;
    slot.interim_1xx_count = 0;
    slot.upstream_wrote_any = false;
    slot.resp_head_parsed = false;
    slot.resp_head_sent = false;
    slot.client_keep_alive = req_ka && !snap.is_draining;
    slot.upstream_keep_alive = false;
    slot.is_ws_upgrade = dec.is_ws_upgrade;
    slot.disable_buffering = dec.disable_buffering;
    slot.req_body_bytes_relayed = 0;
    slot.req_mode = req_body_mode;
    slot.resp_mode = proxy::StreamBodyMode.UntilEof;
    slot.req_remaining = if req_body_mode == proxy::StreamBodyMode.FixedLength { max(req_cl, 0) } else { 0 };
    slot.resp_remaining = 0;
    slot.req_done = req_body_mode == proxy::StreamBodyMode.FixedLength && req_cl == 0;
    slot.resp_done = false;
    if !slot.req_done {
        let ridx, ok_r = alloc_relay_buf(w);
        guard ok_r && ridx >= 0 && ridx < w.relay_bufs.len else {
            release_slot_target_active(w, snap, slot);
            enter_closing_stage(slot, now_ns);
            return;
        }
        slot.relay_buf_idx = ridx;
        init_relay_buf_in_place(
            w.relay_bufs[ridx], req_body_mode, req_cl, proxy::StreamBodyMode.UntilEof, 0,
        );
    }
    let c_ms = resolve_pool_timeout_ms(snap, slot, dataplane::PoolTimeoutKind.Connect);
    slot.deadline_ns = calc_deadline_ns(now_ns, c_ms);
    slot.stage = dataplane::ConnStage.ConnectUpstream;
}

fn reject_client_head_error(
    w:           dataplane::WorkerRuntime&,
    snap:        const state::RuntimeSnapshot&,
    dec:         dataplane::CoreDecision&,
    slot:        dataplane::ConnSlot&,
    status_code: i32,
    now_ns:      u64,
) {
    if slot.head_4k_buf_idx >= 0 { free_head_4k_buf(w, slot.head_4k_buf_idx); }
    if slot.head_64k_buf_idx >= 0 { free_head_64k_buf(w, slot.head_64k_buf_idx); }
    let sc = if status_code > 0 { status_code } else { 400 };
    let _ = queue_slot_local_error(w, snap, dec, slot, sc, rfc::status_phrase(sc));
    emit_h1_slot_access_log(
        w, snap, slot, sc, resolve_local_err_code(dataplane::CoreAction.RespondError, sc), now_ns,
    );
    slot.close_after_client_tx = true;
    enter_closing_stage(slot, now_ns);
}

enum HeadBufSource {
    H1Rx,
    Head4k,
    Head64k,
}

fn handle_incomplete_client_head(
    w:       dataplane::WorkerRuntime&,
    slot:    dataplane::ConnSlot&,
    eff_max: i64,
    now_ns:  u64,
) {
    if slot.client_eof {
        enter_closing_stage(slot, now_ns);
        return;
    }
    let b4 = slot.head_4k_buf_idx as i64;
    if slot.h1_buf_idx < 0 && slot.head_64k_buf_idx < 0 && b4 >= 0 && b4 < w.head_4k_bufs.len &&
        w.head_4k_bufs[b4].data.len >= w.head_4k_bufs[b4].data.cap &&
        eff_max > w.head_4k_bufs[b4].data.cap {
        guard promote_conn_head_4k_to_64k(w, slot) else {
            enter_closing_stage(slot, now_ns);
            return;
        }
    }
    if !slot.client_tls_more_in {
        release_idle_client_tls_buf_if_empty(w, slot);
    }
}

fn peek_client_head_raw_slice(
    w:    const dataplane::WorkerRuntime&,
    slot: const dataplane::ConnSlot&,
) -> const u8[:] {
    let bi = slot.h1_buf_idx as i64;
    if bi >= 0 && bi < w.h1_bufs.len {
        return w.h1_bufs[bi].client_rx[..];
    }
    let b64 = slot.head_64k_buf_idx as i64;
    if b64 >= 0 && b64 < w.head_64k_bufs.len {
        return w.head_64k_bufs[b64].data[..];
    }
    let b4 = slot.head_4k_buf_idx as i64;
    if b4 >= 0 && b4 < w.head_4k_bufs.len {
        return w.head_4k_bufs[b4].data[..];
    }
    return "";
}

fn consume_parsed_head_bytes_into_h1(
    w:        dataplane::WorkerRuntime&,
    slot:     dataplane::ConnSlot&,
    src:      HeadBufSource,
    body_off: i64,
) -> bool {
    let bi = slot.h1_buf_idx as i64;
    guard bi >= 0 && bi < w.h1_bufs.len else { return false; }
    if src == HeadBufSource.Head64k {
        let b64 = slot.head_64k_buf_idx as i64;
        guard b64 >= 0 && b64 < w.head_64k_bufs.len else { return false; }
        let b64_buf .= w.head_64k_bufs[b64].data;
        let rem = b64_buf.len;
        if body_off >= 0 && body_off < rem {
            let tail_len = rem - body_off;
            let take = min(tail_len, w.h1_bufs[bi].client_rx.cap);
            guard take > 0 && w.h1_bufs[bi].client_rx.try_set(
                b64_buf[body_off..(body_off + take)],
            ) else {
                return false;
            }
            if take < tail_len {
                // Keep unread body tail in head_64k_buf so `pump_client_rx` drains it before socket reads.
                b64_buf.compact_wire_buffer(body_off + take);
                return true;
            }
        }
        free_head_64k_buf(w, slot.head_64k_buf_idx);
        return true;
    }
    if src == HeadBufSource.Head4k {
        let b4 = slot.head_4k_buf_idx as i64;
        guard b4 >= 0 && b4 < w.head_4k_bufs.len else { return false; }
        let rem = w.head_4k_bufs[b4].data.len;
        if body_off >= 0 && body_off < rem {
            guard w.h1_bufs[bi].client_rx.try_set(w.head_4k_bufs[b4].data[body_off..rem]) else {
                return false;
            }
        }
        free_head_4k_buf(w, slot.head_4k_buf_idx);
        return true;
    }
    w.h1_bufs[bi].client_rx.compact_wire_buffer(body_off);
    return true;
}

fn active_client_head_source(slot: const dataplane::ConnSlot&) -> HeadBufSource {
    if slot.h1_buf_idx >= 0 { return HeadBufSource.H1Rx; }
    if slot.head_64k_buf_idx >= 0 { return HeadBufSource.Head64k; }
    return HeadBufSource.Head4k;
}

fn select_client_head_slice(
    w:        const dataplane::WorkerRuntime&,
    slot:     const dataplane::ConnSlot&,
    head_src: HeadBufSource,
    bi:       i64,
) -> const u8[:] {
    if head_src == HeadBufSource.Head64k {
        let b64 = slot.head_64k_buf_idx as i64;
        if b64 >= 0 && b64 < w.head_64k_bufs.len {
            return w.head_64k_bufs[b64].data[..];
        }
        return "";
    }
    if head_src == HeadBufSource.Head4k {
        let b4 = slot.head_4k_buf_idx as i64;
        if b4 >= 0 && b4 < w.head_4k_bufs.len {
            return w.head_4k_bufs[b4].data[..];
        }
        return "";
    }
    if bi >= 0 && bi < w.h1_bufs.len {
        return w.h1_bufs[bi].client_rx[..];
    }
    return "";
}

fn step_stage_read_client_head(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) {
    let li = slot.listener_idx as i64;
    guard li >= 0 && li < snap.listeners.len else {
        enter_closing_stage(slot, now_ns);
        return;
    }
    let eff_max = if snap.runtime.max_header_bytes > 0 {
        min(snap.runtime.max_header_bytes, config::MAX_HEADER_BYTES_LIMIT)
    } else {
        config::MAX_HEADER_BYTES_LIMIT
    };
    let raw_pre = peek_client_head_raw_slice(w, slot);
    if raw_pre.len == 0 {
        if slot.client_eof { enter_closing_stage(slot, now_ns); }
        return;
    }
    let _, _, loc_st, loc_err = locate_h1_request_head(raw_pre, eff_max);
    if loc_st == dataplane::H1_PARSE_INCOMPLETE {
        handle_incomplete_client_head(w, slot, eff_max, now_ns);
        return;
    }
    if loc_st == dataplane::H1_PARSE_ERROR {
        reject_client_head_error(w, snap, dec, slot, loc_err, now_ns);
        return;
    }

    let head_src = active_client_head_source(slot);
    guard ensure_conn_h1_buf(w, slot) else {
        enter_closing_stage(slot, now_ns);
        return;
    }
    let bi = slot.h1_buf_idx as i64;
    guard bi >= 0 && bi < w.h1_bufs.len else {
        enter_closing_stage(slot, now_ns);
        return;
    }
    let raw = select_client_head_slice(w, slot, head_src, bi);
    var req_arena = http::OverflowArena { .. };
    defer http::reset_overflow_arena(req_arena);
    var body_off: i64 = 0;
    let parse_rc = dataplane::parse_http1_request_head_spill(
        raw,
        snap.runtime.max_header_bytes,
        slot.client_ip[..],
        slot.has_client_tls,
        w.h1_bufs[bi].req_head,
        req_arena,
        body_off,
        snap.runtime.max_uri_bytes,
        snap.runtime.max_header_value_bytes,
    );
    if parse_rc == dataplane::H1_PARSE_INCOMPLETE {
        handle_incomplete_client_head(w, slot, eff_max, now_ns);
        return;
    }
    if parse_rc == dataplane::H1_PARSE_ERROR {
        reject_client_head_error(w, snap, dec, slot, w.h1_bufs[bi].req_head.error_status, now_ns);
        return;
    }
    if slot.has_client_tls {
        let _ = w.h1_bufs[bi].req_head.tls_sni.try_set(resolve_client_tls_sni(slot));
    }
    guard consume_parsed_head_bytes_into_h1(w, slot, head_src, body_off) else {
        enter_closing_stage(slot, now_ns);
        return;
    }
    slot.req_start_ns = now_ns;
    slot.last_active_ns = now_ns;
    guard li < snap.listeners.len else {
        enter_closing_stage(slot, now_ns);
        return;
    }
    let spill = SpillSliceView {
        entries: req_arena.spill_entries[..],
        raw:     req_arena.spill_raw[..],
    };
    let client_cert_der = slot_client_cert_der_slice(w, slot);
    let _ = evaluate_request_core_slices(
        snap, w.limiters, snap.listeners[li], w.h1_bufs[bi].req_head,
        spill, now_ns, dec, client_cert_der,
    );
    if dec.action != dataplane::CoreAction.ForwardUpstream {
        handle_non_forward_decision(w, snap, dec, slot, now_ns);
        return;
    }
    dispatch_forward_upstream(w, snap, dec, slot, now_ns);
}

fn init_tcp_stream_accept_slot(
    w:            dataplane::WorkerRuntime&,
    snap:         const state::RuntimeSnapshot&,
    slot:         dataplane::ConnSlot&,
    listener_idx: i32,
    now_ns:       u64,
) -> bool {
    let li = listener_idx as i64;
    guard !snap.is_draining && li >= 0 && li < snap.listeners.len else {
        return false;
    }
    let lcfg .= snap.listeners[li];
    let p_idx = state::find_snapshot_pool_index(snap, lcfg.tcp_pool[..]);
    let pi = p_idx as i64;
    guard pi >= 0 && pi < snap.pools.len else { return false; }
    let pool .= snap.pools[pi];
    let now_ms = calc_eff_now_ms(now_ns);
    let worker_cap = calc_worker_target_cap(pool.max_conns_per_target, snap.runtime.workers);
    guard has_selectable_target_masked(pool.cluster, 0, worker_cap, now_ms) else { return false; }
    guard ensure_conn_tunnel_buf(w, slot) else { return false; }
    let tbi = slot.tunnel_buf_idx as i64;
    guard tbi >= 0 && tbi < w.tunnel_bufs.len else { return false; }

    slot.is_tcp_stream = true;
    slot.send_proxy_v2 = lcfg.proxy_protocol_v2;
    slot.tcp_dst_port = lcfg.bind_port;
    slot.pool_idx = p_idx;
    slot.target_idx = -1;
    slot.route_idx = -1;
    slot.indices_orphaned = false;
    let _ = slot.pool_name.try_set(pool.name[..]);
    let _ = w.tunnel_bufs[tbi].req_head.method.try_set("TCP");
    slot.upstream_keep_alive = false;
    slot.client_keep_alive = false;
    slot.allow_retry_connect = true;
    slot.max_retries = 2;
    slot.req_start_ns = now_ns;
    retry_budget_record_request(w, snap, p_idx, now_ns);
    let c_ms = resolve_pool_timeout_ms_by_idx(snap, p_idx, false, dataplane::PoolTimeoutKind.Connect);
    slot.deadline_ns = calc_deadline_ns(now_ns, c_ms);
    slot.stage = dataplane::ConnStage.ConnectUpstream;
    return true;
}

fn select_tcp_stream_target(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) -> bool {
    let pi = slot.pool_idx as i64;
    guard !slot.indices_orphaned && pi >= 0 && pi < snap.pools.len else {
        return false;
    }
    let pool_cfg .= snap.pools[pi];
    let worker_cap = calc_worker_target_cap(pool_cfg.max_conns_per_target, snap.runtime.workers);
    var hash_key: u8[..64] = [];
    if pool_cfg.cluster.policy == proxy::LbPolicy.ConsistentHash {
        let key_in: const u8[:] = if slot.client_ip.len > 0 { slot.client_ip[..] } else { "unknown" };
        let _ = hash_key.try_set(key_in);
    }
    let now_ms = calc_eff_now_ms(now_ns);
    let chosen, ok_sel = select_masked_cluster_target(
        pool_cfg.cluster, slot.tried_target_mask, worker_cap, hash_key[..], now_ms,
    );
    let ti = chosen as i64;
    guard ok_sel && ti >= 0 && ti < pool_cfg.cluster.targets.len &&
        ti < pool_cfg.target_ids.len else {
        return false;
    }

    slot.target_idx = chosen;
    let tid .= pool_cfg.target_ids[ti];
    let _ = slot.target_id.try_set(tid[..]);
    slot.counted_target_active = true;
    slot.tried_target_mask |= core::shl_sat_u64(1, chosen as u32) as u16;
    if pi < dataplane::TARGET_INDEX_CAP && ti < dataplane::TARGET_INDEX_CAP {
        let cur = w.target_active_conns[pi][ti];
        let nxt = core::add_sat_i64(cur, 1) as i32;
        w.target_active_conns[pi][ti] = nxt;
        sync_pool_target_active_count(snap, slot.pool_idx, chosen, nxt);
        emit_slot_telemetry(
            w, slot.pool_idx, chosen, slot.req_start_ns, 0,
            dataplane::TelemetryOutcomeFlag.Normal, nxt, now_ns,
        );
    }
    return true;
}

fn enter_tcp_stream_tunnel(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) {
    slot.upstream_keep_alive = false;
    slot.client_keep_alive = false;
    guard ensure_conn_tunnel_buf(w, slot) else {
        close_slot_upstream(w, snap, slot, dataplane::UpstreamEndMode.AbortFailure, now_ns);
        enter_closing_stage(slot, now_ns);
        return;
    }
    let tbi = slot.tunnel_buf_idx as i64;
    if slot.send_proxy_v2 {
        guard tbi >= 0 && tbi < w.tunnel_bufs.len && dataplane::encode_proxy_protocol_v2(
            slot.client_ip[..], slot.tcp_dst_port, w.tunnel_bufs[tbi].upstream_tx,
        ) else {
            emit_h1_slot_access_log(w, snap, slot, 502, "proxy_v2_overflow", now_ns);
            close_slot_upstream(w, snap, slot, dataplane::UpstreamEndMode.AbortFailure, now_ns);
            enter_closing_stage(slot, now_ns);
            return;
        }
    }
    let ridx, ok_r = alloc_relay_buf(w);
    guard ok_r && ridx >= 0 && ridx < w.relay_bufs.len else {
        close_slot_upstream(w, snap, slot, dataplane::UpstreamEndMode.AbortFailure, now_ns);
        enter_closing_stage(slot, now_ns);
        return;
    }
    slot.relay_buf_idx = ridx;
    slot.resp_head_parsed = true;
    slot.resp_head_sent = true;
    slot.last_resp_status = 200;
    slot.req_mode = proxy::StreamBodyMode.RawTunnel;
    slot.resp_mode = proxy::StreamBodyMode.RawTunnel;
    init_relay_buf_in_place(
        w.relay_bufs[ridx], proxy::StreamBodyMode.RawTunnel, 0, proxy::StreamBodyMode.RawTunnel, 0,
    );
    let pi = slot.pool_idx as i64;
    let ti = slot.target_idx as i64;
    if !slot.indices_orphaned && pi >= 0 && pi < snap.pools.len &&
        ti >= 0 && ti < snap.pools[pi].cluster.targets.len {
        proxy::record_upstream_success(snap.pools[pi].cluster, slot.target_idx);
        record_pool_target_outlier_result(w, snap, slot.pool_idx, slot.target_idx, false, now_ns);
        let live = dataplane::worker_live_target_conns(w, slot.pool_idx, slot.target_idx);
        emit_slot_telemetry(
            w, slot.pool_idx, slot.target_idx, slot.req_start_ns, 200,
            dataplane::TelemetryOutcomeFlag.Normal, live, now_ns,
        );
    }
    slot.stage = dataplane::ConnStage.WsTunnel;
    let idle_ms = resolve_pool_timeout_ms(snap, slot, dataplane::PoolTimeoutKind.Idle);
    slot.deadline_ns = calc_deadline_ns(now_ns, idle_ms);
}

fn try_select_tcp_stream_retry(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) -> bool {
    let tbi = slot.tunnel_buf_idx as i64;
    if tbi >= 0 && tbi < w.tunnel_bufs.len { w.tunnel_bufs[tbi].upstream_tx.clear(); }
    let bi = slot.h1_buf_idx as i64;
    if bi >= 0 && bi < w.h1_bufs.len { w.h1_bufs[bi].upstream_tx.clear(); }
    slot.target_idx = -1;
    return select_tcp_stream_target(w, snap, slot, now_ns);
}

fn handle_upstream_connect_failure(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) {
    let failed_pool = slot.pool_idx;
    let failed_target = slot.target_idx;
    let was_orphaned = slot.indices_orphaned;
    close_slot_upstream(w, snap, slot, dataplane::UpstreamEndMode.AbortFailure, now_ns);
    let pi = failed_pool as i64;
    let ti = failed_target as i64;
    if !was_orphaned && pi >= 0 && pi < snap.pools.len &&
        ti >= 0 && ti < snap.pools[pi].cluster.targets.len {
        record_upstream_passive_failure(w, snap, failed_pool, failed_target, now_ns);
    }

    let live_after = dataplane::worker_live_target_conns(w, failed_pool, failed_target);
    let can_retry = !was_orphaned &&
        slot.allow_retry_connect &&
        !slot.upstream_wrote_any &&
        slot.retry_count < slot.max_retries;
    if can_retry {
        let retry_ok = if slot.is_tcp_stream {
            retry_budget_try_consume(w, snap, failed_pool, now_ns) &&
                try_select_tcp_stream_retry(w, snap, slot, now_ns)
        } else {
            dataplane::select_retry_upstream_target(w, snap, slot, now_ns)
        };
        if retry_ok {
            emit_slot_telemetry(
                w, failed_pool, failed_target, slot.req_start_ns, 0,
                dataplane::TelemetryOutcomeFlag.PassiveFailure, live_after, now_ns,
            );
            slot.retry_count = core::add_sat_u64(slot.retry_count, 1) as u8;
            let c_ms = resolve_pool_timeout_ms(snap, slot, dataplane::PoolTimeoutKind.Connect);
            slot.deadline_ns = calc_deadline_ns(now_ns, c_ms);
            slot.stage = dataplane::ConnStage.ConnectUpstream;
            return;
        }
    }

    if !was_orphaned {
        emit_slot_telemetry(
            w, failed_pool, failed_target, slot.req_start_ns, 502,
            dataplane::TelemetryOutcomeFlag.PassiveFailure, live_after, now_ns,
        );
    }
    emit_h1_slot_access_log(w, snap, slot, 502, "upstream_connect_fail", now_ns);
    if !slot.is_tcp_stream {
        let _ = queue_slot_local_error(w, snap, dec, slot, 502, "Bad Gateway");
        slot.close_after_client_tx = true;
    }
    enter_closing_stage(slot, now_ns);
}

fn finish_upstream_tcp_connect(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    dec:      dataplane::CoreDecision&,
    slot:     dataplane::ConnSlot&,
    target:   const proxy::UpstreamTarget&,
    write_ms: u64,
    now_ns:   u64,
) {
    slot.upstream_writable = false;
    if slot.is_tcp_stream {
        enter_tcp_stream_tunnel(w, snap, slot, now_ns);
        return;
    }
    if target.use_tls {
        let ep, ok_tls = open_client_tls_for_target(w, target);
        if !ok_tls {
            handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
            return;
        }
        let tbi, ok_tb = alloc_tls_side_buf(w);
        if !ok_tb {
            tls::tls_endpoint_close(ep);
            handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
            return;
        }
        slot.has_upstream_tls = true;
        slot.upstream_tls = ep;
        slot.upstream_tls_buf_idx = tbi;
        slot.upstream_tls_wire_pending = false;
        slot.stage = dataplane::ConnStage.UpstreamTlsHandshake;
    } else {
        slot.stage = dataplane::ConnStage.SendUpstreamHead;
    }
    slot.deadline_ns = calc_deadline_ns(
        now_ns, if write_ms > 0 { write_ms } else { dataplane::CONN_DEFAULT_WRITE_MS },
    );
}

fn begin_fresh_upstream_dial(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    dec:      dataplane::CoreDecision&,
    conn_idx: i32,
    slot:     dataplane::ConnSlot&,
    target:   const proxy::UpstreamTarget&,
    write_ms: u64,
    now_ns:   u64,
) {
    if !slot.is_tcp_stream {
        let pooled_fd, pooled_cid, pool_hit = try_acquire_pooled_upstream(
            w, target, dataplane::UpstreamOwnerKind.H1Conn, conn_idx, now_ns,
        );
        if pool_hit && attach_pooled_upstream_to_slot(w, slot, pooled_fd, pooled_cid) {
            slot.stage = dataplane::ConnStage.SendUpstreamHead;
            slot.deadline_ns = calc_deadline_ns(
                now_ns, if write_ms > 0 { write_ms } else { dataplane::CONN_DEFAULT_WRITE_MS },
            );
            return;
        }
    }
    var cstate: i32 = 0;
    let fd = net::tcp_connect_begin(target.host[..], target.port, cstate);
    if fd <= 0 || cstate < 0 {
        handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
        return;
    }
    let _ = net::tcp_set_nonblocking(fd, true);
    let _ = net::tcp_set_nodelay(fd, true);
    slot.upstream_fd = fd;
    slot.upstream_pool_conn_id = -1;
    if cstate == 0 {
        finish_upstream_tcp_connect(w, snap, dec, slot, target, write_ms, now_ns);
    }
}

fn step_stage_connect_upstream(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    dec:      dataplane::CoreDecision&,
    conn_idx: i32,
    slot:     dataplane::ConnSlot&,
    now_ns:   u64,
) {
    let pi = slot.pool_idx as i64;
    guard !slot.indices_orphaned && pi >= 0 && pi < snap.pools.len else {
        handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
        return;
    }
    if slot.is_tcp_stream && slot.target_idx < 0 {
        guard select_tcp_stream_target(w, snap, slot, now_ns) else {
            emit_h1_slot_access_log(w, snap, slot, 503, "no_target", now_ns);
            enter_closing_stage(slot, now_ns);
            return;
        }
    }
    guard pi < snap.pools.len else {
        handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
        return;
    }
    let pool_cfg .= snap.pools[pi];
    let ti = slot.target_idx as i64;
    guard ti >= 0 && ti < pool_cfg.cluster.targets.len else {
        handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
        return;
    }
    let target .= pool_cfg.cluster.targets[ti];
    let w_ms = pool_cfg.timeouts.write_ms;
    slot.upstream_use_tls = target.use_tls;

    if slot.upstream_fd < 0 {
        begin_fresh_upstream_dial(w, snap, dec, conn_idx, slot, target, w_ms, now_ns);
        return;
    }
    if slot.upstream_err || slot.upstream_hup {
        handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
        return;
    }
    if slot.upstream_writable {
        let poll_rc = net::tcp_connect_poll(slot.upstream_fd);
        if poll_rc < 0 {
            handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
        } else if poll_rc == 0 {
            finish_upstream_tcp_connect(w, snap, dec, slot, target, w_ms, now_ns);
        }
    }
}

fn step_upstream_tls_handshake_iter(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) -> i32 {
    let ti = slot.upstream_tls_buf_idx as i64;
    guard ti >= 0 && ti < w.tls_bufs.len else { return -1; }
    let tb .= w.tls_bufs[ti];
    if !tls::tls_endpoint_is_established(slot.upstream_tls) {
        let hs = tls::tls_endpoint_step_handshake(slot.upstream_tls);
        slot.upstream_tls_wire_pending = true;
        guard flush_upstream_tls_handshake_tx(w, slot) else { return -1; };
        if tb.rx.len > 0 && !pump_upstream_rx(w, slot) {
            return -1;
        }
        if !tls::tls_endpoint_is_established(slot.upstream_tls) {
            return if is_tls_rx_recoverable(hs) { 0 } else { -1 };
        }
    }
    guard flush_upstream_tls_handshake_tx(w, slot) else { return -1; };
    if tb.tx.len == 0 && !slot.upstream_tls_wire_pending {
        return 1;
    }
    return 0;
}

fn step_stage_upstream_tls_handshake(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) {
    guard flush_upstream_tls_handshake_tx(w, slot) &&
        pump_upstream_rx(w, slot) else {
        handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
        return;
    }
    for _ in 6 {
        let rc = step_upstream_tls_handshake_iter(w, slot);
        if rc == 1 {
            let w_ms = resolve_pool_timeout_ms(snap, slot, dataplane::PoolTimeoutKind.Write);
            slot.deadline_ns = calc_deadline_ns(now_ns, w_ms);
            slot.stage = dataplane::ConnStage.SendUpstreamHead;
            return;
        }
        if rc == 0 { break; }
        handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
        return;
    }
    if is_tls_handshake_eof_stalled(
        slot.upstream_tls, slot.upstream_eof, tls_side_rx_len(w, slot.upstream_tls_buf_idx),
    ) {
        handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
    }
}

fn step_stage_send_upstream_head(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) {
    guard flush_upstream_tx(w, slot) else {
        let p_idx = slot.pool_idx;
        let t_idx = slot.target_idx;
        let orphaned = slot.indices_orphaned;
        close_slot_upstream(w, snap, slot, dataplane::UpstreamEndMode.AbortFailure, now_ns);
        if !orphaned {
            let live_after = dataplane::worker_live_target_conns(w, p_idx, t_idx);
            emit_slot_telemetry(
                w, p_idx, t_idx, slot.req_start_ns, 502,
                dataplane::TelemetryOutcomeFlag.PassiveFailure, live_after, now_ns,
            );
        }
        let _ = queue_slot_local_error(w, snap, dec, slot, 502, "Bad Gateway");
        emit_h1_slot_access_log(w, snap, slot, 502, "upstream_write_fail", now_ns);
        slot.close_after_client_tx = true;
        enter_closing_stage(slot, now_ns);
        return;
    }
    let utx_len = slot_upstream_tx_len(w, slot);
    let tls_pending = slot.has_upstream_tls && (
        tls_side_tx_len(w, slot.upstream_tls_buf_idx) > 0 || slot.upstream_tls_wire_pending
    );
    if utx_len == 0 && !tls_pending {
        let r_ms = resolve_pool_timeout_ms(snap, slot, dataplane::PoolTimeoutKind.Read);
        slot.deadline_ns = calc_deadline_ns(now_ns, r_ms);
        slot.stage = dataplane::ConnStage.RelayBody;
    }
}

fn fail_exchange_with_502(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) {
    let p_idx = slot.pool_idx;
    let t_idx = slot.target_idx;
    let orphaned = slot.indices_orphaned;
    close_slot_upstream(w, snap, slot, dataplane::UpstreamEndMode.AbortFailure, now_ns);
    let pi = p_idx as i64;
    let ti = t_idx as i64;
    if !orphaned && pi >= 0 && pi < snap.pools.len &&
        ti >= 0 && ti < snap.pools[pi].cluster.targets.len {
        record_upstream_passive_failure(w, snap, p_idx, t_idx, now_ns);
        let live_after = dataplane::worker_live_target_conns(w, p_idx, t_idx);
        emit_slot_telemetry(
            w, p_idx, t_idx, slot.req_start_ns, 502,
            dataplane::TelemetryOutcomeFlag.PassiveFailure, live_after, now_ns,
        );
    }
    if !slot.resp_head_sent {
        let _ = queue_slot_local_error(w, snap, dec, slot, 502, "Bad Gateway");
        emit_h1_slot_access_log(w, snap, slot, 502, "upstream_err", now_ns);
        slot.close_after_client_tx = true;
    } else {
        emit_h1_slot_access_log(w, snap, slot, slot.last_resp_status, "upstream_abort", now_ns);
    }
    enter_closing_stage(slot, now_ns);
}

// Aborts an exchange because writing to the client socket failed. The upstream target may be
// healthy; never charge a client-side write failure to passive health or outlier counters.
fn fail_exchange_client_write(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) {
    close_slot_upstream(w, snap, slot, dataplane::UpstreamEndMode.CloseSocket, now_ns);
    let sc = if slot.resp_head_sent { slot.last_resp_status } else { 0 };
    let code = exchange_failure_code(ExchangeFailureKind.ClientWrite);
    emit_h1_slot_access_log(w, snap, slot, sc, code, now_ns);
    enter_closing_stage(slot, now_ns);
}

// Parses a single HTTP/1.x upstream response head block using a local `OverflowArena`
// so multi-threaded workers never touch the global `EMPTY_OVERFLOW_ARENA`.
// Returns `1` on a complete 1xx or final head, `0` when incomplete, or `-1` on error.
//
// Example:
//   raw = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", method = "GET"
//   returns: 1, out_res.status_code = 200, out_res.body_offset = 38
fn parse_upstream_head_for_worker(
    raw:         const u8[:],
    method:      const u8[:],
    tmp_hdrs:    http::HeaderMap&,
    empty_hints: const http::EarlyHintsResponse&,
    out_res:     proxy::UpstreamHeadResult&,
) -> i32 {
    out_res.status_code = 0;
    out_res.is_upgrade_101 = false;
    out_res.is_sse = false;
    out_res.is_chunked = false;
    out_res.content_length = -1;
    out_res.keep_alive = false;
    out_res.accel = proxy::UpstreamAccelControl { .. };
    out_res.has_early_hints = false;
    out_res.body_offset = 0;
    http::reset_for_keep_alive(out_res.headers);
    http::reset_for_keep_alive(tmp_hdrs);

    let hdr_end = core::fast_find_crlfcrlf(raw);
    guard hdr_end >= 0 else {
        return if raw.len <= 16384 { 0 } else { -1 };
    }
    let local_end = core::add_sat_i64(hdr_end, 4);
    guard local_end > 0 && local_end <= raw.len && local_end <= 16384 else { return -1; };

    let err = http::parse_response_headers(raw[..local_end], tmp_hdrs, false);
    guard err == http::HeaderParseError.None else {
        return -1;
    }
    let sc = tmp_hdrs.status_code;
    if proxy::is_interim_1xx_status(sc) {
        // RFC 9112 Section 6.3: Message Body Length - 1xx responses MUST NOT carry TE or CL.
        guard !http::has_header(tmp_hdrs, "transfer-encoding") &&
            !http::has_header(tmp_hdrs, "content-length") else {
            return -1;
        }
        out_res.status_code = sc;
        out_res.headers = tmp_hdrs;
        out_res.body_offset = local_end;
        return 1;
    }

    guard proxy::finalize_upstream_head(
        tmp_hdrs, sc, method, empty_hints, false, local_end, out_res,
    ) else {
        return -1;
    }
    return 1;
}

fn enter_ws_tunnel_stage(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    up_res: const proxy::UpstreamHeadResult&,
    now_ns: u64,
) -> bool {
    let bi = slot.h1_buf_idx as i64;
    guard bi >= 0 && bi < w.h1_bufs.len else {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }
    let h1 .= w.h1_bufs[bi];
    slot.client_keep_alive = false;
    slot.upstream_keep_alive = false;
    var altsvc: u8[..64] = [];
    resolve_slot_altsvc_val(snap, slot, altsvc);
    let tx_before = h1.client_tx.len;
    let ok_ser = serialize_proxy_response_head(
        up_res, h1.req_head, resolve_via_name(snap), false,
        h1.client_tx, altsvc[..],
    );
    guard ok_ser else {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }
    let hdr_bytes = core::sub_sat_i64(h1.client_tx.len, tx_before);
    slot.bytes_sent = core::add_sat_u64(slot.bytes_sent, hdr_bytes as u64);
    if slot.relay_buf_idx < 0 {
        let ridx, ok_r = alloc_relay_buf(w);
        guard ok_r else {
            fail_exchange_with_502(w, snap, dec, slot, now_ns);
            return false;
        }
        slot.relay_buf_idx = ridx;
    }
    let ri = slot.relay_buf_idx as i64;
    guard ri >= 0 && ri < w.relay_bufs.len else {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }
    slot.resp_head_parsed = true;
    slot.resp_head_sent = true;
    slot.req_mode = proxy::StreamBodyMode.RawTunnel;
    slot.resp_mode = proxy::StreamBodyMode.RawTunnel;
    init_relay_buf_in_place(
        w.relay_bufs[ri], proxy::StreamBodyMode.RawTunnel, 0, proxy::StreamBodyMode.RawTunnel, 0,
    );
    if !slot.indices_orphaned {
        let live = dataplane::worker_live_target_conns(w, slot.pool_idx, slot.target_idx);
        emit_slot_telemetry(
            w, slot.pool_idx, slot.target_idx, slot.req_start_ns, 101,
            dataplane::TelemetryOutcomeFlag.Normal, live, now_ns,
        );
    }
    slot.stage = dataplane::ConnStage.WsTunnel;
    let idle_ms = resolve_pool_timeout_ms(snap, slot, dataplane::PoolTimeoutKind.Idle);
    slot.deadline_ns = calc_deadline_ns(now_ns, idle_ms);
    return true;
}

fn setup_final_upstream_relay(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    up_res: const proxy::UpstreamHeadResult&,
    now_ns: u64,
) -> bool {
    let bi = slot.h1_buf_idx as i64;
    guard bi >= 0 && bi < w.h1_bufs.len else {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }
    let h1 .= w.h1_bufs[bi];
    let is_head = h1.req_head.method[..].eq_ascii_fold("HEAD");
    let is_empty = rfc::is_empty_body_status(up_res.status_code);
    var r_mode = proxy::StreamBodyMode.UntilEof;
    var r_len: i64 = 0;
    if is_head || is_empty {
        r_mode = proxy::StreamBodyMode.FixedLength;
    } else if up_res.is_chunked {
        r_mode = proxy::StreamBodyMode.Chunked;
    } else if up_res.content_length >= 0 {
        r_mode = proxy::StreamBodyMode.FixedLength;
        r_len = up_res.content_length;
    } else {
        slot.client_keep_alive = false;
        slot.upstream_keep_alive = false;
    }
    if r_mode != proxy::StreamBodyMode.UntilEof {
        slot.upstream_keep_alive = up_res.keep_alive && !slot.indices_orphaned;
    }
    if !slot.req_done && slot.req_mode == proxy::StreamBodyMode.FixedLength &&
        snap.runtime.early_response_drain_bytes >= 0 &&
        slot.req_remaining > snap.runtime.early_response_drain_bytes {
        slot.client_keep_alive = false;
    }
    var altsvc: u8[..64] = [];
    resolve_slot_altsvc_val(snap, slot, altsvc);
    let tx_before = h1.client_tx.len;
    let ok_ser = serialize_proxy_response_head(
        up_res, h1.req_head, resolve_via_name(snap), slot.client_keep_alive,
        h1.client_tx, altsvc[..],
    );
    guard ok_ser else {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }
    let hdr_bytes = core::sub_sat_i64(h1.client_tx.len, tx_before);
    slot.bytes_sent = core::add_sat_u64(slot.bytes_sent, hdr_bytes as u64);
    slot.resp_head_parsed = true;
    slot.resp_head_sent = true;
    slot.resp_mode = r_mode;
    slot.resp_remaining = if r_mode == proxy::StreamBodyMode.FixedLength { r_len } else { 0 };
    slot.resp_done = r_mode == proxy::StreamBodyMode.FixedLength && r_len == 0;
    if r_mode != proxy::StreamBodyMode.FixedLength && slot.relay_buf_idx < 0 {
        let ridx, ok_r = alloc_relay_buf(w);
        let ridx_i = ridx as i64;
        guard ok_r && ridx_i >= 0 && ridx_i < w.relay_bufs.len else {
            fail_exchange_with_502(w, snap, dec, slot, now_ns);
            return false;
        }
        slot.relay_buf_idx = ridx;
        let rel .= w.relay_bufs[ridx_i];
        init_relay_buf_in_place(rel, slot.req_mode, slot.req_remaining, r_mode, r_len);
        rel.req_done = slot.req_done;
    }
    let ri = slot.relay_buf_idx as i64;
    if ri >= 0 && ri < w.relay_bufs.len {
        let rel .= w.relay_bufs[ri];
        rel.resp_mode = r_mode;
        rel.resp_remaining = slot.resp_remaining;
        rel.resp_done = slot.resp_done;
        if r_mode == proxy::StreamBodyMode.Chunked {
            rel.resp_chunk_fsm = http_internal::new_chunk_fsm_decoder();
        }
    }
    return true;
}

fn apply_parsed_upstream_head(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    up_res: const proxy::UpstreamHeadResult&,
    now_ns: u64,
) -> bool {
    if up_res.is_upgrade_101 && !slot.is_ws_upgrade {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }
    let bi = slot.h1_buf_idx as i64;
    guard bi >= 0 && bi < w.h1_bufs.len else {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }
    w.h1_bufs[bi].upstream_rx.compact_wire_buffer(up_res.body_offset);
    slot.last_resp_status = up_res.status_code;
    if up_res.is_upgrade_101 || up_res.is_sse || up_res.accel.disable_buffering {
        slot.disable_buffering = true;
    }
    if up_res.is_upgrade_101 {
        return enter_ws_tunnel_stage(w, snap, dec, slot, up_res, now_ns);
    }
    return setup_final_upstream_relay(w, snap, dec, slot, up_res, now_ns);
}

fn forward_interim_1xx_head(
    w:            dataplane::WorkerRuntime&,
    snap:         state::RuntimeSnapshot&,
    dec:          dataplane::CoreDecision&,
    slot:         dataplane::ConnSlot&,
    raw_head_len: i64,
    now_ns:       u64,
) -> bool {
    let bi = slot.h1_buf_idx as i64;
    guard bi >= 0 && bi < w.h1_bufs.len &&
        slot.interim_1xx_count < dataplane::CONN_MAX_INTERIM_1XX else {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }
    let h1 .= w.h1_bufs[bi];
    guard raw_head_len >= 0 && raw_head_len <= h1.upstream_rx.len else {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }
    slot.interim_1xx_count = core::add_sat_u64(slot.interim_1xx_count, 1) as u8;
    guard h1.client_tx.try_append(h1.upstream_rx[..raw_head_len]) else {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }
    slot.bytes_sent = core::add_sat_u64(slot.bytes_sent, raw_head_len as u64);
    h1.upstream_rx.compact_wire_buffer(raw_head_len);
    guard flush_client_tx(w, slot) else {
        fail_exchange_client_write(w, snap, slot, now_ns);
        return false;
    }
    return true;
}

struct FastH1RespScan {
    can_fast:   bool = true,
    has_cl:     bool = false,
    cl_val:     i64  = -1,
    has_server: bool = false,
    has_date:   bool = false,
    has_altsvc: bool = false,
    is_sse:     bool = false,
    conn_close: bool = false,
    conn_ka:    bool = false,
}

// Scans parsed upstream response headers for fast-path H1 framing eligibility.
//
// Example:
//   tmp_hdrs = { "Content-Length": "42", "Connection": "keep-alive" }
//   returns: FastH1RespScan { can_fast: true, has_cl: true, cl_val: 42, conn_ka: true, .. }
fn scan_fast_h1_upstream_headers(tmp_hdrs: const http::HeaderMap&) -> FastH1RespScan {
    var st = FastH1RespScan { .. };
    for &ent in tmp_hdrs.entries {
        let hn = http::entry_name(tmp_hdrs, ent);
        let hv = http::entry_value(tmp_hdrs, ent);
        if !http::is_valid_header_name(hn) || !http::is_valid_header_value(hv) {
            st.can_fast = false;
            return st;
        }
        if hn.len == 14 && hn.eq_ascii_fold("content-length") {
            if st.has_cl {
                st.can_fast = false;
                return st;
            }
            let cl_n, ok_cl = http::validate_content_length_value(hv);
            if !ok_cl || cl_n < 0 {
                st.can_fast = false;
                return st;
            }
            st.has_cl = true;
            st.cl_val = cl_n;
        } else if hn.len == 10 && hn.eq_ascii_fold("connection") {
            let tv = hv.trim_lws();
            if tv.eq_ascii_fold("keep-alive") {
                st.conn_ka = true;
            } else if tv.eq_ascii_fold("close") {
                st.conn_close = true;
            } else {
                st.can_fast = false;
                return st;
            }
        } else if (hn.len == 17 && hn.eq_ascii_fold("transfer-encoding")) ||
            (hn.len == 8 && hn.eq_ascii_fold("location")) ||
            (hn.len == 16 && hn.eq_ascii_fold("content-location")) ||
            (hn.len == 11 && hn.eq_ascii_fold("incremental")) ||
            hn.starts_with_fold("x-accel-") {
            st.can_fast = false;
            return st;
        } else if hn.len == 6 && hn.eq_ascii_fold("server") {
            st.has_server = true;
        } else if hn.len == 4 && hn.eq_ascii_fold("date") {
            st.has_date = true;
        } else if hn.len == 7 && hn.eq_ascii_fold("alt-svc") {
            st.has_altsvc = true;
        } else if hn.len == 12 && hn.eq_ascii_fold("content-type") && proxy::is_sse_content_type(hv) {
            st.is_sse = true;
        }
    }
    return st;
}

fn serialize_fast_h1_upstream_head<B>(
    tmp_hdrs:   const http::HeaderMap&,
    scan:       const FastH1RespScan&,
    eff_via:    const u8[:],
    client_ka:  bool,
    altsvc_val: const u8[:],
    out:        B&,
) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    guard append_h1_status_line_fast(tmp_hdrs.status_code, out) else { return false; }
    if !scan.has_server {
        guard out.try_append("Server: ") && out.try_append(eff_via) && out.try_append("\r\n") else {
            return false;
        }
    }
    if !scan.has_date {
        guard out.try_append(server::get_cached_http_date_header(0)) else { return false; }
    }
    for &ent in tmp_hdrs.entries {
        let hn = http::entry_name(tmp_hdrs, ent);
        if http::is_hop_by_hop_header_name(hn) { continue; }
        if hn.len == 14 && hn.eq_ascii_fold("content-length") {
            guard out.try_append("Content-Length: ") &&
                out.len <= out.cap && (out.cap - out.len) >= 24 else { return false; }
            (scan.cl_val as u64).format_u64_dec(out);
            guard out.try_append("\r\n") else { return false; }
            continue;
        }
        let hv = http::entry_value(tmp_hdrs, ent);
        guard out.try_append(hn) && out.try_append(": ") &&
            out.try_append(hv) && out.try_append("\r\n") else {
            return false;
        }
    }
    guard out.try_append("Via: 1.1 ") && out.try_append(eff_via) && out.try_append("\r\n") else {
        return false;
    }
    if altsvc_val.len > 0 && !scan.has_altsvc {
        guard out.try_append("Alt-Svc: ") && out.try_append(altsvc_val) && out.try_append("\r\n") else {
            return false;
        }
    }
    let tail: const u8[:] = if client_ka {
        rfc::HTTP1_CONN_KEEP_ALIVE
    } else {
        "Connection: close\r\n\r\n"
    };
    guard out.try_append(tail) else { return false; }
    committed = true;
    return true;
}

// Fast single-pass parse + serialize for standard Content-Length HTTP/1.1 responses.
// Returns `1` (handled), `0` (incomplete), `-1` (parse/tx error), or `2` (delegate to full path).
fn try_fast_process_h1_upstream_head(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) -> i32 {
    let bi = slot.h1_buf_idx as i64;
    guard bi >= 0 && bi < w.h1_bufs.len else { return 0; }
    let h1 .= w.h1_bufs[bi];
    guard !slot.is_ws_upgrade && !h1.req_head.method[..].eq_ascii_fold("HEAD") else { return 2; }
    let urx_len = h1.upstream_rx.len;
    if urx_len == 0 {
        if slot.upstream_eof {
            fail_exchange_with_502(w, snap, dec, slot, now_ns);
            return -1;
        }
        return 0;
    }
    let hdr_end = core::fast_find_crlfcrlf(h1.upstream_rx[..]);
    if hdr_end < 0 {
        if slot.upstream_eof || urx_len >= h1.upstream_rx.cap {
            fail_exchange_with_502(w, snap, dec, slot, now_ns);
            return -1;
        }
        return 0;
    }
    let local_end = core::add_sat_i64(hdr_end, 4);
    guard local_end > 0 && local_end <= h1.upstream_rx.len && local_end <= 16384 else {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return -1;
    }
    http::reset_for_keep_alive(w.tmp_hdrs_scratch);
    let err = http::parse_response_headers(h1.upstream_rx[..local_end], w.tmp_hdrs_scratch, false);
    guard err == http::HeaderParseError.None else {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return -1;
    }
    let sc = w.tmp_hdrs_scratch.status_code;
    if sc == rfc::STATUS_SWITCHING_PROTOCOLS ||
        proxy::is_interim_1xx_status(sc) ||
        rfc::is_empty_body_status(sc) {
        return 2;
    }
    let scan = scan_fast_h1_upstream_headers(w.tmp_hdrs_scratch);
    if !scan.can_fast || !scan.has_cl {
        return 2;
    }
    let is_h10 = w.tmp_hdrs_scratch.http_major == 1 && w.tmp_hdrs_scratch.http_minor == 0;
    let up_ka = !scan.conn_close && (!is_h10 || scan.conn_ka);
    slot.upstream_keep_alive = up_ka && !slot.indices_orphaned;
    if !slot.req_done && slot.req_mode == proxy::StreamBodyMode.FixedLength &&
        snap.runtime.early_response_drain_bytes >= 0 &&
        slot.req_remaining > snap.runtime.early_response_drain_bytes {
        slot.client_keep_alive = false;
    }
    var altsvc: u8[..64] = [];
    resolve_slot_altsvc_val(snap, slot, altsvc);
    let eff_via = resolve_via_name(snap);
    let tx_before = h1.client_tx.len;
    let ok_ser = serialize_fast_h1_upstream_head(
        w.tmp_hdrs_scratch, scan, eff_via, slot.client_keep_alive, altsvc[..], h1.client_tx,
    );
    guard ok_ser else {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return -1;
    }
    var consumed = local_end;
    var rem_body = scan.cl_val;
    let body_avail = urx_len - local_end;
    if rem_body > 0 && body_avail > 0 && slot.relay_buf_idx < 0 {
        let ctx_space = h1.client_tx.cap - h1.client_tx.len;
        let take = min(min(body_avail, rem_body), ctx_space);
        let body_end = local_end + take;
        if take > 0 && body_end >= local_end && body_end <= h1.upstream_rx.len &&
            h1.client_tx.try_append(h1.upstream_rx[local_end..body_end]) {
            consumed += take;
            rem_body -= take;
        }
    }
    h1.upstream_rx.compact_wire_buffer(consumed);
    slot.last_resp_status = sc;
    if scan.is_sse { slot.disable_buffering = true; }
    let total_queued = core::sub_sat_i64(h1.client_tx.len, tx_before);
    slot.bytes_sent = core::add_sat_u64(slot.bytes_sent, total_queued as u64);
    slot.resp_head_parsed = true;
    slot.resp_head_sent = true;
    slot.resp_mode = proxy::StreamBodyMode.FixedLength;
    slot.resp_remaining = rem_body;
    slot.resp_done = rem_body == 0;
    let ri = slot.relay_buf_idx as i64;
    if ri >= 0 && ri < w.relay_bufs.len {
        w.relay_bufs[ri].resp_mode = proxy::StreamBodyMode.FixedLength;
        w.relay_bufs[ri].resp_remaining = rem_body;
        w.relay_bufs[ri].resp_done = rem_body == 0;
    }
    return 1;
}

fn try_parse_next_upstream_head(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) -> i32 {
    let bi = slot.h1_buf_idx as i64;
    guard bi >= 0 && bi < w.h1_bufs.len else { return 0; }
    let h1 .= w.h1_bufs[bi];
    if h1.upstream_rx.len == 0 {
        if slot.upstream_eof {
            fail_exchange_with_502(w, snap, dec, slot, now_ns);
            return -1;
        }
        return 0;
    }
    let n = parse_upstream_head_for_worker(
        h1.upstream_rx[..], h1.req_head.method[..], w.tmp_hdrs_scratch,
        w.empty_hints_scratch, w.up_head_scratch,
    );
    if n == 0 {
        if slot.upstream_eof || h1.upstream_rx.len >= h1.upstream_rx.cap {
            fail_exchange_with_502(w, snap, dec, slot, now_ns);
            return -1;
        }
        return 0;
    }
    if n < 0 {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return -1;
    }
    return 1;
}

fn process_upstream_response_head(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    dataplane::CoreDecision&,
    slot:   dataplane::ConnSlot&,
    now_ns: u64,
) -> bool {
    let fast_rc = try_fast_process_h1_upstream_head(w, snap, dec, slot, now_ns);
    if fast_rc != 2 {
        return fast_rc >= 0;
    }
    for _ in 6 {
        let rc = try_parse_next_upstream_head(w, snap, dec, slot, now_ns);
        if rc <= 0 {
            return rc == 0;
        }
        if proxy::is_interim_1xx_status(w.up_head_scratch.status_code) {
            guard forward_interim_1xx_head(w, snap, dec, slot, w.up_head_scratch.body_offset, now_ns) else {
                return false;
            }
            continue;
        }
        return apply_parsed_upstream_head(w, snap, dec, slot, w.up_head_scratch, now_ns);
    }
    fail_exchange_with_502(w, snap, dec, slot, now_ns);
    return false;
}
