// SPDX-License-Identifier: Apache-2.0

// Public connection-level helpers: PROXY v2 encoder, retry target selection, and poll state.
namespace dataplane;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import wing from "github.com/Lemon4ksan/goose-wing@v0.7.0";
import router.router;
import state.state;
import .types;
import .proxy_core_internal;
import .runtime_types;
import .runtime_internal;
import .conn_io_internal;
import .stream_shared_internal;
import .exchange_internal;

namespace core = wing_core;
namespace proxy = wing_proxy;
namespace rfc = wing_rfc;

// Selects an untried healthy target in `slot.pool_idx` for a retry after connect failure.
fn select_retry_upstream_target(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   ConnSlot&,
    now_ns: u64,
) -> bool {
    let pi = slot.pool_idx as i64;
    let ri = slot.route_idx as i64;
    guard !slot.indices_orphaned && pi >= 0 && pi < snap.pools.len &&
        ri >= 0 && ri < snap.routes.len else {
        return false;
    }
    let pool_cfg .= snap.pools[pi];
    let route_cfg .= snap.routes[ri];
    let now_ms = dataplane_internal::calc_eff_now_ms(now_ns);
    let worker_cap = dataplane_internal::calc_worker_target_cap(
        pool_cfg.max_conns_per_target, snap.runtime.workers,
    );
    guard dataplane_internal::has_selectable_target_masked(
        pool_cfg.cluster, slot.tried_target_mask, worker_cap, now_ms,
    ) else { return false; }
    guard dataplane_internal::retry_budget_try_consume(w, snap, slot.pool_idx, now_ns) else {
        return false;
    }

    let bi = slot.h1_buf_idx as i64;
    guard bi >= 0 && bi < w.h1_bufs.len else { return false; }
    let h1 .= w.h1_bufs[bi];
    let raw_path, raw_query, has_q = h1.req_head.uri[..].split_once_byte('?');
    var rewritten_uri: u8[..8192] = [];
    guard router::rewrite_route_uri(
        raw_path, raw_query, has_q, route_cfg.strip_prefix[..], rewritten_uri,
    ) else { return false; }

    var hash_key: u8[..256] = [];
    if pool_cfg.cluster.policy == proxy::LbPolicy.ConsistentHash {
        let _ = router::extract_hash_key(
            pool_cfg.hash_key, h1.req_head.client_ip[..],
            h1.req_head.uri[..], h1.req_head.headers, hash_key,
        );
    }

    let fallback_scheme: const u8[:] = if slot.has_client_tls { "https" } else { "http" };
    let eff_scheme = if h1.req_head.scheme.len > 0 {
        h1.req_head.scheme[..]
    } else {
        fallback_scheme
    };
    var fwd_cert = false;
    let li = slot.listener_idx as i64;
    if li >= 0 && li < snap.listeners.len {
        fwd_cert = dataplane_internal::resolve_effective_client_cert_header(
            snap.listeners[li], h1.req_head.tls_sni[..],
        );
    }
    let cert_der = dataplane_internal::slot_client_cert_der_slice(w, slot);
    let pol = dataplane_internal::RouteSerializePolicy {
        preserve_host:       route_cfg.preserve_host,
        trust_incoming_xff:  snap.runtime.trust_xff,
        allow_ws:            slot.is_ws_upgrade,
        max_conns_per_t:     worker_cap,
        via_name:            dataplane_internal::resolve_via_name(snap),
        forward_client_cert: fwd_cert,
        client_cert_der:     if fwd_cert { cert_der } else { "" },
    };
    var new_head: u8[>..] = [];
    let empty_spill = dataplane_internal::SpillSliceView { .. };
    let new_idx, prep_st = dataplane_internal::select_and_serialize_upstream_head(
        pool_cfg.cluster, pol, slot.tried_target_mask, worker_cap,
        h1.req_head, empty_spill, rewritten_uri[..],
        slot.client_ip[..], eff_scheme, hash_key[..], new_head, now_ms,
    );
    let new_idx_i: i64 = new_idx;
    guard prep_st == rfc::STATUS_OK && new_idx_i >= 0 && new_idx_i < pool_cfg.target_ids.len else {
        return false;
    }
    guard h1.upstream_tx.try_set(new_head[..]) else {
        proxy::release_upstream_connection(pool_cfg.cluster, new_idx);
        return false;
    }
    dataplane_internal::commit_retry_upstream_target(w, pool_cfg, slot, new_idx);
    return true;
}

// Appends a HAProxy PROXY Protocol v2 header (IPv4 TCP, IPv6 TCP, or LOCAL fallback) into `out`.
// Rolls back `out.len` on capacity overflow.
//
// Example:
//   client_ip = "203.0.113.10", dst_port = 1080
//   returns: true (appends 28-byte IPv4 PROXY v2 header to `out`)
fn encode_proxy_protocol_v2<B>(client_ip: const u8[:], dst_port: u16, out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    guard out.try_append(PROXY_V2_SIG[..]) else { return false; }
    let ip, ok_ip = url::parse_ip_addr(client_ip);
    if ok_ip && ip.family == url::IpFamily.V4 {
        let local4: u8[4] = [127, 0, 0, 1];
        guard out.try_push(0x21) && out.try_push(0x11) &&
            dataplane_internal::try_push_be_u16(out, 12) &&
            out.try_append(ip.bytes[..4]) && out.try_append(local4[..]) &&
            dataplane_internal::try_push_be_u16(out, 0) &&
            dataplane_internal::try_push_be_u16(out, dst_port) else {
            return false;
        }
        committed = true;
        return true;
    }
    if ok_ip && ip.family == url::IpFamily.V6 {
        let local6: u8[16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        guard out.try_push(0x21) && out.try_push(0x21) &&
            dataplane_internal::try_push_be_u16(out, 36) &&
            out.try_append(ip.bytes[..16]) && out.try_append(local6[..]) &&
            dataplane_internal::try_push_be_u16(out, 0) &&
            dataplane_internal::try_push_be_u16(out, dst_port) else {
            return false;
        }
        committed = true;
        return true;
    }
    guard out.try_push(0x20) && out.try_push(0x00) &&
        dataplane_internal::try_push_be_u16(out, 0) else {
        return false;
    }
    committed = true;
    return true;
}

// Parses a binary HAProxy PROXY Protocol v2 header (IPv4/IPv6/UNIX/UNSPEC + TLVs + LOCAL)
// from `raw` into `out` without allocating. Resets `out` on `NeedMore` or `Invalid`.
//
// Example:
//   raw = <28-byte IPv4 PROXY v2 header for 203.0.113.10:54321 -> 127.0.0.1:443>
//   returns: ProxyV2ParseStatus.Ok, out.src_ip = "203.0.113.10", out.consumed = 28
fn parse_proxy_protocol_v2(raw: const u8[:], out: ProxyV2Header&) -> ProxyV2ParseStatus {
    out = ProxyV2Header { .. };
    guard raw.len > 0 else { return ProxyV2ParseStatus.NeedMore; }
    let sig_check = min(raw.len, PROXY_V2_SIG.len);
    for i in sig_check {
        guard raw[i] == PROXY_V2_SIG[i] else { return ProxyV2ParseStatus.Invalid; }
    }
    guard raw.len >= dataplane_internal::PROXY_V2_FIXED_HDR_LEN else {
        return ProxyV2ParseStatus.NeedMore;
    }

    let ver_cmd = raw[12];
    let fam_proto = raw[13];
    let cmd = ver_cmd & dataplane_internal::PROXY_V2_CMD_MASK;
    let fam = fam_proto & dataplane_internal::PROXY_V2_FAM_MASK;
    let proto = fam_proto & dataplane_internal::PROXY_V2_PROTO_MASK;
    guard (ver_cmd & dataplane_internal::PROXY_V2_VER_MASK) == dataplane_internal::PROXY_V2_VER_2 &&
        (cmd == dataplane_internal::PROXY_V2_CMD_LOCAL ||
         cmd == dataplane_internal::PROXY_V2_CMD_PROXY) &&
        dataplane_internal::is_valid_proxy_v2_fam_proto(fam, proto) else {
        return ProxyV2ParseStatus.Invalid;
    }

    let payload_len = goose_core::read_be_u16(raw, 14) as i64;
    let total_len = dataplane_internal::PROXY_V2_FIXED_HDR_LEN + payload_len;
    guard total_len >= dataplane_internal::PROXY_V2_FIXED_HDR_LEN &&
        total_len <= MAX_PROXY_V2_HEADER_BYTES else {
        return ProxyV2ParseStatus.Invalid;
    }
    guard raw.len >= total_len else { return ProxyV2ParseStatus.NeedMore; }

    var committed = false;
    defer if !committed { out = ProxyV2Header { .. }; };
    if cmd == dataplane_internal::PROXY_V2_CMD_LOCAL {
        out.command = ProxyV2Command.Local;
        out.consumed = total_len;
        committed = true;
        return ProxyV2ParseStatus.Ok;
    }

    out.command = ProxyV2Command.Proxy;
    let payload = raw[dataplane_internal::PROXY_V2_FIXED_HDR_LEN..total_len];
    var tlv_off: i64 = 0;
    if fam == dataplane_internal::PROXY_V2_FAM_INET {
        let off, ok = dataplane_internal::parse_proxy_v2_ipv4_addrs(payload, out);
        guard ok else { return ProxyV2ParseStatus.Invalid; }
        tlv_off = off;
    } else if fam == dataplane_internal::PROXY_V2_FAM_INET6 {
        let off, ok = dataplane_internal::parse_proxy_v2_ipv6_addrs(payload, out);
        guard ok else { return ProxyV2ParseStatus.Invalid; }
        tlv_off = off;
    } else if fam == dataplane_internal::PROXY_V2_FAM_UNIX {
        guard payload.len >= dataplane_internal::PROXY_V2_UNIX_ADDR_LEN else {
            return ProxyV2ParseStatus.Invalid;
        }
        tlv_off = dataplane_internal::PROXY_V2_UNIX_ADDR_LEN;
    }
    if tlv_off >= 0 && tlv_off <= payload.len &&
        dataplane_internal::validate_proxy_v2_tlvs(payload[tlv_off..]) {
        out.consumed = total_len;
        committed = true;
        return ProxyV2ParseStatus.Ok;
    }
    return ProxyV2ParseStatus.Invalid;
}

// Peeks the TLS ClientHello SNI hostname from `raw` without decrypting or allocating.
// Returns `(sni_slice, ok, need_more)`.
//
// Example:
//   raw = <TLS ClientHello record for "pass.example.com">
//   returns: ("pass.example.com", true, false)
fn peek_client_hello_sni(raw: const u8[:]) -> const u8[:], bool, bool {
    let exts, ok_ch, need_more = dataplane_internal::locate_client_hello_extensions(raw);
    if need_more { return raw[..0], false, true; }
    guard ok_ch else { return raw[..0], false, false; }

    var ec = core::cursor_from(exts);
    while ec.buf.len > 0 {
        let ext_type, ok_et = ec.read_u16();
        let ext_data, ok_ed = ec.read_u16_prefixed();
        guard ok_et && ok_ed else { return raw[..0], false, false; }
        if ext_type == dataplane_internal::TLS_EXT_SERVER_NAME {
            let sni, ok_sni = dataplane_internal::extract_sni_from_ext_payload(ext_data);
            return sni, ok_sni, false;
        }
    }
    return raw[..0], false, false;
}

// Peeks whether a TLS ClientHello offers the RFC 8737 `acme-tls/1` ALPN protocol.
// Returns `(is_acme_tls_alpn, need_more)`.
//
// Example:
//   raw = <TLS ClientHello record with ALPN "acme-tls/1">
//   returns: (true, false)
fn peek_client_hello_is_acme_alpn(raw: const u8[:]) -> bool, bool {
    let exts, ok_ch, need_more = dataplane_internal::locate_client_hello_extensions(raw);
    if need_more { return false, true; }
    guard ok_ch else { return false, false; }

    var ec = core::cursor_from(exts);
    while ec.buf.len > 0 {
        let ext_type, ok_et = ec.read_u16();
        let ext_data, ok_ed = ec.read_u16_prefixed();
        guard ok_et && ok_ed else { return false, false; }
        if ext_type == dataplane_internal::TLS_EXT_ALPN {
            return dataplane_internal::alpn_ext_contains_protocol(ext_data, "acme-tls/1"), false;
        }
    }
    return false, false;
}

enum ClientHelloPeekStatus {
    Found,
    NotFound,
    NeedMore,
    Invalid,
}

// Peeks the TLS ClientHello SNI hostname from `raw` into `out_sni`, reassembling fragmented
// multi-record ClientHello handshakes into `reasm` when needed.
//
// Example:
//   raw = <TLS ClientHello split across 2 records for "pass.example.com">
//   returns: ClientHelloPeekStatus.Found, out_sni = "pass.example.com"
fn peek_client_hello_sni_into(
    raw:     const u8[:],
    out_sni: u8[..255]&,
    reasm:   u8[:],
) -> ClientHelloPeekStatus {
    out_sni.clear();
    let exts, ok_ch, need_more = dataplane_internal::locate_client_hello_extensions_reasm(raw, reasm);
    if need_more { return ClientHelloPeekStatus.NeedMore; }
    // Defense(sni-fail-closed): Distinguish malformed/over-fragmented ClientHello from absent SNI.
    guard ok_ch else { return ClientHelloPeekStatus.Invalid; }

    var ec = core::cursor_from(exts);
    while ec.buf.len > 0 {
        let ext_type, ok_et = ec.read_u16();
        let ext_data, ok_ed = ec.read_u16_prefixed();
        guard ok_et && ok_ed else { return ClientHelloPeekStatus.Invalid; }
        if ext_type == dataplane_internal::TLS_EXT_SERVER_NAME {
            let sni, ok_sni = dataplane_internal::extract_sni_from_ext_payload(ext_data);
            guard ok_sni && out_sni.try_set(sni) else { return ClientHelloPeekStatus.Invalid; }
            return ClientHelloPeekStatus.Found;
        }
    }
    return ClientHelloPeekStatus.NotFound;
}

// Peeks whether a TLS ClientHello offers the RFC 8737 `acme-tls/1` ALPN protocol, reassembling
// fragmented multi-record ClientHello handshakes into `reasm` when needed.
//
// Example:
//   raw = <TLS ClientHello record with ALPN "acme-tls/1">
//   returns: ClientHelloPeekStatus.Found
fn peek_client_hello_is_acme_alpn_reasm(raw: const u8[:], reasm: u8[:]) -> ClientHelloPeekStatus {
    let exts, ok_ch, need_more = dataplane_internal::locate_client_hello_extensions_reasm(raw, reasm);
    if need_more { return ClientHelloPeekStatus.NeedMore; }
    guard ok_ch else { return ClientHelloPeekStatus.Invalid; }

    var ec = core::cursor_from(exts);
    while ec.buf.len > 0 {
        let ext_type, ok_et = ec.read_u16();
        let ext_data, ok_ed = ec.read_u16_prefixed();
        guard ok_et && ok_ed else { return ClientHelloPeekStatus.Invalid; }
        if ext_type == dataplane_internal::TLS_EXT_ALPN {
            return if dataplane_internal::alpn_ext_contains_protocol(ext_data, "acme-tls/1") {
                ClientHelloPeekStatus.Found
            } else {
                ClientHelloPeekStatus.NotFound
            };
        }
    }
    return ClientHelloPeekStatus.NotFound;
}

// Returns desired Poller interest mask for the client socket of `slot`.
fn desired_client_poll_interest(w: const WorkerRuntime&, slot: const ConnSlot&) -> core::PollInterest {
    let want_write = dataplane_internal::slot_has_client_tx_pending(w, slot);
    let crx_room = dataplane_internal::slot_client_rx_has_room(w, slot);
    let want_read = !slot.client_eof &&
        dataplane_internal::stage_pumps_client_rx(slot.stage) &&
        crx_room &&
        !(slot.stage == ConnStage.TlsHandshake && slot.head_64k_buf_idx >= 0) &&
        (!slot.has_client_tls || dataplane_internal::tls_side_rx_has_room(w, slot.client_tls_buf_idx));
    return dataplane_internal::poll_interest_from_plan(dataplane_internal::PollPlan {
        want_read:   want_read,
        want_write:  want_write,
        local_work:  false,
        deadline_ns: slot.deadline_ns,
    });
}

fn head_64k_drain_has_room(w: const WorkerRuntime&, slot: const ConnSlot&) -> bool {
    let tbi = slot.tunnel_buf_idx as i64;
    if tbi >= 0 && tbi < w.tunnel_bufs.len {
        return w.tunnel_bufs[tbi].client_rx.len < w.tunnel_bufs[tbi].client_rx.cap;
    }
    let bi = slot.h1_buf_idx as i64;
    if bi >= 0 && bi < w.h1_bufs.len {
        return w.h1_bufs[bi].client_rx.len < w.h1_bufs[bi].client_rx.cap;
    }
    return slot.stage == ConnStage.TlsHandshake &&
        dataplane_internal::tls_side_rx_has_room(w, slot.client_tls_buf_idx);
}

// Returns true when `slot` has buffered local work or state progression without waiting on I/O.
fn conn_slot_has_pending_local_work(w: const WorkerRuntime&, slot: const ConnSlot&) -> bool {
    if slot.stage == ConnStage.ConnectUpstream && slot.upstream_fd < 0 {
        return true;
    }
    if slot.stage == ConnStage.KeepAliveIdle && dataplane_internal::slot_client_rx_len(w, slot) > 0 {
        return true;
    }
    if slot.head_64k_buf_idx >= 0 && head_64k_drain_has_room(w, slot) {
        return true;
    }
    let c_pending = dataplane_internal::slot_has_client_tx_pending(w, slot);
    if slot.stage == ConnStage.Closing {
        return !c_pending;
    }
    if dataplane_internal::slot_tls_has_pending_local_work(w, slot) {
        return true;
    }
    return dataplane_internal::relay_buffers_have_local_work(w, slot, c_pending);
}
