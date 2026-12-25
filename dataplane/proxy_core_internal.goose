// SPDX-License-Identifier: Apache-2.0

// Internal edge request policy, routing, rate limiting, and upstream head preparation helpers.
namespace dataplane_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.5.0";
import config.config;
import router.router;
import state.state;
import acme_mgr.acme_mgr;
import .types;

namespace auth = wing_auth;
namespace core = wing_core;
namespace http = wing_http;
namespace proxy = wing_proxy;
namespace proxy_internal = wing_proxy_internal;
namespace rfc = wing_rfc;
namespace security = wing_security;
namespace server = wing_server;
namespace wire = wing_wire;

const H3_ALTSVC_MAX_AGE_SEC: u32 = 86400;

struct SpillSliceView {
    entries: const http::HeaderEntry[:] = http::EMPTY_HEADER_ENTRY_ARR[..0],
    raw:     const u8[:]                = "",
}

struct UpstreamSpillHeadMeta {
    status_code: i32                         = 0,
    consumed:    i64                         = 0,
    is_chunked:  bool                        = false,
    content_len: i64                         = -1,
    keep_alive:  bool                        = false,
    is_sse:      bool                        = false,
    accel:       proxy::UpstreamAccelControl = proxy::UpstreamAccelControl { .. },
}

fn build_https_redirect_location(
    norm_host: const u8[:],
    uri:       const u8[:],
    out_loc:   u8[..8448]&,
) -> bool {
    out_loc.clear();
    guard norm_host.len > 0 && router::is_valid_match_uri(uri) else { return false; }
    let ok = if norm_host.contains_byte(':') {
        out_loc.try_append("https://[") && out_loc.try_append(norm_host) &&
            out_loc.try_push(']') && out_loc.try_append(uri)
    } else {
        out_loc.try_append("https://") && out_loc.try_append(norm_host) &&
            out_loc.try_append(uri)
    };
    guard ok else {
        out_loc.clear();
        return false;
    }
    return true;
}

fn resolve_listener_idx_in_snap(
    snap:         const state::RuntimeSnapshot&,
    listener_cfg: const config::ListenerConfig&,
) -> i32 {
    guard listener_cfg.name.len > 0 else { return -1; }
    for &l, i in snap.listeners {
        if l.name[..] == listener_cfg.name[..] {
            return i as i32;
        }
    }
    return -1;
}

fn format_listener_altsvc_value(
    snap:         const state::RuntimeSnapshot&,
    listener_cfg: const config::ListenerConfig&,
    listener_idx: i32,
    out:          u8[..64]&,
) {
    out.clear();
    guard config::listener_allows_h3(listener_cfg, listener_idx, snap.extra_sni_certs[..]) else {
        return;
    }
    http::format_altsvc_header(out, "h3", listener_cfg.bind_port, H3_ALTSVC_MAX_AGE_SEC, false);
}

fn finalize_local_response(
    status_code: i32,
    action:      dataplane::CoreAction,
    body:        const u8[:],
    keep_alive:  bool,
    via_name:    const u8[:],
    out_dec:     dataplane::CoreDecision&,
    altsvc_val:  const u8[:] = "",
) {
    out_dec.action = action;
    out_dec.status_code = status_code;
    if altsvc_val.len > 0 && !http::has_header(out_dec.response_headers, "alt-svc") {
        let _ = http::append_header(out_dec.response_headers, "Alt-Svc", altsvc_val);
    }
    out_dec.response_body.clear();
    if body.len > 0 {
        out_dec.response_body.append(body);
    }
    let w .= out_dec.response_wire;
    w.clear();
    let status_line = rfc::status_line_h1(status_code);
    if status_line.len > 0 {
        w.append(status_line);
    } else {
        w.append("HTTP/1.1 ");
        (status_code as u64).format_u64_dec(w);
        w.push(' ');
        w.append(rfc::status_phrase(status_code));
        w.append("\r\n");
    }
    if via_name.len > 0 {
        w.append("Server: ");
        w.append(via_name);
        w.append("\r\n");
    }
    w.append(server::get_cached_http_date_header(0));
    let is_empty_status = rfc::is_empty_body_status(status_code);
    if !is_empty_status {
        w.append("Content-Length: ");
        (out_dec.response_body.len as u64).format_u64_dec(w);
        w.append("\r\n");
    }
    for &e in out_dec.response_headers.entries {
        w.append(http::entry_name(out_dec.response_headers, e));
        w.append(": ");
        w.append(http::entry_value(out_dec.response_headers, e));
        w.append("\r\n");
    }
    w.append(if keep_alive { rfc::HTTP1_CONN_KEEP_ALIVE } else { "Connection: close\r\n\r\n" });
    if out_dec.response_body.len > 0 && !is_empty_status {
        w.append(out_dec.response_body[..]);
    }
}

fn emit_local_body_decision(
    out_dec:         dataplane::CoreDecision&,
    action:          dataplane::CoreAction,
    status_code:     i32,
    content_type:    const u8[:],
    body:            const u8[:],
    keep_alive:      bool,
    via_name:        const u8[:],
    retry_after_sec: u64,
    altsvc_val:      const u8[:] = "",
) {
    if out_dec.response_headers.entries.len > 0 {
        http::reset_for_keep_alive(out_dec.response_headers);
    }
    let _ = http::append_header(out_dec.response_headers, "Content-Type", content_type);
    let _ = http::append_header(out_dec.response_headers, "Cache-Control", "no-store");
    if retry_after_sec > 0 {
        var ra_buf: u8[..24] = [];
        retry_after_sec.format_u64_dec(ra_buf);
        let _ = http::append_header(out_dec.response_headers, "Retry-After", ra_buf[..]);
    }
    finalize_local_response(status_code, action, body, keep_alive, via_name, out_dec, altsvc_val);
}

fn emit_error_decision(
    out_dec:         dataplane::CoreDecision&,
    status_code:     i32,
    message:         const u8[:],
    keep_alive:      bool,
    via_name:        const u8[:],
    retry_after_sec: u64,
    altsvc_val:      const u8[:] = "",
) {
    emit_local_body_decision(
        out_dec, dataplane::CoreAction.RespondError, status_code, "text/plain",
        message, keep_alive, via_name, retry_after_sec, altsvc_val,
    );
}

fn wants_html_error_page(
    uri:   const u8[:],
    hdrs:  const http::HeaderMap&,
    spill: const SpillSliceView&,
) -> bool {
    let path, _, _ = uri.partition_byte('?');
    if path.starts_with("/v1/") || path == "/v1" || path.starts_with("/webhook/") || path == "/healthz" {
        return false;
    }
    let acc = http::get_header_slices(hdrs, spill.entries, spill.raw, "accept");
    return acc.contains_fold("text/html");
}

fn emit_gateway_error_decision(
    snap:        const state::RuntimeSnapshot&,
    head:        const dataplane::ProxyRequestHead&,
    spill:       const SpillSliceView&,
    out_dec:     dataplane::CoreDecision&,
    status_code: i32,
    message:     const u8[:],
    keep_alive:  bool,
    via_name:    const u8[:],
    altsvc_val:  const u8[:] = "",
) {
    let is_maint = status_code == rfc::STATUS_SERVICE_UNAVAILABLE ||
        status_code == rfc::STATUS_BAD_GATEWAY ||
        status_code == rfc::STATUS_GATEWAY_TIMEOUT;
    if is_maint && snap.maintenance_html.len > 0 &&
        wants_html_error_page(head.uri[..], head.headers, spill) {
        emit_local_body_decision(
            out_dec, dataplane::CoreAction.RespondError, status_code, "text/html; charset=utf-8",
            snap.maintenance_html[..], keep_alive, via_name, 5, altsvc_val,
        );
        return;
    }
    emit_error_decision(out_dec, status_code, message, keep_alive, via_name, 0, altsvc_val);
}

fn emit_redirect_decision(
    out_dec:    dataplane::CoreDecision&,
    location:   const u8[:],
    keep_alive: bool,
    via_name:   const u8[:],
    altsvc_val: const u8[:] = "",
) {
    if out_dec.response_headers.entries.len > 0 {
        http::reset_for_keep_alive(out_dec.response_headers);
    }
    let _ = http::append_header(out_dec.response_headers, "Location", location);
    let _ = http::append_header(out_dec.response_headers, "Cache-Control", "no-store");
    finalize_local_response(
        rfc::STATUS_PERMANENT_REDIRECT, dataplane::CoreAction.RedirectHttps, "",
        keep_alive, via_name, out_dec, altsvc_val,
    );
}

fn resolve_snapshot_pool_idx(
    snap:      const state::RuntimeSnapshot&,
    route_idx: i32,
    pool_name: const u8[:],
) -> i32 {
    let ri = route_idx as i64;
    if ri >= 0 && ri < snap.route_pool_indices.len {
        let cached: i64 = snap.route_pool_indices[ri];
        if cached >= 0 && cached < snap.pools.len {
            return cached as i32;
        }
    }
    return state::find_snapshot_pool_index(snap, pool_name);
}

fn ensure_route_rate_limiter(
    limiters:  security::EdgeRateLimiter[>..]&,
    route_idx: i32,
    cfg:       const config::RateLimitConfig&,
) -> bool {
    guard route_idx >= 0 else { return false; }
    let idx = route_idx as i64;
    while limiters.len <= idx {
        limiters.push(security::EdgeRateLimiter { .. });
    }
    guard idx >= 0 && idx < limiters.len else { return false; }
    let rl .= limiters[idx];
    if rl.arena_slot < 0 || rl.generation == 0 {
        rl = security::new_edge_rate_limiter(cfg.rps, cfg.burst);
        return rl.arena_slot >= 0;
    }
    let expected = security::new_gcra_config(cfg.rps, cfg.burst);
    if rl.config.emission_interval_ns != expected.emission_interval_ns ||
        rl.config.tau_ns != expected.tau_ns {
        rl.config = expected;
    }
    return true;
}

fn calc_ceil_div_u64(n: u64, d: u64) -> u64 {
    guard d > 0 && n > 0 else { return 0; }
    return ((n - 1) / d) + 1;
}

fn calc_worker_target_cap(max_conns_per_target: i32, workers: i32) -> i32 {
    guard max_conns_per_target > 0 else { return 0; }
    if workers <= 1 { return max_conns_per_target; }
    return calc_ceil_div_u64(max_conns_per_target as u64, workers as u64) as i32;
}

inline fn has_selectable_target_masked(
    cluster:    const proxy::UpstreamCluster&,
    tried_mask: u16,
    worker_cap: i32,
    now_ms:     i64 = 0,
) -> bool {
    guard cluster.targets.len > 0 && !cluster.circuit_open else { return false; }
    let eff_ms = if now_ms > 0 {
        now_ms
    } else {
        (core::as_nanos(core::monotonic_now()) / 1000000) as! i64
    };
    for &t, i in cluster.targets {
        let bit = core::shl_sat_u64(1, i as u32) as u16;
        let routable = t.is_healthy || t.health_state == proxy::UpstreamHealthState.Probing;
        let ejected = t.ejected_until_ms > 0 && eff_ms < t.ejected_until_ms;
        if (tried_mask & bit) == 0 && routable && !t.draining && !ejected &&
            (worker_cap <= 0 || t.active_conns < worker_cap) {
            return true;
        }
    }
    return false;
}

fn select_masked_cluster_target(
    cluster:    proxy::UpstreamCluster&,
    tried_mask: u16,
    worker_cap: i32,
    hash_key:   const u8[:],
    now_ms:     i64 = 0,
) -> i32, bool {
    guard cluster.targets.len > 0 && !cluster.circuit_open else { return -1, false; }
    let eff_ms = if now_ms > 0 {
        now_ms
    } else {
        (core::as_nanos(core::monotonic_now()) / 1000000) as! i64
    };
    var masked: u16 = 0;
    for &t, i in cluster.targets {
        if t.is_healthy && t.ejected_until_ms > 0 && eff_ms >= t.ejected_until_ms {
            t.ejected_until_ms = 0;
        }
        let bit = core::shl_sat_u64(1, i as u32) as u16;
        let ejected = t.ejected_until_ms > 0 && eff_ms < t.ejected_until_ms;
        let blocked = ((tried_mask & bit) != 0) ||
            (worker_cap > 0 && t.active_conns >= worker_cap) ||
            ejected;
        if !t.draining && blocked {
            t.draining = true;
            masked |= bit;
        }
    }
    defer if masked != 0 {
        for &t, i in cluster.targets {
            if (masked & (core::shl_sat_u64(1, i as u32) as u16)) != 0 {
                t.draining = false;
            }
        }
    };
    return proxy::select_upstream_with_key(cluster, hash_key);
}

struct RouteSerializePolicy {
    preserve_host:       bool        = false,
    trust_incoming_xff:  bool        = false,
    allow_ws:            bool        = false,
    max_conns_per_t:     i32         = 0,
    via_name:            const u8[:] = "",
    forward_client_cert: bool        = false,
    client_cert_der:     const u8[:] = "",
}

fn fill_route_proxy_config(pol: const RouteSerializePolicy&, out_cfg: proxy::Config&) {
    out_cfg.preserve_host = pol.preserve_host;
    out_cfg.trust_incoming_xff = pol.trust_incoming_xff;
    out_cfg.max_active_conns_per_target = pol.max_conns_per_t;
    out_cfg.enable_rate_limiting = false;
    out_cfg.forward_client_cert = pol.forward_client_cert && pol.client_cert_der.len > 0;
    if out_cfg.forward_client_cert && pol.client_cert_der.len <= out_cfg.client_cert_der.cap {
        let _ = out_cfg.client_cert_der.try_set(pol.client_cert_der);
        out_cfg.client_cert_der_len = out_cfg.client_cert_der.len as i32;
    } else {
        out_cfg.client_cert_der.clear();
        out_cfg.client_cert_der_len = 0;
    }
    out_cfg.upgrade_policy = if pol.allow_ws {
        proxy::UpgradePolicy.AllowWebSocket
    } else {
        proxy::UpgradePolicy.Strip
    };
    let _ = out_cfg.via_pseudonym.try_set(pol.via_name);
}

fn copy_extra_sni_to_cert_cfg(
    ex:     const config::ExtraSniCertConfig&,
    out_sc: config::SniCertConfig&,
) {
    out_sc = config::SniCertConfig {
        domain:                          ex.domain,
        cert_file:                       ex.cert_file,
        key_file:                        ex.key_file,
        client_ca_file:                  ex.client_ca_file,
        client_auth:                     ex.client_auth,
        has_client_auth_override:        ex.has_client_auth_override,
        client_cert_header:              ex.client_cert_header,
        has_client_cert_header_override: ex.has_client_cert_header_override,
    };
}

fn match_inline_sni_cert(
    certs:     const config::SniCertConfig[:],
    clean:     const u8[:],
    best_wild: i64&,
    best_len:  i64&,
) -> i64 {
    best_wild = -1;
    best_len = -1;
    for &sc, i in certs {
        let dom = sc.domain[..].trim_end_byte('.');
        if dom.eq_ascii_fold(clean) { return i; }
        if server::sni_pattern_matches(dom, clean) && dom.len > best_len {
            best_wild = i;
            best_len = dom.len;
        }
    }
    return -1;
}

fn match_extra_sni_cert(
    extras:       const config::ExtraSniCertConfig[:],
    listener_idx: i32,
    clean:        const u8[:],
    best_wild:    i64&,
    best_len:     i64&,
) -> i64 {
    best_wild = -1;
    best_len = -1;
    guard listener_idx >= 0 else { return -1; }
    for &ex, i in extras {
        if ex.listener_idx != listener_idx { continue; }
        let dom = ex.domain[..].trim_end_byte('.');
        if dom.eq_ascii_fold(clean) { return i; }
        if server::sni_pattern_matches(dom, clean) && dom.len > best_len {
            best_wild = i;
            best_len = dom.len;
        }
    }
    return -1;
}

// Resolves the best matching SNI override across `lcfg.sni_certs` and `snap.extra_sni_certs`
// for `listener_idx`. Exact matches win over wildcards; longest wildcard wins across both lists.
fn resolve_matched_sni_cert_config(
    snap:         const state::RuntimeSnapshot&,
    lcfg:         const config::ListenerConfig&,
    listener_idx: i32,
    sni:          const u8[:],
    out_sc:       config::SniCertConfig&,
) -> bool {
    out_sc = config::SniCertConfig { .. };
    let clean = sni.trim_end_byte('.');
    guard clean.len > 0 else { return false; }
    var wild_inline:     i64 = -1;
    var wild_inline_len: i64 = -1;
    let exact_inline = match_inline_sni_cert(lcfg.sni_certs[..], clean, wild_inline, wild_inline_len);
    if exact_inline >= 0 && exact_inline < lcfg.sni_certs.len {
        out_sc = lcfg.sni_certs[exact_inline];
        return true;
    }
    var wild_extra:     i64 = -1;
    var wild_extra_len: i64 = -1;
    let exact_extra = match_extra_sni_cert(
        snap.extra_sni_certs[..], listener_idx, clean, wild_extra, wild_extra_len,
    );
    if exact_extra >= 0 && exact_extra < snap.extra_sni_certs.len {
        copy_extra_sni_to_cert_cfg(snap.extra_sni_certs[exact_extra], out_sc);
        return true;
    }
    if wild_extra >= 0 && wild_extra < snap.extra_sni_certs.len && wild_extra_len > wild_inline_len {
        copy_extra_sni_to_cert_cfg(snap.extra_sni_certs[wild_extra], out_sc);
        return true;
    }
    if wild_inline >= 0 && wild_inline < lcfg.sni_certs.len {
        out_sc = lcfg.sni_certs[wild_inline];
        return true;
    }
    return false;
}

fn resolve_effective_client_cert_header(
    snap:         const state::RuntimeSnapshot&,
    lcfg:         const config::ListenerConfig&,
    listener_idx: i32,
    sni:          const u8[:],
) -> bool {
    var sc = config::SniCertConfig { .. };
    if resolve_matched_sni_cert_config(snap, lcfg, listener_idx, sni, sc) &&
        sc.has_client_cert_header_override {
        return sc.client_cert_header;
    }
    return lcfg.client_cert_header;
}

const SYNTH_HDR_HOST:    u8 = 1;
const SYNTH_HDR_CHUNKED: u8 = 2;

inline fn append_entries_into_spill(
    entries:   const http::HeaderEntry[:],
    stack_raw: const u8[:],
    spill_raw: const u8[:],
    dst_hdrs:  http::HeaderMap&,
    dst_arena: http::OverflowArena&,
) -> bool {
    for &ent in entries {
        let sn = http::resolve_entry_name_buf(stack_raw, spill_raw, ent);
        let sv = http::resolve_entry_value_buf(stack_raw, spill_raw, ent);
        guard http::append_header_spill(dst_hdrs, dst_arena, sn, sv) else { return false; }
    }
    return true;
}

fn build_retry_hash_key(
    pool_cfg: const state::SnapshotPool&,
    peer_ip:  const u8[:],
    uri:      const u8[:],
    hdrs:     const http::HeaderMap&,
    spill:    const SpillSliceView&,
    out_key:  u8[..256]&,
) {
    out_key.clear();
    guard pool_cfg.cluster.policy == proxy::LbPolicy.ConsistentHash else { return; }
    let _ = router::extract_hash_key(pool_cfg.hash_key, peer_ip, uri, hdrs, out_key);
    let has_spill = spill.raw.len > 0 || spill.entries.len > 0;
    if out_key.len == 0 && has_spill && pool_cfg.hash_key.kind == config::HashKeyKind.Header {
        let hv = http::get_header_slices(hdrs, spill.entries, spill.raw, pool_cfg.hash_key.param[..]);
        let _ = out_key.try_set(hv);
    }
}

fn calc_forwarded_header_synth_mask(
    head:  const dataplane::ProxyRequestHead&,
    spill: const SpillSliceView&,
) -> u8 {
    var mask: u8 = 0;
    if head.host.len > 0 && !http::has_header_slices(head.headers, spill.entries, spill.raw, "Host") {
        mask |= SYNTH_HDR_HOST;
    }
    if head.body_mode == proxy::StreamBodyMode.Chunked &&
        !http::has_header_slices(head.headers, spill.entries, spill.raw, "transfer-encoding") &&
        !http::has_header_slices(head.headers, spill.entries, spill.raw, "content-length") {
        mask |= SYNTH_HDR_CHUNKED;
    }
    return mask;
}

fn serialize_upstream_head_direct(
    cfg:           const proxy::Config&,
    target:        const proxy::UpstreamTarget&,
    method:        const u8[:],
    rewritten_uri: const u8[:],
    in_headers:    const http::HeaderMap&,
    spill:         const SpillSliceView&,
    client_ip:     const u8[:],
    eff_scheme:    const u8[:],
    out_wire:      u8[>..]&,
) -> bool {
    var forward_headers = http::HeaderMap { .. };
    var forward_arena = http::OverflowArena { .. };
    defer http::reset_overflow_arena(forward_arena);
    var host_buf: u8[..160] = [];
    guard proxy_internal::format_upstream_authority(
        target.host[..], target.port, cfg.preserve_host, host_buf,
    ) else { return false; }
    guard proxy::filter_and_forward_headers_status_impl(
        in_headers, spill.entries, spill.raw, forward_headers, forward_arena,
        client_ip, eff_scheme, host_buf[..], cfg, method,
    ) == proxy::ProxyPrepareStatus.Ok &&
        proxy_internal::apply_max_forwards_policy_spill(
            method, forward_headers, forward_arena,
        ) == proxy::ProxyPrepareStatus.Ok &&
        proxy_internal::ensure_forwarded_head_framing_spill(
            in_headers, spill.entries, spill.raw, forward_headers, forward_arena,
            method, cfg.http_version[..],
        ) else { return false; }
    return proxy::serialize_upstream_request_spill(
        method, rewritten_uri, forward_headers, forward_arena, "", out_wire, cfg.http_version[..],
    );
}

fn serialize_upstream_head_with_synth(
    cfg:           const proxy::Config&,
    target:        const proxy::UpstreamTarget&,
    head:          const dataplane::ProxyRequestHead&,
    spill:         const SpillSliceView&,
    synth_mask:    u8,
    rewritten_uri: const u8[:],
    client_ip:     const u8[:],
    eff_scheme:    const u8[:],
    out_wire:      u8[>..]&,
) -> i32 {
    var fwd_headers = http::HeaderMap { .. };
    var fwd_arena = http::OverflowArena { .. };
    defer http::reset_overflow_arena(fwd_arena);
    if spill.raw.len > 0 || spill.entries.len > 0 {
        guard append_entries_into_spill(
            head.headers.entries[..], head.headers.raw_buf[..], spill.raw, fwd_headers, fwd_arena,
        ) && append_entries_into_spill(
            spill.entries, head.headers.raw_buf[..], spill.raw, fwd_headers, fwd_arena,
        ) else { return rfc::STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE; }
    } else {
        fwd_headers = head.headers;
    }
    if (synth_mask & SYNTH_HDR_HOST) != 0 {
        guard http::append_header_spill(fwd_headers, fwd_arena, "Host", head.host[..]) else {
            return rfc::STATUS_BAD_REQUEST;
        }
    }
    if (synth_mask & SYNTH_HDR_CHUNKED) != 0 {
        guard http::append_header_spill(
            fwd_headers, fwd_arena, "Transfer-Encoding", "chunked",
        ) else { return rfc::STATUS_BAD_REQUEST; }
    }
    let fwd_spill = SpillSliceView {
        entries: fwd_arena.spill_entries[..],
        raw:     fwd_arena.spill_raw[..],
    };
    return if serialize_upstream_head_direct(
        cfg, target, head.method[..], rewritten_uri, fwd_headers, fwd_spill,
        client_ip, eff_scheme, out_wire,
    ) { rfc::STATUS_OK } else { rfc::STATUS_BAD_GATEWAY };
}

inline fn is_fast_up_head_complex_header(hn: const u8[:]) -> bool {
    if proxy::is_forwarded_metadata_header(hn) { return true; }
    return (hn.len == 2 && hn.eq_ascii_fold("te")) ||
        (hn.len == 3 && hn.eq_ascii_fold("via")) ||
        (hn.len == 7 && (hn.eq_ascii_fold("upgrade") || hn.eq_ascii_fold("trailer"))) ||
        (hn.len == 9 && hn.eq_ascii_fold("forwarded")) ||
        (hn.len == 10 && hn.eq_ascii_fold("keep-alive")) ||
        (hn.len == 12 && hn.eq_ascii_fold("max-forwards")) ||
        (hn.len == 14 && hn.eq_ascii_fold("content-length")) ||
        (hn.len == 15 && hn.eq_ascii_fold("x-forwarded-for")) ||
        (hn.len == 16 && (hn.eq_ascii_fold("proxy-connection") || hn.eq_ascii_fold("x-forwarded-host"))) ||
        (hn.len == 17 && (hn.eq_ascii_fold("transfer-encoding") || hn.eq_ascii_fold("x-forwarded-proto"))) ||
        (hn.len == 18 && hn.eq_ascii_fold("proxy-authenticate")) ||
        (hn.len == 19 && hn.eq_ascii_fold("proxy-authorization"));
}

fn validate_fast_up_head_entries(
    head:         const dataplane::ProxyRequestHead&,
    host_ent_idx: i64&,
) -> bool {
    host_ent_idx = -1;
    for ei in head.headers.entries.len {
        let ent .= head.headers.entries[ei];
        let hn = http::entry_name(head.headers, ent);
        let hv = http::entry_value(head.headers, ent);
        guard http::is_valid_header_name(hn) && http::is_valid_header_value(hv) else {
            return false;
        }
        if hn.len == 10 && hn.eq_ascii_fold("connection") {
            let tv = hv.trim_lws();
            guard tv.eq_ascii_fold("keep-alive") || tv.eq_ascii_fold("close") else {
                return false;
            }
            continue;
        }
        if hn.len == 4 && hn.eq_ascii_fold("host") {
            let th = hv.trim_lws();
            guard host_ent_idx < 0 && th.len > 0 && wire::is_valid_h1_host_value(th) else {
                return false;
            }
            host_ent_idx = ei;
            continue;
        }
        if is_fast_up_head_complex_header(hn) {
            return false;
        }
    }
    if host_ent_idx < 0 {
        let hh = head.host[..].trim_lws();
        guard hh.len > 0 && wire::is_valid_h1_host_value(hh) else { return false; }
    }
    return true;
}

inline fn append_fast_up_head_trailers(
    pol:          const RouteSerializePolicy&,
    head:         const dataplane::ProxyRequestHead&,
    host_ent_idx: i64,
    host_buf:     const u8[:],
    client_ip:    const u8[:],
    eff_scheme:   const u8[:],
    out_wire:     u8[>..]&,
) {
    if pol.preserve_host && host_ent_idx < 0 {
        out_wire.append("Host: ");
        out_wire.append(head.host[..].trim_lws());
        out_wire.append("\r\n");
    } else if !pol.preserve_host && host_buf.len > 0 {
        out_wire.append("Host: ");
        out_wire.append(host_buf);
        out_wire.append("\r\n");
    }
    if client_ip.len > 0 {
        out_wire.append("X-Forwarded-For: ");
        out_wire.append(client_ip);
        out_wire.append("\r\n");
    }
    if eff_scheme.len > 0 {
        out_wire.append("X-Forwarded-Proto: ");
        out_wire.append(eff_scheme);
        out_wire.append("\r\n");
    }
    if !pol.preserve_host {
        let xfh = if host_ent_idx >= 0 && host_ent_idx < head.headers.entries.len {
            http::entry_value(head.headers, head.headers.entries[host_ent_idx]).trim_lws()
        } else {
            head.host[..].trim_lws()
        };
        if xfh.len > 0 {
            out_wire.append("X-Forwarded-Host: ");
            out_wire.append(xfh);
            out_wire.append("\r\n");
        }
    }
    if pol.via_name.len > 0 {
        out_wire.append("Via: 1.1 ");
        out_wire.append(pol.via_name);
        out_wire.append("\r\n");
    }
    out_wire.append("\r\n");
}

// Fast single-pass HTTP/1.1 upstream request serializer for clean GET/HEAD requests,
// avoiding the 10-20 KiB stack HeaderMap and 4.7 KiB proxy::Config allocations on the hot path.
fn try_fast_serialize_upstream_head(
    pol:           const RouteSerializePolicy&,
    target:        const proxy::UpstreamTarget&,
    head:          const dataplane::ProxyRequestHead&,
    spill:         const SpillSliceView&,
    rewritten_uri: const u8[:],
    client_ip:     const u8[:],
    eff_scheme:    const u8[:],
    out_wire:      u8[>..]&,
) -> bool {
    let m = head.method[..];
    guard spill.entries.len == 0 && spill.raw.len == 0 &&
        (m == "GET" || m == "HEAD") &&
        head.body_mode == proxy::StreamBodyMode.FixedLength &&
        head.content_length == 0 &&
        !pol.trust_incoming_xff &&
        !pol.allow_ws &&
        !pol.forward_client_cert &&
        rewritten_uri.len > 0 && rewritten_uri[0] == '/' &&
        wire::is_valid_h1_request_target(rewritten_uri) else {
        return false;
    }
    if client_ip.len > 0 && !http::is_valid_header_value(client_ip) { return false; }
    if eff_scheme.len > 0 && !http::is_valid_header_value(eff_scheme) { return false; }
    if pol.via_name.len > 0 && !http::is_valid_header_value(pol.via_name) {
        return false;
    }

    var host_ent_idx: i64 = -1;
    guard validate_fast_up_head_entries(head, host_ent_idx) else { return false; }
    var host_buf: u8[..160] = [];
    if !pol.preserve_host {
        guard proxy_internal::format_upstream_authority(
            target.host[..], target.port, false, host_buf,
        ) && wire::is_valid_h1_host_value(host_buf[..]) else {
            return false;
        }
    }

    out_wire.clear();
    out_wire.append(m);
    out_wire.push(' ');
    out_wire.append(rewritten_uri);
    out_wire.append(" HTTP/1.1\r\n");
    for &ent in head.headers.entries {
        let hn = http::entry_name(head.headers, ent);
        if hn.len == 10 && hn.eq_ascii_fold("connection") { continue; }
        if !pol.preserve_host && hn.len == 4 && hn.eq_ascii_fold("host") { continue; }
        out_wire.append(hn);
        out_wire.append(": ");
        out_wire.append(http::entry_value(head.headers, ent));
        out_wire.append("\r\n");
    }
    append_fast_up_head_trailers(pol, head, host_ent_idx, host_buf[..], client_ip, eff_scheme, out_wire);
    return true;
}

fn select_and_serialize_upstream_head(
    cluster:       proxy::UpstreamCluster&,
    pol:           const RouteSerializePolicy&,
    tried_mask:    u16,
    worker_cap:    i32,
    head:          const dataplane::ProxyRequestHead&,
    spill:         const SpillSliceView&,
    rewritten_uri: const u8[:],
    client_ip:     const u8[:],
    eff_scheme:    const u8[:],
    hash_key:      const u8[:],
    out_wire:      u8[>..]&,
    now_ms:        i64 = 0,
) -> i32, i32 {
    let t_idx, ok_sel = select_masked_cluster_target(
        cluster, tried_mask, worker_cap, hash_key, now_ms,
    );
    let ti = t_idx as i64;
    guard ok_sel && ti >= 0 && ti < cluster.targets.len else {
        return -1, rfc::STATUS_SERVICE_UNAVAILABLE;
    }
    var committed = false;
    defer if !committed {
        proxy::release_upstream_connection(cluster, t_idx);
        out_wire.clear();
    };
    let target .= cluster.targets[ti];
    guard !proxy_internal::is_target_concurrency_saturated(
        target, pol.max_conns_per_t,
    ) else { return -1, rfc::STATUS_SERVICE_UNAVAILABLE; }
    if try_fast_serialize_upstream_head(
        pol, target, head, spill, rewritten_uri, client_ip, eff_scheme, out_wire,
    ) {
        committed = true;
        return t_idx, rfc::STATUS_OK;
    }
    var cfg = proxy::Config { .. };
    fill_route_proxy_config(pol, cfg);
    let synth_mask = calc_forwarded_header_synth_mask(head, spill);
    if synth_mask != 0 {
        let st = serialize_upstream_head_with_synth(
            cfg, target, head, spill, synth_mask, rewritten_uri, client_ip, eff_scheme, out_wire,
        );
        guard st == rfc::STATUS_OK else { return -1, st; }
    } else {
        guard serialize_upstream_head_direct(
            cfg, target, head.method[..], rewritten_uri, head.headers, spill,
            client_ip, eff_scheme, out_wire,
        ) else { return -1, rfc::STATUS_BAD_GATEWAY; }
    }
    committed = true;
    return t_idx, rfc::STATUS_OK;
}

fn try_match_acme_http01(
    snap:     const state::RuntimeSnapshot&,
    head:     const dataplane::ProxyRequestHead&,
    via_name: const u8[:],
    out_dec:  dataplane::CoreDecision&,
) -> bool {
    guard snap.acme_challenges.len > 0 || snap.acme_storage_dir.len > 0 else { return false; }
    guard head.method[..].eq_ascii_fold("GET") else { return false; }
    let path_only, _, _ = head.uri[..].partition_byte('?');
    var key_auth: u8[..512] = [];
    var matched = false;
    if snap.acme_challenges.len > 0 {
        var mem_auth: u8[..256] = [];
        if auth::find_acme_challenge(snap.acme_challenges[..], path_only, mem_auth) {
            matched = key_auth.try_set(mem_auth[..]);
        }
    }
    if !matched && snap.acme_storage_dir.len > 0 {
        let tok, is_acme = path_only.strip_prefix(rfc::ACME_HTTP01_PREFIX[..]);
        if is_acme && acme_mgr::is_valid_acme_challenge_token(tok) {
            matched = acme_mgr::load_http01_challenge_file(snap.acme_storage_dir[..], tok, key_auth);
        }
    }
    guard matched else { return false; }
    emit_local_body_decision(
        out_dec, dataplane::CoreAction.ServeAcme, rfc::STATUS_OK, "text/plain",
        key_auth[..], head.keep_alive, via_name, 0,
    );
    return true;
}

fn try_handle_pre_route_policy(
    snap:         const state::RuntimeSnapshot&,
    listener_cfg: const config::ListenerConfig&,
    listener_idx: i32,
    head:         const dataplane::ProxyRequestHead&,
    norm_host:    const u8[:],
    via_name:     const u8[:],
    altsvc_val:   const u8[:],
    out_dec:      dataplane::CoreDecision&,
) -> bool {
    if !is_sni_host_allowed(snap, listener_cfg, head.tls_sni[..], norm_host, listener_idx) {
        emit_error_decision(
            out_dec, rfc::STATUS_MISDIRECTED_REQUEST, "misdirected request",
            head.keep_alive, via_name, 0, altsvc_val,
        );
        return true;
    }
    guard listener_cfg.protocol == config::ListenerProtocol.Http else { return false; }
    if try_match_acme_http01(snap, head, via_name, out_dec) { return true; }
    guard listener_cfg.redirect_to_https else { return false; }
    var loc_buf: u8[..8448] = [];
    guard build_https_redirect_location(norm_host, head.uri[..], loc_buf) else {
        emit_error_decision(
            out_dec, rfc::STATUS_BAD_REQUEST, "redirect URI too large", false, via_name, 0,
        );
        return true;
    }
    emit_redirect_decision(out_dec, loc_buf[..], head.keep_alive, via_name);
    return true;
}

fn check_route_rate_limit_allowed(
    limiters:   security::EdgeRateLimiter[>..]&,
    route_idx:  i32,
    rt_cfg:     const config::RateLimitConfig&,
    head:       const dataplane::ProxyRequestHead&,
    eff_now:    u64,
    via_name:   const u8[:],
    altsvc_val: const u8[:],
    out_dec:    dataplane::CoreDecision&,
) -> bool {
    guard rt_cfg.enabled else { return true; }
    let ri = route_idx as i64;
    let ok_rl = ensure_route_rate_limiter(limiters, route_idx, rt_cfg);
    guard ok_rl && ri >= 0 && ri < limiters.len else {
        emit_error_decision(
            out_dec, rfc::STATUS_INTERNAL_SERVER_ERROR, "rate limiter unavailable", false,
            via_name, 0, altsvc_val,
        );
        return false;
    }
    let rl_key: const u8[:] = if head.client_ip.len > 0 { head.client_ip[..] } else { "unknown" };
    let rl_dec = security::check_edge_rate_limit(limiters[ri], rl_key, 1, eff_now);
    guard !rl_dec.allowed else { return true; }
    let retry_sec = max(
        calc_ceil_div_u64(rl_dec.retry_after_ns, dataplane::NS_PER_SECOND),
        dataplane::DEFAULT_RETRY_AFTER_SEC,
    );
    emit_error_decision(
        out_dec, rfc::STATUS_TOO_MANY_REQUESTS, "rate limit exceeded", head.keep_alive, via_name,
        retry_sec, altsvc_val,
    );
    return false;
}

fn dispatch_matched_route(
    snap:            state::RuntimeSnapshot&,
    limiters:        security::EdgeRateLimiter[>..]&,
    listener_cfg:    const config::ListenerConfig&,
    route_idx:       i32,
    pool_idx:        i32,
    rewritten_uri:   const u8[:],
    head:            const dataplane::ProxyRequestHead&,
    spill:           const SpillSliceView&,
    via_name:        const u8[:],
    altsvc_val:      const u8[:],
    eff_now:         u64,
    out_dec:         dataplane::CoreDecision&,
    client_cert_der: const u8[:] = "",
) -> bool {
    let ri = route_idx as i64;
    let pi = pool_idx as i64;
    guard ri >= 0 && ri < snap.routes.len && pi >= 0 && pi < snap.pools.len else { return false; }
    let rt .= snap.routes[ri];
    let pool .= snap.pools[pi];
    out_dec.route_idx = route_idx;
    out_dec.pool_idx = pool_idx;
    guard check_route_rate_limit_allowed(
        limiters, route_idx, rt.rate_limit, head, eff_now, via_name, altsvc_val, out_dec,
    ) else { return true; }
    if rt.max_body_bytes > 0 && head.content_length > rt.max_body_bytes {
        emit_error_decision(
            out_dec, rfc::STATUS_CONTENT_TOO_LARGE, "request entity too large", false, via_name, 0,
            altsvc_val,
        );
        return true;
    }

    let now_ms = (eff_now / 1000000) as! i64;
    let worker_cap = calc_worker_target_cap(pool.max_conns_per_target, snap.runtime.workers);
    var target_idx: i32 = -1;
    var err_st:     i32 = rfc::STATUS_SERVICE_UNAVAILABLE;
    if has_selectable_target_masked(pool.cluster, 0, worker_cap, now_ms) {
        let fb: const u8[:] = if listener_cfg.protocol == config::ListenerProtocol.Https {
            "https"
        } else {
            "http"
        };
        let eff_scheme: const u8[:] = if head.scheme.len > 0 { head.scheme[..] } else { fb };
        var hash_key: u8[..256] = [];
        build_retry_hash_key(pool, head.client_ip[..], head.uri[..], head.headers, spill, hash_key);
        let listener_idx = resolve_listener_idx_in_snap(snap, listener_cfg);
        let fwd_cert = resolve_effective_client_cert_header(
            snap, listener_cfg, listener_idx, head.tls_sni[..],
        );
        let pol = RouteSerializePolicy {
            preserve_host:       rt.preserve_host,
            trust_incoming_xff:  snap.runtime.trust_xff,
            allow_ws:            rt.allow_websocket && head.is_ws_upgrade,
            max_conns_per_t:     worker_cap,
            via_name:            via_name,
            forward_client_cert: fwd_cert,
            client_cert_der:     if fwd_cert { client_cert_der } else { "" },
        };
        target_idx, err_st = select_and_serialize_upstream_head(
            pool.cluster, pol, 0, worker_cap, head, spill, rewritten_uri,
            head.client_ip[..], eff_scheme, hash_key[..], out_dec.upstream_head, now_ms,
        );
    }
    guard target_idx >= 0 else {
        let msg: const u8[:] = if err_st == rfc::STATUS_SERVICE_UNAVAILABLE {
            "no healthy upstream targets"
        } else {
            "upstream request preparation failed"
        };
        emit_gateway_error_decision(
            snap, head, spill, out_dec, err_st, msg, false, via_name, altsvc_val,
        );
        return true;
    }

    out_dec.action = dataplane::CoreAction.ForwardUpstream;
    out_dec.status_code = rfc::STATUS_OK;
    out_dec.target_idx = target_idx;
    out_dec.disable_buffering = rt.disable_response_buffering;
    out_dec.is_ws_upgrade = rt.allow_websocket && head.is_ws_upgrade;
    out_dec.allow_retry_connect = (rt.retry_idempotent_on_connect_fail > 0) &&
        rfc::is_idempotent_method(head.method[..]);
    out_dec.preferred_encoding = resolve_request_preferred_encoding(
        snap.runtime.compression, head, spill,
    );
    return true;
}

inline fn resolve_request_preferred_encoding(
    cfg:   const config::CompressionConfig&,
    head:  const dataplane::ProxyRequestHead&,
    spill: const SpillSliceView&,
) -> dataplane::ResponseEncoding {
    guard cfg.enabled else { return dataplane::ResponseEncoding.Identity; }
    let ae = http::get_header_slices(head.headers, spill.entries, spill.raw, "accept-encoding");
    return negotiate_response_encoding(cfg, ae);
}

// Finds the best matching non-default SNI cert index in `certs` scoped to `listener_idx`.
// Uses single-label TLS wildcard matching and prefers exact matches then longest wildcards.
fn find_matching_sni_cert_idx(
    certs:        const state::SniCertMeta[:],
    listener_idx: i32,
    norm_name:    const u8[:],
) -> i64 {
    var best_wild_idx: i64 = -1;
    var best_wild_len: i64 = -1;
    for &meta, i in certs {
        if meta.is_default || meta.domain.len == 0 { continue; }
        if meta.listener_idx >= 0 && meta.listener_idx != listener_idx { continue; }
        let dom = meta.domain[..].trim_end_byte('.');
        if dom.eq_ascii_fold(norm_name) { return i; }
        if server::sni_pattern_matches(dom, norm_name) && dom.len > best_wild_len {
            best_wild_idx = i;
            best_wild_len = dom.len;
        }
    }
    return best_wild_idx;
}

fn resolve_effective_mtls_req(
    snap:         const state::RuntimeSnapshot&,
    listener_cfg: const config::ListenerConfig&,
    listener_idx: i32,
    name:         const u8[:],
    out_ca:       u8[..256]&,
) -> bool {
    out_ca.clear();
    var sc = config::SniCertConfig { .. };
    if resolve_matched_sni_cert_config(snap, listener_cfg, listener_idx, name, sc) &&
        sc.has_client_auth_override {
        if sc.client_auth != config::ClientAuthMode.Required { return false; }
        let ca: const u8[:] = if sc.client_ca_file.len > 0 {
            sc.client_ca_file[..]
        } else {
            listener_cfg.client_ca_file[..]
        };
        let _ = out_ca.try_set(ca);
        return true;
    }
    if listener_cfg.client_auth != config::ClientAuthMode.Required { return false; }
    let _ = out_ca.try_set(listener_cfg.client_ca_file[..]);
    return true;
}

fn is_non_strict_mtls_host_allowed(
    snap:         const state::RuntimeSnapshot&,
    listener_cfg: const config::ListenerConfig&,
    listener_idx: i32,
    clean_sni:    const u8[:],
    norm_host:    const u8[:],
) -> bool {
    let li = if listener_idx >= 0 {
        listener_idx
    } else {
        resolve_listener_idx_in_snap(snap, listener_cfg)
    };
    var host_ca: u8[..256] = [];
    guard resolve_effective_mtls_req(snap, listener_cfg, li, norm_host, host_ca) else {
        return true;
    }
    var sni_ca: u8[..256] = [];
    guard resolve_effective_mtls_req(snap, listener_cfg, li, clean_sni, sni_ca) else {
        return false;
    }
    return host_ca.len > 0 && sni_ca[..] == host_ca[..];
}

// Verifies strict TLS SNI vs HTTP `Host`/`:authority` alignment (RFC 9110 §15.5.22 / RFC 9113 §9.1.2).
// Always enforces effective per-SNI and listener-level mTLS/CA isolation across HTTPS requests.
// Under `strict_sni_host`, also rejects empty SNI and allows exact case-insensitive match or H2
// coalescing only when both names resolve to the same listener-scoped single-label wildcard cert.
fn is_sni_host_allowed(
    snap:         const state::RuntimeSnapshot&,
    listener_cfg: const config::ListenerConfig&,
    tls_sni:      const u8[:],
    norm_host:    const u8[:],
    listener_idx: i32 = -1,
) -> bool {
    guard listener_cfg.protocol == config::ListenerProtocol.Https else {
        return true;
    }
    let clean_sni = tls_sni.trim_end_byte('.');
    let li = if listener_idx >= 0 {
        listener_idx
    } else {
        resolve_listener_idx_in_snap(snap, listener_cfg)
    };
    // Defense(sni-mtls-bypass): Enforce effective mTLS and client CA equivalence unconditionally
    // so wildcard coalescing or strict_sni_host=false cannot cross mTLS boundaries.
    guard is_non_strict_mtls_host_allowed(snap, listener_cfg, li, clean_sni, norm_host) else {
        return false;
    }
    if !listener_cfg.strict_sni_host {
        return true;
    }
    // Defense(sni-host-421): Reject HTTPS requests without TLS SNI under strict_sni_host so
    // clients cannot omit SNI to bypass Host/authority alignment checks.
    guard clean_sni.len > 0 else { return false; }
    if clean_sni.eq_ascii_fold(norm_host) {
        return true;
    }
    let sni_idx = find_matching_sni_cert_idx(snap.sni_certs[..], li, clean_sni);
    let host_idx = find_matching_sni_cert_idx(snap.sni_certs[..], li, norm_host);
    if sni_idx >= 0 && sni_idx < snap.sni_certs.len && sni_idx == host_idx {
        return snap.sni_certs[sni_idx].domain[..].starts_with("*.");
    }
    return false;
}

// Evaluates policy, routing, rate limits, body limits, and upstream target selection on a
// protocol-neutral `ProxyRequestHead` and spill slice view, populating `out_dec`.
//
// Example:
//   listener_cfg = { protocol: Http, redirect_to_https: true }, head = { method: "GET", uri: "/app", host: "a.test" }
//   returns: true, out_dec.action = CoreAction.RedirectHttps, out_dec.status_code = 308
fn evaluate_request_core_slices(
    snap:            state::RuntimeSnapshot&,
    limiters:        security::EdgeRateLimiter[>..]&,
    listener_cfg:    const config::ListenerConfig&,
    head:            const dataplane::ProxyRequestHead&,
    spill:           const SpillSliceView&,
    now_ns:          u64,
    out_dec:         dataplane::CoreDecision&,
    client_cert_der: const u8[:] = "",
) -> bool {
    dataplane::reset_core_decision(out_dec);
    let eff_now = if now_ns > 0 { now_ns } else { core::as_nanos(core::monotonic_now()) };
    let via_name: const u8[:] = if snap.runtime.via_pseudonym.len > 0 {
        snap.runtime.via_pseudonym[..]
    } else {
        "goose-edge"
    };
    let listener_idx = resolve_listener_idx_in_snap(snap, listener_cfg);
    var altsvc_buf: u8[..64] = [];
    format_listener_altsvc_value(snap, listener_cfg, listener_idx, altsvc_buf);
    let altsvc = altsvc_buf[..];

    var norm_host_buf: u8[..255] = [];
    guard !head.method[..].eq_ascii_fold("CONNECT") else {
        emit_error_decision(
            out_dec, rfc::STATUS_METHOD_NOT_ALLOWED, "connect method not allowed", false,
            via_name, 0, altsvc,
        );
        return true;
    }
    let path, query, has_query = head.uri[..].split_once_byte('?');
    let uri_ok = head.method.len > 0 && path.len > 0 && path[0] == '/' &&
        (head.norm_host.len > 0 || router_internal::validate_match_uri_parts(path, query, has_query));
    let host_ok = head.norm_host.len > 0 ||
        router::normalize_host_header(head.host[..], norm_host_buf);
    guard uri_ok && host_ok else {
        emit_error_decision(
            out_dec, rfc::STATUS_BAD_REQUEST, "invalid request or host", false, via_name, 0, altsvc,
        );
        return true;
    }
    let eff_norm_host: const u8[:] = if head.norm_host.len > 0 {
        head.norm_host[..]
    } else {
        norm_host_buf[..]
    };
    if try_handle_pre_route_policy(
        snap, listener_cfg, listener_idx, head, eff_norm_host, via_name, altsvc, out_dec,
    ) {
        return true;
    }

    let best_ri = router_internal::select_best_route_idx(snap.routes[..], eff_norm_host, path);
    guard best_ri >= 0 && best_ri < snap.routes.len else {
        emit_error_decision(
            out_dec, rfc::STATUS_NOT_FOUND, "no matching route", head.keep_alive, via_name, 0, altsvc,
        );
        return true;
    }

    let rcfg .= snap.routes[best_ri];
    let pool_idx = resolve_snapshot_pool_idx(snap, best_ri as i32, rcfg.pool[..]);
    guard pool_idx >= 0 && pool_idx < snap.pools.len else {
        emit_gateway_error_decision(
            snap, head, spill, out_dec, rfc::STATUS_SERVICE_UNAVAILABLE,
            "upstream pool unavailable", false, via_name, altsvc,
        );
        return true;
    }
    if rcfg.strip_prefix.len == 0 {
        return dispatch_matched_route(
            snap, limiters, listener_cfg, best_ri as i32, pool_idx, head.uri[..], head,
            spill, via_name, altsvc, eff_now, out_dec, client_cert_der,
        );
    }
    let spfx = rcfg.strip_prefix[..];
    if spfx.len > 1 && spfx[spfx.len - 1] != '/' &&
        path.len > spfx.len && path[spfx.len] == '/' &&
        path.starts_with(spfx) && spfx.len <= head.uri.len {
        return dispatch_matched_route(
            snap, limiters, listener_cfg, best_ri as i32, pool_idx, head.uri[spfx.len..], head,
            spill, via_name, altsvc, eff_now, out_dec, client_cert_der,
        );
    }
    var rewritten_uri: u8[..8192] = [];
    guard router::rewrite_route_uri(
        path, query, has_query, rcfg.strip_prefix[..], rewritten_uri,
    ) else {
        emit_error_decision(
            out_dec, rfc::STATUS_BAD_REQUEST, "invalid request or host", false, via_name, 0, altsvc,
        );
        return true;
    }
    return dispatch_matched_route(
        snap, limiters, listener_cfg, best_ri as i32, pool_idx, rewritten_uri[..], head,
        spill, via_name, altsvc, eff_now, out_dec, client_cert_der,
    );
}

inline fn compute_upstream_keep_alive_spill(
    raw_hdrs:  const http::HeaderMap&,
    raw_arena: const http::OverflowArena&,
    sc:        i32,
) -> bool {
    guard sc != rfc::STATUS_SWITCHING_PROTOCOLS else { return false; }
    guard !http::is_token_in_connection_header_spill(raw_hdrs, raw_arena, "close") else {
        return false;
    }
    if raw_hdrs.http_major == 1 && raw_hdrs.http_minor == 0 {
        return http::is_token_in_connection_header_spill(raw_hdrs, raw_arena, "keep-alive");
    }
    return true;
}

fn has_rogue_empty_status_framing_spill(
    method:    const u8[:],
    sc:        i32,
    raw_hdrs:  const http::HeaderMap&,
    raw_arena: const http::OverflowArena&,
) -> bool {
    let empty_pair = sc == rfc::STATUS_NO_CONTENT || sc == rfc::STATUS_NOT_MODIFIED;
    guard !method.eq_ascii_fold("HEAD") && empty_pair else { return false; }
    if http::has_header_spill(raw_hdrs, raw_arena, "transfer-encoding") {
        return true;
    }
    let cl = http::get_header_spill(raw_hdrs, raw_arena, "content-length").trim_lws();
    guard cl.len > 0 else { return false; }
    let cl_val, ok_cl = http::validate_content_length_value(cl);
    return !ok_cl || cl_val > 0;
}

fn resolve_upstream_head_framing_spill(
    raw_hdrs:  const http::HeaderMap&,
    raw_arena: const http::OverflowArena&,
    sc:        i32,
    method:    const u8[:],
    out_meta:  UpstreamSpillHeadMeta&,
) -> bool {
    let has_te = http::has_header_spill(raw_hdrs, raw_arena, "transfer-encoding");
    let has_cl = http::has_header_spill(raw_hdrs, raw_arena, "content-length");
    let is_h10 = raw_hdrs.http_major == 1 && raw_hdrs.http_minor == 0;
    let is_1xx = sc >= rfc::STATUS_CONTINUE && sc < rfc::STATUS_OK;
    // RFC 9112 Section 6.1 & 6.3: reject TE+CL, HTTP/1.0 TE, and 1xx TE/CL framing.
    guard !(has_te && has_cl) && !(is_h10 && has_te) && !(is_1xx && (has_te || has_cl)) else {
        return false;
    }
    if method.eq_ascii_fold("HEAD") || rfc::is_empty_body_status(sc) {
        out_meta.content_len = 0;
        out_meta.is_chunked = false;
        let rogue = has_rogue_empty_status_framing_spill(method, sc, raw_hdrs, raw_arena);
        out_meta.keep_alive = !rogue && compute_upstream_keep_alive_spill(raw_hdrs, raw_arena, sc);
        return true;
    }
    if has_te {
        out_meta.is_chunked = true;
        out_meta.content_len = -1;
        out_meta.keep_alive = compute_upstream_keep_alive_spill(raw_hdrs, raw_arena, sc);
        return true;
    }
    if has_cl {
        let cl_val, ok_cl = http::validate_content_length_value(
            http::get_header_spill(raw_hdrs, raw_arena, "content-length"),
        );
        guard ok_cl && cl_val >= 0 else { return false; }
        out_meta.content_len = cl_val;
        out_meta.is_chunked = false;
        out_meta.keep_alive = compute_upstream_keep_alive_spill(raw_hdrs, raw_arena, sc);
        return true;
    }
    out_meta.content_len = -1;
    out_meta.is_chunked = false;
    out_meta.keep_alive = false;
    return true;
}

inline fn append_rewritten_url_header_spill(
    name:      const u8[:],
    clean_url: const u8[:],
    out_hdrs:  http::HeaderMap&,
    out_arena: http::OverflowArena&,
) -> bool {
    var url_buf: u8[..8192] = [];
    let rewritten, ok_url = proxy::try_rewrite_upstream_url(clean_url, "", "", url_buf);
    guard ok_url else { return false; }
    return http::append_header_spill(out_hdrs, out_arena, name, rewritten);
}

fn append_filtered_special_resp_header_spill(
    raw_hdrs:     const http::HeaderMap&,
    raw_arena:    const http::OverflowArena&,
    entry_idx:    i64,
    name:         const u8[:],
    val:          const u8[:],
    out_hdrs:     http::HeaderMap&,
    out_arena:    http::OverflowArena&,
    first_loc_at: i64&,
) -> bool {
    if name.eq_ascii_fold("content-length") {
        if http::has_header_spill(out_hdrs, out_arena, "content-length") { return true; }
        return proxy_internal::append_canonical_content_length_spill(
            out_hdrs, out_arena, name, val,
        );
    }
    if name.eq_ascii_fold("location") {
        let clean_loc = val.trim_lws();
        if first_loc_at >= 0 {
            let prev_ent, ok_p = http::header_entry_at_spill(raw_hdrs, raw_arena, first_loc_at);
            guard ok_p else { return false; }
            return clean_loc == http::entry_value_spill(raw_hdrs, raw_arena, prev_ent).trim_lws();
        }
        first_loc_at = entry_idx;
        return append_rewritten_url_header_spill(name, clean_loc, out_hdrs, out_arena);
    }
    if name.eq_ascii_fold("content-location") {
        return append_rewritten_url_header_spill(name, val.trim_lws(), out_hdrs, out_arena);
    }
    return http::append_header_spill(out_hdrs, out_arena, name, val);
}

fn filter_single_upstream_resp_entry_spill(
    raw_hdrs:     const http::HeaderMap&,
    raw_arena:    const http::OverflowArena&,
    entry_idx:    i64,
    out_hdrs:     http::HeaderMap&,
    out_arena:    http::OverflowArena&,
    accel:        proxy::UpstreamAccelControl&,
    first_loc_at: i64&,
) -> bool {
    let entry, ok_e = http::header_entry_at_spill(raw_hdrs, raw_arena, entry_idx);
    guard ok_e else { return false; }
    let name = http::entry_name_spill(raw_hdrs, raw_arena, entry);
    let val = http::entry_value_spill(raw_hdrs, raw_arena, entry);
    if name == ":status" { return true; }
    guard http::is_valid_header_name(name) && http::is_valid_header_value(val) else {
        return false;
    }
    if name.starts_with_fold("x-accel-") {
        return proxy::parse_x_accel_control_header(name, val, accel);
    }
    if name.eq_ascii_fold(rfc::HEADER_INCREMENTAL) {
        let is_inc, ok_inc = http::parse_incremental_header(val);
        if ok_inc && is_inc {
            accel.incremental_preferred = true;
            accel.disable_buffering = true;
        }
    }
    if http::is_hop_by_hop_header_name(name) ||
        http::is_token_in_connection_header_spill(raw_hdrs, raw_arena, name) {
        return true;
    }
    return append_filtered_special_resp_header_spill(
        raw_hdrs, raw_arena, entry_idx, name, val, out_hdrs, out_arena, first_loc_at,
    );
}

fn finalize_upstream_head_spill(
    raw_hdrs:    const http::HeaderMap&,
    raw_arena:   const http::OverflowArena&,
    sc:          i32,
    method:      const u8[:],
    body_offset: i64,
    out_hdrs:    http::HeaderMap&,
    out_arena:   http::OverflowArena&,
    out_meta:    UpstreamSpillHeadMeta&,
) -> bool {
    http::reset_for_keep_alive(out_hdrs);
    http::reset_overflow_arena(out_arena);
    out_meta = UpstreamSpillHeadMeta { .. };
    var committed = false;
    defer if !committed {
        http::reset_for_keep_alive(out_hdrs);
        http::reset_overflow_arena(out_arena);
        out_meta = UpstreamSpillHeadMeta { .. };
    };

    guard proxy_internal::has_consistent_framing_headers_slices(
        raw_hdrs, raw_arena.spill_entries[..], raw_arena.spill_raw[..],
    ) else {
        return false;
    }
    guard resolve_upstream_head_framing_spill(raw_hdrs, raw_arena, sc, method, out_meta) else {
        return false;
    }

    var first_loc_at: i64 = -1;
    let total = http::header_count_spill(raw_hdrs, raw_arena);
    for idx in total {
        guard filter_single_upstream_resp_entry_spill(
            raw_hdrs, raw_arena, idx, out_hdrs, out_arena, out_meta.accel, first_loc_at,
        ) else {
            return false;
        }
    }
    if proxy::is_sse_content_type(http::get_header_spill(out_hdrs, out_arena, "content-type")) {
        out_meta.is_sse = true;
        out_meta.accel.disable_buffering = true;
    }
    out_meta.status_code = sc;
    out_meta.consumed = body_offset;
    committed = true;
    return true;
}

// ---- HTTP Response Compression Helpers (RFC 9110 §12.5.3 / §8.4) -----------

// Parses RFC 9110 Section 12.4.2 quality value parameter (`q=0..1`) in milli-units (0..1000).
// Defaults to 1000 when no `q=` parameter is present; returns `(-1, false)` on malformed `q=`.
//
// Example:
//   params = "q=0.8" -> returns (800, true)
//   params = ""      -> returns (1000, true)
fn parse_encoding_qvalue_milli(params: const u8[:]) -> i32, bool {
    var rem = params;
    while rem.len > 0 {
        let head, _, tail = rem.partition_byte(';');
        rem = tail;
        let item = head.trim_lws();
        let qraw, is_q = item.strip_prefix_fold("q=");
        if !is_q { continue; }
        let qv = qraw.trim_lws();
        guard qv.len > 0 && qv.len <= 5 else { return -1, false; }
        if qv[0] == '1' {
            if qv.len == 1 { return 1000, true; }
            guard qv[1] == '.' else { return -1, false; }
            for i in 2..qv.len {
                guard qv[i] == '0' else { return -1, false; }
            }
            return 1000, true;
        }
        guard qv[0] == '0' else { return -1, false; }
        if qv.len == 1 { return 0, true; }
        guard qv[1] == '.' else { return -1, false; }
        var acc:  i32 = 0;
        var mult: i32 = 100;
        for i in 2..qv.len {
            let b = qv[i];
            guard core::is_ascii_digit(b) else { return -1, false; }
            acc += (b - '0') * mult;
            mult /= 10;
        }
        return acc, true;
    }
    return 1000, true;
}

// Negotiates preferred response Content-Encoding from `Accept-Encoding` (RFC 9110 §12.5.3).
// Prefers `zstd` over `gzip` on equal highest non-zero quality values; honors `q=0` exclusions.
//
// Example:
//   accept_encoding = "gzip, zstd;q=1.0" -> ResponseEncoding.Zstd
//   accept_encoding = "gzip;q=0.8, zstd;q=0.5" -> ResponseEncoding.Gzip
fn negotiate_response_encoding(
    cfg:             const config::CompressionConfig&,
    accept_encoding: const u8[:],
) -> dataplane::ResponseEncoding {
    guard cfg.enabled && (cfg.gzip || cfg.zstd) && accept_encoding.len > 0 else {
        return dataplane::ResponseEncoding.Identity;
    }
    var zstd_q:    i32  = 0;
    var gzip_q:    i32  = 0;
    var star_q:    i32  = 0;
    var zstd_seen: bool = false;
    var gzip_seen: bool = false;
    var star_seen: bool = false;

    var tok = core::make_byte_tokenizer(accept_encoding, ',');
    while true {
        let item, more = core::token_next(tok);
        if !more { break; }
        let coding_raw, params, _ = item.split_once_byte(';');
        let coding = coding_raw.trim_lws();
        if coding.len == 0 { continue; }
        let qm, ok_q = parse_encoding_qvalue_milli(params);
        if !ok_q { continue; }
        if coding.eq_ascii_fold("zstd") {
            zstd_q = qm;
            zstd_seen = true;
        } else if coding.eq_ascii_fold("gzip") || coding.eq_ascii_fold("x-gzip") {
            gzip_q = qm;
            gzip_seen = true;
        } else if coding == "*" {
            star_q = qm;
            star_seen = true;
        }
    }

    let eff_zstd = if !cfg.zstd {
        0
    } else if zstd_seen {
        zstd_q
    } else if star_seen {
        star_q
    } else {
        0
    };
    let eff_gzip = if !cfg.gzip {
        0
    } else if gzip_seen {
        gzip_q
    } else if star_seen {
        star_q
    } else {
        0
    };
    if eff_zstd > 0 && eff_zstd >= eff_gzip { return dataplane::ResponseEncoding.Zstd; }
    if eff_gzip > 0 { return dataplane::ResponseEncoding.Gzip; }
    return dataplane::ResponseEncoding.Identity;
}

fn is_compressible_content_type(ct_raw: const u8[:]) -> bool {
    let media_raw, _, _ = ct_raw.partition_byte(';');
    let mt = media_raw.trim_lws();
    guard mt.len > 0 else { return false; }
    if mt.eq_ascii_fold("text/event-stream") { return false; }
    if mt.starts_with_fold("text/") { return true; }
    return mt.eq_ascii_fold("application/json") ||
        mt.eq_ascii_fold("application/javascript") ||
        mt.eq_ascii_fold("application/xml") ||
        mt.eq_ascii_fold("application/xhtml+xml") ||
        mt.eq_ascii_fold("application/wasm") ||
        mt.eq_ascii_fold("image/svg+xml") ||
        mt.ends_with_fold("+json") ||
        mt.ends_with_fold("+xml");
}

fn cache_control_has_no_transform(cc: const u8[:]) -> bool {
    guard cc.len > 0 else { return false; }
    var tok = core::make_byte_tokenizer(cc, ',');
    while true {
        let dir, more = core::token_next(tok);
        if !more { break; }
        if dir.trim_lws().eq_ascii_fold("no-transform") { return true; }
    }
    return false;
}

// Returns true when an HTTP response is eligible for gzip/zstd compression according to `cfg`
// (skips HEAD, 1xx/204/206/304, small bodies, Range/Content-Range, existing Content-Encoding,
// `Cache-Control: no-transform`, SSE, and non-compressible MIME types).
fn is_response_compressible_spill(
    cfg:        const config::CompressionConfig&,
    req_method: const u8[:],
    status:     i32,
    resp_hdrs:  const http::HeaderMap&,
    resp_arena: const http::OverflowArena&,
    body_len:   i64,
) -> bool {
    guard cfg.enabled && !req_method.eq_ascii_fold("HEAD") else { return false; }
    guard status >= rfc::STATUS_OK &&
        status != rfc::STATUS_NO_CONTENT &&
        status != rfc::STATUS_PARTIAL_CONTENT &&
        status != rfc::STATUS_NOT_MODIFIED else {
        return false;
    }
    if body_len >= 0 && body_len < cfg.min_bytes { return false; }
    guard !http::has_header_spill(resp_hdrs, resp_arena, "content-encoding") &&
        !http::has_header_spill(resp_hdrs, resp_arena, "content-range") else {
        return false;
    }
    let cc = http::get_header_spill(resp_hdrs, resp_arena, "cache-control");
    guard !cache_control_has_no_transform(cc) else { return false; }
    let ct = http::get_header_spill(resp_hdrs, resp_arena, "content-type");
    return is_compressible_content_type(ct);
}

// Compresses `raw_body` with `enc` (gzip or zstd) into `out_compressed`.
// Returns false and clears `out_compressed` if encoding fails or does not shrink the payload.
//
// Example:
//   enc = ResponseEncoding.Gzip, level = 3, raw_body = <2 KiB JSON>
//   returns: true, out_compressed.len < raw_body.len
fn compress_response_body(
    enc:            dataplane::ResponseEncoding,
    level:          i32,
    raw_body:       const u8[:],
    out_compressed: u8[>..]&,
) -> bool {
    out_compressed.clear();
    guard raw_body.len > 0 else { return false; }
    var committed = false;
    defer if !committed { out_compressed.clear(); };
    let eff_lvl = min(max(level, config::MIN_COMPRESSION_LEVEL), config::MAX_COMPRESSION_LEVEL);
    let ok = match enc {
        Zstd => core::zstd_compress_level(raw_body, out_compressed, eff_lvl, true),
        Gzip => core::gzip_compress(raw_body, out_compressed, eff_lvl),
        Identity => false,
    };
    guard ok && out_compressed.len > 0 && out_compressed.len < raw_body.len else { return false; }
    committed = true;
    return true;
}

fn vary_header_has_token(vary_val: const u8[:], token: const u8[:]) -> bool {
    var tok = core::make_byte_tokenizer(vary_val, ',');
    while true {
        let item, more = core::token_next(tok);
        if !more { break; }
        let t = item.trim_lws();
        if t == "*" || t.eq_ascii_fold(token) { return true; }
    }
    return false;
}

// Updates `resp_hdrs`/`resp_arena` for a compressed response: sets `Content-Encoding`, merges
// `Vary: Accept-Encoding`, weakens strong `ETag` (RFC 9110 §8.8.3.3), and updates or strips
// `Content-Length`.
fn apply_compressed_response_headers_spill(
    enc:             dataplane::ResponseEncoding,
    new_content_len: i64,
    resp_hdrs:       http::HeaderMap&,
    resp_arena:      http::OverflowArena&,
) -> bool {
    let enc_str: const u8[:] = match enc {
        Zstd => "zstd",
        Gzip => "gzip",
        Identity => "",
    };
    guard enc_str.len > 0 else { return false; }
    guard http::set_or_replace_spill(resp_hdrs, resp_arena, "Content-Encoding", enc_str) else {
        return false;
    }

    let cur_vary = http::get_header_spill(resp_hdrs, resp_arena, "vary").trim_lws();
    if cur_vary.len == 0 {
        guard http::set_or_replace_spill(resp_hdrs, resp_arena, "Vary", "Accept-Encoding") else {
            return false;
        }
    } else if !vary_header_has_token(cur_vary, "accept-encoding") {
        var new_vary: u8[..256] = [];
        if new_vary.try_append(cur_vary) && new_vary.try_append(", Accept-Encoding") {
            guard http::set_or_replace_spill(resp_hdrs, resp_arena, "Vary", new_vary[..]) else {
                return false;
            }
        }
    }

    let cur_etag = http::get_header_spill(resp_hdrs, resp_arena, "etag").trim_lws();
    if cur_etag.len > 0 && cur_etag[0] == '"' {
        var weak_etag: u8[..256] = "W/";
        if weak_etag.try_append(cur_etag) {
            guard http::set_or_replace_spill(resp_hdrs, resp_arena, "ETag", weak_etag[..]) else {
                return false;
            }
        }
    }

    if new_content_len >= 0 {
        var cl_buf: u8[..24] = [];
        (new_content_len as u64).format_u64_dec(cl_buf);
        return http::set_or_replace_spill(resp_hdrs, resp_arena, "Content-Length", cl_buf[..]);
    }
    let _ = http::remove_header_spill(resp_hdrs, resp_arena, "content-length");
    return true;
}
