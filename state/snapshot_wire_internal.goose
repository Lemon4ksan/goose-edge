// SPDX-License-Identifier: Apache-2.0

// Internal binary wire codecs, SNI sync, and route-pool binding for RuntimeSnapshot.
namespace state_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.5.0";
import config.config;
import .types;

namespace auth = wing_auth;
namespace core = wing_core;
namespace proxy = wing_proxy;
namespace server = wing_server;
namespace tls = wing_tls;

fn sync_snapshot_sni(snap: state::RuntimeSnapshot&) -> bool {
    server::clear_sni_registry(snap.sni);
    for &meta in snap.sni_certs {
        if meta.is_default { continue; }
        guard meta.domain.len > 0 else { return false; }
        let creds, ok_c = state::extract_sni_arena_creds(
            snap.sni_cert_arena[..], snap.sni_key_arena[..], meta,
        );
        guard ok_c && server::add_sni_registry_entry(
            snap.sni, meta.domain[..], creds.cert_pem, creds.key_pem,
        ) else {
            return false;
        }
    }
    return true;
}

fn resolve_snapshot_route_pools(out: state::RuntimeSnapshot&) -> bool {
    out.route_pool_indices.clear();
    for &rt in out.routes {
        let p_idx = state::find_snapshot_pool_index(out, rt.pool[..]);
        guard out.route_pool_indices.try_push(p_idx) else { return false; }
    }
    return true;
}

inline fn put_wire_bool(out: u8[>..]&, v: bool) {
    out.push(if v { 1 } else { 0 });
}

inline fn put_str_u8(out: u8[>..]&, s: const u8[:]) -> bool {
    guard s.len >= 0 && s.len <= 255 else { return false; }
    out.push(s.len as! u8);
    out.append(s);
    return true;
}

inline fn put_str_u16(out: u8[>..]&, s: const u8[:]) -> bool {
    guard s.len >= 0 && s.len <= 65535 else { return false; }
    out.append_u16_be(s.len as! u16);
    out.append(s);
    return true;
}

inline fn put_str_u24(out: u8[>..]&, s: const u8[:]) -> bool {
    guard s.len >= 0 && s.len <= 16777215 else { return false; }
    out.append_u24_be(s.len as! u32);
    out.append(s);
    return true;
}

// Reads a 1-byte length-prefixed string from `c` into fixed buffer `dst`.
// Leaves `c` unchanged if truncated or exceeding `dst.cap`.
//
// Example:
//   c.buf = [2, 'o', 'k'] -> dst = "ok", returns true, c.buf = []
inline fn read_str_u8_into<B>(c: core::ByteCursor&, dst: B&) -> bool {
    let buf = c.buf;
    guard buf.len >= 1 else { return false; }
    let end = 1 + (buf[0] as i64);
    guard end >= 1 && end <= buf.len else { return false; }
    let val = buf[1..end];
    let rest = buf[end..];
    guard dst.try_set(val) else { return false; }
    c.buf = rest;
    return true;
}

// Reads a 2-byte big-endian length-prefixed string from `c` into `dst`.
// Leaves `c` unchanged if truncated or exceeding `dst.cap`.
//
// Example:
//   c.buf = [0, 2, 'o', 'k'] -> dst = "ok", returns true, c.buf = []
inline fn read_str_u16_into<B>(c: core::ByteCursor&, dst: B&) -> bool {
    let buf = c.buf;
    guard buf.len >= 2 else { return false; }
    let end = 2 + (core::read_be_u16(buf, 0) as i64);
    guard end >= 2 && end <= buf.len else { return false; }
    let val = buf[2..end];
    let rest = buf[end..];
    guard dst.try_set(val) else { return false; }
    c.buf = rest;
    return true;
}

inline fn enum_to_wire<E>(val: E) -> u8 {
    var ord: u8 = 0;
    const for <_, V> in variants<E> {
        let v: E = default<V>();
        if val == v { return ord; }
        ord += 1;
    }
    return 0;
}

// Decodes a wire byte ordinal into enum `E` by declaration order.
//
// Example:
//   wire_to_enum<config::ListenerProtocol>(1) -> ListenerProtocol.Https, true
fn wire_to_enum<E>(raw: u8) -> E, bool {
    var ord: u8 = 0;
    const for <_, V> in variants<E> {
        if raw == ord {
            let v: E = default<V>();
            return v, true;
        }
        ord += 1;
    }
    return default<E>(), false;
}

inline fn encode_sni_cert_fields(
    out:            u8[>..]&,
    domain:         const u8[:],
    cert_file:      const u8[:],
    key_file:       const u8[:],
    client_ca_file: const u8[:],
    sflags:         const u8[:],
) -> bool {
    guard put_str_u16(out, domain) &&
        put_str_u16(out, cert_file) &&
        put_str_u16(out, key_file) &&
        put_str_u16(out, client_ca_file) else {
        return false;
    }
    out.append(sflags);
    return true;
}

inline fn encode_listener_sni_certs(out: u8[>..]&, l: const config::ListenerConfig&) -> bool {
    out.append_u16_be(l.sni_certs.len as! u16);
    for &sc in l.sni_certs {
        let sflags: u8[4] = [
            enum_to_wire(sc.client_auth),
            if sc.has_client_auth_override { 1 } else { 0 },
            if sc.client_cert_header { 1 } else { 0 },
            if sc.has_client_cert_header_override { 1 } else { 0 },
        ];
        guard encode_sni_cert_fields(
            out, sc.domain[..], sc.cert_file[..], sc.key_file[..], sc.client_ca_file[..], sflags[..],
        ) else {
            return false;
        }
    }
    return true;
}

inline fn encode_snapshot_extra_sni_certs(
    out:  u8[>..]&,
    snap: const state::RuntimeSnapshot&,
) -> bool {
    out.append_u16_be(snap.extra_sni_certs.len as! u16);
    for &ex in snap.extra_sni_certs {
        var li_buf: u8[4] = [0; 4];
        core::write_be_u32_at(li_buf[..], 0, ex.listener_idx as! u32);
        out.append(li_buf[..]);
        let sflags: u8[4] = [
            enum_to_wire(ex.client_auth),
            if ex.has_client_auth_override { 1 } else { 0 },
            if ex.client_cert_header { 1 } else { 0 },
            if ex.has_client_cert_header_override { 1 } else { 0 },
        ];
        guard encode_sni_cert_fields(
            out, ex.domain[..], ex.cert_file[..], ex.key_file[..], ex.client_ca_file[..], sflags[..],
        ) else {
            return false;
        }
    }
    return true;
}

inline fn encode_listener_caps_and_alpn(out: u8[>..]&, l: const config::ListenerConfig&) -> bool {
    let hdr: u8[5] = [
        if l.acme_enabled { 1 } else { 0 },
        if l.enable_h2 { 1 } else { 0 },
        if l.enable_h3 { 1 } else { 0 },
        l.alpn_protocols.len as! u8,
        l.trusted_proxies.len as! u8,
    ];
    out.append(hdr[..]);
    for &alpn in l.alpn_protocols {
        guard put_str_u8(out, alpn[..]) else { return false; }
    }
    for &tp in l.trusted_proxies {
        guard put_str_u8(out, tp[..]) else { return false; }
    }
    return true;
}

inline fn encode_listener_cfg(out: u8[>..]&, l: const config::ListenerConfig&) -> bool {
    guard put_str_u8(out, l.name[..]) && put_str_u8(out, l.bind_host[..]) else { return false; }
    var h: u8[4] = [0; 4];
    core::write_be_u16_at(h[..], 0, l.bind_port);
    h[2] = enum_to_wire(l.protocol);
    h[3] = if l.redirect_to_https { 1 } else { 0 };
    out.append(h[..]);
    guard put_str_u8(out, l.tcp_pool[..]) else { return false; }
    let lflags: u8[9] = [
        if l.proxy_protocol_v2 { 1 } else { 0 },
        if l.accept_proxy_protocol_v2 { 1 } else { 0 },
        if l.strict_sni_host { 1 } else { 0 },
        enum_to_wire(l.tls_min_version),
        if l.tls_enable_mlkem { 1 } else { 0 },
        enum_to_wire(l.tls_backend),
        if l.tls_require_mlkem { 1 } else { 0 },
        enum_to_wire(l.client_auth),
        if l.client_cert_header { 1 } else { 0 },
    ];
    out.append(lflags[..]);
    guard put_str_u16(out, l.tls.cert_file[..]) &&
        put_str_u16(out, l.tls.key_file[..]) &&
        put_str_u16(out, l.client_ca_file[..]) else {
        return false;
    }
    return encode_listener_sni_certs(out, l) && encode_listener_caps_and_alpn(out, l);
}

inline fn encode_snapshot_target(
    out: u8[>..]&,
    tid: const u8[:],
    tgt: const proxy::UpstreamTarget&,
) -> bool {
    guard put_str_u8(out, tid) && put_str_u8(out, tgt.host[..]) else { return false; }
    var h: u8[33] = [0; 33];
    core::write_be_u16_at(h[..], 0, tgt.port);
    core::write_be_u16_at(h[..], 2, tgt.weight);
    h[4] = if tgt.is_healthy { 1 } else { 0 };
    h[5] = enum_to_wire(tgt.health_state);
    h[6] = if tgt.draining { 1 } else { 0 };
    core::write_be_u32_at(h[..], 7, tgt.fails as! u32);
    core::write_be_u32_at(h[..], 11, tgt.successes as! u32);
    core::write_be_u32_at(h[..], 15, tgt.healthy_threshold as! u32);
    core::write_be_u32_at(h[..], 19, tgt.unhealthy_threshold as! u32);
    h[23] = if tgt.has_explicit_thresholds { 1 } else { 0 };
    core::write_be_u64_at(h[..], 24, tgt.ejected_until_ms as! u64);
    h[32] = if tgt.use_tls { 1 } else { 0 };
    out.append(h[..]);
    return put_str_u8(out, tgt.sni_host[..]);
}

inline fn encode_snapshot_pool(out: u8[>..]&, p: const state::SnapshotPool&) -> bool {
    guard put_str_u8(out, p.name[..]) else { return false; }
    let meta: u8[2] = [enum_to_wire(p.cluster.policy), enum_to_wire(p.hash_key.kind)];
    out.append(meta[..]);
    guard put_str_u8(out, p.hash_key.param[..]) else { return false; }

    var h1: u8[55] = [0; 55];
    core::write_be_u32_at(h1[..], 0, p.cluster.max_fails as! u32);
    core::write_be_u32_at(h1[..], 4, p.max_conns_per_target as! u32);
    h1[8] = if p.cluster.circuit_open { 1 } else { 0 };
    core::write_be_u32_at(h1[..], 9, p.cluster.rr_index as! u32);
    core::write_be_u64_at(h1[..], 13, p.cluster.rng_state);
    core::write_be_u64_at(h1[..], 21, p.timeouts.connect_ms);
    core::write_be_u64_at(h1[..], 29, p.timeouts.read_ms);
    core::write_be_u64_at(h1[..], 37, p.timeouts.write_ms);
    core::write_be_u64_at(h1[..], 45, p.timeouts.idle_ms);
    h1[53] = if p.health_check.enabled { 1 } else { 0 };
    h1[54] = if p.health_check.mode == config::HealthCheckMode.Tcp { 1 } else { 0 };
    out.append(h1[..]);
    guard put_str_u8(out, p.health_check.path[..]) else { return false; }

    let t_count = min(p.cluster.targets.len, p.target_ids.len);
    var h2: u8[28] = [0; 28];
    core::write_be_u64_at(h2[..], 0, p.health_check.interval_ms);
    core::write_be_u64_at(h2[..], 8, p.health_check.timeout_ms);
    core::write_be_u32_at(h2[..], 16, p.health_check.healthy_threshold);
    core::write_be_u32_at(h2[..], 20, p.health_check.unhealthy_threshold);
    core::write_be_u16_at(h2[..], 24, p.health_check.expected_status);
    core::write_be_u16_at(h2[..], 26, t_count as! u16);
    out.append(h2[..]);

    var h3: u8[34] = [0; 34];
    h3[0] = if p.outlier_detection.enabled { 1 } else { 0 };
    core::write_be_u32_at(h3[..], 1, p.outlier_detection.consecutive_5xx as! u32);
    core::write_be_u64_at(h3[..], 5, p.outlier_detection.base_ejection_ms);
    core::write_be_u32_at(h3[..], 13, p.outlier_detection.max_ejection_percent as! u32);
    h3[17] = if p.retry_budget.enabled { 1 } else { 0 };
    core::write_be_u32_at(h3[..], 18, p.retry_budget.max_retry_percent as! u32);
    core::write_be_u32_at(h3[..], 22, p.retry_budget.min_concurrency as! u32);
    core::write_be_u64_at(h3[..], 26, p.retry_budget.window_ms);
    out.append(h3[..]);
    for j in t_count {
        guard j < p.target_ids.len && j < p.cluster.targets.len else { break; }
        let tid .= p.target_ids[j];
        guard encode_snapshot_target(out, tid[..], p.cluster.targets[j]) else {
            return false;
        }
    }
    return true;
}

inline fn encode_snapshot_route(
    out:      u8[>..]&,
    rt:       const config::RouteConfig&,
    pool_idx: i32,
) -> bool {
    guard put_str_u8(out, rt.name[..]) &&
        put_str_u16(out, rt.host[..]) &&
        put_str_u16(out, rt.path_prefix[..]) &&
        put_str_u16(out, rt.strip_prefix[..]) &&
        put_str_u8(out, rt.pool[..]) else {
        return false;
    }
    var h: u8[33] = [0; 33];
    h[0] = if rt.preserve_host { 1 } else { 0 };
    h[1] = if rt.allow_websocket { 1 } else { 0 };
    h[2] = if rt.disable_response_buffering { 1 } else { 0 };
    core::write_be_u64_at(h[..], 3, rt.max_body_bytes as! u64);
    h[11] = if rt.rate_limit.enabled { 1 } else { 0 };
    core::write_be_u64_at(h[..], 12, rt.rate_limit.rps);
    core::write_be_u64_at(h[..], 20, rt.rate_limit.burst);
    h[28] = rt.retry_idempotent_on_connect_fail;
    core::write_be_u32_at(h[..], 29, pool_idx as! u32);
    out.append(h[..]);
    return true;
}

inline fn encode_snapshot_sni_certs(out: u8[>..]&, snap: const state::RuntimeSnapshot&) -> bool {
    out.append_u16_be(snap.sni_certs.len as! u16);
    for &meta in snap.sni_certs {
        let creds, ok_c = state::extract_sni_arena_creds(
            snap.sni_cert_arena[..], snap.sni_key_arena[..], meta,
        );
        guard ok_c && (meta.is_default || meta.domain.len > 0) else { return false; }
        guard put_str_u16(out, meta.domain[..]) else { return false; }
        var h: u8[14] = [0; 14];
        core::write_be_u32_at(h[..], 0, meta.listener_idx as! u32);
        h[4] = if meta.is_default { 1 } else { 0 };
        h[5] = if meta.from_acme { 1 } else { 0 };
        core::write_be_u64_at(h[..], 6, meta.not_after_unix as! u64);
        out.append(h[..]);
        guard put_str_u24(out, creds.cert_pem) && put_str_u24(out, creds.key_pem) else {
            return false;
        }
    }
    return true;
}

inline fn encode_snapshot_header_and_runtime(
    out:  u8[>..]&,
    snap: const state::RuntimeSnapshot&,
) -> bool {
    var h: u8[127] = [0; 127];
    core::write_be_u32_at(h[..], 0, state::SNAPSHOT_MAGIC);
    core::write_be_u16_at(h[..], 4, state::SNAPSHOT_FORMAT_VERSION);
    core::write_be_u64_at(h[..], 6, snap.config_version);
    core::write_be_u64_at(h[..], 111, snap.topology_version);
    core::write_be_u64_at(h[..], 119, snap.health_version);
    h[14] = if snap.is_draining { 1 } else { 0 };
    core::write_be_u32_at(h[..], 15, snap.runtime.workers as! u32);
    core::write_be_u32_at(h[..], 19, snap.runtime.max_conns_per_worker as! u32);
    core::write_be_u32_at(h[..], 23, snap.runtime.drain_timeout_sec as! u32);
    core::write_be_u64_at(h[..], 27, snap.runtime.max_header_bytes as! u64);
    h[35] = if snap.runtime.trust_xff { 1 } else { 0 };
    core::write_be_u32_at(h[..], 36, snap.runtime.max_conns_per_ip as! u32);
    core::write_be_u64_at(h[..], 40, snap.runtime.max_uri_bytes as! u64);
    core::write_be_u64_at(h[..], 48, snap.runtime.max_header_value_bytes as! u64);
    core::write_be_u64_at(h[..], 56, snap.runtime.tls_handshake_timeout_ms);
    core::write_be_u64_at(h[..], 64, snap.runtime.min_body_rate_bps);
    core::write_be_u64_at(h[..], 72, snap.runtime.body_rate_window_ms);
    core::write_be_u64_at(h[..], 80, snap.runtime.max_body_timeout_ms);
    core::write_be_u64_at(h[..], 88, snap.runtime.early_response_drain_bytes as! u64);
    h[96] = if snap.runtime.compression.enabled { 1 } else { 0 };
    h[97] = if snap.runtime.compression.gzip { 1 } else { 0 };
    h[98] = if snap.runtime.compression.zstd { 1 } else { 0 };
    core::write_be_u64_at(h[..], 99, snap.runtime.compression.min_bytes as! u64);
    core::write_be_u32_at(h[..], 107, snap.runtime.compression.level as! u32);
    out.append(h[..]);
    return put_str_u8(out, snap.runtime.node_id[..]) &&
        put_str_u8(out, snap.runtime.via_pseudonym[..]) &&
        put_str_u8(out, snap.runtime.log_level[..]) &&
        put_str_u16(out, snap.runtime.log_path[..]) &&
        put_str_u16(out, snap.runtime.maintenance_html_file[..]) &&
        put_str_u16(out, snap.acme_storage_dir[..]) &&
        put_str_u16(out, snap.maintenance_html[..]);
}

inline fn encode_snapshot_sni_passthrough(
    out:  u8[>..]&,
    snap: const state::RuntimeSnapshot&,
) -> bool {
    out.append_u16_be(snap.sni_passthrough.len as! u16);
    for &pt in snap.sni_passthrough {
        guard put_str_u8(out, pt.listener_name[..]) &&
            put_str_u16(out, pt.domain[..]) &&
            put_str_u8(out, pt.pool[..]) else {
            return false;
        }
        put_wire_bool(out, pt.proxy_protocol_v2);
    }
    return true;
}

inline fn encode_snapshot_acme_alpn_certs(
    out:  u8[>..]&,
    snap: const state::RuntimeSnapshot&,
) -> bool {
    out.append_u16_be(snap.acme_alpn_certs.len as! u16);
    for &am in snap.acme_alpn_certs {
        let creds, ok_a = state::extract_alpn_arena_creds(
            snap.sni_cert_arena[..], snap.sni_key_arena[..], am,
        );
        guard ok_a && am.domain.len > 0 else { return false; }
        guard put_str_u16(out, am.domain[..]) &&
            put_str_u24(out, creds.cert_pem) &&
            put_str_u24(out, creds.key_pem) else {
            return false;
        }
    }
    return true;
}

inline fn encode_snapshot_routes_and_acme(out: u8[>..]&, snap: const state::RuntimeSnapshot&) -> bool {
    out.append_u16_be(snap.routes.len as! u16);
    for &rt, i in snap.routes {
        let pid = if i < snap.route_pool_indices.len { snap.route_pool_indices[i] } else { -1 };
        guard encode_snapshot_route(out, rt, pid) else { return false; }
    }
    out.append_u16_be(snap.acme_challenges.len as! u16);
    for &ch in snap.acme_challenges {
        guard put_str_u8(out, ch.token[..]) && put_str_u16(out, ch.key_auth[..]) else {
            return false;
        }
    }
    return true;
}

// Decodes one SNI certificate metadata entry's strings and mTLS flags from `c` into `sc`.
// Advances `c` past the record or returns `false` on truncation or invalid enum ordinal.
//
// Example:
//   decode_sni_cert_fields(c, sc) -> true
inline fn decode_sni_cert_fields(c: core::ByteCursor&, sc: config::SniCertConfig&) -> bool {
    guard read_str_u16_into(c, sc.domain) &&
        read_str_u16_into(c, sc.cert_file) &&
        read_str_u16_into(c, sc.key_file) &&
        read_str_u16_into(c, sc.client_ca_file) else {
        return false;
    }
    let sf, ok_sf = core::read_bytes(c, 4);
    guard ok_sf && sf.len == 4 else { return false; }
    let s_auth, ok_sa = wire_to_enum<config::ClientAuthMode>(sf[0]);
    guard ok_sa else { return false; }
    sc.client_auth = s_auth;
    sc.has_client_auth_override = sf[1] != 0;
    sc.client_cert_header = sf[2] != 0;
    sc.has_client_cert_header_override = sf[3] != 0;
    return true;
}

// Decodes listener SNI certificate records from `c`.
// Advances `c` past the encoded SNI list or returns `false` on error.
//
// Example:
//   c.buf = [0x00, 0x00] -> returns true, l.sni_certs = [], c.buf = []
inline fn decode_listener_sni_certs(c: core::ByteCursor&, l: config::ListenerConfig&) -> bool {
    l.sni_certs.clear();
    let sni_cnt, ok_sc = core::read_u16(c);
    guard ok_sc && sni_cnt <= config::MAX_INLINE_SNI_CERTS else { return false; }
    for _ in (sni_cnt as i64) {
        var sc = config::SniCertConfig { .. };
        guard decode_sni_cert_fields(c, sc) && l.sni_certs.try_push(sc) else { return false; }
    }
    return true;
}

// Decodes ACME/HTTP capability flags and ALPN protocol list from `c`.
// Advances `c` past the capability flags and ALPN list or returns `false`.
//
// Example:
//   c.buf = [0, 1, 1, 0] -> returns true, l.enable_h2 = true, c.buf = []
inline fn decode_listener_caps_and_alpn(c: core::ByteCursor&, l: config::ListenerConfig&) -> bool {
    l.alpn_protocols.clear();
    l.trusted_proxies.clear();
    let h, ok_h = core::read_bytes(c, 5);
    guard ok_h && h.len == 5 &&
        h[3] <= config::MAX_ALPN_PROTOCOLS &&
        h[4] <= config::MAX_TRUSTED_PROXIES else {
        return false;
    }
    l.acme_enabled = h[0] != 0;
    l.enable_h2 = h[1] != 0;
    l.enable_h3 = h[2] != 0;
    for _ in (h[3] as i64) {
        var alpn: u8[..16] = [];
        guard read_str_u8_into(c, alpn) && l.alpn_protocols.try_push(alpn) else {
            return false;
        }
    }
    for _ in (h[4] as i64) {
        var tp: u8[..64] = [];
        guard read_str_u8_into(c, tp) && l.trusted_proxies.try_push(tp) else {
            return false;
        }
    }
    return true;
}

// Decodes one `ListenerConfig` entry from `c` into `l`.
// Advances `c` past the encoded listener record or returns `false`.
//
// Example:
//   decode_listener_cfg(c, listener) -> true
fn decode_listener_cfg(c: core::ByteCursor&, l: config::ListenerConfig&) -> bool {
    guard read_str_u8_into(c, l.name) && read_str_u8_into(c, l.bind_host) else {
        return false;
    }
    let h, ok_h = core::read_bytes(c, 4);
    guard ok_h && h.len == 4 else { return false; }
    let proto, ok_proto = wire_to_enum<config::ListenerProtocol>(h[2]);
    guard ok_proto else { return false; }
    l.bind_port = core::read_be_u16(h, 0);
    l.protocol = proto;
    l.redirect_to_https = h[3] != 0;
    guard read_str_u8_into(c, l.tcp_pool) else { return false; }
    let lf, ok_lf = core::read_bytes(c, 9);
    guard ok_lf && lf.len == 9 else { return false; }
    let min_ver, ok_mv = wire_to_enum<tls::TlsMinVersion>(lf[3]);
    let tls_backend, ok_tb = wire_to_enum<config::TlsBackendPolicy>(lf[5]);
    let client_auth, ok_ca = wire_to_enum<config::ClientAuthMode>(lf[7]);
    guard ok_mv && ok_tb && ok_ca else { return false; }
    l.proxy_protocol_v2 = lf[0] != 0;
    l.accept_proxy_protocol_v2 = lf[1] != 0;
    l.strict_sni_host = lf[2] != 0;
    l.tls_min_version = min_ver;
    l.tls_enable_mlkem = lf[4] != 0;
    l.tls_backend = tls_backend;
    l.tls_require_mlkem = lf[6] != 0;
    l.client_auth = client_auth;
    l.client_cert_header = lf[8] != 0;

    guard read_str_u16_into(c, l.tls.cert_file) &&
        read_str_u16_into(c, l.tls.key_file) &&
        read_str_u16_into(c, l.client_ca_file) else {
        return false;
    }
    return decode_listener_sni_certs(c, l) && decode_listener_caps_and_alpn(c, l);
}

// Decodes one `UpstreamTarget` record from `c` into `p`.
// Advances `c` past the encoded target record or returns `false`.
//
// Example:
//   decode_snapshot_target(c, pool) -> true (pool.cluster.targets.len incremented)
inline fn decode_snapshot_target(c: core::ByteCursor&, p: state::SnapshotPool&) -> bool {
    var tid: u8[..64] = [];
    var tgt = proxy::UpstreamTarget { .. };
    guard read_str_u8_into(c, tid) && read_str_u8_into(c, tgt.host) else { return false; }

    let h, ok_h = core::read_bytes(c, 33);
    guard ok_h && h.len == 33 else { return false; }
    let h_state, ok_st = wire_to_enum<proxy::UpstreamHealthState>(h[5]);
    guard ok_st && read_str_u8_into(c, tgt.sni_host) else { return false; }

    tgt.port = core::read_be_u16(h, 0);
    tgt.weight = max(core::read_be_u16(h, 2), 1);
    tgt.is_healthy = h[4] != 0;
    tgt.health_state = h_state;
    tgt.draining = h[6] != 0;
    tgt.fails = core::read_be_u32(h, 7) as! i32;
    tgt.successes = core::read_be_u32(h, 11) as! i32;
    tgt.healthy_threshold = core::read_be_u32(h, 15) as! i32;
    tgt.unhealthy_threshold = core::read_be_u32(h, 19) as! i32;
    tgt.has_explicit_thresholds = h[23] != 0;
    tgt.ejected_until_ms = core::read_be_u64(h, 24) as! i64;
    tgt.use_tls = h[32] != 0;
    return p.target_ids.try_push(tid) && p.cluster.targets.try_push(tgt);
}

// Decodes pool cluster settings, timeouts, health checks, and target count from `c` into `p`.
// Advances `c` past pool metadata and returns `(target_count, ok)`.
//
// Example:
//   decode_pool_timeouts_and_hc(c, pool) -> (target_count, true)
fn decode_pool_timeouts_and_hc(c: core::ByteCursor&, p: state::SnapshotPool&) -> u16, bool {
    let h1, ok_h1 = core::read_bytes(c, 55);
    guard ok_h1 && h1.len == 55 && h1[54] <= 1 else { return 0, false; }
    p.cluster.max_fails = core::read_be_u32(h1, 0) as! i32;
    p.max_conns_per_target = core::read_be_u32(h1, 4) as! i32;
    p.cluster.circuit_open = h1[8] != 0;
    p.cluster.rr_index = core::read_be_u32(h1, 9) as! i32;
    p.cluster.rng_state = core::read_be_u64(h1, 13);
    p.timeouts = config::PoolTimeouts {
        connect_ms: core::read_be_u64(h1, 21),
        read_ms:    core::read_be_u64(h1, 29),
        write_ms:   core::read_be_u64(h1, 37),
        idle_ms:    core::read_be_u64(h1, 45),
    };
    p.health_check.enabled = h1[53] != 0;
    p.health_check.mode = if h1[54] == 1 {
        config::HealthCheckMode.Tcp
    } else {
        config::HealthCheckMode.Http
    };
    guard read_str_u8_into(c, p.health_check.path) else { return 0, false; }

    let h2, ok_h2 = core::read_bytes(c, 28);
    guard ok_h2 && h2.len == 28 else { return 0, false; }
    let t_cnt = core::read_be_u16(h2, 26);
    guard t_cnt <= config::MAX_TARGETS_PER_POOL else { return 0, false; }
    p.health_check.interval_ms = core::read_be_u64(h2, 0);
    p.health_check.timeout_ms = core::read_be_u64(h2, 8);
    p.health_check.healthy_threshold = core::read_be_u32(h2, 16);
    p.health_check.unhealthy_threshold = core::read_be_u32(h2, 20);
    p.health_check.expected_status = core::read_be_u16(h2, 24);

    let h3, ok_h3 = core::read_bytes(c, 34);
    guard ok_h3 && h3.len == 34 else { return 0, false; }
    p.outlier_detection = config::OutlierDetectionConfig {
        enabled:              h3[0] != 0,
        consecutive_5xx:      core::read_be_u32(h3, 1) as! i32,
        base_ejection_ms:     core::read_be_u64(h3, 5),
        max_ejection_percent: core::read_be_u32(h3, 13) as! i32,
    };
    p.retry_budget = config::RetryBudgetConfig {
        enabled:           h3[17] != 0,
        max_retry_percent: core::read_be_u32(h3, 18) as! i32,
        min_concurrency:   core::read_be_u32(h3, 22) as! i32,
        window_ms:         core::read_be_u64(h3, 26),
    };
    return t_cnt, true;
}

// Decodes one `SnapshotPool` entry and its targets from `c` into `p`.
// Advances `c` past the encoded pool or returns `false` on malformed fields.
//
// Example:
//   decode_snapshot_pool(c, pool) -> true
fn decode_snapshot_pool(c: core::ByteCursor&, p: state::SnapshotPool&) -> bool {
    p.target_ids.clear();
    p.cluster.targets.clear();
    p.cluster.ketama_ring.points.clear();

    guard read_str_u8_into(c, p.name) else { return false; }
    let mb, ok_mb = core::read_bytes(c, 2);
    guard ok_mb && mb.len == 2 else { return false; }
    let pol, ok_p2 = wire_to_enum<proxy::LbPolicy>(mb[0]);
    let hk, ok_hk2 = wire_to_enum<config::HashKeyKind>(mb[1]);
    guard ok_p2 && ok_hk2 && read_str_u8_into(c, p.hash_key.param) else { return false; }

    p.cluster.policy = pol;
    p.hash_key.kind = hk;

    let t_cnt, ok_meta = decode_pool_timeouts_and_hc(c, p);
    guard ok_meta else { return false; }

    for _ in (t_cnt as i64) {
        guard decode_snapshot_target(c, p) else { return false; }
    }
    if p.cluster.policy == proxy::LbPolicy.ConsistentHash {
        proxy::build_ketama_ring(p.cluster, p.cluster.ketama_ring);
    }
    return true;
}

// Decodes one `RouteConfig` entry and resolved pool index from `c` into `rt`.
// Advances `c` past the route record or returns `(-1, false)` on error.
//
// Example:
//   decode_snapshot_route(c, rt, pool_count) -> (0, true)
fn decode_snapshot_route(
    c:          core::ByteCursor&,
    rt:         config::RouteConfig&,
    pool_count: i64,
) -> i32, bool {
    guard read_str_u8_into(c, rt.name) &&
        read_str_u16_into(c, rt.host) &&
        read_str_u16_into(c, rt.path_prefix) &&
        read_str_u16_into(c, rt.strip_prefix) &&
        read_str_u8_into(c, rt.pool) else {
        return -1, false;
    }
    let h, ok_h = core::read_bytes(c, 33);
    guard ok_h && h.len == 33 else { return -1, false; }
    let pid = core::read_be_u32(h, 29) as! i32;
    guard pid == -1 || (pid >= 0 && pid < pool_count) else { return -1, false; }
    rt.preserve_host = h[0] != 0;
    rt.allow_websocket = h[1] != 0;
    rt.disable_response_buffering = h[2] != 0;
    rt.max_body_bytes = core::read_be_u64(h, 3) as! i64;
    rt.rate_limit = config::RateLimitConfig {
        enabled: h[11] != 0,
        rps:     core::read_be_u64(h, 12),
        burst:   core::read_be_u64(h, 20),
    };
    rt.retry_idempotent_on_connect_fail = h[28];
    return pid, true;
}

// Decodes SNI certificate PEM blobs from `c` and builds `out.sni`.
// Advances `c` past the SNI table or returns `false` on error.
//
// Example:
//   c.buf = [0x00, 0x00] -> returns true, out.sni_certs = [], c.buf = []
inline fn decode_snapshot_sni_certs(c: core::ByteCursor&, out: state::RuntimeSnapshot&) -> bool {
    let sni_cnt, ok_cnt = core::read_u16(c);
    guard ok_cnt && sni_cnt <= state::MAX_SNI_CERT_ENTRIES else { return false; }
    if sni_cnt == 0 {
        return true;
    }
    for _ in (sni_cnt as i64) {
        var meta = state::SniCertMeta { .. };
        guard read_str_u16_into(c, meta.domain) else { return false; }
        let h, ok_h = core::read_bytes(c, 14);
        guard ok_h && h.len == 14 else { return false; }
        let cert_pem, ok_cp = core::read_u24_prefixed(c);
        let key_pem, ok_kp = core::read_u24_prefixed(c);
        guard ok_cp && ok_kp &&
            cert_pem.len > 0 && cert_pem.len <= server::MAX_SNI_CERT_PEM_LEN &&
            key_pem.len > 0 && key_pem.len <= server::MAX_SNI_KEY_PEM_LEN else {
            return false;
        }
        meta.listener_idx = core::read_be_u32(h, 0) as! i32;
        meta.is_default = h[4] != 0;
        meta.from_acme = h[5] != 0;
        meta.not_after_unix = core::read_be_u64(h, 6) as! i64;
        if meta.is_default {
            guard meta.listener_idx >= 0 && meta.listener_idx < out.listeners.len else {
                return false;
            }
        } else {
            guard meta.domain.len > 0 else { return false; }
        }
        meta.cert_off = out.sni_cert_arena.len;
        meta.cert_len = cert_pem.len;
        out.sni_cert_arena.append(cert_pem);
        meta.key_off = out.sni_key_arena.len;
        meta.key_len = key_pem.len;
        out.sni_key_arena.append(key_pem);
        out.sni_certs.push(meta);
    }
    return sync_snapshot_sni(out);
}

// Decodes the snapshot magic, format version, config version, and `RuntimeConfig` from `c`.
// Advances `c` past the runtime section or returns `false` on magic/version mismatch.
//
// Example:
//   decode_snapshot_header_and_runtime(c, snap) -> true (snap.runtime populated)
inline fn decode_snapshot_header_and_runtime(
    c:   core::ByteCursor&,
    out: state::RuntimeSnapshot&,
) -> bool {
    let h, ok_h = core::read_bytes(c, 127);
    guard ok_h && h.len == 127 &&
        core::read_be_u32(h, 0) == state::SNAPSHOT_MAGIC &&
        core::read_be_u16(h, 4) == state::SNAPSHOT_FORMAT_VERSION else {
        return false;
    }
    out.config_version = core::read_be_u64(h, 6);
    out.topology_version = core::read_be_u64(h, 111);
    out.health_version = core::read_be_u64(h, 119);
    out.is_draining = h[14] != 0;
    out.runtime.workers = core::read_be_u32(h, 15) as! i32;
    out.runtime.max_conns_per_worker = core::read_be_u32(h, 19) as! i32;
    out.runtime.drain_timeout_sec = core::read_be_u32(h, 23) as! i32;
    out.runtime.max_header_bytes = core::read_be_u64(h, 27) as! i64;
    out.runtime.trust_xff = h[35] != 0;
    out.runtime.max_conns_per_ip = core::read_be_u32(h, 36) as! i32;
    out.runtime.max_uri_bytes = core::read_be_u64(h, 40) as! i64;
    out.runtime.max_header_value_bytes = core::read_be_u64(h, 48) as! i64;
    out.runtime.tls_handshake_timeout_ms = core::read_be_u64(h, 56);
    out.runtime.min_body_rate_bps = core::read_be_u64(h, 64);
    out.runtime.body_rate_window_ms = core::read_be_u64(h, 72);
    out.runtime.max_body_timeout_ms = core::read_be_u64(h, 80);
    out.runtime.early_response_drain_bytes = core::read_be_u64(h, 88) as! i64;
    out.runtime.compression = config::CompressionConfig {
        enabled:   h[96] != 0,
        gzip:      h[97] != 0,
        zstd:      h[98] != 0,
        min_bytes: core::read_be_u64(h, 99) as! i64,
        level:     core::read_be_u32(h, 107) as! i32,
    };
    return read_str_u8_into(c, out.runtime.node_id) &&
        read_str_u8_into(c, out.runtime.via_pseudonym) &&
        read_str_u8_into(c, out.runtime.log_level) &&
        read_str_u16_into(c, out.runtime.log_path) &&
        read_str_u16_into(c, out.runtime.maintenance_html_file) &&
        read_str_u16_into(c, out.acme_storage_dir) &&
        read_str_u16_into(c, out.maintenance_html);
}

// Decodes active ACME HTTP-01 challenge entries from `c` into `out`.
// Advances `c` past the ACME array or returns `false` on overflow.
//
// Example:
//   c.buf = [0x00, 0x00] -> returns true, out.acme_challenges = [], c.buf = []
fn decode_snapshot_acme_challenges(c: core::ByteCursor&, out: state::RuntimeSnapshot&) -> bool {
    let ch_cnt, ok_cc = core::read_u16(c);
    guard ok_cc && ch_cnt <= state::MAX_ACME_CHALLENGES else { return false; }
    for _ in (ch_cnt as i64) {
        var ch = auth::AcmeChallenge { .. };
        guard read_str_u8_into(c, ch.token) &&
            read_str_u16_into(c, ch.key_auth) &&
            out.acme_challenges.try_push(ch) else {
            return false;
        }
    }
    return true;
}

// Decodes listener configs from `c` into `out.listeners`.
// Advances `c` past the listener array or returns `false` on truncation/overflow.
//
// Example:
//   c.buf = [0x00, 0x00] -> returns true, out.listeners.len = 0, c.buf = []
fn decode_snapshot_listeners(c: core::ByteCursor&, out: state::RuntimeSnapshot&) -> bool {
    let l_cnt, ok_lc = core::read_u16(c);
    guard ok_lc && l_cnt <= config::MAX_LISTENERS else { return false; }
    for i in (l_cnt as i64) {
        if i >= out.listeners.len {
            out.listeners.push(config::ListenerConfig { .. });
        }
        guard i >= 0 && i < out.listeners.len && decode_listener_cfg(c, out.listeners[i]) else {
            return false;
        }
    }
    out.listeners.resize(l_cnt as i64);
    return true;
}

// Decodes pool entries from `c` into `out.pools`.
// Advances `c` past the pool array or returns `false` on truncation/overflow.
//
// Example:
//   c.buf = [0x00, 0x00] -> returns true, out.pools.len = 0, c.buf = []
fn decode_snapshot_pools(c: core::ByteCursor&, out: state::RuntimeSnapshot&) -> bool {
    let p_cnt, ok_pc = core::read_u16(c);
    guard ok_pc && p_cnt <= config::MAX_POOLS else { return false; }
    for i in (p_cnt as i64) {
        if i >= out.pools.len {
            out.pools.push(state::SnapshotPool { .. });
        }
        guard i >= 0 && i < out.pools.len && decode_snapshot_pool(c, out.pools[i]) else {
            return false;
        }
    }
    out.pools.resize(p_cnt as i64);
    return true;
}

// Decodes route entries from `c` into `out.routes` and `out.route_pool_indices`.
// Advances `c` past the route array or returns `false` on truncation/overflow.
//
// Example:
//   c.buf = [0x00, 0x00] -> returns true, out.routes.len = 0, c.buf = []
fn decode_snapshot_routes(c: core::ByteCursor&, out: state::RuntimeSnapshot&) -> bool {
    let r_cnt, ok_rc = core::read_u16(c);
    guard ok_rc && r_cnt <= config::MAX_ROUTES else { return false; }
    let pool_count = out.pools.len;
    for i in (r_cnt as i64) {
        if i >= out.routes.len {
            out.routes.push(config::RouteConfig { .. });
        }
        guard i >= 0 && i < out.routes.len else { return false; }
        let pid, ok_rt = decode_snapshot_route(c, out.routes[i], pool_count);
        guard ok_rt && out.route_pool_indices.try_push(pid) else { return false; }
    }
    out.routes.resize(r_cnt as i64);
    return true;
}

// Decodes L4 SNI passthrough routes from `c` into `out.sni_passthrough`.
// Advances `c` past the passthrough list or returns `false` on overflow/truncation.
//
// Example:
//   c.buf = [0x00, 0x00] -> returns true, out.sni_passthrough = [], c.buf = []
fn decode_snapshot_sni_passthrough(
    c:   core::ByteCursor&,
    out: state::RuntimeSnapshot&,
) -> bool {
    let pt_cnt, ok_cnt = core::read_u16(c);
    guard ok_cnt && pt_cnt <= config::MAX_SNI_PASSTHROUGH_ROUTES else { return false; }
    for _ in (pt_cnt as i64) {
        var pt = config::SniPassthroughRoute { .. };
        guard read_str_u8_into(c, pt.listener_name) &&
            read_str_u16_into(c, pt.domain) &&
            read_str_u8_into(c, pt.pool) else {
            return false;
        }
        let pp2_b, ok_pp2 = core::read_u8(c);
        guard ok_pp2 else { return false; }
        pt.proxy_protocol_v2 = pp2_b != 0;
        out.sni_passthrough.push(pt);
    }
    return true;
}

// Decodes active ACME `tls-alpn-01` challenge cert/key pairs from `c` into `out.acme_alpn_certs`.
// Advances `c` past the challenge list or returns `false` on error.
//
// Example:
//   c.buf = [0x00, 0x00] -> returns true, out.acme_alpn_certs = [], c.buf = []
fn decode_snapshot_acme_alpn_certs(
    c:   core::ByteCursor&,
    out: state::RuntimeSnapshot&,
) -> bool {
    let alpn_cnt, ok_cnt = core::read_u16(c);
    guard ok_cnt && alpn_cnt <= state::MAX_ACME_ALPN_CHALLENGES else { return false; }
    for _ in (alpn_cnt as i64) {
        var meta = state::AcmeAlpnCertMeta { .. };
        guard read_str_u16_into(c, meta.domain) && meta.domain.len > 0 else { return false; }
        let cert_pem, ok_cp = core::read_u24_prefixed(c);
        let key_pem, ok_kp = core::read_u24_prefixed(c);
        guard ok_cp && ok_kp &&
            cert_pem.len > 0 && cert_pem.len <= server::MAX_SNI_CERT_PEM_LEN &&
            key_pem.len > 0 && key_pem.len <= server::MAX_SNI_KEY_PEM_LEN else {
            return false;
        }
        meta.cert_off = out.sni_cert_arena.len;
        meta.cert_len = cert_pem.len;
        out.sni_cert_arena.append(cert_pem);
        meta.key_off = out.sni_key_arena.len;
        meta.key_len = key_pem.len;
        out.sni_key_arena.append(key_pem);
        out.acme_alpn_certs.push(meta);
    }
    return true;
}

// Decodes overflow SNI certificate metadata and per-SNI mTLS overrides from `c`.
// Advances `c` past the overflow SNI list or returns `false` on malformed or out-of-range fields.
//
// Example:
//   c.buf = [0x00, 0x00] -> returns true, out.extra_sni_certs = [], c.buf = []
fn decode_snapshot_extra_sni_certs(
    c:   core::ByteCursor&,
    out: state::RuntimeSnapshot&,
) -> bool {
    let ex_cnt, ok_cnt = core::read_u16(c);
    guard ok_cnt && ex_cnt <= config::MAX_SNI_CERTS else { return false; }
    for _ in (ex_cnt as i64) {
        let li_bytes, ok_li = core::read_bytes(c, 4);
        guard ok_li && li_bytes.len == 4 else { return false; }
        let listener_idx = core::read_be_u32(li_bytes, 0) as! i32;
        var sc = config::SniCertConfig { .. };
        guard listener_idx >= 0 && listener_idx < out.listeners.len &&
            decode_sni_cert_fields(c, sc) &&
            sc.domain.len > 0 && sc.cert_file.len > 0 && sc.key_file.len > 0 else {
            return false;
        }
        out.extra_sni_certs.push(config::ExtraSniCertConfig {
            listener_idx:                    listener_idx,
            domain:                          sc.domain,
            cert_file:                       sc.cert_file,
            key_file:                        sc.key_file,
            client_ca_file:                  sc.client_ca_file,
            client_auth:                     sc.client_auth,
            has_client_auth_override:        sc.has_client_auth_override,
            client_cert_header:              sc.client_cert_header,
            has_client_cert_header_override: sc.has_client_cert_header_override,
        });
    }
    return true;
}
