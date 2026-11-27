// SPDX-License-Identifier: Apache-2.0

// Internal binary wire codecs, SNI sync, and route-pool binding for RuntimeSnapshot.
namespace state_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import pkg.config.config;
import .types;

fn sync_snapshot_sni(snap: state::RuntimeSnapshot&) -> bool {
    server::clear_sni_registry(snap.sni);
    for &meta in snap.sni_certs {
        if meta.is_default { continue; }
        guard meta.domain.len > 0 else { return false; }
        let c_end = core::add_sat_i64(meta.cert_off, meta.cert_len);
        let k_end = core::add_sat_i64(meta.key_off, meta.key_len);
        guard meta.cert_off >= 0 && meta.cert_len > 0 && c_end >= meta.cert_off &&
            c_end <= snap.sni_cert_arena.len && meta.key_off >= 0 && meta.key_len > 0 &&
            k_end >= meta.key_off && k_end <= snap.sni_key_arena.len else {
            return false;
        }
        guard server::add_sni_registry_entry(
            snap.sni,
            meta.domain[..],
            snap.sni_cert_arena[meta.cert_off..c_end],
            snap.sni_key_arena[meta.key_off..k_end],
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

inline fn put_u64_be(b: core::ByteBuilder&, v: u64) {
    b.put_u32(((v >> 32) & 0xFFFFFFFF) as! u32);
    b.put_u32((v & 0xFFFFFFFF) as! u32);
}

// Reads a single byte from `raw` at `idx`, advancing `idx` by 1.
// Leaves `idx` unchanged on bounds error.
//
// Example:
//   raw = [0x2A, 0x00], idx = 0 -> returns 0x2A, true (idx = 1)
inline fn read_wire_u8(raw: const u8[:], idx: i64&) -> u8, bool {
    guard idx >= 0 && idx < raw.len else { return 0, false; }
    let v = raw[idx];
    idx = idx + 1;
    return v, true;
}

// Reads a 16-bit big-endian integer from `raw` at `idx`, advancing `idx` by 2.
// Leaves `idx` unchanged on bounds error.
//
// Example:
//   raw = [0x01, 0x02], idx = 0 -> returns 258, true (idx = 2)
inline fn read_wire_u16(raw: const u8[:], idx: i64&) -> u16, bool {
    guard idx >= 0 && core::sub_sat_i64(raw.len, idx) >= 2 else { return 0, false; }
    let v = core::read_be_u16(raw, idx);
    idx = core::add_sat_i64(idx, 2);
    return v, true;
}

// Reads a 32-bit big-endian integer from `raw` at `idx`, advancing `idx` by 4.
// Leaves `idx` unchanged on bounds error.
//
// Example:
//   raw = [0x00, 0x00, 0x00, 0x05], idx = 0 -> returns 5, true (idx = 4)
inline fn read_wire_u32(raw: const u8[:], idx: i64&) -> u32, bool {
    guard idx >= 0 && core::sub_sat_i64(raw.len, idx) >= 4 else { return 0, false; }
    let v = core::read_be_u32(raw, idx);
    idx = core::add_sat_i64(idx, 4);
    return v, true;
}

// Reads a 64-bit big-endian integer from `raw` at `idx`, advancing `idx` by 8.
// Leaves `idx` unchanged on error.
//
// Example:
//   raw = [0, 0, 0, 0, 0, 0, 0, 9], idx = 0 -> returns 9, true (idx = 8)
inline fn read_wire_u64_be(raw: const u8[:], idx: i64&) -> u64, bool {
    guard idx >= 0 && core::sub_sat_i64(raw.len, idx) >= 8 else { return 0, false; }
    let v = core::read_be_u64(raw, idx);
    idx = core::add_sat_i64(idx, 8);
    return v, true;
}

// Reads `len` bytes from `raw` at `idx`, advancing `idx` by `len`.
// Leaves `idx` unchanged on bounds error.
//
// Example:
//   raw = "hello", idx = 0, len = 2 -> returns "he", true (idx = 2)
inline fn read_wire_slice(raw: const u8[:], idx: i64&, len: i64) -> const u8[:], bool {
    guard idx >= 0 && len >= 0 && idx <= raw.len && len <= raw.len - idx else {
        return raw[..0], false;
    }
    let end = idx + len;
    guard end >= idx && end <= raw.len else { return raw[..0], false; }
    let sub = raw[idx..end];
    idx = end;
    return sub, true;
}

inline fn put_str_u8(b: core::ByteBuilder&, s: const u8[:]) -> bool {
    guard s.len >= 0 && s.len <= 255 else { return false; }
    b.put_u8(s.len as! u8);
    b.put_bytes(s);
    return true;
}

inline fn put_str_u16(b: core::ByteBuilder&, s: const u8[:]) -> bool {
    guard s.len >= 0 && s.len <= 65535 else { return false; }
    b.put_u16(s.len as! u16);
    b.put_bytes(s);
    return true;
}

inline fn put_str_u24(b: core::ByteBuilder&, s: const u8[:]) -> bool {
    guard s.len >= 0 && s.len <= 16777215 else { return false; }
    b.put_u24(s.len as! u32);
    b.put_bytes(s);
    return true;
}

// Reads a 1-byte length-prefixed string into fixed buffer `dst`, advancing `idx`.
// Rolls back `idx` if truncated or exceeding `dst.cap`.
//
// Example:
//   raw = [2, 'o', 'k'], idx = 0 -> dst = "ok", returns true (idx = 3)
inline fn read_str_u8_into<B>(raw: const u8[:], idx: i64&, dst: B&) -> bool {
    let saved = idx;
    let n_u8, ok_n = read_wire_u8(raw, idx);
    guard ok_n else { return false; }
    let slice, ok_s = read_wire_slice(raw, idx, n_u8 as i64);
    guard ok_s && dst.try_set(slice) else {
        idx = saved;
        return false;
    }
    return true;
}

// Reads a 2-byte big-endian length-prefixed string into `dst`, advancing `idx`.
// Rolls back `idx` if truncated or exceeding `dst.cap`.
//
// Example:
//   raw = [0, 2, 'o', 'k'], idx = 0 -> dst = "ok", returns true (idx = 4)
inline fn read_str_u16_into<B>(raw: const u8[:], idx: i64&, dst: B&) -> bool {
    let saved = idx;
    let n_u16, ok_n = read_wire_u16(raw, idx);
    guard ok_n else { return false; }
    let slice, ok_s = read_wire_slice(raw, idx, n_u16 as i64);
    guard ok_s && dst.try_set(slice) else {
        idx = saved;
        return false;
    }
    return true;
}

// Reads a 3-byte big-endian length-prefixed slice from `raw` at `idx`.
// Rolls back `idx` on truncation.
//
// Example:
//   raw = [0, 0, 2, 'h', 'i'], idx = 0 -> returns "hi", true (idx = 5)
inline fn read_wire_u24_prefixed(raw: const u8[:], idx: i64&) -> const u8[:], bool {
    let saved = idx;
    guard idx >= 0 && core::sub_sat_i64(raw.len, idx) >= 3 else { return raw[..0], false; }
    let len_u24 = core::read_be_u24(raw, idx) as i64;
    idx = core::add_sat_i64(idx, 3);
    let slice, ok_s = read_wire_slice(raw, idx, len_u24);
    guard ok_s else {
        idx = saved;
        return raw[..0], false;
    }
    return slice, true;
}

inline fn listener_proto_to_wire(p: config::ListenerProtocol) -> u8 {
    return match p {
        Http => 0,
        Https => 1,
        Tcp => 2,
    };
}

inline fn wire_to_listener_proto(v: u8) -> config::ListenerProtocol, bool {
    if v == 0 { return config::ListenerProtocol.Http, true; }
    if v == 1 { return config::ListenerProtocol.Https, true; }
    if v == 2 { return config::ListenerProtocol.Tcp, true; }
    return config::ListenerProtocol.Http, false;
}

inline fn policy_to_wire(p: proxy::LbPolicy) -> u8 {
    return match p {
        RoundRobin => 0,
        RandomTwoChoice => 1,
        LeastConnections => 2,
        ConsistentHash => 3,
        WeightedRoundRobin => 4,
    };
}

inline fn wire_to_policy(v: u8) -> proxy::LbPolicy, bool {
    if v == 0 { return proxy::LbPolicy.RoundRobin, true; }
    if v == 1 { return proxy::LbPolicy.RandomTwoChoice, true; }
    if v == 2 { return proxy::LbPolicy.LeastConnections, true; }
    if v == 3 { return proxy::LbPolicy.ConsistentHash, true; }
    if v == 4 { return proxy::LbPolicy.WeightedRoundRobin, true; }
    return proxy::LbPolicy.RoundRobin, false;
}

inline fn hash_kind_to_wire(k: config::HashKeyKind) -> u8 {
    return match k {
        None => 0,
        ClientIp => 1,
        Header => 2,
        Query => 3,
        Path => 4,
    };
}

inline fn wire_to_hash_kind(v: u8) -> config::HashKeyKind, bool {
    if v == 0 { return config::HashKeyKind.None, true; }
    if v == 1 { return config::HashKeyKind.ClientIp, true; }
    if v == 2 { return config::HashKeyKind.Header, true; }
    if v == 3 { return config::HashKeyKind.Query, true; }
    if v == 4 { return config::HashKeyKind.Path, true; }
    return config::HashKeyKind.None, false;
}

inline fn health_state_to_wire(s: proxy::UpstreamHealthState) -> u8 {
    return match s {
        Up => 0,
        Down => 1,
        Probing => 2,
    };
}

inline fn wire_to_health_state(v: u8) -> proxy::UpstreamHealthState, bool {
    if v == 0 { return proxy::UpstreamHealthState.Up, true; }
    if v == 1 { return proxy::UpstreamHealthState.Down, true; }
    if v == 2 { return proxy::UpstreamHealthState.Probing, true; }
    return proxy::UpstreamHealthState.Down, false;
}

inline fn encode_listener_sni_certs(
    b: core::ByteBuilder&,
    l: const config::ListenerConfig&,
) -> bool {
    b.put_u16(l.sni_certs.len as! u16);
    for &sc in l.sni_certs {
        guard put_str_u16(b, sc.domain[..]) &&
            put_str_u16(b, sc.cert_file[..]) &&
            put_str_u16(b, sc.key_file[..]) else {
            return false;
        }
    }
    return true;
}

inline fn encode_listener_caps_and_alpn(
    b: core::ByteBuilder&,
    l: const config::ListenerConfig&,
) -> bool {
    b.put_u8(if l.acme_enabled { 1 } else { 0 });
    b.put_u8(if l.enable_h2 { 1 } else { 0 });
    b.put_u8(if l.enable_h3 { 1 } else { 0 });
    b.put_u8(l.alpn_protocols.len as! u8);
    for &alpn in l.alpn_protocols {
        guard put_str_u8(b, alpn[..]) else { return false; }
    }
    return true;
}

inline fn encode_listener_cfg(b: core::ByteBuilder&, l: const config::ListenerConfig&) -> bool {
    guard put_str_u8(b, l.name[..]) && put_str_u8(b, l.bind_host[..]) else { return false; }
    b.put_u16(l.bind_port);
    b.put_u8(listener_proto_to_wire(l.protocol));
    b.put_u8(if l.redirect_to_https { 1 } else { 0 });
    guard put_str_u8(b, l.tcp_pool[..]) else { return false; }
    b.put_u8(if l.proxy_protocol_v2 { 1 } else { 0 });
    guard put_str_u16(b, l.tls.cert_file[..]) && put_str_u16(b, l.tls.key_file[..]) else {
        return false;
    }
    guard encode_listener_sni_certs(b, l) else { return false; }
    return encode_listener_caps_and_alpn(b, l);
}

inline fn encode_snapshot_target(
    b:   core::ByteBuilder&,
    tid: const u8[:],
    tgt: const proxy::UpstreamTarget&,
) -> bool {
    guard put_str_u8(b, tid) && put_str_u8(b, tgt.host[..]) else { return false; }
    b.put_u16(tgt.port);
    b.put_u16(tgt.weight);
    b.put_u8(if tgt.is_healthy { 1 } else { 0 });
    b.put_u8(health_state_to_wire(tgt.health_state));
    b.put_u8(if tgt.draining { 1 } else { 0 });
    b.put_u32(tgt.fails as! u32);
    b.put_u32(tgt.successes as! u32);
    b.put_u32(tgt.healthy_threshold as! u32);
    b.put_u32(tgt.unhealthy_threshold as! u32);
    b.put_u8(if tgt.has_explicit_thresholds { 1 } else { 0 });
    put_u64_be(b, tgt.ejected_until_ms as! u64);
    b.put_u8(if tgt.use_tls { 1 } else { 0 });
    return put_str_u8(b, tgt.sni_host[..]);
}

inline fn encode_snapshot_pool(b: core::ByteBuilder&, p: const state::SnapshotPool&) -> bool {
    guard put_str_u8(b, p.name[..]) else { return false; }
    b.put_u8(policy_to_wire(p.cluster.policy));
    b.put_u8(hash_kind_to_wire(p.hash_key.kind));
    guard put_str_u8(b, p.hash_key.param[..]) else { return false; }
    b.put_u32(p.cluster.max_fails as! u32);
    b.put_u32(p.max_conns_per_target as! u32);
    b.put_u8(if p.cluster.circuit_open { 1 } else { 0 });
    b.put_u32(p.cluster.rr_index as! u32);
    put_u64_be(b, p.cluster.rng_state);

    put_u64_be(b, p.timeouts.connect_ms);
    put_u64_be(b, p.timeouts.read_ms);
    put_u64_be(b, p.timeouts.write_ms);
    put_u64_be(b, p.timeouts.idle_ms);

    b.put_u8(if p.health_check.enabled { 1 } else { 0 });
    b.put_u8(if p.health_check.mode == config::HealthCheckMode.Tcp { 1 } else { 0 });
    guard put_str_u8(b, p.health_check.path[..]) else { return false; }
    put_u64_be(b, p.health_check.interval_ms);
    put_u64_be(b, p.health_check.timeout_ms);
    b.put_u32(p.health_check.healthy_threshold);
    b.put_u32(p.health_check.unhealthy_threshold);
    b.put_u16(p.health_check.expected_status);

    let t_count = min(p.cluster.targets.len, p.target_ids.len);
    b.put_u16(t_count as! u16);
    for j in t_count {
        guard j < p.target_ids.len && j < p.cluster.targets.len else { break; }
        guard encode_snapshot_target(b, p.target_ids[j][..], p.cluster.targets[j]) else {
            return false;
        }
    }
    return true;
}

inline fn encode_snapshot_route(
    b:        core::ByteBuilder&,
    rt:       const config::RouteConfig&,
    pool_idx: i32,
) -> bool {
    guard put_str_u8(b, rt.name[..]) &&
        put_str_u16(b, rt.host[..]) &&
        put_str_u16(b, rt.path_prefix[..]) &&
        put_str_u16(b, rt.strip_prefix[..]) &&
        put_str_u8(b, rt.pool[..]) else {
        return false;
    }
    b.put_u8(if rt.preserve_host { 1 } else { 0 });
    b.put_u8(if rt.allow_websocket { 1 } else { 0 });
    b.put_u8(if rt.disable_response_buffering { 1 } else { 0 });
    put_u64_be(b, rt.max_body_bytes as! u64);
    b.put_u8(if rt.rate_limit.enabled { 1 } else { 0 });
    put_u64_be(b, rt.rate_limit.rps);
    put_u64_be(b, rt.rate_limit.burst);
    b.put_u8(rt.retry_idempotent_on_connect_fail);
    b.put_u32(pool_idx as! u32);
    return true;
}

inline fn encode_snapshot_sni_certs(
    b:    core::ByteBuilder&,
    snap: const state::RuntimeSnapshot&,
) -> bool {
    b.put_u16(snap.sni_certs.len as! u16);
    for &meta in snap.sni_certs {
        let c_end = core::add_sat_i64(meta.cert_off, meta.cert_len);
        let k_end = core::add_sat_i64(meta.key_off, meta.key_len);
        guard meta.cert_off >= 0 && meta.cert_len > 0 && c_end >= meta.cert_off &&
            c_end <= snap.sni_cert_arena.len && meta.key_off >= 0 && meta.key_len > 0 &&
            k_end >= meta.key_off && k_end <= snap.sni_key_arena.len else {
            return false;
        }
        if !meta.is_default {
            guard meta.domain.len > 0 else { return false; }
        }
        guard put_str_u16(b, meta.domain[..]) else { return false; }
        b.put_u32(meta.listener_idx as! u32);
        b.put_u8(if meta.is_default { 1 } else { 0 });
        b.put_u8(if meta.from_acme { 1 } else { 0 });
        put_u64_be(b, meta.not_after_unix as! u64);
        guard put_str_u24(b, snap.sni_cert_arena[meta.cert_off..c_end]) &&
            put_str_u24(b, snap.sni_key_arena[meta.key_off..k_end]) else {
            return false;
        }
    }
    return true;
}

inline fn encode_snapshot_header_and_runtime(
    b:    core::ByteBuilder&,
    snap: const state::RuntimeSnapshot&,
) -> bool {
    b.put_u32(state::SNAPSHOT_MAGIC);
    b.put_u16(state::SNAPSHOT_FORMAT_VERSION);
    put_u64_be(b, snap.config_version);
    b.put_u8(if snap.is_draining { 1 } else { 0 });

    b.put_u32(snap.runtime.workers as! u32);
    b.put_u32(snap.runtime.max_conns_per_worker as! u32);
    b.put_u32(snap.runtime.drain_timeout_sec as! u32);
    put_u64_be(b, snap.runtime.max_header_bytes as! u64);
    b.put_u8(if snap.runtime.trust_xff { 1 } else { 0 });
    return put_str_u8(b, snap.runtime.node_id[..]) &&
        put_str_u8(b, snap.runtime.via_pseudonym[..]) &&
        put_str_u8(b, snap.runtime.log_level[..]) &&
        put_str_u16(b, snap.runtime.log_path[..]) &&
        put_str_u16(b, snap.runtime.maintenance_html_file[..]) &&
        put_str_u16(b, snap.acme_storage_dir[..]) &&
        put_str_u16(b, snap.maintenance_html[..]);
}

inline fn encode_snapshot_routes_and_acme(
    b:    core::ByteBuilder&,
    snap: const state::RuntimeSnapshot&,
) -> bool {
    b.put_u16(snap.routes.len as! u16);
    for &rt, i in snap.routes {
        let pid = if i < snap.route_pool_indices.len { snap.route_pool_indices[i] } else { -1 };
        guard encode_snapshot_route(b, rt, pid) else { return false; }
    }
    b.put_u16(snap.acme_challenges.len as! u16);
    for &ch in snap.acme_challenges {
        guard put_str_u8(b, ch.token[..]) && put_str_u16(b, ch.key_auth[..]) else {
            return false;
        }
    }
    return true;
}

// Decodes listener SNI certificate records from `raw` starting at `idx`.
// Advances `idx` past the encoded SNI list or returns `false` on error.
//
// Example:
//   raw = [0x00, 0x00], idx = 0 -> returns true, l.sni_certs = [], idx = 2
inline fn decode_listener_sni_certs(
    raw: const u8[:],
    idx: i64&,
    l:   config::ListenerConfig&,
) -> bool {
    let sni_cnt, ok_sc = read_wire_u16(raw, idx);
    guard ok_sc && sni_cnt <= config::MAX_SNI_CERTS else { return false; }
    for _ in (sni_cnt as i64) {
        var sc = config::SniCertConfig { .. };
        guard read_str_u16_into(raw, idx, sc.domain) &&
            read_str_u16_into(raw, idx, sc.cert_file) &&
            read_str_u16_into(raw, idx, sc.key_file) &&
            l.sni_certs.try_push(sc) else {
            return false;
        }
    }
    return true;
}

// Decodes ACME/HTTP capability flags and ALPN protocol list from `raw` at `idx`.
// Advances `idx` past the capability flags and ALPN list or returns `false`.
//
// Example:
//   raw = [0, 1, 1, 0], idx = 0 -> returns true, l.enable_h2 = true, idx = 4
inline fn decode_listener_caps_and_alpn(
    raw: const u8[:],
    idx: i64&,
    l:   config::ListenerConfig&,
) -> bool {
    let acme_b, ok_ac = read_wire_u8(raw, idx);
    let h2_b, ok_h2 = read_wire_u8(raw, idx);
    let h3_b, ok_h3 = read_wire_u8(raw, idx);
    let alpn_cnt, ok_al = read_wire_u8(raw, idx);
    guard ok_ac && ok_h2 && ok_h3 && ok_al && alpn_cnt <= config::MAX_ALPN_PROTOCOLS else {
        return false;
    }
    l.acme_enabled = acme_b != 0;
    l.enable_h2 = h2_b != 0;
    l.enable_h3 = h3_b != 0;
    for _ in (alpn_cnt as i64) {
        var alpn: u8[..16] = [];
        guard read_str_u8_into(raw, idx, alpn) && l.alpn_protocols.try_push(alpn) else {
            return false;
        }
    }
    return true;
}

// Decodes one `ListenerConfig` entry from `raw` at `idx` into `out.listeners`.
// Advances `idx` past the encoded listener record or returns `false`.
//
// Example:
//   decode_listener_cfg(wire, idx, snap) -> true (snap.listeners.len incremented)
inline fn decode_listener_cfg(
    raw: const u8[:],
    idx: i64&,
    out: state::RuntimeSnapshot&,
) -> bool {
    guard out.listeners.len < config::MAX_LISTENERS else { return false; }
    out.listeners.push(config::ListenerConfig { .. });
    let last = out.listeners.len - 1;
    guard last >= 0 && last < out.listeners.len else { return false; }
    let l .= out.listeners[last];

    guard read_str_u8_into(raw, idx, l.name) && read_str_u8_into(raw, idx, l.bind_host) else {
        return false;
    }
    let port, ok_p = read_wire_u16(raw, idx);
    let proto_b, ok_pr = read_wire_u8(raw, idx);
    let redir_b, ok_rd = read_wire_u8(raw, idx);
    let proto, ok_proto = wire_to_listener_proto(proto_b);
    guard ok_p && ok_pr && ok_rd && ok_proto else { return false; }
    l.bind_port = port;
    l.protocol = proto;
    l.redirect_to_https = redir_b != 0;
    guard read_str_u8_into(raw, idx, l.tcp_pool) else { return false; }
    let pp2_b, ok_pp2 = read_wire_u8(raw, idx);
    guard ok_pp2 else { return false; }
    l.proxy_protocol_v2 = pp2_b != 0;

    guard read_str_u16_into(raw, idx, l.tls.cert_file) &&
        read_str_u16_into(raw, idx, l.tls.key_file) else {
        return false;
    }
    guard decode_listener_sni_certs(raw, idx, l) else { return false; }
    return decode_listener_caps_and_alpn(raw, idx, l);
}

// Decodes one `UpstreamTarget` record from `raw` at `idx` into `p`.
// Advances `idx` past the encoded target record or returns `false`.
//
// Example:
//   decode_snapshot_target(wire, idx, pool) -> true (pool.cluster.targets.len incremented)
inline fn decode_snapshot_target(raw: const u8[:], idx: i64&, p: state::SnapshotPool&) -> bool {
    var tid: u8[..64] = [];
    var tgt = proxy::UpstreamTarget { .. };
    guard read_str_u8_into(raw, idx, tid) && read_str_u8_into(raw, idx, tgt.host) else {
        return false;
    }

    let port, ok_p = read_wire_u16(raw, idx);
    let weight, ok_w = read_wire_u16(raw, idx);
    let healthy_b, ok_h = read_wire_u8(raw, idx);
    let hs_b, ok_hs = read_wire_u8(raw, idx);
    let drain_b, ok_dr = read_wire_u8(raw, idx);
    let fails_u, ok_f = read_wire_u32(raw, idx);
    let succ_u, ok_s = read_wire_u32(raw, idx);
    let ht_u, ok_ht = read_wire_u32(raw, idx);
    let ut_u, ok_ut = read_wire_u32(raw, idx);
    let exp_b, ok_exp = read_wire_u8(raw, idx);
    let ej_u, ok_ej = read_wire_u64_be(raw, idx);
    let tls_b, ok_tls = read_wire_u8(raw, idx);
    guard ok_p && ok_w && ok_h && ok_hs && ok_dr && ok_f && ok_s &&
        ok_ht && ok_ut && ok_exp && ok_ej && ok_tls else {
        return false;
    }
    let h_state, ok_st = wire_to_health_state(hs_b);
    guard ok_st && read_str_u8_into(raw, idx, tgt.sni_host) else { return false; }

    tgt.port = port;
    tgt.weight = max(weight, 1);
    tgt.is_healthy = healthy_b != 0;
    tgt.health_state = h_state;
    tgt.draining = drain_b != 0;
    tgt.fails = fails_u as! i32;
    tgt.successes = succ_u as! i32;
    tgt.healthy_threshold = ht_u as! i32;
    tgt.unhealthy_threshold = ut_u as! i32;
    tgt.has_explicit_thresholds = exp_b != 0;
    tgt.ejected_until_ms = ej_u as! i64;
    tgt.use_tls = tls_b != 0;

    return p.target_ids.try_push(tid) && p.cluster.targets.try_push(tgt);
}

// Decodes pool cluster settings, timeouts, health checks, and target count into `p`.
// Advances `idx` past pool metadata and returns `(target_count, ok)`.
//
// Example:
//   decode_pool_timeouts_and_hc(wire, idx, pool) -> (target_count, true)
inline fn decode_pool_timeouts_and_hc(
    raw: const u8[:],
    idx: i64&,
    p:   state::SnapshotPool&,
) -> u16, bool {
    let mf_u, ok_mf = read_wire_u32(raw, idx);
    let mc_u, ok_mc = read_wire_u32(raw, idx);
    let co_b, ok_co = read_wire_u8(raw, idx);
    let rr_u, ok_rr = read_wire_u32(raw, idx);
    let rng_u, ok_rng = read_wire_u64_be(raw, idx);
    let t_conn, ok_tc = read_wire_u64_be(raw, idx);
    let t_read, ok_tr = read_wire_u64_be(raw, idx);
    let t_write, ok_tw = read_wire_u64_be(raw, idx);
    let t_idle, ok_ti = read_wire_u64_be(raw, idx);
    guard ok_mf && ok_mc && ok_co && ok_rr && ok_rng &&
        ok_tc && ok_tr && ok_tw && ok_ti else {
        return 0, false;
    }
    p.cluster.max_fails = mf_u as! i32;
    p.max_conns_per_target = mc_u as! i32;
    p.cluster.circuit_open = co_b != 0;
    p.cluster.rr_index = rr_u as! i32;
    p.cluster.rng_state = rng_u;
    p.timeouts = config::PoolTimeouts {
        connect_ms: t_conn,
        read_ms:    t_read,
        write_ms:   t_write,
        idle_ms:    t_idle,
    };

    let hc_en, ok_he = read_wire_u8(raw, idx);
    let hc_mode_b, ok_hm = read_wire_u8(raw, idx);
    guard ok_he && ok_hm && hc_mode_b <= 1 && read_str_u8_into(raw, idx, p.health_check.path) else {
        return 0, false;
    }
    let hc_iv, ok_hi = read_wire_u64_be(raw, idx);
    let hc_to, ok_ht = read_wire_u64_be(raw, idx);
    let hc_hs, ok_hh = read_wire_u32(raw, idx);
    let hc_uh, ok_hu = read_wire_u32(raw, idx);
    let hc_st, ok_hx = read_wire_u16(raw, idx);
    let t_cnt, ok_tn = read_wire_u16(raw, idx);
    guard ok_hi && ok_ht && ok_hh && ok_hu && ok_hx && ok_tn &&
        t_cnt <= config::MAX_TARGETS_PER_POOL else {
        return 0, false;
    }
    p.health_check.enabled = hc_en != 0;
    p.health_check.mode = if hc_mode_b == 1 {
        config::HealthCheckMode.Tcp
    } else {
        config::HealthCheckMode.Http
    };
    p.health_check.interval_ms = hc_iv;
    p.health_check.timeout_ms = hc_to;
    p.health_check.healthy_threshold = hc_hs;
    p.health_check.unhealthy_threshold = hc_uh;
    p.health_check.expected_status = hc_st;
    return t_cnt, true;
}

// Decodes one `SnapshotPool` entry and its targets from `raw` at `idx` into `out.pools`.
// Advances `idx` past the encoded pool or returns `false` on malformed fields.
//
// Example:
//   decode_snapshot_pool(wire, idx, snap) -> true (snap.pools.len incremented)
inline fn decode_snapshot_pool(
    raw: const u8[:],
    idx: i64&,
    out: state::RuntimeSnapshot&,
) -> bool {
    guard out.pools.len < config::MAX_POOLS else { return false; }
    out.pools.push(state::SnapshotPool { .. });
    let last = out.pools.len - 1;
    guard last >= 0 && last < out.pools.len else { return false; }
    let p .= out.pools[last];

    guard read_str_u8_into(raw, idx, p.name) else { return false; }
    let pol_b, ok_pol = read_wire_u8(raw, idx);
    let hk_b, ok_hk = read_wire_u8(raw, idx);
    guard ok_pol && ok_hk else { return false; }
    let pol, ok_p2 = wire_to_policy(pol_b);
    let hk, ok_hk2 = wire_to_hash_kind(hk_b);
    guard ok_p2 && ok_hk2 && read_str_u8_into(raw, idx, p.hash_key.param) else { return false; }

    p.cluster.policy = pol;
    p.hash_key.kind = hk;

    let t_cnt, ok_meta = decode_pool_timeouts_and_hc(raw, idx, p);
    guard ok_meta else { return false; }

    for _ in (t_cnt as i64) {
        guard decode_snapshot_target(raw, idx, p) else { return false; }
    }
    if p.cluster.policy == proxy::LbPolicy.ConsistentHash {
        proxy::build_ketama_ring(p.cluster, p.cluster.ketama_ring);
    }
    return true;
}

// Decodes one `RouteConfig` entry and resolved pool index from `raw` at `idx`.
// Advances `idx` past the route record or returns `false` on error.
//
// Example:
//   decode_snapshot_route(wire, idx, snap) -> true (snap.routes.len incremented)
inline fn decode_snapshot_route(
    raw: const u8[:],
    idx: i64&,
    out: state::RuntimeSnapshot&,
) -> bool {
    guard out.routes.len < config::MAX_ROUTES else { return false; }
    out.routes.push(config::RouteConfig { .. });
    let last = out.routes.len - 1;
    guard last >= 0 && last < out.routes.len else { return false; }
    let rt .= out.routes[last];

    guard read_str_u8_into(raw, idx, rt.name) &&
        read_str_u16_into(raw, idx, rt.host) &&
        read_str_u16_into(raw, idx, rt.path_prefix) &&
        read_str_u16_into(raw, idx, rt.strip_prefix) &&
        read_str_u8_into(raw, idx, rt.pool) else {
        return false;
    }
    let ph, ok_ph = read_wire_u8(raw, idx);
    let ws, ok_ws = read_wire_u8(raw, idx);
    let db, ok_db = read_wire_u8(raw, idx);
    let mb_u, ok_mb = read_wire_u64_be(raw, idx);
    let rl_en, ok_re = read_wire_u8(raw, idx);
    let rl_rps, ok_rr = read_wire_u64_be(raw, idx);
    let rl_bst, ok_rb = read_wire_u64_be(raw, idx);
    let ret, ok_rt = read_wire_u8(raw, idx);
    let pid_u, ok_pi = read_wire_u32(raw, idx);
    guard ok_ph && ok_ws && ok_db && ok_mb && ok_re && ok_rr && ok_rb && ok_rt && ok_pi else {
        return false;
    }
    let pid = pid_u as! i32;
    guard pid == -1 || (pid >= 0 && pid < out.pools.len) else { return false; }
    rt.preserve_host = ph != 0;
    rt.allow_websocket = ws != 0;
    rt.disable_response_buffering = db != 0;
    rt.max_body_bytes = mb_u as! i64;
    rt.rate_limit = config::RateLimitConfig {
        enabled: rl_en != 0,
        rps:     rl_rps,
        burst:   rl_bst,
    };
    rt.retry_idempotent_on_connect_fail = ret;
    return out.route_pool_indices.try_push(pid);
}

// Decodes SNI certificate PEM blobs from `raw` at `idx` and builds `out.sni`.
// Advances `idx` past the SNI table or returns `false` on error.
//
// Example:
//   raw = [0x00, 0x00], idx = 0 -> returns true, out.sni_certs = [], idx = 2
inline fn decode_snapshot_sni_certs(
    raw: const u8[:],
    idx: i64&,
    out: state::RuntimeSnapshot&,
) -> bool {
    let sni_cnt, ok_cnt = read_wire_u16(raw, idx);
    guard ok_cnt && sni_cnt <= state::MAX_SNI_CERT_ENTRIES else { return false; }
    for _ in (sni_cnt as i64) {
        var meta = state::SniCertMeta { .. };
        guard read_str_u16_into(raw, idx, meta.domain) else { return false; }
        let l_idx_u, ok_li = read_wire_u32(raw, idx);
        let is_def_b, ok_df = read_wire_u8(raw, idx);
        let acme_b, ok_ac = read_wire_u8(raw, idx);
        let exp_u, ok_ex = read_wire_u64_be(raw, idx);
        guard ok_li && ok_df && ok_ac && ok_ex else { return false; }
        let cert_pem, ok_cp = read_wire_u24_prefixed(raw, idx);
        let key_pem, ok_kp = read_wire_u24_prefixed(raw, idx);
        guard ok_cp && ok_kp &&
            cert_pem.len > 0 && cert_pem.len <= server::MAX_SNI_CERT_PEM_LEN &&
            key_pem.len > 0 && key_pem.len <= server::MAX_SNI_KEY_PEM_LEN else {
            return false;
        }
        meta.listener_idx = l_idx_u as! i32;
        meta.is_default = is_def_b != 0;
        meta.from_acme = acme_b != 0;
        meta.not_after_unix = exp_u as! i64;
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

// Decodes the snapshot magic, format version, config version, and `RuntimeConfig` from `raw`.
// Advances `idx` past the runtime section or returns `false` on magic/version mismatch.
//
// Example:
//   decode_snapshot_header_and_runtime(wire, idx, snap) -> true (snap.runtime populated)
inline fn decode_snapshot_header_and_runtime(
    raw: const u8[:],
    idx: i64&,
    out: state::RuntimeSnapshot&,
) -> bool {
    let magic, ok_m = read_wire_u32(raw, idx);
    let fmt_ver, ok_fv = read_wire_u16(raw, idx);
    let cfg_ver, ok_cv = read_wire_u64_be(raw, idx);
    let drain_b, ok_dr = read_wire_u8(raw, idx);
    guard ok_m && ok_fv && ok_cv && ok_dr &&
        magic == state::SNAPSHOT_MAGIC && fmt_ver == state::SNAPSHOT_FORMAT_VERSION else {
        return false;
    }
    out.config_version = cfg_ver;
    out.is_draining = drain_b != 0;

    let workers_u, ok_w = read_wire_u32(raw, idx);
    let mcw_u, ok_mcw = read_wire_u32(raw, idx);
    let dts_u, ok_dts = read_wire_u32(raw, idx);
    let mhb_u, ok_mhb = read_wire_u64_be(raw, idx);
    let xff_b, ok_xff = read_wire_u8(raw, idx);
    guard ok_w && ok_mcw && ok_dts && ok_mhb && ok_xff else { return false; }
    out.runtime.workers = workers_u as! i32;
    out.runtime.max_conns_per_worker = mcw_u as! i32;
    out.runtime.drain_timeout_sec = dts_u as! i32;
    out.runtime.max_header_bytes = mhb_u as! i64;
    out.runtime.trust_xff = xff_b != 0;
    return read_str_u8_into(raw, idx, out.runtime.node_id) &&
        read_str_u8_into(raw, idx, out.runtime.via_pseudonym) &&
        read_str_u8_into(raw, idx, out.runtime.log_level) &&
        read_str_u16_into(raw, idx, out.runtime.log_path) &&
        read_str_u16_into(raw, idx, out.runtime.maintenance_html_file) &&
        read_str_u16_into(raw, idx, out.acme_storage_dir) &&
        read_str_u16_into(raw, idx, out.maintenance_html);
}

// Decodes active ACME HTTP-01 challenge entries from `raw` at `idx` into `out`.
// Advances `idx` past the ACME array or returns `false` on overflow.
//
// Example:
//   raw = [0x00, 0x00], idx = 0 -> returns true, out.acme_challenges = [], idx = 2
inline fn decode_snapshot_acme_challenges(
    raw: const u8[:],
    idx: i64&,
    out: state::RuntimeSnapshot&,
) -> bool {
    let ch_cnt, ok_cc = read_wire_u16(raw, idx);
    guard ok_cc && ch_cnt <= state::MAX_ACME_CHALLENGES else { return false; }
    for _ in (ch_cnt as i64) {
        var ch = auth::AcmeChallenge { .. };
        guard read_str_u8_into(raw, idx, ch.token) &&
            read_str_u16_into(raw, idx, ch.key_auth) &&
            out.acme_challenges.try_push(ch) else {
            return false;
        }
    }
    return true;
}

// Decodes listener configs from `raw` at `idx` into `out.listeners`.
// Advances `idx` past the listener array or returns `false` on truncation/overflow.
//
// Example:
//   raw = [0x00, 0x00], idx = 0 -> returns true, out.listeners.len = 0, idx = 2
inline fn decode_snapshot_listeners(
    raw: const u8[:],
    idx: i64&,
    out: state::RuntimeSnapshot&,
) -> bool {
    let l_cnt, ok_lc = read_wire_u16(raw, idx);
    guard ok_lc && l_cnt <= config::MAX_LISTENERS else { return false; }
    for _ in (l_cnt as i64) {
        guard decode_listener_cfg(raw, idx, out) else { return false; }
    }
    return true;
}

// Decodes pool entries from `raw` at `idx` into `out.pools`.
// Advances `idx` past the pool array or returns `false` on truncation/overflow.
//
// Example:
//   raw = [0x00, 0x00], idx = 0 -> returns true, out.pools.len = 0, idx = 2
inline fn decode_snapshot_pools(
    raw: const u8[:],
    idx: i64&,
    out: state::RuntimeSnapshot&,
) -> bool {
    let p_cnt, ok_pc = read_wire_u16(raw, idx);
    guard ok_pc && p_cnt <= config::MAX_POOLS else { return false; }
    for _ in (p_cnt as i64) {
        guard decode_snapshot_pool(raw, idx, out) else { return false; }
    }
    return true;
}

// Decodes route entries from `raw` at `idx` into `out.routes` and `out.route_pool_indices`.
// Advances `idx` past the route array or returns `false` on truncation/overflow.
//
// Example:
//   raw = [0x00, 0x00], idx = 0 -> returns true, out.routes.len = 0, idx = 2
inline fn decode_snapshot_routes(
    raw: const u8[:],
    idx: i64&,
    out: state::RuntimeSnapshot&,
) -> bool {
    let r_cnt, ok_rc = read_wire_u16(raw, idx);
    guard ok_rc && r_cnt <= config::MAX_ROUTES else { return false; }
    for _ in (r_cnt as i64) {
        guard decode_snapshot_route(raw, idx, out) else { return false; }
    }
    return true;
}
