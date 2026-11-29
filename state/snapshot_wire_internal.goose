// SPDX-License-Identifier: Apache-2.0

// Internal binary wire codecs, SNI sync, and route-pool binding for RuntimeSnapshot.
namespace state_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import config.config;
import .types;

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

// Reads a 64-bit big-endian integer from `c`, advancing `c` by 8.
// Leaves `c` unchanged on truncation.
//
// Example:
//   c.buf = [0, 0, 0, 0, 0, 0, 0, 9] -> returns 9, true, c.buf = []
fn read_cursor_u64_be(c: core::ByteCursor&) -> u64, bool {
    let sub, ok = core::read_bytes(c, 8);
    guard ok else { return 0, false; }
    return core::read_be_u64(sub, 0), true;
}

// Reads a 1-byte length-prefixed string from `c` into fixed buffer `dst`.
// Rolls back `c` if truncated or exceeding `dst.cap`.
//
// Example:
//   c.buf = [2, 'o', 'k'] -> dst = "ok", returns true, c.buf = []
fn read_str_u8_into<B>(c: core::ByteCursor&, dst: B&) -> bool {
    let saved = c.buf;
    let slice, ok_s = core::read_u8_prefixed(c);
    guard ok_s && dst.try_set(slice) else {
        c.buf = saved;
        return false;
    }
    return true;
}

// Reads a 2-byte big-endian length-prefixed string from `c` into `dst`.
// Rolls back `c` if truncated or exceeding `dst.cap`.
//
// Example:
//   c.buf = [0, 2, 'o', 'k'] -> dst = "ok", returns true, c.buf = []
fn read_str_u16_into<B>(c: core::ByteCursor&, dst: B&) -> bool {
    let saved = c.buf;
    let slice, ok_s = core::read_u16_prefixed(c);
    guard ok_s && dst.try_set(slice) else {
        c.buf = saved;
        return false;
    }
    return true;
}

fn enum_to_wire<E>(val: E) -> u8 {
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

fn encode_listener_sni_certs(out: u8[>..]&, l: const config::ListenerConfig&) -> bool {
    out.append_u16_be(l.sni_certs.len as! u16);
    for &sc in l.sni_certs {
        guard put_str_u16(out, sc.domain[..]) &&
            put_str_u16(out, sc.cert_file[..]) &&
            put_str_u16(out, sc.key_file[..]) else {
            return false;
        }
    }
    return true;
}

fn encode_listener_caps_and_alpn(out: u8[>..]&, l: const config::ListenerConfig&) -> bool {
    put_wire_bool(out, l.acme_enabled);
    put_wire_bool(out, l.enable_h2);
    put_wire_bool(out, l.enable_h3);
    out.push(l.alpn_protocols.len as! u8);
    for &alpn in l.alpn_protocols {
        guard put_str_u8(out, alpn[..]) else { return false; }
    }
    return true;
}

fn encode_listener_cfg(out: u8[>..]&, l: const config::ListenerConfig&) -> bool {
    guard put_str_u8(out, l.name[..]) && put_str_u8(out, l.bind_host[..]) else { return false; }
    out.append_u16_be(l.bind_port);
    out.push(enum_to_wire(l.protocol));
    put_wire_bool(out, l.redirect_to_https);
    guard put_str_u8(out, l.tcp_pool[..]) else { return false; }
    put_wire_bool(out, l.proxy_protocol_v2);
    guard put_str_u16(out, l.tls.cert_file[..]) && put_str_u16(out, l.tls.key_file[..]) else {
        return false;
    }
    guard encode_listener_sni_certs(out, l) else { return false; }
    return encode_listener_caps_and_alpn(out, l);
}

fn encode_snapshot_target(
    out: u8[>..]&,
    tid: const u8[:],
    tgt: const proxy::UpstreamTarget&,
) -> bool {
    guard put_str_u8(out, tid) && put_str_u8(out, tgt.host[..]) else { return false; }
    out.append_u16_be(tgt.port);
    out.append_u16_be(tgt.weight);
    put_wire_bool(out, tgt.is_healthy);
    out.push(enum_to_wire(tgt.health_state));
    put_wire_bool(out, tgt.draining);
    out.append_u32_be(tgt.fails as! u32);
    out.append_u32_be(tgt.successes as! u32);
    out.append_u32_be(tgt.healthy_threshold as! u32);
    out.append_u32_be(tgt.unhealthy_threshold as! u32);
    put_wire_bool(out, tgt.has_explicit_thresholds);
    out.append_u64_be(tgt.ejected_until_ms as! u64);
    put_wire_bool(out, tgt.use_tls);
    return put_str_u8(out, tgt.sni_host[..]);
}

fn encode_snapshot_pool(out: u8[>..]&, p: const state::SnapshotPool&) -> bool {
    guard put_str_u8(out, p.name[..]) else { return false; }
    out.push(enum_to_wire(p.cluster.policy));
    out.push(enum_to_wire(p.hash_key.kind));
    guard put_str_u8(out, p.hash_key.param[..]) else { return false; }
    out.append_u32_be(p.cluster.max_fails as! u32);
    out.append_u32_be(p.max_conns_per_target as! u32);
    put_wire_bool(out, p.cluster.circuit_open);
    out.append_u32_be(p.cluster.rr_index as! u32);
    out.append_u64_be(p.cluster.rng_state);

    out.append_u64_be(p.timeouts.connect_ms);
    out.append_u64_be(p.timeouts.read_ms);
    out.append_u64_be(p.timeouts.write_ms);
    out.append_u64_be(p.timeouts.idle_ms);

    put_wire_bool(out, p.health_check.enabled);
    put_wire_bool(out, p.health_check.mode == config::HealthCheckMode.Tcp);
    guard put_str_u8(out, p.health_check.path[..]) else { return false; }
    out.append_u64_be(p.health_check.interval_ms);
    out.append_u64_be(p.health_check.timeout_ms);
    out.append_u32_be(p.health_check.healthy_threshold);
    out.append_u32_be(p.health_check.unhealthy_threshold);
    out.append_u16_be(p.health_check.expected_status);

    let t_count = min(p.cluster.targets.len, p.target_ids.len);
    out.append_u16_be(t_count as! u16);
    for j in t_count {
        guard j < p.target_ids.len && j < p.cluster.targets.len else { break; }
        let tid .= p.target_ids[j];
        guard encode_snapshot_target(out, tid[..], p.cluster.targets[j]) else {
            return false;
        }
    }
    return true;
}

fn encode_snapshot_route(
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
    put_wire_bool(out, rt.preserve_host);
    put_wire_bool(out, rt.allow_websocket);
    put_wire_bool(out, rt.disable_response_buffering);
    out.append_u64_be(rt.max_body_bytes as! u64);
    put_wire_bool(out, rt.rate_limit.enabled);
    out.append_u64_be(rt.rate_limit.rps);
    out.append_u64_be(rt.rate_limit.burst);
    out.push(rt.retry_idempotent_on_connect_fail);
    out.append_u32_be(pool_idx as! u32);
    return true;
}

fn encode_snapshot_sni_certs(out: u8[>..]&, snap: const state::RuntimeSnapshot&) -> bool {
    out.append_u16_be(snap.sni_certs.len as! u16);
    for &meta in snap.sni_certs {
        let creds, ok_c = state::extract_sni_arena_creds(
            snap.sni_cert_arena[..], snap.sni_key_arena[..], meta,
        );
        guard ok_c else { return false; }
        if !meta.is_default {
            guard meta.domain.len > 0 else { return false; }
        }
        guard put_str_u16(out, meta.domain[..]) else { return false; }
        out.append_u32_be(meta.listener_idx as! u32);
        put_wire_bool(out, meta.is_default);
        put_wire_bool(out, meta.from_acme);
        out.append_u64_be(meta.not_after_unix as! u64);
        guard put_str_u24(out, creds.cert_pem) && put_str_u24(out, creds.key_pem) else {
            return false;
        }
    }
    return true;
}

fn encode_snapshot_header_and_runtime(
    out:  u8[>..]&,
    snap: const state::RuntimeSnapshot&,
) -> bool {
    out.append_u32_be(state::SNAPSHOT_MAGIC);
    out.append_u16_be(state::SNAPSHOT_FORMAT_VERSION);
    out.append_u64_be(snap.config_version);
    put_wire_bool(out, snap.is_draining);

    out.append_u32_be(snap.runtime.workers as! u32);
    out.append_u32_be(snap.runtime.max_conns_per_worker as! u32);
    out.append_u32_be(snap.runtime.drain_timeout_sec as! u32);
    out.append_u64_be(snap.runtime.max_header_bytes as! u64);
    put_wire_bool(out, snap.runtime.trust_xff);
    return put_str_u8(out, snap.runtime.node_id[..]) &&
        put_str_u8(out, snap.runtime.via_pseudonym[..]) &&
        put_str_u8(out, snap.runtime.log_level[..]) &&
        put_str_u16(out, snap.runtime.log_path[..]) &&
        put_str_u16(out, snap.runtime.maintenance_html_file[..]) &&
        put_str_u16(out, snap.acme_storage_dir[..]) &&
        put_str_u16(out, snap.maintenance_html[..]);
}

fn encode_snapshot_routes_and_acme(out: u8[>..]&, snap: const state::RuntimeSnapshot&) -> bool {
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

// Decodes listener SNI certificate records from `c`.
// Advances `c` past the encoded SNI list or returns `false` on error.
//
// Example:
//   c.buf = [0x00, 0x00] -> returns true, l.sni_certs = [], c.buf = []
fn decode_listener_sni_certs(c: core::ByteCursor&, l: config::ListenerConfig&) -> bool {
    let sni_cnt, ok_sc = core::read_u16(c);
    guard ok_sc && sni_cnt <= config::MAX_SNI_CERTS else { return false; }
    for _ in (sni_cnt as i64) {
        var sc = config::SniCertConfig { .. };
        guard read_str_u16_into(c, sc.domain) &&
            read_str_u16_into(c, sc.cert_file) &&
            read_str_u16_into(c, sc.key_file) &&
            l.sni_certs.try_push(sc) else {
            return false;
        }
    }
    return true;
}

// Decodes ACME/HTTP capability flags and ALPN protocol list from `c`.
// Advances `c` past the capability flags and ALPN list or returns `false`.
//
// Example:
//   c.buf = [0, 1, 1, 0] -> returns true, l.enable_h2 = true, c.buf = []
fn decode_listener_caps_and_alpn(c: core::ByteCursor&, l: config::ListenerConfig&) -> bool {
    let acme_b, ok_ac = core::read_u8(c);
    let h2_b, ok_h2 = core::read_u8(c);
    let h3_b, ok_h3 = core::read_u8(c);
    let alpn_cnt, ok_al = core::read_u8(c);
    guard ok_ac && ok_h2 && ok_h3 && ok_al && alpn_cnt <= config::MAX_ALPN_PROTOCOLS else {
        return false;
    }
    l.acme_enabled = acme_b != 0;
    l.enable_h2 = h2_b != 0;
    l.enable_h3 = h3_b != 0;
    for _ in (alpn_cnt as i64) {
        var alpn: u8[..16] = [];
        guard read_str_u8_into(c, alpn) && l.alpn_protocols.try_push(alpn) else {
            return false;
        }
    }
    return true;
}

// Decodes one `ListenerConfig` entry from `c` into `out.listeners`.
// Advances `c` past the encoded listener record or returns `false`.
//
// Example:
//   decode_listener_cfg(c, snap) -> true (snap.listeners.len incremented)
fn decode_listener_cfg(c: core::ByteCursor&, out: state::RuntimeSnapshot&) -> bool {
    guard out.listeners.len < config::MAX_LISTENERS else { return false; }
    out.listeners.push(config::ListenerConfig { .. });
    let last = out.listeners.len - 1;
    guard last >= 0 && last < out.listeners.len else { return false; }
    let l .= out.listeners[last];

    guard read_str_u8_into(c, l.name) && read_str_u8_into(c, l.bind_host) else {
        return false;
    }
    let port, ok_p = core::read_u16(c);
    let proto_b, ok_pr = core::read_u8(c);
    let redir_b, ok_rd = core::read_u8(c);
    let proto, ok_proto = wire_to_enum<config::ListenerProtocol>(proto_b);
    guard ok_p && ok_pr && ok_rd && ok_proto else { return false; }
    l.bind_port = port;
    l.protocol = proto;
    l.redirect_to_https = redir_b != 0;
    guard read_str_u8_into(c, l.tcp_pool) else { return false; }
    let pp2_b, ok_pp2 = core::read_u8(c);
    guard ok_pp2 else { return false; }
    l.proxy_protocol_v2 = pp2_b != 0;

    guard read_str_u16_into(c, l.tls.cert_file) &&
        read_str_u16_into(c, l.tls.key_file) else {
        return false;
    }
    guard decode_listener_sni_certs(c, l) else { return false; }
    return decode_listener_caps_and_alpn(c, l);
}

// Decodes one `UpstreamTarget` record from `c` into `p`.
// Advances `c` past the encoded target record or returns `false`.
//
// Example:
//   decode_snapshot_target(c, pool) -> true (pool.cluster.targets.len incremented)
fn decode_snapshot_target(c: core::ByteCursor&, p: state::SnapshotPool&) -> bool {
    var tid: u8[..64] = [];
    var tgt = proxy::UpstreamTarget { .. };
    guard read_str_u8_into(c, tid) && read_str_u8_into(c, tgt.host) else {
        return false;
    }

    let port, ok_p = core::read_u16(c);
    let weight, ok_w = core::read_u16(c);
    let healthy_b, ok_h = core::read_u8(c);
    let hs_b, ok_hs = core::read_u8(c);
    let drain_b, ok_dr = core::read_u8(c);
    let fails_u, ok_f = core::read_u32(c);
    let succ_u, ok_s = core::read_u32(c);
    let ht_u, ok_ht = core::read_u32(c);
    let ut_u, ok_ut = core::read_u32(c);
    let exp_b, ok_exp = core::read_u8(c);
    let ej_u, ok_ej = read_cursor_u64_be(c);
    let tls_b, ok_tls = core::read_u8(c);
    guard ok_p && ok_w && ok_h && ok_hs && ok_dr && ok_f && ok_s &&
        ok_ht && ok_ut && ok_exp && ok_ej && ok_tls else {
        return false;
    }
    let h_state, ok_st = wire_to_enum<proxy::UpstreamHealthState>(hs_b);
    guard ok_st && read_str_u8_into(c, tgt.sni_host) else { return false; }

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

// Decodes pool cluster settings, timeouts, health checks, and target count from `c` into `p`.
// Advances `c` past pool metadata and returns `(target_count, ok)`.
//
// Example:
//   decode_pool_timeouts_and_hc(c, pool) -> (target_count, true)
fn decode_pool_timeouts_and_hc(c: core::ByteCursor&, p: state::SnapshotPool&) -> u16, bool {
    let mf_u, ok_mf = core::read_u32(c);
    let mc_u, ok_mc = core::read_u32(c);
    let co_b, ok_co = core::read_u8(c);
    let rr_u, ok_rr = core::read_u32(c);
    let rng_u, ok_rng = read_cursor_u64_be(c);
    let t_conn, ok_tc = read_cursor_u64_be(c);
    let t_read, ok_tr = read_cursor_u64_be(c);
    let t_write, ok_tw = read_cursor_u64_be(c);
    let t_idle, ok_ti = read_cursor_u64_be(c);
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

    let hc_en, ok_he = core::read_u8(c);
    let hc_mode_b, ok_hm = core::read_u8(c);
    guard ok_he && ok_hm && hc_mode_b <= 1 && read_str_u8_into(c, p.health_check.path) else {
        return 0, false;
    }
    let hc_iv, ok_hi = read_cursor_u64_be(c);
    let hc_to, ok_ht = read_cursor_u64_be(c);
    let hc_hs, ok_hh = core::read_u32(c);
    let hc_uh, ok_hu = core::read_u32(c);
    let hc_st, ok_hx = core::read_u16(c);
    let t_cnt, ok_tn = core::read_u16(c);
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

// Decodes one `SnapshotPool` entry and its targets from `c` into `out.pools`.
// Advances `c` past the encoded pool or returns `false` on malformed fields.
//
// Example:
//   decode_snapshot_pool(c, snap) -> true (snap.pools.len incremented)
fn decode_snapshot_pool(c: core::ByteCursor&, out: state::RuntimeSnapshot&) -> bool {
    guard out.pools.len < config::MAX_POOLS else { return false; }
    out.pools.push(state::SnapshotPool { .. });
    let last = out.pools.len - 1;
    guard last >= 0 && last < out.pools.len else { return false; }
    let p .= out.pools[last];

    guard read_str_u8_into(c, p.name) else { return false; }
    let pol_b, ok_pol = core::read_u8(c);
    let hk_b, ok_hk = core::read_u8(c);
    guard ok_pol && ok_hk else { return false; }
    let pol, ok_p2 = wire_to_enum<proxy::LbPolicy>(pol_b);
    let hk, ok_hk2 = wire_to_enum<config::HashKeyKind>(hk_b);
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

// Decodes one `RouteConfig` entry and resolved pool index from `c`.
// Advances `c` past the route record or returns `false` on error.
//
// Example:
//   decode_snapshot_route(c, snap) -> true (snap.routes.len incremented)
fn decode_snapshot_route(c: core::ByteCursor&, out: state::RuntimeSnapshot&) -> bool {
    guard out.routes.len < config::MAX_ROUTES else { return false; }
    out.routes.push(config::RouteConfig { .. });
    let last = out.routes.len - 1;
    guard last >= 0 && last < out.routes.len else { return false; }
    let rt .= out.routes[last];

    guard read_str_u8_into(c, rt.name) &&
        read_str_u16_into(c, rt.host) &&
        read_str_u16_into(c, rt.path_prefix) &&
        read_str_u16_into(c, rt.strip_prefix) &&
        read_str_u8_into(c, rt.pool) else {
        return false;
    }
    let ph, ok_ph = core::read_u8(c);
    let ws, ok_ws = core::read_u8(c);
    let db, ok_db = core::read_u8(c);
    let mb_u, ok_mb = read_cursor_u64_be(c);
    let rl_en, ok_re = core::read_u8(c);
    let rl_rps, ok_rr = read_cursor_u64_be(c);
    let rl_bst, ok_rb = read_cursor_u64_be(c);
    let ret, ok_rt = core::read_u8(c);
    let pid_u, ok_pi = core::read_u32(c);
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

// Decodes SNI certificate PEM blobs from `c` and builds `out.sni`.
// Advances `c` past the SNI table or returns `false` on error.
//
// Example:
//   c.buf = [0x00, 0x00] -> returns true, out.sni_certs = [], c.buf = []
fn decode_snapshot_sni_certs(c: core::ByteCursor&, out: state::RuntimeSnapshot&) -> bool {
    let sni_cnt, ok_cnt = core::read_u16(c);
    guard ok_cnt && sni_cnt <= state::MAX_SNI_CERT_ENTRIES else { return false; }
    for _ in (sni_cnt as i64) {
        var meta = state::SniCertMeta { .. };
        guard read_str_u16_into(c, meta.domain) else { return false; }
        let l_idx_u, ok_li = core::read_u32(c);
        let is_def_b, ok_df = core::read_u8(c);
        let acme_b, ok_ac = core::read_u8(c);
        let exp_u, ok_ex = read_cursor_u64_be(c);
        guard ok_li && ok_df && ok_ac && ok_ex else { return false; }
        let cert_pem, ok_cp = core::read_u24_prefixed(c);
        let key_pem, ok_kp = core::read_u24_prefixed(c);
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

// Decodes the snapshot magic, format version, config version, and `RuntimeConfig` from `c`.
// Advances `c` past the runtime section or returns `false` on magic/version mismatch.
//
// Example:
//   decode_snapshot_header_and_runtime(c, snap) -> true (snap.runtime populated)
fn decode_snapshot_header_and_runtime(c: core::ByteCursor&, out: state::RuntimeSnapshot&) -> bool {
    let magic, ok_m = core::read_u32(c);
    let fmt_ver, ok_fv = core::read_u16(c);
    let cfg_ver, ok_cv = read_cursor_u64_be(c);
    let drain_b, ok_dr = core::read_u8(c);
    guard ok_m && ok_fv && ok_cv && ok_dr &&
        magic == state::SNAPSHOT_MAGIC && fmt_ver == state::SNAPSHOT_FORMAT_VERSION else {
        return false;
    }
    out.config_version = cfg_ver;
    out.is_draining = drain_b != 0;

    let workers_u, ok_w = core::read_u32(c);
    let mcw_u, ok_mcw = core::read_u32(c);
    let dts_u, ok_dts = core::read_u32(c);
    let mhb_u, ok_mhb = read_cursor_u64_be(c);
    let xff_b, ok_xff = core::read_u8(c);
    guard ok_w && ok_mcw && ok_dts && ok_mhb && ok_xff else { return false; }
    out.runtime.workers = workers_u as! i32;
    out.runtime.max_conns_per_worker = mcw_u as! i32;
    out.runtime.drain_timeout_sec = dts_u as! i32;
    out.runtime.max_header_bytes = mhb_u as! i64;
    out.runtime.trust_xff = xff_b != 0;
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
    for _ in (l_cnt as i64) {
        guard decode_listener_cfg(c, out) else { return false; }
    }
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
    for _ in (p_cnt as i64) {
        guard decode_snapshot_pool(c, out) else { return false; }
    }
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
    for _ in (r_cnt as i64) {
        guard decode_snapshot_route(c, out) else { return false; }
    }
    return true;
}
