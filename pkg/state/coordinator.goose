// SPDX-License-Identifier: Apache-2.0

// Coordinator initialization, control mutations, telemetry aggregation, health probing, and ACME events.
namespace state;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import pkg.config.config;
import .snapshot;
import .metrics;

// Extracts `validity_not_after` Unix seconds from the leaf `CERTIFICATE` block in `cert_pem`.
//
// Example:
//   cert_pem = "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n"
//   returns: 2082758399, true
fn parse_leaf_cert_expiry_unix(cert_pem: const u8[:]) -> i64, bool {
    var idx:   i64        = 0;
    var label: u8[..64]   = [];
    var der:   u8[..4096] = [];
    while idx < cert_pem.len {
        let rel = core::find(cert_pem[idx..], "-----BEGIN ");
        if rel < 0 { break; }
        guard tls::pem_next_block(cert_pem, idx, label, der) else { return 0, false; }
        if label[..] == "CERTIFICATE" {
            var parsed = tls::ParsedCert { .. };
            guard tls::parse_x509_certificate(der[..], parsed) &&
                parsed.validity_not_after > 0 else {
                return 0, false;
            }
            return parsed.validity_not_after, true;
        }
    }
    return 0, false;
}

fn find_sni_meta_index(
    certs:        const SniCertMeta[:],
    domain:       const u8[:],
    listener_idx: i32,
    is_default:   bool,
) -> i64 {
    for &m, i in certs {
        if is_default {
            if m.is_default && m.listener_idx == listener_idx {
                return i;
            }
        } else if !m.is_default && m.domain[..].eq_ascii_fold(domain) {
            return i;
        }
    }
    return -1;
}

inline fn zeroize_arena_span(arena: u8[>..]&, off: i64, len: i64) {
    guard off >= 0 && len > 0 else { return; }
    let end = core::add_sat_i64(off, len);
    if end <= arena.len {
        core::secure_zeroize_slice(arena[off..end]);
    }
}

enum SniCertKind {
    DefaultListener,
    StaticNamed,
    AcmeManaged,
}

fn upsert_sni_cert_storage(
    st:           CoordinatorState&,
    domain:       const u8[:],
    cert_pem:     const u8[:],
    key_pem:      const u8[:],
    listener_idx: i32,
    kind:         SniCertKind,
) -> bool {
    guard cert_pem.len > 0 && cert_pem.len <= server::MAX_SNI_CERT_PEM_LEN &&
        key_pem.len > 0 && key_pem.len <= server::MAX_SNI_KEY_PEM_LEN else {
        return false;
    }

    let is_default = kind == SniCertKind.DefaultListener;
    let from_acme = kind == SniCertKind.AcmeManaged;
    let norm_domain = if is_default { "" } else { tls::x509_strip_trailing_dot(domain) };
    if !is_default {
        guard norm_domain.len > 0 && norm_domain.len <= 255 else { return false; }
    }
    let expiry, ok_leaf = parse_leaf_cert_expiry_unix(cert_pem);
    guard ok_leaf else { return false; }

    let existing = find_sni_meta_index(st.sni_certs[..], norm_domain, listener_idx, is_default);
    if existing < 0 {
        guard st.sni_certs.len < MAX_SNI_CERT_ENTRIES else { return false; }
    }

    var meta = SniCertMeta {
        not_after_unix: expiry,
        listener_idx:   listener_idx,
        is_default:     is_default,
        from_acme:      from_acme,
        ..
    };
    guard meta.domain.try_set(norm_domain) else { return false; }

    if !is_default {
        guard server::add_sni_registry_entry(st.sni, norm_domain, cert_pem, key_pem) else {
            return false;
        }
    }

    let cert_off = st.sni_cert_arena.len;
    st.sni_cert_arena.append(cert_pem);
    let key_off = st.sni_key_arena.len;
    st.sni_key_arena.append(key_pem);

    if existing >= 0 {
        let slot .= st.sni_certs[existing];
        zeroize_arena_span(st.sni_key_arena, slot.key_off, slot.key_len);
        slot.cert_off = cert_off;
        slot.cert_len = cert_pem.len;
        slot.key_off = key_off;
        slot.key_len = key_pem.len;
        slot.not_after_unix = expiry;
        slot.from_acme = from_acme;
        return true;
    }

    meta.cert_off = cert_off;
    meta.cert_len = cert_pem.len;
    meta.key_off = key_off;
    meta.key_len = key_pem.len;
    st.sni_certs.push(meta);
    return true;
}

fn load_pem_pair_from_disk(
    st:           CoordinatorState&,
    domain:       const u8[:],
    cert_path:    const u8[:],
    key_path:     const u8[:],
    listener_idx: i32,
    is_default:   bool,
) -> bool {
    if is_default && cert_path.len == 0 && key_path.len == 0 {
        return true;
    }
    guard cert_path.len > 0 && key_path.len > 0 else { return false; }
    guard file_exists(cert_path) && file_exists(key_path) else { return false; }

    var cert_raw: u8[>..] = [];
    var key_raw:  u8[>..] = [];
    defer {
        core::secure_zeroize_slice(key_raw[..]);
        key_raw.clear();
        cert_raw.clear();
    };
    guard read_file(cert_path, cert_raw) && read_file(key_path, key_raw) else { return false; }
    let kind = if is_default { SniCertKind.DefaultListener } else { SniCertKind.StaticNamed };
    return upsert_sni_cert_storage(st, domain, cert_raw[..], key_raw[..], listener_idx, kind);
}

fn init_single_pool(p_cfg: const config::PoolConfig&, out: CoordinatorState&) -> bool {
    guard out.pools.len < config::MAX_POOLS else { return false; }
    out.pools.push(CoordinatorPool { .. });
    let pool .= out.pools[out.pools.len - 1];

    guard pool.name.try_set(p_cfg.name[..]) else { return false; }
    pool.cluster = proxy::new_upstream_cluster(p_cfg.policy, p_cfg.max_fails);
    pool.hash_key = p_cfg.hash_key;
    pool.max_conns_per_target = p_cfg.max_conns_per_target;
    pool.timeouts = p_cfg.timeouts;
    pool.health_check = p_cfg.health_check;
    pool.discovery = p_cfg.discovery;
    pool.health_check_enabled = p_cfg.health_check.enabled;

    var hc_cfg = proxy::new_health_check_config(
        p_cfg.health_check.interval_ms,
        p_cfg.health_check.timeout_ms,
        p_cfg.health_check.healthy_threshold,
        p_cfg.health_check.unhealthy_threshold,
    );
    hc_cfg.expected_status = p_cfg.health_check.expected_status;
    guard hc_cfg.path.try_set(p_cfg.health_check.path[..]) else { return false; }
    pool.health_checker = proxy::new_cluster_health_checker(hc_cfg);

    for &t_cfg, t_idx in p_cfg.targets {
        guard proxy::add_upstream_target_tls(
            pool.cluster,
            t_cfg.host[..],
            t_cfg.port,
            t_cfg.weight,
            t_cfg.use_tls,
            t_cfg.sni_host[..],
        ) else {
            return false;
        }
        guard pool.target_ids.try_push(t_cfg.id) &&
            pool.target_stats.try_push(TargetStats { .. }) &&
            proxy::register_target_for_probing(pool.health_checker, t_idx as i32) else {
            return false;
        }
    }
    return true;
}

fn generate_edge_node_id(out_id: u8[..64]&) {
    out_id.clear();
    let wall = core::now();
    let mono = core::monotonic_now();
    let seed = ((wall.unix() as! u64) << 32) ^
        ((wall.nsec as! u64) << 16) ^
        core::as_nanos(mono);
    var rng = core::new_wyrand(seed);
    let rand_val = core::next_u64(rng) & 0x0000FFFFFFFFFFFF;
    let _ = out_id.try_append("edge-");
    core::format_u64_hex_fixed(rand_val, 12, out_id, false);
}

// Initializes `out` from validated configuration `cfg` at timestamp `now_sec`.
// Zeroizes and resets `out` on any pool, target, or certificate loading failure.
fn init_coordinator_state(
    cfg:     const config::EdgeConfig&,
    now_sec: i64,
    out:     CoordinatorState&,
) -> bool {
    zeroize_coordinator_state(out);
    var committed = false;
    defer if !committed { zeroize_coordinator_state(out); };

    out.config_version = 1;
    out.started_at_sec = now_sec;
    out.is_draining = false;
    out.control = cfg.control;
    out.acme = cfg.acme;
    out.runtime = cfg.runtime;
    if cfg.runtime.maintenance_html_file.len > 0 && file_exists(cfg.runtime.maintenance_html_file[..]) {
        var maint_raw: u8[>..] = [];
        if read_file(cfg.runtime.maintenance_html_file[..], maint_raw) &&
            maint_raw.len > 0 &&
            maint_raw.len <= out.maintenance_html.cap {
            let _ = out.maintenance_html.try_set(maint_raw[..]);
        }
    }
    if cfg.runtime.node_id.len > 0 {
        guard out.node_id.try_set(cfg.runtime.node_id[..]) else { return false; }
    } else {
        generate_edge_node_id(out.node_id);
    }

    for &l, l_idx in cfg.listeners {
        out.listeners.push(l);
        guard load_pem_pair_from_disk(
            out, "", l.tls.cert_file[..], l.tls.key_file[..], l_idx as i32, true,
        ) else {
            return false;
        }
        for &sc in l.sni_certs {
            guard load_pem_pair_from_disk(
                out, sc.domain[..], sc.cert_file[..], sc.key_file[..], l_idx as i32, false,
            ) else {
                return false;
            }
        }
    }
    for &p_cfg in cfg.pools {
        guard init_single_pool(p_cfg, out) else { return false; }
    }
    for &rt in cfg.routes {
        out.routes.push(rt);
    }

    committed = true;
    return true;
}

inline fn set_json_reply(
    out:    ControlReply&,
    req_id: u64,
    status: i32,
    msg:    const u8[:],
    is_ok:  bool,
) {
    out.req_id = req_id;
    out.status_code = status;
    let _ = out.content_type.try_set("application/json");
    out.body.clear();
    out.body.push('{');
    if is_ok {
        core::format_json_key(out.body, "ok");
        out.body.append("true");
    } else {
        core::format_json_key(out.body, "error");
        core::format_json_string(out.body, msg);
    }
    out.body.push('}');
}

fn handle_add_target(st: CoordinatorState&, cmd: const ControlCmd&, out_reply: ControlReply&) -> bool {
    let p_idx = find_pool_index(st, cmd.pool_name[..]);
    guard p_idx >= 0 else {
        set_json_reply(out_reply, cmd.req_id, 404, "pool not found", false);
        return false;
    }
    guard cmd.target_id.len > 0 && cmd.host.len > 0 && cmd.host.len <= 128 &&
        cmd.port > 0 && cmd.sni_host.len <= 128 &&
        cmd.weight >= MIN_TARGET_WEIGHT && cmd.weight <= MAX_TARGET_WEIGHT else {
        set_json_reply(out_reply, cmd.req_id, 400, "invalid target parameters", false);
        return false;
    }

    let pool .= st.pools[p_idx];
    guard find_target_index(pool, cmd.target_id[..]) < 0 else {
        set_json_reply(out_reply, cmd.req_id, 409, "target already exists", false);
        return false;
    }
    guard pool.cluster.targets.len < config::MAX_TARGETS_PER_POOL else {
        set_json_reply(out_reply, cmd.req_id, 409, "pool target capacity reached", false);
        return false;
    }

    let saved_tlen = pool.cluster.targets.len;
    guard proxy::add_upstream_target_tls(
        pool.cluster, cmd.host[..], cmd.port, cmd.weight as! u16, cmd.use_tls, cmd.sni_host[..],
    ) else {
        set_json_reply(out_reply, cmd.req_id, 400, "invalid target host or sni_host", false);
        return false;
    }
    let new_idx = saved_tlen as i32;
    guard pool.target_ids.try_push(cmd.target_id) &&
        pool.target_stats.try_push(TargetStats { .. }) &&
        proxy::register_target_for_probing(pool.health_checker, new_idx) else {
        let _ = proxy::remove_upstream_target(pool.cluster, new_idx);
        pool.target_ids.resize(saved_tlen);
        pool.target_stats.resize(saved_tlen);
        set_json_reply(out_reply, cmd.req_id, 500, "failed to register target", false);
        return false;
    }

    st.config_version = core::add_sat_u64(st.config_version, 1);
    set_json_reply(out_reply, cmd.req_id, 200, "", true);
    return true;
}

fn remove_target_metadata_at(pool: CoordinatorPool&, target_idx: i32) {
    let n = min(pool.target_ids.len, pool.target_stats.len);
    guard target_idx >= 0 && target_idx < n else { return; }
    var i = target_idx as i64;
    let last = core::sub_sat_i64(n, 1);
    while i < last {
        let next_i = core::add_sat_i64(i, 1);
        pool.target_ids[i] = pool.target_ids[next_i];
        pool.target_stats[i] = pool.target_stats[next_i];
        i = next_i;
    }
    pool.target_ids.resize(last);
    pool.target_stats.resize(last);

    var total_active: i64 = 0;
    for &ts in pool.target_stats {
        total_active = core::add_sat_i64(total_active, ts.active_conns);
    }
    pool.stats.active_conns = min(total_active, 0x7FFFFFFF) as! i32;
}

fn remove_pool_target_at(pool: CoordinatorPool&, target_idx: i32) -> bool {
    guard proxy::remove_upstream_target(pool.cluster, target_idx) else { return false; }
    let _ = proxy::unregister_target_for_probing(pool.health_checker, target_idx);
    remove_target_metadata_at(pool, target_idx);
    return true;
}

fn handle_delete_target(
    st:                CoordinatorState&,
    cmd:               const ControlCmd&,
    live_target_conns: i32,
    out_reply:         ControlReply&,
) -> bool {
    let p_idx = find_pool_index(st, cmd.pool_name[..]);
    guard p_idx >= 0 else {
        set_json_reply(out_reply, cmd.req_id, 404, "pool not found", false);
        return false;
    }
    let pool .= st.pools[p_idx];
    let t_idx = find_target_index(pool, cmd.target_id[..]);
    guard t_idx >= 0 else {
        set_json_reply(out_reply, cmd.req_id, 404, "target not found", false);
        return false;
    }
    guard cmd.force || live_target_conns <= 0 else {
        set_json_reply(out_reply, cmd.req_id, 409, "target has active connections", false);
        return false;
    }

    guard remove_pool_target_at(pool, t_idx) else {
        set_json_reply(out_reply, cmd.req_id, 500, "failed to remove target", false);
        return false;
    }

    st.config_version = core::add_sat_u64(st.config_version, 1);
    set_json_reply(out_reply, cmd.req_id, 200, "", true);
    return true;
}

fn handle_set_drain(st: CoordinatorState&, cmd: const ControlCmd&, out_reply: ControlReply&) -> bool {
    if cmd.pool_name.len == 0 && cmd.target_id.len == 0 {
        st.is_draining = cmd.draining;
        st.config_version = core::add_sat_u64(st.config_version, 1);
        set_json_reply(out_reply, cmd.req_id, 200, "", true);
        return true;
    }

    let p_idx = find_pool_index(st, cmd.pool_name[..]);
    guard p_idx >= 0 else {
        set_json_reply(out_reply, cmd.req_id, 404, "pool not found", false);
        return false;
    }
    let pool .= st.pools[p_idx];
    let t_idx = find_target_index(pool, cmd.target_id[..]);
    guard t_idx >= 0 else {
        set_json_reply(out_reply, cmd.req_id, 404, "target not found", false);
        return false;
    }
    guard proxy::set_target_draining(pool.cluster, t_idx, cmd.draining) else {
        set_json_reply(out_reply, cmd.req_id, 500, "failed to update drain state", false);
        return false;
    }

    st.config_version = core::add_sat_u64(st.config_version, 1);
    set_json_reply(out_reply, cmd.req_id, 200, "", true);
    return true;
}

fn handle_set_weight(st: CoordinatorState&, cmd: const ControlCmd&, out_reply: ControlReply&) -> bool {
    guard cmd.weight >= MIN_TARGET_WEIGHT && cmd.weight <= MAX_TARGET_WEIGHT else {
        set_json_reply(out_reply, cmd.req_id, 400, "weight must be between 1 and 1000", false);
        return false;
    }
    let p_idx = find_pool_index(st, cmd.pool_name[..]);
    guard p_idx >= 0 else {
        set_json_reply(out_reply, cmd.req_id, 404, "pool not found", false);
        return false;
    }
    let pool .= st.pools[p_idx];
    let t_idx = find_target_index(pool, cmd.target_id[..]);
    guard t_idx >= 0 else {
        set_json_reply(out_reply, cmd.req_id, 404, "target not found", false);
        return false;
    }
    guard proxy::set_target_weight(pool.cluster, t_idx, cmd.weight as! u16) else {
        set_json_reply(out_reply, cmd.req_id, 500, "failed to update target weight", false);
        return false;
    }

    st.config_version = core::add_sat_u64(st.config_version, 1);
    set_json_reply(out_reply, cmd.req_id, 200, "", true);
    return true;
}

fn preserve_acme_state_on_reload(old_st: const CoordinatorState&, staged: CoordinatorState&) -> bool {
    staged.acme_challenges = old_st.acme_challenges;
    for &meta in old_st.sni_certs {
        if !meta.from_acme || meta.is_default || meta.domain.len == 0 { continue; }
        if find_sni_meta_index(staged.sni_certs[..], meta.domain[..], -1, false) >= 0 {
            continue;
        }
        let c_end = core::add_sat_i64(meta.cert_off, meta.cert_len);
        let k_end = core::add_sat_i64(meta.key_off, meta.key_len);
        guard meta.cert_off >= 0 && meta.cert_len > 0 && c_end <= old_st.sni_cert_arena.len &&
            meta.key_off >= 0 && meta.key_len > 0 && k_end <= old_st.sni_key_arena.len else {
            return false;
        }
        guard upsert_sni_cert_storage(
            staged,
            meta.domain[..],
            old_st.sni_cert_arena[meta.cert_off..c_end],
            old_st.sni_key_arena[meta.key_off..k_end],
            -1,
            SniCertKind.AcmeManaged,
        ) else {
            return false;
        }
    }
    return true;
}

fn commit_staged_coordinator_state(st: CoordinatorState&, staged: const CoordinatorState&) -> bool {
    server::clear_sni_registry(st.sni);
    core::secure_zeroize_slice(st.sni_key_arena[..]);
    core::secure_zeroize_slice(st.control.bearer_token[..]);

    st.config_version = staged.config_version;
    st.started_at_sec = staged.started_at_sec;
    st.is_draining = staged.is_draining;
    if staged.runtime.node_id.len > 0 {
        st.node_id = staged.runtime.node_id;
    } else if st.node_id.len == 0 {
        st.node_id = staged.node_id;
    }
    st.config_path = staged.config_path;
    st.control = staged.control;
    st.acme = staged.acme;
    st.runtime = staged.runtime;
    st.maintenance_html = staged.maintenance_html;
    st.acme_challenges = staged.acme_challenges;

    st.listeners.clear();
    for &l in staged.listeners { st.listeners.push(l); }

    st.pools.clear();
    for &p in staged.pools { st.pools.push(p); }

    st.routes.clear();
    for &rt in staged.routes { st.routes.push(rt); }

    st.sni_certs.clear();
    for &sc in staged.sni_certs { st.sni_certs.push(sc); }

    st.sni_cert_arena.clear();
    st.sni_cert_arena.append(staged.sni_cert_arena[..]);
    st.sni_key_arena.clear();
    st.sni_key_arena.append(staged.sni_key_arena[..]);

    for &meta in st.sni_certs {
        if meta.is_default || meta.domain.len == 0 { continue; }
        let c_end = core::add_sat_i64(meta.cert_off, meta.cert_len);
        let k_end = core::add_sat_i64(meta.key_off, meta.key_len);
        guard server::add_sni_registry_entry(
            st.sni,
            meta.domain[..],
            st.sni_cert_arena[meta.cert_off..c_end],
            st.sni_key_arena[meta.key_off..k_end],
        ) else {
            return false;
        }
    }
    return true;
}

fn load_reload_target_config(
    st:      const CoordinatorState&,
    cmd:     const ControlCmd&,
    out_cfg: config::EdgeConfig&,
) -> bool {
    var ok = false;
    if cmd.config_json.len > 0 {
        ok = config::parse_config_json(cmd.config_json[..], out_cfg) &&
            config::apply_env_overrides(out_cfg);
    } else {
        let path = if cmd.config_path.len > 0 { cmd.config_path[..] } else { st.config_path[..] };
        guard path.len > 0 else { return false; }
        ok = config::load_config_file(path, out_cfg) && config::apply_env_overrides(out_cfg);
    }
    if !ok {
        config::reset_edge_config(out_cfg);
    }
    return ok;
}

fn is_reload_topology_compatible(
    st:      const CoordinatorState&,
    new_cfg: const config::EdgeConfig&,
) -> bool {
    guard st.listeners.len == new_cfg.listeners.len else { return false; }
    for &old_l, i in st.listeners {
        let new_l .= new_cfg.listeners[i];
        guard old_l.bind_port == new_l.bind_port &&
            old_l.protocol == new_l.protocol &&
            old_l.bind_host[..].eq_ascii_fold(new_l.bind_host[..]) else {
            return false;
        }
    }
    guard st.control.bind_port == new_cfg.control.bind_port &&
        st.control.bind_host[..].eq_ascii_fold(new_cfg.control.bind_host[..]) &&
        st.control.allow_insecure_http == new_cfg.control.allow_insecure_http &&
        core::ct_eq_bytes(st.control.bearer_token[..], new_cfg.control.bearer_token[..]) &&
        st.control.tls.cert_file[..] == new_cfg.control.tls.cert_file[..] &&
        st.control.tls.key_file[..] == new_cfg.control.tls.key_file[..] else {
        return false;
    }
    guard st.acme.enabled == new_cfg.acme.enabled &&
        st.acme.domains.len == new_cfg.acme.domains.len else {
        return false;
    }
    for &old_d, i in st.acme.domains {
        guard old_d[..].eq_ascii_fold(new_cfg.acme.domains[i][..]) else { return false; }
    }
    if st.acme.enabled {
        guard st.acme.directory_url[..] == new_cfg.acme.directory_url[..] &&
            st.acme.storage_dir[..] == new_cfg.acme.storage_dir[..] else {
            return false;
        }
    }
    return true;
}

fn handle_reload_config(st: CoordinatorState&, cmd: const ControlCmd&, out_reply: ControlReply&) -> bool {
    var new_cfg = config::EdgeConfig { .. };
    defer config::reset_edge_config(new_cfg);

    guard load_reload_target_config(st, cmd, new_cfg) && config::validate_config(new_cfg) else {
        set_json_reply(out_reply, cmd.req_id, 400, "invalid configuration", false);
        return false;
    }
    var staged = CoordinatorState { .. };
    defer zeroize_coordinator_state(staged);
    guard init_coordinator_state(new_cfg, st.started_at_sec, staged) &&
        preserve_acme_state_on_reload(st, staged) else {
        set_json_reply(out_reply, cmd.req_id, 400, "failed to stage reloaded state", false);
        return false;
    }
    guard is_reload_topology_compatible(st, new_cfg) else {
        set_json_reply(
            out_reply, cmd.req_id, 409,
            "reload requires restart: listener sockets, control, and acme are boot-pinned",
            false,
        );
        return false;
    }

    staged.config_version = core::add_sat_u64(st.config_version, 1);
    staged.is_draining = st.is_draining;
    staged.config_path = if cmd.config_path.len > 0 { cmd.config_path } else { st.config_path };

    guard commit_staged_coordinator_state(st, staged) else {
        set_json_reply(out_reply, cmd.req_id, 500, "failed to commit reloaded state", false);
        return false;
    }
    set_json_reply(out_reply, cmd.req_id, 200, "", true);
    return true;
}

// Applies a Control Plane command to `st` and formats `out_reply`.
// Returns true if `st.config_version` bumped and workers need an updated `RuntimeSnapshot`.
fn apply_control_cmd(
    st:                CoordinatorState&,
    cmd:               const ControlCmd&,
    live_target_conns: i32,
    now_sec:           i64,
    out_reply:         ControlReply&,
) -> bool {
    out_reply.req_id = cmd.req_id;
    out_reply.status_code = 200;
    let _ = out_reply.content_type.try_set("application/json");
    out_reply.body.clear();

    return match cmd.op {
        GetStatus => {
            render_status_json(st, now_sec, out_reply.body);
            false
        },
        GetMetrics => {
            let _ = out_reply.content_type.try_set("text/plain; version=0.0.4; charset=utf-8");
            render_prometheus_metrics(st, now_sec, out_reply.body);
            false
        },
        AddTarget => handle_add_target(st, cmd, out_reply),
        DeleteTarget => handle_delete_target(st, cmd, live_target_conns, out_reply),
        SetDrain => handle_set_drain(st, cmd, out_reply),
        SetWeight => handle_set_weight(st, cmd, out_reply),
        ReloadConfig => handle_reload_config(st, cmd, out_reply),
    };
}

inline fn add_target_telemetry_deltas(
    ts:    TargetStats&,
    batch: const TelemetryBatch&,
) {
    ts.requests_total = core::add_sat_u64(ts.requests_total, batch.requests_delta);
    ts.status_2xx_total = core::add_sat_u64(ts.status_2xx_total, batch.status_2xx_delta);
    ts.status_4xx_total = core::add_sat_u64(ts.status_4xx_total, batch.status_4xx_delta);
    ts.status_5xx_total = core::add_sat_u64(ts.status_5xx_total, batch.status_5xx_delta);
    ts.rate_limited_total = core::add_sat_u64(ts.rate_limited_total, batch.rate_limited_delta);
    if batch.last_rtt_us > 0 {
        ts.last_rtt_us = batch.last_rtt_us;
    }
}

inline fn recompute_pool_active_conns(pool: CoordinatorPool&) {
    var pool_sum: i64 = 0;
    for &ts in pool.target_stats {
        pool_sum = core::add_sat_i64(pool_sum, ts.active_conns);
    }
    pool.stats.active_conns = min(pool_sum, 0x7FFFFFFF) as! i32;
}

// Aggregates a worker `TelemetryBatch` into pool/target counters, active connection snapshots,
// and passive circuit-breaker failure state.
fn apply_telemetry_batch(
    st:      CoordinatorState&,
    batch:   const TelemetryBatch&,
    now_sec: i64,
) {
    guard batch.pool_idx >= 0 && batch.pool_idx < st.pools.len else { return; }
    let pool .= st.pools[batch.pool_idx];

    pool.stats.requests_total = core::add_sat_u64(pool.stats.requests_total, batch.requests_delta);
    pool.stats.status_2xx_total = core::add_sat_u64(pool.stats.status_2xx_total, batch.status_2xx_delta);
    pool.stats.status_4xx_total = core::add_sat_u64(pool.stats.status_4xx_total, batch.status_4xx_delta);
    pool.stats.status_5xx_total = core::add_sat_u64(pool.stats.status_5xx_total, batch.status_5xx_delta);
    pool.stats.rate_limited_total = core::add_sat_u64(pool.stats.rate_limited_total, batch.rate_limited_delta);
    pool.stats.last_update_sec = now_sec;

    let t_i = batch.target_idx as i64;
    guard t_i >= 0 && t_i < pool.cluster.targets.len && t_i < pool.target_stats.len else { return; }

    let ts .= pool.target_stats[t_i];
    let tgt .= pool.cluster.targets[t_i];
    add_target_telemetry_deltas(ts, batch);

    if batch.worker_id >= 0 && batch.worker_id < config::MAX_WORKERS {
        ts.worker_active_conns[batch.worker_id as i64] = max(batch.active_conns_snapshot, 0);
        var sum: i64 = 0;
        for w_idx in config::MAX_WORKERS {
            sum = core::add_sat_i64(sum, ts.worker_active_conns[w_idx]);
        }
        let clamped = min(sum, 0x7FFFFFFF) as! i32;
        ts.active_conns = clamped;
        tgt.active_conns = clamped;
        recompute_pool_active_conns(pool);
    }

    if batch.passive_failure {
        let prev_healthy = tgt.is_healthy;
        let prev_state = tgt.health_state;
        proxy::record_upstream_failure(pool.cluster, batch.target_idx);
        if tgt.is_healthy != prev_healthy || tgt.health_state != prev_state {
            st.config_version = core::add_sat_u64(st.config_version, 1);
        }
    } else if batch.status_2xx_delta > 0 && tgt.is_healthy && tgt.fails > 0 {
        tgt.fails = 0;
    }
}

fn step_single_tcp_probe(
    checker:    proxy::ClusterHealthChecker&,
    cluster:    proxy::UpstreamCluster&,
    slot_idx:   i64,
    target_idx: i32,
    timeout_ms: u64,
    now_ms:     u64,
) {
    checker.total_checks_dispatched = core::add_sat_u64(checker.total_checks_dispatched, 1);
    checker.slots[slot_idx].health.last_probe_time_ms = now_ms;
    let eff_timeout = min(max(timeout_ms, 1), 0xFFFFFFFF) as u32;
    let t_host = cluster.targets[target_idx].host[..];
    let t_port = cluster.targets[target_idx].port;
    let start_ns = core::as_nanos(core::monotonic_now());
    let fd = net::tcp_connect(t_host, t_port, eff_timeout);
    if fd > 0 {
        net::tcp_close(fd);
        let end_ns = core::as_nanos(core::monotonic_now());
        let elapsed_us = core::sub_sat_u64(end_ns, start_ns) >> 10;
        let rtt_us = min(max(elapsed_us, 1), 0xFFFFFFFF) as u32;
        let _ = proxy::on_probe_success(checker, cluster, target_idx, rtt_us);
    } else {
        let _ = proxy::on_probe_failure(checker, cluster, target_idx);
    }
}

fn step_due_tcp_health_probes(pool: CoordinatorPool&, now_ms: u64) -> i32 {
    var executed: i32 = 0;
    for i in pool.health_checker.slots.len {
        guard pool.health_checker.slots[i].in_use else { continue; }
        let t_idx = pool.health_checker.slots[i].target_idx;
        guard t_idx >= 0 && t_idx < pool.cluster.targets.len else { continue; }
        let last_ms = pool.health_checker.slots[i].health.last_probe_time_ms;
        let total = pool.health_checker.slots[i].health.total_probes;
        let elapsed = core::sub_sat_u64(now_ms, last_ms);
        guard total == 0 || elapsed >= pool.health_checker.config.interval_ms else { continue; }
        step_single_tcp_probe(
            pool.health_checker, pool.cluster, i, t_idx,
            pool.health_checker.config.timeout_ms, now_ms,
        );
        executed = (core::add_sat_u64(executed as u64, 1)) as i32;
    }
    return executed;
}

fn step_single_pool_health(pool: CoordinatorPool&, now_ms: u64) -> bool {
    guard pool.health_check_enabled else { return false; }
    var prev_states: proxy::UpstreamHealthState[16] = [proxy::UpstreamHealthState.Up; 16];
    let t_cnt = min(pool.cluster.targets.len, 16);
    for j in t_cnt {
        prev_states[j] = pool.cluster.targets[j].health_state;
    }
    let probed = if pool.health_check.mode == config::HealthCheckMode.Tcp {
        step_due_tcp_health_probes(pool, now_ms)
    } else {
        proxy::step_due_health_probes(pool.health_checker, pool.cluster, now_ms)
    };
    guard probed > 0 else { return false; }

    for &slot in pool.health_checker.slots {
        if slot.in_use && slot.target_idx >= 0 &&
           slot.target_idx < pool.target_stats.len &&
           slot.health.last_rtt_us > 0 {
            pool.target_stats[slot.target_idx].last_rtt_us = slot.health.last_rtt_us;
        }
    }
    for j in t_cnt {
        if pool.cluster.targets[j].health_state != prev_states[j] {
            return true;
        }
    }
    return false;
}

// Steps due active HTTP/HTTPS health probes across all enabled pools at `now_ms`.
// Returns true if any target health state changed (and bumps `st.config_version`).
fn step_coordinator_health(st: CoordinatorState&, now_ms: u64) -> bool {
    var any_changed = false;
    for &pool in st.pools {
        if step_single_pool_health(pool, now_ms) {
            any_changed = true;
        }
    }
    if any_changed {
        st.config_version = core::add_sat_u64(st.config_version, 1);
    }
    return any_changed;
}

fn handle_publish_http01(st: CoordinatorState&, ev: const AcmeCoordinatorEvent&) -> bool {
    guard ev.token.len > 0 && ev.key_auth.len > 0 else { return false; }
    for &ch in st.acme_challenges {
        if core::ct_eq_bytes(ch.token[..], ev.token[..]) {
            guard ch.key_auth.try_set(ev.key_auth[..]) else { return false; }
            st.config_version = core::add_sat_u64(st.config_version, 1);
            return true;
        }
    }
    var new_ch = auth::AcmeChallenge { .. };
    guard new_ch.token.try_set(ev.token[..]) &&
        new_ch.key_auth.try_set(ev.key_auth[..]) &&
        st.acme_challenges.try_push(new_ch) else {
        return false;
    }
    st.config_version = core::add_sat_u64(st.config_version, 1);
    return true;
}

fn handle_clear_http01(st: CoordinatorState&, ev: const AcmeCoordinatorEvent&) -> bool {
    guard ev.token.len > 0 else { return false; }
    var found_idx: i64 = -1;
    for &ch, i in st.acme_challenges {
        if core::ct_eq_bytes(ch.token[..], ev.token[..]) {
            found_idx = i;
            break;
        }
    }
    guard found_idx >= 0 else { return false; }

    var i = found_idx;
    let last = core::sub_sat_i64(st.acme_challenges.len, 1);
    while i < last {
        let next_i = core::add_sat_i64(i, 1);
        st.acme_challenges[i] = st.acme_challenges[next_i];
        i = next_i;
    }
    st.acme_challenges.resize(last);
    st.config_version = core::add_sat_u64(st.config_version, 1);
    return true;
}

// Applies an ACME HTTP-01 challenge publish/clear or SNI certificate install event onto `st`.
// Returns true if `st.config_version` bumped and workers need a fresh snapshot.
fn apply_acme_event(st: CoordinatorState&, ev: const AcmeCoordinatorEvent&) -> bool {
    return match ev.kind {
        PublishHttp01 => handle_publish_http01(st, ev),
        ClearHttp01 => handle_clear_http01(st, ev),
        InstallSniCert => {
            guard upsert_sni_cert_storage(
                st, ev.domain[..], ev.cert_pem[..], ev.key_pem[..], -1, SniCertKind.AcmeManaged,
            ) else {
                return false;
            }
            st.config_version = core::add_sat_u64(st.config_version, 1);
            true
        },
    };
}

fn format_dns_target_id(ip: const u8[:]) -> u8[..64], bool {
    var tid: u8[..64] = [];
    guard ip.len > 0 else { return tid, false; }
    guard tid.try_set("dns:") && tid.try_append(ip) else {
        tid.clear();
        return tid, false;
    }
    return tid, true;
}

fn contains_ascii_ip(ips: const u8[..64][..16]&, cand: const u8[:]) -> bool {
    for &existing in ips {
        if existing[..].eq_ascii_fold(cand) { return true; }
    }
    return false;
}

fn collect_unique_dns_targets(
    raw_ips: const u8[..64][..16]&,
    out_ips: u8[..64][..16]&,
    out_ids: u8[..64][..16]&,
) {
    out_ips.clear();
    out_ids.clear();
    for &ip in raw_ips {
        let s = ip[..];
        guard s.len > 0 && !contains_ascii_ip(out_ips, s) else { continue; }
        let tid, ok_id = format_dns_target_id(s);
        guard ok_id else { continue; }
        if !out_ips.try_push(ip) { break; }
        if !out_ids.try_push(tid) {
            out_ips.resize(core::sub_sat_i64(out_ips.len, 1));
            break;
        }
    }
}

fn match_existing_dns_target(
    pool:       const CoordinatorPool&,
    t_idx:      i64,
    unique_ips: const u8[..64][..16]&,
    unique_ids: const u8[..64][..16]&,
    upd:        const DnsDiscoveryUpdate&,
    eff_weight: u16,
    matched:    bool[16]&,
) -> bool {
    let tgt .= pool.cluster.targets[t_idx];
    let tid = pool.target_ids[t_idx][..];
    guard tgt.port == upd.port &&
        tgt.weight == eff_weight &&
        tgt.use_tls == upd.use_tls &&
        tgt.sni_host[..] == upd.sni_host[..] else {
        return false;
    }
    for k in unique_ids.len {
        if !matched[k] && tid == unique_ids[k][..] && tgt.host[..] == unique_ips[k][..] {
            matched[k] = true;
            return true;
        }
    }
    return false;
}

fn prune_stale_dns_targets(
    pool:       CoordinatorPool&,
    unique_ips: const u8[..64][..16]&,
    unique_ids: const u8[..64][..16]&,
    upd:        const DnsDiscoveryUpdate&,
    eff_weight: u16,
    matched:    bool[16]&,
) -> bool {
    var removed = false;
    var i = min(pool.cluster.targets.len, pool.target_ids.len);
    while i > 0 {
        i = core::sub_sat_i64(i, 1);
        if !core::starts_with(pool.target_ids[i][..], "dns:") { continue; }
        if match_existing_dns_target(pool, i, unique_ips, unique_ids, upd, eff_weight, matched) {
            continue;
        }
        if remove_pool_target_at(pool, i as! i32) {
            removed = true;
        }
    }
    return removed;
}

fn append_new_dns_targets(
    pool:       CoordinatorPool&,
    unique_ips: const u8[..64][..16]&,
    unique_ids: const u8[..64][..16]&,
    upd:        const DnsDiscoveryUpdate&,
    eff_weight: u16,
    matched:    const bool[16]&,
) -> bool {
    var added = false;
    for k in unique_ips.len {
        if matched[k] { continue; }
        guard pool.cluster.targets.len < config::MAX_TARGETS_PER_POOL else { break; }
        if find_target_index(pool, unique_ids[k][..]) >= 0 { continue; }
        let saved_len = pool.cluster.targets.len;
        guard proxy::add_upstream_target_tls(
            pool.cluster, unique_ips[k][..], upd.port, eff_weight, upd.use_tls, upd.sni_host[..],
        ) else {
            continue;
        }
        let new_idx = saved_len as i32;
        guard pool.target_ids.try_push(unique_ids[k]) &&
            pool.target_stats.try_push(TargetStats { .. }) &&
            proxy::register_target_for_probing(pool.health_checker, new_idx) else {
            let _ = proxy::remove_upstream_target(pool.cluster, new_idx);
            pool.target_ids.resize(saved_len);
            pool.target_stats.resize(saved_len);
            continue;
        }
        added = true;
    }
    return added;
}

// Synchronizes `"dns:<ip>"` targets on the pool named `upd.pool_name`.
// Preserves static targets and matching DNS targets (keeping active health state and stats),
// ignores empty `upd.ips` when targets already exist, and bumps `config_version` iff changed.
fn sync_discovered_pool_targets(
    st:  CoordinatorState&,
    upd: const DnsDiscoveryUpdate&,
) -> bool {
    guard upd.pool_name.len > 0 && upd.port > 0 && upd.sni_host.len <= 128 else {
        return false;
    }
    let p_idx = find_pool_index(st, upd.pool_name[..]);
    guard p_idx >= 0 && p_idx < st.pools.len else { return false; }

    var unique_ips: u8[..64][..16] = [];
    var unique_ids: u8[..64][..16] = [];
    collect_unique_dns_targets(upd.ips, unique_ips, unique_ids);

    let pool .= st.pools[p_idx];
    // Fail-safe: keep existing targets on transient empty DNS results.
    guard unique_ips.len > 0 || pool.cluster.targets.len == 0 else { return false; }
    if unique_ips.len == 0 {
        return false;
    }

    let eff_weight = max(upd.weight, 1);
    var matched: bool[16] = [false; 16];
    let removed = prune_stale_dns_targets(
        pool, unique_ips, unique_ids, upd, eff_weight, matched,
    );
    let added = append_new_dns_targets(
        pool, unique_ips, unique_ids, upd, eff_weight, matched,
    );
    guard removed || added else { return false; }
    st.config_version = core::add_sat_u64(st.config_version, 1);
    return true;
}
