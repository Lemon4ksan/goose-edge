// SPDX-License-Identifier: Apache-2.0

// Public coordinator initialization, control mutations, telemetry, health stepping, and ACME events.
namespace state;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import config.config;
import .types;
import .snapshot;
import .metrics;
import .coordinator_internal;

namespace auth = wing_auth;
namespace core = wing_core;
namespace proxy = wing_proxy;
namespace server = wing_server;
namespace tls = wing_tls;

// Inserts or replaces a listener-default, static SNI, or ACME SNI certificate in `st`.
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
    var dom_buf: u8[256] = [0; 256];
    var dom_len: i64     = 0;
    if !is_default {
        let stripped = tls::x509_strip_trailing_dot(domain);
        guard stripped.len > 0 && stripped.len <= 255 else { return false; }
        dom_buf[..stripped.len].copy_from(stripped);
        dom_len = stripped.len;
    }
    let norm_domain = dom_buf[..dom_len];
    let expiry, ok_leaf = state_internal::parse_leaf_cert_expiry_unix(cert_pem);
    guard ok_leaf else { return false; }

    let existing = state_internal::find_sni_meta_index(
        st.sni_certs[..], norm_domain, listener_idx, is_default,
    );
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

    if existing >= 0 && existing < st.sni_certs.len {
        let slot .= st.sni_certs[existing];
        state_internal::zeroize_arena_span(st.sni_key_arena, slot.key_off, slot.key_len);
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

fn load_config_listeners_and_certs(cfg: const config::EdgeConfig&, out: CoordinatorState&) -> bool {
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
    for &ex in cfg.extra_sni_certs {
        guard load_pem_pair_from_disk(
            out, ex.domain[..], ex.cert_file[..], ex.key_file[..], ex.listener_idx, false,
        ) else {
            return false;
        }
    }
    for &pt in cfg.sni_passthrough {
        out.sni_passthrough.push(pt);
    }
    return true;
}

inline fn bump_topology_version(st: CoordinatorState&) {
    st.config_version = goose_core::add_sat_u64(st.config_version, 1);
    st.topology_version = goose_core::add_sat_u64(st.topology_version, 1);
}

inline fn bump_health_version(st: CoordinatorState&) {
    st.config_version = goose_core::add_sat_u64(st.config_version, 1);
    st.health_version = goose_core::add_sat_u64(st.health_version, 1);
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
    out.topology_version = 1;
    out.health_version = 1;
    out.started_at_sec = now_sec;
    out.is_draining = false;
    out.control = cfg.control;
    out.acme = cfg.acme;
    for &ed in cfg.extra_acme_domains {
        out.extra_acme_domains.push(ed);
    }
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
        state_internal::generate_edge_node_id(out.node_id);
    }

    guard load_config_listeners_and_certs(cfg, out) else { return false; }
    for &p_cfg in cfg.pools {
        guard state_internal::init_single_pool(p_cfg, out) else { return false; }
    }
    for &rt in cfg.routes {
        out.routes.push(rt);
    }

    committed = true;
    return true;
}

checkfree fn handle_add_target(st: CoordinatorState&, cmd: const ControlCmd&, out_reply: ControlReply&) -> bool {
    let p_i = find_pool_index(st, cmd.pool_name[..]) as i64;
    guard p_i >= 0 && p_i < st.pools.len else {
        state_internal::set_json_reply(out_reply, cmd.req_id, 404, "pool not found", false);
        return false;
    }
    guard cmd.target_id.len > 0 && cmd.host.len > 0 && cmd.host.len <= 128 &&
        cmd.port > 0 && cmd.sni_host.len <= 128 &&
        cmd.weight >= MIN_TARGET_WEIGHT && cmd.weight <= MAX_TARGET_WEIGHT else {
        state_internal::set_json_reply(out_reply, cmd.req_id, 400, "invalid target parameters", false);
        return false;
    }

    let pool .= st.pools[p_i];
    guard find_target_index(pool, cmd.target_id[..]) < 0 else {
        state_internal::set_json_reply(out_reply, cmd.req_id, 409, "target already exists", false);
        return false;
    }
    guard pool.cluster.targets.len < config::MAX_TARGETS_PER_POOL else {
        state_internal::set_json_reply(out_reply, cmd.req_id, 409, "pool target capacity reached", false);
        return false;
    }

    let saved_tlen = pool.cluster.targets.len;
    guard proxy::add_upstream_target_tls(
        pool.cluster, cmd.host[..], cmd.port, cmd.weight as! u16, cmd.use_tls, cmd.sni_host[..],
    ) else {
        state_internal::set_json_reply(
            out_reply, cmd.req_id, 400, "invalid target host or sni_host", false,
        );
        return false;
    }
    let new_idx = saved_tlen as i32;
    guard pool.target_ids.try_push(cmd.target_id) &&
        pool.target_stats.try_push(TargetStats { .. }) &&
        proxy::register_target_for_probing(pool.health_checker, new_idx) else {
        let _ = proxy::remove_upstream_target(pool.cluster, new_idx);
        pool.target_ids.resize(saved_tlen);
        pool.target_stats.resize(saved_tlen);
        state_internal::set_json_reply(out_reply, cmd.req_id, 500, "failed to register target", false);
        return false;
    }

    bump_topology_version(st);
    state_internal::set_json_reply(out_reply, cmd.req_id, 200, "", true);
    return true;
}

fn handle_delete_target(
    st:                CoordinatorState&,
    cmd:               const ControlCmd&,
    live_target_conns: i32,
    out_reply:         ControlReply&,
) -> bool {
    let p_i = find_pool_index(st, cmd.pool_name[..]) as i64;
    guard p_i >= 0 && p_i < st.pools.len else {
        state_internal::set_json_reply(out_reply, cmd.req_id, 404, "pool not found", false);
        return false;
    }
    let pool .= st.pools[p_i];
    let t_idx = find_target_index(pool, cmd.target_id[..]);
    guard t_idx >= 0 else {
        state_internal::set_json_reply(out_reply, cmd.req_id, 404, "target not found", false);
        return false;
    }
    guard cmd.force || live_target_conns <= 0 else {
        state_internal::set_json_reply(
            out_reply, cmd.req_id, 409, "target has active connections", false,
        );
        return false;
    }

    guard state_internal::remove_pool_target_at(pool, t_idx) else {
        state_internal::set_json_reply(out_reply, cmd.req_id, 500, "failed to remove target", false);
        return false;
    }

    bump_topology_version(st);
    state_internal::set_json_reply(out_reply, cmd.req_id, 200, "", true);
    return true;
}

checkfree fn handle_set_drain(st: CoordinatorState&, cmd: const ControlCmd&, out_reply: ControlReply&) -> bool {
    if cmd.pool_name.len == 0 && cmd.target_id.len == 0 {
        st.is_draining = cmd.draining;
        bump_health_version(st);
        state_internal::set_json_reply(out_reply, cmd.req_id, 200, "", true);
        return true;
    }

    let p_i = find_pool_index(st, cmd.pool_name[..]) as i64;
    guard p_i >= 0 && p_i < st.pools.len else {
        state_internal::set_json_reply(out_reply, cmd.req_id, 404, "pool not found", false);
        return false;
    }
    let pool .= st.pools[p_i];
    let t_idx = find_target_index(pool, cmd.target_id[..]);
    guard t_idx >= 0 else {
        state_internal::set_json_reply(out_reply, cmd.req_id, 404, "target not found", false);
        return false;
    }
    guard proxy::set_target_draining(pool.cluster, t_idx, cmd.draining) else {
        state_internal::set_json_reply(out_reply, cmd.req_id, 500, "failed to update drain state", false);
        return false;
    }

    bump_health_version(st);
    state_internal::set_json_reply(out_reply, cmd.req_id, 200, "", true);
    return true;
}

checkfree fn handle_set_weight(st: CoordinatorState&, cmd: const ControlCmd&, out_reply: ControlReply&) -> bool {
    guard cmd.weight >= MIN_TARGET_WEIGHT && cmd.weight <= MAX_TARGET_WEIGHT else {
        state_internal::set_json_reply(out_reply, cmd.req_id, 400, "weight must be between 1 and 1000", false);
        return false;
    }
    let p_i = find_pool_index(st, cmd.pool_name[..]) as i64;
    guard p_i >= 0 && p_i < st.pools.len else {
        state_internal::set_json_reply(out_reply, cmd.req_id, 404, "pool not found", false);
        return false;
    }
    let pool .= st.pools[p_i];
    let t_idx = find_target_index(pool, cmd.target_id[..]);
    guard t_idx >= 0 else {
        state_internal::set_json_reply(out_reply, cmd.req_id, 404, "target not found", false);
        return false;
    }
    guard proxy::set_target_weight(pool.cluster, t_idx, cmd.weight as! u16) else {
        state_internal::set_json_reply(out_reply, cmd.req_id, 500, "failed to update target weight", false);
        return false;
    }

    bump_health_version(st);
    state_internal::set_json_reply(out_reply, cmd.req_id, 200, "", true);
    return true;
}

abortfree fn preserve_acme_alpn_certs_on_reload(
    old_st: const CoordinatorState&,
    staged: CoordinatorState&,
) -> bool {
    for &am in old_st.acme_alpn_certs {
        let creds, ok_a = extract_alpn_arena_creds(
            old_st.sni_cert_arena[..], old_st.sni_key_arena[..], am,
        );
        guard ok_a else { return false; }
        let meta = AcmeAlpnCertMeta {
            domain:   am.domain,
            cert_off: staged.sni_cert_arena.len,
            cert_len: creds.cert_pem.len,
            key_off:  staged.sni_key_arena.len,
            key_len:  creds.key_pem.len,
        };
        staged.sni_cert_arena.append(creds.cert_pem);
        staged.sni_key_arena.append(creds.key_pem);
        staged.acme_alpn_certs.push(meta);
    }
    return true;
}

// Copies active HTTP-01/TLS-ALPN-01 challenges and ACME-issued certificates from `old_st` into `staged`.
fn preserve_acme_state_on_reload(old_st: const CoordinatorState&, staged: CoordinatorState&) -> bool {
    staged.acme_challenges = old_st.acme_challenges;
    guard preserve_acme_alpn_certs_on_reload(old_st, staged) else { return false; }
    for &meta in old_st.sni_certs {
        if !meta.from_acme || meta.is_default || meta.domain.len == 0 { continue; }
        if state_internal::find_sni_meta_index(staged.sni_certs[..], meta.domain[..], -1, false) >= 0 {
            continue;
        }
        let creds, ok_c = extract_sni_arena_creds(
            old_st.sni_cert_arena[..], old_st.sni_key_arena[..], meta,
        );
        guard ok_c && upsert_sni_cert_storage(
            staged, meta.domain[..], creds.cert_pem, creds.key_pem, -1, SniCertKind.AcmeManaged,
        ) else {
            return false;
        }
    }
    return true;
}

// Parses reload configuration from `cmd.config_json` or disk path and applies env overrides.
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

// Verifies that hot-reloading `new_cfg` preserves boot-pinned listener sockets, control API, and ACME settings.
abortfree fn is_reload_topology_compatible(
    st:      const CoordinatorState&,
    new_cfg: const config::EdgeConfig&,
) -> bool {
    guard st.listeners.len == new_cfg.listeners.len else { return false; }
    for &old_l, i in st.listeners {
        guard i < new_cfg.listeners.len else { return false; }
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
        guard i < new_cfg.acme.domains.len else { return false; }
        let new_d .= new_cfg.acme.domains[i];
        guard old_d[..].eq_ascii_fold(new_d[..]) else { return false; }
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
        state_internal::set_json_reply(out_reply, cmd.req_id, 400, "invalid configuration", false);
        return false;
    }
    var staged = CoordinatorState { .. };
    defer zeroize_coordinator_state(staged);
    guard init_coordinator_state(new_cfg, st.started_at_sec, staged) &&
        preserve_acme_state_on_reload(st, staged) else {
        state_internal::set_json_reply(
            out_reply, cmd.req_id, 400, "failed to stage reloaded state", false,
        );
        return false;
    }
    guard is_reload_topology_compatible(st, new_cfg) else {
        state_internal::set_json_reply(
            out_reply, cmd.req_id, 409,
            "reload requires restart: listener sockets, control, and acme are boot-pinned",
            false,
        );
        return false;
    }

    staged.config_version = goose_core::add_sat_u64(st.config_version, 1);
    staged.topology_version = goose_core::add_sat_u64(st.topology_version, 1);
    staged.health_version = goose_core::add_sat_u64(st.health_version, 1);
    staged.is_draining = st.is_draining;
    staged.config_path = if cmd.config_path.len > 0 { cmd.config_path } else { st.config_path };

    guard state_internal::commit_staged_coordinator_state(st, staged) else {
        state_internal::set_json_reply(
            out_reply, cmd.req_id, 500, "failed to commit reloaded state", false,
        );
        return false;
    }
    state_internal::set_json_reply(out_reply, cmd.req_id, 200, "", true);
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

// Aggregates a worker `TelemetryBatch` into pool/target counters, active connection snapshots,
// and passive circuit-breaker failure state.
abortfree fn apply_telemetry_batch(
    st:      CoordinatorState&,
    batch:   const TelemetryBatch&,
    now_sec: i64,
) {
    if batch.config_version > 0 && batch.config_version != st.config_version {
        return;
    }
    let p_i = batch.pool_idx as i64;
    guard p_i >= 0 && p_i < st.pools.len else { return; }
    let pool .= st.pools[p_i];

    pool.stats.requests_total = goose_core::add_sat_u64(pool.stats.requests_total, batch.requests_delta);
    pool.stats.status_2xx_total = goose_core::add_sat_u64(pool.stats.status_2xx_total, batch.status_2xx_delta);
    pool.stats.status_4xx_total = goose_core::add_sat_u64(pool.stats.status_4xx_total, batch.status_4xx_delta);
    pool.stats.status_5xx_total = goose_core::add_sat_u64(pool.stats.status_5xx_total, batch.status_5xx_delta);
    pool.stats.rate_limited_total = goose_core::add_sat_u64(
        pool.stats.rate_limited_total, batch.rate_limited_delta,
    );
    pool.stats.last_update_sec = now_sec;

    let t_i = batch.target_idx as i64;
    guard t_i >= 0 && t_i < pool.cluster.targets.len && t_i < pool.target_stats.len else { return; }

    let ts .= pool.target_stats[t_i];
    let tgt .= pool.cluster.targets[t_i];
    state_internal::add_target_telemetry_deltas(ts, batch);

    let w_i = batch.worker_id as i64;
    if w_i >= 0 && w_i < config::MAX_WORKERS {
        ts.worker_active_conns[w_i] = max(batch.active_conns_snapshot, 0);
        var sum: i64 = 0;
        for w_idx in config::MAX_WORKERS {
            sum += ts.worker_active_conns[w_idx];
        }
        let clamped = min(sum, 0x7FFFFFFF) as! i32;
        ts.active_conns = clamped;
        tgt.active_conns = clamped;
        state_internal::recompute_pool_active_conns(pool);
    }

    let skip_hard_down = pool.outlier_detection.enabled && !pool.health_check_enabled;
    let keep_last_live = !state_internal::pool_has_other_live_target(pool, t_i);
    if batch.passive_failure && !skip_hard_down && !keep_last_live {
        let prev_healthy = tgt.is_healthy;
        let prev_state = tgt.health_state;
        proxy::record_upstream_failure(pool.cluster, batch.target_idx);
        if tgt.is_healthy != prev_healthy || tgt.health_state != prev_state {
            if !pool.health_check_enabled && !tgt.is_healthy {
                // Armed on the next `step_coordinator_health` tick so clocks stay consistent.
                tgt.ejected_until_ms = 0;
            }
            bump_health_version(st);
        }
    } else if batch.status_2xx_delta > 0 && tgt.health_state == proxy::UpstreamHealthState.Probing {
        proxy::record_upstream_success(pool.cluster, batch.target_idx);
        tgt.ejected_until_ms = 0;
        bump_health_version(st);
    } else if batch.status_2xx_delta > 0 && tgt.is_healthy && tgt.fails > 0 {
        tgt.fails = 0;
    }
}

// Steps due active HTTP/HTTPS/TCP health probes across all enabled pools at `now_ms`.
// Returns true if any target health state changed (and bumps `st.config_version`).
fn step_coordinator_health(st: CoordinatorState&, now_ms: u64) -> bool {
    var any_changed = false;
    for &pool in st.pools {
        if pool.health_check_enabled {
            if state_internal::step_single_pool_health(pool, now_ms) {
                any_changed = true;
            }
        } else if state_internal::step_passive_target_recovery(pool, now_ms) {
            any_changed = true;
        }
    }
    if any_changed {
        bump_health_version(st);
    }
    return any_changed;
}

abortfree fn handle_publish_http01(st: CoordinatorState&, ev: const AcmeCoordinatorEvent&) -> bool {
    guard ev.token.len > 0 && ev.key_auth.len > 0 else { return false; }
    for &ch in st.acme_challenges {
        if core::ct_eq_bytes(ch.token[..], ev.token[..]) {
            guard ch.key_auth.try_set(ev.key_auth[..]) else { return false; }
            bump_topology_version(st);
            return true;
        }
    }
    var new_ch = auth::AcmeChallenge { .. };
    guard new_ch.token.try_set(ev.token[..]) &&
        new_ch.key_auth.try_set(ev.key_auth[..]) &&
        st.acme_challenges.try_push(new_ch) else {
        return false;
    }
    bump_topology_version(st);
    return true;
}

checkfree fn handle_clear_http01(st: CoordinatorState&, ev: const AcmeCoordinatorEvent&) -> bool {
    guard ev.token.len > 0 else { return false; }
    var found_idx: i64 = -1;
    for &ch, i in st.acme_challenges {
        if core::ct_eq_bytes(ch.token[..], ev.token[..]) {
            found_idx = i;
            break;
        }
    }
    guard found_idx >= 0 else { return false; }

    let last = st.acme_challenges.len - 1;
    for k in (last - found_idx) {
        let i = found_idx + k;
        let next_i = i + 1;
        guard i >= 0 && next_i >= 0 &&
            i < st.acme_challenges.len && next_i < st.acme_challenges.len else {
            break;
        }
        st.acme_challenges[i] = st.acme_challenges[next_i];
    }
    st.acme_challenges.resize(last);
    bump_topology_version(st);
    return true;
}

abortfree fn handle_publish_tls_alpn01(st: CoordinatorState&, ev: const AcmeCoordinatorEvent&) -> bool {
    let norm_dom = tls::x509_strip_trailing_dot(ev.domain[..]);
    guard norm_dom.len > 0 && norm_dom.len <= 255 &&
        ev.cert_pem.len > 0 && ev.cert_pem.len <= server::MAX_SNI_CERT_PEM_LEN &&
        ev.key_pem.len > 0 && ev.key_pem.len <= server::MAX_SNI_KEY_PEM_LEN else {
        return false;
    }
    let cert_off = st.sni_cert_arena.len;
    st.sni_cert_arena.append(ev.cert_pem[..]);
    let key_off = st.sni_key_arena.len;
    st.sni_key_arena.append(ev.key_pem[..]);
    for &am in st.acme_alpn_certs {
        if am.domain[..].eq_ascii_fold(norm_dom) {
            state_internal::zeroize_arena_span(st.sni_key_arena, am.key_off, am.key_len);
            am.cert_off = cert_off;
            am.cert_len = ev.cert_pem.len;
            am.key_off = key_off;
            am.key_len = ev.key_pem.len;
            bump_topology_version(st);
            return true;
        }
    }
    guard st.acme_alpn_certs.len < MAX_ACME_ALPN_CHALLENGES else {
        state_internal::zeroize_arena_span(st.sni_key_arena, key_off, ev.key_pem.len);
        return false;
    }
    var meta = AcmeAlpnCertMeta {
        cert_off: cert_off,
        cert_len: ev.cert_pem.len,
        key_off:  key_off,
        key_len:  ev.key_pem.len,
        ..
    };
    guard meta.domain.try_set(norm_dom) else {
        state_internal::zeroize_arena_span(st.sni_key_arena, key_off, ev.key_pem.len);
        return false;
    }
    st.acme_alpn_certs.push(meta);
    bump_topology_version(st);
    return true;
}

checkfree fn handle_clear_tls_alpn01(st: CoordinatorState&, ev: const AcmeCoordinatorEvent&) -> bool {
    let norm_dom = tls::x509_strip_trailing_dot(ev.domain[..]);
    guard norm_dom.len > 0 else { return false; }
    var found_idx: i64 = -1;
    for &am, i in st.acme_alpn_certs {
        if am.domain[..].eq_ascii_fold(norm_dom) {
            state_internal::zeroize_arena_span(st.sni_key_arena, am.key_off, am.key_len);
            found_idx = i;
            break;
        }
    }
    guard found_idx >= 0 else { return false; }
    let last = st.acme_alpn_certs.len - 1;
    for k in (last - found_idx) {
        let i = found_idx + k;
        let next_i = i + 1;
        guard i >= 0 && next_i >= 0 &&
            i < st.acme_alpn_certs.len && next_i < st.acme_alpn_certs.len else {
            break;
        }
        st.acme_alpn_certs[i] = st.acme_alpn_certs[next_i];
    }
    st.acme_alpn_certs.resize(last);
    bump_topology_version(st);
    return true;
}

// Applies an ACME HTTP-01/TLS-ALPN-01 challenge or SNI certificate install event onto `st`.
// Returns true if `st.config_version` bumped and workers need a fresh snapshot.
fn apply_acme_event(st: CoordinatorState&, ev: const AcmeCoordinatorEvent&) -> bool {
    return match ev.kind {
        PublishHttp01 => handle_publish_http01(st, ev),
        ClearHttp01 => handle_clear_http01(st, ev),
        PublishTlsAlpn01 => handle_publish_tls_alpn01(st, ev),
        ClearTlsAlpn01 => handle_clear_tls_alpn01(st, ev),
        InstallSniCert => {
            guard upsert_sni_cert_storage(
                st, ev.domain[..], ev.cert_pem[..], ev.key_pem[..], -1, SniCertKind.AcmeManaged,
            ) else {
                return false;
            }
            bump_topology_version(st);
            true
        },
    };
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
    let p_i = find_pool_index(st, upd.pool_name[..]) as i64;
    guard p_i >= 0 && p_i < st.pools.len else { return false; }
    let pool .= st.pools[p_i];

    var unique_ips: u8[..64][..16] = [];
    var unique_ids: u8[..64][..16] = [];
    state_internal::collect_unique_dns_targets(upd.ips, unique_ips, unique_ids);

    // Fail-safe: keep existing targets on transient empty DNS results.
    guard unique_ips.len > 0 || pool.cluster.targets.len == 0 else { return false; }
    if unique_ips.len == 0 {
        return false;
    }

    let eff_weight = max(upd.weight, 1);
    var matched: bool[16] = [false; 16];
    let removed = state_internal::prune_stale_dns_targets(
        pool, unique_ips, unique_ids, upd, eff_weight, matched,
    );
    let added = state_internal::append_new_dns_targets(
        pool, unique_ips, unique_ids, upd, eff_weight, matched,
    );
    guard removed || added else { return false; }
    bump_topology_version(st);
    return true;
}
