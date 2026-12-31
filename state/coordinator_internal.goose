// SPDX-License-Identifier: Apache-2.0

// Internal coordinator certificate parsing, pool initialization, probing, and DNS sync helpers.
namespace state_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import config.config;
import .types;

namespace core = wing_core;
namespace net = wing_net;
namespace proxy = wing_proxy;
namespace server = wing_server;
namespace tls = wing_tls;

// Extracts `validity_not_after` Unix seconds from the leaf `CERTIFICATE` block in `cert_pem`.
//
// Example:
//   cert_pem = "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n"
//   returns: 2082758399, true
fn parse_leaf_cert_expiry_unix(cert_pem: const u8[:]) -> i64, bool {
    var idx:   i64        = 0;
    var label: u8[..64]   = [];
    var der:   u8[..4096] = [];
    for _ in 64 {
        guard idx >= 0 && idx < cert_pem.len else { break; }
        let rel = goose_core::find(cert_pem[idx..], "-----BEGIN ");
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

abortfree fn find_sni_meta_index(
    certs:        const state::SniCertMeta[:],
    domain:       const u8[:],
    listener_idx: i32,
    is_default:   bool,
) -> at: i64
    ensures at >= -1 && at < certs.len
{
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

abortfree inline fn zeroize_arena_span(arena: u8[>..]&, off: i64, len: i64) {
    guard off >= 0 && len > 0 && off <= arena.len && len <= arena.len - off else { return; }
    let end = off + len;
    guard end >= off && end <= arena.len else { return; }
    core::secure_zeroize_slice(arena[off..end]);
}

checkfree fn init_single_pool(p_cfg: const config::PoolConfig&, out: state::CoordinatorState&) -> bool {
    guard out.pools.len < config::MAX_POOLS else { return false; }
    out.pools.push(state::CoordinatorPool { .. });
    let last = out.pools.len - 1;
    guard last >= 0 && last < out.pools.len else { return false; }
    let pool .= out.pools[last];

    guard pool.name.try_set(p_cfg.name[..]) else { return false; }
    pool.cluster = proxy::new_upstream_cluster(p_cfg.policy, p_cfg.max_fails);
    pool.hash_key = p_cfg.hash_key;
    pool.max_conns_per_target = p_cfg.max_conns_per_target;
    pool.timeouts = p_cfg.timeouts;
    pool.health_check = p_cfg.health_check;
    pool.outlier_detection = p_cfg.outlier_detection;
    pool.retry_budget = p_cfg.retry_budget;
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
            pool.target_stats.try_push(state::TargetStats { .. }) &&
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
    var rng = goose_core::new_wyrand(seed);
    let rand_val = goose_core::next_u64(rng) & 0x0000FFFFFFFFFFFF;
    let _ = out_id.try_append("edge-");
    goose_core::format_u64_hex_fixed(rand_val, 12, out_id, false);
}

inline fn set_json_reply(
    out:    state::ControlReply&,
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
        goose_core::format_json_key(out.body, "ok");
        out.body.append("true");
    } else {
        goose_core::format_json_key(out.body, "error");
        goose_core::format_json_string(out.body, msg);
    }
    out.body.push('}');
}

checkfree fn remove_target_metadata_at(pool: state::CoordinatorPool&, target_idx: i32) {
    let n = min(pool.target_ids.len, pool.target_stats.len);
    guard target_idx >= 0 && target_idx < n else { return; }
    let last = n - 1;
    let start = target_idx as i64;
    for k in (last - start) {
        let i = start + k;
        let next_i = i + 1;
        guard i >= 0 && next_i >= 0 &&
            i < pool.target_ids.len && next_i < pool.target_ids.len else {
            break;
        }
        pool.target_ids[i] = pool.target_ids[next_i];
    }
    for k in (last - start) {
        let i = start + k;
        let next_i = i + 1;
        guard i >= 0 && next_i >= 0 &&
            i < pool.target_stats.len && next_i < pool.target_stats.len else {
            break;
        }
        pool.target_stats[i] = pool.target_stats[next_i];
    }
    pool.target_ids.resize(last);
    pool.target_stats.resize(last);
    recompute_pool_active_conns(pool);
}

fn remove_pool_target_at(pool: state::CoordinatorPool&, target_idx: i32) -> bool {
    guard proxy::remove_upstream_target(pool.cluster, target_idx) else { return false; }
    let _ = proxy::unregister_target_for_probing(pool.health_checker, target_idx);
    remove_target_metadata_at(pool, target_idx);
    return true;
}

fn commit_staged_coordinator_state(
    st:     state::CoordinatorState&,
    staged: const state::CoordinatorState&,
) -> bool {
    server::clear_sni_registry(st.sni);
    core::secure_zeroize_slice(st.sni_key_arena[..]);
    core::secure_zeroize_slice(st.control.bearer_token[..]);

    st.config_version = staged.config_version;
    st.topology_version = staged.topology_version;
    st.health_version = staged.health_version;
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
    st.extra_acme_domains.clear();
    for &ed in staged.extra_acme_domains { st.extra_acme_domains.push(ed); }
    st.runtime = staged.runtime;
    st.maintenance_html = staged.maintenance_html;
    st.acme_challenges = staged.acme_challenges;

    st.listeners.clear();
    for &l in staged.listeners { st.listeners.push(l); }

    st.sni_passthrough.clear();
    for &pt in staged.sni_passthrough { st.sni_passthrough.push(pt); }

    st.pools.clear();
    for &p in staged.pools { st.pools.push(p); }

    st.routes.clear();
    for &rt in staged.routes { st.routes.push(rt); }

    st.sni_certs.clear();
    for &sc in staged.sni_certs { st.sni_certs.push(sc); }

    st.acme_alpn_certs.clear();
    for &am in staged.acme_alpn_certs { st.acme_alpn_certs.push(am); }

    st.sni_cert_arena.clear();
    st.sni_cert_arena.append(staged.sni_cert_arena[..]);
    st.sni_key_arena.clear();
    st.sni_key_arena.append(staged.sni_key_arena[..]);

    for &meta in st.sni_certs {
        if meta.is_default || meta.domain.len == 0 { continue; }
        let creds, ok_c = state::extract_sni_arena_creds(
            st.sni_cert_arena[..], st.sni_key_arena[..], meta,
        );
        guard ok_c && server::add_sni_registry_entry(
            st.sni, meta.domain[..], creds.cert_pem, creds.key_pem,
        ) else {
            return false;
        }
    }
    return true;
}

inline fn add_target_telemetry_deltas(
    ts:    state::TargetStats&,
    batch: const state::TelemetryBatch&,
) {
    ts.requests_total = goose_core::add_sat_u64(ts.requests_total, batch.requests_delta);
    ts.status_2xx_total = goose_core::add_sat_u64(ts.status_2xx_total, batch.status_2xx_delta);
    ts.status_4xx_total = goose_core::add_sat_u64(ts.status_4xx_total, batch.status_4xx_delta);
    ts.status_5xx_total = goose_core::add_sat_u64(ts.status_5xx_total, batch.status_5xx_delta);
    ts.rate_limited_total = goose_core::add_sat_u64(ts.rate_limited_total, batch.rate_limited_delta);
    if batch.last_rtt_us > 0 {
        ts.last_rtt_us = batch.last_rtt_us;
    }
}

inline fn recompute_pool_active_conns(pool: state::CoordinatorPool&) {
    var pool_sum: i64 = 0;
    for &ts in pool.target_stats {
        pool_sum += ts.active_conns;
    }
    pool.stats.active_conns = min(pool_sum, 0x7FFFFFFF) as! i32;
}

fn step_single_tcp_probe(
    checker:    proxy::ClusterHealthChecker&,
    cluster:    proxy::UpstreamCluster&,
    slot_idx:   i64,
    target_idx: i32,
    timeout_ms: u64,
    now_ms:     u64,
) {
    guard slot_idx >= 0 && slot_idx < checker.slots.len else { return; }
    let ti = target_idx as i64;
    guard ti >= 0 && ti < cluster.targets.len else { return; }

    checker.total_checks_dispatched = goose_core::add_sat_u64(checker.total_checks_dispatched, 1);
    checker.slots[slot_idx].health.last_probe_time_ms = now_ms;
    let eff_timeout = min(max(timeout_ms, 1), 0xFFFFFFFF) as u32;
    let tgt .= cluster.targets[ti];
    let t_host = tgt.host[..];
    let t_port = tgt.port;
    let start_ns = core::as_nanos(core::monotonic_now());
    let fd = net::tcp_connect(t_host, t_port, eff_timeout);
    if fd > 0 {
        net::tcp_close(fd);
        let end_ns = core::as_nanos(core::monotonic_now());
        let elapsed_us = goose_core::sub_sat_u64(end_ns, start_ns) >> 10;
        let rtt_us = min(max(elapsed_us, 1), 0xFFFFFFFF) as u32;
        let _ = proxy::on_probe_success(checker, cluster, target_idx, rtt_us);
    } else {
        let _ = proxy::on_probe_failure(checker, cluster, target_idx);
    }
}

fn step_due_tcp_health_probes(pool: state::CoordinatorPool&, now_ms: u64) -> i32 {
    var executed: i32 = 0;
    for i in pool.health_checker.slots.len {
        guard i < pool.health_checker.slots.len else { break; }
        let slot .= pool.health_checker.slots[i];
        guard slot.in_use else { continue; }
        let t_idx = slot.target_idx;
        let ti = t_idx as i64;
        guard ti >= 0 && ti < pool.cluster.targets.len else { continue; }
        let last_ms = slot.health.last_probe_time_ms;
        let total = slot.health.total_probes;
        let elapsed = if now_ms >= last_ms { now_ms - last_ms } else { 0 };
        guard total == 0 || elapsed >= pool.health_checker.config.interval_ms else { continue; }
        step_single_tcp_probe(
            pool.health_checker, pool.cluster, i, t_idx,
            pool.health_checker.config.timeout_ms, now_ms,
        );
        executed += 1;
    }
    return executed;
}

fn pool_has_other_live_target(
    pool:     const state::CoordinatorPool&,
    skip_idx: i64,
) -> bool {
    let now_ms = (core::as_nanos(core::monotonic_now()) / 1000000) as! i64;
    for &t, i in pool.cluster.targets {
        if i == skip_idx || t.draining { continue; }
        let routable = t.is_healthy || t.health_state == proxy::UpstreamHealthState.Probing;
        let ejected = t.ejected_until_ms > 0 && now_ms < t.ejected_until_ms;
        if routable && !ejected { return true; }
    }
    return false;
}

const PASSIVE_FAIL_RECOVERY_MS: i64 = 10000;

abortfree fn step_passive_target_recovery(pool: state::CoordinatorPool&, now_ms: u64) -> bool {
    let eff_ms = max(1, now_ms as! i64);
    let eject_until = goose_core::add_sat_i64(eff_ms, PASSIVE_FAIL_RECOVERY_MS);
    var changed = false;
    for ti in pool.cluster.targets.len {
        guard ti < pool.cluster.targets.len else { break; }
        let tgt .= pool.cluster.targets[ti];
        if tgt.is_healthy || tgt.health_state != proxy::UpstreamHealthState.Down {
            continue;
        }
        if tgt.ejected_until_ms <= 0 {
            tgt.ejected_until_ms = eject_until;
            continue;
        }
        if eff_ms >= tgt.ejected_until_ms && proxy::set_upstream_probing(pool.cluster, ti as i32) {
            tgt.ejected_until_ms = 0;
            tgt.fails = 0;
            changed = true;
        }
    }
    return changed;
}

fn step_single_pool_health(pool: state::CoordinatorPool&, now_ms: u64) -> bool {
    guard pool.health_check_enabled else { return false; }
    var prev_states: proxy::UpstreamHealthState[16] = [proxy::UpstreamHealthState.Up; 16];
    let t_cnt = min(pool.cluster.targets.len, 16);
    for j in t_cnt {
        guard j < pool.cluster.targets.len && j < 16 else { break; }
        prev_states[j] = pool.cluster.targets[j].health_state;
    }
    let probed = if pool.health_check.mode == config::HealthCheckMode.Tcp {
        step_due_tcp_health_probes(pool, now_ms)
    } else {
        proxy::step_due_health_probes(pool.health_checker, pool.cluster, now_ms)
    };
    guard probed > 0 else { return false; }

    for &slot in pool.health_checker.slots {
        let ti = slot.target_idx as i64;
        if slot.in_use && ti >= 0 && ti < pool.target_stats.len &&
            slot.health.last_rtt_us > 0 {
            pool.target_stats[ti].last_rtt_us = slot.health.last_rtt_us;
        }
    }
    for j in t_cnt {
        guard j < pool.cluster.targets.len && j < 16 else { break; }
        if pool.cluster.targets[j].health_state != prev_states[j] {
            return true;
        }
    }
    return false;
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

abortfree fn contains_ascii_ip(ips: const u8[..64][..16]&, cand: const u8[:]) -> bool {
    for &existing in ips {
        if existing[..].eq_ascii_fold(cand) { return true; }
    }
    return false;
}

checkfree fn collect_unique_dns_targets(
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
            out_ips.resize(out_ips.len - 1);
            break;
        }
    }
}

abortfree fn match_existing_dns_target(
    pool:       const state::CoordinatorPool&,
    t_idx:      i64,
    unique_ips: const u8[..64][..16]&,
    unique_ids: const u8[..64][..16]&,
    upd:        const state::DnsDiscoveryUpdate&,
    eff_weight: u16,
    matched:    bool[16]&,
) -> bool {
    guard t_idx >= 0 && t_idx < pool.cluster.targets.len &&
        t_idx < pool.target_ids.len else {
        return false;
    }
    let tgt .= pool.cluster.targets[t_idx];
    let tid .= pool.target_ids[t_idx];
    guard tgt.port == upd.port &&
        tgt.weight == eff_weight &&
        tgt.use_tls == upd.use_tls &&
        tgt.sni_host[..] == upd.sni_host[..] else {
        return false;
    }
    for k in unique_ids.len {
        guard k < unique_ips.len && k < unique_ids.len && k < 16 else { break; }
        let u_id .= unique_ids[k];
        let u_ip .= unique_ips[k];
        if !matched[k] && tid[..] == u_id[..] && tgt.host[..] == u_ip[..] {
            matched[k] = true;
            return true;
        }
    }
    return false;
}

fn prune_stale_dns_targets(
    pool:       state::CoordinatorPool&,
    unique_ips: const u8[..64][..16]&,
    unique_ids: const u8[..64][..16]&,
    upd:        const state::DnsDiscoveryUpdate&,
    eff_weight: u16,
    matched:    bool[16]&,
) -> bool {
    var removed = false;
    let total = min(pool.cluster.targets.len, pool.target_ids.len);
    for step in total {
        let i = total - 1 - step;
        guard i >= 0 && i < pool.target_ids.len else { break; }
        let tid .= pool.target_ids[i];
        if !goose_core::starts_with(tid[..], "dns:") { continue; }
        if match_existing_dns_target(pool, i, unique_ips, unique_ids, upd, eff_weight, matched) {
            continue;
        }
        if remove_pool_target_at(pool, i as! i32) {
            removed = true;
        }
    }
    return removed;
}

checkfree fn append_new_dns_targets(
    pool:       state::CoordinatorPool&,
    unique_ips: const u8[..64][..16]&,
    unique_ids: const u8[..64][..16]&,
    upd:        const state::DnsDiscoveryUpdate&,
    eff_weight: u16,
    matched:    const bool[16]&,
) -> bool {
    var added = false;
    for k in unique_ips.len {
        guard k < unique_ips.len && k < unique_ids.len && k < 16 else { break; }
        if matched[k] { continue; }
        guard pool.cluster.targets.len < config::MAX_TARGETS_PER_POOL else { break; }
        let u_id .= unique_ids[k];
        let u_ip .= unique_ips[k];
        if state::find_target_index(pool, u_id[..]) >= 0 { continue; }
        let saved_len = pool.cluster.targets.len;
        guard proxy::add_upstream_target_tls(
            pool.cluster, u_ip[..], upd.port, eff_weight, upd.use_tls, upd.sni_host[..],
        ) else {
            continue;
        }
        let new_idx = saved_len as i32;
        guard pool.target_ids.try_push(u_id) &&
            pool.target_stats.try_push(state::TargetStats { .. }) &&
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
