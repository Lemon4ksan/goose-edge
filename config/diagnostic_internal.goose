// SPDX-License-Identifier: Apache-2.0

// Internal diagnostic walkers that locate the failing configuration field.
namespace config_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import .types;
import .validate_core_internal;
import .validate_listeners_internal;
import .validate_control_acme_internal;
import .validate_pools_internal;
import .validate_routes_runtime_internal;

namespace core = wing_core;
namespace tls = wing_tls;

fn set_detail(
    err:     config::ConfigError&,
    code:    const u8[:],
    path:    const u8[:],
    message: const u8[:],
) {
    let _ = err.code.try_set(code);
    let _ = err.path.try_set(path);
    let _ = err.message.try_set(message);
}

checkfree fn set_indexed_detail(
    err:     config::ConfigError&,
    code:    const u8[:],
    prefix:  const u8[:],
    idx:     i64,
    suffix:  const u8[:],
    message: const u8[:],
) {
    var path: u8[..160] = [];
    let _ = path.try_append(prefix);
    let _ = path.try_push('[');
    (idx as u64).format_u64_dec(path);
    let _ = path.try_append("]");
    let _ = path.try_append(suffix);
    set_detail(err, code, path[..], message);
}

checkfree fn listener_problem_path(
    cfg: const config::EdgeConfig&,
    l:   const config::ListenerConfig&,
) -> const u8[:] {
    guard l.name.len > 0 else { return ".name"; }
    guard config::is_valid_bind_host(l.bind_host[..]) else { return ".bind_host"; }
    guard l.bind_port > 0 else { return ".bind_port"; }
    guard validate_listener_mtls(l) else { return ".client_auth"; }
    guard validate_listener_allowed_groups(l) else { return ".allowed_groups"; }
    guard (l.tls.cert_file.len > 0) == (l.tls.key_file.len > 0) else { return ".tls"; }
    if l.protocol == config::ListenerProtocol.Tcp {
        guard l.tcp_pool.len > 0 else { return ".tcp_pool"; }
        return ".tcp_pool";
    }
    guard l.tcp_pool.len == 0 else { return ".tcp_pool"; }
    if l.tls_backend == config::TlsBackendPolicy.Pure &&
        l.tls_min_version == tls::TlsMinVersion.Tls12 {
        return ".tls_min_version";
    }
    let has_pt = listener_has_sni_passthrough(l.name[..], cfg.sni_passthrough[..]);
    guard validate_listener_https_creds(l, cfg, has_pt) else { return ".tls"; }
    for &alpn in l.alpn_protocols {
        guard is_valid_alpn_protocol(alpn[..]) else { return ".alpn_protocols"; }
    }
    return "";
}

fn describe_one_listener(
    cfg: const config::EdgeConfig&,
    l:   const config::ListenerConfig&,
    i:   i64,
    err: config::ConfigError&,
) -> bool {
    guard !validate_listener(l, i as i32, cfg) else { return false; }
    let suffix = listener_problem_path(cfg, l);
    guard suffix.len > 0 else {
        set_indexed_detail(err, "config.invalid", "listeners", i, "", "invalid listener configuration");
        return true;
    }
    set_indexed_detail(err, "config.invalid", "listeners", i, suffix, "invalid listener field");
    return true;
}

abortfree fn duplicate_listener_problem(
    cfg: const config::EdgeConfig&,
    l:   const config::ListenerConfig&,
    i:   i64,
) -> const u8[:]
    requires 0 <= i && i < cfg.listeners.len
{
    for j in i {
        let prev .= cfg.listeners[j];
        if prev.name[..] == l.name[..] { return ".name"; }
        if prev.bind_port == l.bind_port &&
            prev.bind_host[..].eq_ascii_fold(l.bind_host[..]) {
            return ".bind_port";
        }
    }
    return "";
}

checkfree fn describe_listener_error(cfg: const config::EdgeConfig&, err: config::ConfigError&) {
    for &l, i in cfg.listeners {
        let dup = duplicate_listener_problem(cfg, l, i);
        if describe_one_listener(cfg, l, i, err) {
            return;
        }
        if dup.len > 0 {
            set_indexed_detail(err, "config.invalid", "listeners", i, dup, "duplicate listener field");
            return;
        }
    }
    if cfg.listeners.len == 0 || cfg.listeners.len > config::MAX_LISTENERS {
        set_detail(err, "config.invalid", "listeners", "listeners count out of range");
        return;
    }
    set_detail(err, "config.invalid", "extra_sni_certs", "invalid extra SNI certificate or total SNI limit");
}

abortfree fn describe_control_acme_error(cfg: const config::EdgeConfig&, err: config::ConfigError&) {
    let ctrl = cfg.control;
    if !config::is_valid_bind_host(ctrl.bind_host[..]) {
        set_detail(err, "config.invalid", "control.bind_host", "invalid bind host");
        return;
    }
    if ctrl.bind_port == 0 {
        set_detail(err, "config.invalid", "control.bind_port", "bind port must be > 0");
        return;
    }
    if ctrl.bearer_token.len < config::MIN_CONTROL_TOKEN_LEN {
        set_detail(err, "config.invalid", "control.bearer_token", "token is too short");
        return;
    }
    if !validate_control(ctrl) {
        set_detail(err, "config.invalid", "control.tls", "invalid control TLS configuration");
        return;
    }
    let acme = cfg.acme;
    if !acme.enabled {
        return;
    }
    let dir_url = acme.directory_url[..];
    let has_scheme = dir_url.starts_with("https://") || dir_url.starts_with("http://");
    if !has_scheme || dir_url.len <= 8 {
        set_detail(err, "config.invalid", "acme.directory_url", "invalid ACME directory URL");
        return;
    }
    if !config::is_valid_acme_email(acme.contact_email[..]) {
        set_detail(err, "config.invalid", "acme.contact_email", "invalid ACME contact email");
        return;
    }
    let total_doms = acme.domains.len + cfg.extra_acme_domains.len;
    if acme.storage_dir.len == 0 || total_doms == 0 {
        set_detail(err, "config.invalid", "acme.domains", "ACME requires storage_dir and domains");
        return;
    }
    if !acme.accept_tos {
        set_detail(err, "config.invalid", "acme.accept_tos", "ACME requires accept_tos=true");
        return;
    }
    if !validate_acme(acme, cfg.extra_acme_domains[..]) {
        set_detail(err, "config.invalid", "acme", "invalid ACME configuration");
    }
}

abortfree fn find_duplicate_pool_name(pools: const config::PoolConfig[:], limit: i64) -> at: i64
    requires 0 <= limit && limit < pools.len
    ensures at >= -1 && at < pools.len && at <= limit
{
    let last = pools[limit];
    for j in limit {
        let prev = pools[j];
        if prev.name[..] == last.name[..] {
            return limit;
        }
    }
    return -1;
}

abortfree fn pool_problem_suffix(pool: const config::PoolConfig&) -> const u8[:] {
    guard pool.name.len > 0 else { return ".name"; }
    guard pool.max_fails >= 0 && pool.max_conns_per_target >= 1 else { return ".max_fails"; }
    guard pool.timeouts.connect_ms > 0 else { return ".timeouts.connect_ms"; }
    guard pool.timeouts.read_ms > 0 && pool.timeouts.write_ms > 0 &&
        pool.timeouts.idle_ms > 0 else { return ".timeouts"; }
    guard validate_pool_health_check(pool.health_check) else { return ".health_check"; }
    guard validate_pool_outlier_and_retry(pool.outlier_detection, pool.retry_budget) else {
        return ".outlier_detection";
    }
    if pool.discovery.enabled && !validate_dns_discovery(pool.discovery) {
        return ".discovery";
    }
    guard validate_pool_targets(pool.targets[..]) ||
        pool.dynamic_targets || pool.discovery.enabled else { return ".targets"; }
    return "";
}

checkfree fn describe_pool_error(cfg: const config::EdgeConfig&, err: config::ConfigError&) {
    if cfg.pools.len == 0 || cfg.pools.len > config::MAX_POOLS {
        set_detail(err, "config.invalid", "pools", "pool count out of range");
        return;
    }
    for &p, i in cfg.pools {
        if validate_pool(p) {
            if find_duplicate_pool_name(cfg.pools[..], i) >= 0 {
                set_indexed_detail(err, "config.invalid", "pools", i, ".name", "duplicate pool name");
                return;
            }
            continue;
        }
        let suffix = pool_problem_suffix(p);
        if suffix.len == 0 {
            set_indexed_detail(err, "config.invalid", "pools", i, "", "invalid pool configuration");
            return;
        }
        set_indexed_detail(err, "config.invalid", "pools", i, suffix, "invalid pool field");
        return;
    }
}

checkfree fn describe_passthrough_error(cfg: const config::EdgeConfig&, err: config::ConfigError&) -> bool {
    if cfg.sni_passthrough.len > config::MAX_SNI_PASSTHROUGH_ROUTES {
        set_detail(err, "config.invalid", "sni_passthrough", "too many SNI passthrough routes");
        return true;
    }
    for &pt, i in cfg.sni_passthrough {
        if !is_valid_sni_passthrough_domain(pt.domain[..]) {
            set_indexed_detail(
                err, "config.invalid", "sni_passthrough", i, ".domain",
                "invalid SNI passthrough domain",
            );
            return true;
        }
        if pt.pool.len == 0 || !pool_exists(cfg.pools[..], pt.pool[..]) {
            set_indexed_detail(err, "config.invalid", "sni_passthrough", i, ".pool", "unknown pool");
            return true;
        }
        if pt.listener_name.len > 0 &&
            !listener_name_exists(cfg.listeners[..], pt.listener_name[..]) {
            set_indexed_detail(
                err, "config.invalid", "sni_passthrough", i, ".listener_name",
                "unknown listener",
            );
            return true;
        }
    }
    return false;
}

abortfree fn route_problem_suffix(
    rt:    const config::RouteConfig&,
    pools: const config::PoolConfig[:],
) -> const u8[:] {
    guard rt.name.len > 0 else { return ".name"; }
    guard rt.host.len > 0 else { return ".host"; }
    guard rt.pool.len > 0 && pool_exists(pools, rt.pool[..]) else { return ".pool"; }
    guard rt.path_prefix.len > 0 && rt.path_prefix[0] == '/' else { return ".path_prefix"; }
    if rt.strip_prefix.len > 0 && rt.strip_prefix[0] != '/' { return ".strip_prefix"; }
    guard rt.max_body_bytes >= 0 else { return ".max_body_bytes"; }
    if rt.rate_limit.enabled && (rt.rate_limit.rps <= 0 || rt.rate_limit.burst <= 0) {
        return ".rate_limit";
    }
    return "";
}

checkfree fn describe_route_error(cfg: const config::EdgeConfig&, err: config::ConfigError&) {
    guard !describe_passthrough_error(cfg, err) else { return; }
    for &l, i in cfg.listeners {
        if l.protocol == config::ListenerProtocol.Tcp &&
            !validate_tcp_listener_pool_ref(l, cfg.pools[..]) {
            set_indexed_detail(err, "config.invalid", "listeners", i, ".tcp_pool", "unknown TCP pool");
            return;
        }
    }
    var has_l7 = false;
    for &l in cfg.listeners {
        if l.protocol != config::ListenerProtocol.Tcp { has_l7 = true; }
    }
    guard has_l7 || cfg.routes.len > 0 else { return; }
    if cfg.routes.len == 0 || cfg.routes.len > config::MAX_ROUTES {
        set_detail(err, "config.invalid", "routes", "route count out of range");
        return;
    }
    for &rt, i in cfg.routes {
        guard !validate_single_route(rt, cfg.pools[..]) else { continue; }
        let suffix = route_problem_suffix(rt, cfg.pools[..]);
        if suffix.len == 0 {
            set_indexed_detail(err, "config.invalid", "routes", i, "", "invalid route configuration");
            return;
        }
        set_indexed_detail(err, "config.invalid", "routes", i, suffix, "invalid route field");
        return;
    }
}

abortfree fn describe_runtime_error(rt: const config::RuntimeConfig&, err: config::ConfigError&) {
    if rt.node_id.len > 0 && !is_valid_node_id(rt.node_id[..]) {
        set_detail(err, "config.invalid", "runtime.node_id", "invalid node_id");
        return;
    }
    if rt.workers < config::MIN_WORKERS || rt.workers > config::MAX_WORKERS {
        set_detail(err, "config.invalid", "runtime.workers", "worker count out of range");
        return;
    }
    if rt.drain_timeout_sec < 1 {
        set_detail(err, "config.invalid", "runtime.drain_timeout_sec", "drain timeout must be > 0");
        return;
    }
    if rt.max_conns_per_worker < 1 ||
        rt.max_conns_per_worker > config::MAX_CONNS_PER_WORKER_LIMIT {
        set_detail(err, "config.invalid", "runtime.max_conns_per_worker", "invalid connection limit");
        return;
    }
    if rt.max_conns_per_ip < 0 || rt.max_conns_per_ip > config::MAX_CONNS_PER_WORKER_LIMIT {
        set_detail(err, "config.invalid", "runtime.max_conns_per_ip", "invalid per-IP limit");
        return;
    }
    if rt.max_header_bytes < 1 || rt.max_header_bytes > config::MAX_HEADER_BYTES_LIMIT {
        set_detail(err, "config.invalid", "runtime.max_header_bytes", "invalid max_header_bytes");
        return;
    }
    if rt.max_uri_bytes < 1 || rt.max_uri_bytes > config::MAX_URI_BYTES_LIMIT {
        set_detail(err, "config.invalid", "runtime.max_uri_bytes", "invalid max_uri_bytes");
        return;
    }
    if !validate_runtime_limits(rt) {
        set_detail(err, "config.invalid", "runtime.limits", "runtime limits out of range");
        return;
    }
    if rt.via_pseudonym.len == 0 || !is_valid_log_level(rt.log_level[..]) {
        set_detail(err, "config.invalid", "runtime.via_pseudonym", "invalid via_pseudonym or log_level");
        return;
    }
    for b in rt.log_path[..] {
        if b < 0x20 || b == 0x7F {
            set_detail(err, "config.invalid", "runtime.log_path", "invalid log_path");
            return;
        }
    }
    for b in rt.maintenance_html_file[..] {
        if b < 0x20 || b == 0x7F {
            set_detail(err, "config.invalid", "runtime.maintenance_html_file", "invalid maintenance_html_file");
            return;
        }
    }
    set_detail(err, "config.invalid", "runtime", "invalid runtime configuration");
}

checkfree fn describe_config_error(cfg: const config::EdgeConfig&, err: config::ConfigError&) {
    if !validate_listeners(cfg) {
        describe_listener_error(cfg, err);
        return;
    }
    if !validate_control(cfg.control) || !validate_acme(cfg.acme, cfg.extra_acme_domains[..]) {
        describe_control_acme_error(cfg, err);
        return;
    }
    if !validate_pools(cfg.pools[..]) {
        describe_pool_error(cfg, err);
        return;
    }
    if !validate_tcp_listeners_and_routes(cfg) {
        describe_route_error(cfg, err);
        return;
    }
    if !validate_runtime(cfg.runtime) {
        describe_runtime_error(cfg.runtime, err);
    }
}
