// SPDX-License-Identifier: Apache-2.0

// Internal semantic and security configuration validators for goose-edge.
namespace config_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.5.0";
import .types;

namespace core = wing_core;
namespace proxy = wing_proxy;
namespace tls = wing_tls;

inline fn is_valid_alpn_protocol(proto: const u8[:]) -> bool {
    return proto == "http/1.1" || proto == "h2" || proto == "h3";
}

fn is_valid_log_level(level: const u8[:]) -> bool {
    return level.eq_ascii_fold("debug") || level.eq_ascii_fold("info") ||
        level.eq_ascii_fold("warn") || level.eq_ascii_fold("error");
}

fn is_valid_node_id(id: const u8[:]) -> bool {
    guard id.len >= 1 && id.len <= 64 else { return false; }
    for b in id {
        guard core::is_ascii_vchar(b) && b != '"' && b != '\'' && b != '\\' else { return false; }
    }
    return true;
}

// Copies bounded domain bytes into a fixed buffer so `make_byte_tokenizer` never holds a grow-shrink slice.
fn validate_san_dns_name_from_bounded(dom: const u8[:]) -> bool {
    guard dom.len >= 1 && dom.len <= 253 else { return false; }
    var buf: u8[256] = [0; 256];
    buf[..dom.len].copy_from(dom);
    return tls::validate_san_dns_name(buf[..dom.len]);
}

fn is_valid_acme_domain(dom: const u8[:]) -> bool {
    guard dom.len > 0 && dom.len <= config::MAX_DOMAIN_NAME_LEN else { return false; }
    guard dom.contains_byte('.') && !dom.contains_byte('*') else { return false; }
    guard !dom.eq_ascii_fold("account") else { return false; }
    return validate_san_dns_name_from_bounded(dom);
}

fn is_valid_sni_passthrough_domain(dom: const u8[:]) -> bool {
    guard dom.len > 0 && dom.len <= config::MAX_DOMAIN_NAME_LEN else { return false; }
    if dom.starts_with("*.") {
        let rest = dom[2..];
        return rest.len > 0 && rest.contains_byte('.') && !rest.contains_byte('*') &&
            validate_san_dns_name_from_bounded(rest);
    }
    return !dom.contains_byte('*') && validate_san_dns_name_from_bounded(dom);
}

fn listener_has_sni_passthrough(
    lname:  const u8[:],
    routes: const config::SniPassthroughRoute[:],
) -> bool {
    for &pt in routes {
        if pt.listener_name.len == 0 || pt.listener_name[..] == lname {
            return true;
        }
    }
    return false;
}

fn listener_has_extra_sni_cert(l_idx: i32, extras: const config::ExtraSniCertConfig[:]) -> bool {
    for &ex in extras {
        if ex.listener_idx == l_idx { return true; }
    }
    return false;
}

inline fn validate_listener_https_creds(
    l:      const config::ListenerConfig&,
    cfg:    const config::EdgeConfig&,
    has_pt: bool,
) -> bool {
    guard !(l.tls_require_mlkem && !l.tls_enable_mlkem) else { return false; }
    let has_cert = l.tls.cert_file.len > 0;
    guard l.protocol == config::ListenerProtocol.Https && !has_cert && !has_pt else {
        return true;
    }
    let has_acme_doms = cfg.acme.domains.len > 0 || cfg.extra_acme_domains.len > 0;
    return l.acme_enabled && cfg.acme.enabled && has_acme_doms;
}

inline fn validate_sni_mtls_fields(
    listener_ca:              const u8[:],
    ca_file:                  const u8[:],
    client_auth:              config::ClientAuthMode,
    has_client_auth_override: bool,
) -> bool {
    if ca_file.len > 0 {
        guard has_client_auth_override && client_auth == config::ClientAuthMode.Required else {
            return false;
        }
    }
    if has_client_auth_override && client_auth == config::ClientAuthMode.Required {
        guard ca_file.len > 0 || listener_ca.len > 0 else { return false; }
    }
    return true;
}

fn validate_extra_sni_certs(cfg: const config::EdgeConfig&, total_sni: i64) -> bool {
    guard total_sni <= config::MAX_SNI_CERTS else { return false; }
    for &ex in cfg.extra_sni_certs {
        let li = ex.listener_idx as i64;
        guard li >= 0 && li < cfg.listeners.len else { return false; }
        guard ex.domain.len > 0 && ex.cert_file.len > 0 && ex.key_file.len > 0 else {
            return false;
        }
        guard validate_sni_mtls_fields(
            cfg.listeners[li].client_ca_file[..],
            ex.client_ca_file[..],
            ex.client_auth,
            ex.has_client_auth_override,
        ) else {
            return false;
        }
    }
    return true;
}

fn validate_listener_mtls(l: const config::ListenerConfig&) -> bool {
    if l.protocol != config::ListenerProtocol.Https {
        return l.client_ca_file.len == 0 &&
            l.client_auth == config::ClientAuthMode.None &&
            !l.client_cert_header;
    }
    if l.client_auth == config::ClientAuthMode.Required {
        guard l.client_ca_file.len > 0 else { return false; }
    } else {
        guard l.client_ca_file.len == 0 else { return false; }
    }
    return true;
}

fn validate_listener(
    l:     const config::ListenerConfig&,
    l_idx: i32,
    cfg:   const config::EdgeConfig&,
) -> bool {
    guard l.name.len > 0 && config::is_valid_bind_host(l.bind_host[..]) && l.bind_port > 0 else {
        return false;
    }
    guard validate_listener_mtls(l) else { return false; }
    let has_cert = l.tls.cert_file.len > 0;
    let has_key = l.tls.key_file.len > 0;
    guard has_cert == has_key else { return false; }
    let has_pt = listener_has_sni_passthrough(l.name[..], cfg.sni_passthrough[..]);
    if l.protocol == config::ListenerProtocol.Tcp {
        let has_ex = listener_has_extra_sni_cert(l_idx, cfg.extra_sni_certs[..]);
        guard (l.tcp_pool.len > 0 || has_pt) && !l.redirect_to_https && !l.acme_enabled else {
            return false;
        }
        for &tp in l.trusted_proxies {
            let _, ok_cidr = core::parse_cidr(tp[..]);
            let _, ok_ip = core::parse_ip_addr(tp[..]);
            guard ok_cidr || ok_ip else { return false; }
        }
        return !has_cert && l.sni_certs.len == 0 && !has_ex;
    }
    guard l.tcp_pool.len == 0 && !l.proxy_protocol_v2 else { return false; }
    if l.protocol == config::ListenerProtocol.Https && l.redirect_to_https {
        return false;
    }
    if l.protocol == config::ListenerProtocol.Https &&
        l.tls_backend == config::TlsBackendPolicy.Pure &&
        l.tls_min_version == tls::TlsMinVersion.Tls12 {
        return false;
    }
    for &tp in l.trusted_proxies {
        let _, ok_cidr = core::parse_cidr(tp[..]);
        let _, ok_ip = core::parse_ip_addr(tp[..]);
        guard ok_cidr || ok_ip else { return false; }
    }
    guard validate_listener_https_creds(l, cfg, has_pt) else { return false; }
    for &sni in l.sni_certs {
        guard sni.domain.len > 0 && sni.cert_file.len > 0 && sni.key_file.len > 0 else {
            return false;
        }
        guard validate_sni_mtls_fields(
            l.client_ca_file[..],
            sni.client_ca_file[..],
            sni.client_auth,
            sni.has_client_auth_override,
        ) else {
            return false;
        }
    }
    for &alpn in l.alpn_protocols {
        guard is_valid_alpn_protocol(alpn[..]) else { return false; }
    }
    return true;
}

fn validate_listeners(cfg: const config::EdgeConfig&) -> bool {
    let listeners = cfg.listeners[..];
    guard listeners.len > 0 && listeners.len <= config::MAX_LISTENERS else { return false; }
    var total_sni = cfg.extra_sni_certs.len;
    for i in listeners.len {
        let l .= listeners[i];
        total_sni = core::add_sat_i64(total_sni, l.sni_certs.len);
        guard validate_listener(l, i as i32, cfg) else { return false; }
        for j in i {
            let prev .= listeners[j];
            if prev.name[..] == l.name[..] { return false; }
            if prev.bind_port == l.bind_port &&
               prev.bind_host[..].eq_ascii_fold(l.bind_host[..]) {
                return false;
            }
        }
    }
    return validate_extra_sni_certs(cfg, total_sni);
}

fn validate_control(ctrl: const config::ControlConfig&) -> bool {
    guard config::is_valid_bind_host(ctrl.bind_host[..]) && ctrl.bind_port > 0 else {
        return false;
    }
    guard ctrl.bearer_token.len >= config::MIN_CONTROL_TOKEN_LEN else { return false; }
    let has_cert = ctrl.tls.cert_file.len > 0;
    let has_key = ctrl.tls.key_file.len > 0;
    guard has_cert == has_key else { return false; }
    if !config::is_loopback_bind_host(ctrl.bind_host[..]) && !ctrl.allow_insecure_http {
        guard has_cert && has_key else { return false; }
    }
    return true;
}

fn validate_acme_domain_slice(domains: const u8[..255][:]) -> bool {
    for &dom in domains {
        guard is_valid_acme_domain(dom[..]) else { return false; }
    }
    return true;
}

fn validate_acme(acme: const config::AcmeConfig&, extra_domains: const u8[..255][:]) -> bool {
    if !acme.enabled { return true; }
    let dir_url = acme.directory_url[..];
    let has_http_scheme = dir_url.starts_with("https://") || dir_url.starts_with("http://");
    guard has_http_scheme && dir_url.len > 8 else { return false; }
    guard config::is_valid_acme_email(acme.contact_email[..]) else { return false; }
    let total_doms = core::add_sat_i64(acme.domains.len, extra_domains.len);
    guard acme.storage_dir.len > 0 && total_doms > 0 &&
        total_doms <= config::MAX_ACME_DOMAINS else {
        return false;
    }
    guard validate_acme_domain_slice(acme.domains[..]) &&
        validate_acme_domain_slice(extra_domains) else {
        return false;
    }
    guard acme.accept_tos else { return false; }
    return acme.renew_before_days >= config::MIN_ACME_RENEW_DAYS &&
        acme.renew_before_days <= config::MAX_ACME_RENEW_DAYS;
}

fn validate_pool_health_check(hc: const config::HealthCheckConfig&) -> bool {
    guard hc.path.len <= 64 else { return false; }
    if !hc.enabled { return true; }
    guard hc.interval_ms > 0 && hc.timeout_ms > 0 && hc.timeout_ms <= hc.interval_ms else {
        return false;
    }
    guard hc.healthy_threshold > 0 && hc.unhealthy_threshold > 0 else { return false; }
    if hc.mode == config::HealthCheckMode.Tcp {
        return true;
    }
    guard hc.path.len > 0 && hc.path[0] == '/' else { return false; }
    return hc.expected_status >= 100 && hc.expected_status <= 599;
}

fn validate_pool_targets(targets: const config::TargetConfig[:]) -> bool {
    guard targets.len > 0 else { return false; }
    for i in targets.len {
        let t .= targets[i];
        guard t.id.len > 0 && t.host.len > 0 && t.host.len <= 128 && t.sni_host.len <= 128 &&
            t.port > 0 && t.weight >= 1 else {
            return false;
        }
        for j in i {
            let prev .= targets[j];
            if prev.id[..] == t.id[..] { return false; }
        }
    }
    return true;
}

fn is_valid_discovery_host(host: const u8[:]) -> bool {
    guard host.len > 0 && host.len <= 128 else { return false; }
    for b in host {
        guard core::is_ascii_vchar(b) &&
            b != '/' && b != '?' && b != '#' && b != '\\' && b != '@' && b != ',' else {
            return false;
        }
    }
    return true;
}

fn validate_dns_discovery(disc: const config::DnsDiscoveryConfig&) -> bool {
    if !disc.enabled { return true; }
    guard is_valid_discovery_host(disc.hostname[..]) else { return false; }
    guard disc.port > 0 else { return false; }
    guard disc.interval_ms >= config::MIN_DNS_DISCOVERY_INTERVAL_MS &&
        disc.interval_ms <= config::MAX_DNS_DISCOVERY_INTERVAL_MS else {
        return false;
    }
    guard disc.weight >= config::MIN_DNS_DISCOVERY_WEIGHT &&
        disc.weight <= config::MAX_DNS_DISCOVERY_WEIGHT else {
        return false;
    }
    guard disc.sni_host.len <= 128 else { return false; }
    if disc.sni_host.len > 0 {
        guard is_valid_discovery_host(disc.sni_host[..]) else { return false; }
    }
    return true;
}

inline fn validate_pool_outlier_and_retry(
    od: const config::OutlierDetectionConfig&,
    rb: const config::RetryBudgetConfig&,
) -> bool {
    guard od.consecutive_5xx >= 0 && od.max_ejection_percent >= 0 && od.max_ejection_percent <= 100 else {
        return false;
    }
    if od.enabled {
        guard od.consecutive_5xx >= 1 &&
            od.consecutive_5xx <= 10000 &&
            od.base_ejection_ms >= 100 &&
            od.base_ejection_ms <= 86400000 &&
            od.max_ejection_percent >= 1 else {
            return false;
        }
    }
    guard rb.max_retry_percent >= 0 && rb.max_retry_percent <= 100 && rb.min_concurrency >= 0 else {
        return false;
    }
    if rb.enabled {
        guard rb.min_concurrency <= 10000 && rb.window_ms >= 100 && rb.window_ms <= 3600000 else {
            return false;
        }
    }
    return true;
}

fn validate_pool(pool: const config::PoolConfig&) -> bool {
    guard pool.name.len > 0 && pool.max_fails >= 0 && pool.max_conns_per_target >= 1 else {
        return false;
    }
    guard pool.timeouts.connect_ms > 0 && pool.timeouts.read_ms > 0 &&
        pool.timeouts.write_ms > 0 && pool.timeouts.idle_ms > 0 else {
        return false;
    }
    if pool.policy == proxy::LbPolicy.ConsistentHash &&
        pool.hash_key.kind == config::HashKeyKind.None {
        return false;
    }
    if (pool.hash_key.kind == config::HashKeyKind.Header ||
        pool.hash_key.kind == config::HashKeyKind.Query) &&
        pool.hash_key.param.len == 0 {
        return false;
    }
    guard validate_pool_health_check(pool.health_check) else { return false; }
    guard validate_pool_outlier_and_retry(pool.outlier_detection, pool.retry_budget) else {
        return false;
    }
    if pool.discovery.enabled {
        guard validate_dns_discovery(pool.discovery) else { return false; }
        return pool.targets.len == 0 || validate_pool_targets(pool.targets[..]);
    }
    if pool.dynamic_targets {
        return pool.targets.len == 0 || validate_pool_targets(pool.targets[..]);
    }
    return validate_pool_targets(pool.targets[..]);
}

fn validate_pools(pools: const config::PoolConfig[:]) -> bool {
    guard pools.len > 0 && pools.len <= config::MAX_POOLS else { return false; }
    for i in pools.len {
        let p .= pools[i];
        guard validate_pool(p) else { return false; }
        for j in i {
            let prev .= pools[j];
            if prev.name[..] == p.name[..] { return false; }
        }
    }
    return true;
}

inline fn pool_exists(pools: const config::PoolConfig[:], name: const u8[:]) -> bool {
    for &p in pools {
        if p.name[..] == name { return true; }
    }
    return false;
}

fn validate_single_route(
    rt:    const config::RouteConfig&,
    pools: const config::PoolConfig[:],
) -> bool {
    guard rt.name.len > 0 && rt.host.len > 0 && rt.pool.len > 0 else { return false; }
    guard rt.path_prefix.len > 0 && rt.path_prefix[0] == '/' else { return false; }
    if rt.strip_prefix.len > 0 && rt.strip_prefix[0] != '/' { return false; }
    guard pool_exists(pools, rt.pool[..]) && rt.max_body_bytes >= 0 else { return false; }
    if rt.rate_limit.enabled && (rt.rate_limit.rps <= 0 || rt.rate_limit.burst <= 0) {
        return false;
    }
    return rt.retry_idempotent_on_connect_fail <= config::MAX_RETRY_CONNECT_FAIL;
}

fn validate_routes(
    routes: const config::RouteConfig[:],
    pools:  const config::PoolConfig[:],
) -> bool {
    guard routes.len > 0 && routes.len <= config::MAX_ROUTES else { return false; }
    for &rt in routes {
        guard validate_single_route(rt, pools) else { return false; }
    }
    return true;
}

fn validate_runtime_limits(rt: const config::RuntimeConfig&) -> bool {
    guard rt.max_conns_per_worker >= 1 &&
        rt.max_conns_per_worker <= config::MAX_CONNS_PER_WORKER_LIMIT else {
        return false;
    }
    guard rt.max_conns_per_ip >= 0 &&
        rt.max_conns_per_ip <= config::MAX_CONNS_PER_WORKER_LIMIT else {
        return false;
    }
    guard rt.max_header_bytes >= 1 &&
        rt.max_header_bytes <= config::MAX_HEADER_BYTES_LIMIT else {
        return false;
    }
    guard rt.max_uri_bytes >= 1 && rt.max_uri_bytes <= config::MAX_URI_BYTES_LIMIT else {
        return false;
    }
    guard rt.max_header_value_bytes >= 1 &&
        rt.max_header_value_bytes <= config::MAX_HEADER_VALUE_BYTES_LIMIT else {
        return false;
    }
    guard rt.tls_handshake_timeout_ms >= config::MIN_TLS_HANDSHAKE_TIMEOUT_MS &&
        rt.tls_handshake_timeout_ms <= config::MAX_TLS_HANDSHAKE_TIMEOUT_MS else {
        return false;
    }
    guard rt.min_body_rate_bps <= config::MAX_BODY_RATE_BPS_LIMIT &&
        rt.body_rate_window_ms >= config::MIN_BODY_RATE_WINDOW_MS &&
        rt.body_rate_window_ms <= config::MAX_BODY_RATE_WINDOW_MS &&
        rt.max_body_timeout_ms <= config::MAX_BODY_TIMEOUT_MS_LIMIT else {
        return false;
    }
    guard rt.early_response_drain_bytes >= 0 &&
        rt.early_response_drain_bytes <= config::MAX_EARLY_RESPONSE_DRAIN_BYTES else {
        return false;
    }
    guard rt.compression.min_bytes >= 0 &&
        rt.compression.level >= config::MIN_COMPRESSION_LEVEL &&
        rt.compression.level <= config::MAX_COMPRESSION_LEVEL else {
        return false;
    }
    return true;
}

fn validate_runtime(rt: const config::RuntimeConfig&) -> bool {
    if rt.node_id.len > 0 {
        guard is_valid_node_id(rt.node_id[..]) else { return false; }
    }
    guard rt.workers >= config::MIN_WORKERS && rt.workers <= config::MAX_WORKERS else {
        return false;
    }
    guard rt.drain_timeout_sec >= 1 && validate_runtime_limits(rt) else { return false; }
    guard rt.via_pseudonym.len > 0 && is_valid_log_level(rt.log_level[..]) else {
        return false;
    }
    for b in rt.via_pseudonym[..] {
        guard core::is_tchar(b) else { return false; }
    }
    for b in rt.log_path[..] {
        guard b >= 0x20 && b != 0x7F else { return false; }
    }
    for b in rt.maintenance_html_file[..] {
        guard b >= 0x20 && b != 0x7F else { return false; }
    }
    return true;
}

fn listener_name_exists(listeners: const config::ListenerConfig[:], name: const u8[:]) -> bool {
    for &l in listeners {
        if l.name[..] == name { return true; }
    }
    return false;
}

fn validate_sni_passthrough_routes(cfg: const config::EdgeConfig&) -> bool {
    guard cfg.sni_passthrough.len <= config::MAX_SNI_PASSTHROUGH_ROUTES else { return false; }
    for &pt in cfg.sni_passthrough {
        guard is_valid_sni_passthrough_domain(pt.domain[..]) else { return false; }
        guard pt.pool.len > 0 && pool_exists(cfg.pools[..], pt.pool[..]) else { return false; }
        if pt.listener_name.len > 0 {
            guard listener_name_exists(cfg.listeners[..], pt.listener_name[..]) else {
                return false;
            }
        }
    }
    return true;
}

fn validate_tcp_listener_pool_ref(
    l:     const config::ListenerConfig&,
    pools: const config::PoolConfig[:],
) -> bool {
    return l.tcp_pool.len == 0 || pool_exists(pools, l.tcp_pool[..]);
}

fn validate_tcp_listeners_and_routes(cfg: const config::EdgeConfig&) -> bool {
    guard validate_sni_passthrough_routes(cfg) else { return false; }
    var has_l7_listener = false;
    for &l in cfg.listeners {
        if l.protocol == config::ListenerProtocol.Tcp {
            guard validate_tcp_listener_pool_ref(l, cfg.pools[..]) else { return false; }
        } else {
            has_l7_listener = true;
        }
    }
    if has_l7_listener || cfg.routes.len > 0 {
        return validate_routes(cfg.routes[..], cfg.pools[..]);
    }
    return true;
}
