// SPDX-License-Identifier: Apache-2.0

// Strict semantic and security validation for goose-edge configuration.
namespace config;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import .types;

fn is_loopback_bind_host(host: const u8[:]) -> bool {
    guard host.len > 0 else { return false; }
    if host.eq_ascii_fold("localhost") { return true; }
    let ip, ok = core::parse_ip_addr(host);
    guard ok else { return false; }
    if ip.family == core::IpFamily.V4 {
        return ip.bytes[0] == 127;
    }
    if ip.family == core::IpFamily.V6 {
        for i in 15 {
            if ip.bytes[i] != 0 { return false; }
        }
        return ip.bytes[15] == 1;
    }
    return false;
}

fn is_valid_alpn_protocol(proto: const u8[:]) -> bool {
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

fn is_valid_bind_host(host: const u8[:]) -> bool {
    guard host.len > 0 else { return false; }
    if host.eq_ascii_fold("localhost") { return true; }
    let _, ok = core::parse_ip_addr(host);
    return ok;
}

fn validate_listener(l: const ListenerConfig&, acme: const AcmeConfig&) -> bool {
    guard l.name.len > 0 && is_valid_bind_host(l.bind_host[..]) && l.bind_port > 0 else {
        return false;
    }
    let has_cert = l.tls.cert_file.len > 0;
    let has_key = l.tls.key_file.len > 0;
    guard has_cert == has_key else { return false; }
    if l.protocol == ListenerProtocol.Tcp {
        guard l.tcp_pool.len > 0 && !l.redirect_to_https && !l.acme_enabled else { return false; }
        return !has_cert && l.sni_certs.len == 0;
    }
    guard l.tcp_pool.len == 0 && !l.proxy_protocol_v2 else { return false; }
    if l.protocol == ListenerProtocol.Https && l.redirect_to_https {
        return false;
    }
    if l.protocol == ListenerProtocol.Https && !has_cert {
        guard l.acme_enabled && acme.enabled && acme.domains.len > 0 else { return false; }
    }
    for &sni in l.sni_certs {
        guard sni.domain.len > 0 && sni.cert_file.len > 0 && sni.key_file.len > 0 else {
            return false;
        }
    }
    for &alpn in l.alpn_protocols {
        guard is_valid_alpn_protocol(alpn[..]) else { return false; }
    }
    return true;
}

fn validate_listeners(listeners: const ListenerConfig[:], acme: const AcmeConfig&) -> bool {
    guard listeners.len > 0 && listeners.len <= MAX_LISTENERS else { return false; }
    for &l, i in listeners {
        guard validate_listener(l, acme) else { return false; }
        for j in i {
            if listeners[j].name[..] == l.name[..] { return false; }
            if listeners[j].bind_port == l.bind_port &&
               listeners[j].bind_host[..].eq_ascii_fold(l.bind_host[..]) {
                return false;
            }
        }
    }
    return true;
}

fn validate_control(ctrl: const ControlConfig&) -> bool {
    guard is_valid_bind_host(ctrl.bind_host[..]) && ctrl.bind_port > 0 else { return false; }
    guard ctrl.bearer_token.len >= MIN_CONTROL_TOKEN_LEN else { return false; }
    let has_cert = ctrl.tls.cert_file.len > 0;
    let has_key = ctrl.tls.key_file.len > 0;
    guard has_cert == has_key else { return false; }
    if !is_loopback_bind_host(ctrl.bind_host[..]) && !ctrl.allow_insecure_http {
        guard has_cert && has_key else { return false; }
    }
    return true;
}

fn is_valid_acme_domain(dom: const u8[:]) -> bool {
    guard dom.len > 0 && dom.len <= MAX_DOMAIN_NAME_LEN else { return false; }
    guard dom.contains_byte('.') && !dom.contains_byte('*') else { return false; }
    guard !dom.eq_ascii_fold("account") else { return false; }
    return tls::validate_san_dns_name(dom);
}

fn is_valid_acme_email(email: const u8[:]) -> bool {
    guard email.len > 0 && email.len <= MAX_ACME_CONTACT_LEN else { return false; }
    guard email.validate_utf8() &&
        core::swar_find_ctl(email) == email.len &&
        !email.contains_byte(0x7F) &&
        !email.contains_byte(' ') else {
        return false;
    }
    let local, domain, ok_at = email.split_once_byte('@');
    return ok_at && local.len > 0 && domain.len > 0 && !domain.contains_byte('@');
}

fn validate_acme(acme: const AcmeConfig&) -> bool {
    if !acme.enabled { return true; }
    let dir_url = acme.directory_url[..];
    let has_http_scheme = dir_url.starts_with("https://") || dir_url.starts_with("http://");
    guard has_http_scheme && dir_url.len > 8 else { return false; }
    guard is_valid_acme_email(acme.contact_email[..]) else { return false; }
    guard acme.storage_dir.len > 0 && acme.domains.len > 0 else { return false; }
    for &dom in acme.domains {
        guard is_valid_acme_domain(dom[..]) else { return false; }
    }
    guard acme.accept_tos else { return false; }
    return acme.renew_before_days >= MIN_ACME_RENEW_DAYS &&
        acme.renew_before_days <= MAX_ACME_RENEW_DAYS;
}

fn validate_pool_health_check(hc: const HealthCheckConfig&) -> bool {
    guard hc.path.len <= 64 else { return false; }
    if !hc.enabled { return true; }
    guard hc.interval_ms > 0 && hc.timeout_ms > 0 && hc.timeout_ms <= hc.interval_ms else {
        return false;
    }
    guard hc.healthy_threshold > 0 && hc.unhealthy_threshold > 0 else { return false; }
    if hc.mode == HealthCheckMode.Tcp {
        return true;
    }
    guard hc.path.len > 0 && hc.path[0] == '/' else { return false; }
    return hc.expected_status >= 100 && hc.expected_status <= 599;
}

fn validate_pool_targets(targets: const TargetConfig[:]) -> bool {
    guard targets.len > 0 else { return false; }
    for &t, i in targets {
        guard t.id.len > 0 && t.host.len > 0 && t.host.len <= 128 && t.sni_host.len <= 128 &&
            t.port > 0 && t.weight >= 1 else {
            return false;
        }
        for j in i {
            if targets[j].id[..] == t.id[..] { return false; }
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

fn validate_dns_discovery(disc: const DnsDiscoveryConfig&) -> bool {
    if !disc.enabled { return true; }
    guard is_valid_discovery_host(disc.hostname[..]) else { return false; }
    guard disc.port > 0 else { return false; }
    guard disc.interval_ms >= MIN_DNS_DISCOVERY_INTERVAL_MS &&
        disc.interval_ms <= MAX_DNS_DISCOVERY_INTERVAL_MS else {
        return false;
    }
    guard disc.weight >= MIN_DNS_DISCOVERY_WEIGHT &&
        disc.weight <= MAX_DNS_DISCOVERY_WEIGHT else {
        return false;
    }
    guard disc.sni_host.len <= 128 else { return false; }
    if disc.sni_host.len > 0 {
        guard is_valid_discovery_host(disc.sni_host[..]) else { return false; }
    }
    return true;
}

fn validate_pool(pool: const PoolConfig&) -> bool {
    guard pool.name.len > 0 && pool.max_fails >= 0 && pool.max_conns_per_target >= 1 else {
        return false;
    }
    guard pool.timeouts.connect_ms > 0 && pool.timeouts.read_ms > 0 &&
        pool.timeouts.write_ms > 0 && pool.timeouts.idle_ms > 0 else {
        return false;
    }
    if pool.policy == proxy::LbPolicy.ConsistentHash && pool.hash_key.kind == HashKeyKind.None {
        return false;
    }
    if (pool.hash_key.kind == HashKeyKind.Header || pool.hash_key.kind == HashKeyKind.Query) &&
       pool.hash_key.param.len == 0 {
        return false;
    }
    guard validate_pool_health_check(pool.health_check) else { return false; }
    if pool.discovery.enabled {
        guard validate_dns_discovery(pool.discovery) else { return false; }
        return pool.targets.len == 0 || validate_pool_targets(pool.targets[..]);
    }
    if pool.dynamic_targets {
        return pool.targets.len == 0 || validate_pool_targets(pool.targets[..]);
    }
    return validate_pool_targets(pool.targets[..]);
}

fn validate_pools(pools: const PoolConfig[:]) -> bool {
    guard pools.len > 0 && pools.len <= MAX_POOLS else { return false; }
    for &p, i in pools {
        guard validate_pool(p) else { return false; }
        for j in i {
            if pools[j].name[..] == p.name[..] { return false; }
        }
    }
    return true;
}

fn pool_exists(pools: const PoolConfig[:], name: const u8[:]) -> bool {
    for &p in pools {
        if p.name[..] == name { return true; }
    }
    return false;
}

fn validate_single_route(rt: const RouteConfig&, pools: const PoolConfig[:]) -> bool {
    guard rt.name.len > 0 && rt.host.len > 0 && rt.pool.len > 0 else { return false; }
    guard rt.path_prefix.len > 0 && rt.path_prefix[0] == '/' else { return false; }
    if rt.strip_prefix.len > 0 && rt.strip_prefix[0] != '/' { return false; }
    guard pool_exists(pools, rt.pool[..]) && rt.max_body_bytes >= 0 else { return false; }
    if rt.rate_limit.enabled && (rt.rate_limit.rps <= 0 || rt.rate_limit.burst <= 0) {
        return false;
    }
    return rt.retry_idempotent_on_connect_fail <= MAX_RETRY_CONNECT_FAIL;
}

fn validate_routes(routes: const RouteConfig[:], pools: const PoolConfig[:]) -> bool {
    guard routes.len > 0 && routes.len <= MAX_ROUTES else { return false; }
    for &rt in routes {
        guard validate_single_route(rt, pools) else { return false; }
    }
    return true;
}

fn validate_runtime(rt: const RuntimeConfig&) -> bool {
    if rt.node_id.len > 0 {
        guard is_valid_node_id(rt.node_id[..]) else { return false; }
    }
    guard rt.workers >= MIN_WORKERS && rt.workers <= MAX_WORKERS else { return false; }
    guard rt.max_conns_per_worker >= 1 && rt.max_conns_per_worker <= MAX_CONNS_PER_WORKER_LIMIT else {
        return false;
    }
    guard rt.drain_timeout_sec >= 1 else { return false; }
    guard rt.max_header_bytes >= 1 && rt.max_header_bytes <= MAX_HEADER_BYTES_LIMIT else {
        return false;
    }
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

fn validate_tcp_listeners_and_routes(cfg: const EdgeConfig&) -> bool {
    var has_l7_listener = false;
    for &l in cfg.listeners {
        if l.protocol == ListenerProtocol.Tcp {
            guard pool_exists(cfg.pools[..], l.tcp_pool[..]) else { return false; }
        } else {
            has_l7_listener = true;
        }
    }
    if has_l7_listener || cfg.routes.len > 0 {
        return validate_routes(cfg.routes[..], cfg.pools[..]);
    }
    return true;
}

// Validates semantic invariants, cross-references, and security bounds on `cfg`.
fn validate_config(cfg: const EdgeConfig&) -> bool {
    guard validate_listeners(cfg.listeners[..], cfg.acme) else { return false; }
    guard validate_control(cfg.control) else { return false; }
    guard validate_acme(cfg.acme) else { return false; }
    guard validate_pools(cfg.pools[..]) else { return false; }
    guard validate_tcp_listeners_and_routes(cfg) else { return false; }
    guard validate_runtime(cfg.runtime) else { return false; }
    return true;
}
