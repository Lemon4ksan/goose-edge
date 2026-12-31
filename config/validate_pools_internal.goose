// SPDX-License-Identifier: Apache-2.0

// Pool validation for goose-edge configuration.
namespace config_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import .types;
import .validate_core_internal;

namespace core = wing_core;
namespace proxy = wing_proxy;

abortfree fn validate_pool_health_check(hc: const config::HealthCheckConfig&) -> bool {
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

abortfree fn validate_pool_targets(targets: const config::TargetConfig[:]) -> bool {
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
        guard goose_core::is_ascii_vchar(b) &&
            b != '/' && b != '?' && b != '#' && b != '\\' && b != '@' && b != ',' else {
            return false;
        }
    }
    return true;
}

abortfree fn validate_dns_discovery(disc: const config::DnsDiscoveryConfig&) -> bool {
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

abortfree fn validate_pool(pool: const config::PoolConfig&) -> bool {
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

abortfree fn validate_pools(pools: const config::PoolConfig[:]) -> bool {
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
