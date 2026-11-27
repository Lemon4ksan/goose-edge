// SPDX-License-Identifier: Apache-2.0

// Strongly typed bounded configuration schema for goose-edge.
namespace config;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";

const MAX_LISTENERS:                 i64 = 16;
const MAX_SNI_CERTS:                 i64 = 32;
const MAX_ALPN_PROTOCOLS:            i64 = 4;
const MAX_ACME_DOMAINS:              i64 = 32;
const MAX_POOLS:                     i64 = 16;
const MAX_TARGETS_PER_POOL:          i64 = 16;
const MAX_ROUTES:                    i64 = 64;
const MIN_CONTROL_TOKEN_LEN:         i64 = 16;
const MIN_WORKERS:                   i32 = 1;
const MAX_WORKERS:                   i32 = 32;
const MAX_CONNS_PER_WORKER_LIMIT:    i32 = 65536;
const MAX_HEADER_BYTES_LIMIT:        i64 = 8192;
const MAX_RETRY_CONNECT_FAIL:        u8  = 2;
const MIN_ACME_RENEW_DAYS:           u32 = 1;
const MAX_ACME_RENEW_DAYS:           u32 = 89;
const MAX_ACME_CONTACT_LEN:          i64 = 128;
const MAX_DOMAIN_NAME_LEN:           i64 = 253;
const MIN_DNS_DISCOVERY_INTERVAL_MS: u64 = 500;
const MAX_DNS_DISCOVERY_INTERVAL_MS: u64 = 300000;
const MIN_DNS_DISCOVERY_WEIGHT:      u16 = 1;
const MAX_DNS_DISCOVERY_WEIGHT:      u16 = 1000;

enum ListenerProtocol {
    Http,
    Https,
    Tcp,
}

enum HealthCheckMode {
    Http,
    Tcp,
}

enum HashKeyKind {
    None,
    ClientIp,
    Header,
    Query,
    Path,
}

struct HashKeySpec {
    kind:  HashKeyKind = HashKeyKind.None,
    param: u8[..128]   = [],
}

struct SniCertConfig {
    domain:    u8[..255] = [],
    cert_file: u8[..256] = [],
    key_file:  u8[..256] = [],
}

struct ListenerTlsConfig {
    cert_file: u8[..256] = [],
    key_file:  u8[..256] = [],
}

struct ListenerConfig {
    name:              u8[..64]            = [],
    bind_host:         u8[..64]            = "0.0.0.0",
    bind_port:         u16                 = 0,
    protocol:          ListenerProtocol    = ListenerProtocol.Http,
    redirect_to_https: bool                = false,
    tls:               ListenerTlsConfig   = ListenerTlsConfig { .. },
    sni_certs:         SniCertConfig[..32] = [],
    acme_enabled:      bool                = false,
    enable_h2:         bool                = true,
    enable_h3:         bool                = true,
    alpn_protocols:    u8[..16][..4]       = [],
    tcp_pool:          u8[..64]            = [],
    proxy_protocol_v2: bool                = false,
}

struct ControlConfig {
    bind_host:           u8[..64]          = "127.0.0.1",
    bind_port:           u16               = 9090,
    bearer_token:        u8[..256]         = [],
    allow_insecure_http: bool              = false,
    tls:                 ListenerTlsConfig = ListenerTlsConfig { .. },
}

struct AcmeConfig {
    enabled:           bool            = false,
    directory_url:     u8[..256]       = [],
    contact_email:     u8[..256]       = [],
    storage_dir:       u8[..256]       = [],
    domains:           u8[..255][..32] = [],
    renew_before_days: u32             = 30,
    accept_tos:        bool            = false,
}

struct PoolTimeouts {
    connect_ms: u64 = 3000,
    read_ms:    u64 = 15000,
    write_ms:   u64 = 15000,
    idle_ms:    u64 = 60000,
}

struct HealthCheckConfig {
    enabled:             bool            = true,
    mode:                HealthCheckMode = HealthCheckMode.Http,
    path:                u8[..64]        = "/healthz",
    interval_ms:         u64             = 5000,
    timeout_ms:          u64             = 2000,
    healthy_threshold:   u32             = 2,
    unhealthy_threshold: u32             = 3,
    expected_status:     u16             = 200,
}

struct TargetConfig {
    id:       u8[..64]  = [],
    host:     u8[..128] = [],
    port:     u16       = 0,
    weight:   u16       = 1,
    use_tls:  bool      = false,
    sni_host: u8[..128] = [],
}

struct DnsDiscoveryConfig {
    enabled:     bool      = false,
    hostname:    u8[..128] = [],
    port:        u16       = 0,
    interval_ms: u64       = 5000,
    weight:      u16       = 1,
    use_tls:     bool      = false,
    sni_host:    u8[..128] = [],
}

struct PoolConfig {
    name:                 u8[..64]           = [],
    policy:               proxy::LbPolicy    = proxy::LbPolicy.RoundRobin,
    hash_key:             HashKeySpec        = HashKeySpec { .. },
    max_fails:            i32                = 3,
    max_conns_per_target: i32                = 256,
    timeouts:             PoolTimeouts       = PoolTimeouts { .. },
    health_check:         HealthCheckConfig  = HealthCheckConfig { .. },
    discovery:            DnsDiscoveryConfig = DnsDiscoveryConfig { .. },
    dynamic_targets:      bool               = false,
    targets:              TargetConfig[..16] = [],
}

struct RateLimitConfig {
    enabled: bool = false,
    rps:     u64  = 0,
    burst:   u64  = 0,
}

struct RouteConfig {
    name:                             u8[..64]        = [],
    host:                             u8[..255]       = "*",
    path_prefix:                      u8[..255]       = "/",
    strip_prefix:                     u8[..255]       = [],
    pool:                             u8[..64]        = [],
    preserve_host:                    bool            = false,
    allow_websocket:                  bool            = false,
    disable_response_buffering:       bool            = false,
    max_body_bytes:                   i64             = 1048576,
    rate_limit:                       RateLimitConfig = RateLimitConfig { .. },
    retry_idempotent_on_connect_fail: u8              = 1,
}

struct RuntimeConfig {
    node_id:               u8[..64]  = [],
    workers:               i32       = 4,
    max_conns_per_worker:  i32       = 512,
    drain_timeout_sec:     i32       = 30,
    max_header_bytes:      i64       = 8192,
    trust_xff:             bool      = false,
    via_pseudonym:         u8[..32]  = "goose-edge",
    log_level:             u8[..16]  = "info",
    log_path:              u8[..256] = [],
    maintenance_html_file: u8[..256] = [],
}

root struct EdgeConfig {
    listeners: ListenerConfig[>..<] = [],
    control:   ControlConfig        = ControlConfig { .. },
    acme:      AcmeConfig           = AcmeConfig { .. },
    pools:     PoolConfig[>..<]     = [],
    routes:    RouteConfig[>..<]    = [],
    runtime:   RuntimeConfig        = RuntimeConfig { .. },
}

// Wipes sensitive token material from `cfg` in constant-time-safe fashion and clears slices.
fn zeroize_config_secrets(cfg: EdgeConfig&) {
    core::secure_zeroize_slice(cfg.control.bearer_token[..]);
    cfg.control.bearer_token.clear();
}

// Resets `cfg` in place to default values after zeroizing secrets.
fn reset_edge_config(cfg: EdgeConfig&) {
    zeroize_config_secrets(cfg);
    cfg.listeners.clear();
    cfg.control = ControlConfig { .. };
    cfg.acme = AcmeConfig { .. };
    cfg.pools.clear();
    cfg.routes.clear();
    cfg.runtime = RuntimeConfig { .. };
}
