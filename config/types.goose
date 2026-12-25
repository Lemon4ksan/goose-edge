// SPDX-License-Identifier: Apache-2.0

// Core configuration schemas, limits, secret zeroization, and scalar parsers for goose-edge.
namespace config;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.5.0";

namespace core = wing_core;
namespace proxy = wing_proxy;
namespace tls = wing_tls;

const MAX_LISTENERS:                  i64 = 16;
const MAX_INLINE_SNI_CERTS:           i64 = 32;
const MAX_SNI_CERTS:                  i64 = 2048;
const MAX_ALPN_PROTOCOLS:             i64 = 4;
const MAX_TRUSTED_PROXIES:            i64 = 16;
const MAX_INLINE_ACME_DOMAINS:        i64 = 32;
const MAX_ACME_DOMAINS:               i64 = 2048;
const MAX_SNI_PASSTHROUGH_ROUTES:     i64 = 1024;
const MAX_POOLS:                      i64 = 16;
const MAX_TARGETS_PER_POOL:           i64 = 16;
const MAX_ROUTES:                     i64 = 64;
const MIN_CONTROL_TOKEN_LEN:          i64 = 16;
const MIN_WORKERS:                    i32 = 1;
const MAX_WORKERS:                    i32 = 32;
const MAX_CONNS_PER_WORKER_LIMIT:     i32 = 65536;
const MAX_HEADER_BYTES_LIMIT:         i64 = 65536;
const MAX_URI_BYTES_LIMIT:            i64 = 8192;
const MAX_HEADER_VALUE_BYTES_LIMIT:   i64 = 32768;
const MIN_TLS_HANDSHAKE_TIMEOUT_MS:   u64 = 500;
const MAX_TLS_HANDSHAKE_TIMEOUT_MS:   u64 = 60000;
const MAX_BODY_RATE_BPS_LIMIT:        u64 = 104857600;
const MIN_BODY_RATE_WINDOW_MS:        u64 = 1000;
const MAX_BODY_RATE_WINDOW_MS:        u64 = 300000;
const MAX_BODY_TIMEOUT_MS_LIMIT:      u64 = 3600000;
const MAX_EARLY_RESPONSE_DRAIN_BYTES: i64 = 67108864;
const MIN_COMPRESSION_LEVEL:          i32 = 1;
const MAX_COMPRESSION_LEVEL:          i32 = 9;
const MAX_RETRY_CONNECT_FAIL:         u8  = 2;
const MIN_ACME_RENEW_DAYS:            u32 = 1;
const MAX_ACME_RENEW_DAYS:            u32 = 89;
const MAX_ACME_CONTACT_LEN:           i64 = 128;
const MAX_DOMAIN_NAME_LEN:            i64 = 253;
const MIN_DNS_DISCOVERY_INTERVAL_MS:  u64 = 500;
const MAX_DNS_DISCOVERY_INTERVAL_MS:  u64 = 300000;
const MIN_DNS_DISCOVERY_WEIGHT:       u16 = 1;
const MAX_DNS_DISCOVERY_WEIGHT:       u16 = 1000;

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

struct ListenerTlsConfig {
    cert_file: u8[..256] = [],
    key_file:  u8[..256] = [],
}

enum AcmeChallengeType {
    Http01,
    TlsAlpn01,
}

enum TlsBackendPolicy {
    Auto,
    OpenSsl,
    Pure,
}

enum ClientAuthMode {
    None,
    Required,
}

struct CompressionConfig {
    enabled:   bool = false,
    gzip:      bool = true,
    zstd:      bool = true,
    min_bytes: i64  = 1024,
    level:     i32  = 3,
}

struct SniCertConfig {
    domain:                          u8[..255]      = [],
    cert_file:                       u8[..256]      = [],
    key_file:                        u8[..256]      = [],
    client_ca_file:                  u8[..256]      = [],
    client_auth:                     ClientAuthMode = ClientAuthMode.None,
    has_client_auth_override:        bool           = false,
    client_cert_header:              bool           = false,
    has_client_cert_header_override: bool           = false,
}

struct ExtraSniCertConfig {
    listener_idx:                    i32            = -1,
    domain:                          u8[..255]      = [],
    cert_file:                       u8[..256]      = [],
    key_file:                        u8[..256]      = [],
    client_ca_file:                  u8[..256]      = [],
    client_auth:                     ClientAuthMode = ClientAuthMode.None,
    has_client_auth_override:        bool           = false,
    client_cert_header:              bool           = false,
    has_client_cert_header_override: bool           = false,
}

struct SniPassthroughRoute {
    listener_name:     u8[..64]  = [],
    domain:            u8[..255] = [],
    pool:              u8[..64]  = [],
    proxy_protocol_v2: bool      = false,
}

struct ListenerConfig {
    name:                     u8[..64]            = [],
    bind_host:                u8[..64]            = "0.0.0.0",
    bind_port:                u16                 = 0,
    protocol:                 ListenerProtocol    = ListenerProtocol.Http,
    redirect_to_https:        bool                = false,
    tls:                      ListenerTlsConfig   = ListenerTlsConfig { .. },
    sni_certs:                SniCertConfig[..32] = [],
    acme_enabled:             bool                = false,
    enable_h2:                bool                = true,
    enable_h3:                bool                = true,
    alpn_protocols:           u8[..16][..4]       = [],
    tcp_pool:                 u8[..64]            = [],
    proxy_protocol_v2:        bool                = false,
    accept_proxy_protocol_v2: bool                = false,
    trusted_proxies:          u8[..64][..16]      = [],
    strict_sni_host:          bool                = true,
    tls_min_version:          tls::TlsMinVersion  = tls::TlsMinVersion.Tls13,
    tls_enable_mlkem:         bool                = true,
    tls_backend:              TlsBackendPolicy    = TlsBackendPolicy.Auto,
    tls_require_mlkem:        bool                = false,
    client_ca_file:           u8[..256]           = [],
    client_auth:              ClientAuthMode      = ClientAuthMode.None,
    client_cert_header:       bool                = false,
}

struct ControlConfig {
    bind_host:           u8[..64]          = "127.0.0.1",
    bind_port:           u16               = 9090,
    bearer_token:        u8[..256]         = [],
    allow_insecure_http: bool              = false,
    tls:                 ListenerTlsConfig = ListenerTlsConfig { .. },
}

struct AcmeConfig {
    enabled:           bool              = false,
    challenge_type:    AcmeChallengeType = AcmeChallengeType.Http01,
    directory_url:     u8[..256]         = [],
    contact_email:     u8[..256]         = [],
    storage_dir:       u8[..256]         = [],
    domains:           u8[..255][..32]   = [],
    renew_before_days: u32               = 30,
    accept_tos:        bool              = false,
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

struct DnsDiscoveryConfig {
    enabled:     bool      = false,
    hostname:    u8[..128] = [],
    port:        u16       = 0,
    interval_ms: u64       = 5000,
    weight:      u16       = 1,
    use_tls:     bool      = false,
    sni_host:    u8[..128] = [],
}

struct TargetConfig {
    id:       u8[..64]  = [],
    host:     u8[..128] = [],
    port:     u16       = 0,
    weight:   u16       = 1,
    use_tls:  bool      = false,
    sni_host: u8[..128] = [],
}

struct OutlierDetectionConfig {
    enabled:              bool = false,
    consecutive_5xx:      i32  = 5,
    base_ejection_ms:     u64  = 30000,
    max_ejection_percent: i32  = 50,
}

struct RetryBudgetConfig {
    enabled:           bool = false,
    max_retry_percent: i32  = 20,
    min_concurrency:   i32  = 3,
    window_ms:         u64  = 10000,
}

struct PoolConfig {
    name:                 u8[..64]               = [],
    policy:               proxy::LbPolicy        = proxy::LbPolicy.RoundRobin,
    hash_key:             HashKeySpec            = HashKeySpec { .. },
    max_fails:            i32                    = 3,
    max_conns_per_target: i32                    = 256,
    timeouts:             PoolTimeouts           = PoolTimeouts { .. },
    health_check:         HealthCheckConfig      = HealthCheckConfig { .. },
    outlier_detection:    OutlierDetectionConfig = OutlierDetectionConfig { .. },
    retry_budget:         RetryBudgetConfig      = RetryBudgetConfig { .. },
    discovery:            DnsDiscoveryConfig     = DnsDiscoveryConfig { .. },
    dynamic_targets:      bool                   = false,
    targets:              TargetConfig[..16]     = [],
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
    node_id:                    u8[..64]          = [],
    workers:                    i32               = 4,
    max_conns_per_worker:       i32               = 512,
    max_conns_per_ip:           i32               = 0,
    drain_timeout_sec:          i32               = 30,
    max_header_bytes:           i64               = 32768,
    max_uri_bytes:              i64               = 8192,
    max_header_value_bytes:     i64               = 32768,
    tls_handshake_timeout_ms:   u64               = 15000,
    min_body_rate_bps:          u64               = 512,
    body_rate_window_ms:        u64               = 10000,
    max_body_timeout_ms:        u64               = 20000,
    early_response_drain_bytes: i64               = 1048576,
    compression:                CompressionConfig = CompressionConfig { .. },
    trust_xff:                  bool              = false,
    via_pseudonym:              u8[..32]          = "goose-edge",
    log_level:                  u8[..16]          = "info",
    log_path:                   u8[..256]         = [],
    maintenance_html_file:      u8[..256]         = [],
}

root struct EdgeConfig {
    listeners:          ListenerConfig[>..<]      = [],
    extra_sni_certs:    ExtraSniCertConfig[>..<]  = [],
    sni_passthrough:    SniPassthroughRoute[>..<] = [],
    control:            ControlConfig             = ControlConfig { .. },
    acme:               AcmeConfig                = AcmeConfig { .. },
    extra_acme_domains: u8[..255][>..<]           = [],
    pools:              PoolConfig[>..<]          = [],
    routes:             RouteConfig[>..<]         = [],
    runtime:            RuntimeConfig             = RuntimeConfig { .. },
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
    cfg.extra_sni_certs.clear();
    cfg.sni_passthrough.clear();
    cfg.control = ControlConfig { .. };
    cfg.acme = AcmeConfig { .. };
    cfg.extra_acme_domains.clear();
    cfg.pools.clear();
    cfg.routes.clear();
    cfg.runtime = RuntimeConfig { .. };
}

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

fn is_valid_bind_host(host: const u8[:]) -> bool {
    guard host.len > 0 else { return false; }
    if host.eq_ascii_fold("localhost") { return true; }
    let _, ok = core::parse_ip_addr(host);
    return ok;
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

inline fn is_valid_http_field_name(name: const u8[:]) -> bool {
    guard name.len > 0 else { return false; }
    for b in name {
        if !core::is_tchar(b) { return false; }
    }
    return true;
}

inline fn is_valid_query_param_name(name: const u8[:]) -> bool {
    guard name.len > 0 else { return false; }
    for b in name {
        if b <= 0x20 || b >= 0x7F || b == '&' || b == '=' || b == '#' { return false; }
    }
    return true;
}

inline fn listener_requires_mtls(
    l:     const ListenerConfig&,
    l_idx: i32,
    extra: const ExtraSniCertConfig[:],
) -> bool {
    if l.client_auth == ClientAuthMode.Required { return true; }
    for &sc in l.sni_certs {
        if sc.has_client_auth_override && sc.client_auth == ClientAuthMode.Required {
            return true;
        }
    }
    for &ex in extra {
        if ex.listener_idx == l_idx &&
            ex.has_client_auth_override &&
            ex.client_auth == ClientAuthMode.Required {
            return true;
        }
    }
    return false;
}

inline fn listener_allows_h3(
    l:     const ListenerConfig&,
    l_idx: i32,
    extra: const ExtraSniCertConfig[:],
) -> bool {
    return l.protocol == ListenerProtocol.Https &&
        l.enable_h3 &&
        !listener_requires_mtls(l, l_idx, extra);
}

// Parses a consistent-hash key source (`"client_ip"`, `"header:<Name>"`, `"query:<Param>"`, `"path"`).
//
// Example:
//   raw = "header:X-Tenant-Id"
//   returns: HashKeySpec { kind: HashKeyKind.Header, param: "X-Tenant-Id" }, true
fn parse_hash_key_source(raw: const u8[:]) -> HashKeySpec, bool {
    var spec = HashKeySpec { .. };
    if raw.len == 0 || raw.eq_ascii_fold("none") {
        return spec, true;
    }
    if raw.eq_ascii_fold("client_ip") {
        spec.kind = HashKeyKind.ClientIp;
        return spec, true;
    }
    if raw.eq_ascii_fold("path") {
        spec.kind = HashKeyKind.Path;
        return spec, true;
    }
    let hdr_name, is_hdr = raw.strip_prefix_fold("header:");
    if is_hdr {
        guard hdr_name.len > 0 && is_valid_http_field_name(hdr_name) else { return spec, false; }
        guard spec.param.try_set(hdr_name) else { return spec, false; }
        spec.kind = HashKeyKind.Header;
        return spec, true;
    }
    let q_name, is_q = raw.strip_prefix_fold("query:");
    if is_q {
        guard q_name.len > 0 && is_valid_query_param_name(q_name) else { return spec, false; }
        guard spec.param.try_set(q_name) else { return spec, false; }
        spec.kind = HashKeyKind.Query;
        return spec, true;
    }
    return spec, false;
}
