// SPDX-License-Identifier: Apache-2.0

// Core coordinator, snapshot, control-plane command, telemetry, and SNI types for goose-edge.
namespace state;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.5.0";
import config.config;

namespace auth = wing_auth;
namespace core = wing_core;
namespace proxy = wing_proxy;
namespace server = wing_server;

const SPSC_MSG_SNAPSHOT:        u32 = 1;
const SPSC_MSG_DRAIN_CHECK_REQ: u32 = 2;

const SNAPSHOT_MAGIC:           u32 = 0x47455331; // "GES1"
const SNAPSHOT_FORMAT_VERSION:  u16 = 6;
const MAX_ACME_CHALLENGES:      i64 = 32;
const MAX_ACME_ALPN_CHALLENGES: i64 = 64;
const MAX_SNI_CERT_ENTRIES:     i64 = 2048;
const MAX_SPSC_FRAME_BYTES:     i64 = 16777216;
const MIN_TARGET_WEIGHT:        i32 = 1;
const MAX_TARGET_WEIGHT:        i32 = 1000;

struct TargetStats {
    requests_total:      u64     = 0,
    status_2xx_total:    u64     = 0,
    status_4xx_total:    u64     = 0,
    status_5xx_total:    u64     = 0,
    rate_limited_total:  u64     = 0,
    active_conns:        i32     = 0,
    last_rtt_us:         u32     = 0,
    worker_active_conns: i32[32] = [0; 32],
}

struct PoolStats {
    requests_total:     u64 = 0,
    status_2xx_total:   u64 = 0,
    status_4xx_total:   u64 = 0,
    status_5xx_total:   u64 = 0,
    rate_limited_total: u64 = 0,
    active_conns:       i32 = 0,
    last_update_sec:    i64 = 0,
}

struct SniCertMeta {
    domain:         u8[..255] = [],
    cert_off:       i64       = 0,
    cert_len:       i64       = 0,
    key_off:        i64       = 0,
    key_len:        i64       = 0,
    not_after_unix: i64       = 0,
    listener_idx:   i32       = -1,
    is_default:     bool      = false,
    from_acme:      bool      = false,
}

struct AcmeAlpnCertMeta {
    domain:   u8[..255] = [],
    cert_off: i64       = 0,
    cert_len: i64       = 0,
    key_off:  i64       = 0,
    key_len:  i64       = 0,
}

enum SniCertKind {
    DefaultListener,
    StaticNamed,
    AcmeManaged,
}

struct SnapshotPool {
    name:                 u8[..64]                       = [],
    cluster:              proxy::UpstreamCluster         = proxy::UpstreamCluster { .. },
    target_ids:           u8[..64][..16]                 = [],
    hash_key:             config::HashKeySpec            = config::HashKeySpec { .. },
    max_conns_per_target: i32                            = 256,
    timeouts:             config::PoolTimeouts           = config::PoolTimeouts { .. },
    health_check:         config::HealthCheckConfig      = config::HealthCheckConfig { .. },
    outlier_detection:    config::OutlierDetectionConfig = config::OutlierDetectionConfig { .. },
    retry_budget:         config::RetryBudgetConfig      = config::RetryBudgetConfig { .. },
}

struct CoordinatorPool {
    name:                 u8[..64]                       = [],
    cluster:              proxy::UpstreamCluster         = proxy::UpstreamCluster { .. },
    health_checker:       proxy::ClusterHealthChecker    = proxy::ClusterHealthChecker { .. },
    target_ids:           u8[..64][..16]                 = [],
    target_stats:         TargetStats[..16]              = [],
    stats:                PoolStats                      = PoolStats { .. },
    hash_key:             config::HashKeySpec            = config::HashKeySpec { .. },
    max_conns_per_target: i32                            = 256,
    timeouts:             config::PoolTimeouts           = config::PoolTimeouts { .. },
    health_check:         config::HealthCheckConfig      = config::HealthCheckConfig { .. },
    outlier_detection:    config::OutlierDetectionConfig = config::OutlierDetectionConfig { .. },
    retry_budget:         config::RetryBudgetConfig      = config::RetryBudgetConfig { .. },
    discovery:            config::DnsDiscoveryConfig     = config::DnsDiscoveryConfig { .. },
    health_check_enabled: bool                           = true,
}

struct TelemetryBatch {
    worker_id:             i32  = 0,
    config_version:        u64  = 0,
    pool_idx:              i32  = -1,
    target_idx:            i32  = -1,
    requests_delta:        u64  = 0,
    status_2xx_delta:      u64  = 0,
    status_4xx_delta:      u64  = 0,
    status_5xx_delta:      u64  = 0,
    rate_limited_delta:    u64  = 0,
    active_conns_snapshot: i32  = 0,
    last_rtt_us:           u32  = 0,
    passive_failure:       bool = false,
}

enum ControlOp {
    GetStatus,
    GetMetrics,
    AddTarget,
    DeleteTarget,
    SetDrain,
    SetWeight,
    ReloadConfig,
}

struct ControlCmd {
    req_id:      u64       = 0,
    op:          ControlOp = ControlOp.GetStatus,
    pool_name:   u8[..64]  = [],
    target_id:   u8[..64]  = [],
    host:        u8[..255] = [],
    port:        u16       = 0,
    weight:      i32       = 1,
    use_tls:     bool      = false,
    sni_host:    u8[..255] = [],
    draining:    bool      = true,
    force:       bool      = false,
    config_path: u8[..256] = [],
    config_json: u8[>..]   = [],
}

struct ControlReply {
    req_id:       u64      = 0,
    status_code:  i32      = 200,
    content_type: u8[..64] = "application/json",
    body:         u8[>..]  = [],
}

struct DrainCheckReq {
    req_id:     u64 = 0,
    pool_idx:   i32 = -1,
    target_idx: i32 = -1,
}

struct DrainCheckAck {
    req_id:       u64 = 0,
    worker_id:    i32 = 0,
    active_conns: i32 = 0,
}

enum AcmeEventKind {
    PublishHttp01,
    ClearHttp01,
    PublishTlsAlpn01,
    ClearTlsAlpn01,
    InstallSniCert,
}

struct AcmeCoordinatorEvent {
    req_id:   u64           = 0,
    kind:     AcmeEventKind = AcmeEventKind.PublishHttp01,
    token:    u8[..64]      = [],
    key_auth: u8[..256]     = [],
    domain:   u8[..255]     = [],
    key_pem:  u8[..8192]    = [],
    cert_pem: u8[>..]       = [],
}

struct DnsDiscoveryUpdate {
    pool_name: u8[..64]       = [],
    hostname:  u8[..128]      = [],
    ips:       u8[..64][..16] = [],
    port:      u16            = 0,
    weight:    u16            = 1,
    use_tls:   bool           = false,
    sni_host:  u8[..128]      = [],
}

root struct RuntimeSnapshot {
    config_version:     u64                              = 0,
    topology_version:   u64                              = 0,
    health_version:     u64                              = 0,
    is_draining:        bool                             = false,
    runtime:            config::RuntimeConfig            = config::RuntimeConfig { .. },
    acme_storage_dir:   u8[..256]                        = [],
    maintenance_html:   u8[..12288]                      = [],
    sni:                server::SniRegistry              = server::SniRegistry { .. },
    acme_challenges:    auth::AcmeChallenge[..32]        = [],
    route_pool_indices: i32[..64]                        = [],
    listeners:          config::ListenerConfig[>..]      = [],
    extra_sni_certs:    config::ExtraSniCertConfig[>..]  = [],
    sni_passthrough:    config::SniPassthroughRoute[>..] = [],
    pools:              SnapshotPool[>..]                = [],
    routes:             config::RouteConfig[>..]         = [],
    sni_certs:          SniCertMeta[>..]                 = [],
    acme_alpn_certs:    AcmeAlpnCertMeta[>..]            = [],
    sni_cert_arena:     u8[>..]                          = [],
    sni_key_arena:      u8[>..]                          = [],
}

root struct CoordinatorState {
    config_version:     u64                              = 0,
    topology_version:   u64                              = 0,
    health_version:     u64                              = 0,
    started_at_sec:     i64                              = 0,
    is_draining:        bool                             = false,
    node_id:            u8[..64]                         = [],
    config_path:        u8[..256]                        = [],
    control:            config::ControlConfig            = config::ControlConfig { .. },
    acme:               config::AcmeConfig               = config::AcmeConfig { .. },
    extra_acme_domains: u8[..255][>..]                   = [],
    runtime:            config::RuntimeConfig            = config::RuntimeConfig { .. },
    maintenance_html:   u8[..12288]                      = [],
    sni:                server::SniRegistry              = server::SniRegistry { .. },
    acme_challenges:    auth::AcmeChallenge[..32]        = [],
    listeners:          config::ListenerConfig[>..]      = [],
    extra_sni_certs:    config::ExtraSniCertConfig[>..]  = [],
    sni_passthrough:    config::SniPassthroughRoute[>..] = [],
    pools:              CoordinatorPool[>..]             = [],
    routes:             config::RouteConfig[>..]         = [],
    sni_certs:          SniCertMeta[>..]                 = [],
    acme_alpn_certs:    AcmeAlpnCertMeta[>..]            = [],
    sni_cert_arena:     u8[>..]                          = [],
    sni_key_arena:      u8[>..]                          = [],
}

// Scrubs sensitive JSON configuration bytes from `cmd`.
fn zeroize_control_cmd(cmd: ControlCmd&) {
    core::secure_zeroize_slice(cmd.config_json[..]);
    cmd.config_json.clear();
}

// Scrubs sensitive key PEM bytes from `ev`.
fn zeroize_acme_event(ev: AcmeCoordinatorEvent&) {
    core::secure_zeroize_slice(ev.key_pem[..]);
    ev.key_pem.clear();
    ev.cert_pem.clear();
}

// Releases worker-local SNI arena entries, zeroizes PEM keys, and resets `snap`.
fn zeroize_runtime_snapshot(snap: RuntimeSnapshot&) {
    server::clear_sni_registry(snap.sni);
    core::secure_zeroize_slice(snap.sni_key_arena[..]);
    snap.config_version = 0;
    snap.topology_version = 0;
    snap.health_version = 0;
    snap.is_draining = false;
    snap.runtime = config::RuntimeConfig { .. };
    snap.acme_storage_dir.clear();
    snap.maintenance_html.clear();
    snap.acme_challenges.clear();
    snap.route_pool_indices.clear();
    snap.listeners.clear();
    snap.extra_sni_certs.clear();
    snap.sni_passthrough.clear();
    snap.pools.clear();
    snap.routes.clear();
    snap.sni_certs.clear();
    snap.acme_alpn_certs.clear();
    snap.sni_cert_arena.clear();
    snap.sni_key_arena.clear();
}

// Releases coordinator SNI arena entries, zeroizes keys and control tokens, and resets `st`.
fn zeroize_coordinator_state(st: CoordinatorState&) {
    server::clear_sni_registry(st.sni);
    core::secure_zeroize_slice(st.sni_key_arena[..]);
    core::secure_zeroize_slice(st.control.bearer_token[..]);
    st.config_version = 0;
    st.topology_version = 0;
    st.health_version = 0;
    st.started_at_sec = 0;
    st.is_draining = false;
    st.node_id.clear();
    st.config_path.clear();
    st.control = config::ControlConfig { .. };
    st.acme = config::AcmeConfig { .. };
    st.extra_acme_domains.clear();
    st.runtime = config::RuntimeConfig { .. };
    st.maintenance_html.clear();
    st.acme_challenges.clear();
    st.listeners.clear();
    st.extra_sni_certs.clear();
    st.sni_passthrough.clear();
    st.pools.clear();
    st.routes.clear();
    st.sni_certs.clear();
    st.acme_alpn_certs.clear();
    st.sni_cert_arena.clear();
    st.sni_key_arena.clear();
}

// Returns the 0-based index of `pool_name` in `st.pools`, or -1 if missing.
fn find_pool_index(st: const CoordinatorState&, pool_name: const u8[:]) -> i32 {
    for &p, i in st.pools {
        if p.name[..] == pool_name {
            return i as i32;
        }
    }
    return -1;
}

// Returns the 0-based index of `target_id` in `pool.target_ids`, or -1 if missing.
fn find_target_index(pool: const CoordinatorPool&, target_id: const u8[:]) -> i32 {
    for &tid, i in pool.target_ids {
        if tid[..] == target_id {
            return i as i32;
        }
    }
    return -1;
}

// Returns the 0-based index of `pool_name` in `snap.pools`, or -1 if missing.
fn find_snapshot_pool_index(snap: const RuntimeSnapshot&, pool_name: const u8[:]) -> i32 {
    for &p, i in snap.pools {
        if p.name[..] == pool_name {
            return i as i32;
        }
    }
    return -1;
}

// Extracts validated `(cert_pem, key_pem)` slices for `meta` from SNI arenas.
//
// Example:
//   extract_sni_arena_creds(cert_arena, key_arena, meta) -> SniCredentials { .. }, true
fn extract_sni_arena_creds(
    cert_arena: const u8[:],
    key_arena:  const u8[:],
    meta:       const SniCertMeta&,
) -> server::SniCredentials, bool {
    let c_off = meta.cert_off;
    let c_len = meta.cert_len;
    let k_off = meta.key_off;
    let k_len = meta.key_len;
    guard c_off >= 0 && c_len > 0 && c_off <= cert_arena.len &&
        c_len <= cert_arena.len - c_off &&
        k_off >= 0 && k_len > 0 && k_off <= key_arena.len &&
        k_len <= key_arena.len - k_off else {
        return server::SniCredentials { .. }, false;
    }
    let c_end = c_off + c_len;
    let k_end = k_off + k_len;
    guard c_end >= c_off && c_end <= cert_arena.len &&
        k_end >= k_off && k_end <= key_arena.len else {
        return server::SniCredentials { .. }, false;
    }
    return server::SniCredentials {
        cert_pem: cert_arena[c_off..c_end],
        key_pem:  key_arena[k_off..k_end],
    }, true;
}

// Resolves the default TLS certificate and key PEM pair configured on `listener_idx`.
fn resolve_default_listener_cert(
    snap:         const RuntimeSnapshot&,
    listener_idx: i32,
) -> server::SniCredentials, bool {
    for &meta in snap.sni_certs {
        if meta.is_default && meta.listener_idx == listener_idx {
            return extract_sni_arena_creds(
                snap.sni_cert_arena[..], snap.sni_key_arena[..], meta,
            );
        }
    }
    return server::SniCredentials { .. }, false;
}

// Extracts validated `(cert_pem, key_pem)` slices for an active ACME `tls-alpn-01` challenge cert.
//
// Example:
//   extract_alpn_arena_creds(cert_arena, key_arena, meta) -> SniCredentials { .. }, true
fn extract_alpn_arena_creds(
    cert_arena: const u8[:],
    key_arena:  const u8[:],
    meta:       const AcmeAlpnCertMeta&,
) -> server::SniCredentials, bool {
    let c_off = meta.cert_off;
    let c_len = meta.cert_len;
    let c_end = c_off + c_len;
    let k_off = meta.key_off;
    let k_len = meta.key_len;
    let k_end = k_off + k_len;
    guard c_off >= 0 && c_len > 0 && c_end >= c_off && c_end <= cert_arena.len &&
        k_off >= 0 && k_len > 0 && k_end >= k_off && k_end <= key_arena.len else {
        return server::SniCredentials { .. }, false;
    }
    return server::SniCredentials {
        cert_pem: cert_arena[c_off..c_end],
        key_pem:  key_arena[k_off..k_end],
    }, true;
}

// Resolves an active ACME `tls-alpn-01` challenge certificate and key PEM for `domain`.
fn resolve_acme_alpn_cert(
    snap:   const RuntimeSnapshot&,
    domain: const u8[:],
) -> server::SniCredentials, bool {
    let clean = domain.trim_end_byte('.');
    guard clean.len > 0 else { return server::SniCredentials { .. }, false; }
    for &meta in snap.acme_alpn_certs {
        if meta.domain[..].eq_ascii_fold(clean) {
            return extract_alpn_arena_creds(
                snap.sni_cert_arena[..], snap.sni_key_arena[..], meta,
            );
        }
    }
    return server::SniCredentials { .. }, false;
}
