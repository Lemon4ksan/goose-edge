// SPDX-License-Identifier: Apache-2.0

// Public connection, HTTP/2 stream, HTTP/3 stream, and WorkerRuntime definitions for goose-edge.
namespace dataplane;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.6.0";
import state.state;
import .types;

namespace core = wing_core;
namespace http = wing_http;
namespace http_internal = wing_http_internal;
namespace http2 = wing_http2;
namespace http3 = wing_http3;
namespace proxy = wing_proxy;
namespace quic = wing_quic;
namespace security = wing_security;
namespace tls = wing_tls;

const MAX_WORKER_CONN_SLOTS:         i32 = 65536;
const WORKER_EPOLL_BATCH_CAP:        i64 = 512;
const WORKER_IDLE_UPSTREAM_CAP:      i64 = 1024;
const WORKER_IDLE_UPSTREAM_PEEK_NS:  u64 = 50000000;
const WORKER_UPSTREAM_IDLE_NS:       i64 = 60000000000;
const CONN_WIRE_IO_CHUNK:            i64 = 65536;
const CONN_DEFAULT_TLS_HANDSHAKE_MS: u64 = 15000;
const CONN_DEFAULT_PROXY_V2_MS:      u64 = 5000;
const CONN_DEFAULT_READ_MS:          u64 = 15000;
const CONN_DEFAULT_WRITE_MS:         u64 = 15000;
const CONN_DEFAULT_CONNECT_MS:       u64 = 3000;
const CONN_DEFAULT_IDLE_MS:          u64 = 60000;
const CONN_DEFAULT_CLOSE_MS:         u64 = 5000;
const CONN_DEFAULT_MAX_PER_IP:       i32 = 512;
const WORKER_MEM_SOFT_PCT:           i64 = 80;
const WORKER_MEM_HARD_PCT:           i64 = 88;
const WORKER_MEM_CHECK_INTERVAL_NS:  u64 = 10000000;
const WORKER_MEM_CHECK_ACCEPTS:      i32 = 16;
const CONN_MAX_INTERIM_1XX:          u8  = 5;
const TARGET_INDEX_CAP:              i32 = 16;
const NS_TO_MS_MULHI_RECIP:          u64 = 0x10C6F7A0B5EE;
const POLL_TAG_CLIENT:               u64 = 0;
const POLL_TAG_H1_UPSTREAM:          u64 = 1;
const POLL_TAG_H2_STREAM_UPSTREAM:   u64 = 2;
const POLL_TAG_H3:                   u64 = 3;
const POLL_TAG_POOLED_UPSTREAM:      u64 = 4;
const POLL_TAG_H3_UPSTREAM_SUB:      u64 = 4;
const H2_EDGE_MAX_STREAMS_CAP:       u32 = 128;
const H2_EDGE_INIT_WINDOW_BYTES:     u32 = 1048576;
const MAX_WORKER_ACCESS_LOG_QUEUE:   i64 = 1024;
const PROXY_V2_SIG: const u8[12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

// High-level lifecycle stage for one multiplexed edge client/upstream pair.
enum ConnStage {
    ReadProxyV2,
    SniPeek,
    TlsHandshake,
    H2Multiplex,
    ReadClientHead,
    ConnectUpstream,
    UpstreamTlsHandshake,
    SendUpstreamHead,
    RelayBody,
    WsTunnel,
    KeepAliveIdle,
    Closing,
}

enum IoSideStep {
    Progress,
    WouldBlock,
    ClosedOrError,
}

enum UpstreamEndMode {
    ReleaseToPool,
    CloseSocket,
    AbortFailure,
}

enum PoolTimeoutKind {
    Connect,
    Read,
    Write,
    Idle,
}

enum TelemetryOutcomeFlag {
    Normal,
    RateLimited,
    PassiveFailure,
}

enum ClientConnPolicy {
    KeepAlive,
    Close,
}

enum ChunkedHeaderPolicy {
    EmitChunked,
    OmitChunked,
}

enum TlsRxPumpPolicy {
    PumpRxAllowed,
    PumpRxSkipped,
}

enum UpstreamOwnerKind {
    Idle,
    H1Conn,
    H2Stream,
    H3Stream,
}

enum StreamOutlierPolicy {
    RecordPassive,
    SkipAlreadyRecorded,
}

// Persistent epoll-registered upstream keep-alive TCP/TLS socket owned by a worker.
struct PooledUpstreamSlot {
    in_use:        bool               = false,
    dead:          bool               = false,
    fd:            i64                = -1,
    host:          u8[..128]          = [],
    port:          u16                = 0,
    use_tls:       bool               = false,
    sni_host:      u8[..128]          = [],
    has_tls:       bool               = false,
    tls_ep:        tls::TlsEndpoint   = tls::TlsEndpoint { .. },
    idle_since_ns: u64                = 0,
    owner_kind:    UpstreamOwnerKind  = UpstreamOwnerKind.Idle,
    owner_idx:     i32                = -1,
    registered:    bool               = false,
    interest:      core::PollInterest = core::PollInterest.None,
}

// Lazily allocated TLS wire staging buffers (released on idle and reacquired on first byte).
struct TlsSideBufs {
    rx: u8[..32768] = [],
    tx: u8[..69632] = [],
}

// Lazily allocated 4 KiB initial request-head / PROXY v2 / SNI peek buffer (slowloris defense).
struct Head4kBuf {
    data: u8[..4096] = [],
}

// Lazily allocated 64 KiB promoted request-head buffer (only allocated when head exceeds 4 KiB).
struct Head64kBuf {
    data: u8[..65536] = [],
}

// Lazily allocated HTTP/1.x connection I/O and request-head buffers (allocated after head complete).
struct H1ConnBufs {
    client_rx:   u8[..65536]      = [],
    client_tx:   u8[..16384]      = [],
    upstream_rx: u8[..16384]      = [],
    upstream_tx: u8[..69632]      = [],
    req_head:    ProxyRequestHead = ProxyRequestHead { .. },
}

// Small-buffer I/O set for transparent L4 tunnels and SNI passthrough connections.
struct TunnelConnBufs {
    client_rx:   u8[..16384]      = [],
    client_tx:   u8[..16384]      = [],
    upstream_rx: u8[..16384]      = [],
    upstream_tx: u8[..16384]      = [],
    req_head:    ProxyRequestHead = ProxyRequestHead { .. },
}

// Open-addressed per-IP active connection counter entry stored in `WorkerRuntime.ip_counts`.
struct IpConnCountEntry {
    ip_hash: u64      = 0,
    ip:      u8[..64] = [],
    count:   i32      = 0,
    state:   u8       = 0, // 0 = empty, 1 = occupied, 2 = tombstone
}

// Lazily allocated 16 KiB stream staging buffer for slow/partial HTTP/2 upstream I/O.
struct StreamIoBuf {
    data: u8[..16384] = [],
}

// Lazily allocated verified downstream client certificate DER bytes (RFC 9440).
struct ClientCertDerBuf {
    der: u8[..4096] = [],
}

const RETRY_BUDGET_BUCKETS: i64 = 10;

struct OutlierTargetState {
    consec_failures:  i32 = 0,
    ejected_until_ms: i64 = 0,
}

struct WorkerPoolOutlierState {
    pool_name:  u8[..64]                 = [],
    target_ids: u8[..64][..16]           = [],
    targets:    OutlierTargetState[..16] = [],
}

struct RetryBudgetBucket {
    slot_id: i64 = -1,
    reqs:    i64 = 0,
    retries: i64 = 0,
}

struct WorkerPoolRetryBudget {
    pool_name: u8[..64]              = [],
    buckets:   RetryBudgetBucket[10] = [RetryBudgetBucket { .. }; 10],
}

// Fixed-size per-connection state slot stored inside `WorkerRuntime.conns`.
struct ConnSlot {
    in_use:                    bool                  = false,
    in_ready_queue:            bool                  = false,
    h2_stream_head:            i32                   = -1,
    h2_stream_tail:            i32                   = -1,
    h2_req_body_streams:       i32                   = 0,
    h2_window_stalled_streams: i32                   = 0,
    stage:                     ConnStage             = ConnStage.Closing,
    listener_idx:              i32                   = -1,
    listener_name:             u8[..64]              = [],
    client_fd:                 i64                   = -1,
    upstream_fd:               i64                   = -1,
    upstream_pool_conn_id:     i32                   = -1,
    head_4k_buf_idx:           i32                   = -1,
    head_64k_buf_idx:          i32                   = -1,
    h1_buf_idx:                i32                   = -1,
    tunnel_buf_idx:            i32                   = -1,
    relay_buf_idx:             i32                   = -1,
    client_tls_buf_idx:        i32                   = -1,
    upstream_tls_buf_idx:      i32                   = -1,
    client_cert_buf_idx:       i32                   = -1,
    has_client_tls:            bool                  = false,
    is_acme_alpn_tls:          bool                  = false,
    client_tls:                tls::TlsEndpoint      = tls::TlsEndpoint { .. },
    client_tls_more_in:        bool                  = false,
    client_tls_wire_pending:   bool                  = false,
    client_tls_sni_cached:     bool                  = false,
    client_tls_sni:            u8[..255]             = [],
    has_upstream_tls:          bool                  = false,
    upstream_tls:              tls::TlsEndpoint      = tls::TlsEndpoint { .. },
    upstream_tls_more_in:      bool                  = false,
    upstream_tls_wire_pending: bool                  = false,
    upstream_use_tls:          bool                  = false,
    client_registered:         bool                  = false,
    upstream_registered:       bool                  = false,
    client_interest:           core::PollInterest    = core::PollInterest.None,
    upstream_interest:         core::PollInterest    = core::PollInterest.None,
    client_readable:           bool                  = false,
    client_writable:           bool                  = false,
    client_err:                bool                  = false,
    client_hup:                bool                  = false,
    upstream_readable:         bool                  = false,
    upstream_writable:         bool                  = false,
    upstream_err:              bool                  = false,
    upstream_hup:              bool                  = false,
    client_eof:                bool                  = false,
    upstream_eof:              bool                  = false,
    client_ip:                 u8[..64]              = [],
    client_ip_hash:            u64                   = 0,
    ip_counted:                bool                  = false,
    accepted_ns:               u64                   = 0,
    last_active_ns:            u64                   = 0,
    completed_reqs:            u32                   = 0,
    req_mode:                  proxy::StreamBodyMode = proxy::StreamBodyMode.FixedLength,
    resp_mode:                 proxy::StreamBodyMode = proxy::StreamBodyMode.UntilEof,
    req_remaining:             i64                   = 0,
    resp_remaining:            i64                   = 0,
    req_done:                  bool                  = false,
    resp_done:                 bool                  = false,
    pool_idx:                  i32                   = -1,
    target_idx:                i32                   = -1,
    route_idx:                 i32                   = -1,
    pool_name:                 u8[..64]              = [],
    target_id:                 u8[..64]              = [],
    route_name:                u8[..64]              = [],
    indices_orphaned:          bool                  = false,
    counted_target_active:     bool                  = false,
    tried_target_mask:         u16                   = 0,
    retry_count:               u8                    = 0,
    max_retries:               u8                    = 0,
    interim_1xx_count:         u8                    = 0,
    allow_retry_connect:       bool                  = false,
    upstream_wrote_any:        bool                  = false,
    resp_head_parsed:          bool                  = false,
    resp_head_sent:            bool                  = false,
    client_keep_alive:         bool                  = true,
    upstream_keep_alive:       bool                  = false,
    close_after_client_tx:     bool                  = false,
    reenter_keepalive:         bool                  = false,
    is_ws_upgrade:             bool                  = false,
    is_tcp_stream:             bool                  = false,
    send_proxy_v2:             bool                  = false,
    tcp_dst_port:              u16                   = 0,
    tcp_client_shutwr:         bool                  = false,
    tcp_upstream_shutwr:       bool                  = false,
    disable_buffering:         bool                  = false,
    max_body_bytes:            i64                   = 0,
    req_body_bytes_relayed:    i64                   = 0,
    req_body_start_ns:         u64                   = 0,
    req_body_window_start_ns:  u64                   = 0,
    req_body_window_bytes:     i64                   = 0,
    req_body_base_deadline_ns: u64                   = 0,
    req_body_last_tick_ns:     u64                   = 0,
    req_body_draining:         bool                  = false,
    req_body_drained:          i64                   = 0,
    upstream_write_closed:     bool                  = false,
    client_linger_closing:     bool                  = false,
    req_start_ns:              u64                   = 0,
    deadline_ns:               u64                   = 0,
    last_resp_status:          i32                   = 0,
    bytes_sent:                u64                   = 0,
    access_logged:             bool                  = false,
    h2_sess:                   http2::H2EdgeSession  = http2::H2EdgeSession { .. },
    h2_goaway_sent:            bool                  = false,
    h2_needs_step:             bool                  = false,
    h2_tx_head_slab:           i32                   = -1,
    h2_tx_tail_slab:           i32                   = -1,
    h2_tx_bytes:               i64                   = 0,
}

enum H2StreamStage {
    Idle,
    ConnectUpstream,
    UpstreamTlsHandshake,
    SendUpstreamHead,
    RelayBody,
    Closing,
}

struct H2TxSlabData {
    bytes: u8[4096] = [0; 4096],
}

struct H2TxSlabMeta {
    next: i32 = -1,
    head: u16 = 0,
    tail: u16 = 0,
}

struct H2StreamSlot {
    in_use:                    bool                           = false,
    conn_idx:                  i32                            = -1,
    next_on_conn:              i32                            = -1,
    prev_on_conn:              i32                            = -1,
    stream_id:                 u32                            = 0,
    stage:                     H2StreamStage                  = H2StreamStage.Idle,
    upstream_fd:               i64                            = -1,
    upstream_pool_conn_id:     i32                            = -1,
    upstream_rx_buf_idx:       i32                            = -1,
    upstream_tx_buf_idx:       i32                            = -1,
    upstream_tls_buf_idx:      i32                            = -1,
    relay_buf_idx:             i32                            = -1,
    has_upstream_tls:          bool                           = false,
    upstream_tls:              tls::TlsEndpoint               = tls::TlsEndpoint { .. },
    upstream_tls_more_in:      bool                           = false,
    upstream_tls_wire_pending: bool                           = false,
    upstream_use_tls:          bool                           = false,
    upstream_registered:       bool                           = false,
    upstream_interest:         core::PollInterest             = core::PollInterest.None,
    upstream_readable:         bool                           = false,
    upstream_writable:         bool                           = false,
    upstream_err:              bool                           = false,
    upstream_hup:              bool                           = false,
    upstream_eof:              bool                           = false,
    up_head_head_slab:         i32                            = -1,
    up_head_tail_slab:         i32                            = -1,
    up_head_bytes:             i64                            = 0,
    req_body_head_slab:        i32                            = -1,
    req_body_tail_slab:        i32                            = -1,
    req_body_bytes:            i64                            = 0,
    req_end_seen:              bool                           = false,
    req_end_flushed:           bool                           = false,
    req_method:                u8[..16]                       = [],
    req_mode:                  proxy::StreamBodyMode          = proxy::StreamBodyMode.FixedLength,
    resp_mode:                 proxy::StreamBodyMode          = proxy::StreamBodyMode.UntilEof,
    req_remaining:             i64                            = 0,
    resp_remaining:            i64                            = 0,
    req_done:                  bool                           = false,
    resp_done:                 bool                           = false,
    resp_is_chunked:           bool                           = false,
    resp_chunk_fsm:            http_internal::ChunkFsmDecoder = http_internal::new_chunk_fsm_decoder(),
    pool_idx:                  i32                            = -1,
    target_idx:                i32                            = -1,
    route_idx:                 i32                            = -1,
    pool_name:                 u8[..64]                       = [],
    target_id:                 u8[..64]                       = [],
    route_name:                u8[..64]                       = [],
    listener_idx:              i32                            = -1,
    indices_orphaned:          bool                           = false,
    counted_target_active:     bool                           = false,
    tried_target_mask:         u16                            = 0,
    retry_count:               u8                             = 0,
    max_retries:               u8                             = 0,
    interim_1xx_count:         u8                             = 0,
    allow_retry_connect:       bool                           = false,
    upstream_wrote_any:        bool                           = false,
    upstream_keep_alive:       bool                           = false,
    resp_head_parsed:          bool                           = false,
    resp_head_sent:            bool                           = false,
    resp_fin_sent:             bool                           = false,
    resp_chunk_stalled:        bool                           = false,
    h2_send_window_stalled:    bool                           = false,
    pending_err_status:        i32                            = 0,
    disable_buffering:         bool                           = false,
    req_body_mode:             proxy::StreamBodyMode          = proxy::StreamBodyMode.FixedLength,
    req_content_length:        i64                            = 0,
    max_body_bytes:            i64                            = 0,
    req_body_bytes_relayed:    i64                            = 0,
    req_body_start_ns:         u64                            = 0,
    req_body_window_start_ns:  u64                            = 0,
    req_body_window_bytes:     i64                            = 0,
    req_path:                  u8[..256]                      = [],
    req_start_ns:              u64                            = 0,
    deadline_ns:               u64                            = 0,
    last_resp_status:          i32                            = 0,
    bytes_sent:                u64                            = 0,
    access_logged:             bool                           = false,
    preferred_encoding:        ResponseEncoding               = ResponseEncoding.Identity,
}

// Per-listener dual-stack UDP QUIC server state owned by a worker thread.
struct H3ListenerSlot {
    in_use:              bool                     = false,
    listener_idx:        i32                      = -1,
    listener_name:       u8[..64]                 = [],
    udp_fd:              i64                      = -1,
    ep:                  quic::QuicServerEndpoint = quic::QuicServerEndpoint { .. },
    udp_poll_registered: bool                     = false,
    udp_poll_interest:   core::PollInterest       = core::PollInterest.None,
    udp_poll_ready:      u32                      = 0,
    tx_pending:          bool                     = false,
    tx_blocked:          bool                     = false,
    tx_pkt:              u8[..1500]               = [],
    tx_peer_ip:          u8[..64]                 = [],
    tx_peer_port:        u16                      = 0,
    needs_step:          bool                     = false,
    last_rx_peer_ip:     u8[..64]                 = [],
}

// Per-QUIC connection HTTP/3 edge session state and server uni-stream queues.
struct H3ConnSlot {
    in_use:            bool                 = false,
    ep_slot:           i32                  = -1,
    listener_idx:      i32                  = -1,
    listener_name:     u8[..64]             = [],
    conn_id:           u64                  = 0,
    peer_ip:           u8[..64]             = [],
    peer_ip_hash:      u64                  = 0,
    ip_counted:        bool                 = false,
    tls_sni:           u8[..255]            = [],
    accepted_ns:       u64                  = 0,
    last_active_ns:    u64                  = 0,
    completed_reqs:    u32                  = 0,
    h3_sess:           http3::H3EdgeSession = http3::H3EdgeSession { .. },
    h3_opened:         bool                 = false,
    draining:          bool                 = false,
    goaway_sent:       bool                 = false,
    peer_goaway_seen:  bool                 = false,
    drain_close_at_ns: u64                  = 0,
    next_goaway_id:    u64                  = 0,
    active_streams:    i32                  = 0,
    ctrl_tx:           u8[..160]            = [],
    ctrl_tx_off:       i32                  = 0,
    qenc_tx:           u8[..16]             = [],
    qenc_tx_off:       i32                  = 0,
    qdec_tx:           u8[..16]             = [],
    qdec_tx_off:       i32                  = 0,
}

// Per-HTTP/3 request stream upstream HTTP/1.1 connection and slab TX state.
struct H3StreamSlot {
    in_use:                    bool                           = false,
    ep_slot:                   i32                            = -1,
    h3_conn_slot:              i32                            = -1,
    conn_id:                   u64                            = 0,
    stream_id:                 u64                            = 0,
    listener_idx:              i32                            = -1,
    stage:                     H2StreamStage                  = H2StreamStage.ConnectUpstream,
    req_method:                u8[..16]                       = [],
    req_body_mode:             proxy::StreamBodyMode          = proxy::StreamBodyMode.FixedLength,
    req_content_length:        i64                            = 0,
    req_body_bytes:            i64                            = 0,
    req_end_seen:              bool                           = false,
    req_end_flushed:           bool                           = false,
    route_idx:                 i32                            = -1,
    pool_idx:                  i32                            = -1,
    target_idx:                i32                            = -1,
    route_name:                u8[..64]                       = [],
    pool_name:                 u8[..64]                       = [],
    target_id:                 u8[..64]                       = [],
    indices_orphaned:          bool                           = false,
    counted_target_active:     bool                           = false,
    tried_target_mask:         u16                            = 0,
    max_retries:               u8                             = 0,
    retry_count:               u8                             = 0,
    interim_1xx_count:         u8                             = 0,
    allow_retry_connect:       bool                           = false,
    disable_buffering:         bool                           = false,
    max_body_bytes:            i64                            = 0,
    upstream_fd:               i64                            = -1,
    upstream_pool_conn_id:     i32                            = -1,
    upstream_use_tls:          bool                           = false,
    upstream_registered:       bool                           = false,
    upstream_interest:         core::PollInterest             = core::PollInterest.None,
    upstream_readable:         bool                           = false,
    upstream_writable:         bool                           = false,
    upstream_err:              bool                           = false,
    upstream_hup:              bool                           = false,
    upstream_eof:              bool                           = false,
    upstream_tls:              tls::TlsEndpoint               = tls::TlsEndpoint { .. },
    upstream_tls_buf_idx:      i32                            = -1,
    has_upstream_tls:          bool                           = false,
    upstream_tls_more_in:      bool                           = false,
    upstream_tls_wire_pending: bool                           = false,
    upstream_wrote_any:        bool                           = false,
    upstream_keep_alive:       bool                           = false,
    resp_head_parsed:          bool                           = false,
    resp_head_sent:            bool                           = false,
    resp_fin_pending:          bool                           = false,
    resp_fin_sent:             bool                           = false,
    resp_is_chunked:           bool                           = false,
    resp_chunk_stalled:        bool                           = false,
    resp_chunk_fsm:            http_internal::ChunkFsmDecoder = http_internal::new_chunk_fsm_decoder(),
    up_head_head_slab:         i32                            = -1,
    up_head_tail_slab:         i32                            = -1,
    up_head_bytes:             i64                            = 0,
    up_head_sent_off:          i64                            = 0,
    req_body_head_slab:        i32                            = -1,
    req_body_tail_slab:        i32                            = -1,
    req_body_bytes_queued:     i64                            = 0,
    tx_head_slab:              i32                            = -1,
    tx_tail_slab:              i32                            = -1,
    tx_slab_bytes:             i64                            = 0,
    upstream_rx_buf_idx:       i32                            = -1,
    upstream_tx_buf_idx:       i32                            = -1,
    relay_buf_idx:             i32                            = -1,
    h3_send_stalled:           bool                           = false,
    pending_err_status:        i32                            = 0,
    req_body_bytes_relayed:    i64                            = 0,
    req_body_start_ns:         u64                            = 0,
    req_body_window_start_ns:  u64                            = 0,
    req_body_window_bytes:     i64                            = 0,
    req_path:                  u8[..256]                      = [],
    req_start_ns:              u64                            = 0,
    deadline_ns:               u64                            = 0,
    last_resp_status:          i32                            = 0,
    bytes_sent:                u64                            = 0,
    access_logged:             bool                           = false,
    preferred_encoding:        ResponseEncoding               = ResponseEncoding.Identity,
}

// Per-worker non-blocking event-loop runtime owning OS epoll fd, connection slots,
// keep-alive upstream pool, route rate limiters, and buffered telemetry batches.
root struct WorkerRuntime {
    worker_id:                     i32                            = 0,
    has_snapshot:                  bool                           = false,
    last_snapshot_gen:             u64                            = 0,
    last_topology_version:         u64                            = 0,
    last_health_version:           u64                            = 0,
    last_limiter_sig:              u64                            = 0,
    epoll_fd:                      i64                            = -1,
    conns:                         ConnSlot[>..]                  = [],
    free_slots:                    i32[>..]                       = [],
    head_4k_bufs:                  Head4kBuf[>..]                 = [],
    free_head_4k_bufs:             i32[>..]                       = [],
    head_64k_bufs:                 Head64kBuf[>..]                = [],
    free_head_64k_bufs:            i32[>..]                       = [],
    h1_bufs:                       H1ConnBufs[>..]                = [],
    free_h1_bufs:                  i32[>..]                       = [],
    tunnel_bufs:                   TunnelConnBufs[>..]            = [],
    free_tunnel_bufs:              i32[>..]                       = [],
    tls_bufs:                      TlsSideBufs[>..]               = [],
    free_tls_bufs:                 i32[>..]                       = [],
    relay_bufs:                    proxy::StreamRelayState[>..]   = [],
    free_relay_bufs:               i32[>..]                       = [],
    io_16k_bufs:                   StreamIoBuf[>..]               = [],
    free_io_16k_bufs:              i32[>..]                       = [],
    client_cert_bufs:              ClientCertDerBuf[>..]          = [],
    free_client_cert_bufs:         i32[>..]                       = [],
    ready_conns:                   i32[>..]                       = [],
    next_ready_conns:              i32[>..]                       = [],
    earliest_deadline_ns:          u64                            = 0,
    telem_urgent:                  bool                           = false,
    io_scratch:                    u8[65536]                      = [0; 65536],
    tx_wire_scratch:               u8[69632]                      = [0; 69632],
    up_head_scratch:               proxy::UpstreamHeadResult      = proxy::UpstreamHeadResult { .. },
    tmp_hdrs_scratch:              http::HeaderMap                = http::HeaderMap { .. },
    h2_req_head_scratch:           ProxyRequestHead               = ProxyRequestHead { .. },
    empty_hints_scratch:           http::EarlyHintsResponse       = http::EarlyHintsResponse { .. },
    h2_streams:                    H2StreamSlot[>..]              = [],
    free_h2_streams:               i32[>..]                       = [],
    h2_slab_data:                  H2TxSlabData[>..]              = [],
    h2_slab_meta:                  H2TxSlabMeta[>..]              = [],
    free_h2_slabs:                 i32[>..]                       = [],
    h2_drain_scratch:              u8[>..]                        = [],
    h3_listeners:                  H3ListenerSlot[>..]            = [],
    h3_conns:                      H3ConnSlot[>..]                = [],
    free_h3_conns:                 i32[>..]                       = [],
    h3_streams:                    H3StreamSlot[>..]              = [],
    free_h3_streams:               i32[>..]                       = [],
    h3_wire_scratch:               u8[>..]                        = [],
    h3_udp_rx_buf:                 u8[2048]                       = [0; 2048],
    up_conns:                      PooledUpstreamSlot[>..]        = [],
    free_up_conns:                 i32[>..]                       = [],
    idle_upstreams:                i32[>..]                       = [],
    limiters:                      security::EdgeRateLimiter[>..] = [],
    upstream_trust_store:          tls::TrustStoreHandle          = tls::TrustStoreHandle { .. },
    tls_cfg_scratch:               tls::TlsBackendConfig          = tls::TlsBackendConfig { .. },
    server_tls_ctxs:               tls::TlsServerCtx[>..]         = [],
    server_tls_ctxs_sig:           u64                            = 0,
    server_tls_ctxs_sig_valid:     bool                           = false,
    client_tls_ctx:                tls::TlsClientCtx              = tls::TlsClientCtx { .. },
    client_tls_ctx_insecure:       bool                           = false,
    has_client_tls_ctx:            bool                           = false,
    force_pure_tls:                bool                           = false,
    upstream_insecure_skip_verify: bool                           = false,
    target_active_conns:           i32[16][16]                    = [[0; 16]; 16],
    outlier_pools:                 WorkerPoolOutlierState[16]     = [WorkerPoolOutlierState { .. }; 16],
    retry_budgets:                 WorkerPoolRetryBudget[16]      = [WorkerPoolRetryBudget { .. }; 16],
    telem_queue:                   state::TelemetryBatch[>..]     = [],
    access_log_queue:              state::AccessLogEntry[>..]     = [],
    active_conn_count:             i32                            = 0,
    h3_active_conn_count:          i32                            = 0,
    ip_counts:                     IpConnCountEntry[>..]          = [],
    ip_counts_used:                i64                            = 0,
    ip_counts_tombstones:          i64                            = 0,
    cgroup_mem_max:                i64                            = 0,
    cached_mem_current:            i64                            = 0,
    last_mem_check_ns:             u64                            = 0,
    accepts_since_mem_check:       i32                            = 0,
    evict_cursor:                  i64                            = 0,
}

// Returns current worker-local live connection count for `(pool_idx, target_idx)`.
fn worker_live_target_conns(
    w:          const WorkerRuntime&,
    pool_idx:   i32,
    target_idx: i32,
) -> i32 {
    let pi = pool_idx as i64;
    let ti = target_idx as i64;
    guard pi >= 0 && pi < TARGET_INDEX_CAP && ti >= 0 && ti < TARGET_INDEX_CAP else { return 0; };
    return w.target_active_conns[pi][ti];
}
