// SPDX-License-Identifier: Apache-2.0

// Non-blocking connection state machine and I/O pumps for multiplexed edge workers.
namespace dataplane;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import pkg.config.config;
import pkg.router.router;
import pkg.state.state;

const MAX_WORKER_CONN_SLOTS:       i32 = 256;
const CONN_WIRE_IO_CHUNK:          i64 = 8192;
const CONN_DEFAULT_READ_MS:        u64 = 15000;
const CONN_DEFAULT_WRITE_MS:       u64 = 15000;
const CONN_DEFAULT_CONNECT_MS:     u64 = 3000;
const CONN_DEFAULT_IDLE_MS:        u64 = 60000;
const CONN_DEFAULT_CLOSE_MS:       u64 = 5000;
const CONN_MAX_INTERIM_1XX:        u8  = 5;
const TARGET_INDEX_CAP:            i32 = 16;
const NS_TO_MS_MULHI_RECIP:        u64 = 0x10C6F7A0B5EE;
const POLL_TAG_CLIENT:             u64 = 0;
const POLL_TAG_H1_UPSTREAM:        u64 = 1;
const POLL_TAG_H2_STREAM_UPSTREAM: u64 = 2;
const POLL_TAG_H3:                 u64 = 3;
const POLL_TAG_H3_UPSTREAM_SUB:    u64 = 4;
const H2_EDGE_MAX_STREAMS_CAP:     u32 = 128;
const H2_EDGE_INIT_WINDOW_BYTES:   u32 = 65535;
const MAX_WORKER_ACCESS_LOG_QUEUE: i64 = 1024;
const PROXY_V2_SIG: const u8[12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

// High-level lifecycle stage for one multiplexed edge client/upstream pair.
enum ConnStage {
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

struct SerializedHeadView {
    status_code:   i32             = 200,
    presence_mask: u16             = 0,
    headers:       http::HeaderMap = http::HeaderMap { .. },
    trailers:      http::HeaderMap = http::HeaderMap { .. },
    body:          u8[..1]         = [],
}

// Fixed-size per-connection state slot stored inside `WorkerRuntime.conns`.
struct ConnSlot {
    in_use:                 bool                    = false,
    stage:                  ConnStage               = ConnStage.Closing,
    listener_idx:           i32                     = -1,
    listener_name:          u8[..64]                = [],
    client_fd:              i64                     = -1,
    upstream_fd:            i64                     = -1,
    upstream_pool_conn_id:  i32                     = -1,
    has_client_tls:         bool                    = false,
    client_tls:             tls::TlsEndpoint        = tls::TlsEndpoint { .. },
    client_tls_more_in:     bool                    = false,
    has_upstream_tls:       bool                    = false,
    upstream_tls:           tls::TlsEndpoint        = tls::TlsEndpoint { .. },
    upstream_tls_more_in:   bool                    = false,
    upstream_use_tls:       bool                    = false,
    client_registered:      bool                    = false,
    upstream_registered:    bool                    = false,
    client_interest:        core::PollInterest      = core::PollInterest.None,
    upstream_interest:      core::PollInterest      = core::PollInterest.None,
    client_readable:        bool                    = false,
    client_writable:        bool                    = false,
    client_err:             bool                    = false,
    client_hup:             bool                    = false,
    upstream_readable:      bool                    = false,
    upstream_writable:      bool                    = false,
    upstream_err:           bool                    = false,
    upstream_hup:           bool                    = false,
    client_eof:             bool                    = false,
    upstream_eof:           bool                    = false,
    client_rx:              u8[..16384]             = [],
    client_tx:              u8[..16384]             = [],
    client_tls_rx:          u8[..16384]             = [],
    client_tls_tx:          u8[..20480]             = [],
    upstream_rx:            u8[..16384]             = [],
    upstream_tx:            u8[..16384]             = [],
    upstream_tls_rx:        u8[..16384]             = [],
    upstream_tls_tx:        u8[..20480]             = [],
    client_ip:              u8[..64]                = [],
    req_head:               ProxyRequestHead        = ProxyRequestHead { .. },
    relay:                  proxy::StreamRelayState = proxy::StreamRelayState { .. },
    pool_idx:               i32                     = -1,
    target_idx:             i32                     = -1,
    route_idx:              i32                     = -1,
    pool_name:              u8[..64]                = [],
    target_id:              u8[..64]                = [],
    route_name:             u8[..64]                = [],
    indices_orphaned:       bool                    = false,
    counted_target_active:  bool                    = false,
    tried_target_mask:      u16                     = 0,
    retry_count:            u8                      = 0,
    max_retries:            u8                      = 0,
    interim_1xx_count:      u8                      = 0,
    allow_retry_connect:    bool                    = false,
    upstream_wrote_any:     bool                    = false,
    resp_head_parsed:       bool                    = false,
    resp_head_sent:         bool                    = false,
    client_keep_alive:      bool                    = true,
    upstream_keep_alive:    bool                    = false,
    close_after_client_tx:  bool                    = false,
    reenter_keepalive:      bool                    = false,
    is_ws_upgrade:          bool                    = false,
    is_tcp_stream:          bool                    = false,
    send_proxy_v2:          bool                    = false,
    tcp_dst_port:           u16                     = 0,
    tcp_client_shutwr:      bool                    = false,
    tcp_upstream_shutwr:    bool                    = false,
    disable_buffering:      bool                    = false,
    max_body_bytes:         i64                     = 0,
    req_body_bytes_relayed: i64                     = 0,
    req_start_ns:           u64                     = 0,
    deadline_ns:            u64                     = 0,
    last_resp_status:       i32                     = 0,
    bytes_sent:             u64                     = 0,
    access_logged:          bool                    = false,
    h2_sess:                http2::H2EdgeSession    = http2::H2EdgeSession { .. },
    h2_goaway_sent:         bool                    = false,
    h2_needs_step:          bool                    = false,
    h2_tx_head_slab:        i32                     = -1,
    h2_tx_tail_slab:        i32                     = -1,
    h2_tx_bytes:            i64                     = 0,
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
    in_use:                 bool                           = false,
    conn_idx:               i32                            = -1,
    stream_id:              u32                            = 0,
    stage:                  H2StreamStage                  = H2StreamStage.Idle,
    upstream_fd:            i64                            = -1,
    upstream_pool_conn_id:  i32                            = -1,
    has_upstream_tls:       bool                           = false,
    upstream_tls:           tls::TlsEndpoint               = tls::TlsEndpoint { .. },
    upstream_tls_more_in:   bool                           = false,
    upstream_use_tls:       bool                           = false,
    upstream_registered:    bool                           = false,
    upstream_interest:      core::PollInterest             = core::PollInterest.None,
    upstream_readable:      bool                           = false,
    upstream_writable:      bool                           = false,
    upstream_err:           bool                           = false,
    upstream_hup:           bool                           = false,
    upstream_eof:           bool                           = false,
    upstream_rx:            u8[..16384]                    = [],
    upstream_tx:            u8[..16384]                    = [],
    upstream_tls_rx:        u8[..16384]                    = [],
    upstream_tls_tx:        u8[..20480]                    = [],
    up_head_head_slab:      i32                            = -1,
    up_head_tail_slab:      i32                            = -1,
    up_head_bytes:          i64                            = 0,
    req_body_head_slab:     i32                            = -1,
    req_body_tail_slab:     i32                            = -1,
    req_body_bytes:         i64                            = 0,
    req_end_seen:           bool                           = false,
    req_end_flushed:        bool                           = false,
    req_method:             u8[..16]                       = [],
    relay:                  proxy::StreamRelayState        = proxy::StreamRelayState { .. },
    resp_is_chunked:        bool                           = false,
    resp_chunk_fsm:         http_internal::ChunkFsmDecoder = http_internal::new_chunk_fsm_decoder(),
    pool_idx:               i32                            = -1,
    target_idx:             i32                            = -1,
    route_idx:              i32                            = -1,
    pool_name:              u8[..64]                       = [],
    target_id:              u8[..64]                       = [],
    route_name:             u8[..64]                       = [],
    listener_idx:           i32                            = -1,
    indices_orphaned:       bool                           = false,
    counted_target_active:  bool                           = false,
    tried_target_mask:      u16                            = 0,
    retry_count:            u8                             = 0,
    max_retries:            u8                             = 0,
    interim_1xx_count:      u8                             = 0,
    allow_retry_connect:    bool                           = false,
    upstream_wrote_any:     bool                           = false,
    upstream_keep_alive:    bool                           = false,
    resp_head_parsed:       bool                           = false,
    resp_head_sent:         bool                           = false,
    resp_fin_sent:          bool                           = false,
    h2_send_window_stalled: bool                           = false,
    pending_err_status:     i32                            = 0,
    disable_buffering:      bool                           = false,
    req_body_mode:          proxy::StreamBodyMode          = proxy::StreamBodyMode.FixedLength,
    req_content_length:     i64                            = 0,
    max_body_bytes:         i64                            = 0,
    req_body_bytes_relayed: i64                            = 0,
    req_path:               u8[..256]                      = [],
    req_start_ns:           u64                            = 0,
    deadline_ns:            u64                            = 0,
    last_resp_status:       i32                            = 0,
    bytes_sent:             u64                            = 0,
    access_logged:          bool                           = false,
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
    in_use:                   bool                           = false,
    ep_slot:                  i32                            = -1,
    h3_conn_slot:             i32                            = -1,
    conn_id:                  u64                            = 0,
    stream_id:                u64                            = 0,
    listener_idx:             i32                            = -1,
    stage:                    H2StreamStage                  = H2StreamStage.ConnectUpstream,
    req_method:               u8[..16]                       = [],
    req_body_mode:            proxy::StreamBodyMode          = proxy::StreamBodyMode.FixedLength,
    req_content_length:       i64                            = 0,
    req_body_bytes:           i64                            = 0,
    req_end_seen:             bool                           = false,
    req_end_flushed:          bool                           = false,
    route_idx:                i32                            = -1,
    pool_idx:                 i32                            = -1,
    target_idx:               i32                            = -1,
    route_name:               u8[..64]                       = [],
    pool_name:                u8[..64]                       = [],
    target_id:                u8[..64]                       = [],
    indices_orphaned:         bool                           = false,
    counted_target_active:    bool                           = false,
    tried_target_mask:        u16                            = 0,
    max_retries:              u8                             = 0,
    retry_count:              u8                             = 0,
    interim_1xx_count:        u8                             = 0,
    allow_retry_connect:      bool                           = false,
    disable_buffering:        bool                           = false,
    max_body_bytes:           i64                            = 0,
    upstream_fd:              i64                            = -1,
    upstream_pool_conn_id:    i32                            = -1,
    upstream_use_tls:         bool                           = false,
    upstream_poll_registered: bool                           = false,
    upstream_poll_interest:   core::PollInterest             = core::PollInterest.None,
    upstream_readable:        bool                           = false,
    upstream_writable:        bool                           = false,
    upstream_err:             bool                           = false,
    upstream_hup:             bool                           = false,
    upstream_eof:             bool                           = false,
    upstream_tls:             tls::TlsEndpoint               = tls::TlsEndpoint { .. },
    has_upstream_tls:         bool                           = false,
    upstream_tls_more_in:     bool                           = false,
    upstream_wrote_any:       bool                           = false,
    upstream_keep_alive:      bool                           = false,
    resp_head_parsed:         bool                           = false,
    resp_head_sent:           bool                           = false,
    resp_fin_pending:         bool                           = false,
    resp_fin_sent:            bool                           = false,
    resp_is_chunked:          bool                           = false,
    resp_chunk_stalled:       bool                           = false,
    resp_chunk_fsm:           http_internal::ChunkFsmDecoder = http_internal::new_chunk_fsm_decoder(),
    up_head_head_slab:        i32                            = -1,
    up_head_tail_slab:        i32                            = -1,
    up_head_bytes:            i64                            = 0,
    up_head_sent_off:         i64                            = 0,
    req_body_head_slab:       i32                            = -1,
    req_body_tail_slab:       i32                            = -1,
    req_body_bytes_queued:    i64                            = 0,
    tx_head_slab:             i32                            = -1,
    tx_tail_slab:             i32                            = -1,
    tx_slab_bytes:            i64                            = 0,
    upstream_rx:              u8[..16384]                    = [],
    upstream_tx:              u8[..16384]                    = [],
    upstream_tls_rx:          u8[..16384]                    = [],
    upstream_tls_tx:          u8[..20480]                    = [],
    relay:                    proxy::StreamRelayState        = proxy::StreamRelayState { .. },
    h3_send_stalled:          bool                           = false,
    pending_err_status:       i32                            = 0,
    req_body_bytes_relayed:   i64                            = 0,
    req_path:                 u8[..256]                      = [],
    req_start_ns:             u64                            = 0,
    deadline_ns:              u64                            = 0,
    last_resp_status:         i32                            = 0,
    bytes_sent:               u64                            = 0,
    access_logged:            bool                           = false,
}

// Per-worker non-blocking event-loop runtime owning `Poller`, connection slots,
// keep-alive upstream pool, route rate limiters, and buffered telemetry batches.
root struct WorkerRuntime {
    worker_id:                     i32                            = 0,
    has_snapshot:                  bool                           = false,
    last_snapshot_gen:             u64                            = 0,
    poller:                        net::Poller                    = net::Poller { .. },
    conns:                         ConnSlot[>..]                  = [],
    free_slots:                    i32[>..]                       = [],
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
    upstream_pool:                 net::StreamPool                = net::StreamPool { .. },
    limiters:                      security::EdgeRateLimiter[>..] = [],
    upstream_trust_store:          tls::TrustAnchorStore          = tls::TrustAnchorStore { .. },
    upstream_insecure_skip_verify: bool                           = false,
    target_active_conns:           i32[16][16]                    = [[0; 16]; 16],
    telem_queue:                   state::TelemetryBatch[>..]     = [],
    access_log_queue:              state::AccessLogEntry[>..]     = [],
    active_conn_count:             i32                            = 0,
    h3_active_conn_count:          i32                            = 0,
}

fn calc_deadline_ns(now_ns: u64, timeout_ms: u64) -> u64 {
    if timeout_ms == 0 {
        return 0;
    }
    return core::add_sat_u64(now_ns, core::mul_sat_u64(timeout_ms, 1000000));
}

fn default_pool_timeout_ms(kind: PoolTimeoutKind) -> u64 {
    match kind {
        Connect => { return CONN_DEFAULT_CONNECT_MS; },
        Read => { return CONN_DEFAULT_READ_MS; },
        Write => { return CONN_DEFAULT_WRITE_MS; },
        Idle => { return CONN_DEFAULT_IDLE_MS; },
    }
}

fn resolve_pool_timeout_ms_by_idx(
    snap:             const state::RuntimeSnapshot&,
    pool_idx:         i32,
    indices_orphaned: bool,
    kind:             PoolTimeoutKind,
) -> u64 {
    let dflt = default_pool_timeout_ms(kind);
    guard !indices_orphaned && pool_idx >= 0 && pool_idx < snap.pools.len else {
        return dflt;
    }
    let to .= snap.pools[pool_idx].timeouts;
    var raw: u64 = 0;
    match kind {
        Connect => { raw = to.connect_ms; },
        Read => { raw = to.read_ms; },
        Write => { raw = to.write_ms; },
        Idle => { raw = to.idle_ms; },
    }
    return if raw > 0 { raw } else { dflt };
}

fn resolve_pool_timeout_ms(
    snap: const state::RuntimeSnapshot&,
    slot: const ConnSlot&,
    kind: PoolTimeoutKind,
) -> u64 {
    return resolve_pool_timeout_ms_by_idx(snap, slot.pool_idx, slot.indices_orphaned, kind);
}

fn calc_elapsed_rtt_us_clamped(start_ns: u64, now_ns: u64) -> u64 {
    if start_ns == 0 {
        return 0;
    }
    // Shift by 10 (1024 ns/unit) keeps telemetry RTT branch- and division-free.
    return core::sub_sat_u64(now_ns, start_ns) >> 10;
}

fn slot_deregister_client(w: WorkerRuntime&, slot: ConnSlot&) {
    if slot.client_registered && slot.client_fd >= 0 {
        let _ = net::deregister_socket(w.poller, slot.client_fd as i32);
    }
    slot.client_registered = false;
    slot.client_interest = core::PollInterest.None;
}

fn slot_deregister_upstream(w: WorkerRuntime&, slot: ConnSlot&) {
    if slot.upstream_registered && slot.upstream_fd >= 0 {
        let _ = net::deregister_socket(w.poller, slot.upstream_fd as i32);
    }
    slot.upstream_registered = false;
    slot.upstream_interest = core::PollInterest.None;
}

fn sync_pool_target_active_count(
    snap:     state::RuntimeSnapshot&,
    pool_idx: i32,
    t_idx:    i32,
    new_val:  i32,
) {
    guard pool_idx >= 0 && pool_idx < snap.pools.len else { return; };
    let cl .= snap.pools[pool_idx].cluster;
    guard t_idx >= 0 && t_idx < cl.targets.len else { return; };
    cl.targets[t_idx].active_conns = max(0, new_val);
}

fn release_slot_target_active(
    w:    WorkerRuntime&,
    snap: state::RuntimeSnapshot&,
    slot: ConnSlot&,
) {
    guard slot.counted_target_active else { return; };
    slot.counted_target_active = false;
    let p_idx = slot.pool_idx;
    let t_idx = slot.target_idx;
    guard p_idx >= 0 && p_idx < TARGET_INDEX_CAP else { return; };
    guard t_idx >= 0 && t_idx < TARGET_INDEX_CAP else { return; };
    let cur = w.target_active_conns[p_idx][t_idx];
    let nxt = max(0, core::sub_sat_i64(cur, 1)) as i32;
    w.target_active_conns[p_idx][t_idx] = nxt;
    sync_pool_target_active_count(snap, p_idx, t_idx, nxt);
}

fn release_or_park_upstream_fd(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   ConnSlot&,
    mode:   UpstreamEndMode,
    now_ns: u64,
) {
    if slot.upstream_pool_conn_id >= 0 {
        if mode == UpstreamEndMode.ReleaseToPool {
            let _ = net::release_connection(
                w.upstream_pool, slot.upstream_pool_conn_id, now_ns as i64,
            );
        } else {
            let _ = net::close_pooled_connection(w.upstream_pool, slot.upstream_pool_conn_id);
        }
        slot.upstream_pool_conn_id = -1;
        return;
    }
    let can_park = mode == UpstreamEndMode.ReleaseToPool
        && !slot.indices_orphaned
        && !slot.upstream_use_tls
        && !slot.has_upstream_tls
        && slot.pool_idx >= 0
        && slot.pool_idx < snap.pools.len
        && slot.target_idx >= 0
        && slot.target_idx < snap.pools[slot.pool_idx].cluster.targets.len;
    if !can_park {
        net::tcp_close(slot.upstream_fd);
        return;
    }
    let _ = net::reclaim_idle_origin_groups(w.upstream_pool);
    let key = proxy_internal::build_upstream_pool_key(
        snap.pools[slot.pool_idx].cluster.targets[slot.target_idx],
    );
    let cid = net::register_connection(
        w.upstream_pool,
        key,
        net::NegotiatedProtocol.Http11,
        net::Transport.Tcp { fd: slot.upstream_fd },
        "",
        1,
        now_ns as i64,
        net::RespectLimits.Disabled,
    );
    if cid > 0 {
        let _ = net::release_connection(w.upstream_pool, cid, now_ns as i64);
    }
}

fn close_slot_upstream(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   ConnSlot&,
    mode:   UpstreamEndMode,
    now_ns: u64,
) {
    slot_deregister_upstream(w, slot);
    if slot.has_upstream_tls {
        let _ = tls::tls_endpoint_shutdown(slot.upstream_tls);
        tls::tls_endpoint_close(slot.upstream_tls);
        slot.has_upstream_tls = false;
    }
    if slot.upstream_fd >= 0 {
        release_or_park_upstream_fd(w, snap, slot, mode, now_ns);
        slot.upstream_fd = -1;
    }
    slot.upstream_rx.clear();
    slot.upstream_tx.clear();
    slot.upstream_tls_rx.clear();
    slot.upstream_tls_tx.clear();
    slot.upstream_eof = false;
    slot.upstream_readable = false;
    slot.upstream_writable = false;
    slot.upstream_err = false;
    slot.upstream_hup = false;
    slot.upstream_tls_more_in = false;
    release_slot_target_active(w, snap, slot);
}

fn emit_slot_telemetry(
    w:            WorkerRuntime&,
    pool_idx:     i32,
    target_idx:   i32,
    req_start_ns: u64,
    status_code:  i32,
    outcome:      TelemetryOutcomeFlag,
    active_snap:  i32,
    now_ns:       u64,
) {
    guard pool_idx >= 0 else { return; };
    let is_status = status_code > 0 || outcome != TelemetryOutcomeFlag.Normal;
    let req_delta: u64 = if is_status { 1 } else { 0 };
    let s2:        u64 = if status_code >= 200 && status_code < 300 { 1 } else { 0 };
    let s4:        u64 = if status_code >= 400 && status_code < 500 { 1 } else { 0 };
    let s5:        u64 = if status_code >= 500 { 1 } else { 0 };
    let rl:        u64 = if outcome == TelemetryOutcomeFlag.RateLimited { 1 } else { 0 };
    let raw_us = calc_elapsed_rtt_us_clamped(req_start_ns, now_ns);
    let batch = state::TelemetryBatch {
        worker_id:             w.worker_id,
        pool_idx:              pool_idx,
        target_idx:            target_idx,
        requests_delta:        req_delta,
        status_2xx_delta:      s2,
        status_4xx_delta:      s4,
        status_5xx_delta:      s5,
        rate_limited_delta:    rl,
        active_conns_snapshot: active_snap,
        last_rtt_us:           min(raw_us, 0xFFFFFFFF) as u32,
        passive_failure:       outcome == TelemetryOutcomeFlag.PassiveFailure,
    };
    guard w.telem_queue.len < 4096 else { return; };
    w.telem_queue.push(batch);
}

inline fn set_bounded_log_str<B>(dst: B&, src: const u8[:]) {
    let take = min(src.len, dst.cap);
    let _ = dst.try_set(src[..take]);
}

inline fn resolve_listener_name(
    snap:         const state::RuntimeSnapshot&,
    listener_idx: i32,
    cached:       const u8[:],
) -> const u8[:] {
    if listener_idx >= 0 && listener_idx < snap.listeners.len {
        return snap.listeners[listener_idx].name[..];
    }
    return cached;
}

inline fn resolve_snapshot_route_name(
    snap:      const state::RuntimeSnapshot&,
    route_idx: i32,
) -> const u8[:] {
    if route_idx >= 0 && route_idx < snap.routes.len {
        return snap.routes[route_idx].name[..];
    }
    return "";
}

inline fn resolve_snapshot_pool_name(
    snap:     const state::RuntimeSnapshot&,
    pool_idx: i32,
) -> const u8[:] {
    if pool_idx >= 0 && pool_idx < snap.pools.len {
        return snap.pools[pool_idx].name[..];
    }
    return "";
}

fn resolve_local_err_code(action: CoreAction, status_code: i32) -> const u8[:] {
    if action == CoreAction.ServeAcme || action == CoreAction.RedirectHttps || status_code < 400 {
        return "";
    }
    return match status_code {
        400 => "bad_request",
        404 => "no_route",
        405 => "method_not_allowed",
        413 => "body_too_large",
        417 => "expect_failed",
        429 => "rate_limited",
        431 => "hdr_too_large",
        500 => "internal_err",
        502 => "bad_gateway",
        503 => "unavailable",
        504 => "gateway_timeout",
        _ => "local_error",
    };
}

// Appends one structured access-log entry to `w.access_log_queue` if permitted by `log_level`
// and queue capacity (< 1024). Drops silently on full queue to avoid dataplane backpressure.
fn emit_access_log(
    w:            WorkerRuntime&,
    snap:         const state::RuntimeSnapshot&,
    proto:        state::AccessLogProto,
    listener:     const u8[:],
    client_ip:    const u8[:],
    method:       const u8[:],
    raw_uri:      const u8[:],
    status_code:  i32,
    route:        const u8[:],
    pool:         const u8[:],
    target:       const u8[:],
    bytes_sent:   u64,
    req_start_ns: u64,
    now_ns:       u64,
    err_code:     const u8[:],
) {
    guard state::should_emit_access_log(
        snap.runtime.log_level[..], status_code, err_code.len > 0,
    ) else {
        return;
    }
    guard w.access_log_queue.len < MAX_WORKER_ACCESS_LOG_QUEUE else { return; }

    let clean_path = state::strip_query_for_access_log(raw_uri);
    let lat_us = calc_elapsed_rtt_us_clamped(req_start_ns, now_ns);
    var entry = state::AccessLogEntry {
        ts_sec:      core::now().unix(),
        worker_id:   w.worker_id,
        proto:       proto,
        status_code: status_code,
        latency_us:  min(lat_us, 0xFFFFFFFF) as u32,
        bytes_sent:  bytes_sent,
        ..
    };
    set_bounded_log_str(entry.client_ip, client_ip);
    set_bounded_log_str(entry.listener, listener);
    set_bounded_log_str(entry.method, method);
    set_bounded_log_str(entry.path, clean_path);
    set_bounded_log_str(entry.route, route);
    set_bounded_log_str(entry.pool, pool);
    set_bounded_log_str(entry.target, target);
    set_bounded_log_str(entry.err_code, err_code);
    w.access_log_queue.push(entry);
}

fn emit_h1_slot_access_log(
    w:           WorkerRuntime&,
    snap:        const state::RuntimeSnapshot&,
    slot:        ConnSlot&,
    status_code: i32,
    err_code:    const u8[:],
    now_ns:      u64,
) {
    guard !slot.access_logged else { return; }
    slot.access_logged = true;
    let l_name = resolve_listener_name(snap, slot.listener_idx, slot.listener_name[..]);
    let proto = if slot.is_tcp_stream {
        state::AccessLogProto.Tcp
    } else {
        state::AccessLogProto.Http1
    };
    emit_access_log(
        w, snap, proto, l_name, slot.client_ip[..],
        slot.req_head.method[..], slot.req_head.uri[..], status_code,
        slot.route_name[..], slot.pool_name[..], slot.target_id[..],
        slot.bytes_sent, slot.req_start_ns, now_ns, err_code,
    );
}

fn emit_h1_abort_access_log(
    w:        WorkerRuntime&,
    snap:     const state::RuntimeSnapshot&,
    slot:     ConnSlot&,
    err_code: const u8[:],
    now_ns:   u64,
) {
    guard slot.req_start_ns > 0 && !slot.access_logged else { return; }
    let sc = if slot.resp_head_sent { slot.last_resp_status } else { 0 };
    emit_h1_slot_access_log(w, snap, slot, sc, err_code, now_ns);
}

fn reset_slot_request_state(slot: ConnSlot&) {
    reset_proxy_request_head(slot.req_head);
    slot.relay = proxy::StreamRelayState { .. };
    slot.pool_idx = -1;
    slot.target_idx = -1;
    slot.route_idx = -1;
    slot.pool_name.clear();
    slot.target_id.clear();
    slot.route_name.clear();
    slot.indices_orphaned = false;
    slot.counted_target_active = false;
    slot.tried_target_mask = 0;
    slot.retry_count = 0;
    slot.max_retries = 0;
    slot.interim_1xx_count = 0;
    slot.allow_retry_connect = false;
    slot.upstream_wrote_any = false;
    slot.upstream_tls_more_in = false;
    slot.upstream_hup = false;
    slot.resp_head_parsed = false;
    slot.resp_head_sent = false;
    slot.client_keep_alive = true;
    slot.upstream_keep_alive = false;
    slot.close_after_client_tx = false;
    slot.reenter_keepalive = false;
    slot.is_ws_upgrade = false;
    slot.is_tcp_stream = false;
    slot.send_proxy_v2 = false;
    slot.tcp_dst_port = 0;
    slot.tcp_client_shutwr = false;
    slot.tcp_upstream_shutwr = false;
    slot.disable_buffering = false;
    slot.max_body_bytes = 0;
    slot.req_body_bytes_relayed = 0;
    slot.req_start_ns = 0;
    slot.last_resp_status = 0;
    slot.bytes_sent = 0;
    slot.access_logged = false;
}

fn reset_conn_slot_all(slot: ConnSlot&) {
    reset_slot_request_state(slot);
    core::secure_zeroize_slice(slot.client_rx[..]);
    core::secure_zeroize_slice(slot.client_tx[..]);
    core::secure_zeroize_slice(slot.client_tls_rx[..]);
    core::secure_zeroize_slice(slot.client_tls_tx[..]);
    core::secure_zeroize_slice(slot.upstream_rx[..]);
    core::secure_zeroize_slice(slot.upstream_tx[..]);
    core::secure_zeroize_slice(slot.upstream_tls_rx[..]);
    core::secure_zeroize_slice(slot.upstream_tls_tx[..]);
    slot.in_use = false;
    slot.stage = ConnStage.Closing;
    slot.listener_idx = -1;
    slot.listener_name.clear();
    slot.client_fd = -1;
    slot.upstream_fd = -1;
    slot.upstream_pool_conn_id = -1;
    slot.has_client_tls = false;
    slot.client_tls = tls::TlsEndpoint { .. };
    slot.client_tls_more_in = false;
    slot.has_upstream_tls = false;
    slot.upstream_tls = tls::TlsEndpoint { .. };
    slot.upstream_use_tls = false;
    slot.client_registered = false;
    slot.upstream_registered = false;
    slot.client_interest = core::PollInterest.None;
    slot.upstream_interest = core::PollInterest.None;
    slot.client_readable = false;
    slot.client_writable = false;
    slot.client_err = false;
    slot.client_hup = false;
    slot.upstream_readable = false;
    slot.upstream_writable = false;
    slot.upstream_err = false;
    slot.upstream_hup = false;
    slot.client_eof = false;
    slot.upstream_eof = false;
    slot.client_rx.clear();
    slot.client_tx.clear();
    slot.client_tls_rx.clear();
    slot.client_tls_tx.clear();
    slot.upstream_rx.clear();
    slot.upstream_tx.clear();
    slot.upstream_tls_rx.clear();
    slot.upstream_tls_tx.clear();
    slot.client_ip.clear();
    slot.h2_sess = http2::H2EdgeSession { .. };
    slot.h2_goaway_sent = false;
    slot.h2_needs_step = false;
    slot.h2_tx_head_slab = -1;
    slot.h2_tx_tail_slab = -1;
    slot.h2_tx_bytes = 0;
    slot.deadline_ns = 0;
}

fn alloc_conn_slot(w: WorkerRuntime&) -> i32, bool {
    if w.free_slots.len > 0 {
        let last_i = core::sub_sat_i64(w.free_slots.len, 1);
        let idx = w.free_slots[last_i];
        w.free_slots.resize(last_i);
        reset_conn_slot_all(w.conns[idx]);
        w.conns[idx].in_use = true;
        w.active_conn_count = core::add_sat_i64(w.active_conn_count, 1) as i32;
        return idx, true;
    }
    guard w.conns.len < MAX_WORKER_CONN_SLOTS else {
        return -1, false;
    }
    let idx = w.conns.len as i32;
    w.conns.push(ConnSlot { in_use: true, .. });
    w.active_conn_count = core::add_sat_i64(w.active_conn_count, 1) as i32;
    return idx, true;
}

fn release_aborted_accept_slot(w: WorkerRuntime&, conn_idx: i32) {
    let slot .= w.conns[conn_idx];
    slot_deregister_client(w, slot);
    if slot.has_client_tls {
        tls::tls_endpoint_close(slot.client_tls);
        slot.has_client_tls = false;
    }
    slot.client_fd = -1;
    reset_conn_slot_all(slot);
    w.active_conn_count = max(0, core::sub_sat_i64(w.active_conn_count, 1)) as i32;
    w.free_slots.push(conn_idx);
}

fn close_conn_slot(
    w:        WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    conn_idx: i32,
    now_ns:   u64,
) {
    guard conn_idx >= 0 && conn_idx < w.conns.len else { return; };
    let slot .= w.conns[conn_idx];
    guard slot.in_use else { return; };

    let sync_ws = slot.counted_target_active &&
        (slot.is_ws_upgrade || slot.is_tcp_stream) &&
        slot.resp_head_sent &&
        !slot.indices_orphaned;
    if now_ns > 0 && slot.stage != ConnStage.KeepAliveIdle {
        let close_err: const u8[:] = if slot.stage == ConnStage.WsTunnel {
            ""
        } else {
            "conn_closed"
        };
        emit_h1_abort_access_log(w, snap, slot, close_err, now_ns);
    }
    let p_idx = slot.pool_idx;
    let t_idx = slot.target_idx;
    close_slot_upstream(w, snap, slot, UpstreamEndMode.CloseSocket, now_ns);
    if sync_ws {
        let live_after = worker_live_target_conns(w, p_idx, t_idx);
        emit_slot_telemetry(
            w, p_idx, t_idx, 0, 0, TelemetryOutcomeFlag.Normal, live_after, now_ns,
        );
    }
    slot_deregister_client(w, slot);
    if slot.has_client_tls {
        let _ = tls::tls_endpoint_shutdown(slot.client_tls);
        tls::tls_endpoint_close(slot.client_tls);
        slot.has_client_tls = false;
    }
    if slot.h2_sess.slot_idx >= 0 {
        http2::h2_edge_close(slot.h2_sess);
    }
    if slot.client_fd >= 0 {
        net::tcp_close(slot.client_fd);
        slot.client_fd = -1;
    }
    reset_conn_slot_all(slot);
    w.active_conn_count = max(0, core::sub_sat_i64(w.active_conn_count, 1)) as i32;
    w.free_slots.push(conn_idx);
}

// ---- Local Wire Error & Response Head Serialization ------------------------

inline fn resolve_via_name(snap: const state::RuntimeSnapshot&) -> const u8[:] {
    return if snap.runtime.via_pseudonym.len > 0 {
        snap.runtime.via_pseudonym[..]
    } else {
        "goose-edge"
    };
}

fn resolve_slot_altsvc_val(
    snap: const state::RuntimeSnapshot&,
    slot: const ConnSlot&,
    out:  u8[..64]&,
) {
    out.clear();
    guard slot.listener_idx >= 0 && slot.listener_idx < snap.listeners.len else { return; }
    format_listener_altsvc_value(snap.listeners[slot.listener_idx], out);
}

inline fn enter_closing_stage(slot: ConnSlot&, now_ns: u64) {
    slot.stage = ConnStage.Closing;
    slot.deadline_ns = calc_deadline_ns(now_ns, CONN_DEFAULT_CLOSE_MS);
}

fn queue_local_error_wire(
    status_code: i32,
    message:     const u8[:],
    dec:         CoreDecision&,
    via_name:    const u8[:],
    out_tx:      u8[..16384]&,
    altsvc_val:  const u8[:] = "",
) -> bool {
    reset_core_decision(dec);
    emit_error_decision(dec, status_code, message, false, via_name, 0, altsvc_val);
    return out_tx.try_append(dec.response_wire[..]);
}

fn queue_slot_local_error(
    snap:        const state::RuntimeSnapshot&,
    dec:         CoreDecision&,
    slot:        ConnSlot&,
    status_code: i32,
    message:     const u8[:],
) -> bool {
    var altsvc: u8[..64] = [];
    resolve_slot_altsvc_val(snap, slot, altsvc);
    let via_name = resolve_via_name(snap);
    var empty_arena = http::OverflowArena { .. };
    let is_maint = status_code == rfc::STATUS_SERVICE_UNAVAILABLE ||
        status_code == rfc::STATUS_BAD_GATEWAY ||
        status_code == rfc::STATUS_GATEWAY_TIMEOUT;
    var ok = false;
    if is_maint && snap.maintenance_html.len > 0 &&
        wants_html_error_page(slot.req_head.uri[..], slot.req_head.headers, empty_arena) {
        reset_core_decision(dec);
        emit_html_error_decision(
            dec, status_code, snap.maintenance_html[..], false, via_name, 5, altsvc[..],
        );
        ok = slot.client_tx.try_append(dec.response_wire[..]);
    } else {
        ok = queue_local_error_wire(status_code, message, dec, via_name, slot.client_tx, altsvc[..]);
    }
    if ok {
        slot.bytes_sent = core::add_sat_u64(slot.bytes_sent, dec.response_wire.len as u64);
    }
    return ok;
}

// Encodes listener ALPN token array into TLS length-prefixed ALPN wire bytes.
//
// Example:
//   enable_h2 = true, alpn_protocols = ["http/1.1"] -> out = "\x02h2\x08http/1.1", returns true
fn encode_listener_alpn_wire(lcfg: const config::ListenerConfig&, out: u8[..64]&) -> bool {
    out.clear();
    if lcfg.enable_h2 {
        guard out.try_push(2) && out.try_append("h2") else {
            out.clear();
            return false;
        }
    }
    for i in lcfg.alpn_protocols.len {
        let tok = lcfg.alpn_protocols[i][..];
        if tok == "h2" { continue; }
        guard tok.len > 0 && tok.len <= 255 && out.try_push(tok.len as u8) && out.try_append(tok) else {
            out.clear();
            return false;
        }
    }
    if out.len == 0 || (lcfg.enable_h2 && out.len == 3) {
        return out.try_append("\x08http/1.1");
    }
    return true;
}

fn append_until_eof_header_line(
    hn:  const u8[:],
    hv:  const u8[:],
    out: u8[..16384]&,
) -> bool {
    if hn.eq_ascii_fold("connection")
        || hn.eq_ascii_fold("transfer-encoding")
        || hn.eq_ascii_fold("content-length") {
        return true;
    }
    return out.try_append(hn) && out.try_append(": ") && out.try_append(hv) && out.try_append("\r\n");
}

inline fn append_until_eof_preamble(
    up_res:  const proxy::UpstreamHeadResult&,
    eff_via: const u8[:],
    out:     u8[..16384]&,
) -> bool {
    guard out.try_append("HTTP/1.1 ") else { return false; };
    guard core::sub_sat_i64(out.cap, out.len) >= 24 else { return false; };
    (up_res.status_code as u64).format_u64_dec(out);
    guard out.try_push(' ') else { return false; };
    guard out.try_append(rfc::status_phrase(up_res.status_code)) else { return false; };
    guard out.try_append("\r\nConnection: close\r\n") else { return false; };
    if !http::has_header(up_res.headers, "server") {
        guard out.try_append("Server: ")
            && out.try_append(eff_via)
            && out.try_append("\r\n") else { return false; };
    }
    return out.try_append("Via: 1.1 ") && out.try_append(eff_via) && out.try_append("\r\n");
}

fn serialize_until_eof_head(
    up_res:     const proxy::UpstreamHeadResult&,
    via_name:   const u8[:],
    altsvc_val: const u8[:],
    out:        u8[..16384]&,
) -> bool {
    let eff_via: const u8[:] = if via_name.len > 0 { via_name } else { "goose-edge" };
    guard append_until_eof_preamble(up_res, eff_via, out) else { return false; };
    for &ent in up_res.headers.entries {
        let hn = http::entry_name(up_res.headers, ent);
        let hv = http::entry_value(up_res.headers, ent);
        guard append_until_eof_header_line(hn, hv, out) else { return false; };
    }
    if altsvc_val.len > 0 && !http::has_header(up_res.headers, "alt-svc") {
        guard out.try_append("Alt-Svc: ")
            && out.try_append(altsvc_val)
            && out.try_append("\r\n") else { return false; };
    }
    return out.try_append("\r\n");
}

fn append_proxy_head_policy_headers(
    up_res:         const proxy::UpstreamHeadResult&,
    req_head:       const ProxyRequestHead&,
    via_name:       const u8[:],
    conn_policy:    ClientConnPolicy,
    chunked_policy: ChunkedHeaderPolicy,
    altsvc_val:     const u8[:],
    headers:        http::HeaderMap&,
) -> bool {
    if chunked_policy == ChunkedHeaderPolicy.EmitChunked {
        guard http::append_header(headers, "Transfer-Encoding", "chunked") else { return false; };
    }
    if up_res.is_upgrade_101 {
        return true;
    }
    var via_val: u8[..48] = [];
    guard via_val.try_append("1.1 ") && via_val.try_append(via_name) else { return false; };
    guard http::append_header(headers, "Via", via_val[..]) else { return false; };
    if altsvc_val.len > 0 && !http::has_header(headers, "alt-svc") {
        guard http::append_header(headers, "Alt-Svc", altsvc_val) else { return false; };
    }
    if conn_policy == ClientConnPolicy.Close {
        return http::append_header(headers, "Connection", "close");
    }
    if req_head.is_http10 {
        return http::append_header(headers, "Connection", "keep-alive");
    }
    return true;
}

fn serialize_framed_proxy_head(
    up_res:      const proxy::UpstreamHeadResult&,
    req_head:    const ProxyRequestHead&,
    dec:         CoreDecision&,
    eff_via:     const u8[:],
    conn_policy: ClientConnPolicy,
    is_empty:    bool,
    altsvc_val:  const u8[:],
    out:         u8[..16384]&,
) -> bool {
    var view = SerializedHeadView { status_code: up_res.status_code, headers: up_res.headers, .. };
    let is_head = req_head.method[..].eq_ascii_fold("HEAD");
    let chunked_policy = if up_res.is_chunked && !is_head && !is_empty {
        ChunkedHeaderPolicy.EmitChunked
    } else {
        ChunkedHeaderPolicy.OmitChunked
    };
    guard append_proxy_head_policy_headers(
        up_res, req_head, eff_via, conn_policy, chunked_policy, altsvc_val, view.headers,
    ) else {
        return false;
    }

    dec.response_wire.clear();
    let eff_len = if up_res.content_length >= 0 { up_res.content_length } else { 0 };
    server::serialize_http1_headers(view, eff_via, dec.response_wire, 0, eff_len);
    guard out.try_append(dec.response_wire[..]) else { return false; };
    dec.response_wire.clear();
    return true;
}

// Serializes an HTTP/1.1 response head from parsed upstream headers for the client.
// Handles 101 Switching Protocols, Transfer-Encoding: chunked, Content-Length / HEAD,
// and close-delimited UntilEof bodies without injecting bogus Content-Length: 0.
//
// Example:
//   up_res (200 OK, is_chunked = true) -> writes HTTP/1.1 head ending with \r\n\r\n
fn serialize_proxy_response_head(
    up_res:     const proxy::UpstreamHeadResult&,
    req_head:   const ProxyRequestHead&,
    dec:        CoreDecision&,
    via_name:   const u8[:],
    client_ka:  bool,
    out:        u8[..16384]&,
    altsvc_val: const u8[:] = "",
) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    let eff_via: const u8[:] = if via_name.len > 0 { via_name } else { "goose-edge" };
    let is_empty = up_res.is_upgrade_101 || rfc::is_empty_body_status(up_res.status_code);
    let eff_altsvc: const u8[:] = if up_res.is_upgrade_101 || proxy::is_interim_1xx_status(up_res.status_code) {
        ""
    } else {
        altsvc_val
    };
    if !up_res.is_chunked && up_res.content_length < 0 && !is_empty {
        guard serialize_until_eof_head(up_res, eff_via, eff_altsvc, out) else { return false; };
        committed = true;
        return true;
    }
    let conn_policy = if client_ka { ClientConnPolicy.KeepAlive } else { ClientConnPolicy.Close };
    guard serialize_framed_proxy_head(
        up_res, req_head, dec, eff_via, conn_policy, is_empty, eff_altsvc, out,
    ) else {
        return false;
    }
    committed = true;
    return true;
}

// ---- Shared Plain & TLS Non-Blocking Socket Wire Pumps ---------------------

fn pump_raw_tx_slice<B>(fd: i64, buf: B&) -> IoSideStep {
    if buf.len == 0 {
        return IoSideStep.WouldBlock;
    }
    let n = net::tcp_send(fd, buf[..]);
    if n > 0 {
        buf.compact_wire_buffer(n);
        return IoSideStep.Progress;
    }
    return if n == -2 { IoSideStep.WouldBlock } else { IoSideStep.ClosedOrError };
}

fn flush_raw_wire_buf<B>(fd: i64, wire_buf: B&) -> bool {
    for _ in 4 {
        if wire_buf.len == 0 {
            return true;
        }
        let r = pump_raw_tx_slice(fd, wire_buf);
        if r == IoSideStep.ClosedOrError { return false; }
        if r == IoSideStep.WouldBlock { return true; }
    }
    return true;
}

fn drain_tls_to_wire_buf(ep: tls::TlsEndpoint&, wire_buf: u8[..20480]&) -> bool {
    var scratch: u8[8192] = [0; 8192];
    for _ in 4 {
        let space = core::sub_sat_i64(wire_buf.cap, wire_buf.len);
        if space <= 0 {
            return true;
        }
        let dn, st = tls::tls_endpoint_drain_wire(ep, scratch[..min(space, 8192)]);
        if dn > 0 {
            guard wire_buf.try_append(scratch[..dn]) else { return false; };
        }
        if st == tls::TlsBackendStatus.WantRead || dn == 0 {
            return true;
        }
        if st != tls::TlsBackendStatus.Ok && st != tls::TlsBackendStatus.WantWrite {
            return false;
        }
    }
    return true;
}

fn is_tls_rx_recoverable(st: tls::TlsBackendStatus) -> bool {
    return st == tls::TlsBackendStatus.Ok
        || st == tls::TlsBackendStatus.WantRead
        || st == tls::TlsBackendStatus.WantWrite;
}

fn flush_plain_side_tx(fd: i64, buf: u8[..16384]&) -> bool {
    for _ in 4 {
        if buf.len == 0 {
            return true;
        }
        let r = pump_raw_tx_slice(fd, buf);
        if r == IoSideStep.ClosedOrError { return false; }
        if r == IoSideStep.WouldBlock { return true; }
    }
    return true;
}

fn flush_tls_side_tx(
    fd:     i64,
    ep:     tls::TlsEndpoint&,
    app_tx: u8[..16384]&,
    tls_tx: u8[..20480]&,
) -> bool {
    for _ in 4 {
        if app_tx.len > 0 && tls::tls_endpoint_is_established(ep) {
            let wn, wst = tls::tls_endpoint_write_app(ep, app_tx[..]);
            if wn > 0 {
                app_tx.compact_wire_buffer(wn);
            }
            guard is_tls_rx_recoverable(wst) else { return false; };
        }
        guard drain_tls_to_wire_buf(ep, tls_tx) else { return false; };
        guard flush_raw_wire_buf(fd, tls_tx) else { return false; };
        if tls_tx.len > 0 {
            return true;
        }
        if app_tx.len == 0 && tls::tls_endpoint_pending_wire(ep) == 0 {
            return true;
        }
    }
    return true;
}

fn flush_upstream_tls_handshake_tx(slot: ConnSlot&) -> bool {
    guard slot.upstream_fd >= 0 && slot.has_upstream_tls else { return true; };
    guard drain_tls_to_wire_buf(slot.upstream_tls, slot.upstream_tls_tx) else { return false; };
    return flush_raw_wire_buf(slot.upstream_fd, slot.upstream_tls_tx);
}

fn flush_client_tx(slot: ConnSlot&) -> bool {
    if !slot.has_client_tls {
        return flush_plain_side_tx(slot.client_fd, slot.client_tx);
    }
    return flush_tls_side_tx(slot.client_fd, slot.client_tls, slot.client_tx, slot.client_tls_tx);
}

fn flush_upstream_tx(slot: ConnSlot&) -> bool {
    guard slot.upstream_fd >= 0 else { return true; };
    if slot.upstream_tx.len > 0 {
        slot.upstream_wrote_any = true;
    }
    if !slot.has_upstream_tls {
        return flush_plain_side_tx(slot.upstream_fd, slot.upstream_tx);
    }
    return flush_tls_side_tx(
        slot.upstream_fd, slot.upstream_tls, slot.upstream_tx, slot.upstream_tls_tx,
    );
}

fn pump_plain_side_rx(fd: i64, app_rx: u8[..16384]&, eof_flag: bool&) -> bool {
    let space = core::sub_sat_i64(app_rx.cap, app_rx.len);
    if space <= 0 || eof_flag {
        return true;
    }
    var scratch: u8[8192] = [0; 8192];
    let n = net::tcp_recv_nonblocking_slice(fd, scratch[..min(space, CONN_WIRE_IO_CHUNK)]);
    if n > 0 {
        return app_rx.try_append(scratch[..n]);
    }
    if n == 0 {
        eof_flag = true;
        return true;
    }
    return n == -2;
}

fn read_tls_app_into_rx(
    ep:       tls::TlsEndpoint&,
    app_rx:   u8[..16384]&,
    eof_flag: bool&,
    more_in:  bool&,
) -> bool {
    more_in = false;
    var scratch: u8[8192] = [0; 8192];
    for _ in 8 {
        let plain_space = core::sub_sat_i64(app_rx.cap, app_rx.len);
        if plain_space <= 0 {
            more_in = true;
            return true;
        }
        let rn, rst = tls::tls_endpoint_read_app(ep, scratch[..min(plain_space, CONN_WIRE_IO_CHUNK)]);
        if rn > 0 {
            guard app_rx.try_append(scratch[..rn]) else { return false; };
            if app_rx.len >= app_rx.cap {
                more_in = true;
                return true;
            }
            continue;
        }
        if rst == tls::TlsBackendStatus.Closed {
            eof_flag = true;
            return true;
        }
        return rst == tls::TlsBackendStatus.Ok || rst == tls::TlsBackendStatus.WantRead;
    }
    more_in = true;
    return true;
}

fn pump_tls_feed_loop(
    fd:          i64,
    ep:          tls::TlsEndpoint&,
    tls_rx:      u8[..16384]&,
    eof_flag:    bool&,
    out_stalled: bool&,
) -> bool {
    out_stalled = false;
    for _ in 4 {
        if core::sub_sat_i64(tls_rx.cap, tls_rx.len) > 0 && !eof_flag {
            guard pump_plain_side_rx(fd, tls_rx, eof_flag) else { return false; };
        }
        guard tls_rx.len > 0 else { return true; };
        let fed, fst = tls::tls_endpoint_feed_wire(ep, tls_rx[..]);
        if fed > 0 {
            tls_rx.compact_wire_buffer(fed);
        }
        guard is_tls_rx_recoverable(fst) else { return false; };
        if fed == 0 {
            out_stalled = true;
            return true;
        }
    }
    return true;
}

fn pump_tls_established_rx(
    fd:           i64,
    ep:           tls::TlsEndpoint&,
    app_rx:       u8[..16384]&,
    tls_rx:       u8[..16384]&,
    tls_tx:       u8[..20480]&,
    eof_flag:     bool&,
    feed_stalled: bool&,
    more_in:      bool&,
) -> bool {
    var drained = false;
    for pass in 4 {
        if pass > 0 {
            guard pump_tls_feed_loop(fd, ep, tls_rx, eof_flag, feed_stalled) else { return false; };
            guard drain_tls_to_wire_buf(ep, tls_tx) else { return false; };
        }
        let app_before = app_rx.len;
        guard read_tls_app_into_rx(ep, app_rx, eof_flag, more_in) else { return false; };
        drained = app_rx.len > app_before;
        if more_in || tls_rx.len == 0 || !drained || app_rx.len >= app_rx.cap {
            break;
        }
        if !feed_stalled {
            more_in = true;
            return true;
        }
    }
    if !more_in && tls_rx.len > 0 && (!feed_stalled || drained) {
        more_in = true;
    }
    return true;
}

fn pump_tls_side_rx(
    fd:       i64,
    ep:       tls::TlsEndpoint&,
    app_rx:   u8[..16384]&,
    tls_rx:   u8[..16384]&,
    tls_tx:   u8[..20480]&,
    eof_flag: bool&,
    more_in:  bool&,
) -> bool {
    var feed_stalled = false;
    guard pump_tls_feed_loop(fd, ep, tls_rx, eof_flag, feed_stalled) else { return false; };
    guard drain_tls_to_wire_buf(ep, tls_tx) else { return false; };
    if !tls::tls_endpoint_is_established(ep) {
        more_in = tls_rx.len > 0 && !feed_stalled;
        return true;
    }
    return pump_tls_established_rx(
        fd, ep, app_rx, tls_rx, tls_tx, eof_flag, feed_stalled, more_in,
    );
}

fn pump_client_rx(slot: ConnSlot&) -> bool {
    if !slot.has_client_tls {
        return pump_plain_side_rx(slot.client_fd, slot.client_rx, slot.client_eof);
    }
    return pump_tls_side_rx(
        slot.client_fd, slot.client_tls, slot.client_rx,
        slot.client_tls_rx, slot.client_tls_tx, slot.client_eof, slot.client_tls_more_in,
    );
}

fn pump_upstream_rx(slot: ConnSlot&) -> bool {
    guard slot.upstream_fd >= 0 else { return true; };
    if !slot.has_upstream_tls {
        return pump_plain_side_rx(slot.upstream_fd, slot.upstream_rx, slot.upstream_eof);
    }
    return pump_tls_side_rx(
        slot.upstream_fd, slot.upstream_tls, slot.upstream_rx,
        slot.upstream_tls_rx, slot.upstream_tls_tx, slot.upstream_eof, slot.upstream_tls_more_in,
    );
}

// ---- Server & Upstream TLS Endpoints ---------------------------------------

fn open_server_tls_for_slot(
    snap:         const state::RuntimeSnapshot&,
    listener_idx: i32,
) -> tls::TlsEndpoint, bool {
    guard listener_idx >= 0 && listener_idx < snap.listeners.len else {
        return tls::TlsEndpoint { .. }, false;
    }
    var cfg = tls::TlsBackendConfig {
        kind:                   tls::TlsBackendKind.PureGoose,
        min_version:            tls::TlsMinVersion.Tls13,
        is_server:              true,
        defer_sni_credentials:  true,
        require_alpn_match:     true,
        use_system_roots:       false,
        enable_session_tickets: false,
        ..
    };
    guard encode_listener_alpn_wire(snap.listeners[listener_idx], cfg.alpn_wire) else {
        return tls::TlsEndpoint { .. }, false;
    }
    let ep, st = tls::tls_endpoint_open(cfg);
    return ep, st == tls::TlsBackendStatus.Ok;
}

fn open_client_tls_for_target(
    w:      const WorkerRuntime&,
    target: const proxy::UpstreamTarget&,
) -> tls::TlsEndpoint, bool {
    var cfg = tls::TlsBackendConfig {
        kind:                   tls::TlsBackendKind.PureGoose,
        min_version:            tls::TlsMinVersion.Tls13,
        is_server:              false,
        enable_session_tickets: false,
        ..
    };
    if w.upstream_trust_store.anchors.len > 0 {
        cfg.trust_store = w.upstream_trust_store;
        cfg.use_system_roots = false;
    } else if w.upstream_insecure_skip_verify {
        cfg.insecure_skip_verify = true;
        cfg.use_system_roots = false;
    } else {
        cfg.use_system_roots = true;
    }
    let sni = if target.sni_host.len > 0 { target.sni_host[..] } else { target.host[..] };
    guard cfg.server_name.try_set(sni) else { return tls::TlsEndpoint { .. }, false; };
    guard cfg.alpn_wire.try_set("\x08http/1.1") else { return tls::TlsEndpoint { .. }, false; };
    let ep, st = tls::tls_endpoint_open(cfg);
    return ep, st == tls::TlsBackendStatus.Ok;
}

fn apply_server_sni_credentials(
    snap: const state::RuntimeSnapshot&,
    slot: ConnSlot&,
) -> bool {
    let sni = tls::tls_endpoint_client_sni(slot.client_tls);
    var creds, ok = server::resolve_sni_registry(snap.sni, sni[..]);
    if !ok && slot.listener_idx >= 0 && slot.listener_idx < snap.listeners.len {
        let d_creds, d_ok = state::resolve_default_listener_cert(snap, slot.listener_idx);
        creds = d_creds;
        ok = d_ok;
    }
    guard ok else { return false; };
    let set_st = tls::tls_endpoint_set_server_credentials_pem(
        slot.client_tls, creds.cert_pem, creds.key_pem,
    );
    return set_st == tls::TlsBackendStatus.Ok;
}

fn step_server_tls_handshake_iter(
    snap: const state::RuntimeSnapshot&,
    slot: ConnSlot&,
) -> i32 {
    let hs = tls::tls_endpoint_step_handshake(slot.client_tls);
    if hs == tls::TlsBackendStatus.NeedSniCredentials {
        if !apply_server_sni_credentials(snap, slot) {
            let _ = drain_tls_to_wire_buf(slot.client_tls, slot.client_tls_tx);
            return -1;
        }
        return 2;
    }
    guard drain_tls_to_wire_buf(slot.client_tls, slot.client_tls_tx)
        && flush_raw_wire_buf(slot.client_fd, slot.client_tls_tx) else {
        return -1;
    }
    if slot.client_tls_rx.len > 0 && !pump_client_rx(slot) {
        return -1;
    }
    if tls::tls_endpoint_is_established(slot.client_tls) {
        return 1;
    }
    return if is_tls_rx_recoverable(hs) { 0 } else { -1 };
}

inline fn is_tls_handshake_eof_stalled(
    ep:         const tls::TlsEndpoint&,
    eof_flag:   bool,
    tls_rx_len: i64,
) -> bool {
    return eof_flag && tls_rx_len == 0 && !tls::tls_endpoint_is_established(ep);
}

fn maybe_enter_h2_multiplex(
    snap:   const state::RuntimeSnapshot&,
    slot:   ConnSlot&,
    now_ns: u64,
) -> bool {
    guard slot.listener_idx >= 0 && slot.listener_idx < snap.listeners.len else { return false; }
    guard snap.listeners[slot.listener_idx].enable_h2 else { return false; }
    let alpn = tls::tls_endpoint_selected_alpn(slot.client_tls);
    guard alpn[..] == "h2" else { return false; }
    let sess = http2::h2_edge_open(H2_EDGE_MAX_STREAMS_CAP, H2_EDGE_INIT_WINDOW_BYTES);
    guard sess.slot_idx >= 0 else {
        enter_closing_stage(slot, now_ns);
        return true;
    }
    slot.stage = ConnStage.H2Multiplex;
    slot.h2_sess = sess;
    slot.h2_needs_step = true;
    slot.deadline_ns = calc_deadline_ns(now_ns, CONN_DEFAULT_READ_MS);
    return true;
}

fn step_stage_tls_handshake(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   ConnSlot&,
    now_ns: u64,
) {
    guard flush_raw_wire_buf(slot.client_fd, slot.client_tls_tx) && pump_client_rx(slot) else {
        enter_closing_stage(slot, now_ns);
        return;
    }
    for _ in 6 {
        let rc = step_server_tls_handshake_iter(snap, slot);
        if rc == 2 { continue; }
        if rc == 1 {
            if !maybe_enter_h2_multiplex(snap, slot, now_ns) {
                slot.stage = ConnStage.ReadClientHead;
                slot.deadline_ns = calc_deadline_ns(now_ns, CONN_DEFAULT_READ_MS);
            }
            return;
        }
        if rc == 0 { break; }
        enter_closing_stage(slot, now_ns);
        return;
    }
    if is_tls_handshake_eof_stalled(slot.client_tls, slot.client_eof, slot.client_tls_rx.len) {
        enter_closing_stage(slot, now_ns);
    }
}

// ---- HTTP/1.1 Head Parsing, Core Routing & Upstream Target Retry -----------

fn handle_non_forward_decision(
    w:      WorkerRuntime&,
    snap:   const state::RuntimeSnapshot&,
    dec:    CoreDecision&,
    slot:   ConnSlot&,
    now_ns: u64,
) {
    let keep_clean_local = slot.req_head.keep_alive
        && !snap.is_draining
        && dec.status_code < 400
        && slot.req_head.body_mode == proxy::StreamBodyMode.FixedLength
        && slot.req_head.content_length == 0;
    let r_name = resolve_snapshot_route_name(snap, dec.route_idx);
    let p_name = resolve_snapshot_pool_name(snap, dec.pool_idx);
    let l_name = resolve_listener_name(snap, slot.listener_idx, slot.listener_name[..]);
    guard slot.client_tx.try_append(dec.response_wire[..]) else {
        slot.access_logged = true;
        emit_access_log(
            w, snap, state::AccessLogProto.Http1, l_name, slot.client_ip[..],
            slot.req_head.method[..], slot.req_head.uri[..], dec.status_code,
            r_name, p_name, "", slot.bytes_sent, slot.req_start_ns, now_ns, "tx_overflow",
        );
        enter_closing_stage(slot, now_ns);
        return;
    }
    slot.bytes_sent = core::add_sat_u64(slot.bytes_sent, dec.response_wire.len as u64);
    slot.access_logged = true;
    emit_access_log(
        w, snap, state::AccessLogProto.Http1, l_name, slot.client_ip[..],
        slot.req_head.method[..], slot.req_head.uri[..], dec.status_code,
        r_name, p_name, "", slot.bytes_sent, slot.req_start_ns, now_ns,
        resolve_local_err_code(dec.action, dec.status_code),
    );
    if dec.status_code == 429 && dec.route_idx >= 0 {
        emit_slot_telemetry(
            w, dec.pool_idx, -1, slot.req_start_ns, 429,
            TelemetryOutcomeFlag.RateLimited, 0, now_ns,
        );
    }
    slot.reenter_keepalive = keep_clean_local;
    slot.close_after_client_tx = !keep_clean_local;
    enter_closing_stage(slot, now_ns);
}

fn dispatch_forward_upstream(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    CoreDecision&,
    slot:   ConnSlot&,
    now_ns: u64,
) {
    if snap.is_draining {
        let live_cur = worker_live_target_conns(w, dec.pool_idx, dec.target_idx);
        sync_pool_target_active_count(snap, dec.pool_idx, dec.target_idx, live_cur);
        let _ = queue_slot_local_error(snap, dec, slot, 503, "Service Unavailable");
        let l_name = resolve_listener_name(snap, slot.listener_idx, slot.listener_name[..]);
        slot.access_logged = true;
        emit_access_log(
            w, snap, state::AccessLogProto.Http1, l_name, slot.client_ip[..],
            slot.req_head.method[..], slot.req_head.uri[..], 503,
            resolve_snapshot_route_name(snap, dec.route_idx),
            resolve_snapshot_pool_name(snap, dec.pool_idx),
            "", slot.bytes_sent, slot.req_start_ns, now_ns, "draining",
        );
        slot.close_after_client_tx = true;
        enter_closing_stage(slot, now_ns);
        return;
    }
    guard dec.pool_idx >= 0 && dec.pool_idx < snap.pools.len
        && dec.route_idx >= 0 && dec.route_idx < snap.routes.len
        && dec.target_idx >= 0 && dec.target_idx < snap.pools[dec.pool_idx].target_ids.len else {
        let _ = queue_slot_local_error(snap, dec, slot, 502, "Bad Gateway");
        emit_h1_slot_access_log(w, snap, slot, 502, "bad_gateway", now_ns);
        slot.close_after_client_tx = true;
        enter_closing_stage(slot, now_ns);
        return;
    }

    slot.pool_idx = dec.pool_idx;
    slot.target_idx = dec.target_idx;
    slot.route_idx = dec.route_idx;
    slot.indices_orphaned = false;
    let _ = slot.pool_name.try_set(snap.pools[dec.pool_idx].name[..]);
    let _ = slot.target_id.try_set(snap.pools[dec.pool_idx].target_ids[dec.target_idx][..]);
    let _ = slot.route_name.try_set(snap.routes[dec.route_idx].name[..]);
    slot.counted_target_active = true;
    slot.tried_target_mask = core::shl_sat_u64(1, dec.target_idx as u32) as u16;
    if slot.pool_idx >= 0 && slot.pool_idx < TARGET_INDEX_CAP
        && slot.target_idx >= 0 && slot.target_idx < TARGET_INDEX_CAP {
        let cur = w.target_active_conns[slot.pool_idx][slot.target_idx];
        w.target_active_conns[slot.pool_idx][slot.target_idx] = core::add_sat_i64(cur, 1) as i32;
    }

    let rcfg .= snap.routes[dec.route_idx];
    slot.max_body_bytes = rcfg.max_body_bytes;
    if slot.req_head.body_mode == proxy::StreamBodyMode.FixedLength
        && slot.max_body_bytes > 0
        && slot.req_head.content_length > slot.max_body_bytes {
        release_slot_target_active(w, snap, slot);
        let live_after = worker_live_target_conns(w, slot.pool_idx, slot.target_idx);
        let _ = queue_slot_local_error(snap, dec, slot, 413, "Content Too Large");
        emit_h1_slot_access_log(w, snap, slot, 413, "body_too_large", now_ns);
        emit_slot_telemetry(
            w, slot.pool_idx, slot.target_idx, slot.req_start_ns, 413,
            TelemetryOutcomeFlag.Normal, live_after, now_ns,
        );
        slot.close_after_client_tx = true;
        enter_closing_stage(slot, now_ns);
        return;
    }

    guard slot.upstream_tx.try_append(dec.upstream_head[..]) else {
        release_slot_target_active(w, snap, slot);
        emit_h1_slot_access_log(w, snap, slot, 502, "upstream_tx_full", now_ns);
        enter_closing_stage(slot, now_ns);
        return;
    }
    slot.allow_retry_connect = dec.allow_retry_connect;
    slot.max_retries = rcfg.retry_idempotent_on_connect_fail;
    slot.retry_count = 0;
    slot.interim_1xx_count = 0;
    slot.upstream_wrote_any = false;
    slot.resp_head_parsed = false;
    slot.resp_head_sent = false;
    slot.client_keep_alive = slot.req_head.keep_alive && !snap.is_draining;
    slot.upstream_keep_alive = false;
    slot.is_ws_upgrade = dec.is_ws_upgrade;
    slot.disable_buffering = dec.disable_buffering;
    slot.req_body_bytes_relayed = 0;
    slot.relay = proxy::relay_init(
        slot.req_head.body_mode, slot.req_head.content_length, proxy::StreamBodyMode.UntilEof, 0,
    );
    let c_ms = resolve_pool_timeout_ms(snap, slot, PoolTimeoutKind.Connect);
    slot.deadline_ns = calc_deadline_ns(now_ns, c_ms);
    slot.stage = ConnStage.ConnectUpstream;
}

fn step_stage_read_client_head(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    CoreDecision&,
    slot:   ConnSlot&,
    now_ns: u64,
) {
    if slot.listener_idx < 0 || slot.listener_idx >= snap.listeners.len {
        enter_closing_stage(slot, now_ns);
        return;
    }
    if slot.client_rx.len == 0 && slot.client_eof {
        enter_closing_stage(slot, now_ns);
        return;
    }
    var body_off: i64 = 0;
    let parse_rc = parse_http1_request_head(
        slot.client_rx[..],
        snap.runtime.max_header_bytes,
        slot.client_ip[..],
        slot.has_client_tls,
        slot.req_head,
        body_off,
    );
    if parse_rc == H1_PARSE_INCOMPLETE {
        if slot.client_eof {
            enter_closing_stage(slot, now_ns);
        }
        return;
    }
    if parse_rc == H1_PARSE_ERROR {
        let sc = if slot.req_head.error_status > 0 { slot.req_head.error_status } else { 400 };
        let _ = queue_slot_local_error(snap, dec, slot, sc, rfc::status_phrase(sc));
        emit_h1_slot_access_log(
            w, snap, slot, sc, resolve_local_err_code(CoreAction.RespondError, sc), now_ns,
        );
        slot.close_after_client_tx = true;
        enter_closing_stage(slot, now_ns);
        return;
    }

    slot.client_rx.compact_wire_buffer(body_off);
    slot.req_start_ns = now_ns;
    reset_core_decision(dec);
    let _ = evaluate_request_core(
        snap, w.limiters, snap.listeners[slot.listener_idx], slot.req_head, now_ns, dec,
    );
    if dec.action != CoreAction.ForwardUpstream {
        handle_non_forward_decision(w, snap, dec, slot, now_ns);
        return;
    }
    dispatch_forward_upstream(w, snap, dec, slot, now_ns);
}

fn prepare_masked_retry_proxy(
    snap:       const state::RuntimeSnapshot&,
    slot:       const ConnSlot&,
    pool_cfg:   const state::SnapshotPool&,
    route_cfg:  const config::RouteConfig&,
    worker_cap: i32,
    out_rp:     proxy::ReverseProxy&,
) -> bool {
    out_rp = proxy::new_reverse_proxy(pool_cfg.cluster.policy);
    out_rp.config = build_route_proxy_config(
        snap.runtime, pool_cfg, route_cfg, slot.is_ws_upgrade, resolve_via_name(snap),
    );
    out_rp.cluster = pool_cfg.cluster;
    for i in out_rp.cluster.targets.len {
        let bit = core::shl_sat_u64(1, i as u32) as u16;
        if (slot.tried_target_mask & bit) != 0 {
            out_rp.cluster.targets[i].is_healthy = false;
        }
    }
    mask_saturated_targets(out_rp.cluster, worker_cap);
    return has_selectable_target(out_rp.cluster, worker_cap);
}

fn commit_retry_upstream_target(
    w:        WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    pool_cfg: const state::SnapshotPool&,
    rp:       const proxy::ReverseProxy&,
    slot:     ConnSlot&,
    new_idx:  i32,
) {
    sync_selected_cluster_state(snap.pools[slot.pool_idx].cluster, rp.cluster, new_idx);
    slot.target_idx = new_idx;
    let _ = slot.target_id.try_set(pool_cfg.target_ids[new_idx][..]);
    slot.counted_target_active = true;
    slot.tried_target_mask |= core::shl_sat_u64(1, new_idx as u32) as u16;
    if slot.pool_idx < TARGET_INDEX_CAP && new_idx < TARGET_INDEX_CAP {
        let cur = w.target_active_conns[slot.pool_idx][new_idx];
        w.target_active_conns[slot.pool_idx][new_idx] = core::add_sat_i64(cur, 1) as i32;
    }
}

fn select_retry_upstream_target(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   ConnSlot&,
    now_ns: u64,
) -> bool {
    guard !slot.indices_orphaned
        && slot.pool_idx >= 0 && slot.pool_idx < snap.pools.len
        && slot.route_idx >= 0 && slot.route_idx < snap.routes.len else {
        return false;
    }
    let pool_cfg .= snap.pools[slot.pool_idx];
    let route_cfg .= snap.routes[slot.route_idx];
    let worker_cap = calc_worker_target_cap(pool_cfg.max_conns_per_target, snap.runtime.workers);

    var rp = proxy::ReverseProxy { .. };
    guard prepare_masked_retry_proxy(snap, slot, pool_cfg, route_cfg, worker_cap, rp) else {
        return false;
    }

    let raw_path, raw_query, has_q = slot.req_head.uri[..].split_once_byte('?');
    var rewritten_uri: u8[..2048] = [];
    guard router::rewrite_route_uri(
        raw_path, raw_query, has_q, route_cfg.strip_prefix[..], rewritten_uri,
    ) else {
        return false;
    }

    var fwd_in = slot.req_head.headers;
    var fwd_arena = http::OverflowArena { .. };
    defer http::reset_overflow_arena(fwd_arena);
    guard build_forwarded_input_headers(slot.req_head, fwd_in, fwd_arena) else { return false; };
    var hash_key: u8[..256] = [];
    if pool_cfg.cluster.policy == proxy::LbPolicy.ConsistentHash {
        let _ = router::extract_hash_key(
            pool_cfg.hash_key, slot.req_head.client_ip[..],
            slot.req_head.uri[..], slot.req_head.headers, hash_key,
        );
    }

    let fallback_scheme: const u8[:] = if slot.has_client_tls { "https" } else { "http" };
    let eff_scheme = if slot.req_head.scheme.len > 0 { slot.req_head.scheme[..] } else { fallback_scheme };
    var new_head: u8[>..] = [];
    let new_idx, ok = proxy::prepare_proxy_head_with_key_at_spill(
        rp, slot.req_head.method[..], rewritten_uri[..], fwd_in, fwd_arena,
        slot.client_ip[..], eff_scheme, hash_key[..], new_head, now_ns,
    );
    guard ok && new_idx >= 0 else { return false; };
    guard slot.upstream_tx.try_set(new_head[..]) else {
        proxy::release_upstream_connection(rp.cluster, new_idx);
        return false;
    }
    commit_retry_upstream_target(w, snap, pool_cfg, rp, slot, new_idx);
    return true;
}

inline fn try_push_be_u16(out: u8[..16384]&, val: u16) -> bool {
    return out.try_push(((val >> 8) & 0xFF) as u8) && out.try_push((val & 0xFF) as u8);
}

// Appends a HAProxy PROXY Protocol v2 header (IPv4 TCP, IPv6 TCP, or LOCAL fallback) into `out`.
// Rolls back `out.len` on capacity overflow.
//
// Example:
//   client_ip = "203.0.113.10", dst_port = 1080
//   returns: true (appends 28-byte IPv4 PROXY v2 header to `out`)
fn encode_proxy_protocol_v2(client_ip: const u8[:], dst_port: u16, out: u8[..16384]&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    guard out.try_append(PROXY_V2_SIG[..]) else { return false; }
    let ip, ok_ip = core::parse_ip_addr(client_ip);
    if ok_ip && ip.family == core::IpFamily.V4 {
        let local4: u8[4] = [127, 0, 0, 1];
        guard out.try_push(0x21) && out.try_push(0x11) && try_push_be_u16(out, 12) &&
            out.try_append(ip.bytes[..4]) && out.try_append(local4[..]) &&
            try_push_be_u16(out, 0) && try_push_be_u16(out, dst_port) else {
            return false;
        }
        committed = true;
        return true;
    }
    if ok_ip && ip.family == core::IpFamily.V6 {
        let local6: u8[16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        guard out.try_push(0x21) && out.try_push(0x21) && try_push_be_u16(out, 36) &&
            out.try_append(ip.bytes[..16]) && out.try_append(local6[..]) &&
            try_push_be_u16(out, 0) && try_push_be_u16(out, dst_port) else {
            return false;
        }
        committed = true;
        return true;
    }
    guard out.try_push(0x20) && out.try_push(0x00) && try_push_be_u16(out, 0) else {
        return false;
    }
    committed = true;
    return true;
}

fn init_tcp_stream_accept_slot(
    snap:         const state::RuntimeSnapshot&,
    slot:         ConnSlot&,
    listener_idx: i32,
    now_ns:       u64,
) -> bool {
    guard !snap.is_draining && listener_idx >= 0 && listener_idx < snap.listeners.len else {
        return false;
    }
    let lcfg .= snap.listeners[listener_idx];
    let p_idx = state::find_snapshot_pool_index(snap, lcfg.tcp_pool[..]);
    guard p_idx >= 0 && p_idx < snap.pools.len else { return false; }
    let pool .= snap.pools[p_idx];
    let worker_cap = calc_worker_target_cap(pool.max_conns_per_target, snap.runtime.workers);
    guard has_selectable_target(pool.cluster, worker_cap) else { return false; }

    slot.is_tcp_stream = true;
    slot.send_proxy_v2 = lcfg.proxy_protocol_v2;
    slot.tcp_dst_port = lcfg.bind_port;
    slot.pool_idx = p_idx;
    slot.target_idx = -1;
    slot.route_idx = -1;
    slot.indices_orphaned = false;
    let _ = slot.pool_name.try_set(pool.name[..]);
    let _ = slot.req_head.method.try_set("TCP");
    slot.upstream_keep_alive = false;
    slot.client_keep_alive = false;
    slot.allow_retry_connect = true;
    slot.max_retries = 2;
    slot.req_start_ns = now_ns;
    let c_ms = resolve_pool_timeout_ms_by_idx(snap, p_idx, false, PoolTimeoutKind.Connect);
    slot.deadline_ns = calc_deadline_ns(now_ns, c_ms);
    slot.stage = ConnStage.ConnectUpstream;
    return true;
}

fn select_tcp_stream_target(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   ConnSlot&,
    now_ns: u64,
) -> bool {
    guard !slot.indices_orphaned && slot.pool_idx >= 0 && slot.pool_idx < snap.pools.len else {
        return false;
    }
    let pool_cfg .= snap.pools[slot.pool_idx];
    let worker_cap = calc_worker_target_cap(pool_cfg.max_conns_per_target, snap.runtime.workers);
    var sel_cluster = proxy::UpstreamCluster { .. };
    guard init_masked_retry_cluster(
        pool_cfg, slot.tried_target_mask, worker_cap, sel_cluster,
    ) else {
        return false;
    }

    var hash_key: u8[..64] = [];
    if sel_cluster.policy == proxy::LbPolicy.ConsistentHash {
        let key_in: const u8[:] = if slot.client_ip.len > 0 { slot.client_ip[..] } else { "unknown" };
        let _ = hash_key.try_set(key_in);
    }
    let chosen, ok_sel = proxy::select_upstream_with_key(sel_cluster, hash_key[..]);
    guard ok_sel && chosen >= 0 && chosen < pool_cfg.cluster.targets.len
        && chosen < pool_cfg.target_ids.len else {
        return false;
    }

    sync_selected_cluster_state(snap.pools[slot.pool_idx].cluster, sel_cluster, chosen);
    slot.target_idx = chosen;
    let _ = slot.target_id.try_set(pool_cfg.target_ids[chosen][..]);
    slot.counted_target_active = true;
    slot.tried_target_mask |= core::shl_sat_u64(1, chosen as u32) as u16;
    if slot.pool_idx < TARGET_INDEX_CAP && chosen < TARGET_INDEX_CAP {
        let cur = w.target_active_conns[slot.pool_idx][chosen];
        let nxt = core::add_sat_i64(cur, 1) as i32;
        w.target_active_conns[slot.pool_idx][chosen] = nxt;
        sync_pool_target_active_count(snap, slot.pool_idx, chosen, nxt);
        emit_slot_telemetry(
            w, slot.pool_idx, chosen, slot.req_start_ns, 0,
            TelemetryOutcomeFlag.Normal, nxt, now_ns,
        );
    }
    return true;
}

fn enter_tcp_stream_tunnel(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   ConnSlot&,
    now_ns: u64,
) {
    slot.upstream_keep_alive = false;
    slot.client_keep_alive = false;
    if slot.send_proxy_v2 {
        guard encode_proxy_protocol_v2(slot.client_ip[..], slot.tcp_dst_port, slot.upstream_tx) else {
            emit_h1_slot_access_log(w, snap, slot, 502, "proxy_v2_overflow", now_ns);
            close_slot_upstream(w, snap, slot, UpstreamEndMode.AbortFailure, now_ns);
            enter_closing_stage(slot, now_ns);
            return;
        }
    }
    slot.resp_head_parsed = true;
    slot.resp_head_sent = true;
    slot.last_resp_status = 200;
    slot.relay = proxy::relay_init(
        proxy::StreamBodyMode.RawTunnel, 0, proxy::StreamBodyMode.RawTunnel, 0,
    );
    if !slot.indices_orphaned && slot.pool_idx >= 0 && slot.pool_idx < snap.pools.len &&
       slot.target_idx >= 0 && slot.target_idx < snap.pools[slot.pool_idx].cluster.targets.len {
        proxy::record_upstream_success(snap.pools[slot.pool_idx].cluster, slot.target_idx);
        let live = worker_live_target_conns(w, slot.pool_idx, slot.target_idx);
        emit_slot_telemetry(
            w, slot.pool_idx, slot.target_idx, slot.req_start_ns, 200,
            TelemetryOutcomeFlag.Normal, live, now_ns,
        );
    }
    slot.stage = ConnStage.WsTunnel;
    let idle_ms = resolve_pool_timeout_ms(snap, slot, PoolTimeoutKind.Idle);
    slot.deadline_ns = calc_deadline_ns(now_ns, idle_ms);
}

fn handle_upstream_connect_failure(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    CoreDecision&,
    slot:   ConnSlot&,
    now_ns: u64,
) {
    let failed_pool = slot.pool_idx;
    let failed_target = slot.target_idx;
    let was_orphaned = slot.indices_orphaned;
    close_slot_upstream(w, snap, slot, UpstreamEndMode.AbortFailure, now_ns);
    if !was_orphaned && failed_pool >= 0 && failed_pool < snap.pools.len && failed_target >= 0
        && failed_target < snap.pools[failed_pool].cluster.targets.len {
        proxy::record_upstream_failure(snap.pools[failed_pool].cluster, failed_target);
    }

    let live_after = worker_live_target_conns(w, failed_pool, failed_target);
    let can_retry = !was_orphaned
        && slot.allow_retry_connect
        && !slot.upstream_wrote_any
        && slot.retry_count < slot.max_retries;
    if can_retry {
        emit_slot_telemetry(
            w, failed_pool, failed_target, slot.req_start_ns, 0,
            TelemetryOutcomeFlag.PassiveFailure, live_after, now_ns,
        );
        slot.retry_count = core::add_sat_u64(slot.retry_count, 1) as u8;
        let retry_ok = if slot.is_tcp_stream {
            slot.upstream_tx.clear();
            slot.target_idx = -1;
            select_tcp_stream_target(w, snap, slot, now_ns)
        } else {
            select_retry_upstream_target(w, snap, slot, now_ns)
        };
        if retry_ok {
            let c_ms = resolve_pool_timeout_ms(snap, slot, PoolTimeoutKind.Connect);
            slot.deadline_ns = calc_deadline_ns(now_ns, c_ms);
            slot.stage = ConnStage.ConnectUpstream;
            return;
        }
    }

    if !was_orphaned {
        emit_slot_telemetry(
            w, failed_pool, failed_target, slot.req_start_ns, 502,
            TelemetryOutcomeFlag.PassiveFailure, live_after, now_ns,
        );
    }
    emit_h1_slot_access_log(w, snap, slot, 502, "upstream_connect_fail", now_ns);
    if !slot.is_tcp_stream {
        let _ = queue_slot_local_error(snap, dec, slot, 502, "Bad Gateway");
        slot.close_after_client_tx = true;
    }
    enter_closing_stage(slot, now_ns);
}

fn try_acquire_pooled_upstream(
    w:      WorkerRuntime&,
    target: const proxy::UpstreamTarget&,
    now_ns: u64,
) -> i64, i32, bool {
    guard !target.use_tls else { return -1, -1, false; };
    let key = proxy_internal::build_upstream_pool_key(target);
    for _ in 4 {
        let cid, hit = net::acquire_pooled_connection(w.upstream_pool, key, "", now_ns as i64, false);
        guard hit && cid > 0 else { return -1, -1, false; };
        let pidx = net::find_connection_index(w.upstream_pool, cid);
        if pidx < 0 {
            let _ = net::close_pooled_connection(w.upstream_pool, cid);
            continue;
        }
        var fd: i64 = -1;
        match w.upstream_pool.conns[pidx].transport {
            Tcp t => { fd = t.fd; },
            _ => { fd = -1; },
        }
        if fd <= 0 {
            let _ = net::close_pooled_connection(w.upstream_pool, cid);
            continue;
        }
        var peek_b: u8[1] = [0];
        if net::tcp_recv_peek(fd, peek_b[..]) == -2 {
            return fd, cid, true;
        }
        let _ = net::close_pooled_connection(w.upstream_pool, cid);
    }
    return -1, -1, false;
}

fn finish_upstream_tcp_connect(
    w:        WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    dec:      CoreDecision&,
    slot:     ConnSlot&,
    target:   const proxy::UpstreamTarget&,
    write_ms: u64,
    now_ns:   u64,
) {
    slot.upstream_writable = false;
    if slot.is_tcp_stream {
        enter_tcp_stream_tunnel(w, snap, slot, now_ns);
        return;
    }
    if target.use_tls {
        let ep, ok_tls = open_client_tls_for_target(w, target);
        if !ok_tls {
            handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
            return;
        }
        slot.has_upstream_tls = true;
        slot.upstream_tls = ep;
        slot.stage = ConnStage.UpstreamTlsHandshake;
    } else {
        slot.stage = ConnStage.SendUpstreamHead;
    }
    slot.deadline_ns = calc_deadline_ns(
        now_ns, if write_ms > 0 { write_ms } else { CONN_DEFAULT_WRITE_MS },
    );
}

fn begin_fresh_upstream_dial(
    w:        WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    dec:      CoreDecision&,
    slot:     ConnSlot&,
    target:   const proxy::UpstreamTarget&,
    write_ms: u64,
    now_ns:   u64,
) {
    if !slot.is_tcp_stream {
        let pooled_fd, pooled_cid, pool_hit = try_acquire_pooled_upstream(w, target, now_ns);
        if pool_hit {
            slot.upstream_fd = pooled_fd;
            slot.upstream_pool_conn_id = pooled_cid;
            slot.stage = ConnStage.SendUpstreamHead;
            slot.deadline_ns = calc_deadline_ns(
                now_ns, if write_ms > 0 { write_ms } else { CONN_DEFAULT_WRITE_MS },
            );
            return;
        }
    }
    var cstate: i32 = 0;
    let fd = net::tcp_connect_begin(target.host[..], target.port, cstate);
    if fd <= 0 || cstate < 0 {
        handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
        return;
    }
    let _ = net::tcp_set_nonblocking(fd, true);
    let _ = net::tcp_set_nodelay(fd, true);
    slot.upstream_fd = fd;
    slot.upstream_pool_conn_id = -1;
    if cstate == 0 {
        finish_upstream_tcp_connect(w, snap, dec, slot, target, write_ms, now_ns);
    }
}

fn step_stage_connect_upstream(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    CoreDecision&,
    slot:   ConnSlot&,
    now_ns: u64,
) {
    guard !slot.indices_orphaned && slot.pool_idx >= 0 && slot.pool_idx < snap.pools.len else {
        handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
        return;
    }
    if slot.is_tcp_stream && slot.target_idx < 0 {
        guard select_tcp_stream_target(w, snap, slot, now_ns) else {
            emit_h1_slot_access_log(w, snap, slot, 503, "no_target", now_ns);
            enter_closing_stage(slot, now_ns);
            return;
        }
    }
    let pool_cfg .= snap.pools[slot.pool_idx];
    guard slot.target_idx >= 0 && slot.target_idx < pool_cfg.cluster.targets.len else {
        handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
        return;
    }
    let target .= pool_cfg.cluster.targets[slot.target_idx];
    let w_ms = pool_cfg.timeouts.write_ms;
    slot.upstream_use_tls = target.use_tls;

    if slot.upstream_fd < 0 {
        begin_fresh_upstream_dial(w, snap, dec, slot, target, w_ms, now_ns);
        return;
    }
    if slot.upstream_err || slot.upstream_hup {
        handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
        return;
    }
    if slot.upstream_writable {
        let poll_rc = net::tcp_connect_poll(slot.upstream_fd);
        if poll_rc < 0 {
            handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
        } else if poll_rc == 0 {
            finish_upstream_tcp_connect(w, snap, dec, slot, target, w_ms, now_ns);
        }
    }
}

fn step_upstream_tls_handshake_iter(slot: ConnSlot&) -> i32 {
    if !tls::tls_endpoint_is_established(slot.upstream_tls) {
        let hs = tls::tls_endpoint_step_handshake(slot.upstream_tls);
        guard flush_upstream_tls_handshake_tx(slot) else { return -1; };
        if slot.upstream_tls_rx.len > 0 && !pump_upstream_rx(slot) {
            return -1;
        }
        if !tls::tls_endpoint_is_established(slot.upstream_tls) {
            return if is_tls_rx_recoverable(hs) { 0 } else { -1 };
        }
    }
    guard flush_upstream_tls_handshake_tx(slot) else { return -1; };
    if slot.upstream_tls_tx.len == 0 && tls::tls_endpoint_pending_wire(slot.upstream_tls) == 0 {
        return 1;
    }
    return 0;
}

fn step_stage_upstream_tls_handshake(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    CoreDecision&,
    slot:   ConnSlot&,
    now_ns: u64,
) {
    guard flush_upstream_tls_handshake_tx(slot) && pump_upstream_rx(slot) else {
        handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
        return;
    }
    for _ in 6 {
        let rc = step_upstream_tls_handshake_iter(slot);
        if rc == 1 {
            let w_ms = resolve_pool_timeout_ms(snap, slot, PoolTimeoutKind.Write);
            slot.deadline_ns = calc_deadline_ns(now_ns, w_ms);
            slot.stage = ConnStage.SendUpstreamHead;
            return;
        }
        if rc == 0 { break; }
        handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
        return;
    }
    if is_tls_handshake_eof_stalled(slot.upstream_tls, slot.upstream_eof, slot.upstream_tls_rx.len) {
        handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
    }
}

fn step_stage_send_upstream_head(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    CoreDecision&,
    slot:   ConnSlot&,
    now_ns: u64,
) {
    guard flush_upstream_tx(slot) else {
        let p_idx = slot.pool_idx;
        let t_idx = slot.target_idx;
        let orphaned = slot.indices_orphaned;
        close_slot_upstream(w, snap, slot, UpstreamEndMode.AbortFailure, now_ns);
        if !orphaned {
            let live_after = worker_live_target_conns(w, p_idx, t_idx);
            emit_slot_telemetry(
                w, p_idx, t_idx, slot.req_start_ns, 502,
                TelemetryOutcomeFlag.PassiveFailure, live_after, now_ns,
            );
        }
        let _ = queue_slot_local_error(snap, dec, slot, 502, "Bad Gateway");
        emit_h1_slot_access_log(w, snap, slot, 502, "upstream_write_fail", now_ns);
        slot.close_after_client_tx = true;
        enter_closing_stage(slot, now_ns);
        return;
    }
    let pending_wire = if slot.has_upstream_tls {
        core::add_sat_i64(slot.upstream_tls_tx.len, tls::tls_endpoint_pending_wire(slot.upstream_tls))
    } else {
        0
    };
    if slot.upstream_tx.len == 0 && pending_wire == 0 {
        let r_ms = resolve_pool_timeout_ms(snap, slot, PoolTimeoutKind.Read);
        slot.deadline_ns = calc_deadline_ns(now_ns, r_ms);
        slot.stage = ConnStage.RelayBody;
    }
}

// ---- Streaming Request/Response Body & WebSocket Tunnel --------------------

fn fail_exchange_with_502(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    CoreDecision&,
    slot:   ConnSlot&,
    now_ns: u64,
) {
    let p_idx = slot.pool_idx;
    let t_idx = slot.target_idx;
    let orphaned = slot.indices_orphaned;
    close_slot_upstream(w, snap, slot, UpstreamEndMode.AbortFailure, now_ns);
    if !orphaned && p_idx >= 0 && p_idx < snap.pools.len && t_idx >= 0
        && t_idx < snap.pools[p_idx].cluster.targets.len {
        proxy::record_upstream_failure(snap.pools[p_idx].cluster, t_idx);
        let live_after = worker_live_target_conns(w, p_idx, t_idx);
        emit_slot_telemetry(
            w, p_idx, t_idx, slot.req_start_ns, 502,
            TelemetryOutcomeFlag.PassiveFailure, live_after, now_ns,
        );
    }
    if !slot.resp_head_sent {
        let _ = queue_slot_local_error(snap, dec, slot, 502, "Bad Gateway");
        emit_h1_slot_access_log(w, snap, slot, 502, "upstream_err", now_ns);
        slot.close_after_client_tx = true;
    } else {
        emit_h1_slot_access_log(w, snap, slot, slot.last_resp_status, "upstream_abort", now_ns);
    }
    enter_closing_stage(slot, now_ns);
}

// Parses a single HTTP/1.x upstream response head block using a local `OverflowArena`
// so multi-threaded workers never touch the global `EMPTY_OVERFLOW_ARENA`.
// Returns `1` on a complete 1xx or final head, `0` when incomplete, or `-1` on error.
//
// Example:
//   raw = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", method = "GET"
//   returns: 1, out_res.status_code = 200, out_res.body_offset = 38
fn parse_upstream_head_for_worker(
    raw:     const u8[:],
    method:  const u8[:],
    out_res: proxy::UpstreamHeadResult&,
) -> i32 {
    out_res = proxy::UpstreamHeadResult { .. };
    var tmp_hdrs = http::HeaderMap { .. };
    var tmp_arena = http::OverflowArena { .. };
    defer http::reset_overflow_arena(tmp_arena);

    let hdr_end = core::fast_find_crlfcrlf(raw);
    guard hdr_end >= 0 else {
        return if raw.len <= 16384 { 0 } else { -1 };
    }
    let local_end = core::add_sat_i64(hdr_end, 4);
    guard local_end <= 16384 else { return -1; };

    let err = http::parse_response_headers_with_overflow(
        raw[..local_end], tmp_hdrs, tmp_arena, false,
    );
    guard err == http::HeaderParseError.None
        && tmp_arena.spill_entries.len == 0
        && tmp_arena.spill_raw.len == 0 else {
        out_res = proxy::UpstreamHeadResult { .. };
        return -1;
    }
    let sc = tmp_hdrs.status_code;
    if proxy::is_interim_1xx_status(sc) {
        // RFC 9112 Section 6.3: Message Body Length - 1xx responses MUST NOT carry TE or CL.
        guard !http::has_header(tmp_hdrs, "transfer-encoding")
            && !http::has_header(tmp_hdrs, "content-length") else {
            return -1;
        }
        out_res.status_code = sc;
        out_res.headers = tmp_hdrs;
        out_res.body_offset = local_end;
        return 1;
    }

    let empty_hints = http::EarlyHintsResponse { .. };
    guard proxy::finalize_upstream_head(
        tmp_hdrs, sc, method, empty_hints, false, local_end, out_res,
    ) else {
        out_res = proxy::UpstreamHeadResult { .. };
        return -1;
    }
    return 1;
}

fn enter_ws_tunnel_stage(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    CoreDecision&,
    slot:   ConnSlot&,
    up_res: const proxy::UpstreamHeadResult&,
    now_ns: u64,
) -> bool {
    slot.client_keep_alive = false;
    slot.upstream_keep_alive = false;
    var altsvc: u8[..64] = [];
    resolve_slot_altsvc_val(snap, slot, altsvc);
    let tx_before = slot.client_tx.len;
    guard serialize_proxy_response_head(
        up_res, slot.req_head, dec, resolve_via_name(snap), false, slot.client_tx, altsvc[..],
    ) else {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }
    let hdr_bytes = core::sub_sat_i64(slot.client_tx.len, tx_before);
    slot.bytes_sent = core::add_sat_u64(slot.bytes_sent, hdr_bytes as u64);
    slot.resp_head_parsed = true;
    slot.resp_head_sent = true;
    slot.relay = proxy::relay_init(
        proxy::StreamBodyMode.RawTunnel, 0, proxy::StreamBodyMode.RawTunnel, 0,
    );
    if !slot.indices_orphaned {
        let live = worker_live_target_conns(w, slot.pool_idx, slot.target_idx);
        emit_slot_telemetry(
            w, slot.pool_idx, slot.target_idx, slot.req_start_ns, 101,
            TelemetryOutcomeFlag.Normal, live, now_ns,
        );
    }
    slot.stage = ConnStage.WsTunnel;
    let idle_ms = resolve_pool_timeout_ms(snap, slot, PoolTimeoutKind.Idle);
    slot.deadline_ns = calc_deadline_ns(now_ns, idle_ms);
    return true;
}

fn setup_final_upstream_relay(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    CoreDecision&,
    slot:   ConnSlot&,
    up_res: const proxy::UpstreamHeadResult&,
    now_ns: u64,
) -> bool {
    let is_head = slot.req_head.method[..].eq_ascii_fold("HEAD");
    let is_empty = rfc::is_empty_body_status(up_res.status_code);
    var r_mode = proxy::StreamBodyMode.UntilEof;
    var r_len: i64 = 0;
    if is_head || is_empty {
        r_mode = proxy::StreamBodyMode.FixedLength;
    } else if up_res.is_chunked {
        r_mode = proxy::StreamBodyMode.Chunked;
    } else if up_res.content_length >= 0 {
        r_mode = proxy::StreamBodyMode.FixedLength;
        r_len = up_res.content_length;
    } else {
        slot.client_keep_alive = false;
        slot.upstream_keep_alive = false;
    }
    if r_mode != proxy::StreamBodyMode.UntilEof {
        slot.upstream_keep_alive = up_res.keep_alive && !slot.upstream_use_tls && !slot.indices_orphaned;
    }
    var altsvc: u8[..64] = [];
    resolve_slot_altsvc_val(snap, slot, altsvc);
    let tx_before = slot.client_tx.len;
    guard serialize_proxy_response_head(
        up_res, slot.req_head, dec, resolve_via_name(snap), slot.client_keep_alive,
        slot.client_tx, altsvc[..],
    ) else {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }
    let hdr_bytes = core::sub_sat_i64(slot.client_tx.len, tx_before);
    slot.bytes_sent = core::add_sat_u64(slot.bytes_sent, hdr_bytes as u64);
    slot.resp_head_parsed = true;
    slot.resp_head_sent = true;
    slot.relay.resp_mode = r_mode;
    slot.relay.resp_remaining = if r_mode == proxy::StreamBodyMode.FixedLength { r_len } else { 0 };
    slot.relay.resp_done = r_mode == proxy::StreamBodyMode.FixedLength && r_len == 0;
    return true;
}

fn apply_parsed_upstream_head(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    CoreDecision&,
    slot:   ConnSlot&,
    up_res: const proxy::UpstreamHeadResult&,
    now_ns: u64,
) -> bool {
    if up_res.is_upgrade_101 && !slot.is_ws_upgrade {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }

    slot.upstream_rx.compact_wire_buffer(up_res.body_offset);
    slot.last_resp_status = up_res.status_code;
    if up_res.is_upgrade_101 || up_res.is_sse || up_res.accel.disable_buffering {
        slot.disable_buffering = true;
    }
    if up_res.is_upgrade_101 {
        return enter_ws_tunnel_stage(w, snap, dec, slot, up_res, now_ns);
    }
    return setup_final_upstream_relay(w, snap, dec, slot, up_res, now_ns);
}

fn slot_has_client_tx_pending(slot: const ConnSlot&) -> bool {
    if slot.client_tx.len > 0 {
        return true;
    }
    return slot.has_client_tls && (slot.client_tls_tx.len > 0
        || tls::tls_endpoint_pending_wire(slot.client_tls) > 0);
}

fn slot_has_upstream_tx_pending(slot: const ConnSlot&) -> bool {
    if slot.upstream_tx.len > 0 {
        return true;
    }
    return slot.has_upstream_tls && (slot.upstream_tls_tx.len > 0
        || tls::tls_endpoint_pending_wire(slot.upstream_tls) > 0);
}

fn forward_interim_1xx_head(
    w:            WorkerRuntime&,
    snap:         state::RuntimeSnapshot&,
    dec:          CoreDecision&,
    slot:         ConnSlot&,
    raw_head_len: i64,
    now_ns:       u64,
) -> bool {
    guard slot.interim_1xx_count < CONN_MAX_INTERIM_1XX else {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }
    slot.interim_1xx_count = core::add_sat_u64(slot.interim_1xx_count, 1) as u8;
    guard slot.client_tx.try_append(slot.upstream_rx[..raw_head_len]) else {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }
    slot.bytes_sent = core::add_sat_u64(slot.bytes_sent, raw_head_len as u64);
    slot.upstream_rx.compact_wire_buffer(raw_head_len);
    guard flush_client_tx(slot) else {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }
    return true;
}

fn try_parse_next_upstream_head(
    w:       WorkerRuntime&,
    snap:    state::RuntimeSnapshot&,
    dec:     CoreDecision&,
    slot:    ConnSlot&,
    out_res: proxy::UpstreamHeadResult&,
    now_ns:  u64,
) -> i32 {
    if slot.upstream_rx.len == 0 {
        if slot.upstream_eof {
            fail_exchange_with_502(w, snap, dec, slot, now_ns);
            return -1;
        }
        return 0;
    }
    let n = parse_upstream_head_for_worker(slot.upstream_rx[..], slot.req_head.method[..], out_res);
    if n == 0 {
        if slot.upstream_eof || slot.upstream_rx.len >= slot.upstream_rx.cap {
            fail_exchange_with_502(w, snap, dec, slot, now_ns);
            return -1;
        }
        return 0;
    }
    if n < 0 {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return -1;
    }
    return 1;
}

fn process_upstream_response_head(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    CoreDecision&,
    slot:   ConnSlot&,
    now_ns: u64,
) -> bool {
    for _ in 6 {
        var up_res = proxy::UpstreamHeadResult { .. };
        let rc = try_parse_next_upstream_head(w, snap, dec, slot, up_res, now_ns);
        if rc <= 0 {
            return rc == 0;
        }
        if proxy::is_interim_1xx_status(up_res.status_code) {
            guard forward_interim_1xx_head(w, snap, dec, slot, up_res.body_offset, now_ns) else {
                return false;
            }
            continue;
        }
        return apply_parsed_upstream_head(w, snap, dec, slot, up_res, now_ns);
    }
    fail_exchange_with_502(w, snap, dec, slot, now_ns);
    return false;
}

fn drain_relay_to_upstream_tx(slot: ConnSlot&) -> bool {
    for _ in 2 {
        let d = proxy::relay_drain_to_upstream(slot.relay);
        let space = core::sub_sat_i64(slot.upstream_tx.cap, slot.upstream_tx.len);
        if d.len == 0 || space <= 0 {
            break;
        }
        let step = min(d.len, space);
        guard slot.upstream_tx.try_append(d[..step]) else { return false; };
        let _ = proxy::relay_advance_upstream(slot.relay, step);
    }
    return true;
}

fn drain_relay_to_client_tx(slot: ConnSlot&) -> bool {
    for _ in 2 {
        let d = proxy::relay_drain_to_client(slot.relay);
        let space = core::sub_sat_i64(slot.client_tx.cap, slot.client_tx.len);
        if d.len == 0 || space <= 0 {
            break;
        }
        let step = min(d.len, space);
        guard slot.client_tx.try_append(d[..step]) else { return false; };
        slot.bytes_sent = core::add_sat_u64(slot.bytes_sent, step as u64);
        let _ = proxy::relay_advance_client(slot.relay, step);
    }
    return true;
}

fn abort_client_body_with_local_status(
    w:           WorkerRuntime&,
    snap:        state::RuntimeSnapshot&,
    dec:         CoreDecision&,
    slot:        ConnSlot&,
    status_code: i32,
    msg:         const u8[:],
    now_ns:      u64,
) {
    let p_idx = slot.pool_idx;
    let t_idx = slot.target_idx;
    let orphaned = slot.indices_orphaned;
    close_slot_upstream(w, snap, slot, UpstreamEndMode.AbortFailure, now_ns);
    if !slot.resp_head_sent {
        let _ = queue_slot_local_error(snap, dec, slot, status_code, msg);
        let ec: const u8[:] = if status_code == 413 { "body_too_large" } else { "bad_request" };
        emit_h1_slot_access_log(w, snap, slot, status_code, ec, now_ns);
        if !orphaned {
            let live_after = worker_live_target_conns(w, p_idx, t_idx);
            emit_slot_telemetry(
                w, p_idx, t_idx, slot.req_start_ns, status_code,
                TelemetryOutcomeFlag.Normal, live_after, now_ns,
            );
        }
        slot.close_after_client_tx = true;
    } else {
        emit_h1_slot_access_log(w, snap, slot, slot.last_resp_status, "client_body_err", now_ns);
    }
    enter_closing_stage(slot, now_ns);
}

fn accept_fed_client_body(slot: ConnSlot&) -> i32 {
    guard !slot.relay.req_done && slot.client_rx.len > 0 else { return 1; };
    let acc, ok_f = proxy::relay_feed_client(slot.relay, slot.client_rx[..]);
    guard ok_f else { return 0; };
    guard acc > 0 else { return 1; };
    slot.client_rx.compact_wire_buffer(acc);
    if slot.relay.req_mode == proxy::StreamBodyMode.Chunked {
        slot.req_body_bytes_relayed = core::sub_sat_i64(
            slot.relay.req_chunk_fsm.total_read,
            slot.relay.req_chunk_fsm.total_overhead,
        );
    } else {
        slot.req_body_bytes_relayed = core::add_sat_i64(slot.req_body_bytes_relayed, acc);
    }
    if slot.max_body_bytes > 0 && slot.req_body_bytes_relayed > slot.max_body_bytes {
        return -1;
    }
    return 1;
}

fn relay_client_body_slice(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    CoreDecision&,
    slot:   ConnSlot&,
    moved:  bool&,
    now_ns: u64,
) -> bool {
    let rx_before = slot.client_rx.len;
    let body_rc = accept_fed_client_body(slot);
    if slot.client_rx.len != rx_before {
        moved = true;
    }
    if body_rc == 0 {
        abort_client_body_with_local_status(w, snap, dec, slot, 400, "Bad Request", now_ns);
        return false;
    }
    if body_rc < 0 {
        abort_client_body_with_local_status(w, snap, dec, slot, 413, "Content Too Large", now_ns);
        return false;
    }
    if slot.client_eof && slot.client_rx.len == 0 && !slot.relay.req_done && !slot.resp_head_parsed {
        abort_client_body_with_local_status(w, snap, dec, slot, 400, "Bad Request", now_ns);
        return false;
    }
    let c2u_before = proxy::relay_drain_to_upstream(slot.relay).len;
    guard drain_relay_to_upstream_tx(slot) else { return false; };
    let utx_before = slot.upstream_tx.len;
    let uttx_before = slot.upstream_tls_tx.len;
    guard flush_upstream_tx(slot) else { return false; };
    let utx_changed = slot.upstream_tx.len != utx_before || slot.upstream_tls_tx.len != uttx_before;
    guard drain_relay_to_upstream_tx(slot) else { return false; };
    if utx_changed || proxy::relay_drain_to_upstream(slot.relay).len != c2u_before {
        moved = true;
    }
    return true;
}

fn complete_relay_exchange(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   ConnSlot&,
    now_ns: u64,
) {
    let p_idx = slot.pool_idx;
    let t_idx = slot.target_idx;
    let orphaned = slot.indices_orphaned;
    let resp_status = slot.last_resp_status;
    let req_start = slot.req_start_ns;
    let can_pool_up = slot.upstream_keep_alive
        && !orphaned
        && !slot.has_upstream_tls
        && !slot.upstream_use_tls
        && slot.relay.req_done
        && slot.relay.resp_done
        && !slot.upstream_eof
        && !slot.upstream_err
        && !slot.upstream_hup
        && slot.upstream_rx.len == 0
        && slot.upstream_tx.len == 0
        && proxy::relay_drain_to_upstream(slot.relay).len == 0
        && proxy::relay_drain_to_client(slot.relay).len == 0;
    let up_end = if can_pool_up {
        UpstreamEndMode.ReleaseToPool
    } else {
        UpstreamEndMode.CloseSocket
    };
    close_slot_upstream(w, snap, slot, up_end, now_ns);
    if !orphaned && p_idx >= 0 && p_idx < snap.pools.len && t_idx >= 0
        && t_idx < snap.pools[p_idx].cluster.targets.len {
        proxy::record_upstream_success(snap.pools[p_idx].cluster, t_idx);
        let live_after = worker_live_target_conns(w, p_idx, t_idx);
        emit_slot_telemetry(
            w, p_idx, t_idx, req_start, resp_status,
            TelemetryOutcomeFlag.Normal, live_after, now_ns,
        );
    }
    emit_h1_slot_access_log(w, snap, slot, resp_status, "", now_ns);
    if slot.client_keep_alive && slot.relay.req_done && !slot.client_eof && !slot.client_err {
        let idle_ms = resolve_pool_timeout_ms(snap, slot, PoolTimeoutKind.Idle);
        reset_slot_request_state(slot);
        slot.stage = ConnStage.KeepAliveIdle;
        slot.deadline_ns = calc_deadline_ns(now_ns, idle_ms);
    } else {
        enter_closing_stage(slot, now_ns);
    }
}

fn feed_relay_upstream_resp(slot: ConnSlot&, moved: bool&) -> bool {
    if !slot.relay.resp_done && slot.upstream_rx.len > 0 {
        let acc, ok_u = proxy::relay_feed_upstream(slot.relay, slot.upstream_rx[..]);
        guard ok_u else { return false; };
        if acc > 0 {
            slot.upstream_rx.compact_wire_buffer(acc);
            moved = true;
        }
    }
    if slot.upstream_eof && slot.upstream_rx.len == 0 && !slot.relay.resp_done {
        guard slot.relay.resp_mode == proxy::StreamBodyMode.UntilEof else { return false; };
        slot.relay.resp_done = true;
        moved = true;
    }
    return true;
}

fn pump_relay_upstream_to_client(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    CoreDecision&,
    slot:   ConnSlot&,
    moved:  bool&,
    now_ns: u64,
) -> bool {
    if !feed_relay_upstream_resp(slot, moved) {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }
    let u2c_before = proxy::relay_drain_to_client(slot.relay).len;
    let ok_dr = drain_relay_to_client_tx(slot);
    let ctx_before = slot.client_tx.len;
    let cttx_before = slot.client_tls_tx.len;
    let ok_fl = ok_dr && flush_client_tx(slot);
    let ctx_changed = slot.client_tx.len != ctx_before || slot.client_tls_tx.len != cttx_before;
    if !ok_fl || !drain_relay_to_client_tx(slot) {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }
    if ctx_changed || proxy::relay_drain_to_client(slot.relay).len != u2c_before {
        moved = true;
    }
    return true;
}

inline fn calc_relay_activity_deadline(
    snap:   const state::RuntimeSnapshot&,
    slot:   const ConnSlot&,
    now_ns: u64,
) -> u64 {
    let r_ms = resolve_pool_timeout_ms(snap, slot, PoolTimeoutKind.Read);
    let w_ms = resolve_pool_timeout_ms(snap, slot, PoolTimeoutKind.Write);
    return calc_deadline_ns(now_ns, max(r_ms, w_ms));
}

fn pump_relay_rx_sides(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    CoreDecision&,
    slot:   ConnSlot&,
    moved:  bool&,
    now_ns: u64,
) -> bool {
    let pre_crx = slot.client_rx.len;
    let pre_ctrx = slot.client_tls_rx.len;
    if !pump_client_rx(slot) {
        let sc = if slot.resp_head_sent { slot.last_resp_status } else { 0 };
        emit_h1_slot_access_log(w, snap, slot, sc, "client_read_err", now_ns);
        close_slot_upstream(w, snap, slot, UpstreamEndMode.AbortFailure, now_ns);
        enter_closing_stage(slot, now_ns);
        return false;
    }
    if slot.client_rx.len != pre_crx || slot.client_tls_rx.len != pre_ctrx {
        moved = true;
    }
    let pre_urx = slot.upstream_rx.len;
    let pre_utrx = slot.upstream_tls_rx.len;
    if !pump_upstream_rx(slot) {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }
    if slot.upstream_rx.len != pre_urx || slot.upstream_tls_rx.len != pre_utrx {
        moved = true;
    }
    return true;
}

fn pump_relay_upstream_head_phase(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    CoreDecision&,
    slot:   ConnSlot&,
    moved:  bool&,
    now_ns: u64,
) -> bool {
    if slot.resp_head_parsed {
        return true;
    }
    let pre_1xx = slot.interim_1xx_count;
    let mid_urx = slot.upstream_rx.len;
    let mid_ctx = slot.client_tx.len;
    guard process_upstream_response_head(w, snap, dec, slot, now_ns) else { return false; };
    if slot.stage == ConnStage.WsTunnel {
        return false;
    }
    if slot.resp_head_parsed || slot.interim_1xx_count != pre_1xx
        || slot.upstream_rx.len != mid_urx || slot.client_tx.len != mid_ctx {
        moved = true;
    }
    return true;
}

fn step_stage_relay_body(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    CoreDecision&,
    slot:   ConnSlot&,
    now_ns: u64,
) {
    var moved = false;
    guard pump_relay_rx_sides(w, snap, dec, slot, moved, now_ns) else { return; };
    guard relay_client_body_slice(w, snap, dec, slot, moved, now_ns) else { return; };
    guard pump_relay_upstream_head_phase(w, snap, dec, slot, moved, now_ns) else { return; };
    if slot.resp_head_parsed {
        guard pump_relay_upstream_to_client(w, snap, dec, slot, moved, now_ns) else { return; };
    }
    let u_drain_rem = proxy::relay_drain_to_client(slot.relay).len;
    if slot.resp_head_parsed && slot.relay.resp_done
        && u_drain_rem == 0 && !slot_has_client_tx_pending(slot) {
        complete_relay_exchange(w, snap, slot, now_ns);
        return;
    }
    if moved {
        slot.deadline_ns = calc_relay_activity_deadline(snap, slot, now_ns);
    }
}

fn feed_tunnel_side_inputs(slot: ConnSlot&, fed_any: bool&) -> bool {
    if slot.client_rx.len > 0 {
        let acc, ok_fc = proxy::relay_feed_client(slot.relay, slot.client_rx[..]);
        guard ok_fc else { return false; };
        if acc > 0 {
            slot.client_rx.compact_wire_buffer(acc);
            fed_any = true;
        }
    }
    if slot.upstream_rx.len > 0 {
        let acc_u, ok_fu = proxy::relay_feed_upstream(slot.relay, slot.upstream_rx[..]);
        guard ok_fu else { return false; };
        if acc_u > 0 {
            slot.upstream_rx.compact_wire_buffer(acc_u);
            fed_any = true;
        }
    }
    return true;
}

fn close_ws_tunnel_and_sync(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   ConnSlot&,
    mode:   UpstreamEndMode,
    now_ns: u64,
) {
    let p_idx = slot.pool_idx;
    let t_idx = slot.target_idx;
    let orphaned = slot.indices_orphaned;
    let fallback_sc: i32 = if slot.is_tcp_stream { 200 } else { 101 };
    let ws_sc = if slot.last_resp_status > 0 { slot.last_resp_status } else { fallback_sc };
    let abort_code: const u8[:] = if slot.is_tcp_stream { "tcp_abort" } else { "ws_abort" };
    let ws_ec:      const u8[:] = if mode == UpstreamEndMode.AbortFailure { abort_code } else { "" };
    emit_h1_slot_access_log(w, snap, slot, ws_sc, ws_ec, now_ns);
    close_slot_upstream(w, snap, slot, mode, now_ns);
    if !orphaned {
        emit_slot_telemetry(
            w, p_idx, t_idx, 0, 0, TelemetryOutcomeFlag.Normal,
            worker_live_target_conns(w, p_idx, t_idx), now_ns,
        );
    }
    enter_closing_stage(slot, now_ns);
}

inline fn maybe_shutdown_tcp_half_close(slot: ConnSlot&, u_empty: bool, c_empty: bool) {
    guard slot.is_tcp_stream else { return; }
    if slot.client_eof && u_empty && !slot.tcp_upstream_shutwr && slot.upstream_fd >= 0 {
        let _ = net::tcp_shutdown(slot.upstream_fd, net::SHUT_WR);
        slot.tcp_upstream_shutwr = true;
    }
    if slot.upstream_eof && c_empty && !slot.tcp_client_shutwr && slot.client_fd >= 0 {
        let _ = net::tcp_shutdown(slot.client_fd, net::SHUT_WR);
        slot.tcp_client_shutwr = true;
    }
}

inline fn is_ws_tunnel_eof(slot: ConnSlot&) -> bool {
    let u_empty = !slot_has_upstream_tx_pending(slot) && proxy::relay_drain_to_upstream(slot.relay).len == 0;
    let c_empty = !slot_has_client_tx_pending(slot) && proxy::relay_drain_to_client(slot.relay).len == 0;
    maybe_shutdown_tcp_half_close(slot, u_empty, c_empty);
    if slot.is_tcp_stream {
        return slot.upstream_eof && c_empty && slot.client_eof && u_empty;
    }
    return (slot.upstream_eof && c_empty) || (slot.client_eof && u_empty);
}

fn step_stage_ws_tunnel(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   ConnSlot&,
    now_ns: u64,
) {
    let pre_crx = slot.client_rx.len;
    let pre_urx = slot.upstream_rx.len;
    let pre_c2u = proxy::relay_drain_to_upstream(slot.relay).len;
    let pre_u2c = proxy::relay_drain_to_client(slot.relay).len;
    let pre_utx = slot.upstream_tx.len;
    let pre_ctx = slot.client_tx.len;
    var fed_any = false;
    guard pump_client_rx(slot) && pump_upstream_rx(slot) && feed_tunnel_side_inputs(slot, fed_any) else {
        close_ws_tunnel_and_sync(w, snap, slot, UpstreamEndMode.CloseSocket, now_ns);
        return;
    }

    let ok_tx = drain_relay_to_upstream_tx(slot)
        && drain_relay_to_client_tx(slot)
        && flush_upstream_tx(slot)
        && flush_client_tx(slot)
        && drain_relay_to_upstream_tx(slot)
        && drain_relay_to_client_tx(slot);
    if !ok_tx || is_ws_tunnel_eof(slot) {
        close_ws_tunnel_and_sync(w, snap, slot, UpstreamEndMode.CloseSocket, now_ns);
        return;
    }
    let moved = fed_any
        || slot.client_rx.len != pre_crx
        || slot.upstream_rx.len != pre_urx
        || proxy::relay_drain_to_upstream(slot.relay).len != pre_c2u
        || proxy::relay_drain_to_client(slot.relay).len != pre_u2c
        || slot.upstream_tx.len != pre_utx
        || slot.client_tx.len != pre_ctx;
    if moved {
        let idle_ms = resolve_pool_timeout_ms(snap, slot, PoolTimeoutKind.Idle);
        slot.deadline_ns = calc_deadline_ns(now_ns, idle_ms);
    }
}

// ---- Poll Registration Sync & Slot Step Dispatcher -------------------------

fn desired_client_poll_interest(slot: const ConnSlot&) -> core::PollInterest {
    let want_write = slot_has_client_tx_pending(slot);
    let want_read = !slot.client_eof
        && stage_pumps_client_rx(slot.stage)
        && slot.client_rx.len < slot.client_rx.cap
        && (!slot.has_client_tls || slot.client_tls_rx.len < slot.client_tls_rx.cap);
    if want_read && want_write { return core::PollInterest.ReadWrite; }
    if want_read { return core::PollInterest.Read; }
    if want_write { return core::PollInterest.Write; }
    return core::PollInterest.None;
}

fn desired_upstream_poll_interest(slot: const ConnSlot&) -> core::PollInterest {
    if slot.upstream_fd < 0 {
        return core::PollInterest.None;
    }
    if slot.stage == ConnStage.ConnectUpstream {
        return core::PollInterest.Write;
    }
    let want_write = slot_has_upstream_tx_pending(slot);
    if slot.stage == ConnStage.SendUpstreamHead {
        return if want_write { core::PollInterest.Write } else { core::PollInterest.None };
    }
    let want_read = !slot.upstream_eof
        && slot.upstream_rx.len < slot.upstream_rx.cap
        && (!slot.has_upstream_tls || slot.upstream_tls_rx.len < slot.upstream_tls_rx.cap);
    if want_read && want_write { return core::PollInterest.ReadWrite; }
    if want_read { return core::PollInterest.Read; }
    if want_write { return core::PollInterest.Write; }
    return core::PollInterest.None;
}

fn sync_one_poll_fd(
    poller:     net::Poller&,
    fd:         i64,
    tag:        u64,
    want:       core::PollInterest,
    registered: bool&,
    current:    core::PollInterest&,
) -> bool {
    guard fd >= 0 else { return true; };
    if want == core::PollInterest.None {
        if registered {
            let _ = net::deregister_socket(poller, fd as i32);
            registered = false;
            current = core::PollInterest.None;
        }
        return true;
    }
    if !registered {
        if net::register_socket(poller, fd as i32, tag, want) {
            registered = true;
            current = want;
            return true;
        }
        return false;
    }
    if current != want {
        if net::modify_socket(poller, fd as i32, tag, want) {
            current = want;
            return true;
        }
        return false;
    }
    return true;
}

fn sync_conn_poll_interests(w: WorkerRuntime&, conn_idx: i32, slot: ConnSlot&) -> bool, bool {
    let c_tag = core::shl_sat_u64(conn_idx as u64, 2) | POLL_TAG_CLIENT;
    let u_tag = core::shl_sat_u64(conn_idx as u64, 2) | POLL_TAG_H1_UPSTREAM;
    let ok_c = sync_one_poll_fd(
        w.poller, slot.client_fd, c_tag, desired_client_poll_interest(slot),
        slot.client_registered, slot.client_interest,
    );
    let ok_u = sync_one_poll_fd(
        w.poller, slot.upstream_fd, u_tag, desired_upstream_poll_interest(slot),
        slot.upstream_registered, slot.upstream_interest,
    );
    return ok_c, ok_u;
}

inline fn stage_pumps_client_rx(stage: ConnStage) -> bool {
    return stage == ConnStage.TlsHandshake
        || stage == ConnStage.ReadClientHead
        || stage == ConnStage.RelayBody
        || stage == ConnStage.WsTunnel
        || stage == ConnStage.KeepAliveIdle;
}

inline fn stage_pumps_upstream_rx(stage: ConnStage) -> bool {
    return stage == ConnStage.UpstreamTlsHandshake
        || stage == ConnStage.RelayBody
        || stage == ConnStage.WsTunnel;
}

fn tls_side_has_pending_local_work(
    ep:        const tls::TlsEndpoint&,
    app_rx:    const u8[..16384]&,
    tls_tx:    const u8[..20480]&,
    more_in:   bool,
    rx_policy: TlsRxPumpPolicy,
) -> bool {
    if tls_tx.len == 0 && tls::tls_endpoint_pending_wire(ep) > 0 {
        return true;
    }
    guard rx_policy == TlsRxPumpPolicy.PumpRxAllowed else { return false; };
    return app_rx.len < app_rx.cap && more_in;
}

fn slot_tls_has_pending_local_work(slot: const ConnSlot&) -> bool {
    if slot.has_client_tls {
        let c_pol = if stage_pumps_client_rx(slot.stage) {
            TlsRxPumpPolicy.PumpRxAllowed
        } else {
            TlsRxPumpPolicy.PumpRxSkipped
        };
        if tls_side_has_pending_local_work(
            slot.client_tls, slot.client_rx, slot.client_tls_tx,
            slot.client_tls_more_in, c_pol,
        ) {
            return true;
        }
    }
    guard slot.has_upstream_tls else { return false; };
    let u_pol = if stage_pumps_upstream_rx(slot.stage) {
        TlsRxPumpPolicy.PumpRxAllowed
    } else {
        TlsRxPumpPolicy.PumpRxSkipped
    };
    return tls_side_has_pending_local_work(
        slot.upstream_tls, slot.upstream_rx, slot.upstream_tls_tx,
        slot.upstream_tls_more_in, u_pol,
    );
}

fn relay_buffers_have_local_work(slot: const ConnSlot&, c_pending: bool) -> bool {
    guard slot.stage == ConnStage.RelayBody || slot.stage == ConnStage.WsTunnel else {
        return false;
    }
    if proxy::relay_drain_to_upstream(slot.relay).len > 0
        && slot.upstream_tx.len < slot.upstream_tx.cap {
        return true;
    }
    if proxy::relay_drain_to_client(slot.relay).len > 0
        && slot.client_tx.len < slot.client_tx.cap {
        return true;
    }
    guard slot.stage == ConnStage.RelayBody && slot.resp_head_parsed else { return false; };
    if slot.upstream_eof && slot.upstream_rx.len == 0
        && slot.relay.resp_mode == proxy::StreamBodyMode.UntilEof
        && !slot.relay.resp_done {
        return true;
    }
    return slot.relay.resp_done
        && proxy::relay_drain_to_client(slot.relay).len == 0
        && !c_pending;
}

fn conn_slot_has_pending_local_work(slot: const ConnSlot&) -> bool {
    if slot.stage == ConnStage.ConnectUpstream && slot.upstream_fd < 0 {
        return true;
    }
    if slot.stage == ConnStage.KeepAliveIdle && slot.client_rx.len > 0 {
        return true;
    }
    let c_pending = slot_has_client_tx_pending(slot);
    if slot.stage == ConnStage.Closing {
        return !c_pending;
    }
    if slot_tls_has_pending_local_work(slot) {
        return true;
    }
    return relay_buffers_have_local_work(slot, c_pending);
}

fn step_stage_keepalive_idle(slot: ConnSlot&, now_ns: u64) {
    if !pump_client_rx(slot) {
        enter_closing_stage(slot, now_ns);
    } else if slot.client_rx.len > 0 {
        slot.stage = ConnStage.ReadClientHead;
        slot.deadline_ns = calc_deadline_ns(now_ns, CONN_DEFAULT_READ_MS);
    } else if slot.client_eof {
        enter_closing_stage(slot, now_ns);
    }
}

fn dispatch_slot_stage(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    CoreDecision&,
    slot:   ConnSlot&,
    now_ns: u64,
) {
    match slot.stage {
        TlsHandshake => { step_stage_tls_handshake(w, snap, slot, now_ns); },
        ReadClientHead => {
            if pump_client_rx(slot) {
                step_stage_read_client_head(w, snap, dec, slot, now_ns);
            } else {
                enter_closing_stage(slot, now_ns);
            }
        },
        ConnectUpstream => { step_stage_connect_upstream(w, snap, dec, slot, now_ns); },
        UpstreamTlsHandshake => { step_stage_upstream_tls_handshake(w, snap, dec, slot, now_ns); },
        SendUpstreamHead => { step_stage_send_upstream_head(w, snap, dec, slot, now_ns); },
        RelayBody => { step_stage_relay_body(w, snap, dec, slot, now_ns); },
        WsTunnel => { step_stage_ws_tunnel(w, snap, slot, now_ns); },
        KeepAliveIdle => { step_stage_keepalive_idle(slot, now_ns); },
        H2Multiplex => { return; },
        Closing => { return; },
    }
}

fn finish_closing_slot(
    w:        WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    conn_idx: i32,
    slot:     ConnSlot&,
    now_ns:   u64,
) -> bool {
    if slot_has_client_tx_pending(slot) {
        return false;
    }
    if slot.reenter_keepalive && !slot.client_eof && !slot.client_err {
        reset_slot_request_state(slot);
        slot.stage = ConnStage.KeepAliveIdle;
        slot.deadline_ns = calc_deadline_ns(now_ns, CONN_DEFAULT_IDLE_MS);
        return false;
    }
    close_conn_slot(w, snap, conn_idx, now_ns);
    return true;
}

fn handle_slot_upstream_socket_error(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    CoreDecision&,
    slot:   ConnSlot&,
    now_ns: u64,
) {
    if slot.stage == ConnStage.ConnectUpstream
        || slot.stage == ConnStage.UpstreamTlsHandshake
        || (slot.stage == ConnStage.SendUpstreamHead && !slot.upstream_wrote_any) {
        handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
        return;
    }
    if slot.stage == ConnStage.WsTunnel {
        close_ws_tunnel_and_sync(w, snap, slot, UpstreamEndMode.AbortFailure, now_ns);
        return;
    }
    if slot.stage == ConnStage.RelayBody || slot.stage == ConnStage.SendUpstreamHead {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
    }
}

inline fn is_client_hup_fatal(slot: const ConnSlot&) -> bool {
    guard slot.client_hup else { return false; };
    return !slot.client_readable
        || slot.client_rx.len >= slot.client_rx.cap
        || slot.stage == ConnStage.Closing
        || slot.stage == ConnStage.TlsHandshake
        || slot.stage == ConnStage.KeepAliveIdle
        || slot.client_eof;
}

inline fn is_upstream_hup_fatal(slot: const ConnSlot&) -> bool {
    guard slot.upstream_hup else { return false; };
    return !slot.upstream_readable
        || slot.upstream_rx.len >= slot.upstream_rx.cap
        || slot.stage == ConnStage.ConnectUpstream
        || slot.stage == ConnStage.UpstreamTlsHandshake
        || slot.upstream_eof;
}

fn handle_slot_deadline_expired(
    w:        WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    dec:      CoreDecision&,
    conn_idx: i32,
    slot:     ConnSlot&,
    now_ns:   u64,
) -> bool {
    if slot.stage == ConnStage.Closing {
        close_conn_slot(w, snap, conn_idx, now_ns);
        return false;
    }
    if slot.stage == ConnStage.ConnectUpstream || slot.stage == ConnStage.UpstreamTlsHandshake {
        handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
        return true;
    }
    emit_h1_abort_access_log(w, snap, slot, "timeout", now_ns);
    close_slot_upstream(w, snap, slot, UpstreamEndMode.AbortFailure, now_ns);
    enter_closing_stage(slot, now_ns);
    return true;
}

fn check_slot_pre_step_conditions(
    w:        WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    dec:      CoreDecision&,
    conn_idx: i32,
    slot:     ConnSlot&,
    now_ns:   u64,
) -> bool {
    if slot.client_err || is_client_hup_fatal(slot) {
        close_conn_slot(w, snap, conn_idx, now_ns);
        return false;
    }
    if slot.upstream_err || is_upstream_hup_fatal(slot) {
        handle_slot_upstream_socket_error(w, snap, dec, slot, now_ns);
    }
    guard slot.deadline_ns > 0 && now_ns >= slot.deadline_ns else { return true; };
    return handle_slot_deadline_expired(w, snap, dec, conn_idx, slot, now_ns);
}

fn clear_slot_poll_ready_flags(slot: ConnSlot&) {
    slot.client_readable = false;
    slot.client_writable = false;
    slot.client_err = false;
    slot.client_hup = false;
    slot.upstream_readable = false;
    slot.upstream_writable = false;
    slot.upstream_err = false;
    slot.upstream_hup = false;
}

fn sync_slot_polls_or_handle_error(
    w:        WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    dec:      CoreDecision&,
    conn_idx: i32,
    slot:     ConnSlot&,
    now_ns:   u64,
) {
    let ok_c, ok_u = sync_conn_poll_interests(w, conn_idx, slot);
    if !ok_c {
        close_conn_slot(w, snap, conn_idx, now_ns);
        return;
    }
    guard !ok_u else { return; };
    handle_slot_upstream_socket_error(w, snap, dec, slot, now_ns);
    let ok_c2, _ = sync_conn_poll_interests(w, conn_idx, slot);
    if !ok_c2 {
        close_conn_slot(w, snap, conn_idx, now_ns);
    }
}

fn step_conn_slot(
    w:        WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    dec:      CoreDecision&,
    conn_idx: i32,
    now_ns:   u64,
) {
    let slot .= w.conns[conn_idx];
    guard slot.in_use else { return; };
    guard check_slot_pre_step_conditions(w, snap, dec, conn_idx, slot, now_ns) else { return; };

    for _ in 4 {
        let prev_stage = slot.stage;
        dispatch_slot_stage(w, snap, dec, slot, now_ns);
        let retry_dial = slot.stage == ConnStage.ConnectUpstream && slot.upstream_fd < 0;
        if (slot.stage == prev_stage && !retry_dial) || slot.stage == ConnStage.Closing {
            break;
        }
    }

    if !flush_client_tx(slot) {
        close_conn_slot(w, snap, conn_idx, now_ns);
        return;
    }
    if slot.stage == ConnStage.Closing && finish_closing_slot(w, snap, conn_idx, slot, now_ns) {
        return;
    }
    clear_slot_poll_ready_flags(slot);
    sync_slot_polls_or_handle_error(w, snap, dec, conn_idx, slot, now_ns);
}
