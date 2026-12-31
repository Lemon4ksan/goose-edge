// SPDX-License-Identifier: Apache-2.0

// Protocol-neutral generic stream lifecycle, upstream dial/retry, and relay helpers shared by H2 and H3.
namespace dataplane_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import config.config;
import state.state;
import .types;
import .proxy_core_internal;
import .runtime_types;
import .runtime_internal;
import .conn_io_internal;
import .h2_slab_internal;
import .upstream_lifecycle_internal;

namespace core = wing_core;
namespace http = wing_http;
namespace http_internal = wing_http_internal;
namespace net = wing_net;
namespace proxy = wing_proxy;
namespace proxy_internal = wing_proxy_internal;
namespace tls = wing_tls;

enum StreamDialOutcome {
    PoolHit,
    DialPending,
    DialConnected,
    ConnectFail,
    BadTarget,
}

enum StreamConnectStep {
    Pending,
    Ready,
    ConnectFail,
    BadTarget,
}

enum RetryActiveSyncMode {
    WorkerOnly,
    SyncSnapshot,
}

abortfree fn unpack_h2_slab_chain(w: const dataplane::WorkerRuntime&, head: i32, out: u8[>..]&) {
    out.clear();
    var cur = head;
    while cur >= 0 {
        guard cur < w.h2_slab_meta.len && cur < w.h2_slab_data.len else { break; }
        let m .= w.h2_slab_meta[cur];
        let h: i64 = m.head;
        let t: i64 = m.tail;
        if h >= 0 && t > h && t <= H2_SLAB_BYTES {
            out.append(w.h2_slab_data[cur].bytes[h..t]);
        }
        cur = m.next;
    }
}

fn unpack_and_parse_slab_up_head(
    w:          const dataplane::WorkerRuntime&,
    head_slab:  i32,
    raw:        u8[>..]&,
    out_method: u8[..16]&,
    out_uri:    u8[>..]&,
    out_hdrs:   http::HeaderMap&,
    out_arena:  http::OverflowArena&,
) -> bool {
    out_uri.clear();
    unpack_h2_slab_chain(w, head_slab, raw);
    let crlf = goose_core::find_crlf(raw[..]);
    guard crlf > 0 && crlf <= raw.len else { return false; }
    let method, after_m, ok_m = raw[..crlf].split_once_byte(' ');
    let uri, _, ok_u = after_m.split_once_byte(' ');
    guard ok_m && ok_u && method.len > 0 && uri.len > 0 && out_method.try_set(method) else {
        return false;
    }
    out_uri.append(uri);
    return http::parse_request_headers_with_overflow(raw[..], out_hdrs, out_arena, false) ==
        http::HeaderParseError.None;
}

checkfree fn commit_slab_retry_up_head(
    w:             dataplane::WorkerRuntime&,
    new_tgt:       const proxy::UpstreamTarget&,
    preserve_host: bool,
    method:        const u8[:],
    uri:           const u8[:],
    hdrs:          http::HeaderMap&,
    arena:         http::OverflowArena&,
    head_slab:     i32&,
    tail_slab:     i32&,
    bytes:         i64&,
) -> bool {
    guard !preserve_host else { return true; }
    var host_buf: u8[..160] = [];
    let up_scheme = if new_tgt.use_tls {
        proxy_internal::UpstreamScheme.Https
    } else {
        proxy_internal::UpstreamScheme.Http
    };
    guard proxy_internal::format_upstream_authority(
        new_tgt.host[..], new_tgt.port, up_scheme, false, host_buf,
    ) else {
        return false;
    }
    guard http::set_or_replace_spill(hdrs, arena, "Host", host_buf[..]) else { return false; }

    var new_wire: u8[>..] = [];
    defer {
        core::secure_zeroize_slice(new_wire[..]);
        new_wire.clear();
    };
    guard proxy::serialize_upstream_request_spill(method, uri, hdrs, arena, "", new_wire) else {
        return false;
    }

    var n_head:  i32 = -1;
    var n_tail:  i32 = -1;
    var n_bytes: i64 = 0;
    guard h2_slab_append(w, n_head, n_tail, n_bytes, new_wire[..]) else { return false; }
    free_h2_slab_chain(w, head_slab, tail_slab, bytes);
    head_slab = n_head;
    tail_slab = n_tail;
    bytes = n_bytes;
    return true;
}

checkfree fn emit_stream_access_log_common<S>(
    w:             dataplane::WorkerRuntime&,
    snap:          const state::RuntimeSnapshot&,
    stream:        S&,
    proto:         state::AccessLogProto,
    listener_name: const u8[:],
    client_ip:     const u8[:],
    status_code:   i32,
    extra_bytes:   u64,
    err_code:      const u8[:],
    now_ns:        u64,
) {
    guard !stream.access_logged else { return; }
    stream.access_logged = true;
    let total_bytes = goose_core::add_sat_u64(stream.bytes_sent, extra_bytes);
    let l_name = dataplane_internal::resolve_listener_name(snap, stream.listener_idx, listener_name);
    dataplane_internal::emit_access_log(
        w, snap, proto, l_name, client_ip,
        stream.req_method[..], stream.req_path[..], status_code,
        stream.route_name[..], stream.pool_name[..], stream.target_id[..],
        total_bytes, stream.req_start_ns, now_ns, err_code,
    );
}

abortfree fn init_stream_common_metadata<S>(
    w:            dataplane::WorkerRuntime&,
    snap:         const state::RuntimeSnapshot&,
    dec:          const dataplane::CoreDecision&,
    stream:       S&,
    listener_idx: i32,
    req_head:     const dataplane::ProxyRequestHead&,
    end_stream:   bool,
    now_ns:       u64,
) -> bool {
    let dpi = dec.pool_idx as i64;
    let dti = dec.target_idx as i64;
    let dri = dec.route_idx as i64;
    guard dpi >= 0 && dpi < snap.pools.len && dri >= 0 && dri < snap.routes.len else {
        return false;
    }
    let pool .= snap.pools[dpi];
    guard dti >= 0 && dti < pool.target_ids.len else { return false; }
    let tid .= pool.target_ids[dti];
    let route .= snap.routes[dri];
    stream.listener_idx = listener_idx;
    stream.stage = dataplane::H2StreamStage.ConnectUpstream;
    stream.req_end_seen = end_stream;
    stream.req_end_flushed = end_stream && req_head.body_mode == proxy::StreamBodyMode.FixedLength;
    let _ = stream.req_method.try_set(req_head.method[..]);
    dataplane_internal::set_bounded_log_str(
        stream.req_path, state::strip_query_for_access_log(req_head.uri[..]),
    );
    stream.bytes_sent = 0;
    stream.access_logged = false;
    stream.req_body_mode = req_head.body_mode;
    stream.req_content_length = req_head.content_length;
    stream.pool_idx = dec.pool_idx;
    stream.target_idx = dec.target_idx;
    stream.route_idx = dec.route_idx;
    let _ = stream.pool_name.try_set(pool.name[..]);
    let _ = stream.target_id.try_set(tid[..]);
    let _ = stream.route_name.try_set(route.name[..]);
    stream.disable_buffering = dec.disable_buffering;
    stream.allow_retry_connect = dec.allow_retry_connect;
    stream.max_retries = route.retry_idempotent_on_connect_fail;
    stream.tried_target_mask = goose_core::shl_sat_u64(1, dec.target_idx as u32) as u16;
    stream.max_body_bytes = route.max_body_bytes;
    stream.req_start_ns = now_ns;
    stream.deadline_ns = dataplane_internal::calc_deadline_ns(
        now_ns,
        dataplane_internal::resolve_pool_timeout_ms(snap, stream, dataplane::PoolTimeoutKind.Connect),
    );
    return true;
}

abortfree fn init_stream_common_from_decision<S>(
    w:            dataplane::WorkerRuntime&,
    snap:         const state::RuntimeSnapshot&,
    dec:          const dataplane::CoreDecision&,
    stream:       S&,
    listener_idx: i32,
    req_head:     const dataplane::ProxyRequestHead&,
    end_stream:   bool,
    now_ns:       u64,
) -> bool {
    guard init_stream_common_metadata(
        w, snap, dec, stream, listener_idx, req_head, end_stream, now_ns,
    ) else {
        return false;
    }
    return h2_slab_append(
        w, stream.up_head_head_slab, stream.up_head_tail_slab, stream.up_head_bytes,
        dec.upstream_head[..],
    );
}

fn select_slab_retry_target_common<S>(
    w:         dataplane::WorkerRuntime&,
    snap:      state::RuntimeSnapshot&,
    stream:    S&,
    peer_ip:   const u8[:],
    sync_mode: RetryActiveSyncMode,
    now_ns:    u64 = 0,
) -> bool {
    let pi: i64 = stream.pool_idx;
    let ri: i64 = stream.route_idx;
    guard !stream.indices_orphaned && pi >= 0 && pi < snap.pools.len &&
        ri >= 0 && ri < snap.routes.len else {
        return false;
    }
    let pool_cfg .= snap.pools[pi];
    let route_cfg .= snap.routes[ri];
    let now_ms = dataplane_internal::calc_eff_now_ms(now_ns);
    let worker_cap = dataplane_internal::calc_worker_target_cap(
        pool_cfg.max_conns_per_target, snap.runtime.workers,
    );
    guard dataplane_internal::has_selectable_target_masked(
        pool_cfg.cluster, stream.tried_target_mask, worker_cap, now_ms,
    ) else {
        return false;
    }
    guard dataplane_internal::retry_budget_try_consume(w, snap, stream.pool_idx, now_ns) else {
        return false;
    }

    var raw:     u8[>..]  = [];
    var m_buf:   u8[..16] = [];
    var uri_buf: u8[>..]  = [];
    var hdrs = http::HeaderMap { .. };
    var arena = http::OverflowArena { .. };
    defer {
        core::secure_zeroize_slice(raw[..]);
        raw.clear();
        uri_buf.clear();
        http::reset_overflow_arena(arena);
    };
    guard unpack_and_parse_slab_up_head(
        w, stream.up_head_head_slab, raw, m_buf, uri_buf, hdrs, arena,
    ) else {
        return false;
    }
    var hash_key: u8[..256] = [];
    let spill = dataplane_internal::SpillSliceView {
        entries: arena.spill_entries[..],
        raw:     arena.spill_raw[..],
    };
    dataplane_internal::build_retry_hash_key(pool_cfg, peer_ip, uri_buf[..], hdrs, spill, hash_key);

    let new_idx, ok_sel = dataplane_internal::select_masked_cluster_target(
        pool_cfg.cluster, stream.tried_target_mask, worker_cap, hash_key[..], now_ms,
    );
    let ni = new_idx as i64;
    guard ok_sel && ni >= 0 && ni < pool_cfg.cluster.targets.len && ni < pool_cfg.target_ids.len else {
        return false;
    }
    guard commit_slab_retry_up_head(
        w, pool_cfg.cluster.targets[ni], route_cfg.preserve_host,
        m_buf[..], uri_buf[..], hdrs, arena,
        stream.up_head_head_slab, stream.up_head_tail_slab, stream.up_head_bytes,
    ) else {
        proxy::release_upstream_connection(pool_cfg.cluster, new_idx);
        return false;
    }
    guard pi >= 0 && pi < snap.pools.len else { return false; }
    let pool_dst .= snap.pools[pi];
    guard ni < pool_dst.target_ids.len else { return false; }
    stream.target_idx = new_idx;
    let tid .= pool_dst.target_ids[ni];
    let _ = stream.target_id.try_set(tid[..]);
    stream.counted_target_active = true;
    stream.tried_target_mask |= goose_core::shl_sat_u64(1, new_idx as u32) as u16;
    if pi < dataplane::TARGET_INDEX_CAP && ni < dataplane::TARGET_INDEX_CAP {
        let nxt = goose_core::add_sat_i64(w.target_active_conns[pi][ni], 1) as i32;
        w.target_active_conns[pi][ni] = nxt;
        if sync_mode == RetryActiveSyncMode.SyncSnapshot {
            dataplane_internal::sync_pool_target_active_count(snap, stream.pool_idx, new_idx, nxt);
        }
    }
    return true;
}

fn finish_stream_tcp_connect_common<S>(
    w:        dataplane::WorkerRuntime&,
    stream:   S&,
    target:   const proxy::UpstreamTarget&,
    write_ms: u64,
    now_ns:   u64,
) -> bool {
    stream.upstream_writable = false;
    stream.upstream_use_tls = target.use_tls;
    stream.deadline_ns = dataplane_internal::calc_deadline_ns(
        now_ns, dataplane_internal::upstream_effective_write_ms(write_ms),
    );
    if target.use_tls {
        let tls_attach = dataplane_internal::upstream_open_tls_attach(w, target);
        guard tls_attach.ok else { return false; }
        stream.has_upstream_tls = true;
        stream.upstream_tls = tls_attach.endpoint;
        stream.upstream_tls_buf_idx = tls_attach.buf_idx;
        stream.upstream_tls_wire_pending = false;
        stream.stage = dataplane::H2StreamStage.UpstreamTlsHandshake;
    } else {
        stream.stage = dataplane::H2StreamStage.SendUpstreamHead;
    }
    return true;
}

fn begin_fresh_stream_dial_common<S>(
    w:          dataplane::WorkerRuntime&,
    snap:       const state::RuntimeSnapshot&,
    stream:     S&,
    owner_kind: dataplane::UpstreamOwnerKind,
    owner_idx:  i32,
    now_ns:     u64,
) -> StreamDialOutcome {
    let pi = stream.pool_idx as i64;
    let ti = stream.target_idx as i64;
    guard !stream.indices_orphaned && pi >= 0 && pi < snap.pools.len else {
        return StreamDialOutcome.BadTarget;
    }
    let cl .= snap.pools[pi].cluster;
    guard ti >= 0 && ti < cl.targets.len else { return StreamDialOutcome.BadTarget; }
    let target .= cl.targets[ti];
    stream.upstream_use_tls = target.use_tls;
    let write_ms = dataplane_internal::resolve_pool_timeout_ms(
        snap, stream, dataplane::PoolTimeoutKind.Write,
    );
    let conn_ms = dataplane_internal::resolve_pool_timeout_ms(
        snap, stream, dataplane::PoolTimeoutKind.Connect,
    );
    if dataplane_internal::upstream_try_attach_pooled(
        w, stream, target, owner_kind, owner_idx, write_ms, now_ns,
    ) {
        stream.stage = dataplane::H2StreamStage.SendUpstreamHead;
        return StreamDialOutcome.PoolHit;
    }
    let fd, cstate = dataplane_internal::upstream_begin_tcp_connect(target);
    if fd <= 0 || cstate < 0 {
        return StreamDialOutcome.ConnectFail;
    }
    stream.upstream_fd = fd;
    stream.upstream_pool_conn_id = -1;
    stream.deadline_ns = dataplane_internal::calc_deadline_ns(now_ns, conn_ms);
    if cstate == 0 {
        guard finish_stream_tcp_connect_common(w, stream, target, write_ms, now_ns) else {
            return StreamDialOutcome.ConnectFail;
        }
        return StreamDialOutcome.DialConnected;
    }
    return StreamDialOutcome.DialPending;
}

fn step_stream_connect_common<S>(
    w:      dataplane::WorkerRuntime&,
    snap:   const state::RuntimeSnapshot&,
    stream: S&,
    now_ns: u64,
) -> StreamConnectStep {
    guard !stream.upstream_hup else { return StreamConnectStep.ConnectFail; }
    guard stream.upstream_writable else { return StreamConnectStep.Pending; }
    let poll_rc = net::tcp_connect_poll(stream.upstream_fd);
    if poll_rc < 0 { return StreamConnectStep.ConnectFail; }
    guard poll_rc == 0 else { return StreamConnectStep.Pending; }
    let pi = stream.pool_idx as i64;
    let ti = stream.target_idx as i64;
    guard !stream.indices_orphaned && pi >= 0 && pi < snap.pools.len else {
        return StreamConnectStep.BadTarget;
    }
    let cl .= snap.pools[pi].cluster;
    guard ti >= 0 && ti < cl.targets.len else { return StreamConnectStep.BadTarget; }
    let target .= cl.targets[ti];
    let w_ms = dataplane_internal::resolve_pool_timeout_ms(
        snap, stream, dataplane::PoolTimeoutKind.Write,
    );
    guard finish_stream_tcp_connect_common(w, stream, target, w_ms, now_ns) else {
        return StreamConnectStep.ConnectFail;
    }
    return StreamConnectStep.Ready;
}

fn flush_stream_upstream_tls_tx<S>(w: dataplane::WorkerRuntime&, stream: S&) -> bool {
    let ti = stream.upstream_tls_buf_idx as i64;
    guard ti >= 0 && ti < w.tls_bufs.len else { return !stream.has_upstream_tls; }
    let ttx .= w.tls_bufs[ti].tx;
    if stream.has_upstream_tls && stream.upstream_tls_wire_pending {
        guard dataplane_internal::drain_tls_to_wire_buf(
            stream.upstream_tls, ttx, w.io_scratch[..], stream.upstream_tls_wire_pending,
        ) else {
            return false;
        }
    }
    return dataplane_internal::flush_raw_wire_buf(stream.upstream_fd, ttx);
}

fn pump_stream_upstream_rx_buf<S>(
    w:      dataplane::WorkerRuntime&,
    stream: S&,
    app_rx: u8[..16384]&,
) -> bool {
    if !stream.has_upstream_tls {
        return dataplane_internal::pump_plain_side_rx(
            stream.upstream_fd, app_rx, stream.upstream_eof, w.io_scratch[..],
        );
    }
    let ti = stream.upstream_tls_buf_idx as i64;
    guard ti >= 0 && ti < w.tls_bufs.len else { return false; }
    return dataplane_internal::pump_tls_side_rx(
        stream.upstream_fd, stream.upstream_tls, app_rx,
        w.tls_bufs[ti].rx, w.tls_bufs[ti].tx, stream.upstream_eof,
        stream.upstream_tls_more_in, stream.upstream_tls_wire_pending, w.io_scratch[..],
    );
}

inline fn stream_upstream_plaintext_drained_len<S>(
    w:       const dataplane::WorkerRuntime&,
    s:       const S&,
    urx_len: i64,
) -> bool {
    return s.upstream_eof && urx_len == 0 &&
        (!s.has_upstream_tls || !s.upstream_tls_more_in) &&
        dataplane_internal::tls_side_rx_len(w, s.upstream_tls_buf_idx) == 0;
}

checkfree fn feed_stream_unframed_resp_buf<S>(
    w:      const dataplane::WorkerRuntime&,
    stream: S&,
    urx:    u8[..16384]&,
    rel:    proxy::StreamRelayState&,
    moved:  bool&,
) -> bool {
    if urx.len > 0 {
        let acc, ok = proxy::relay_feed_upstream(rel, urx[..]);
        guard ok else { return false; }
        if acc > 0 {
            urx.compact_wire_buffer(acc);
            moved = true;
        }
    }
    if stream_upstream_plaintext_drained_len(w, stream, urx.len) && !rel.resp_done {
        guard rel.resp_mode == proxy::StreamBodyMode.UntilEof else { return false; }
        rel.resp_done = true;
        moved = true;
    }
    return true;
}

inline fn ring_free_space(ring: const proxy::StreamRing&) -> i64 {
    let unread = max(0, ring.buf.len - ring.read_pos);
    return max(0, ring.buf.cap - unread);
}

checkfree fn feed_one_stream_chunked_resp_slice_buf<S>(
    stream: S&,
    urx:    u8[..16384]&,
    rel:    proxy::StreamRelayState&,
    moved:  bool&,
) -> i32 {
    let free_sp = ring_free_space(rel.u2c);
    guard free_sp > 0 else { return 0; }
    let take = min(urx.len, free_sp);
    guard take > 0 && take <= urx.len else { return 0; }
    let st, cons, chunk = http_internal::chunk_fsm_feed(
        stream.resp_chunk_fsm, urx[..take],
    );
    guard st != http_internal::ChunkFsmStatus.Error else { return -1; }
    if chunk.len > 0 {
        let acc, ok = proxy::relay_feed_upstream(rel, chunk);
        guard ok && acc == chunk.len else { return -1; }
        moved = true;
    }
    if cons > 0 {
        urx.compact_wire_buffer(cons);
        moved = true;
    }
    if st == http_internal::ChunkFsmStatus.Complete {
        rel.resp_done = true;
        return 2;
    }
    return if cons == 0 && chunk.len == 0 { 0 } else { 1 };
}

fn apply_stream_resp_body_framing_common<S>(
    stream:   S&,
    rel:      proxy::StreamRelayState&,
    meta:     const dataplane_internal::UpstreamSpillHeadMeta&,
    is_empty: bool,
) {
    if meta.is_sse || meta.accel.disable_buffering {
        stream.disable_buffering = true;
    }
    let ka_ok = meta.keep_alive && !stream.indices_orphaned;
    if is_empty {
        stream.resp_is_chunked = false;
        rel.resp_mode = proxy::StreamBodyMode.FixedLength;
        rel.resp_remaining = 0;
        rel.resp_done = true;
        stream.upstream_keep_alive = ka_ok;
        return;
    }
    if meta.is_chunked {
        stream.resp_is_chunked = true;
        stream.resp_chunk_fsm = http_internal::new_chunk_fsm_decoder();
        rel.resp_mode = proxy::StreamBodyMode.RawTunnel;
        rel.resp_done = false;
        stream.upstream_keep_alive = ka_ok;
        return;
    }
    if meta.content_len > 0 {
        stream.resp_is_chunked = false;
        rel.resp_mode = proxy::StreamBodyMode.FixedLength;
        rel.resp_remaining = meta.content_len;
        rel.resp_done = false;
        stream.upstream_keep_alive = ka_ok;
        return;
    }
    stream.resp_is_chunked = false;
    rel.resp_mode = proxy::StreamBodyMode.UntilEof;
    rel.resp_done = false;
    stream.upstream_keep_alive = false;
}

struct StreamPoolFlags {
    req_body_empty: bool = false,
    req_done:       bool = false,
    resp_done:      bool = false,
    urx_empty:      bool = false,
    utx_empty:      bool = false,
    rings_empty:    bool = false,
}

fn stream_can_pool_upstream_flags<S>(
    w:      const dataplane::WorkerRuntime&,
    stream: const S&,
    flags:  StreamPoolFlags,
) -> bool {
    return stream.upstream_keep_alive
        && !stream.indices_orphaned
        && stream.req_end_seen
        && flags.req_body_empty
        && flags.req_done
        && flags.resp_done
        && !stream.upstream_eof
        && !stream.upstream_err
        && !stream.upstream_hup
        && flags.urx_empty
        && flags.utx_empty
        && dataplane_internal::tls_side_tx_len(w, stream.upstream_tls_buf_idx) == 0
        && dataplane_internal::tls_side_rx_len(w, stream.upstream_tls_buf_idx) == 0
        && flags.rings_empty;
}

// ---- Inbound HAProxy PROXY Protocol v2 & ClientHello Peek Helpers ---------

const PROXY_V2_FIXED_HDR_LEN: i64 = 16;
const PROXY_V2_VER_MASK:      u8  = 0xF0;
const PROXY_V2_VER_2:         u8  = 0x20;
const PROXY_V2_CMD_MASK:      u8  = 0x0F;
const PROXY_V2_CMD_LOCAL:     u8  = 0x00;
const PROXY_V2_CMD_PROXY:     u8  = 0x01;
const PROXY_V2_FAM_MASK:      u8  = 0xF0;
const PROXY_V2_FAM_UNSPEC:    u8  = 0x00;
const PROXY_V2_FAM_INET:      u8  = 0x10;
const PROXY_V2_FAM_INET6:     u8  = 0x20;
const PROXY_V2_FAM_UNIX:      u8  = 0x30;
const PROXY_V2_PROTO_MASK:    u8  = 0x0F;
const PROXY_V2_PROTO_UNSPEC:  u8  = 0x00;
const PROXY_V2_PROTO_STREAM:  u8  = 0x01;
const PROXY_V2_PROTO_DGRAM:   u8  = 0x02;
const PROXY_V2_IPV4_ADDR_LEN: i64 = 12;
const PROXY_V2_IPV6_ADDR_LEN: i64 = 36;
const PROXY_V2_UNIX_ADDR_LEN: i64 = 216;

const TLS_RECORD_HDR_LEN:     i64 = 5;
const TLS_CONTENT_HANDSHAKE:  u8  = 0x16;   // RFC 8446 Section 5.1: Record Layer
const TLS_HANDSHAKE_CH:       u8  = 0x01;   // RFC 8446 Section 4.1.2: Client Hello
const TLS_EXT_SERVER_NAME:    u16 = 0x0000; // RFC 6066 Section 3: Server Name Indication
const TLS_EXT_ALPN:           u16 = 0x0010; // RFC 7301 Section 3.1: ALPN Extension
const TLS_SNI_HOST_NAME_TYPE: u8  = 0x00;
const TLS_MAX_PLAINTEXT_REC:  i64 = 16384;

fn validate_proxy_v2_tlvs(tlvs: const u8[:]) -> bool {
    var c = core::cursor_from(tlvs);
    while c.buf.len > 0 {
        let _, ok_t = c.read_u8();
        let _, ok_v = c.read_u16_prefixed();
        guard ok_t && ok_v else { return false; }
    }
    return true;
}

// Decodes a 12-byte IPv4 PROXY v2 address block (`src4 || dst4 || sport || dport`) into `out`.
//
// Example:
//   payload = [203, 0, 113, 10, 127, 0, 0, 1, 0xD4, 0x31, 0x01, 0xBB]
//   returns: (12, true), out.src_ip = "203.0.113.10", out.dst_port = 443
checkfree fn parse_proxy_v2_ipv4_addrs(
    payload: const u8[:],
    out:     dataplane::ProxyV2Header&,
) -> i64, bool {
    guard payload.len >= PROXY_V2_IPV4_ADDR_LEN else { return 0, false; }
    var src = url::IpAddr { family: url::IpFamily.V4, .. };
    var dst = url::IpAddr { family: url::IpFamily.V4, .. };
    for i in 4 {
        src.bytes[i] = payload[i];
        dst.bytes[i] = payload[4 + i];
    }
    guard url::format_ip_addr(src, out.src_ip) &&
        url::format_ip_addr(dst, out.dst_ip) else {
        return 0, false;
    }
    out.src_port = goose_core::read_be_u16(payload, 8);
    out.dst_port = goose_core::read_be_u16(payload, 10);
    out.has_addr = true;
    return PROXY_V2_IPV4_ADDR_LEN, true;
}

// Decodes a 36-byte IPv6 PROXY v2 address block (`src16 || dst16 || sport || dport`) into `out`.
//
// Example:
//   payload = <36-byte IPv6 src/dst + ports> -> returns (36, true), out.has_addr = true
checkfree fn parse_proxy_v2_ipv6_addrs(
    payload: const u8[:],
    out:     dataplane::ProxyV2Header&,
) -> i64, bool {
    guard payload.len >= PROXY_V2_IPV6_ADDR_LEN else { return 0, false; }
    var src = url::IpAddr { family: url::IpFamily.V6, .. };
    var dst = url::IpAddr { family: url::IpFamily.V6, .. };
    for i in 16 {
        src.bytes[i] = payload[i];
        dst.bytes[i] = payload[16 + i];
    }
    guard url::format_ip_addr(src, out.src_ip) &&
        url::format_ip_addr(dst, out.dst_ip) else {
        return 0, false;
    }
    out.src_port = goose_core::read_be_u16(payload, 32);
    out.dst_port = goose_core::read_be_u16(payload, 34);
    out.has_addr = true;
    return PROXY_V2_IPV6_ADDR_LEN, true;
}

inline fn is_valid_proxy_v2_fam_proto(fam: u8, proto: u8) -> bool {
    if fam == PROXY_V2_FAM_UNSPEC { return proto == PROXY_V2_PROTO_UNSPEC; }
    let valid_fam = fam == PROXY_V2_FAM_INET ||
        fam == PROXY_V2_FAM_INET6 ||
        fam == PROXY_V2_FAM_UNIX;
    // PROXY v2 headers on TCP listeners must use STREAM; reject DGRAM smuggling.
    let valid_proto = proto == PROXY_V2_PROTO_STREAM;
    return valid_fam && valid_proto;
}

// Parses the extensions block out of a reassembled ClientHello handshake message (`type=1 || u24 len || body`).
//
// Example:
//   ch_msg = <ClientHello handshake message bytes>
//   returns: (extensions_bytes, true)
abortfree fn parse_client_hello_msg_extensions(ch_msg: const u8[:]) -> const u8[:], bool {
    var rec_c = core::cursor_from(ch_msg);
    let hs_type, ok_t = rec_c.read_u8();
    let hs_len_u, ok_l = rec_c.read_u24();
    let hs_len = hs_len_u as i64;
    guard ok_t && ok_l && hs_type == TLS_HANDSHAKE_CH && hs_len <= rec_c.buf.len else {
        return ch_msg[..0], false;
    }
    var ch = core::cursor_from(rec_c.buf[..hs_len]);
    let _, ok_ver = ch.read_u16();
    let _, ok_rnd = ch.read_bytes(32);
    let sid, ok_sid = ch.read_u8_prefixed();
    let cs, ok_cs = ch.read_u16_prefixed();
    let comp, ok_comp = ch.read_u8_prefixed();
    guard ok_ver && ok_rnd && ok_sid && sid.len <= 32 &&
        ok_cs && cs.len >= 2 && (cs.len & 1) == 0 && ok_comp && comp.len >= 1 else {
        return ch_msg[..0], false;
    }
    if ch.buf.len == 0 {
        return ch_msg[..0], true;
    }
    let exts, ok_ext = ch.read_u16_prefixed();
    guard ok_ext && ch.buf.len == 0 else { return ch_msg[..0], false; }
    return exts, true;
}

// Locates TLS ClientHello extensions across one or more consecutive Handshake (0x16) records,
// copying fragmented records into `reasm` only when `hs_len` spans multiple TLS records.
//
// Example:
//   raw = <ClientHello fragmented across 2 TLS records>
//   returns: (extensions_bytes, true, false)
abortfree fn locate_client_hello_extensions_reasm(
    raw:   const u8[:],
    reasm: u8[:],
) -> const u8[:], bool, bool {
    guard raw.len >= TLS_RECORD_HDR_LEN else { return raw[..0], false, true; }
    let ok_hdr = raw[0] == TLS_CONTENT_HANDSHAKE && raw[1] == 0x03 && raw[2] <= 0x04;
    guard ok_hdr else { return raw[..0], false, false; }
    let first_len = goose_core::read_be_u16(raw, 3) as i64;
    guard first_len >= 1 && first_len <= TLS_MAX_PLAINTEXT_REC else { return raw[..0], false, false; }
    if raw.len > TLS_RECORD_HDR_LEN && raw[TLS_RECORD_HDR_LEN] != TLS_HANDSHAKE_CH {
        return raw[..0], false, false;
    }
    if raw.len < TLS_RECORD_HDR_LEN + first_len { return raw[..0], false, true; }
    if first_len >= 4 {
        let hs_len = goose_core::read_be_u24(raw, TLS_RECORD_HDR_LEN + 1) as i64;
        guard hs_len >= 4 && 4 + hs_len <= reasm.len else { return raw[..0], false, false; }
        if 4 + hs_len <= first_len {
            let msg = raw[TLS_RECORD_HDR_LEN..(TLS_RECORD_HDR_LEN + first_len)];
            let exts, ok = parse_client_hello_msg_extensions(msg);
            return exts, ok, false;
        }
    }
    var off:    i64 = 0;
    var acc:    i64 = 0;
    var target: i64 = -1;
    for _ in 64 {
        if off < 0 || off >= raw.len {
            return raw[..0], false, true;
        }
        let rem = raw[off..];
        guard rem.len >= TLS_RECORD_HDR_LEN else { return raw[..0], false, true; }
        let ok_rec = rem[0] == TLS_CONTENT_HANDSHAKE && rem[1] == 0x03 && rem[2] <= 0x04;
        guard ok_rec else { return raw[..0], false, false; }
        let rec_len = goose_core::read_be_u16(rem, 3) as i64;
        guard rec_len >= 1 && rec_len <= TLS_MAX_PLAINTEXT_REC else { return raw[..0], false, false; }
        let rec_end = TLS_RECORD_HDR_LEN + rec_len;
        guard rec_end <= rem.len else { return raw[..0], false, true; }
        let copy_n = if target > 0 { min(rec_len, target - acc) } else { rec_len };
        guard copy_n > 0 && acc >= 0 && acc <= reasm.len &&
            copy_n <= reasm.len - acc && copy_n <= rem.len - TLS_RECORD_HDR_LEN else {
            return raw[..0], false, false;
        }
        let acc_end = acc + copy_n;
        let src_end = TLS_RECORD_HDR_LEN + copy_n;
        guard acc_end >= acc && acc_end <= reasm.len &&
            src_end >= TLS_RECORD_HDR_LEN && src_end <= rem.len else {
            return raw[..0], false, false;
        }
        let dst_slice = reasm[acc..acc_end];
        let src_slice = rem[TLS_RECORD_HDR_LEN..src_end];
        guard dst_slice.len == src_slice.len else { return raw[..0], false, false; }
        dst_slice.copy_from(src_slice);
        acc = acc_end;
        if target < 0 && acc >= 4 {
            guard reasm.len >= 4 && reasm[0] == TLS_HANDSHAKE_CH else { return raw[..0], false, false; }
            let hs_len = goose_core::read_be_u24(reasm, 1) as i64;
            target = 4 + hs_len;
            guard hs_len >= 4 && target <= reasm.len else { return raw[..0], false, false; }
        }
        if target > 0 && target <= reasm.len && acc >= target {
            let exts, ok = parse_client_hello_msg_extensions(reasm[..target]);
            return exts, ok, false;
        }
        off += rec_end;
    }
    return raw[..0], false, false;
}

// Locates the TLS ClientHello extensions slice inside a raw TLS record without copying.
// Returns `(exts_slice, ok, need_more)`.
//
// Example:
//   raw = <TLS ClientHello record bytes>
//   returns: (extensions_bytes, true, false)
fn locate_client_hello_extensions(raw: const u8[:]) -> const u8[:], bool, bool {
    guard raw.len >= TLS_RECORD_HDR_LEN else { return raw[..0], false, true; }
    guard raw[0] == TLS_CONTENT_HANDSHAKE && raw[1] == 0x03 && raw[2] <= 0x04 else {
        return raw[..0], false, false;
    }
    let rec_len = goose_core::read_be_u16(raw, 3) as i64;
    guard rec_len >= 4 && rec_len <= TLS_MAX_PLAINTEXT_REC else {
        return raw[..0], false, false;
    }
    if raw.len < TLS_RECORD_HDR_LEN + rec_len {
        if raw.len > TLS_RECORD_HDR_LEN && raw[TLS_RECORD_HDR_LEN] != TLS_HANDSHAKE_CH {
            return raw[..0], false, false;
        }
        return raw[..0], false, true;
    }
    let exts, ok = parse_client_hello_msg_extensions(
        raw[TLS_RECORD_HDR_LEN..(TLS_RECORD_HDR_LEN + rec_len)],
    );
    return exts, ok, false;
}

// Extracts and validates the first RFC 6066 `host_name` (type 0) entry from an SNI extension body.
//
// Example:
//   ext_data = <SNI extension bytes for "example.com"> -> returns ("example.com", true)
abortfree fn extract_sni_from_ext_payload(ext_data: const u8[:]) -> const u8[:], bool {
    var c = core::cursor_from(ext_data);
    let list_bytes, ok_l = c.read_u16_prefixed();
    guard ok_l && c.buf.len == 0 && list_bytes.len > 0 else { return ext_data[..0], false; }
    var lc = core::cursor_from(list_bytes);
    while lc.buf.len > 0 {
        let name_type, ok_nt = lc.read_u8();
        let name, ok_n = lc.read_u16_prefixed();
        guard ok_nt && ok_n && name.len > 0 else { return ext_data[..0], false; }
        if name_type == TLS_SNI_HOST_NAME_TYPE {
            guard name.len <= config::MAX_DOMAIN_NAME_LEN &&
                tls::validate_san_dns_name(name) else {
                return ext_data[..0], false;
            }
            return name, true;
        }
    }
    return ext_data[..0], false;
}

fn alpn_ext_contains_protocol(ext_data: const u8[:], target: const u8[:]) -> bool {
    var c = core::cursor_from(ext_data);
    let list_bytes, ok_l = c.read_u16_prefixed();
    guard ok_l && c.buf.len == 0 else { return false; }
    var lc = core::cursor_from(list_bytes);
    while lc.buf.len > 0 {
        let proto, ok_p = lc.read_u8_prefixed();
        guard ok_p && proto.len > 0 else { return false; }
        if proto == target { return true; }
    }
    return false;
}
