// SPDX-License-Identifier: Apache-2.0

// Protocol-neutral generic stream lifecycle, upstream dial/retry, and relay helpers shared by H2 and H3.
namespace dataplane_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.3.0";
import config.config;
import state.state;
import .types;
import .proxy_core_internal;
import .runtime_types;
import .runtime_internal;
import .conn_io_internal;
import .h2_slab_internal;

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

fn unpack_h2_slab_chain(w: const dataplane::WorkerRuntime&, head: i32, out: u8[>..]&) {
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
    let crlf = core::find_crlf(raw[..]);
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

fn commit_slab_retry_up_head(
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
    guard proxy_internal::format_upstream_authority(
        new_tgt.host[..], new_tgt.port, false, host_buf,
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

fn emit_stream_access_log_common<S>(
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
    let total_bytes = core::add_sat_u64(stream.bytes_sent, extra_bytes);
    let l_name = dataplane_internal::resolve_listener_name(snap, stream.listener_idx, listener_name);
    dataplane_internal::emit_access_log(
        w, snap, proto, l_name, client_ip,
        stream.req_method[..], stream.req_path[..], status_code,
        stream.route_name[..], stream.pool_name[..], stream.target_id[..],
        total_bytes, stream.req_start_ns, now_ns, err_code,
    );
}

fn init_stream_common_from_decision<S>(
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
    stream.tried_target_mask = core::shl_sat_u64(1, dec.target_idx as u32) as u16;
    stream.max_body_bytes = route.max_body_bytes;
    stream.req_start_ns = now_ns;
    stream.deadline_ns = dataplane_internal::calc_deadline_ns(
        now_ns,
        dataplane_internal::resolve_pool_timeout_ms(snap, stream, dataplane::PoolTimeoutKind.Connect),
    );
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
) -> bool {
    let pi: i64 = stream.pool_idx;
    let ri: i64 = stream.route_idx;
    guard !stream.indices_orphaned && pi >= 0 && pi < snap.pools.len &&
        ri >= 0 && ri < snap.routes.len else {
        return false;
    }
    let pool_cfg .= snap.pools[pi];
    let route_cfg .= snap.routes[ri];
    let worker_cap = dataplane_internal::calc_worker_target_cap(
        pool_cfg.max_conns_per_target, snap.runtime.workers,
    );
    guard dataplane_internal::has_selectable_target_masked(
        pool_cfg.cluster, stream.tried_target_mask, worker_cap,
    ) else {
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
        pool_cfg.cluster, stream.tried_target_mask, worker_cap, hash_key[..],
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
    stream.tried_target_mask |= core::shl_sat_u64(1, new_idx as u32) as u16;
    if pi < dataplane::TARGET_INDEX_CAP && ni < dataplane::TARGET_INDEX_CAP {
        let nxt = core::add_sat_i64(w.target_active_conns[pi][ni], 1) as i32;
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
    let eff_ms = if write_ms > 0 { write_ms } else { dataplane::CONN_DEFAULT_WRITE_MS };
    stream.deadline_ns = dataplane_internal::calc_deadline_ns(now_ns, eff_ms);
    if target.use_tls {
        let ep, ok_tls = dataplane_internal::open_client_tls_for_target(w, target);
        guard ok_tls else { return false; }
        let tbi, ok_tb = dataplane_internal::alloc_tls_side_buf(w);
        if !ok_tb {
            tls::tls_endpoint_close(ep);
            return false;
        }
        stream.has_upstream_tls = true;
        stream.upstream_tls = ep;
        stream.upstream_tls_buf_idx = tbi;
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
    let pooled_fd, pooled_cid, pool_hit = dataplane_internal::try_acquire_pooled_upstream(
        w, target, owner_kind, owner_idx, now_ns,
    );
    if pool_hit {
        stream.upstream_fd = pooled_fd;
        stream.upstream_pool_conn_id = pooled_cid;
        let ui = pooled_cid as i64;
        if ui >= 0 && ui < w.up_conns.len {
            stream.upstream_registered = w.up_conns[ui].registered;
            stream.upstream_interest = w.up_conns[ui].interest;
        }
        stream.stage = dataplane::H2StreamStage.SendUpstreamHead;
        stream.deadline_ns = dataplane_internal::calc_deadline_ns(now_ns, write_ms);
        return StreamDialOutcome.PoolHit;
    }
    var cstate: i32 = 0;
    let fd = net::tcp_connect_begin(target.host[..], target.port, cstate);
    if fd <= 0 || cstate < 0 {
        return StreamDialOutcome.ConnectFail;
    }
    let _ = net::tcp_set_nonblocking(fd, true);
    let _ = net::tcp_set_nodelay(fd, true);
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

fn feed_stream_unframed_resp_buf<S>(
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

fn feed_one_stream_chunked_resp_slice_buf<S>(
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
    let ka_ok = meta.keep_alive && !stream.upstream_use_tls && !stream.indices_orphaned;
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
        && !stream.has_upstream_tls
        && !stream.upstream_use_tls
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
