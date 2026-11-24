// SPDX-License-Identifier: Apache-2.0

// Non-blocking connection state machine and I/O pumps for multiplexed edge workers.
namespace dataplane;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import config from "../config";
import router from "../router";
import state from "../state";

const MAX_WORKER_CONN_SLOTS:   i32 = 256;
const CONN_WIRE_IO_CHUNK:      i64 = 8192;
const CONN_DEFAULT_READ_MS:    u64 = 15000;
const CONN_DEFAULT_WRITE_MS:   u64 = 15000;
const CONN_DEFAULT_CONNECT_MS: u64 = 3000;
const CONN_DEFAULT_IDLE_MS:    u64 = 60000;
const TARGET_INDEX_CAP:        i32 = 16;

// High-level lifecycle stage for one multiplexed edge client/upstream pair.
enum ConnStage {
    TlsHandshake,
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
    client_fd:              i64                     = -1,
    upstream_fd:            i64                     = -1,
    upstream_pool_conn_id:  i32                     = -1,
    has_client_tls:         bool                    = false,
    client_tls:             tls::TlsEndpoint        = tls::TlsEndpoint { .. },
    has_upstream_tls:       bool                    = false,
    upstream_tls:           tls::TlsEndpoint        = tls::TlsEndpoint { .. },
    upstream_use_tls:       bool                    = false,
    client_registered:      bool                    = false,
    upstream_registered:    bool                    = false,
    client_interest:        core::PollInterest      = core::PollInterest.None,
    upstream_interest:      core::PollInterest      = core::PollInterest.None,
    client_readable:        bool                    = false,
    client_writable:        bool                    = false,
    client_err:             bool                    = false,
    upstream_readable:      bool                    = false,
    upstream_writable:      bool                    = false,
    upstream_err:           bool                    = false,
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
    counted_target_active:  bool                    = false,
    tried_target_mask:      u16                     = 0,
    retry_count:            u8                      = 0,
    max_retries:            u8                      = 0,
    allow_retry_connect:    bool                    = false,
    upstream_wrote_any:     bool                    = false,
    resp_head_parsed:       bool                    = false,
    resp_head_sent:         bool                    = false,
    client_keep_alive:      bool                    = true,
    upstream_keep_alive:    bool                    = false,
    close_after_client_tx:  bool                    = false,
    reenter_keepalive:      bool                    = false,
    is_ws_upgrade:          bool                    = false,
    disable_buffering:      bool                    = false,
    max_body_bytes:         i64                     = 0,
    req_body_bytes_relayed: i64                     = 0,
    req_start_ns:           u64                     = 0,
    deadline_ns:            u64                     = 0,
    last_resp_status:       i32                     = 0,
}

// Per-worker non-blocking event-loop runtime owning `Poller`, connection slots,
// keep-alive upstream pool, route rate limiters, and buffered telemetry batches.
root struct WorkerRuntime {
    worker_id:           i32                            = 0,
    has_snapshot:        bool                           = false,
    last_snapshot_gen:   u64                            = 0,
    poller:              net::Poller                    = net::Poller { .. },
    conns:               ConnSlot[>..]                  = [],
    free_slots:          i32[>..]                       = [],
    upstream_pool:       net::StreamPool                = net::StreamPool { .. },
    limiters:            security::EdgeRateLimiter[>..] = [],
    target_active_conns: i32[16][16]                    = [[0; 16]; 16],
    target_rng_state:    u64[16]                        = [0x9E3779B97F4A7C15; 16],
    telem_queue:         state::TelemetryBatch[>..]     = [],
    active_conn_count:   i32                            = 0,
}

fn calc_deadline_ns(now_ns: u64, timeout_ms: u64) -> u64 {
    if timeout_ms == 0 {
        return 0;
    }
    return core::add_sat_u64(now_ns, core::mul_sat_u64(timeout_ms, 1000000));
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
        && !slot.upstream_use_tls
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
    release_slot_target_active(w, snap, slot);
}

fn emit_slot_telemetry(
    w:               WorkerRuntime&,
    pool_idx:        i32,
    target_idx:      i32,
    req_start_ns:    u64,
    status_code:     i32,
    rate_limited:    bool,
    passive_failure: bool,
    active_snap:     i32,
    now_ns:          u64,
) {
    let s2: u64 = if status_code >= 200 && status_code < 300 { 1 } else { 0 };
    let s4: u64 = if status_code >= 400 && status_code < 500 { 1 } else { 0 };
    let s5: u64 = if status_code >= 500 { 1 } else { 0 };
    let rl: u64 = if rate_limited { 1 } else { 0 };
    let raw_us = calc_elapsed_rtt_us_clamped(req_start_ns, now_ns);
    let batch = state::TelemetryBatch {
        worker_id:             w.worker_id,
        pool_idx:              pool_idx,
        target_idx:            target_idx,
        requests_delta:        1,
        status_2xx_delta:      s2,
        status_4xx_delta:      s4,
        status_5xx_delta:      s5,
        rate_limited_delta:    rl,
        active_conns_snapshot: active_snap,
        last_rtt_us:           min(raw_us, 0xFFFFFFFF) as u32,
        passive_failure:       passive_failure,
    };
    guard w.telem_queue.len < 4096 else { return; };
    w.telem_queue.push(batch);
}

fn reset_slot_request_state(slot: ConnSlot&) {
    reset_proxy_request_head(slot.req_head);
    slot.relay = proxy::StreamRelayState { .. };
    slot.pool_idx = -1;
    slot.target_idx = -1;
    slot.route_idx = -1;
    slot.counted_target_active = false;
    slot.tried_target_mask = 0;
    slot.retry_count = 0;
    slot.max_retries = 0;
    slot.allow_retry_connect = false;
    slot.upstream_wrote_any = false;
    slot.resp_head_parsed = false;
    slot.resp_head_sent = false;
    slot.client_keep_alive = true;
    slot.upstream_keep_alive = false;
    slot.close_after_client_tx = false;
    slot.reenter_keepalive = false;
    slot.is_ws_upgrade = false;
    slot.disable_buffering = false;
    slot.max_body_bytes = 0;
    slot.req_body_bytes_relayed = 0;
    slot.req_start_ns = 0;
    slot.last_resp_status = 0;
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
    slot.client_fd = -1;
    slot.upstream_fd = -1;
    slot.upstream_pool_conn_id = -1;
    slot.has_client_tls = false;
    slot.client_tls = tls::TlsEndpoint { .. };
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
    slot.upstream_readable = false;
    slot.upstream_writable = false;
    slot.upstream_err = false;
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

    close_slot_upstream(w, snap, slot, UpstreamEndMode.CloseSocket, now_ns);
    slot_deregister_client(w, slot);
    if slot.has_client_tls {
        let _ = tls::tls_endpoint_shutdown(slot.client_tls);
        tls::tls_endpoint_close(slot.client_tls);
        slot.has_client_tls = false;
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

fn queue_local_error_wire(
    status_code: i32,
    message:     const u8[:],
    dec:         CoreDecision&,
    via_name:    const u8[:],
    out_tx:      u8[..16384]&,
) -> bool {
    reset_core_decision(dec);
    emit_error_decision(dec, status_code, message, false, via_name, 0);
    return out_tx.try_append(dec.response_wire[..]);
}

// Encodes listener ALPN token array into TLS length-prefixed ALPN wire bytes.
//
// Example:
//   alpn_protocols = ["http/1.1"] -> out = "\x08http/1.1", returns true
fn encode_listener_alpn_wire(lcfg: const config::ListenerConfig&, out: u8[..64]&) -> bool {
    out.clear();
    if lcfg.alpn_protocols.len == 0 {
        return out.try_append("\x08http/1.1");
    }
    for i in lcfg.alpn_protocols.len {
        let tok = lcfg.alpn_protocols[i][..];
        guard tok.len > 0 && tok.len <= 255 && out.try_push(tok.len as u8) && out.try_append(tok) else {
            out.clear();
            return false;
        }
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

fn serialize_until_eof_head(
    up_res: const proxy::UpstreamHeadResult&,
    out:    u8[..16384]&,
) -> bool {
    guard out.try_append("HTTP/1.1 ") else { return false; };
    guard core::sub_sat_i64(out.cap, out.len) >= 24 else { return false; };
    (up_res.status_code as u64).format_u64_dec(out);
    guard out.try_push(' ') else { return false; };
    guard out.try_append(rfc::status_phrase(up_res.status_code)) else { return false; };
    guard out.try_append("\r\nConnection: close\r\n") else { return false; };
    for &ent in up_res.headers.entries {
        let hn = http::entry_name(up_res.headers, ent);
        let hv = http::entry_value(up_res.headers, ent);
        guard append_until_eof_header_line(hn, hv, out) else { return false; };
    }
    return out.try_append("\r\n");
}

fn append_proxy_head_policy_headers(
    up_res:    const proxy::UpstreamHeadResult&,
    req_head:  const ProxyRequestHead&,
    client_ka: bool,
    is_head:   bool,
    is_empty:  bool,
    headers:   http::HeaderMap&,
) -> bool {
    if up_res.is_chunked && !is_head && !is_empty {
        guard http::append_header(headers, "Transfer-Encoding", "chunked") else { return false; };
    }
    if up_res.is_upgrade_101 {
        return true;
    }
    if !client_ka {
        return http::append_header(headers, "Connection", "close");
    }
    if req_head.is_http10 {
        return http::append_header(headers, "Connection", "keep-alive");
    }
    return true;
}

// Serializes an HTTP/1.1 response head from parsed upstream headers for the client.
// Handles 101 Switching Protocols, Transfer-Encoding: chunked, Content-Length / HEAD,
// and close-delimited UntilEof bodies without injecting bogus Content-Length: 0.
//
// Example:
//   up_res (200 OK, is_chunked = true) -> writes HTTP/1.1 head ending with \r\n\r\n
fn serialize_proxy_response_head(
    up_res:    const proxy::UpstreamHeadResult&,
    req_head:  const ProxyRequestHead&,
    dec:       CoreDecision&,
    client_ka: bool,
    out:       u8[..16384]&,
) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    let is_head = req_head.method[..].eq_ascii_fold("HEAD");
    let is_empty = up_res.is_upgrade_101 || rfc::is_empty_body_status(up_res.status_code);
    if !up_res.is_chunked && up_res.content_length < 0 && !is_empty {
        guard serialize_until_eof_head(up_res, out) else { return false; };
        committed = true;
        return true;
    }

    var view = SerializedHeadView { status_code: up_res.status_code, headers: up_res.headers, .. };
    guard append_proxy_head_policy_headers(
        up_res, req_head, client_ka, is_head, is_empty, view.headers,
    ) else {
        return false;
    }

    dec.response_wire.clear();
    let eff_len = if up_res.content_length >= 0 { up_res.content_length } else { 0 };
    server::serialize_http1_headers(view, "goose-edge", dec.response_wire, 0, eff_len);
    guard out.try_append(dec.response_wire[..]) else { return false; };
    dec.response_wire.clear();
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
    for _ in 2 {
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
    if app_tx.len > 0 && tls::tls_endpoint_is_established(ep) {
        let wn, wst = tls::tls_endpoint_write_app(ep, app_tx[..]);
        if wn > 0 {
            app_tx.compact_wire_buffer(wn);
        }
        guard is_tls_rx_recoverable(wst) else { return false; };
    }
    guard drain_tls_to_wire_buf(ep, tls_tx) else { return false; };
    for _ in 2 {
        if tls_tx.len == 0 {
            return true;
        }
        let r = pump_raw_tx_slice(fd, tls_tx);
        if r == IoSideStep.ClosedOrError { return false; }
        if r == IoSideStep.WouldBlock { return true; }
    }
    return true;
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
) -> bool {
    let plain_space = core::sub_sat_i64(app_rx.cap, app_rx.len);
    if plain_space <= 0 {
        return true;
    }
    var scratch: u8[8192] = [0; 8192];
    let rn, rst = tls::tls_endpoint_read_app(ep, scratch[..min(plain_space, CONN_WIRE_IO_CHUNK)]);
    if rn > 0 {
        guard app_rx.try_append(scratch[..rn]) else { return false; };
    }
    if rst == tls::TlsBackendStatus.Closed {
        eof_flag = true;
        return true;
    }
    return rst == tls::TlsBackendStatus.Ok || rst == tls::TlsBackendStatus.WantRead;
}

fn pump_tls_side_rx(
    fd:       i64,
    ep:       tls::TlsEndpoint&,
    app_rx:   u8[..16384]&,
    tls_rx:   u8[..16384]&,
    tls_tx:   u8[..20480]&,
    eof_flag: bool&,
) -> bool {
    let tls_space = core::sub_sat_i64(tls_rx.cap, tls_rx.len);
    if tls_space > 0 && !eof_flag {
        guard pump_plain_side_rx(fd, tls_rx, eof_flag) else { return false; };
    }
    if tls_rx.len > 0 {
        let fed, fst = tls::tls_endpoint_feed_wire(ep, tls_rx[..]);
        if fed > 0 {
            tls_rx.compact_wire_buffer(fed);
        }
        guard is_tls_rx_recoverable(fst) else { return false; };
    }
    guard drain_tls_to_wire_buf(ep, tls_tx) else { return false; };
    guard tls::tls_endpoint_is_established(ep) else { return true; };
    return read_tls_app_into_rx(ep, app_rx, eof_flag);
}

fn pump_client_rx(slot: ConnSlot&) -> bool {
    if !slot.has_client_tls {
        return pump_plain_side_rx(slot.client_fd, slot.client_rx, slot.client_eof);
    }
    return pump_tls_side_rx(
        slot.client_fd, slot.client_tls, slot.client_rx,
        slot.client_tls_rx, slot.client_tls_tx, slot.client_eof,
    );
}

fn pump_upstream_rx(slot: ConnSlot&) -> bool {
    guard slot.upstream_fd >= 0 else { return true; };
    if !slot.has_upstream_tls {
        return pump_plain_side_rx(slot.upstream_fd, slot.upstream_rx, slot.upstream_eof);
    }
    return pump_tls_side_rx(
        slot.upstream_fd, slot.upstream_tls, slot.upstream_rx,
        slot.upstream_tls_rx, slot.upstream_tls_tx, slot.upstream_eof,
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

fn open_client_tls_for_target(target: const proxy::UpstreamTarget&) -> tls::TlsEndpoint, bool {
    var cfg = tls::TlsBackendConfig {
        kind:                   tls::TlsBackendKind.PureGoose,
        min_version:            tls::TlsMinVersion.Tls13,
        is_server:              false,
        use_system_roots:       true,
        enable_session_tickets: false,
        ..
    };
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
    if !ok {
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

fn step_stage_tls_handshake(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   ConnSlot&,
    now_ns: u64,
) {
    guard pump_client_rx(slot) else {
        slot.stage = ConnStage.Closing;
        return;
    }
    for _ in 4 {
        let hs = tls::tls_endpoint_step_handshake(slot.client_tls);
        if hs == tls::TlsBackendStatus.NeedSniCredentials {
            if !apply_server_sni_credentials(snap, slot) {
                let _ = drain_tls_to_wire_buf(slot.client_tls, slot.client_tls_tx);
                slot.stage = ConnStage.Closing;
                return;
            }
            continue;
        }
        let _ = drain_tls_to_wire_buf(slot.client_tls, slot.client_tls_tx);
        if tls::tls_endpoint_is_established(slot.client_tls) {
            slot.stage = ConnStage.ReadClientHead;
            slot.deadline_ns = calc_deadline_ns(now_ns, CONN_DEFAULT_READ_MS);
            return;
        }
        if is_tls_rx_recoverable(hs) {
            break;
        }
        slot.stage = ConnStage.Closing;
        return;
    }
}

// ---- HTTP/1.1 Head Parsing, Core Routing & Upstream Target Retry -----------

fn handle_non_forward_decision(
    w:    WorkerRuntime&,
    snap: const state::RuntimeSnapshot&,
    dec:  CoreDecision&,
    slot: ConnSlot&,
) {
    let keep_clean_local = slot.req_head.keep_alive
        && !snap.is_draining
        && dec.status_code < 400
        && slot.req_head.body_mode == proxy::StreamBodyMode.FixedLength
        && slot.req_head.content_length == 0;
    guard slot.client_tx.try_append(dec.response_wire[..]) else {
        slot.stage = ConnStage.Closing;
        return;
    }
    if dec.status_code == 429 && dec.route_idx >= 0 {
        emit_slot_telemetry(w, dec.pool_idx, -1, slot.req_start_ns, 429, true, false, 0, 0);
    }
    slot.reenter_keepalive = keep_clean_local;
    slot.close_after_client_tx = !keep_clean_local;
    slot.stage = ConnStage.Closing;
}

fn dispatch_forward_upstream(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    CoreDecision&,
    slot:   ConnSlot&,
    now_ns: u64,
) {
    if snap.is_draining {
        let _ = queue_local_error_wire(
            503, "Service Unavailable", dec, snap.runtime.via_pseudonym[..], slot.client_tx,
        );
        slot.close_after_client_tx = true;
        slot.stage = ConnStage.Closing;
        return;
    }

    slot.pool_idx = dec.pool_idx;
    slot.target_idx = dec.target_idx;
    slot.route_idx = dec.route_idx;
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
        let _ = queue_local_error_wire(
            413, "Content Too Large", dec, snap.runtime.via_pseudonym[..], slot.client_tx,
        );
        emit_slot_telemetry(w, slot.pool_idx, slot.target_idx, now_ns, 413, false, false, 0, now_ns);
        slot.close_after_client_tx = true;
        slot.stage = ConnStage.Closing;
        return;
    }

    guard slot.upstream_tx.try_append(dec.upstream_head[..]) else {
        release_slot_target_active(w, snap, slot);
        slot.stage = ConnStage.Closing;
        return;
    }
    slot.allow_retry_connect = dec.allow_retry_connect;
    slot.max_retries = rcfg.retry_idempotent_on_connect_fail;
    slot.retry_count = 0;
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
    let c_ms = snap.pools[slot.pool_idx].timeouts.connect_ms;
    slot.deadline_ns = calc_deadline_ns(now_ns, if c_ms > 0 { c_ms } else { CONN_DEFAULT_CONNECT_MS });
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
        slot.stage = ConnStage.Closing;
        return;
    }
    if slot.client_rx.len == 0 && slot.client_eof {
        slot.stage = ConnStage.Closing;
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
            slot.stage = ConnStage.Closing;
        }
        return;
    }
    if parse_rc == H1_PARSE_ERROR {
        let sc = if slot.req_head.error_status > 0 { slot.req_head.error_status } else { 400 };
        let _ = queue_local_error_wire(
            sc, rfc::status_phrase(sc), dec, snap.runtime.via_pseudonym[..], slot.client_tx,
        );
        slot.close_after_client_tx = true;
        slot.stage = ConnStage.Closing;
        return;
    }

    slot.client_rx.compact_wire_buffer(body_off);
    slot.req_start_ns = now_ns;
    reset_core_decision(dec);
    let _ = evaluate_request_core(
        snap, w.limiters, snap.listeners[slot.listener_idx], slot.req_head, now_ns, dec,
    );
    if dec.action != CoreAction.ForwardUpstream {
        handle_non_forward_decision(w, snap, dec, slot);
        return;
    }
    dispatch_forward_upstream(w, snap, dec, slot, now_ns);
}

fn select_retry_upstream_target(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   ConnSlot&,
    now_ns: u64,
) -> bool {
    guard slot.pool_idx >= 0 && slot.pool_idx < snap.pools.len else { return false; };
    guard slot.route_idx >= 0 && slot.route_idx < snap.routes.len else { return false; };
    let pool_cfg .= snap.pools[slot.pool_idx];
    let route_cfg .= snap.routes[slot.route_idx];
    let worker_cap = calc_worker_target_cap(pool_cfg.max_conns_per_target, snap.runtime.workers);

    var rp = proxy::new_reverse_proxy(pool_cfg.cluster.policy);
    rp.config = build_route_proxy_config(
        snap.runtime, pool_cfg, route_cfg, slot.is_ws_upgrade, snap.runtime.via_pseudonym[..],
    );
    rp.cluster = pool_cfg.cluster;
    for i in rp.cluster.targets.len {
        let bit = core::shl_sat_u64(1, i as u32) as u16;
        if (slot.tried_target_mask & bit) != 0 {
            rp.cluster.targets[i].is_healthy = false;
        }
    }
    mask_saturated_targets(rp.cluster, worker_cap);
    guard has_selectable_target(rp.cluster, worker_cap) else { return false; };

    var fwd_in = slot.req_head.headers;
    var fwd_arena = http::OverflowArena { .. };
    guard build_forwarded_input_headers(slot.req_head, fwd_in, fwd_arena) else { return false; };
    var hash_key: u8[..256] = [];
    if pool_cfg.cluster.policy == proxy::LbPolicy.ConsistentHash {
        let _ = router::extract_hash_key(
            pool_cfg.hash_key, slot.req_head.client_ip[..],
            slot.req_head.uri[..], slot.req_head.headers, hash_key,
        );
    }

    var new_head: u8[>..] = [];
    let new_idx, ok = proxy::prepare_proxy_head_with_key_at_spill(
        rp, slot.req_head.method[..], slot.req_head.uri[..], fwd_in, fwd_arena,
        slot.client_ip[..], slot.req_head.scheme[..], hash_key[..], new_head, now_ns,
    );
    guard ok && new_idx >= 0 else { return false; };
    guard slot.upstream_tx.try_set(new_head[..]) else {
        proxy::release_upstream_connection(rp.cluster, new_idx);
        return false;
    }

    sync_selected_cluster_state(snap.pools[slot.pool_idx].cluster, rp.cluster, new_idx);
    slot.target_idx = new_idx;
    slot.counted_target_active = true;
    slot.tried_target_mask |= core::shl_sat_u64(1, new_idx as u32) as u16;
    if slot.pool_idx < TARGET_INDEX_CAP && new_idx < TARGET_INDEX_CAP {
        let cur = w.target_active_conns[slot.pool_idx][new_idx];
        w.target_active_conns[slot.pool_idx][new_idx] = core::add_sat_i64(cur, 1) as i32;
    }
    return true;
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
    close_slot_upstream(w, snap, slot, UpstreamEndMode.AbortFailure, now_ns);
    if failed_pool >= 0 && failed_pool < snap.pools.len && failed_target >= 0 {
        proxy::record_upstream_failure(snap.pools[failed_pool].cluster, failed_target);
    }

    let can_retry = slot.allow_retry_connect
        && !slot.upstream_wrote_any
        && slot.retry_count < slot.max_retries;
    if can_retry {
        emit_slot_telemetry(w, failed_pool, failed_target, slot.req_start_ns, 0, false, true, 0, now_ns);
        slot.retry_count = core::add_sat_u64(slot.retry_count, 1) as u8;
        if select_retry_upstream_target(w, snap, slot, now_ns) {
            let c_ms = snap.pools[slot.pool_idx].timeouts.connect_ms;
            slot.deadline_ns = calc_deadline_ns(
                now_ns, if c_ms > 0 { c_ms } else { CONN_DEFAULT_CONNECT_MS },
            );
            slot.stage = ConnStage.ConnectUpstream;
            return;
        }
    }

    emit_slot_telemetry(w, failed_pool, failed_target, slot.req_start_ns, 502, false, true, 0, now_ns);
    let _ = queue_local_error_wire(
        502, "Bad Gateway", dec, snap.runtime.via_pseudonym[..], slot.client_tx,
    );
    slot.close_after_client_tx = true;
    slot.stage = ConnStage.Closing;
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
    if target.use_tls {
        let ep, ok_tls = open_client_tls_for_target(target);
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
    guard slot.pool_idx >= 0 && slot.pool_idx < snap.pools.len else {
        handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
        return;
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
    if slot.upstream_err {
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

fn step_stage_upstream_tls_handshake(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    CoreDecision&,
    slot:   ConnSlot&,
    now_ns: u64,
) {
    guard pump_upstream_rx(slot) else {
        handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
        return;
    }
    for _ in 4 {
        let hs = tls::tls_endpoint_step_handshake(slot.upstream_tls);
        let _ = drain_tls_to_wire_buf(slot.upstream_tls, slot.upstream_tls_tx);
        if tls::tls_endpoint_is_established(slot.upstream_tls) {
            let w_ms = snap.pools[slot.pool_idx].timeouts.write_ms;
            slot.deadline_ns = calc_deadline_ns(now_ns, if w_ms > 0 { w_ms } else { CONN_DEFAULT_WRITE_MS });
            slot.stage = ConnStage.SendUpstreamHead;
            return;
        }
        if is_tls_rx_recoverable(hs) {
            break;
        }
        handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
        return;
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
        let _ = queue_local_error_wire(
            502, "Bad Gateway", dec, snap.runtime.via_pseudonym[..], slot.client_tx,
        );
        close_slot_upstream(w, snap, slot, UpstreamEndMode.AbortFailure, now_ns);
        emit_slot_telemetry(w, slot.pool_idx, slot.target_idx, slot.req_start_ns, 502, false, true, 0, now_ns);
        slot.close_after_client_tx = true;
        slot.stage = ConnStage.Closing;
        return;
    }
    let pending_wire = if slot.has_upstream_tls { slot.upstream_tls_tx.len } else { 0 };
    if slot.upstream_tx.len == 0 && pending_wire == 0 {
        let r_ms = snap.pools[slot.pool_idx].timeouts.read_ms;
        slot.deadline_ns = calc_deadline_ns(now_ns, if r_ms > 0 { r_ms } else { CONN_DEFAULT_READ_MS });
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
    close_slot_upstream(w, snap, slot, UpstreamEndMode.AbortFailure, now_ns);
    if p_idx >= 0 && p_idx < snap.pools.len && t_idx >= 0 {
        proxy::record_upstream_failure(snap.pools[p_idx].cluster, t_idx);
    }
    emit_slot_telemetry(w, p_idx, t_idx, slot.req_start_ns, 502, false, true, 0, now_ns);
    if !slot.resp_head_sent {
        let _ = queue_local_error_wire(
            502, "Bad Gateway", dec, snap.runtime.via_pseudonym[..], slot.client_tx,
        );
        slot.close_after_client_tx = true;
    }
    slot.stage = ConnStage.Closing;
}

// Parses an HTTP/1.x upstream response head using a local `OverflowArena` so
// multi-threaded workers never touch the global `EMPTY_OVERFLOW_ARENA`.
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
    var cursor: i64 = 0;
    var early_hints = http::EarlyHintsResponse { .. };
    var has_early_hints = false;
    var tmp_hdrs = http::HeaderMap { .. };
    var tmp_arena = http::OverflowArena { .. };

    for interim_step in 6 {
        guard interim_step < 5 else { return -1; }
        let tail = raw[cursor..];
        let hdr_end = core::fast_find_crlfcrlf(tail);
        guard hdr_end >= 0 else {
            return if tail.len <= 16384 { 0 } else { -1 };
        }
        let local_end = core::add_sat_i64(hdr_end, 4);
        guard local_end <= 16384 else { return -1; }

        let err = http::parse_response_headers_with_overflow(
            tail[..local_end], tmp_hdrs, tmp_arena, false,
        );
        guard err == http::HeaderParseError.None && tmp_arena.spill_raw.len == 0 else {
            out_res = proxy::UpstreamHeadResult { .. };
            return -1;
        }
        let sc = tmp_hdrs.status_code;
        let abs_body_off = core::add_sat_i64(cursor, local_end);
        if proxy::is_interim_1xx_status(sc) {
            guard proxy::handle_interim_1xx_block(
                tmp_hdrs, sc, abs_body_off, cursor, early_hints, has_early_hints,
            ) else {
                out_res = proxy::UpstreamHeadResult { .. };
                return -1;
            }
            continue;
        }
        guard proxy::finalize_upstream_head(
            tmp_hdrs, sc, method, early_hints, has_early_hints, abs_body_off, out_res,
        ) else {
            out_res = proxy::UpstreamHeadResult { .. };
            return -1;
        }
        return 1;
    }
    return -1;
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
    guard serialize_proxy_response_head(up_res, slot.req_head, dec, false, slot.client_tx) else {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }
    slot.resp_head_parsed = true;
    slot.resp_head_sent = true;
    slot.relay = proxy::relay_init(
        proxy::StreamBodyMode.RawTunnel, 0, proxy::StreamBodyMode.RawTunnel, 0,
    );
    let live = worker_live_target_conns(w, slot.pool_idx, slot.target_idx);
    emit_slot_telemetry(
        w, slot.pool_idx, slot.target_idx, slot.req_start_ns, 101, false, false, live, now_ns,
    );
    slot.stage = ConnStage.WsTunnel;
    slot.deadline_ns = calc_deadline_ns(now_ns, CONN_DEFAULT_IDLE_MS);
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
        slot.upstream_keep_alive = up_res.keep_alive && !slot.upstream_use_tls;
    }
    guard serialize_proxy_response_head(
        up_res, slot.req_head, dec, slot.client_keep_alive, slot.client_tx,
    ) else {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }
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
    let raw_head_len = up_res.body_offset;
    if up_res.status_code == 100 || up_res.status_code == 102 || up_res.status_code == 103 {
        guard slot.client_tx.try_append(slot.upstream_rx[..raw_head_len]) else {
            fail_exchange_with_502(w, snap, dec, slot, now_ns);
            return false;
        }
        slot.upstream_rx.compact_wire_buffer(raw_head_len);
        return true;
    }
    if up_res.is_upgrade_101 && !slot.is_ws_upgrade {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }

    slot.upstream_rx.compact_wire_buffer(raw_head_len);
    slot.last_resp_status = up_res.status_code;
    if up_res.is_upgrade_101 || up_res.is_sse || up_res.accel.disable_buffering {
        slot.disable_buffering = true;
    }
    if up_res.is_upgrade_101 {
        return enter_ws_tunnel_stage(w, snap, dec, slot, up_res, now_ns);
    }
    return setup_final_upstream_relay(w, snap, dec, slot, up_res, now_ns);
}

fn process_upstream_response_head(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    CoreDecision&,
    slot:   ConnSlot&,
    now_ns: u64,
) -> bool {
    guard slot.upstream_rx.len > 0 else {
        if slot.upstream_eof {
            fail_exchange_with_502(w, snap, dec, slot, now_ns);
            return false;
        }
        return true;
    }

    var up_res = proxy::UpstreamHeadResult { .. };
    let n = parse_upstream_head_for_worker(slot.upstream_rx[..], slot.req_head.method[..], up_res);
    if n == 0 {
        if slot.upstream_eof || slot.upstream_rx.len >= slot.upstream_rx.cap {
            fail_exchange_with_502(w, snap, dec, slot, now_ns);
            return false;
        }
        return true;
    }
    if n < 0 {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
    }
    return apply_parsed_upstream_head(w, snap, dec, slot, up_res, now_ns);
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
    close_slot_upstream(w, snap, slot, UpstreamEndMode.AbortFailure, now_ns);
    if !slot.resp_head_sent {
        let _ = queue_local_error_wire(
            status_code, msg, dec, snap.runtime.via_pseudonym[..], slot.client_tx,
        );
        emit_slot_telemetry(
            w, slot.pool_idx, slot.target_idx, slot.req_start_ns, status_code, false, false, 0, now_ns,
        );
        slot.close_after_client_tx = true;
    }
    slot.stage = ConnStage.Closing;
}

fn relay_client_body_slice(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    CoreDecision&,
    slot:   ConnSlot&,
    now_ns: u64,
) -> bool {
    if !slot.relay.req_done && slot.client_rx.len > 0 {
        let acc, ok_f = proxy::relay_feed_client(slot.relay, slot.client_rx[..]);
        if !ok_f {
            abort_client_body_with_local_status(w, snap, dec, slot, 400, "Bad Request", now_ns);
            return false;
        }
        if acc > 0 {
            slot.client_rx.compact_wire_buffer(acc);
            if slot.relay.req_mode == proxy::StreamBodyMode.Chunked {
                slot.req_body_bytes_relayed = slot.relay.req_chunk_fsm.total_read;
            } else {
                slot.req_body_bytes_relayed = core::add_sat_i64(slot.req_body_bytes_relayed, acc);
            }
            if slot.max_body_bytes > 0 && slot.req_body_bytes_relayed > slot.max_body_bytes {
                abort_client_body_with_local_status(
                    w, snap, dec, slot, 413, "Content Too Large", now_ns,
                );
                return false;
            }
        }
    }
    guard drain_relay_to_upstream_tx(slot) else { return false; };
    return flush_upstream_tx(slot);
}

fn complete_relay_exchange(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   ConnSlot&,
    now_ns: u64,
) {
    let p_idx = slot.pool_idx;
    let t_idx = slot.target_idx;
    if p_idx >= 0 && p_idx < snap.pools.len && t_idx >= 0 {
        proxy::record_upstream_success(snap.pools[p_idx].cluster, t_idx);
    }
    let up_end = if slot.upstream_keep_alive && slot.relay.req_done {
        UpstreamEndMode.ReleaseToPool
    } else {
        UpstreamEndMode.CloseSocket
    };
    let live_now = worker_live_target_conns(w, p_idx, t_idx);
    let active_after = max(0, core::sub_sat_i64(live_now, 1)) as i32;
    emit_slot_telemetry(
        w, p_idx, t_idx, slot.req_start_ns, slot.last_resp_status, false, false, active_after, now_ns,
    );
    close_slot_upstream(w, snap, slot, up_end, now_ns);
    if slot.client_keep_alive && slot.relay.req_done && !slot.client_eof {
        reset_slot_request_state(slot);
        slot.stage = ConnStage.KeepAliveIdle;
        slot.deadline_ns = calc_deadline_ns(now_ns, CONN_DEFAULT_IDLE_MS);
    } else {
        slot.stage = ConnStage.Closing;
    }
}

fn pump_relay_upstream_to_client(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    dec:    CoreDecision&,
    slot:   ConnSlot&,
    now_ns: u64,
) -> bool {
    if !slot.relay.resp_done && slot.upstream_rx.len > 0 {
        let acc, ok_u = proxy::relay_feed_upstream(slot.relay, slot.upstream_rx[..]);
        if !ok_u {
            fail_exchange_with_502(w, snap, dec, slot, now_ns);
            return false;
        }
        if acc > 0 {
            slot.upstream_rx.compact_wire_buffer(acc);
        }
    }
    if slot.upstream_eof && slot.upstream_rx.len == 0
        && slot.relay.resp_mode == proxy::StreamBodyMode.UntilEof {
        slot.relay.resp_done = true;
    }
    if !drain_relay_to_client_tx(slot) || !flush_client_tx(slot) {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return false;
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
    guard pump_client_rx(slot) else {
        close_slot_upstream(w, snap, slot, UpstreamEndMode.AbortFailure, now_ns);
        slot.stage = ConnStage.Closing;
        return;
    }
    guard pump_upstream_rx(slot) else {
        fail_exchange_with_502(w, snap, dec, slot, now_ns);
        return;
    }
    guard relay_client_body_slice(w, snap, dec, slot, now_ns) else { return; };

    if !slot.resp_head_parsed {
        guard process_upstream_response_head(w, snap, dec, slot, now_ns) else { return; };
        if slot.stage == ConnStage.WsTunnel { return; }
    }
    if slot.resp_head_parsed {
        guard pump_relay_upstream_to_client(w, snap, dec, slot, now_ns) else { return; };
    }

    let c_pending = slot.client_tx.len > 0 || (slot.has_client_tls && slot.client_tls_tx.len > 0);
    let u_drain_rem = proxy::relay_drain_to_client(slot.relay).len;
    if slot.resp_head_parsed && slot.relay.resp_done && u_drain_rem == 0 && !c_pending {
        complete_relay_exchange(w, snap, slot, now_ns);
    }
}

fn feed_tunnel_side_inputs(slot: ConnSlot&) -> bool {
    if slot.client_rx.len > 0 {
        let acc, ok_fc = proxy::relay_feed_client(slot.relay, slot.client_rx[..]);
        guard ok_fc else { return false; };
        if acc > 0 { slot.client_rx.compact_wire_buffer(acc); }
    }
    if slot.upstream_rx.len > 0 {
        let acc_u, ok_fu = proxy::relay_feed_upstream(slot.relay, slot.upstream_rx[..]);
        guard ok_fu else { return false; };
        if acc_u > 0 { slot.upstream_rx.compact_wire_buffer(acc_u); }
    }
    return true;
}

fn step_stage_ws_tunnel(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   ConnSlot&,
    now_ns: u64,
) {
    if !pump_client_rx(slot) || !pump_upstream_rx(slot) || !feed_tunnel_side_inputs(slot) {
        close_slot_upstream(w, snap, slot, UpstreamEndMode.CloseSocket, now_ns);
        slot.stage = ConnStage.Closing;
        return;
    }

    let ok_tx = drain_relay_to_upstream_tx(slot)
        && drain_relay_to_client_tx(slot)
        && flush_upstream_tx(slot)
        && flush_client_tx(slot);
    let u_empty = slot.upstream_tx.len == 0 && proxy::relay_drain_to_upstream(slot.relay).len == 0;
    let c_empty = slot.client_tx.len == 0 && proxy::relay_drain_to_client(slot.relay).len == 0;
    if !ok_tx || (slot.upstream_eof && c_empty) || (slot.client_eof && u_empty) {
        close_slot_upstream(w, snap, slot, UpstreamEndMode.CloseSocket, now_ns);
        slot.stage = ConnStage.Closing;
    } else if slot.client_rx.len > 0 || slot.upstream_rx.len > 0 {
        slot.deadline_ns = calc_deadline_ns(now_ns, CONN_DEFAULT_IDLE_MS);
    }
}

// ---- Poll Registration Sync & Slot Step Dispatcher -------------------------

fn desired_client_poll_interest(slot: const ConnSlot&) -> core::PollInterest {
    let want_write = slot.client_tx.len > 0
        || (slot.has_client_tls && slot.client_tls_tx.len > 0);
    let want_read = !slot.client_eof
        && slot.stage != ConnStage.Closing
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
    let want_write = slot.upstream_tx.len > 0
        || (slot.has_upstream_tls && slot.upstream_tls_tx.len > 0);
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
) {
    guard fd >= 0 else { return; };
    if !registered {
        if net::register_socket(poller, fd as i32, tag, want) {
            registered = true;
            current = want;
        }
        return;
    }
    if current != want && net::modify_socket(poller, fd as i32, tag, want) {
        current = want;
    }
}

fn sync_conn_poll_interests(w: WorkerRuntime&, conn_idx: i32, slot: ConnSlot&) {
    let c_tag = core::shl_sat_u64(conn_idx as u64, 1);
    let u_tag = c_tag | 1;
    let want_c = desired_client_poll_interest(slot);
    let want_u = desired_upstream_poll_interest(slot);
    sync_one_poll_fd(
        w.poller, slot.client_fd, c_tag, want_c, slot.client_registered, slot.client_interest,
    );
    sync_one_poll_fd(
        w.poller, slot.upstream_fd, u_tag, want_u, slot.upstream_registered, slot.upstream_interest,
    );
}

fn conn_slot_has_pending_local_work(slot: const ConnSlot&) -> bool {
    if slot.stage == ConnStage.Closing || slot.stage == ConnStage.SendUpstreamHead {
        return true;
    }
    if slot.client_tx.len > 0 || slot.client_rx.len > 0 || slot.client_tls_tx.len > 0 {
        return true;
    }
    if slot.upstream_tx.len > 0 || slot.upstream_rx.len > 0 || slot.upstream_tls_tx.len > 0 {
        return true;
    }
    return proxy::relay_drain_to_upstream(slot.relay).len > 0
        || proxy::relay_drain_to_client(slot.relay).len > 0;
}

fn step_stage_keepalive_idle(slot: ConnSlot&, now_ns: u64) {
    if !pump_client_rx(slot) {
        slot.stage = ConnStage.Closing;
    } else if slot.client_rx.len > 0 {
        slot.stage = ConnStage.ReadClientHead;
        slot.deadline_ns = calc_deadline_ns(now_ns, CONN_DEFAULT_READ_MS);
    } else if slot.client_eof {
        slot.stage = ConnStage.Closing;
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
                slot.stage = ConnStage.Closing;
            }
        },
        ConnectUpstream => { step_stage_connect_upstream(w, snap, dec, slot, now_ns); },
        UpstreamTlsHandshake => { step_stage_upstream_tls_handshake(w, snap, dec, slot, now_ns); },
        SendUpstreamHead => { step_stage_send_upstream_head(w, snap, dec, slot, now_ns); },
        RelayBody => { step_stage_relay_body(w, snap, dec, slot, now_ns); },
        WsTunnel => { step_stage_ws_tunnel(w, snap, slot, now_ns); },
        KeepAliveIdle => { step_stage_keepalive_idle(slot, now_ns); },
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
    let c_pending = slot.client_tx.len > 0 || (slot.has_client_tls && slot.client_tls_tx.len > 0);
    if c_pending {
        return false;
    }
    if slot.reenter_keepalive && !slot.client_eof {
        reset_slot_request_state(slot);
        slot.stage = ConnStage.KeepAliveIdle;
        slot.deadline_ns = calc_deadline_ns(now_ns, CONN_DEFAULT_IDLE_MS);
        return false;
    }
    close_conn_slot(w, snap, conn_idx, now_ns);
    return true;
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

    if slot.deadline_ns > 0 && now_ns >= slot.deadline_ns && slot.stage != ConnStage.Closing {
        if slot.stage == ConnStage.ConnectUpstream || slot.stage == ConnStage.UpstreamTlsHandshake {
            handle_upstream_connect_failure(w, snap, dec, slot, now_ns);
        } else {
            close_slot_upstream(w, snap, slot, UpstreamEndMode.AbortFailure, now_ns);
            slot.stage = ConnStage.Closing;
        }
    }

    for _ in 4 {
        let prev_stage = slot.stage;
        dispatch_slot_stage(w, snap, dec, slot, now_ns);
        if slot.stage == prev_stage || slot.stage == ConnStage.Closing {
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
    slot.client_readable = false;
    slot.client_writable = false;
    slot.client_err = false;
    slot.upstream_readable = false;
    slot.upstream_writable = false;
    slot.upstream_err = false;
    sync_conn_poll_interests(w, conn_idx, slot);
}
