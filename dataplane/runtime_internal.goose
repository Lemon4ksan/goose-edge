// SPDX-License-Identifier: Apache-2.0

// Internal shared dataplane runtime helpers: snapshot lookups, timers, telemetry, access logs, and slots.
namespace dataplane_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.3.0";
import state.state;
import .types;
import .runtime_types;

namespace core = wing_core;
namespace http_internal = wing_http_internal;
namespace http2 = wing_http2;
namespace net = wing_net;
namespace proxy = wing_proxy;
namespace tls = wing_tls;

fn find_snapshot_listener_idx(snap: const state::RuntimeSnapshot&, name: const u8[:]) -> i32 {
    for &l, i in snap.listeners {
        if l.name[..] == name {
            return i as i32;
        }
    }
    return -1;
}

fn find_snapshot_pool_target_idx(pool: const state::SnapshotPool&, tid: const u8[:]) -> i32 {
    for &id, i in pool.target_ids {
        if id[..] == tid {
            return i as i32;
        }
    }
    return -1;
}

fn find_snapshot_route_idx(snap: const state::RuntimeSnapshot&, name: const u8[:]) -> i32 {
    for &r, i in snap.routes {
        if r.name[..] == name {
            return i as i32;
        }
    }
    return -1;
}

inline fn apply_poller_side_flags(
    ev:       const core::PollReadyEvent&,
    readable: bool&,
    writable: bool&,
    errored:  bool&,
    hup:      bool&,
) {
    if (ev.events & core::POLL_READ) != 0 || ev.is_eof { readable = true; }
    if (ev.events & core::POLL_WRITE) != 0 { writable = true; }
    if (ev.events & core::POLL_ERROR) != 0 { errored = true; }
    if (ev.events & core::POLL_HANGUP) != 0 { hup = true; }
}

fn clamp_deadline_poll_ms(deadline_ns: u64, now_ns: u64, min_ms: i64&) -> bool {
    if deadline_ns == 0 { return true; }
    if now_ns >= deadline_ns { return false; }
    let rem_ns = core::sub_sat_u64(deadline_ns, now_ns);
    let ceil_ns = core::add_sat_u64(rem_ns, 999999);
    let rem_ms = core::mulhi_u64(ceil_ns, dataplane::NS_TO_MS_MULHI_RECIP) as i64;
    if rem_ms < min_ms { min_ms = rem_ms; }
    return true;
}

fn calc_deadline_ns(now_ns: u64, timeout_ms: u64) -> u64 {
    if timeout_ms == 0 {
        return 0;
    }
    return core::add_sat_u64(now_ns, core::mul_sat_u64(timeout_ms, 1000000));
}

fn default_pool_timeout_ms(kind: dataplane::PoolTimeoutKind) -> u64 {
    match kind {
        Connect => { return dataplane::CONN_DEFAULT_CONNECT_MS; },
        Read => { return dataplane::CONN_DEFAULT_READ_MS; },
        Write => { return dataplane::CONN_DEFAULT_WRITE_MS; },
        Idle => { return dataplane::CONN_DEFAULT_IDLE_MS; },
    }
}

fn resolve_pool_timeout_ms_by_idx(
    snap:             const state::RuntimeSnapshot&,
    pool_idx:         i32,
    indices_orphaned: bool,
    kind:             dataplane::PoolTimeoutKind,
) -> u64 {
    let dflt = default_pool_timeout_ms(kind);
    let pi = pool_idx as i64;
    guard !indices_orphaned && pi >= 0 && pi < snap.pools.len else {
        return dflt;
    }
    let to .= snap.pools[pi].timeouts;
    let raw: u64 = match kind {
        Connect => to.connect_ms,
        Read => to.read_ms,
        Write => to.write_ms,
        Idle => to.idle_ms,
    };
    return if raw > 0 { raw } else { dflt };
}

fn resolve_pool_timeout_ms<S>(
    snap: const state::RuntimeSnapshot&,
    slot: const S&,
    kind: dataplane::PoolTimeoutKind,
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

inline fn interest_to_epoll_flags(interest: core::PollInterest) -> u32 {
    return match interest {
        Read => net::EPOLL_READ,
        Write => net::EPOLL_WRITE,
        ReadWrite => net::EPOLL_READ | net::EPOLL_WRITE,
        None => 0,
    };
}

inline fn enqueue_ready_conn(w: dataplane::WorkerRuntime&, conn_idx: i32) {
    let ci = conn_idx as i64;
    guard ci >= 0 && ci < w.conns.len else { return; }
    let slot .= w.conns[ci];
    guard slot.in_use && !slot.in_ready_queue else { return; }
    slot.in_ready_queue = true;
    w.ready_conns.push(conn_idx);
}

inline fn note_worker_deadline(w: dataplane::WorkerRuntime&, dl_ns: u64) {
    guard dl_ns > 0 else { return; }
    if w.earliest_deadline_ns == 0 || dl_ns < w.earliest_deadline_ns {
        w.earliest_deadline_ns = dl_ns;
    }
}

fn alloc_h1_conn_buf(w: dataplane::WorkerRuntime&) -> i32, bool {
    if w.free_h1_bufs.len > 0 {
        let last_i = w.free_h1_bufs.len - 1;
        let idx = w.free_h1_bufs[last_i];
        w.free_h1_bufs.resize(last_i);
        let bi = idx as i64;
        guard bi >= 0 && bi < w.h1_bufs.len else { return -1, false; }
        let b .= w.h1_bufs[bi];
        b.client_rx.clear();
        b.client_tx.clear();
        b.upstream_rx.clear();
        b.upstream_tx.clear();
        dataplane::reset_proxy_request_head(b.req_head);
        return idx, true;
    }
    let idx = w.h1_bufs.len as i32;
    w.h1_bufs.push(dataplane::H1ConnBufs { .. });
    return idx, true;
}

fn free_h1_conn_buf(w: dataplane::WorkerRuntime&, idx: i32&) {
    let bi = idx as i64;
    guard bi >= 0 && bi < w.h1_bufs.len else {
        idx = -1;
        return;
    }
    let b .= w.h1_bufs[bi];
    b.client_rx.clear();
    b.client_tx.clear();
    b.upstream_rx.clear();
    b.upstream_tx.clear();
    dataplane::reset_proxy_request_head(b.req_head);
    w.free_h1_bufs.push(idx);
    idx = -1;
}

fn ensure_conn_h1_buf(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) -> bool {
    if slot.h1_buf_idx >= 0 && slot.h1_buf_idx < w.h1_bufs.len {
        return true;
    }
    let idx, ok = alloc_h1_conn_buf(w);
    guard ok else { return false; }
    slot.h1_buf_idx = idx;
    return true;
}

fn alloc_tls_side_buf(w: dataplane::WorkerRuntime&) -> i32, bool {
    if w.free_tls_bufs.len > 0 {
        let last_i = w.free_tls_bufs.len - 1;
        let idx = w.free_tls_bufs[last_i];
        w.free_tls_bufs.resize(last_i);
        let bi = idx as i64;
        guard bi >= 0 && bi < w.tls_bufs.len else { return -1, false; }
        w.tls_bufs[bi].rx.clear();
        w.tls_bufs[bi].tx.clear();
        return idx, true;
    }
    let idx = w.tls_bufs.len as i32;
    w.tls_bufs.push(dataplane::TlsSideBufs { .. });
    return idx, true;
}

fn free_tls_side_buf(w: dataplane::WorkerRuntime&, idx: i32&) {
    let bi = idx as i64;
    guard bi >= 0 && bi < w.tls_bufs.len else {
        idx = -1;
        return;
    }
    let tb .= w.tls_bufs[bi];
    core::secure_zeroize_slice(tb.rx[..]);
    core::secure_zeroize_slice(tb.tx[..]);
    tb.rx.clear();
    tb.tx.clear();
    w.free_tls_bufs.push(idx);
    idx = -1;
}

fn init_relay_buf_in_place(
    rel:       proxy::StreamRelayState&,
    req_mode:  proxy::StreamBodyMode,
    req_len:   i64,
    resp_mode: proxy::StreamBodyMode,
    resp_len:  i64,
) {
    let eff_req_rem = if req_mode == proxy::StreamBodyMode.FixedLength { max(req_len, 0) } else { 0 };
    let eff_resp_rem = if resp_mode == proxy::StreamBodyMode.FixedLength { max(resp_len, 0) } else { 0 };
    rel.req_mode = req_mode;
    rel.resp_mode = resp_mode;
    rel.req_remaining = eff_req_rem;
    rel.resp_remaining = eff_resp_rem;
    rel.req_chunk_fsm = http_internal::new_chunk_fsm_decoder();
    rel.resp_chunk_fsm = http_internal::new_chunk_fsm_decoder();
    rel.c2u.buf.clear();
    rel.c2u.read_pos = 0;
    rel.u2c.buf.clear();
    rel.u2c.read_pos = 0;
    rel.req_done = req_mode == proxy::StreamBodyMode.FixedLength && eff_req_rem == 0;
    rel.resp_done = resp_mode == proxy::StreamBodyMode.FixedLength && eff_resp_rem == 0;
}

fn alloc_relay_buf(w: dataplane::WorkerRuntime&) -> i32, bool {
    if w.free_relay_bufs.len > 0 {
        let last_i = w.free_relay_bufs.len - 1;
        let idx = w.free_relay_bufs[last_i];
        w.free_relay_bufs.resize(last_i);
        let bi = idx as i64;
        guard bi >= 0 && bi < w.relay_bufs.len else { return -1, false; }
        let r .= w.relay_bufs[bi];
        r.c2u.buf.clear();
        r.c2u.read_pos = 0;
        r.u2c.buf.clear();
        r.u2c.read_pos = 0;
        r.req_mode = proxy::StreamBodyMode.FixedLength;
        r.resp_mode = proxy::StreamBodyMode.UntilEof;
        r.req_remaining = 0;
        r.resp_remaining = 0;
        r.req_done = false;
        r.resp_done = false;
        return idx, true;
    }
    let idx = w.relay_bufs.len as i32;
    w.relay_bufs.push(proxy::StreamRelayState { .. });
    return idx, true;
}

fn free_relay_buf(w: dataplane::WorkerRuntime&, idx: i32&) {
    let bi = idx as i64;
    guard bi >= 0 && bi < w.relay_bufs.len else {
        idx = -1;
        return;
    }
    let r .= w.relay_bufs[bi];
    r.c2u.buf.clear();
    r.c2u.read_pos = 0;
    r.u2c.buf.clear();
    r.u2c.read_pos = 0;
    w.free_relay_bufs.push(idx);
    idx = -1;
}

fn alloc_stream_io_buf(w: dataplane::WorkerRuntime&) -> i32, bool {
    if w.free_io_16k_bufs.len > 0 {
        let last_i = w.free_io_16k_bufs.len - 1;
        let idx = w.free_io_16k_bufs[last_i];
        w.free_io_16k_bufs.resize(last_i);
        let bi = idx as i64;
        guard bi >= 0 && bi < w.io_16k_bufs.len else { return -1, false; }
        w.io_16k_bufs[bi].data.clear();
        return idx, true;
    }
    let idx = w.io_16k_bufs.len as i32;
    w.io_16k_bufs.push(dataplane::StreamIoBuf { .. });
    return idx, true;
}

fn free_stream_io_buf(w: dataplane::WorkerRuntime&, idx: i32&) {
    let bi = idx as i64;
    guard bi >= 0 && bi < w.io_16k_bufs.len else {
        idx = -1;
        return;
    }
    w.io_16k_bufs[bi].data.clear();
    w.free_io_16k_bufs.push(idx);
    idx = -1;
}

inline fn tls_side_rx_len(w: const dataplane::WorkerRuntime&, buf_idx: i32) -> i64 {
    let bi = buf_idx as i64;
    return if bi >= 0 && bi < w.tls_bufs.len { w.tls_bufs[bi].rx.len } else { 0 };
}

inline fn tls_side_tx_len(w: const dataplane::WorkerRuntime&, buf_idx: i32) -> i64 {
    let bi = buf_idx as i64;
    return if bi >= 0 && bi < w.tls_bufs.len { w.tls_bufs[bi].tx.len } else { 0 };
}

inline fn tls_side_rx_has_room(w: const dataplane::WorkerRuntime&, buf_idx: i32) -> bool {
    let bi = buf_idx as i64;
    return if bi >= 0 && bi < w.tls_bufs.len {
        w.tls_bufs[bi].rx.len < w.tls_bufs[bi].rx.cap
    } else {
        true
    };
}

inline fn stream_io_len(w: const dataplane::WorkerRuntime&, buf_idx: i32) -> i64 {
    let bi = buf_idx as i64;
    return if bi >= 0 && bi < w.io_16k_bufs.len { w.io_16k_bufs[bi].data.len } else { 0 };
}

inline fn stream_io_has_room(w: const dataplane::WorkerRuntime&, buf_idx: i32) -> bool {
    let bi = buf_idx as i64;
    return if bi >= 0 && bi < w.io_16k_bufs.len {
        w.io_16k_bufs[bi].data.len < w.io_16k_bufs[bi].data.cap
    } else {
        true
    };
}

fn alloc_pooled_upstream_slot(w: dataplane::WorkerRuntime&) -> i32, bool {
    if w.free_up_conns.len > 0 {
        let last_i = w.free_up_conns.len - 1;
        let idx = w.free_up_conns[last_i];
        w.free_up_conns.resize(last_i);
        let ui = idx as i64;
        guard ui >= 0 && ui < w.up_conns.len else { return -1, false; }
        w.up_conns[ui] = dataplane::PooledUpstreamSlot { in_use: true, .. };
        return idx, true;
    }
    let idx = w.up_conns.len as i32;
    w.up_conns.push(dataplane::PooledUpstreamSlot { in_use: true, .. });
    return idx, true;
}

fn close_pooled_upstream_slot(w: dataplane::WorkerRuntime&, up_idx: i32) {
    let ui = up_idx as i64;
    guard ui >= 0 && ui < w.up_conns.len else { return; }
    let up .= w.up_conns[ui];
    guard up.in_use else { return; }
    if up.fd >= 0 {
        if up.registered && w.epoll_fd >= 0 {
            let _ = net::epoll_del(w.epoll_fd, up.fd);
        }
        net::tcp_close(up.fd);
    }
    up = dataplane::PooledUpstreamSlot { .. };
    w.free_up_conns.push(up_idx);
}

fn drain_idle_upstreams(w: dataplane::WorkerRuntime&) {
    let n_up = w.up_conns.len;
    for i in n_up {
        guard i < w.up_conns.len else { break; }
        if w.up_conns[i].in_use {
            close_pooled_upstream_slot(w, i as i32);
        }
    }
    w.idle_upstreams.clear();
    w.free_up_conns.clear();
    w.up_conns.clear();
}

fn slot_deregister_client(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) {
    if slot.client_registered && slot.client_fd >= 0 {
        let _ = net::epoll_del(w.epoll_fd, slot.client_fd);
    }
    slot.client_registered = false;
    slot.client_interest = core::PollInterest.None;
}

fn slot_deregister_upstream<S>(w: dataplane::WorkerRuntime&, slot: S&) {
    if slot.upstream_registered && slot.upstream_fd >= 0 {
        let _ = net::epoll_del(w.epoll_fd, slot.upstream_fd);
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
    let pi = pool_idx as i64;
    guard pi >= 0 && pi < snap.pools.len else { return; };
    let cl .= snap.pools[pi].cluster;
    let ti = t_idx as i64;
    guard ti >= 0 && ti < cl.targets.len else { return; };
    cl.targets[ti].active_conns = max(0, new_val);
}

fn release_slot_target_active<S>(
    w:    dataplane::WorkerRuntime&,
    snap: state::RuntimeSnapshot&,
    slot: S&,
) {
    guard slot.counted_target_active else { return; };
    slot.counted_target_active = false;
    guard !slot.indices_orphaned else { return; };
    let p_idx = slot.pool_idx;
    let t_idx = slot.target_idx;
    let pi = p_idx as i64;
    let ti = t_idx as i64;
    guard pi >= 0 && pi < dataplane::TARGET_INDEX_CAP else { return; };
    guard ti >= 0 && ti < dataplane::TARGET_INDEX_CAP else { return; };
    let cur = w.target_active_conns[pi][ti];
    let nxt = max(0, core::sub_sat_i64(cur, 1)) as i32;
    w.target_active_conns[pi][ti] = nxt;
    sync_pool_target_active_count(snap, p_idx, t_idx, nxt);
}

fn park_existing_pooled_upstream(
    w:      dataplane::WorkerRuntime&,
    up_idx: i32,
    now_ns: u64,
) -> bool {
    let ui = up_idx as i64;
    guard ui >= 0 && ui < w.up_conns.len && w.up_conns[ui].in_use else { return false; }
    let fd = w.up_conns[ui].fd;
    guard fd >= 0 && !w.up_conns[ui].dead else {
        close_pooled_upstream_slot(w, up_idx);
        return false;
    }
    let tag = ((up_idx as u64) << 3) | dataplane::POLL_TAG_POOLED_UPSTREAM;
    if !w.up_conns[ui].registered || w.up_conns[ui].interest != core::PollInterest.Read {
        if !sync_one_poll_fd(
            w.epoll_fd, fd, tag, core::PollInterest.Read,
            w.up_conns[ui].registered, w.up_conns[ui].interest,
        ) {
            close_pooled_upstream_slot(w, up_idx);
            return false;
        }
    }
    w.up_conns[ui].owner_kind = dataplane::UpstreamOwnerKind.Idle;
    w.up_conns[ui].owner_idx = -1;
    w.up_conns[ui].idle_since_ns = now_ns;
    if w.idle_upstreams.len >= dataplane::WORKER_IDLE_UPSTREAM_CAP {
        let evicted_idx = w.idle_upstreams[0];
        let last_i = w.idle_upstreams.len - 1;
        w.idle_upstreams[0] = w.idle_upstreams[last_i];
        w.idle_upstreams.resize(last_i);
        close_pooled_upstream_slot(w, evicted_idx);
    }
    w.idle_upstreams.push(up_idx);
    return true;
}

fn park_fresh_upstream_fd<S>(
    w:      dataplane::WorkerRuntime&,
    snap:   const state::RuntimeSnapshot&,
    slot:   S&,
    now_ns: u64,
) -> bool {
    let pi = slot.pool_idx as i64;
    let ti = slot.target_idx as i64;
    guard pi >= 0 && pi < snap.pools.len else { return false; }
    let cl .= snap.pools[pi].cluster;
    guard ti >= 0 && ti < cl.targets.len else { return false; }
    let tgt .= cl.targets[ti];
    if w.idle_upstreams.len >= dataplane::WORKER_IDLE_UPSTREAM_CAP {
        let evicted_idx = w.idle_upstreams[0];
        let last_i = w.idle_upstreams.len - 1;
        w.idle_upstreams[0] = w.idle_upstreams[last_i];
        w.idle_upstreams.resize(last_i);
        close_pooled_upstream_slot(w, evicted_idx);
    }
    let up_idx, ok_alloc = alloc_pooled_upstream_slot(w);
    let ui = up_idx as i64;
    guard ok_alloc && ui >= 0 && ui < w.up_conns.len else { return false; }
    let fd = slot.upstream_fd;
    let tag = ((up_idx as u64) << 3) | dataplane::POLL_TAG_POOLED_UPSTREAM;
    let ok_ep = if slot.upstream_registered {
        net::epoll_mod(w.epoll_fd, fd, net::EPOLL_READ, tag)
    } else {
        net::epoll_add(w.epoll_fd, fd, net::EPOLL_READ, tag)
    };
    guard ok_ep && w.up_conns[ui].host.try_set(tgt.host[..]) else {
        w.up_conns[ui].in_use = false;
        w.free_up_conns.push(up_idx);
        return false;
    }
    w.up_conns[ui].fd = fd;
    w.up_conns[ui].port = tgt.port;
    w.up_conns[ui].idle_since_ns = now_ns;
    w.up_conns[ui].owner_kind = dataplane::UpstreamOwnerKind.Idle;
    w.up_conns[ui].owner_idx = -1;
    w.up_conns[ui].registered = true;
    w.up_conns[ui].interest = core::PollInterest.Read;
    w.up_conns[ui].dead = false;
    w.idle_upstreams.push(up_idx);
    return true;
}

fn close_slot_upstream_core<S>(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   S&,
    mode:   dataplane::UpstreamEndMode,
    now_ns: u64,
) {
    let can_park = mode == dataplane::UpstreamEndMode.ReleaseToPool
        && !slot.indices_orphaned
        && !slot.upstream_use_tls
        && !slot.has_upstream_tls
        && slot.upstream_fd >= 0;
    if can_park {
        var parked = false;
        if slot.upstream_pool_conn_id >= 0 {
            let _ = park_existing_pooled_upstream(w, slot.upstream_pool_conn_id, now_ns);
            slot.upstream_pool_conn_id = -1;
            slot.upstream_fd = -1;
            slot.upstream_registered = false;
            slot.upstream_interest = core::PollInterest.None;
        } else {
            parked = park_fresh_upstream_fd(w, snap, slot, now_ns);
            if parked {
                slot.upstream_fd = -1;
                slot.upstream_registered = false;
                slot.upstream_interest = core::PollInterest.None;
            }
        }
    }
    if slot.upstream_pool_conn_id >= 0 {
        close_pooled_upstream_slot(w, slot.upstream_pool_conn_id);
        slot.upstream_pool_conn_id = -1;
        slot.upstream_fd = -1;
        slot.upstream_registered = false;
        slot.upstream_interest = core::PollInterest.None;
    } else {
        slot_deregister_upstream(w, slot);
        if slot.has_upstream_tls {
            let _ = tls::tls_endpoint_shutdown(slot.upstream_tls);
            tls::tls_endpoint_close(slot.upstream_tls);
            slot.has_upstream_tls = false;
            slot.upstream_tls = tls::TlsEndpoint { .. };
        }
        if slot.upstream_tls_buf_idx >= 0 {
            free_tls_side_buf(w, slot.upstream_tls_buf_idx);
        }
        if slot.upstream_fd >= 0 {
            net::tcp_close(slot.upstream_fd);
            slot.upstream_fd = -1;
        }
    }
    release_slot_target_active(w, snap, slot);
    slot.upstream_eof = false;
    slot.upstream_readable = false;
    slot.upstream_writable = false;
    slot.upstream_err = false;
    slot.upstream_hup = false;
    slot.upstream_tls_more_in = false;
    slot.upstream_tls_wire_pending = false;
}

fn close_slot_upstream(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   dataplane::ConnSlot&,
    mode:   dataplane::UpstreamEndMode,
    now_ns: u64,
) {
    close_slot_upstream_core(w, snap, slot, mode, now_ns);
    let bi = slot.h1_buf_idx as i64;
    if bi >= 0 && bi < w.h1_bufs.len {
        w.h1_bufs[bi].upstream_rx.clear();
        w.h1_bufs[bi].upstream_tx.clear();
    }
}

fn emit_slot_telemetry(
    w:            dataplane::WorkerRuntime&,
    pool_idx:     i32,
    target_idx:   i32,
    req_start_ns: u64,
    status_code:  i32,
    outcome:      dataplane::TelemetryOutcomeFlag,
    active_snap:  i32,
    now_ns:       u64,
) {
    guard pool_idx >= 0 else { return; };
    let is_status = status_code > 0 || outcome != dataplane::TelemetryOutcomeFlag.Normal;
    let req_delta: u64 = if is_status { 1 } else { 0 };
    let s2:        u64 = if status_code >= 200 && status_code < 300 { 1 } else { 0 };
    let s4:        u64 = if status_code >= 400 && status_code < 500 { 1 } else { 0 };
    let s5:        u64 = if status_code >= 500 { 1 } else { 0 };
    let rl:        u64 = if outcome == dataplane::TelemetryOutcomeFlag.RateLimited { 1 } else { 0 };
    let is_pf = outcome == dataplane::TelemetryOutcomeFlag.PassiveFailure;
    let raw_us = calc_elapsed_rtt_us_clamped(req_start_ns, now_ns);
    let rtt_u32 = min(raw_us, 0xFFFFFFFF) as u32;
    if is_pf || rl > 0 {
        w.telem_urgent = true;
    }
    if !is_pf && w.telem_queue.len > 0 {
        let last_i = w.telem_queue.len - 1;
        let prev .= w.telem_queue[last_i];
        if prev.pool_idx == pool_idx &&
            prev.target_idx == target_idx &&
            prev.config_version == w.last_snapshot_gen &&
            !prev.passive_failure {
            prev.requests_delta = core::add_sat_u64(prev.requests_delta, req_delta);
            prev.status_2xx_delta = core::add_sat_u64(prev.status_2xx_delta, s2);
            prev.status_4xx_delta = core::add_sat_u64(prev.status_4xx_delta, s4);
            prev.status_5xx_delta = core::add_sat_u64(prev.status_5xx_delta, s5);
            prev.rate_limited_delta = core::add_sat_u64(prev.rate_limited_delta, rl);
            prev.active_conns_snapshot = active_snap;
            if rtt_u32 > 0 { prev.last_rtt_us = rtt_u32; }
            return;
        }
    }
    let batch = state::TelemetryBatch {
        worker_id:             w.worker_id,
        config_version:        w.last_snapshot_gen,
        pool_idx:              pool_idx,
        target_idx:            target_idx,
        requests_delta:        req_delta,
        status_2xx_delta:      s2,
        status_4xx_delta:      s4,
        status_5xx_delta:      s5,
        rate_limited_delta:    rl,
        active_conns_snapshot: active_snap,
        last_rtt_us:           rtt_u32,
        passive_failure:       is_pf,
    };
    guard w.telem_queue.len < 4096 else { return; };
    w.telem_queue.push(batch);
}

fn set_bounded_log_str<B>(dst: B&, src: const u8[:]) {
    let take = min(src.len, dst.cap);
    guard take > 0 && take <= src.len else {
        dst.clear();
        return;
    }
    let _ = dst.try_set(src[..take]);
}

fn resolve_listener_name(
    snap:         const state::RuntimeSnapshot&,
    listener_idx: i32,
    cached:       const u8[:],
) -> const u8[:] {
    let li = listener_idx as i64;
    if li >= 0 && li < snap.listeners.len {
        let l .= snap.listeners[li];
        return l.name[..];
    }
    return cached;
}

fn resolve_snapshot_route_name(
    snap:      const state::RuntimeSnapshot&,
    route_idx: i32,
) -> const u8[:] {
    let ri = route_idx as i64;
    if ri >= 0 && ri < snap.routes.len {
        let r .= snap.routes[ri];
        return r.name[..];
    }
    return "";
}

fn resolve_snapshot_pool_name(
    snap:     const state::RuntimeSnapshot&,
    pool_idx: i32,
) -> const u8[:] {
    let pi = pool_idx as i64;
    if pi >= 0 && pi < snap.pools.len {
        let p .= snap.pools[pi];
        return p.name[..];
    }
    return "";
}

fn resolve_local_err_code(action: dataplane::CoreAction, status_code: i32) -> const u8[:] {
    if action == dataplane::CoreAction.ServeAcme ||
        action == dataplane::CoreAction.RedirectHttps ||
        status_code < 400 {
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
    w:            dataplane::WorkerRuntime&,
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
    guard w.access_log_queue.len < dataplane::MAX_WORKER_ACCESS_LOG_QUEUE else { return; }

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
    w:           dataplane::WorkerRuntime&,
    snap:        const state::RuntimeSnapshot&,
    slot:        dataplane::ConnSlot&,
    status_code: i32,
    err_code:    const u8[:],
    now_ns:      u64,
) {
    guard !slot.access_logged else { return; }
    slot.access_logged = true;
    guard state::should_emit_access_log(
        snap.runtime.log_level[..], status_code, err_code.len > 0,
    ) else { return; }
    let l_name = resolve_listener_name(snap, slot.listener_idx, slot.listener_name[..]);
    let proto = if slot.is_tcp_stream {
        state::AccessLogProto.Tcp
    } else {
        state::AccessLogProto.Http1
    };
    let bi = slot.h1_buf_idx as i64;
    var m_buf:   u8[..16]  = [];
    var uri_buf: u8[..256] = [];
    if bi >= 0 && bi < w.h1_bufs.len {
        let h1 .= w.h1_bufs[bi];
        set_bounded_log_str(m_buf, h1.req_head.method[..]);
        set_bounded_log_str(uri_buf, h1.req_head.uri[..]);
    }
    emit_access_log(
        w, snap, proto, l_name, slot.client_ip[..],
        m_buf[..], uri_buf[..], status_code,
        slot.route_name[..], slot.pool_name[..], slot.target_id[..],
        slot.bytes_sent, slot.req_start_ns, now_ns, err_code,
    );
}

fn emit_h1_abort_access_log(
    w:        dataplane::WorkerRuntime&,
    snap:     const state::RuntimeSnapshot&,
    slot:     dataplane::ConnSlot&,
    err_code: const u8[:],
    now_ns:   u64,
) {
    guard slot.req_start_ns > 0 && !slot.access_logged else { return; }
    let sc = if slot.resp_head_sent { slot.last_resp_status } else { 0 };
    emit_h1_slot_access_log(w, snap, slot, sc, err_code, now_ns);
}

fn release_idle_conn_h1_buf_if_empty(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) {
    let bi = slot.h1_buf_idx as i64;
    guard bi >= 0 && bi < w.h1_bufs.len else { return; }
    let b .= w.h1_bufs[bi];
    if b.client_rx.len == 0 && b.client_tx.len == 0 &&
        b.upstream_rx.len == 0 && b.upstream_tx.len == 0 {
        free_h1_conn_buf(w, slot.h1_buf_idx);
    }
}

fn reset_slot_request_state(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) {
    let bi = slot.h1_buf_idx as i64;
    if bi >= 0 && bi < w.h1_bufs.len {
        dataplane::reset_proxy_request_head(w.h1_bufs[bi].req_head);
    }
    if slot.relay_buf_idx >= 0 {
        free_relay_buf(w, slot.relay_buf_idx);
    }
    slot.req_mode = proxy::StreamBodyMode.FixedLength;
    slot.resp_mode = proxy::StreamBodyMode.UntilEof;
    slot.req_remaining = 0;
    slot.resp_remaining = 0;
    slot.req_done = false;
    slot.resp_done = false;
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
    slot.upstream_tls_wire_pending = false;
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

fn reset_conn_slot_all(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) {
    if slot.h1_buf_idx >= 0 { free_h1_conn_buf(w, slot.h1_buf_idx); }
    if slot.relay_buf_idx >= 0 { free_relay_buf(w, slot.relay_buf_idx); }
    if slot.client_tls_buf_idx >= 0 { free_tls_side_buf(w, slot.client_tls_buf_idx); }
    if slot.upstream_tls_buf_idx >= 0 { free_tls_side_buf(w, slot.upstream_tls_buf_idx); }
    slot = dataplane::ConnSlot { .. };
}

fn remap_slot_pool_target_indices<S>(
    w:             dataplane::WorkerRuntime&,
    snap:          const state::RuntimeSnapshot&,
    slot:          S&,
    is_tcp_stream: bool,
) {
    guard slot.pool_name.len > 0 else { return; }
    let p_idx = state::find_snapshot_pool_index(snap, slot.pool_name[..]);
    let t_idx = if p_idx >= 0 && p_idx < snap.pools.len {
        find_snapshot_pool_target_idx(snap.pools[p_idx], slot.target_id[..])
    } else {
        -1
    };
    let r_idx = if slot.route_name.len > 0 {
        find_snapshot_route_idx(snap, slot.route_name[..])
    } else {
        -1
    };
    if p_idx < 0 || t_idx < 0 {
        slot.pool_idx = -1;
        slot.target_idx = -1;
        slot.route_idx = -1;
        slot.indices_orphaned = true;
        slot.counted_target_active = false;
        slot.upstream_keep_alive = false;
        slot.allow_retry_connect = false;
        slot.tried_target_mask = 0;
        return;
    }
    slot.indices_orphaned = false;
    slot.pool_idx = p_idx;
    slot.target_idx = t_idx;
    slot.route_idx = r_idx;
    if !is_tcp_stream && r_idx < 0 {
        slot.allow_retry_connect = false;
    }
    slot.tried_target_mask = core::shl_sat_u64(1, t_idx as u32) as u16;
    if slot.counted_target_active && p_idx < dataplane::TARGET_INDEX_CAP &&
       t_idx < dataplane::TARGET_INDEX_CAP {
        w.target_active_conns[p_idx][t_idx] =
            core::add_sat_i64(w.target_active_conns[p_idx][t_idx], 1) as i32;
    }
}

fn record_stream_upstream_success(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    p_idx:    i32,
    t_idx:    i32,
    orphaned: bool,
    rstart:   u64,
    sc:       i32,
    now_ns:   u64,
) {
    let pi: i64 = p_idx;
    let ti: i64 = t_idx;
    guard !orphaned && pi >= 0 && pi < snap.pools.len else { return; }
    let cl .= snap.pools[pi].cluster;
    guard ti >= 0 && ti < cl.targets.len else { return; }
    proxy::record_upstream_success(cl, t_idx);
    let live_after = dataplane::worker_live_target_conns(w, p_idx, t_idx);
    emit_slot_telemetry(
        w, p_idx, t_idx, rstart, sc, dataplane::TelemetryOutcomeFlag.Normal, live_after, now_ns,
    );
}

fn alloc_conn_slot(w: dataplane::WorkerRuntime&) -> i32, bool {
    if w.free_slots.len > 0 {
        let last_i = w.free_slots.len - 1;
        let idx = w.free_slots[last_i];
        w.free_slots.resize(last_i);
        let ii = idx as i64;
        guard ii >= 0 && ii < w.conns.len else { return -1, false; }
        let slot .= w.conns[ii];
        reset_conn_slot_all(w, slot);
        slot.in_use = true;
        w.active_conn_count = core::add_sat_i64(w.active_conn_count, 1) as i32;
        return idx, true;
    }
    guard w.conns.len < dataplane::MAX_WORKER_CONN_SLOTS else {
        return -1, false;
    }
    let idx = w.conns.len as i32;
    w.conns.push(dataplane::ConnSlot { in_use: true, .. });
    w.active_conn_count = core::add_sat_i64(w.active_conn_count, 1) as i32;
    return idx, true;
}

fn release_aborted_accept_slot(w: dataplane::WorkerRuntime&, conn_idx: i32) {
    let ci = conn_idx as i64;
    guard ci >= 0 && ci < w.conns.len else { return; }
    let slot .= w.conns[ci];
    slot_deregister_client(w, slot);
    if slot.has_client_tls {
        tls::tls_endpoint_close(slot.client_tls);
        slot.has_client_tls = false;
    }
    slot.client_fd = -1;
    reset_conn_slot_all(w, slot);
    w.active_conn_count = max(0, core::sub_sat_i64(w.active_conn_count, 1)) as i32;
    w.free_slots.push(conn_idx);
}

fn close_conn_slot(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    conn_idx: i32,
    now_ns:   u64,
) {
    let ci = conn_idx as i64;
    guard ci >= 0 && ci < w.conns.len else { return; };
    let slot .= w.conns[ci];
    guard slot.in_use else { return; };

    let sync_ws = slot.counted_target_active &&
        (slot.is_ws_upgrade || slot.is_tcp_stream) &&
        slot.resp_head_sent &&
        !slot.indices_orphaned;
    if now_ns > 0 && slot.stage != dataplane::ConnStage.KeepAliveIdle {
        let close_err: const u8[:] = if slot.stage == dataplane::ConnStage.WsTunnel {
            ""
        } else {
            "conn_closed"
        };
        emit_h1_abort_access_log(w, snap, slot, close_err, now_ns);
    }
    let p_idx = slot.pool_idx;
    let t_idx = slot.target_idx;
    close_slot_upstream(w, snap, slot, dataplane::UpstreamEndMode.CloseSocket, now_ns);
    if sync_ws {
        let live_after = dataplane::worker_live_target_conns(w, p_idx, t_idx);
        emit_slot_telemetry(
            w, p_idx, t_idx, 0, 0, dataplane::TelemetryOutcomeFlag.Normal, live_after, now_ns,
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
    reset_conn_slot_all(w, slot);
    w.active_conn_count = max(0, core::sub_sat_i64(w.active_conn_count, 1)) as i32;
    w.free_slots.push(conn_idx);
}

inline fn resolve_via_name(snap: const state::RuntimeSnapshot&) -> const u8[:] {
    return if snap.runtime.via_pseudonym.len > 0 {
        snap.runtime.via_pseudonym[..]
    } else {
        "goose-edge"
    };
}

inline fn enter_closing_stage(slot: dataplane::ConnSlot&, now_ns: u64) {
    slot.stage = dataplane::ConnStage.Closing;
    slot.deadline_ns = calc_deadline_ns(now_ns, dataplane::CONN_DEFAULT_CLOSE_MS);
}

fn sync_one_poll_fd(
    epfd:       i64,
    fd:         i64,
    tag:        u64,
    want:       core::PollInterest,
    registered: bool&,
    current:    core::PollInterest&,
) -> bool {
    guard fd >= 0 else { return true; };
    if want == core::PollInterest.None {
        if registered {
            let _ = net::epoll_del(epfd, fd);
            registered = false;
            current = core::PollInterest.None;
        }
        return true;
    }
    let flags = interest_to_epoll_flags(want);
    if !registered {
        if net::epoll_add(epfd, fd, flags, tag) {
            registered = true;
            current = want;
            return true;
        }
        return false;
    }
    if current != want {
        if net::epoll_mod(epfd, fd, flags, tag) {
            current = want;
            return true;
        }
        return false;
    }
    return true;
}

fn sync_slot_upstream_poll<S>(
    w:            dataplane::WorkerRuntime&,
    slot:         S&,
    fallback_tag: u64,
    want:         core::PollInterest,
) -> bool {
    guard slot.upstream_fd >= 0 else { return true; }
    let up_id = slot.upstream_pool_conn_id;
    let ui = up_id as i64;
    if ui >= 0 && ui < w.up_conns.len && w.up_conns[ui].in_use {
        let tag = ((up_id as u64) << 3) | dataplane::POLL_TAG_POOLED_UPSTREAM;
        let ok = sync_one_poll_fd(
            w.epoll_fd, slot.upstream_fd, tag, want,
            slot.upstream_registered, slot.upstream_interest,
        );
        w.up_conns[ui].registered = slot.upstream_registered;
        w.up_conns[ui].interest = slot.upstream_interest;
        return ok;
    }
    return sync_one_poll_fd(
        w.epoll_fd, slot.upstream_fd, fallback_tag, want,
        slot.upstream_registered, slot.upstream_interest,
    );
}

fn try_acquire_pooled_upstream(
    w:          dataplane::WorkerRuntime&,
    target:     const proxy::UpstreamTarget&,
    owner_kind: dataplane::UpstreamOwnerKind,
    owner_idx:  i32,
    now_ns:     u64,
) -> i64, i32, bool {
    guard !target.use_tls else { return -1, -1, false; };
    var idx = w.idle_upstreams.len - 1;
    while idx >= 0 {
        let up_idx = w.idle_upstreams[idx];
        let ui = up_idx as i64;
        if ui < 0 || ui >= w.up_conns.len || !w.up_conns[ui].in_use {
            let last_i = w.idle_upstreams.len - 1;
            if idx != last_i { w.idle_upstreams[idx] = w.idle_upstreams[last_i]; }
            w.idle_upstreams.resize(last_i);
            idx -= 1;
            continue;
        }
        let idle_since = w.up_conns[ui].idle_since_ns;
        let expired = now_ns > idle_since &&
            (now_ns - idle_since) >= (dataplane::WORKER_UPSTREAM_IDLE_NS as u64);
        if w.up_conns[ui].dead || w.up_conns[ui].fd <= 0 || expired {
            let last_i = w.idle_upstreams.len - 1;
            if idx != last_i { w.idle_upstreams[idx] = w.idle_upstreams[last_i]; }
            w.idle_upstreams.resize(last_i);
            close_pooled_upstream_slot(w, up_idx);
            idx -= 1;
            continue;
        }
        let matched = w.up_conns[ui].port == target.port &&
            w.up_conns[ui].host[..] == target.host[..];
        guard matched else {
            idx -= 1;
            continue;
        }
        let last_i = w.idle_upstreams.len - 1;
        if idx != last_i { w.idle_upstreams[idx] = w.idle_upstreams[last_i]; }
        w.idle_upstreams.resize(last_i);
        let fd = w.up_conns[ui].fd;
        let age_ns = if now_ns >= idle_since { now_ns - idle_since } else { 0 };
        if age_ns >= dataplane::WORKER_IDLE_UPSTREAM_PEEK_NS {
            var peek_b: u8[1] = [0];
            if net::tcp_recv_peek(fd, peek_b[..]) != -2 {
                close_pooled_upstream_slot(w, up_idx);
                idx -= 1;
                continue;
            }
        }
        w.up_conns[ui].owner_kind = owner_kind;
        w.up_conns[ui].owner_idx = owner_idx;
        return fd, up_idx, true;
    }
    return -1, -1, false;
}
