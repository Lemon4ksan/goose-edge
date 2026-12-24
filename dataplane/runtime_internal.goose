// SPDX-License-Identifier: Apache-2.0

// Internal shared dataplane runtime helpers: snapshot lookups, timers, telemetry, access logs, and slots.
namespace dataplane_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.5.0";
import state.state;
import .types;
import .runtime_types;

namespace core = wing_core;
namespace http_internal = wing_http_internal;
namespace http2 = wing_http2;
namespace http3 = wing_http3;
namespace net = wing_net;
namespace proxy = wing_proxy;
namespace quic = wing_quic;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

extern fn cgroup_memory_max() -> i64 = "edge_cgroup_memory_max";
extern fn cgroup_memory_current() -> i64 = "edge_cgroup_memory_current";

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

fn alloc_head_4k_buf(w: dataplane::WorkerRuntime&) -> i32, bool {
    if w.free_head_4k_bufs.len > 0 {
        let last_i = w.free_head_4k_bufs.len - 1;
        let idx = w.free_head_4k_bufs[last_i];
        w.free_head_4k_bufs.resize(last_i);
        let bi = idx as i64;
        guard bi >= 0 && bi < w.head_4k_bufs.len else { return -1, false; }
        w.head_4k_bufs[bi].data.clear();
        return idx, true;
    }
    let idx = w.head_4k_bufs.len as i32;
    w.head_4k_bufs.push(dataplane::Head4kBuf { .. });
    return idx, true;
}

fn free_head_4k_buf(w: dataplane::WorkerRuntime&, idx: i32&) {
    let bi = idx as i64;
    guard bi >= 0 && bi < w.head_4k_bufs.len else {
        idx = -1;
        return;
    }
    w.head_4k_bufs[bi].data.clear();
    w.free_head_4k_bufs.push(idx);
    idx = -1;
}

fn ensure_conn_head_4k_buf(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) -> bool {
    if slot.head_4k_buf_idx >= 0 && slot.head_4k_buf_idx < w.head_4k_bufs.len {
        return true;
    }
    let idx, ok = alloc_head_4k_buf(w);
    guard ok else { return false; }
    slot.head_4k_buf_idx = idx;
    return true;
}

fn alloc_head_64k_buf(w: dataplane::WorkerRuntime&) -> i32, bool {
    if w.free_head_64k_bufs.len > 0 {
        let last_i = w.free_head_64k_bufs.len - 1;
        let idx = w.free_head_64k_bufs[last_i];
        w.free_head_64k_bufs.resize(last_i);
        let bi = idx as i64;
        guard bi >= 0 && bi < w.head_64k_bufs.len else { return -1, false; }
        w.head_64k_bufs[bi].data.clear();
        return idx, true;
    }
    let idx = w.head_64k_bufs.len as i32;
    w.head_64k_bufs.push(dataplane::Head64kBuf { .. });
    return idx, true;
}

fn free_head_64k_buf(w: dataplane::WorkerRuntime&, idx: i32&) {
    let bi = idx as i64;
    guard bi >= 0 && bi < w.head_64k_bufs.len else {
        idx = -1;
        return;
    }
    w.head_64k_bufs[bi].data.clear();
    w.free_head_64k_bufs.push(idx);
    idx = -1;
}

fn promote_conn_head_4k_to_64k(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) -> bool {
    guard slot.head_64k_buf_idx < 0 else { return true; }
    let b64_idx, ok = alloc_head_64k_buf(w);
    let b64 = b64_idx as i64;
    guard ok && b64 >= 0 && b64 < w.head_64k_bufs.len else { return false; }
    let b4 = slot.head_4k_buf_idx as i64;
    if b4 >= 0 && b4 < w.head_4k_bufs.len {
        var tmp_4k: u8[..4096] = [];
        guard tmp_4k.try_set(w.head_4k_bufs[b4].data[..]) &&
            b64 >= 0 && b64 < w.head_64k_bufs.len &&
            w.head_64k_bufs[b64].data.try_set(tmp_4k[..]) else {
            var tmp = b64_idx;
            free_head_64k_buf(w, tmp);
            return false;
        }
        free_head_4k_buf(w, slot.head_4k_buf_idx);
    }
    slot.head_64k_buf_idx = b64_idx;
    return true;
}

fn ensure_conn_head_64k_buf(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) -> bool {
    guard slot.head_64k_buf_idx < 0 else { return true; }
    let idx, ok = alloc_head_64k_buf(w);
    guard ok && idx >= 0 && idx < w.head_64k_bufs.len else { return false; }
    slot.head_64k_buf_idx = idx;
    return true;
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

fn alloc_tunnel_buf(w: dataplane::WorkerRuntime&) -> i32, bool {
    if w.free_tunnel_bufs.len > 0 {
        let last_i = w.free_tunnel_bufs.len - 1;
        let idx = w.free_tunnel_bufs[last_i];
        w.free_tunnel_bufs.resize(last_i);
        let bi = idx as i64;
        guard bi >= 0 && bi < w.tunnel_bufs.len else { return -1, false; }
        let b .= w.tunnel_bufs[bi];
        b.client_rx.clear();
        b.client_tx.clear();
        b.upstream_rx.clear();
        b.upstream_tx.clear();
        dataplane::reset_proxy_request_head(b.req_head);
        return idx, true;
    }
    let idx = w.tunnel_bufs.len as i32;
    w.tunnel_bufs.push(dataplane::TunnelConnBufs { .. });
    return idx, true;
}

fn free_tunnel_buf(w: dataplane::WorkerRuntime&, idx: i32&) {
    let bi = idx as i64;
    guard bi >= 0 && bi < w.tunnel_bufs.len else {
        idx = -1;
        return;
    }
    let b .= w.tunnel_bufs[bi];
    b.client_rx.clear();
    b.client_tx.clear();
    b.upstream_rx.clear();
    b.upstream_tx.clear();
    dataplane::reset_proxy_request_head(b.req_head);
    w.free_tunnel_bufs.push(idx);
    idx = -1;
}

fn ensure_conn_tunnel_buf(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) -> bool {
    if slot.tunnel_buf_idx >= 0 && slot.tunnel_buf_idx < w.tunnel_bufs.len {
        return true;
    }
    let idx, ok = alloc_tunnel_buf(w);
    guard ok else { return false; }
    slot.tunnel_buf_idx = idx;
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

fn alloc_client_cert_buf(w: dataplane::WorkerRuntime&) -> i32, bool {
    if w.free_client_cert_bufs.len > 0 {
        let last_i = w.free_client_cert_bufs.len - 1;
        let idx = w.free_client_cert_bufs[last_i];
        w.free_client_cert_bufs.resize(last_i);
        let bi = idx as i64;
        guard bi >= 0 && bi < w.client_cert_bufs.len else { return -1, false; }
        w.client_cert_bufs[bi].der.clear();
        return idx, true;
    }
    let idx = w.client_cert_bufs.len as i32;
    w.client_cert_bufs.push(dataplane::ClientCertDerBuf { .. });
    return idx, true;
}

fn free_client_cert_buf(w: dataplane::WorkerRuntime&, idx: i32&) {
    let bi = idx as i64;
    guard bi >= 0 && bi < w.client_cert_bufs.len else {
        idx = -1;
        return;
    }
    let cb .= w.client_cert_bufs[bi];
    core::secure_zeroize_slice(cb.der[..]);
    cb.der.clear();
    w.free_client_cert_bufs.push(idx);
    idx = -1;
}

fn slot_client_cert_der_slice(
    w:    const dataplane::WorkerRuntime&,
    slot: const dataplane::ConnSlot&,
) -> const u8[:] {
    let bi = slot.client_cert_buf_idx as i64;
    guard bi >= 0 && bi < w.client_cert_bufs.len else { return ""; }
    let cb = &w.client_cert_bufs[bi];
    let n = cb.der.len;
    guard n > 0 && n <= 4096 && n <= cb.der.cap else { return ""; }
    return cb.der[..n];
}

fn store_slot_client_cert_der(
    w:    dataplane::WorkerRuntime&,
    slot: dataplane::ConnSlot&,
    der:  const u8[:],
) -> bool {
    guard der.len > 0 && der.len <= 4096 else { return false; }
    if slot.client_cert_buf_idx < 0 || slot.client_cert_buf_idx >= w.client_cert_bufs.len {
        let idx, ok = alloc_client_cert_buf(w);
        guard ok else { return false; }
        slot.client_cert_buf_idx = idx;
    }
    let bi = slot.client_cert_buf_idx as i64;
    guard bi >= 0 && bi < w.client_cert_bufs.len else { return false; }
    return w.client_cert_bufs[bi].der.try_set(der);
}

fn ensure_conn_client_tls_buf(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) -> bool {
    if slot.client_tls_buf_idx >= 0 && slot.client_tls_buf_idx < w.tls_bufs.len {
        return true;
    }
    let idx, ok = alloc_tls_side_buf(w);
    guard ok else { return false; }
    slot.client_tls_buf_idx = idx;
    return true;
}

fn ensure_slot_upstream_tls_buf<S>(w: dataplane::WorkerRuntime&, slot: S&) -> bool {
    if slot.upstream_tls_buf_idx >= 0 && slot.upstream_tls_buf_idx < w.tls_bufs.len {
        return true;
    }
    let idx, ok = alloc_tls_side_buf(w);
    guard ok else { return false; }
    slot.upstream_tls_buf_idx = idx;
    return true;
}

fn release_idle_client_tls_buf_if_empty(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) {
    guard slot.has_client_tls && !slot.client_tls_wire_pending else { return; }
    let ti = slot.client_tls_buf_idx as i64;
    guard ti >= 0 && ti < w.tls_bufs.len else { return; }
    let tb .= w.tls_bufs[ti];
    if tb.rx.len == 0 && tb.tx.len == 0 {
        free_tls_side_buf(w, slot.client_tls_buf_idx);
    }
}

inline fn drain_head_64k_spill_into_buf<B>(
    w:    dataplane::WorkerRuntime&,
    slot: dataplane::ConnSlot&,
    dst:  B&,
) {
    let b64 = slot.head_64k_buf_idx as i64;
    guard b64 >= 0 && b64 < w.head_64k_bufs.len else { return; }
    let src .= w.head_64k_bufs[b64].data;
    if src.len == 0 {
        free_head_64k_buf(w, slot.head_64k_buf_idx);
        return;
    }
    let space = dst.cap - dst.len;
    guard space > 0 else { return; }
    let take = min(src.len, space);
    guard take > 0 && take <= src.len && dst.try_append(src[..take]) else { return; }
    src.compact_wire_buffer(take);
    if src.len == 0 {
        free_head_64k_buf(w, slot.head_64k_buf_idx);
    }
}

fn slot_head_64k_spill_len(
    w:    const dataplane::WorkerRuntime&,
    slot: const dataplane::ConnSlot&,
) -> i64 {
    let b64 = slot.head_64k_buf_idx as i64;
    if b64 >= 0 && b64 < w.head_64k_bufs.len {
        return w.head_64k_bufs[b64].data.len;
    }
    return 0;
}

fn slot_client_rx_len(
    w:    const dataplane::WorkerRuntime&,
    slot: const dataplane::ConnSlot&,
) -> i64 {
    let spill = slot_head_64k_spill_len(w, slot);
    let ti = slot.tunnel_buf_idx as i64;
    if ti >= 0 && ti < w.tunnel_bufs.len {
        return core::add_sat_i64(w.tunnel_bufs[ti].client_rx.len, spill);
    }
    let bi = slot.h1_buf_idx as i64;
    if bi >= 0 && bi < w.h1_bufs.len {
        return core::add_sat_i64(w.h1_bufs[bi].client_rx.len, spill);
    }
    if spill > 0 {
        return spill;
    }
    let b4 = slot.head_4k_buf_idx as i64;
    if b4 >= 0 && b4 < w.head_4k_bufs.len {
        return w.head_4k_bufs[b4].data.len;
    }
    return 0;
}

inline fn slot_upstream_rx_has_room(
    w:    const dataplane::WorkerRuntime&,
    slot: const dataplane::ConnSlot&,
) -> bool {
    let ti = slot.tunnel_buf_idx as i64;
    if ti >= 0 && ti < w.tunnel_bufs.len {
        return w.tunnel_bufs[ti].upstream_rx.len < w.tunnel_bufs[ti].upstream_rx.cap;
    }
    let bi = slot.h1_buf_idx as i64;
    if bi >= 0 && bi < w.h1_bufs.len {
        return w.h1_bufs[bi].upstream_rx.len < w.h1_bufs[bi].upstream_rx.cap;
    }
    return true;
}

inline fn slot_client_tx_has_room(
    w:    const dataplane::WorkerRuntime&,
    slot: const dataplane::ConnSlot&,
) -> bool {
    let ti = slot.tunnel_buf_idx as i64;
    if ti >= 0 && ti < w.tunnel_bufs.len {
        return w.tunnel_bufs[ti].client_tx.len < w.tunnel_bufs[ti].client_tx.cap;
    }
    let bi = slot.h1_buf_idx as i64;
    if bi >= 0 && bi < w.h1_bufs.len {
        return w.h1_bufs[bi].client_tx.len < w.h1_bufs[bi].client_tx.cap;
    }
    return true;
}

inline fn slot_upstream_tx_has_room(
    w:    const dataplane::WorkerRuntime&,
    slot: const dataplane::ConnSlot&,
) -> bool {
    let ti = slot.tunnel_buf_idx as i64;
    if ti >= 0 && ti < w.tunnel_bufs.len {
        return w.tunnel_bufs[ti].upstream_tx.len < w.tunnel_bufs[ti].upstream_tx.cap;
    }
    let bi = slot.h1_buf_idx as i64;
    if bi >= 0 && bi < w.h1_bufs.len {
        return w.h1_bufs[bi].upstream_tx.len < w.h1_bufs[bi].upstream_tx.cap;
    }
    return true;
}

fn slot_client_tx_len(w: const dataplane::WorkerRuntime&, slot: const dataplane::ConnSlot&) -> i64 {
    let ti = slot.tunnel_buf_idx as i64;
    if ti >= 0 && ti < w.tunnel_bufs.len { return w.tunnel_bufs[ti].client_tx.len; }
    let bi = slot.h1_buf_idx as i64;
    if bi >= 0 && bi < w.h1_bufs.len { return w.h1_bufs[bi].client_tx.len; }
    return 0;
}

fn slot_upstream_tx_len(w: const dataplane::WorkerRuntime&, slot: const dataplane::ConnSlot&) -> i64 {
    let ti = slot.tunnel_buf_idx as i64;
    if ti >= 0 && ti < w.tunnel_bufs.len { return w.tunnel_bufs[ti].upstream_tx.len; }
    let bi = slot.h1_buf_idx as i64;
    if bi >= 0 && bi < w.h1_bufs.len { return w.h1_bufs[bi].upstream_tx.len; }
    return 0;
}

fn slot_upstream_rx_len(w: const dataplane::WorkerRuntime&, slot: const dataplane::ConnSlot&) -> i64 {
    let ti = slot.tunnel_buf_idx as i64;
    if ti >= 0 && ti < w.tunnel_bufs.len { return w.tunnel_bufs[ti].upstream_rx.len; }
    let bi = slot.h1_buf_idx as i64;
    if bi >= 0 && bi < w.h1_bufs.len { return w.h1_bufs[bi].upstream_rx.len; }
    return 0;
}

inline fn slot_client_rx_has_room(
    w:    const dataplane::WorkerRuntime&,
    slot: const dataplane::ConnSlot&,
) -> bool {
    let ti = slot.tunnel_buf_idx as i64;
    if ti >= 0 && ti < w.tunnel_bufs.len {
        let b64 = slot.head_64k_buf_idx as i64;
        if b64 >= 0 && b64 < w.head_64k_bufs.len && w.head_64k_bufs[b64].data.len > 0 {
            return false;
        }
        return w.tunnel_bufs[ti].client_rx.len < w.tunnel_bufs[ti].client_rx.cap;
    }
    let bi = slot.h1_buf_idx as i64;
    if bi >= 0 && bi < w.h1_bufs.len {
        let b64 = slot.head_64k_buf_idx as i64;
        if b64 >= 0 && b64 < w.head_64k_bufs.len && w.head_64k_bufs[b64].data.len > 0 {
            return false;
        }
        return w.h1_bufs[bi].client_rx.len < w.h1_bufs[bi].client_rx.cap;
    }
    let b64 = slot.head_64k_buf_idx as i64;
    if b64 >= 0 && b64 < w.head_64k_bufs.len {
        return w.head_64k_bufs[b64].data.len < w.head_64k_bufs[b64].data.cap;
    }
    let b4 = slot.head_4k_buf_idx as i64;
    if b4 >= 0 && b4 < w.head_4k_bufs.len {
        return w.head_4k_bufs[b4].data.len < w.head_4k_bufs[b4].data.cap;
    }
    return true;
}

inline fn slot_client_rx_full(
    w:    const dataplane::WorkerRuntime&,
    slot: const dataplane::ConnSlot&,
) -> bool {
    return !slot_client_rx_has_room(w, slot);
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

fn ensure_and_get_upstream_tls_idx<S>(w: dataplane::WorkerRuntime&, slot: S&) -> i64 {
    guard ensure_slot_upstream_tls_buf(w, slot) else { return -1; }
    let ti = slot.upstream_tls_buf_idx as i64;
    return if ti >= 0 && ti < w.tls_bufs.len { ti } else { -1 };
}

fn close_pooled_upstream_tls(up: dataplane::PooledUpstreamSlot&) {
    guard up.has_tls else { return; }
    let _ = tls::tls_endpoint_shutdown(up.tls_ep);
    tls::tls_endpoint_close(up.tls_ep);
    up.has_tls = false;
    up.tls_ep = tls::TlsEndpoint { .. };
}

fn close_pooled_upstream_slot(w: dataplane::WorkerRuntime&, up_idx: i32) {
    let ui = up_idx as i64;
    guard ui >= 0 && ui < w.up_conns.len else { return; }
    let up .= w.up_conns[ui];
    guard up.in_use else { return; }
    close_pooled_upstream_tls(up);
    if up.fd >= 0 {
        if up.registered && w.epoll_fd >= 0 {
            let _ = net::epoll_del(w.epoll_fd, up.fd);
        }
        net::tcp_close(up.fd);
    }
    up = dataplane::PooledUpstreamSlot { .. };
    w.free_up_conns.push(up_idx);
}

// Consumes post-handshake TLS control records (e.g. TLS 1.3 NewSessionTicket) on an idle pooled
// upstream socket. Returns true only if the connection stays clean and idle (no EOF/error/app data).
fn probe_idle_tls_upstream(up: dataplane::PooledUpstreamSlot&, scratch: u8[:]) -> bool {
    guard up.has_tls && up.fd >= 0 else { return false; }
    let max_read = min(4096, scratch.len);
    guard max_read > 0 else { return false; }
    for _ in 4 {
        let n = net::tcp_recv_nonblocking_slice(up.fd, scratch[..max_read]);
        if n == -2 {
            return true;
        }
        guard n > 0 && n <= scratch.len else { return false; }
        let fed, fst = tls::tls_endpoint_feed_wire(up.tls_ep, scratch[..n]);
        guard fed == n && (fst == tls::TlsBackendStatus.Ok || fst == tls::TlsBackendStatus.WantRead) else {
            return false;
        }
        var probe: u8[1] = [0];
        let rn, rst = tls::tls_endpoint_read_app(up.tls_ep, probe[..]);
        if rn > 0 || rst != tls::TlsBackendStatus.WantRead {
            return false;
        }
    }
    return true;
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

fn evict_oldest_idle_upstream_if_full(w: dataplane::WorkerRuntime&) {
    guard w.idle_upstreams.len >= dataplane::WORKER_IDLE_UPSTREAM_CAP else { return; }
    let evicted_idx = w.idle_upstreams[0];
    let last_i = w.idle_upstreams.len - 1;
    w.idle_upstreams[0] = w.idle_upstreams[last_i];
    w.idle_upstreams.resize(last_i);
    close_pooled_upstream_slot(w, evicted_idx);
}

fn transfer_slot_tls_to_pooled_up<S>(
    w:    dataplane::WorkerRuntime&,
    slot: S&,
    up:   dataplane::PooledUpstreamSlot&,
) {
    if slot.has_upstream_tls {
        up.tls_ep = slot.upstream_tls;
        up.has_tls = true;
        slot.has_upstream_tls = false;
        slot.upstream_tls = tls::TlsEndpoint { .. };
    }
    if slot.upstream_tls_buf_idx >= 0 {
        free_tls_side_buf(w, slot.upstream_tls_buf_idx);
    }
}

fn set_pooled_upstream_target_key(
    up:  dataplane::PooledUpstreamSlot&,
    tgt: const proxy::UpstreamTarget&,
) -> bool {
    guard up.host.try_set(tgt.host[..]) else { return false; }
    if tgt.use_tls {
        let sni: const u8[:] = if tgt.sni_host.len > 0 { tgt.sni_host[..] } else { tgt.host[..] };
        guard up.sni_host.try_set(sni) else { return false; }
    }
    up.port = tgt.port;
    up.use_tls = tgt.use_tls;
    return true;
}

fn park_existing_pooled_upstream<S>(
    w:      dataplane::WorkerRuntime&,
    up_idx: i32,
    slot:   S&,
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
    guard ui < w.up_conns.len else { return false; }
    w.up_conns[ui].owner_kind = dataplane::UpstreamOwnerKind.Idle;
    w.up_conns[ui].owner_idx = -1;
    w.up_conns[ui].idle_since_ns = now_ns;
    transfer_slot_tls_to_pooled_up(w, slot, w.up_conns[ui]);
    evict_oldest_idle_upstream_if_full(w);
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
    evict_oldest_idle_upstream_if_full(w);
    let up_idx, ok_alloc = alloc_pooled_upstream_slot(w);
    let ui = up_idx as i64;
    guard ok_alloc && ui >= 0 && ui < w.up_conns.len else { return false; }
    guard pi >= 0 && pi < snap.pools.len else {
        w.up_conns[ui].in_use = false;
        w.free_up_conns.push(up_idx);
        return false;
    }
    let cl .= snap.pools[pi].cluster;
    guard ti >= 0 && ti < cl.targets.len else {
        w.up_conns[ui].in_use = false;
        w.free_up_conns.push(up_idx);
        return false;
    }
    let tgt .= cl.targets[ti];
    let fd = slot.upstream_fd;
    let tag = ((up_idx as u64) << 3) | dataplane::POLL_TAG_POOLED_UPSTREAM;
    let ok_ep = if slot.upstream_registered {
        net::epoll_mod(w.epoll_fd, fd, net::EPOLL_READ, tag)
    } else {
        net::epoll_add(w.epoll_fd, fd, net::EPOLL_READ, tag)
    };
    guard ok_ep && ui < w.up_conns.len && set_pooled_upstream_target_key(w.up_conns[ui], tgt) else {
        if ui < w.up_conns.len {
            w.up_conns[ui].in_use = false;
            w.free_up_conns.push(up_idx);
        }
        return false;
    }
    guard ui < w.up_conns.len else { return false; }
    w.up_conns[ui].fd = fd;
    w.up_conns[ui].idle_since_ns = now_ns;
    w.up_conns[ui].owner_kind = dataplane::UpstreamOwnerKind.Idle;
    w.up_conns[ui].owner_idx = -1;
    w.up_conns[ui].registered = true;
    w.up_conns[ui].interest = core::PollInterest.Read;
    w.up_conns[ui].dead = false;
    transfer_slot_tls_to_pooled_up(w, slot, w.up_conns[ui]);
    w.idle_upstreams.push(up_idx);
    return true;
}

fn slot_upstream_tls_clean_for_pool<S>(w: const dataplane::WorkerRuntime&, slot: const S&) -> bool {
    if !slot.upstream_use_tls && !slot.has_upstream_tls {
        return true;
    }
    return slot.upstream_use_tls
        && slot.has_upstream_tls
        && tls::tls_endpoint_is_established(slot.upstream_tls)
        && !slot.upstream_tls_more_in
        && !slot.upstream_tls_wire_pending
        && tls_side_rx_len(w, slot.upstream_tls_buf_idx) == 0
        && tls_side_tx_len(w, slot.upstream_tls_buf_idx) == 0;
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
        && slot.upstream_fd >= 0
        && slot_upstream_tls_clean_for_pool(w, slot);
    if can_park {
        if slot.upstream_pool_conn_id >= 0 {
            let _ = park_existing_pooled_upstream(w, slot.upstream_pool_conn_id, slot, now_ns);
            slot.upstream_pool_conn_id = -1;
            slot.upstream_fd = -1;
            slot.upstream_registered = false;
            slot.upstream_interest = core::PollInterest.None;
        } else if park_fresh_upstream_fd(w, snap, slot, now_ns) {
            slot.upstream_fd = -1;
            slot.upstream_registered = false;
            slot.upstream_interest = core::PollInterest.None;
        }
    }
    if slot.has_upstream_tls {
        let _ = tls::tls_endpoint_shutdown(slot.upstream_tls);
        tls::tls_endpoint_close(slot.upstream_tls);
        slot.has_upstream_tls = false;
        slot.upstream_tls = tls::TlsEndpoint { .. };
    }
    if slot.upstream_tls_buf_idx >= 0 {
        free_tls_side_buf(w, slot.upstream_tls_buf_idx);
    }
    if slot.upstream_pool_conn_id >= 0 {
        close_pooled_upstream_slot(w, slot.upstream_pool_conn_id);
        slot.upstream_pool_conn_id = -1;
        slot.upstream_fd = -1;
        slot.upstream_registered = false;
        slot.upstream_interest = core::PollInterest.None;
    } else {
        slot_deregister_upstream(w, slot);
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
    let tbi = slot.tunnel_buf_idx as i64;
    if tbi >= 0 && tbi < w.tunnel_bufs.len {
        w.tunnel_bufs[tbi].upstream_rx.clear();
        w.tunnel_bufs[tbi].upstream_tx.clear();
        return;
    }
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
    let tbi = slot.tunnel_buf_idx as i64;
    var m_buf:   u8[..16]  = [];
    var uri_buf: u8[..256] = [];
    if tbi >= 0 && tbi < w.tunnel_bufs.len {
        let tb .= w.tunnel_bufs[tbi];
        set_bounded_log_str(m_buf, tb.req_head.method[..]);
        set_bounded_log_str(uri_buf, tb.req_head.uri[..]);
    } else if bi >= 0 && bi < w.h1_bufs.len {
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

fn ip_table_insert_raw(
    tbl:     dataplane::IpConnCountEntry[>..]&,
    ip:      const u8[:],
    ip_hash: u64,
    count:   i32,
) {
    let cap = tbl.len;
    guard cap > 0 else { return; }
    let mask = (cap - 1) as u64;
    var pos = (ip_hash & mask) as i64;
    for _ in cap {
        guard pos >= 0 && pos < tbl.len else { return; }
        if tbl[pos].state != 1 {
            tbl[pos].ip_hash = ip_hash;
            let _ = tbl[pos].ip.try_set(ip);
            tbl[pos].count = count;
            tbl[pos].state = 1;
            return;
        }
        pos = (((pos + 1) as u64) & mask) as i64;
    }
}

fn ip_table_rehash(w: dataplane::WorkerRuntime&, new_cap: i64) {
    guard new_cap >= 256 else { return; }
    var next_tbl: dataplane::IpConnCountEntry[>..] = [];
    for _ in new_cap {
        next_tbl.push(dataplane::IpConnCountEntry { .. });
    }
    var used: i64 = 0;
    for &ent in w.ip_counts {
        if ent.state == 1 && ent.count > 0 {
            ip_table_insert_raw(next_tbl, ent.ip[..], ent.ip_hash, ent.count);
            used += 1;
        }
    }
    w.ip_counts.clear();
    for &ent in next_tbl {
        w.ip_counts.push(ent);
    }
    w.ip_counts_used = used;
    w.ip_counts_tombstones = 0;
}

fn ip_table_get_count(w: const dataplane::WorkerRuntime&, ip: const u8[:], ip_hash: u64) -> i32 {
    let cap = w.ip_counts.len;
    guard cap > 0 && ip.len > 0 else { return 0; }
    let mask = (cap - 1) as u64;
    var pos = (ip_hash & mask) as i64;
    for _ in cap {
        guard pos >= 0 && pos < w.ip_counts.len else { return 0; }
        let ent .= w.ip_counts[pos];
        if ent.state == 0 { return 0; }
        if ent.state == 1 && ent.ip_hash == ip_hash && ent.ip[..] == ip {
            return ent.count;
        }
        pos = (((pos + 1) as u64) & mask) as i64;
    }
    return 0;
}

fn ip_table_inc(w: dataplane::WorkerRuntime&, ip: const u8[:], ip_hash: u64) -> i32 {
    guard ip.len > 0 else { return 0; }
    if w.ip_counts.len == 0 {
        ip_table_rehash(w, 256);
    } else if (w.ip_counts_used + w.ip_counts_tombstones + 1) * 10 >= w.ip_counts.len * 6 {
        let next_cap = if w.ip_counts_used * 10 >= w.ip_counts.len * 5 {
            w.ip_counts.len * 2
        } else {
            w.ip_counts.len
        };
        ip_table_rehash(w, next_cap);
    }
    let cap = w.ip_counts.len;
    guard cap > 0 else { return 0; }
    let mask = (cap - 1) as u64;
    var pos = (ip_hash & mask) as i64;
    var first_tomb: i64 = -1;
    for _ in cap {
        guard pos >= 0 && pos < w.ip_counts.len else { return 0; }
        let ent .= w.ip_counts[pos];
        if ent.state == 1 && ent.ip_hash == ip_hash && ent.ip[..] == ip {
            ent.count = core::add_sat_i64(ent.count, 1) as i32;
            return ent.count;
        }
        if ent.state == 2 && first_tomb < 0 {
            first_tomb = pos;
        } else if ent.state == 0 {
            let dst_i = if first_tomb >= 0 { first_tomb } else { pos };
            guard dst_i >= 0 && dst_i < w.ip_counts.len else { return 0; }
            if first_tomb >= 0 {
                w.ip_counts_tombstones = max(0, w.ip_counts_tombstones - 1);
            }
            let dst .= w.ip_counts[dst_i];
            dst.ip_hash = ip_hash;
            let _ = dst.ip.try_set(ip);
            dst.count = 1;
            dst.state = 1;
            w.ip_counts_used += 1;
            return 1;
        }
        pos = (((pos + 1) as u64) & mask) as i64;
    }
    return 0;
}

fn ip_table_dec(w: dataplane::WorkerRuntime&, ip: const u8[:], ip_hash: u64) {
    let cap = w.ip_counts.len;
    guard cap > 0 && ip.len > 0 else { return; }
    let mask = (cap - 1) as u64;
    var pos = (ip_hash & mask) as i64;
    for _ in cap {
        guard pos >= 0 && pos < w.ip_counts.len else { return; }
        let ent .= w.ip_counts[pos];
        if ent.state == 0 { return; }
        if ent.state == 1 && ent.ip_hash == ip_hash && ent.ip[..] == ip {
            ent.count = max(0, core::sub_sat_i64(ent.count, 1)) as i32;
            if ent.count == 0 {
                ent.state = 2;
                ent.ip.clear();
                w.ip_counts_used = max(0, w.ip_counts_used - 1);
                w.ip_counts_tombstones += 1;
            }
            return;
        }
        pos = (((pos + 1) as u64) & mask) as i64;
    }
}

fn slot_release_tracked_ip(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) {
    guard slot.ip_counted else { return; }
    slot.ip_counted = false;
    ip_table_dec(w, slot.client_ip[..], slot.client_ip_hash);
}

fn slot_set_tracked_ip(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&, ip: const u8[:]) {
    slot_release_tracked_ip(w, slot);
    if !slot.client_ip.try_set(ip) {
        slot.client_ip.clear();
    }
    slot.client_ip_hash = if slot.client_ip.len > 0 { core::fnv1a_64(slot.client_ip[..]) } else { 0 };
    if slot.client_ip.len > 0 {
        let _ = ip_table_inc(w, slot.client_ip[..], slot.client_ip_hash);
        slot.ip_counted = true;
    }
}

fn h3_slot_release_tracked_ip(w: dataplane::WorkerRuntime&, conn: dataplane::H3ConnSlot&) {
    guard conn.ip_counted else { return; }
    conn.ip_counted = false;
    ip_table_dec(w, conn.peer_ip[..], conn.peer_ip_hash);
}

fn h3_slot_set_tracked_ip(w: dataplane::WorkerRuntime&, conn: dataplane::H3ConnSlot&, ip: const u8[:]) {
    h3_slot_release_tracked_ip(w, conn);
    if !conn.peer_ip.try_set(ip) {
        conn.peer_ip.clear();
    }
    conn.peer_ip_hash = if conn.peer_ip.len > 0 { core::fnv1a_64(conn.peer_ip[..]) } else { 0 };
    if conn.peer_ip.len > 0 {
        let _ = ip_table_inc(w, conn.peer_ip[..], conn.peer_ip_hash);
        conn.ip_counted = true;
    }
}

fn release_idle_head_bufs_if_empty(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) {
    let b4 = slot.head_4k_buf_idx as i64;
    if b4 >= 0 && b4 < w.head_4k_bufs.len && w.head_4k_bufs[b4].data.len == 0 {
        free_head_4k_buf(w, slot.head_4k_buf_idx);
    }
    let b64 = slot.head_64k_buf_idx as i64;
    if b64 >= 0 && b64 < w.head_64k_bufs.len && w.head_64k_bufs[b64].data.len == 0 {
        free_head_64k_buf(w, slot.head_64k_buf_idx);
    }
}

fn resolve_client_tls_sni(slot: dataplane::ConnSlot&) -> const u8[:] {
    guard slot.has_client_tls else { return ""; }
    if !slot.client_tls_sni_cached {
        let sni = tls::tls_endpoint_client_sni(slot.client_tls);
        let _ = slot.client_tls_sni.try_set(sni[..]);
        slot.client_tls_sni_cached = true;
    }
    return slot.client_tls_sni[..];
}

fn release_idle_h2_conn_bufs(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) {
    release_idle_head_bufs_if_empty(w, slot);
    if slot.h2_stream_head < 0 {
        release_idle_client_tls_buf_if_empty(w, slot);
    }
}

fn release_idle_conn_h1_buf_if_empty(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) {
    release_idle_head_bufs_if_empty(w, slot);
    release_idle_client_tls_buf_if_empty(w, slot);
    let tbi = slot.tunnel_buf_idx as i64;
    if tbi >= 0 && tbi < w.tunnel_bufs.len {
        let tb .= w.tunnel_bufs[tbi];
        if tb.client_rx.len == 0 && tb.client_tx.len == 0 &&
            tb.upstream_rx.len == 0 && tb.upstream_tx.len == 0 {
            free_tunnel_buf(w, slot.tunnel_buf_idx);
        }
        return;
    }
    let bi = slot.h1_buf_idx as i64;
    guard bi >= 0 && bi < w.h1_bufs.len else { return; }
    let b .= w.h1_bufs[bi];
    if b.client_rx.len == 0 && b.client_tx.len == 0 &&
        b.upstream_rx.len == 0 && b.upstream_tx.len == 0 {
        free_h1_conn_buf(w, slot.h1_buf_idx);
    }
}

fn note_slot_completed_req_if_started(slot: dataplane::ConnSlot&) {
    if slot.req_start_ns > 0 {
        slot.completed_reqs = core::add_sat_u64(slot.completed_reqs, 1) as u32;
    }
}

fn reset_slot_request_state(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) {
    note_slot_completed_req_if_started(slot);
    let bi = slot.h1_buf_idx as i64;
    if bi >= 0 && bi < w.h1_bufs.len {
        dataplane::reset_proxy_request_head(w.h1_bufs[bi].req_head);
    }
    let tbi = slot.tunnel_buf_idx as i64;
    if tbi >= 0 && tbi < w.tunnel_bufs.len {
        dataplane::reset_proxy_request_head(w.tunnel_bufs[tbi].req_head);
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
    slot.req_body_start_ns = 0;
    slot.req_body_window_start_ns = 0;
    slot.req_body_window_bytes = 0;
    slot.req_body_base_deadline_ns = 0;
    slot.req_body_last_tick_ns = 0;
    slot.req_body_draining = false;
    slot.req_body_drained = 0;
    slot.upstream_write_closed = false;
    slot.client_linger_closing = false;
    slot.req_start_ns = 0;
    slot.last_resp_status = 0;
    slot.bytes_sent = 0;
    slot.access_logged = false;
}

fn free_conn_slot_head_bufs(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) {
    if slot.head_4k_buf_idx >= 0 { free_head_4k_buf(w, slot.head_4k_buf_idx); }
    if slot.head_64k_buf_idx >= 0 { free_head_64k_buf(w, slot.head_64k_buf_idx); }
}

fn reset_conn_slot_all(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) {
    slot_release_tracked_ip(w, slot);
    free_conn_slot_head_bufs(w, slot);
    if slot.h1_buf_idx >= 0 { free_h1_conn_buf(w, slot.h1_buf_idx); }
    if slot.tunnel_buf_idx >= 0 { free_tunnel_buf(w, slot.tunnel_buf_idx); }
    if slot.relay_buf_idx >= 0 { free_relay_buf(w, slot.relay_buf_idx); }
    if slot.client_tls_buf_idx >= 0 { free_tls_side_buf(w, slot.client_tls_buf_idx); }
    if slot.upstream_tls_buf_idx >= 0 { free_tls_side_buf(w, slot.upstream_tls_buf_idx); }
    if slot.client_cert_buf_idx >= 0 { free_client_cert_buf(w, slot.client_cert_buf_idx); }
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
    let is_5xx = sc >= 500 && sc <= 599;
    if is_5xx || (sc >= 100 && sc < 500) {
        record_pool_target_outlier_result(w, snap, p_idx, t_idx, is_5xx, now_ns);
    }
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
    let idx = w.conns.len as i32;
    w.conns.push(dataplane::ConnSlot { in_use: true, .. });
    w.active_conn_count = core::add_sat_i64(w.active_conn_count, 1) as i32;
    return idx, true;
}

fn refresh_worker_mem_usage(w: dataplane::WorkerRuntime&, now_ns: u64, force: bool) {
    guard w.cgroup_mem_max > 0 else { return; }
    let due_time = w.last_mem_check_ns == 0 ||
        (now_ns >= w.last_mem_check_ns &&
         (now_ns - w.last_mem_check_ns) >= dataplane::WORKER_MEM_CHECK_INTERVAL_NS);
    guard force || due_time || w.accepts_since_mem_check >= dataplane::WORKER_MEM_CHECK_ACCEPTS else {
        return;
    }
    w.cached_mem_current = cgroup_memory_current();
    w.last_mem_check_ns = now_ns;
    w.accepts_since_mem_check = 0;
}

fn worker_mem_pressure_level(w: const dataplane::WorkerRuntime&) -> i32 {
    guard w.cgroup_mem_max > 0 && w.cached_mem_current > 0 else { return 0; }
    let cur_u = w.cached_mem_current as u64;
    let max_u = w.cgroup_mem_max as u64;
    if core::mul_sat_u64(cur_u, 100) >= core::mul_sat_u64(max_u, dataplane::WORKER_MEM_HARD_PCT as u64) {
        return 2;
    }
    if core::mul_sat_u64(cur_u, 100) >= core::mul_sat_u64(max_u, dataplane::WORKER_MEM_SOFT_PCT as u64) {
        return 1;
    }
    return 0;
}

fn evict_tier_for_slot(slot: const dataplane::ConnSlot&) -> i64 {
    guard slot.in_use && slot.upstream_fd < 0 && !slot.counted_target_active else { return -1; }
    if slot.stage == dataplane::ConnStage.RelayBody && slot.req_body_draining {
        return 6;
    }
    if slot.stage == dataplane::ConnStage.Closing && slot.client_linger_closing && slot.tcp_client_shutwr {
        return 6;
    }
    if slot.stage == dataplane::ConnStage.TlsHandshake {
        return 5;
    }
    if slot.stage == dataplane::ConnStage.KeepAliveIdle {
        return if slot.completed_reqs == 0 { 4 } else { 1 };
    }
    if slot.stage == dataplane::ConnStage.H2Multiplex {
        if slot.h2_stream_head < 0 && slot.h2_tx_bytes == 0 {
            return if slot.completed_reqs == 0 { 4 } else { 1 };
        }
        return -1;
    }
    if slot.stage == dataplane::ConnStage.ReadClientHead ||
        slot.stage == dataplane::ConnStage.ReadProxyV2 ||
        slot.stage == dataplane::ConnStage.SniPeek {
        return if slot.completed_reqs == 0 { 4 } else { 2 };
    }
    return -1;
}

inline fn calc_evict_score_bits(
    w:              const dataplane::WorkerRuntime&,
    tier:           i64,
    ip_counted:     bool,
    ip:             const u8[:],
    ip_hash:        u64,
    last_active_ns: u64,
    accepted_ns:    u64,
    now_ns:         u64,
) -> i64 {
    let ip_cnt = if ip_counted { ip_table_get_count(w, ip, ip_hash) } else { 1 };
    let ip_boost: i64 = if ip_cnt > 1 { min(ip_cnt as i64, 1024) << 36 } else { 0 };
    let ts = if last_active_ns > 0 { last_active_ns } else { accepted_ns };
    let age_ms = min(core::sub_sat_u64(now_ns, ts) >> 20, 0x3FFFFFFF) as i64;
    return (tier << 48) + ip_boost + age_ms;
}

fn score_evict_candidate(
    w:              const dataplane::WorkerRuntime&,
    slot:           const dataplane::ConnSlot&,
    now_ns:         u64,
    prefer_ip_hash: u64,
) -> i64 {
    let tier = evict_tier_for_slot(slot);
    guard tier > 0 else { return -1; }
    if prefer_ip_hash != 0 && slot.client_ip_hash != prefer_ip_hash {
        return -1;
    }
    if prefer_ip_hash != 0 &&
        (slot.stage == dataplane::ConnStage.TlsHandshake ||
         slot.stage == dataplane::ConnStage.ReadClientHead ||
         slot.stage == dataplane::ConnStage.ReadProxyV2 ||
         slot.stage == dataplane::ConnStage.SniPeek) {
            let ts = if slot.last_active_ns > 0 { slot.last_active_ns } else { slot.accepted_ns };
            // Defense(burst): avoid cannibalizing fresh handshakes/SNI peeks during per-IP bursts.
            if core::sub_sat_u64(now_ns, ts) < 2000000000 {
                return -1;
            }
        }
    return calc_evict_score_bits(
        w, tier, slot.ip_counted, slot.client_ip[..], slot.client_ip_hash,
        slot.last_active_ns, slot.accepted_ns, now_ns,
    );
}

fn score_evict_h3_candidate(
    w:              const dataplane::WorkerRuntime&,
    conn:           const dataplane::H3ConnSlot&,
    now_ns:         u64,
    prefer_ip_hash: u64,
) -> i64 {
    guard conn.in_use && conn.active_streams == 0 else { return -1; }
    let tier: i64 = if conn.completed_reqs == 0 { 5 } else { 4 };
    if prefer_ip_hash != 0 && conn.peer_ip_hash != prefer_ip_hash {
        return -1;
    }
    return calc_evict_score_bits(
        w, tier, conn.ip_counted, conn.peer_ip[..], conn.peer_ip_hash,
        conn.last_active_ns, conn.accepted_ns, now_ns,
    );
}

fn evict_one_idle_conn_slot(
    w:        dataplane::WorkerRuntime&,
    conn_idx: i32,
) {
    let ci = conn_idx as i64;
    guard ci >= 0 && ci < w.conns.len else { return; }
    let slot .= w.conns[ci];
    guard slot.in_use && slot.upstream_fd < 0 && !slot.counted_target_active else { return; }
    slot_deregister_client(w, slot);
    if slot.has_client_tls {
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

fn evict_one_idle_h3_conn_slot(
    w:        dataplane::WorkerRuntime&,
    conn_idx: i32,
) {
    let ci = conn_idx as i64;
    guard ci >= 0 && ci < w.h3_conns.len else { return; }
    let conn .= w.h3_conns[ci];
    guard conn.in_use && conn.active_streams == 0 else { return; }
    let cid = conn.conn_id;
    let ei = conn.ep_slot as i64;
    h3_slot_release_tracked_ip(w, conn);
    if conn.h3_opened {
        http3::h3_edge_close(conn.h3_sess);
        conn.h3_opened = false;
    }
    if ei >= 0 && ei < w.h3_listeners.len && w.h3_listeners[ei].in_use {
        let l .= w.h3_listeners[ei];
        quic::quic_server_close_conn(l.ep, cid, rfc::H3_ERR_NO_ERROR, "evicted");
        l.needs_step = true;
    }
    conn = dataplane::H3ConnSlot { .. };
    w.h3_active_conn_count = max(0, core::sub_sat_i64(w.h3_active_conn_count, 1)) as i32;
    w.free_h3_conns.push(conn_idx);
}

fn find_best_evict_in_window(
    w:              dataplane::WorkerRuntime&,
    now_ns:         u64,
    prefer_ip_hash: u64,
    window:         i64,
) -> i32, i64 {
    let total = w.conns.len;
    guard total > 0 else { return -1, -1; }
    let steps = min(total, window);
    var cur = w.evict_cursor % total;
    var best_idx:   i32 = -1;
    var best_score: i64 = -1;
    for _ in steps {
        guard cur >= 0 && cur < w.conns.len else { break; }
        let sc = score_evict_candidate(w, w.conns[cur], now_ns, prefer_ip_hash);
        if sc > best_score {
            best_score = sc;
            best_idx = cur as i32;
        }
        cur += 1;
        if cur >= total { cur = 0; }
    }
    w.evict_cursor = cur;
    return best_idx, best_score;
}

fn find_best_h3_evict(
    w:              const dataplane::WorkerRuntime&,
    now_ns:         u64,
    prefer_ip_hash: u64,
) -> i32, i64 {
    var best_idx:   i32 = -1;
    var best_score: i64 = -1;
    for &c, i in w.h3_conns {
        let sc = score_evict_h3_candidate(w, c, now_ns, prefer_ip_hash);
        if sc > best_score {
            best_score = sc;
            best_idx = i as i32;
        }
    }
    return best_idx, best_score;
}

fn evict_best_idle_h3_conn(
    w:              dataplane::WorkerRuntime&,
    now_ns:         u64,
    prefer_ip_hash: u64,
) -> bool {
    let best_idx, _ = find_best_h3_evict(w, now_ns, prefer_ip_hash);
    guard best_idx >= 0 else { return false; }
    evict_one_idle_h3_conn_slot(w, best_idx);
    return true;
}

fn evict_best_idle_conn(
    w:              dataplane::WorkerRuntime&,
    now_ns:         u64,
    prefer_ip_hash: u64,
) -> bool {
    let total = w.conns.len;
    var best_tcp_idx:   i32 = -1;
    var best_tcp_score: i64 = -1;
    if total > 0 {
        best_tcp_idx, best_tcp_score = find_best_evict_in_window(w, now_ns, prefer_ip_hash, 512);
        if best_tcp_idx < 0 && total > 512 {
            best_tcp_idx, best_tcp_score = find_best_evict_in_window(w, now_ns, prefer_ip_hash, total);
        }
    }
    let best_h3_idx, best_h3_score = find_best_h3_evict(w, now_ns, prefer_ip_hash);
    if best_h3_idx >= 0 && best_h3_score > best_tcp_score {
        evict_one_idle_h3_conn_slot(w, best_h3_idx);
        return true;
    }
    guard best_tcp_idx >= 0 else { return false; }
    evict_one_idle_conn_slot(w, best_tcp_idx);
    return true;
}

fn evict_idle_batch_under_mem_pressure(
    w:         dataplane::WorkerRuntime&,
    now_ns:    u64,
    max_evict: i32,
) -> i32 {
    if w.idle_upstreams.len > 64 {
        let trim_n = w.idle_upstreams.len / 2;
        for _ in trim_n {
            guard w.idle_upstreams.len > 0 else { break; }
            let last_i = w.idle_upstreams.len - 1;
            let up_idx = w.idle_upstreams[last_i];
            w.idle_upstreams.resize(last_i);
            close_pooled_upstream_slot(w, up_idx);
        }
    }
    var evicted: i32 = 0;
    for _ in max_evict {
        if !evict_best_idle_conn(w, now_ns, 0) {
            break;
        }
        evicted += 1;
    }
    return evicted;
}

fn admit_worker_conn_capacity(
    w:             dataplane::WorkerRuntime&,
    snap:          const state::RuntimeSnapshot&,
    client_ip:     const u8[:],
    now_ns:        u64,
    proxy_v2_peer: bool = false,
) -> bool {
    w.accepts_since_mem_check = core::add_sat_i64(w.accepts_since_mem_check, 1) as i32;
    refresh_worker_mem_usage(w, now_ns, false);
    let mem_lvl = worker_mem_pressure_level(w);
    if mem_lvl >= 2 {
        let evicted = evict_idle_batch_under_mem_pressure(w, now_ns, 8);
        guard evicted > 0 else { return false; }
    } else if mem_lvl == 1 {
        let _ = evict_idle_batch_under_mem_pressure(w, now_ns, 2);
    }
    if snap.runtime.max_conns_per_ip > 0 && client_ip.len > 0 && !proxy_v2_peer {
        let workers = max(snap.runtime.workers as i64, 1);
        let ip_cap = max(1, (snap.runtime.max_conns_per_ip + workers - 1) / workers) as i32;
        let ip_hash = core::fnv1a_64(client_ip);
        if ip_table_get_count(w, client_ip, ip_hash) >= ip_cap {
            guard evict_best_idle_conn(w, now_ns, ip_hash) else { return false; }
        }
    }
    let cap_limit = if snap.runtime.max_conns_per_worker > 0 {
        min(snap.runtime.max_conns_per_worker, dataplane::MAX_WORKER_CONN_SLOTS)
    } else {
        dataplane::MAX_WORKER_CONN_SLOTS
    };
    let total_active = core::add_sat_i64(w.active_conn_count, w.h3_active_conn_count);
    if total_active >= cap_limit {
        guard evict_best_idle_conn(w, now_ns, 0) else { return false; }
    }
    return true;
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

inline fn remove_idle_upstream_at(w: dataplane::WorkerRuntime&, idx: i64) {
    let last_i = w.idle_upstreams.len - 1;
    if idx != last_i && idx >= 0 && idx < w.idle_upstreams.len &&
        last_i >= 0 && last_i < w.idle_upstreams.len {
        w.idle_upstreams[idx] = w.idle_upstreams[last_i];
    }
    if last_i >= 0 {
        w.idle_upstreams.resize(last_i);
    }
}

fn is_pooled_upstream_target_match(
    up:     const dataplane::PooledUpstreamSlot&,
    target: const proxy::UpstreamTarget&,
) -> bool {
    guard up.port == target.port && up.use_tls == target.use_tls &&
        up.host[..] == target.host[..] else {
        return false;
    }
    guard target.use_tls else { return true; }
    let want_sni: const u8[:] = if target.sni_host.len > 0 {
        target.sni_host[..]
    } else {
        target.host[..]
    };
    return up.has_tls && up.sni_host[..] == want_sni;
}

fn check_pooled_upstream_alive(
    up:      dataplane::PooledUpstreamSlot&,
    now_ns:  u64,
    scratch: u8[:],
) -> bool {
    let age_ns = core::sub_sat_u64(now_ns, up.idle_since_ns);
    guard age_ns >= dataplane::WORKER_IDLE_UPSTREAM_PEEK_NS else { return true; }
    var peek_b: u8[1] = [0];
    let rc = net::tcp_recv_peek(up.fd, peek_b[..]);
    if rc == -2 {
        return true;
    }
    if rc > 0 && up.has_tls {
        return probe_idle_tls_upstream(up, scratch);
    }
    return false;
}

fn try_acquire_pooled_upstream(
    w:          dataplane::WorkerRuntime&,
    target:     const proxy::UpstreamTarget&,
    owner_kind: dataplane::UpstreamOwnerKind,
    owner_idx:  i32,
    now_ns:     u64,
) -> i64, i32, bool {
    var idx = w.idle_upstreams.len - 1;
    while idx >= 0 && idx < w.idle_upstreams.len {
        let up_idx = w.idle_upstreams[idx];
        let ui = up_idx as i64;
        if ui < 0 || ui >= w.up_conns.len || !w.up_conns[ui].in_use {
            remove_idle_upstream_at(w, idx);
            idx = min(idx - 1, w.idle_upstreams.len - 1);
            continue;
        }
        let idle_since = w.up_conns[ui].idle_since_ns;
        let expired = now_ns > idle_since &&
            (now_ns - idle_since) >= (dataplane::WORKER_UPSTREAM_IDLE_NS as u64);
        if w.up_conns[ui].dead || w.up_conns[ui].fd <= 0 || expired {
            remove_idle_upstream_at(w, idx);
            close_pooled_upstream_slot(w, up_idx);
            idx = min(idx - 1, w.idle_upstreams.len - 1);
            continue;
        }
        guard is_pooled_upstream_target_match(w.up_conns[ui], target) else {
            idx -= 1;
            continue;
        }
        remove_idle_upstream_at(w, idx);
        guard ui < w.up_conns.len else { return -1, -1, false; }
        if !check_pooled_upstream_alive(w.up_conns[ui], now_ns, w.io_scratch[..]) {
            close_pooled_upstream_slot(w, up_idx);
            idx = min(idx - 1, w.idle_upstreams.len - 1);
            continue;
        }
        guard ui < w.up_conns.len else { return -1, -1, false; }
        w.up_conns[ui].owner_kind = owner_kind;
        w.up_conns[ui].owner_idx = owner_idx;
        return w.up_conns[ui].fd, up_idx, true;
    }
    return -1, -1, false;
}

fn attach_pooled_upstream_to_slot<S>(
    w:          dataplane::WorkerRuntime&,
    slot:       S&,
    pooled_fd:  i64,
    pooled_cid: i32,
) -> bool {
    let ui = pooled_cid as i64;
    guard ui >= 0 && ui < w.up_conns.len && w.up_conns[ui].in_use else { return false; }
    let up_has_tls = w.up_conns[ui].has_tls;
    let up_reg = w.up_conns[ui].registered;
    let up_int = w.up_conns[ui].interest;
    if up_has_tls {
        guard ensure_slot_upstream_tls_buf(w, slot) else {
            close_pooled_upstream_slot(w, pooled_cid);
            return false;
        }
        guard ui < w.up_conns.len else { return false; }
        slot.upstream_tls = w.up_conns[ui].tls_ep;
        slot.has_upstream_tls = true;
        slot.upstream_use_tls = true;
        slot.upstream_tls_more_in = false;
        slot.upstream_tls_wire_pending = false;
        w.up_conns[ui].has_tls = false;
        w.up_conns[ui].tls_ep = tls::TlsEndpoint { .. };
    }
    slot.upstream_fd = pooled_fd;
    slot.upstream_pool_conn_id = pooled_cid;
    slot.upstream_registered = up_reg;
    slot.upstream_interest = up_int;
    return true;
}

inline fn calc_eff_now_ms(now_ns: u64) -> i64 {
    let eff_ns = if now_ns > 0 { now_ns } else { core::as_nanos(core::monotonic_now()) };
    return (eff_ns / 1000000) as! i64;
}

fn find_prev_outlier_target_idx(
    ids: const u8[..64][..16]&,
    tid: const u8[:],
) -> i64 {
    for &id_ent, i in ids {
        if id_ent[..] == tid { return i; }
    }
    return -1;
}

fn reconcile_one_pool_outlier_and_retry(
    op:       dataplane::WorkerPoolOutlierState&,
    rb:       dataplane::WorkerPoolRetryBudget&,
    sp:       state::SnapshotPool&,
    preserve: bool,
) {
    if !preserve || op.pool_name[..] != sp.name[..] {
        op = dataplane::WorkerPoolOutlierState { .. };
        let _ = op.pool_name.try_set(sp.name[..]);
        rb = dataplane::WorkerPoolRetryBudget { .. };
        let _ = rb.pool_name.try_set(sp.name[..]);
        for &tid_ref in sp.target_ids {
            let _ = op.target_ids.try_push(tid_ref);
            let _ = op.targets.try_push(dataplane::OutlierTargetState { .. });
        }
        return;
    }
    let old_ids = op.target_ids;
    let old_st = op.targets;
    op.target_ids.clear();
    op.targets.clear();
    for &tid_ref, ti in sp.target_ids {
        let tid = tid_ref[..];
        let _ = op.target_ids.try_push(tid_ref);
        let prev_i = find_prev_outlier_target_idx(old_ids, tid);
        let st = if prev_i >= 0 && prev_i < old_st.len {
            old_st[prev_i]
        } else {
            dataplane::OutlierTargetState { .. }
        };
        let _ = op.targets.try_push(st);
        if ti < sp.cluster.targets.len && st.ejected_until_ms > 0 {
            sp.cluster.targets[ti].ejected_until_ms = st.ejected_until_ms;
        }
    }
}

fn reconcile_worker_outlier_and_retry_pools(
    w:    dataplane::WorkerRuntime&,
    snap: state::RuntimeSnapshot&,
) {
    let n_pools = min(snap.pools.len, dataplane::TARGET_INDEX_CAP);
    for pi in n_pools {
        guard pi < w.outlier_pools.len && pi < w.retry_budgets.len && pi < snap.pools.len else {
            break;
        }
        reconcile_one_pool_outlier_and_retry(
            w.outlier_pools[pi], w.retry_budgets[pi], snap.pools[pi], w.has_snapshot,
        );
    }
    for pi in n_pools..dataplane::TARGET_INDEX_CAP {
        w.outlier_pools[pi] = dataplane::WorkerPoolOutlierState { .. };
        w.retry_budgets[pi] = dataplane::WorkerPoolRetryBudget { .. };
    }
}

fn sweep_pool_expired_outliers(
    w:        dataplane::WorkerRuntime&,
    snap:     state::RuntimeSnapshot&,
    pool_idx: i32,
    now_ns:   u64,
) {
    let pi = pool_idx as i64;
    guard pi >= 0 && pi < snap.pools.len && pi < dataplane::TARGET_INDEX_CAP else { return; }
    let pool .= snap.pools[pi];
    guard pool.outlier_detection.enabled else { return; }
    let now_ms = calc_eff_now_ms(now_ns);
    let op .= w.outlier_pools[pi];
    let n = min(pool.cluster.targets.len, op.targets.len);
    for ti in n {
        let st .= op.targets[ti];
        if st.ejected_until_ms > 0 && now_ms >= st.ejected_until_ms {
            st.ejected_until_ms = 0;
        }
        pool.cluster.targets[ti].ejected_until_ms = st.ejected_until_ms;
    }
}

fn count_active_pool_ejections(
    op:     const dataplane::WorkerPoolOutlierState&,
    n:      i64,
    now_ms: i64,
) -> i64 {
    var cnt: i64 = 0;
    let lim = min(n, op.targets.len);
    for i in lim {
        if op.targets[i].ejected_until_ms > now_ms {
            cnt += 1;
        }
    }
    return cnt;
}

fn pool_has_other_live_target(
    pool:     const state::SnapshotPool&,
    skip_idx: i64,
    now_ms:   i64,
) -> bool {
    for &t, i in pool.cluster.targets {
        if i == skip_idx || t.draining { continue; }
        let routable = t.is_healthy || t.health_state == proxy::UpstreamHealthState.Probing;
        let ejected = t.ejected_until_ms > 0 && now_ms < t.ejected_until_ms;
        if routable && !ejected { return true; }
    }
    return false;
}

fn record_pool_target_outlier_result(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    pool_idx:   i32,
    target_idx: i32,
    is_failure: bool,
    now_ns:     u64,
) {
    let pi = pool_idx as i64;
    let ti = target_idx as i64;
    guard pi >= 0 && pi < snap.pools.len && pi < dataplane::TARGET_INDEX_CAP else { return; }
    let pool .= snap.pools[pi];
    let od .= pool.outlier_detection;
    guard od.enabled && ti >= 0 && ti < pool.cluster.targets.len else { return; }
    sweep_pool_expired_outliers(w, snap, pool_idx, now_ns);
    let op .= w.outlier_pools[pi];
    guard ti < op.targets.len else { return; }
    let st .= op.targets[ti];
    if !is_failure {
        st.consec_failures = 0;
        st.ejected_until_ms = 0;
        pool.cluster.targets[ti].ejected_until_ms = 0;
        return;
    }
    let now_ms = calc_eff_now_ms(now_ns);
    guard pool_has_other_live_target(pool, ti, now_ms) else { return; }
    st.consec_failures = core::add_sat_i64(st.consec_failures, 1) as i32;
    guard st.consec_failures >= od.consecutive_5xx else { return; }
    let new_until = core::add_sat_i64(now_ms, od.base_ejection_ms as! i64);
    if st.ejected_until_ms > now_ms {
        st.ejected_until_ms = max(st.ejected_until_ms, new_until);
        pool.cluster.targets[ti].ejected_until_ms = st.ejected_until_ms;
        st.consec_failures = 0;
        return;
    }
    let cur_ejected = count_active_pool_ejections(op, pool.cluster.targets.len, now_ms);
    let rhs = core::mul_sat_u64(pool.cluster.targets.len as u64, od.max_ejection_percent as u64);
    guard core::mul_sat_u64((cur_ejected + 1) as u64, 100) <= rhs else { return; }
    st.ejected_until_ms = new_until;
    st.consec_failures = 0;
    pool.cluster.targets[ti].ejected_until_ms = new_until;
}

fn record_upstream_passive_failure(
    w:          dataplane::WorkerRuntime&,
    snap:       state::RuntimeSnapshot&,
    pool_idx:   i32,
    target_idx: i32,
    now_ns:     u64,
) {
    let pi = pool_idx as i64;
    let ti = target_idx as i64;
    guard pi >= 0 && pi < snap.pools.len &&
        ti >= 0 && ti < snap.pools[pi].cluster.targets.len else {
        return;
    }
    let pool .= snap.pools[pi];
    let now_ms = calc_eff_now_ms(now_ns);
    guard pool_has_other_live_target(pool, ti, now_ms) else { return; }
    if !(pool.outlier_detection.enabled && !pool.health_check.enabled) {
        guard ti >= 0 && ti < pool.cluster.targets.len else {
            record_pool_target_outlier_result(w, snap, pool_idx, target_idx, true, now_ns);
            return;
        }
        let prev_healthy = pool.cluster.targets[ti].is_healthy;
        proxy::record_upstream_failure(pool.cluster, target_idx);
        if !pool.health_check.enabled && prev_healthy &&
            ti < pool.cluster.targets.len && !pool.cluster.targets[ti].is_healthy {
            pool.cluster.targets[ti].ejected_until_ms = core::add_sat_i64(now_ms, 10000);
        }
    }
    record_pool_target_outlier_result(w, snap, pool_idx, target_idx, true, now_ns);
}

inline fn retry_budget_bucket_slot(window_ms: u64, now_ns: u64) -> i64 {
    let eff_win = max(window_ms as! i64, 100);
    let bucket_ms = max(eff_win / dataplane::RETRY_BUDGET_BUCKETS, 10);
    let now_ms = max(calc_eff_now_ms(now_ns), 0);
    return now_ms / bucket_ms;
}

fn retry_budget_record_request(
    w:        dataplane::WorkerRuntime&,
    snap:     const state::RuntimeSnapshot&,
    pool_idx: i32,
    now_ns:   u64,
) {
    let pi = pool_idx as i64;
    guard pi >= 0 && pi < snap.pools.len && pi < dataplane::TARGET_INDEX_CAP else { return; }
    let rb_cfg .= snap.pools[pi].retry_budget;
    guard rb_cfg.enabled else { return; }
    let cur_slot = retry_budget_bucket_slot(rb_cfg.window_ms, now_ns);
    let b_idx = cur_slot % dataplane::RETRY_BUDGET_BUCKETS;
    let b .= w.retry_budgets[pi].buckets[b_idx];
    if b.slot_id != cur_slot {
        b = dataplane::RetryBudgetBucket { slot_id: cur_slot, .. };
    }
    if b.reqs < 0x100000000000 {
        b.reqs += 1;
    }
}

fn retry_budget_try_consume(
    w:        dataplane::WorkerRuntime&,
    snap:     const state::RuntimeSnapshot&,
    pool_idx: i32,
    now_ns:   u64,
) -> bool {
    let pi = pool_idx as i64;
    guard pi >= 0 && pi < snap.pools.len && pi < dataplane::TARGET_INDEX_CAP else { return false; }
    let rb_cfg .= snap.pools[pi].retry_budget;
    guard rb_cfg.enabled else { return true; }
    let cur_slot = retry_budget_bucket_slot(rb_cfg.window_ms, now_ns);
    let rb .= w.retry_budgets[pi];
    var total_reqs:    i64 = 0;
    var total_retries: i64 = 0;
    for &bk in rb.buckets {
        if bk.slot_id >= 0 && cur_slot - bk.slot_id < dataplane::RETRY_BUDGET_BUCKETS {
            total_reqs = min(total_reqs + bk.reqs, 0x1000000000000);
            total_retries = min(total_retries + bk.retries, 0x1000000000000);
        }
    }
    let min_ok = total_retries < rb_cfg.min_concurrency;
    let pct_ok = core::mul_sat_u64((total_retries + 1) as u64, 100) <=
        core::mul_sat_u64(total_reqs as u64, rb_cfg.max_retry_percent as u64);
    guard min_ok || pct_ok else { return false; }
    let b_idx = cur_slot % dataplane::RETRY_BUDGET_BUCKETS;
    let cur_b .= rb.buckets[b_idx];
    if cur_b.slot_id != cur_slot {
        cur_b = dataplane::RetryBudgetBucket { slot_id: cur_slot, .. };
    }
    if cur_b.retries < 0x100000000000 {
        cur_b.retries += 1;
    }
    return true;
}
