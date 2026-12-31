// SPDX-License-Identifier: Apache-2.0

// Worker-local buffer and slot-storage pools for goose-edge dataplane.
namespace dataplane_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import .types;
import .runtime_types;

namespace core = wing_core;
namespace proxy = wing_proxy;

abortfree fn alloc_head_4k_buf(w: dataplane::WorkerRuntime&) -> i32, bool {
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
abortfree fn free_head_4k_buf(w: dataplane::WorkerRuntime&, idx: i32&) {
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
abortfree fn alloc_head_64k_buf(w: dataplane::WorkerRuntime&) -> i32, bool {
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
abortfree fn free_head_64k_buf(w: dataplane::WorkerRuntime&, idx: i32&) {
    let bi = idx as i64;
    guard bi >= 0 && bi < w.head_64k_bufs.len else {
        idx = -1;
        return;
    }
    w.head_64k_bufs[bi].data.clear();
    w.free_head_64k_bufs.push(idx);
    idx = -1;
}
fn ensure_conn_head_64k_buf(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) -> bool {
    guard slot.head_64k_buf_idx < 0 else { return true; }
    let idx, ok = alloc_head_64k_buf(w);
    guard ok && idx >= 0 && idx < w.head_64k_bufs.len else { return false; }
    slot.head_64k_buf_idx = idx;
    return true;
}
abortfree fn alloc_h1_conn_buf(w: dataplane::WorkerRuntime&) -> i32, bool {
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
abortfree fn free_h1_conn_buf(w: dataplane::WorkerRuntime&, idx: i32&) {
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
abortfree fn alloc_tls_side_buf(w: dataplane::WorkerRuntime&) -> i32, bool {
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
abortfree fn free_tls_side_buf(w: dataplane::WorkerRuntime&, idx: i32&) {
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
abortfree fn alloc_client_cert_buf(w: dataplane::WorkerRuntime&) -> i32, bool {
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
abortfree fn free_client_cert_buf(w: dataplane::WorkerRuntime&, idx: i32&) {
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
abortfree fn slot_client_cert_der_slice(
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
abortfree fn store_slot_client_cert_der(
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
abortfree fn release_idle_client_tls_buf_if_empty(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) {
    guard slot.has_client_tls && !slot.client_tls_wire_pending else { return; }
    let ti = slot.client_tls_buf_idx as i64;
    guard ti >= 0 && ti < w.tls_bufs.len else { return; }
    let tb .= w.tls_bufs[ti];
    if tb.rx.len == 0 && tb.tx.len == 0 {
        free_tls_side_buf(w, slot.client_tls_buf_idx);
    }
}
checkfree inline fn drain_head_64k_spill_into_buf<B>(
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
abortfree fn alloc_relay_buf(w: dataplane::WorkerRuntime&) -> i32, bool {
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
abortfree fn free_relay_buf(w: dataplane::WorkerRuntime&, idx: i32&) {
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
abortfree fn alloc_stream_io_buf(w: dataplane::WorkerRuntime&) -> i32, bool {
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
abortfree fn free_stream_io_buf(w: dataplane::WorkerRuntime&, idx: i32&) {
    let bi = idx as i64;
    guard bi >= 0 && bi < w.io_16k_bufs.len else {
        idx = -1;
        return;
    }
    w.io_16k_bufs[bi].data.clear();
    w.free_io_16k_bufs.push(idx);
    idx = -1;
}
