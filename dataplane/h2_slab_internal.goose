// SPDX-License-Identifier: Apache-2.0

// Internal HTTP/2 4 KiB slab FIFO, RFC 9113 header translation, and session wire draining.
namespace dataplane_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import config.config;
import router.router;
import state.state;
import .types;
import .runtime_types;
import .conn_io_internal;

namespace http = wing_http;
namespace http2 = wing_http2;
namespace proxy = wing_proxy;
namespace tls = wing_tls;

const H2_STREAM_MAX_PER_WORKER:      i64 = 1024;
const H2_SLAB_BYTES:                 i64 = 4096;
const H2_MAX_REQ_STAGING_PRESSURE:   i64 = 131072;
const H2_MAX_CONN_TX_SLAB_BYTES:     i64 = 524288;
const H2_MAX_WORKER_TX_SLABS:        i64 = 8192;
const H2_TX_SLAB_PUMP_ITERS:         i64 = 64;
const H2_DEFAULT_CLIENT_READ_MS:     u64 = 15000;
const H2_DEFAULT_CLOSING_MS:         u64 = 5000;
const H2_MAX_UPSTREAM_HEADER_BYTES:  i64 = 16384;
const H2_MAX_EVENTS_PER_TICK:        i64 = 256;
const H2_CHUNK_PREFIX_RESERVE:       i64 = 16;
const H2_CHUNK_EOF_LEN:              i64 = 5;
const H2_TLS_APP_TX_SOFT_CAP:        i64 = 65536;
const H2_TLS_WIRE_CHUNK:             i64 = 65536;
const H2_TLS_HANDSHAKE_STEP_ITERS:   i64 = 6;
const H2_MAX_HEADER_FRAMES_PER_HEAD: i64 = 6;
const H2_CRLF_TERM_LEN:              i64 = 4;

enum H2RxPressure {
    Normal,
    Backpressured,
}

// ---- Shared 4 KiB Linked Slab FIFO (Worker-Owned) ------------------------

abortfree fn alloc_h2_slab(w: dataplane::WorkerRuntime&) -> i32, bool {
    if w.free_h2_slabs.len > 0 {
        let last_i = w.free_h2_slabs.len - 1;
        let idx = w.free_h2_slabs[last_i];
        w.free_h2_slabs.resize(last_i);
        let ii: i64 = idx;
        guard ii >= 0 && ii < w.h2_slab_meta.len else { return -1, false; }
        w.h2_slab_meta[ii] = dataplane::H2TxSlabMeta { .. };
        return idx, true;
    }
    guard w.h2_slab_meta.len < H2_MAX_WORKER_TX_SLABS else { return -1, false; }
    let idx = w.h2_slab_meta.len as i32;
    w.h2_slab_data.push(dataplane::H2TxSlabData { .. });
    w.h2_slab_meta.push(dataplane::H2TxSlabMeta { .. });
    return idx, true;
}

abortfree fn free_h2_slab_chain(
    w:     dataplane::WorkerRuntime&,
    head:  i32&,
    tail:  i32&,
    bytes: i64&,
) {
    var cur = head;
    for _ in (H2_MAX_WORKER_TX_SLABS + 1) {
        let ci = cur as i64;
        guard ci >= 0 && ci < w.h2_slab_meta.len && ci < w.h2_slab_data.len else { break; }
        let m .= w.h2_slab_meta[ci];
        let nxt = m.next;
        m = dataplane::H2TxSlabMeta { .. };
        w.free_h2_slabs.push(cur);
        cur = nxt;
    }
    head = -1;
    tail = -1;
    bytes = 0;
}

abortfree fn rollback_h2_slab_append(
    w:           dataplane::WorkerRuntime&,
    head:        i32&,
    tail:        i32&,
    total:       i64&,
    saved_head:  i32,
    saved_tail:  i32,
    saved_total: i64,
    saved_pos:   u16,
) {
    if saved_tail >= 0 && saved_tail < w.h2_slab_meta.len {
        let m .= w.h2_slab_meta[saved_tail];
        var extra_head = m.next;
        m.next = -1;
        m.tail = saved_pos;
        var dummy_tail:  i32 = -1;
        var dummy_bytes: i64 = 0;
        free_h2_slab_chain(w, extra_head, dummy_tail, dummy_bytes);
    } else {
        free_h2_slab_chain(w, head, tail, total);
    }
    head = saved_head;
    tail = saved_tail;
    total = saved_total;
}

abortfree fn ensure_h2_tail_slab(
    w:    dataplane::WorkerRuntime&,
    head: i32&,
    tail: i32&,
) -> bool {
    let ti = tail as i64;
    if ti >= 0 && ti < w.h2_slab_meta.len && w.h2_slab_meta[ti].tail < H2_SLAB_BYTES {
        return true;
    }
    let sid, ok = alloc_h2_slab(w);
    guard ok else { return false; }
    if ti >= 0 && ti < w.h2_slab_meta.len {
        w.h2_slab_meta[ti].next = sid;
    } else {
        head = sid;
    }
    tail = sid;
    return true;
}

abortfree fn h2_slab_append(
    w:     dataplane::WorkerRuntime&,
    head:  i32&,
    tail:  i32&,
    total: i64&,
    src:   const u8[:],
) -> bool {
    guard src.len > 0 else { return true; }
    let saved_head = head;
    let saved_tail = tail;
    let saved_total = total;
    let sti = saved_tail as i64;
    let saved_pos: u16 = if sti >= 0 && sti < w.h2_slab_meta.len {
        w.h2_slab_meta[sti].tail
    } else {
        0
    };
    var off: i64 = 0;
    var rem = src.len;
    while rem > 0 {
        if !ensure_h2_tail_slab(w, head, tail) {
            rollback_h2_slab_append(
                w, head, tail, total, saved_head, saved_tail, saved_total, saved_pos,
            );
            return false;
        }
        let nti = tail as i64;
        guard nti >= 0 && nti < w.h2_slab_meta.len && nti < w.h2_slab_data.len else {
            return false;
        }
        let m .= w.h2_slab_meta[nti];
        let d .= w.h2_slab_data[nti];
        let t_off = m.tail as i64;
        guard t_off >= 0 && t_off < H2_SLAB_BYTES && off >= 0 && off <= src.len else {
            return false;
        }
        let take = min(H2_SLAB_BYTES - t_off, rem);
        let dst = d.bytes[t_off..H2_SLAB_BYTES];
        let src_s = src[off..];
        guard take > 0 && take <= dst.len && take <= src_s.len else { return false; }
        dst[..take].copy_from(src_s[..take]);
        m.tail = (t_off + take) as u16;
        total += take;
        off += take;
        rem -= take;
    }
    return true;
}

inline fn h2_conn_has_tx_backpressure(slot: const dataplane::ConnSlot&) -> bool {
    return slot.h2_tx_bytes >= H2_MAX_CONN_TX_SLAB_BYTES;
}

abortfree fn h2_slab_peek(w: const dataplane::WorkerRuntime&, head: i32) -> const u8[:] {
    guard head >= 0 && head < w.h2_slab_meta.len && head < w.h2_slab_data.len else { return ""; }
    let m .= w.h2_slab_meta[head];
    let h: i64 = m.head;
    let t: i64 = m.tail;
    guard h >= 0 && t > h && t <= H2_SLAB_BYTES else { return ""; }
    return w.h2_slab_data[head].bytes[h..t];
}

// Copies consecutive 4 KiB slabs starting at `head` into `dst` (up to `min(dst.len, max_len)`)
// without consuming them so callers can coalesce small H2 DATA frames into larger sends.
abortfree fn h2_slab_peek_into(
    w:       const dataplane::WorkerRuntime&,
    head:    i32,
    dst:     u8[:],
    max_len: i64,
) -> i64 {
    let limit = min(dst.len, max_len);
    var out_len: i64 = 0;
    var cur = head;
    for _ in 32 {
        guard out_len < limit && cur >= 0 &&
            cur < w.h2_slab_meta.len && cur < w.h2_slab_data.len else {
            break;
        }
        let m .= w.h2_slab_meta[cur];
        let h: i64 = m.head;
        let t: i64 = m.tail;
        guard h >= 0 && t > h && t <= H2_SLAB_BYTES else { break; }
        let take = min(t - h, limit - out_len);
        guard out_len >= 0 && out_len <= dst.len &&
            take > 0 && take <= dst.len - out_len && take <= H2_SLAB_BYTES - h else {
            break;
        }
        let dst_end = out_len + take;
        let src_end = h + take;
        guard dst_end >= out_len && dst_end <= dst.len &&
            src_end >= h && src_end <= H2_SLAB_BYTES && cur < w.h2_slab_data.len else { break; }
        let dst_slice = dst[out_len..dst_end];
        let src_slice = w.h2_slab_data[cur].bytes[h..src_end];
        guard dst_slice.len == src_slice.len else { break; }
        dst_slice.copy_from(src_slice);
        out_len += take;
        cur = m.next;
    }
    return out_len;
}

abortfree fn h2_slab_consume(
    w:     dataplane::WorkerRuntime&,
    head:  i32&,
    tail:  i32&,
    total: i64&,
    n:     i64,
) {
    var rem = n;
    while rem > 0 {
        let cur = head;
        guard cur >= 0 && cur < w.h2_slab_meta.len && cur < w.h2_slab_data.len else { break; }
        let m .= w.h2_slab_meta[cur];
        let mh: i64 = m.head;
        let mt: i64 = m.tail;
        let take = min(max(0, mt - mh), rem);
        m.head = (mh + take) as u16;
        total = max(0, total - take);
        rem -= take;
        if m.head >= m.tail {
            let nxt = m.next;
            m = dataplane::H2TxSlabMeta { .. };
            w.free_h2_slabs.push(cur);
            head = nxt;
            if head < 0 { tail = -1; }
        }
    }
}

// ---- RFC 9113 Request Header Translation ---------------------------------

// Returns true for HTTP/1.x hop-by-hop headers forbidden on HTTP/2 (RFC 9113 Section 8.2.2).
fn is_h2_hop_by_hop_header(name: const u8[:]) -> bool {
    return name.eq_ascii_fold("connection")
        || name.eq_ascii_fold("keep-alive")
        || name.eq_ascii_fold("proxy-connection")
        || name.eq_ascii_fold("transfer-encoding")
        || name.eq_ascii_fold("te")
        || name.eq_ascii_fold("trailer")
        || name.eq_ascii_fold("upgrade");
}

struct H2PseudoAccum {
    seen_method:    bool = false,
    seen_scheme:    bool = false,
    seen_authority: bool = false,
    seen_path:      bool = false,
    has_cl:         bool = false,
    parsed_cl:      i64  = -1,
}

abortfree fn apply_h2_authority_pseudo(
    val:      const u8[:],
    acc:      H2PseudoAccum&,
    out_head: dataplane::ProxyRequestHead&,
) -> bool {
    guard !acc.seen_authority && val.len > 0 else { return false; }
    if out_head.host.len > 0 {
        guard out_head.host[..].eq_ascii_fold(val) else { return false; }
    } else {
        guard out_head.host.try_set(val) else { return false; }
    }
    acc.seen_authority = true;
    return true;
}

fn apply_h2_pseudo_field(
    name:          const u8[:],
    val:           const u8[:],
    max_uri_bytes: i64,
    acc:           H2PseudoAccum&,
    out_head:      dataplane::ProxyRequestHead&,
) -> bool {
    if name == ":method" {
        guard !acc.seen_method && val.len > 0 && out_head.method.try_set(val) else { return false; }
        acc.seen_method = true;
        return true;
    }
    if name == ":scheme" {
        guard !acc.seen_scheme && val.len > 0 && out_head.scheme.try_set(val) else { return false; }
        acc.seen_scheme = true;
        return true;
    }
    if name == ":authority" {
        return apply_h2_authority_pseudo(val, acc, out_head);
    }
    if name == ":path" {
        let eff_uri = if max_uri_bytes > 0 { min(max_uri_bytes, out_head.uri.cap) } else { out_head.uri.cap };
        guard !acc.seen_path && val.len <= eff_uri && router::is_valid_match_uri(val) &&
            out_head.uri.try_set(val) else {
            return false;
        }
        acc.seen_path = true;
        return true;
    }
    return false;
}

checkfree fn apply_h2_regular_field(
    name:          const u8[:],
    val:           const u8[:],
    max_val_bytes: i64,
    acc:           H2PseudoAccum&,
    out_head:      dataplane::ProxyRequestHead&,
    out_arena:     http::OverflowArena&,
) -> bool {
    if max_val_bytes > 0 && val.len > max_val_bytes {
        return false;
    }
    if is_h2_hop_by_hop_header(name) {
        return true;
    }
    if name.eq_ascii_fold("host") {
        if out_head.host.len == 0 {
            return out_head.host.try_set(val);
        }
        return out_head.host[..].eq_ascii_fold(val);
    }
    if name.eq_ascii_fold("content-length") {
        let cl_u64, ok_cl = val.parse_u64_dec();
        guard ok_cl && cl_u64 <= 0x7FFFFFFFFFFFFFFF else { return false; }
        let cl_i64 = cl_u64 as i64;
        if acc.has_cl && acc.parsed_cl != cl_i64 { return false; }
        acc.has_cl = true;
        acc.parsed_cl = cl_i64;
    }
    return http::append_header_spill(out_head.headers, out_arena, name, val);
}

checkfree fn apply_h2_header_view_entry(
    ev_hdrs:       const http::HeaderView&,
    entry:         http::HeaderEntry,
    max_uri_bytes: i64,
    max_val_bytes: i64,
    acc:           H2PseudoAccum&,
    out_head:      dataplane::ProxyRequestHead&,
    out_arena:     http::OverflowArena&,
) -> bool {
    let hn = http::header_view_name(ev_hdrs, entry);
    let hv = http::header_view_value(ev_hdrs, entry);
    if hn.len > 0 && hn[0] == ':' {
        return apply_h2_pseudo_field(hn, hv, max_uri_bytes, acc, out_head);
    }
    return apply_h2_regular_field(hn, hv, max_val_bytes, acc, out_head, out_arena);
}

// Translates a decoded HTTP/2 `HeaderView` into a protocol-neutral `ProxyRequestHead`
// and overflow header arena (up to 64 KiB), stripping RFC 9113 hop-by-hop fields.
//
// Example:
//   ev_hdrs = [":method": "GET", ":scheme": "https", ":authority": "a.test", ":path": "/x"]
//   returns: true, out_head = { method: "GET", host: "a.test", uri: "/x", body_mode: FixedLength }
fn extract_h2_request_meta(
    ev_hdrs:       const http::HeaderView&,
    client_ip:     const u8[:],
    end_stream:    bool,
    out_head:      dataplane::ProxyRequestHead&,
    out_arena:     http::OverflowArena&,
    max_uri_bytes: i64 = 8192,
    max_val_bytes: i64 = 32768,
) -> bool {
    dataplane::reset_proxy_request_head(out_head);
    http::reset_overflow_arena(out_arena);
    var committed = false;
    defer if !committed {
        dataplane::reset_proxy_request_head(out_head);
        http::reset_overflow_arena(out_arena);
    };

    guard out_head.client_ip.try_set(client_ip) else { return false; }
    var acc = H2PseudoAccum { .. };
    for &entry in ev_hdrs.entries {
        guard apply_h2_header_view_entry(
            ev_hdrs, entry, max_uri_bytes, max_val_bytes, acc, out_head, out_arena,
        ) else {
            return false;
        }
    }
    guard acc.seen_method && acc.seen_scheme && acc.seen_path && out_head.host.len > 0 else {
        return false;
    }
    out_head.keep_alive = true;
    out_head.is_http10 = false;
    out_head.is_ws_upgrade = false;
    if end_stream {
        guard !acc.has_cl || acc.parsed_cl == 0 else { return false; }
        out_head.body_mode = proxy::StreamBodyMode.FixedLength;
        out_head.content_length = 0;
    } else if acc.has_cl {
        out_head.body_mode = proxy::StreamBodyMode.FixedLength;
        out_head.content_length = acc.parsed_cl;
    } else {
        out_head.body_mode = proxy::StreamBodyMode.Chunked;
        out_head.content_length = 0;
    }
    committed = true;
    return true;
}

// ---- H2 Session Wire Draining & TLS App Pumping --------------------------

checkfree fn drain_h2_session_into_slabs(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) -> bool {
    guard slot.h2_sess.slot_idx >= 0 else { return true; }
    w.h2_drain_scratch.clear();
    let n = http2::h2_edge_drain_wire(slot.h2_sess, w.h2_drain_scratch);
    guard n > 0 && n <= w.h2_drain_scratch.len else { return true; }
    let ok = h2_slab_append(
        w, slot.h2_tx_head_slab, slot.h2_tx_tail_slab, slot.h2_tx_bytes, w.h2_drain_scratch[..n],
    );
    w.h2_drain_scratch.clear();
    return ok;
}

fn flush_h2_client_tls_tx(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) -> bool {
    guard dataplane_internal::ensure_conn_client_tls_buf(w, slot) else { return false; }
    let ti = slot.client_tls_buf_idx as i64;
    guard ti >= 0 && ti < w.tls_bufs.len else { return false; }
    let ttx .= w.tls_bufs[ti].tx;
    if slot.client_tls_wire_pending {
        guard dataplane_internal::drain_tls_to_wire_buf(
            slot.client_tls, ttx, w.io_scratch[..], slot.client_tls_wire_pending,
        ) else { return false; }
    }
    return dataplane_internal::flush_raw_wire_buf(slot.client_fd, ttx);
}

fn handle_h2_tls_tx_want_write(
    w:             dataplane::WorkerRuntime&,
    slot:          dataplane::ConnSlot&,
    wn:            i64,
    batch_written: i64&,
) -> i32 {
    let ti = slot.client_tls_buf_idx as i64;
    guard ti >= 0 && ti < w.tls_bufs.len else { return -1; }
    let ttx .= w.tls_bufs[ti].tx;
    if slot.client_tls_wire_pending && (ttx.cap - ttx.len) >= 17000 {
        guard dataplane_internal::drain_tls_to_wire_buf(
            slot.client_tls, ttx, w.io_scratch[..], slot.client_tls_wire_pending,
        ) else { return -1; }
        if wn > 0 { return 1; }
    }
    guard flush_h2_client_tls_tx(w, slot) else { return -1; }
    batch_written = 0;
    return if ttx.len > 0 || wn == 0 { 0 } else { 1 };
}

abortfree fn spill_h2_drain_tail(
    w:         dataplane::WorkerRuntime&,
    slot:      dataplane::ConnSlot&,
    off:       i64,
    n:         i64,
    ttx_empty: bool,
) -> bool {
    guard off >= 0 && off < n && n <= w.h2_drain_scratch.len else { return true; }
    guard h2_slab_append(
        w, slot.h2_tx_head_slab, slot.h2_tx_tail_slab, slot.h2_tx_bytes, w.h2_drain_scratch[off..n],
    ) else { return false; }
    if ttx_empty {
        slot.h2_needs_step = true;
    }
    return true;
}

fn step_h2_tls_app_write(
    w:             dataplane::WorkerRuntime&,
    slot:          dataplane::ConnSlot&,
    chunk:         const u8[:],
    batch_written: i64&,
    out_wn:        i64&,
) -> i32 {
    let wn, st = tls::tls_endpoint_write_app(slot.client_tls, chunk);
    out_wn = wn;
    if wn > 0 {
        slot.client_tls_wire_pending = true;
        batch_written += wn;
    }
    guard dataplane_internal::is_tls_rx_recoverable(st) else { return -1; }
    if st == tls::TlsBackendStatus.WantWrite || wn == 0 {
        let ww = handle_h2_tls_tx_want_write(w, slot, wn, batch_written);
        if ww <= 0 { return if ww < 0 { -1 } else { 0 }; }
        return 2;
    }
    guard st == tls::TlsBackendStatus.Ok else { return -1; }
    if batch_written >= H2_TLS_APP_TX_SOFT_CAP {
        guard flush_h2_client_tls_tx(w, slot) else { return -1; }
        batch_written = 0;
        if dataplane_internal::tls_side_tx_len(w, slot.client_tls_buf_idx) > 0 { return 0; }
    }
    return 1;
}

fn prepare_h2_client_tls_tx(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) -> bool {
    guard dataplane_internal::ensure_conn_client_tls_buf(w, slot) else { return false; }
    if dataplane_internal::tls_side_tx_len(w, slot.client_tls_buf_idx) > 0 {
        return flush_h2_client_tls_tx(w, slot);
    }
    return true;
}

fn pump_h2_direct_scratch_to_tls(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) -> bool {
    w.h2_drain_scratch.clear();
    let n = if slot.h2_sess.slot_idx >= 0 {
        http2::h2_edge_drain_wire(slot.h2_sess, w.h2_drain_scratch)
    } else {
        0
    };
    defer w.h2_drain_scratch.clear();
    if n <= 0 || n > w.h2_drain_scratch.len {
        if !slot.client_tls_wire_pending &&
           dataplane_internal::tls_side_tx_len(w, slot.client_tls_buf_idx) == 0 {
            return true;
        }
        return flush_h2_client_tls_tx(w, slot);
    }
    guard prepare_h2_client_tls_tx(w, slot) else { return false; }
    var off:           i64 = 0;
    var batch_written: i64 = 0;
    for _ in H2_TX_SLAB_PUMP_ITERS {
        let scratch_len = w.h2_drain_scratch.len;
        guard off >= 0 && off < n && n <= scratch_len else { break; }
        var wn: i64 = 0;
        let rc = step_h2_tls_app_write(w, slot, w.h2_drain_scratch[off..n], batch_written, wn);
        if wn > 0 { off += wn; }
        guard rc >= 0 else { return false; }
        if rc == 0 { break; }
    }
    let ttx_empty = dataplane_internal::tls_side_tx_len(w, slot.client_tls_buf_idx) == 0;
    guard spill_h2_drain_tail(w, slot, off, n, ttx_empty) else { return false; }
    return flush_h2_client_tls_tx(w, slot);
}

fn pump_h2_tx_to_tls(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) -> bool {
    if slot.h2_tx_bytes == 0 {
        return pump_h2_direct_scratch_to_tls(w, slot);
    }
    guard drain_h2_session_into_slabs(w, slot) else { return false; }
    if slot.h2_tx_bytes == 0 && !slot.client_tls_wire_pending &&
        dataplane_internal::tls_side_tx_len(w, slot.client_tls_buf_idx) == 0 {
        return true;
    }
    guard prepare_h2_client_tls_tx(w, slot) else { return false; }
    var pumped_all = true;
    var batch_written: i64 = 0;
    for _ in H2_TX_SLAB_PUMP_ITERS {
        let chunk = if slot.h2_tx_bytes > 0 { h2_slab_peek(w, slot.h2_tx_head_slab) } else { "" };
        if chunk.len == 0 {
            pumped_all = false;
            break;
        }
        var wn: i64 = 0;
        let rc = step_h2_tls_app_write(w, slot, chunk, batch_written, wn);
        if wn > 0 {
            h2_slab_consume(w, slot.h2_tx_head_slab, slot.h2_tx_tail_slab, slot.h2_tx_bytes, wn);
        }
        guard rc >= 0 else { return false; }
        if rc == 0 {
            pumped_all = false;
            break;
        }
    }
    guard flush_h2_client_tls_tx(w, slot) else { return false; }
    if pumped_all && slot.h2_tx_bytes > 0 &&
       dataplane_internal::tls_side_tx_len(w, slot.client_tls_buf_idx) == 0 {
        slot.h2_needs_step = true;
    }
    return true;
}

abortfree fn h2_conn_has_ingress_backpressure(w: const dataplane::WorkerRuntime&, conn_idx: i32) -> bool {
    let ci: i64 = conn_idx;
    guard ci >= 0 && ci < w.conns.len && w.conns[ci].in_use else { return false; }
    guard w.conns[ci].h2_req_body_streams > 0 else { return false; }
    var cur = w.conns[ci].h2_stream_head;
    for _ in w.h2_streams.len {
        guard cur >= 0 && cur < w.h2_streams.len else { break; }
        let hs .= w.h2_streams[cur];
        if hs.in_use && hs.req_body_bytes >= H2_MAX_REQ_STAGING_PRESSURE {
            return true;
        }
        cur = hs.next_on_conn;
    }
    return false;
}
