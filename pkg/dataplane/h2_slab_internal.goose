// SPDX-License-Identifier: Apache-2.0

// Internal HTTP/2 4 KiB slab FIFO, RFC 9113 header translation, and session wire draining.
namespace dataplane_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import pkg.config.config;
import pkg.router.router;
import pkg.state.state;
import .types;
import .runtime_types;
import .conn_io_internal;

const H2_STREAM_MAX_PER_WORKER:      i64 = 1024;
const H2_SLAB_BYTES:                 i64 = 4096;
const H2_MAX_REQ_STAGING_PRESSURE:   i64 = 32768;
const H2_MAX_CONN_TX_SLAB_BYTES:     i64 = 262144;
const H2_MAX_WORKER_TX_SLABS:        i64 = 4096;
const H2_TX_SLAB_PUMP_ITERS:         i64 = 16;
const H2_DEFAULT_CLIENT_READ_MS:     u64 = 15000;
const H2_DEFAULT_CLOSING_MS:         u64 = 5000;
const H2_MAX_UPSTREAM_HEADER_BYTES:  i64 = 16384;
const H2_MAX_EVENTS_PER_TICK:        i64 = 64;
const H2_CHUNK_PREFIX_RESERVE:       i64 = 16;
const H2_CHUNK_EOF_LEN:              i64 = 5;
const H2_TLS_APP_TX_SOFT_CAP:        i64 = 16384;
const H2_TLS_WIRE_CHUNK:             i64 = 8192;
const H2_TLS_HANDSHAKE_STEP_ITERS:   i64 = 6;
const H2_MAX_HEADER_FRAMES_PER_HEAD: i64 = 6;
const H2_CRLF_TERM_LEN:              i64 = 4;

enum H2RespFinishPolicy {
    EmptyBody,
    StreamBody,
}

enum H2RxPressure {
    Normal,
    Backpressured,
}

// ---- Shared 4 KiB Linked Slab FIFO (Worker-Owned) ------------------------

fn alloc_h2_slab(w: dataplane::WorkerRuntime&) -> i32, bool {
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

fn free_h2_slab_chain(
    w:     dataplane::WorkerRuntime&,
    head:  i32&,
    tail:  i32&,
    bytes: i64&,
) {
    var cur = head;
    while cur >= 0 && cur < w.h2_slab_meta.len && cur < w.h2_slab_data.len {
        let ci: i64 = cur;
        let nxt = w.h2_slab_meta[ci].next;
        core::secure_zeroize_slice(w.h2_slab_data[ci].bytes[..]);
        w.h2_slab_meta[ci] = dataplane::H2TxSlabMeta { .. };
        w.free_h2_slabs.push(cur);
        cur = nxt;
    }
    head = -1;
    tail = -1;
    bytes = 0;
}

fn rollback_h2_slab_append(
    w:           dataplane::WorkerRuntime&,
    head:        i32&,
    tail:        i32&,
    total:       i64&,
    saved_head:  i32,
    saved_tail:  i32,
    saved_total: i64,
    saved_pos:   u16,
) {
    let sti: i64 = saved_tail;
    if sti >= 0 && sti < w.h2_slab_meta.len {
        var extra_head = w.h2_slab_meta[sti].next;
        w.h2_slab_meta[sti].next = -1;
        w.h2_slab_meta[sti].tail = saved_pos;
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

fn ensure_h2_tail_slab(
    w:    dataplane::WorkerRuntime&,
    head: i32&,
    tail: i32&,
) -> bool {
    let ti: i64 = tail;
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

fn h2_slab_append(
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
    let sti:       i64 = saved_tail;
    let saved_pos: u16 = if sti >= 0 && sti < w.h2_slab_meta.len { w.h2_slab_meta[sti].tail } else { 0 };
    var off: i64 = 0;
    while off >= 0 && off < src.len {
        if !ensure_h2_tail_slab(w, head, tail) {
            rollback_h2_slab_append(
                w, head, tail, total, saved_head, saved_tail, saved_total, saved_pos,
            );
            return false;
        }
        let nti: i64 = tail;
        guard nti >= 0 && nti < w.h2_slab_meta.len && nti < w.h2_slab_data.len else { return false; }
        let m .= w.h2_slab_meta[nti];
        let d .= w.h2_slab_data[nti];
        let t_off: i64 = m.tail;
        guard t_off >= 0 && t_off < H2_SLAB_BYTES else { return false; }
        let take = min(H2_SLAB_BYTES - t_off, src.len - off);
        guard take > 0 && t_off + take <= H2_SLAB_BYTES && off + take <= src.len else {
            return false;
        }
        let dst = d.bytes[t_off..H2_SLAB_BYTES];
        let src_s = src[off..];
        guard take <= dst.len && take <= src_s.len else { return false; }
        for i in take {
            dst[i] = src_s[i];
        }
        m.tail = (t_off + take) as u16;
        total = core::add_sat_i64(total, take);
        off += take;
    }
    return true;
}

inline fn h2_conn_has_tx_backpressure(slot: const dataplane::ConnSlot&) -> bool {
    return slot.h2_tx_bytes >= H2_MAX_CONN_TX_SLAB_BYTES;
}

fn h2_slab_peek(w: const dataplane::WorkerRuntime&, head: i32) -> const u8[:] {
    let hi: i64 = head;
    guard hi >= 0 && hi < w.h2_slab_meta.len && hi < w.h2_slab_data.len else { return ""; }
    let m .= w.h2_slab_meta[hi];
    let h: i64 = m.head;
    let t: i64 = m.tail;
    guard h >= 0 && t > h && t <= H2_SLAB_BYTES else { return ""; }
    return w.h2_slab_data[hi].bytes[h..t];
}

fn h2_slab_consume(
    w:     dataplane::WorkerRuntime&,
    head:  i32&,
    tail:  i32&,
    total: i64&,
    n:     i64,
) {
    var rem = n;
    while rem > 0 {
        let cur = head;
        let ci: i64 = cur;
        guard ci >= 0 && ci < w.h2_slab_meta.len && ci < w.h2_slab_data.len else { break; }
        let mh: i64 = w.h2_slab_meta[ci].head;
        let mt: i64 = w.h2_slab_meta[ci].tail;
        let avail = max(0, mt - mh);
        let take = min(avail, rem);
        w.h2_slab_meta[ci].head = (mh + take) as u16;
        total = core::sub_sat_i64(total, take);
        rem -= take;
        if w.h2_slab_meta[ci].head >= w.h2_slab_meta[ci].tail {
            let nxt = w.h2_slab_meta[ci].next;
            core::secure_zeroize_slice(w.h2_slab_data[ci].bytes[..]);
            w.h2_slab_meta[ci] = dataplane::H2TxSlabMeta { .. };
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

fn apply_h2_authority_pseudo(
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
    name:     const u8[:],
    val:      const u8[:],
    acc:      H2PseudoAccum&,
    out_head: dataplane::ProxyRequestHead&,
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
        guard !acc.seen_path && router::is_valid_match_uri(val) && out_head.uri.try_set(val) else {
            return false;
        }
        acc.seen_path = true;
        return true;
    }
    return false;
}

fn apply_h2_regular_field(
    name:      const u8[:],
    val:       const u8[:],
    acc:       H2PseudoAccum&,
    out_head:  dataplane::ProxyRequestHead&,
    out_arena: http::OverflowArena&,
) -> bool {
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

fn apply_h2_header_view_entry(
    ev_hdrs:   const http::HeaderView&,
    entry:     http::HeaderEntry,
    acc:       H2PseudoAccum&,
    out_head:  dataplane::ProxyRequestHead&,
    out_arena: http::OverflowArena&,
) -> bool {
    let hn = http::header_view_name(ev_hdrs, entry);
    let hv = http::header_view_value(ev_hdrs, entry);
    if hn.len > 0 && hn[0] == ':' {
        return apply_h2_pseudo_field(hn, hv, acc, out_head);
    }
    return apply_h2_regular_field(hn, hv, acc, out_head, out_arena);
}

// Translates a decoded HTTP/2 `HeaderView` into a protocol-neutral `ProxyRequestHead`
// and overflow header arena (up to 64 KiB), stripping RFC 9113 hop-by-hop fields.
//
// Example:
//   ev_hdrs = [":method": "GET", ":scheme": "https", ":authority": "a.test", ":path": "/x"]
//   returns: true, out_head = { method: "GET", host: "a.test", uri: "/x", body_mode: FixedLength }
fn extract_h2_request_meta(
    ev_hdrs:    const http::HeaderView&,
    client_ip:  const u8[:],
    end_stream: bool,
    out_head:   dataplane::ProxyRequestHead&,
    out_arena:  http::OverflowArena&,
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
        guard apply_h2_header_view_entry(ev_hdrs, entry, acc, out_head, out_arena) else {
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

fn drain_h2_session_into_slabs(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) -> bool {
    guard slot.h2_sess.slot_idx >= 0 else { return true; }
    w.h2_drain_scratch.clear();
    let n = http2::h2_edge_drain_wire(slot.h2_sess, w.h2_drain_scratch);
    guard n > 0 else { return true; }
    let ok = h2_slab_append(
        w, slot.h2_tx_head_slab, slot.h2_tx_tail_slab, slot.h2_tx_bytes, w.h2_drain_scratch[..n],
    );
    core::secure_zeroize_slice(w.h2_drain_scratch[..]);
    w.h2_drain_scratch.clear();
    return ok;
}

fn pump_one_h2_tx_slab_to_tls(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) -> i32 {
    guard dataplane_internal::drain_tls_to_wire_buf(slot.client_tls, slot.client_tls_tx) else { return -1; }
    guard dataplane_internal::flush_raw_wire_buf(slot.client_fd, slot.client_tls_tx) else { return -1; }
    guard slot.client_tls_tx.len == 0 && slot.h2_tx_bytes > 0 else { return 0; }
    let chunk = h2_slab_peek(w, slot.h2_tx_head_slab);
    guard chunk.len > 0 else { return 0; }
    let wn, st = tls::tls_endpoint_write_app(slot.client_tls, chunk);
    if wn > 0 {
        h2_slab_consume(w, slot.h2_tx_head_slab, slot.h2_tx_tail_slab, slot.h2_tx_bytes, wn);
    }
    if st == tls::TlsBackendStatus.WantWrite || wn == 0 {
        return 0;
    }
    return if st == tls::TlsBackendStatus.Ok { 1 } else { -1 };
}

fn pump_h2_tx_to_tls(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) -> bool {
    guard drain_h2_session_into_slabs(w, slot) else { return false; }
    var iters: i64 = 0;
    while iters < H2_TX_SLAB_PUMP_ITERS {
        let rc = pump_one_h2_tx_slab_to_tls(w, slot);
        if rc < 0 { return false; }
        if rc == 0 { break; }
        iters = core::add_sat_i64(iters, 1);
    }
    guard dataplane_internal::drain_tls_to_wire_buf(slot.client_tls, slot.client_tls_tx) else { return false; }
    guard dataplane_internal::flush_raw_wire_buf(slot.client_fd, slot.client_tls_tx) else { return false; }
    if iters == H2_TX_SLAB_PUMP_ITERS && slot.h2_tx_bytes > 0 && slot.client_tls_tx.len == 0 {
        slot.h2_needs_step = true;
    }
    return true;
}

fn h2_conn_has_ingress_backpressure(w: const dataplane::WorkerRuntime&, conn_idx: i32) -> bool {
    for &hs in w.h2_streams {
        guard hs.in_use && hs.conn_idx == conn_idx else { continue; }
        if hs.req_body_bytes >= H2_MAX_REQ_STAGING_PRESSURE {
            return true;
        }
    }
    return false;
}
