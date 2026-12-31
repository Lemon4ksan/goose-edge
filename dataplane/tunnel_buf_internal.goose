// SPDX-License-Identifier: Apache-2.0

// Lazy directional 16 KiB buffer helpers for L4 TCP streams and SNI passthrough tunnels.
namespace dataplane_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import .types;
import .runtime_types;
import .runtime_buffers_internal;

namespace core = wing_core;
namespace net = wing_net;

fn free_tcp_tunnel_bufs(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) {
    if slot.tcp_c2u_buf_idx >= 0 { free_stream_io_buf(w, slot.tcp_c2u_buf_idx); }
    if slot.tcp_u2c_buf_idx >= 0 { free_stream_io_buf(w, slot.tcp_u2c_buf_idx); }
}

abortfree fn tcp_dir_buf_len(w: const dataplane::WorkerRuntime&, idx: i32) -> i64 {
    let bi = idx as i64;
    guard bi >= 0 && bi < w.io_16k_bufs.len else { return 0; }
    return w.io_16k_bufs[bi].data.len;
}

abortfree fn tcp_c2u_pending_len(w: const dataplane::WorkerRuntime&, slot: const dataplane::ConnSlot&) -> i64 {
    var total = tcp_dir_buf_len(w, slot.tcp_c2u_buf_idx);
    guard slot.stage == dataplane::ConnStage.WsTunnel else { return total; }
    let b4 = slot.head_4k_buf_idx as i64;
    if b4 >= 0 && b4 < w.head_4k_bufs.len {
        total = goose_core::add_sat_i64(total, w.head_4k_bufs[b4].data.len);
    }
    let b64 = slot.head_64k_buf_idx as i64;
    if b64 >= 0 && b64 < w.head_64k_bufs.len {
        total = goose_core::add_sat_i64(total, w.head_64k_bufs[b64].data.len);
    }
    return total;
}

checkfree fn append_tcp_dir_buf(
    w:       dataplane::WorkerRuntime&,
    idx_ref: i32&,
    data:    const u8[:],
) -> bool {
    guard data.len > 0 else { return true; }
    if idx_ref < 0 || idx_ref >= w.io_16k_bufs.len {
        let idx, ok = alloc_stream_io_buf(w);
        guard ok else { return false; }
        idx_ref = idx;
    }
    let bi = idx_ref as i64;
    guard bi >= 0 && bi < w.io_16k_bufs.len else { return false; }
    return w.io_16k_bufs[bi].data.try_append(data);
}

fn flush_plain_buf_tracked<B>(
    fd:        i64,
    buf:       B&,
    wrote_any: bool&,
    moved:     bool&,
) -> i64, bool {
    var added: i64 = 0;
    for _ in 4 {
        if buf.len == 0 { return added, true; }
        let n = net::tcp_send(fd, buf[..]);
        if n > 0 {
            buf.compact_wire_buffer(n);
            wrote_any = true;
            added += n;
            moved = true;
            continue;
        }
        return added, n == -2;
    }
    return added, true;
}

fn flush_tcp_dir_buf(
    w:         dataplane::WorkerRuntime&,
    fd:        i64,
    idx_ref:   i32&,
    wrote_any: bool&,
    moved:     bool&,
) -> i64, bool {
    let bi = idx_ref as i64;
    guard bi >= 0 && bi < w.io_16k_bufs.len else {
        idx_ref = -1;
        return 0, true;
    }
    let buf .= w.io_16k_bufs[bi].data;
    let added, ok = flush_plain_buf_tracked(fd, buf, wrote_any, moved);
    let empty = buf.len == 0;
    guard ok else { return added, false; }
    if empty {
        free_stream_io_buf(w, idx_ref);
    }
    return added, true;
}

fn flush_tcp_head_buf(
    w:     dataplane::WorkerRuntime&,
    slot:  dataplane::ConnSlot&,
    moved: bool&,
) -> bool {
    let b4 = slot.head_4k_buf_idx as i64;
    if b4 >= 0 && b4 < w.head_4k_bufs.len {
        let buf4 .= w.head_4k_bufs[b4].data;
        let _, ok4 = flush_plain_buf_tracked(slot.upstream_fd, buf4, slot.upstream_wrote_any, moved);
        let empty4 = buf4.len == 0;
        guard ok4 else { return false; }
        if empty4 {
            free_head_4k_buf(w, slot.head_4k_buf_idx);
        }
        if slot.head_4k_buf_idx >= 0 { return true; }
    }
    let b64 = slot.head_64k_buf_idx as i64;
    if b64 >= 0 && b64 < w.head_64k_bufs.len {
        let buf64 .= w.head_64k_bufs[b64].data;
        let _, ok64 = flush_plain_buf_tracked(slot.upstream_fd, buf64, slot.upstream_wrote_any, moved);
        let empty64 = buf64.len == 0;
        guard ok64 else { return false; }
        if empty64 {
            free_head_64k_buf(w, slot.head_64k_buf_idx);
        }
    }
    return true;
}
