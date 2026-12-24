// SPDX-License-Identifier: Apache-2.0

// Dedicated L4 tunnel buffer helpers for TCP streams and SNI passthrough connections.
namespace dataplane_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.5.0";
import .types;
import .runtime_types;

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
