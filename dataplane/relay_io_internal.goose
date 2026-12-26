// SPDX-License-Identifier: Apache-2.0

// Generic relay-buffer drain helpers shared by HTTP/1 relay and L4 tunnel stages.
namespace dataplane_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import wing from "github.com/Lemon4ksan/goose-wing@v0.7.0";
import .types;
import .runtime_types;

namespace core = wing_core;
namespace proxy = wing_proxy;

fn drain_relay_to_upstream_buf<B>(
    rel: proxy::StreamRelayState&,
    utx: B&,
) -> bool {
    for _ in 2 {
        let d = proxy::relay_drain_to_upstream(rel);
        let space = utx.cap - utx.len;
        if d.len == 0 || space <= 0 {
            break;
        }
        let step = min(d.len, space);
        guard step > 0 && step <= d.len else { break; }
        guard utx.try_append(d[..step]) else { return false; };
        let _ = proxy::relay_advance_upstream(rel, step);
    }
    return true;
}

fn drain_relay_to_upstream_tx(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) -> bool {
    let ri = slot.relay_buf_idx as i64;
    guard ri >= 0 && ri < w.relay_bufs.len else { return true; }
    let tbi = slot.tunnel_buf_idx as i64;
    if tbi >= 0 && tbi < w.tunnel_bufs.len {
        return drain_relay_to_upstream_buf(
            w.relay_bufs[ri], w.tunnel_bufs[tbi].upstream_tx,
        );
    }
    let bi = slot.h1_buf_idx as i64;
    guard bi >= 0 && bi < w.h1_bufs.len else { return true; }
    return drain_relay_to_upstream_buf(w.relay_bufs[ri], w.h1_bufs[bi].upstream_tx);
}

fn drain_relay_to_client_buf<B>(
    rel:   proxy::StreamRelayState&,
    ctx:   B&,
    added: i64&,
) -> bool {
    for _ in 2 {
        let d = proxy::relay_drain_to_client(rel);
        let space = ctx.cap - ctx.len;
        if d.len == 0 || space <= 0 {
            break;
        }
        let step = min(d.len, space);
        guard step > 0 && step <= d.len else { break; }
        guard ctx.try_append(d[..step]) else { return false; };
        added += step;
        let _ = proxy::relay_advance_client(rel, step);
    }
    return true;
}

fn drain_relay_to_client_tx(w: dataplane::WorkerRuntime&, slot: dataplane::ConnSlot&) -> bool {
    let ri = slot.relay_buf_idx as i64;
    guard ri >= 0 && ri < w.relay_bufs.len else { return true; }
    var added: i64 = 0;
    let tbi = slot.tunnel_buf_idx as i64;
    let ok = if tbi >= 0 && tbi < w.tunnel_bufs.len {
        drain_relay_to_client_buf(
            w.relay_bufs[ri], w.tunnel_bufs[tbi].client_tx, added,
        )
    } else {
        let bi = slot.h1_buf_idx as i64;
        if bi >= 0 && bi < w.h1_bufs.len {
            drain_relay_to_client_buf(w.relay_bufs[ri], w.h1_bufs[bi].client_tx, added)
        } else {
            true
        }
    };
    if added > 0 {
        slot.bytes_sent = goose_core::add_sat_u64(slot.bytes_sent, added as u64);
    }
    return ok;
}
