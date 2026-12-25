// SPDX-License-Identifier: Apache-2.0

// Public HTTP/3 listener attachment and active connection telemetry for worker event loops.
namespace dataplane;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.5.0";
import config.config;
import state.state;
import .types;
import .runtime_types;
import .runtime_internal;
import .h3_slot_internal;

namespace core = wing_core;
namespace net = wing_net;
namespace quic = wing_quic;

// Binds an opened dual-stack UDP socket to a QUIC server endpoint on `w.poller`.
fn worker_attach_h3_listener(
    w:            WorkerRuntime&,
    snap:         const state::RuntimeSnapshot&,
    udp_fd:       i64,
    listener_idx: i32,
) -> bool {
    guard udp_fd > 0 && listener_idx >= 0 && listener_idx < snap.listeners.len else {
        return false;
    }
    guard listener_idx < config::MAX_LISTENERS else { return false; }
    let lcfg .= snap.listeners[listener_idx];
    guard config::listener_allows_h3(lcfg, listener_idx, snap.extra_sni_certs[..]) else {
        return false;
    }
    for &existing in w.h3_listeners {
        if existing.in_use && existing.listener_idx == listener_idx {
            return false;
        }
    }
    guard net::tcp_set_nonblocking(udp_fd, true) else { return false; }

    var ep = quic::quic_server_open(
        dataplane_internal::H3_ALPN_WIRE,
        dataplane_internal::H3_MAX_CONNS_PER_LISTENER,
        dataplane_internal::H3_IDLE_TIMEOUT_MS,
    );
    guard ep.slot_idx >= 0 else { return false; }

    let ep_slot = w.h3_listeners.len as i32;
    var slot = H3ListenerSlot {
        in_use:       true,
        listener_idx: listener_idx,
        udp_fd:       udp_fd,
        ep:           ep,
        ..
    };
    let _ = slot.listener_name.try_set(lcfg.name[..]);
    let tag = ((ep_slot as u64) << 3) | POLL_TAG_H3;
    if !dataplane_internal::sync_one_poll_fd(
        w.epoll_fd, slot.udp_fd, tag, core::PollInterest.Read,
        slot.udp_poll_registered, slot.udp_poll_interest,
    ) {
        quic::quic_server_close(slot.ep);
        return false;
    }
    w.h3_listeners.push(slot);
    return true;
}

// Returns the count of HTTP/3 connections with active streams or unsent control bytes.
fn count_inflight_h3_conns(w: const WorkerRuntime&) -> i32 {
    var total: i32 = 0;
    for &c in w.h3_conns {
        guard c.in_use else { continue; }
        let has_uni_pending = (c.ctrl_tx_off < c.ctrl_tx.len) ||
            (c.qenc_tx_off < c.qenc_tx.len) ||
            (c.qdec_tx_off < c.qdec_tx.len);
        if c.active_streams > 0 || has_uni_pending {
            total += 1;
        }
    }
    return total;
}
