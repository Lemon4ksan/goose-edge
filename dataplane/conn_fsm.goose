// SPDX-License-Identifier: Apache-2.0

// Public connection-level helpers: PROXY v2 encoder, retry target selection, and poll state.
namespace dataplane;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.3.0";
import router.router;
import state.state;
import .types;
import .proxy_core_internal;
import .runtime_types;
import .runtime_internal;
import .conn_io_internal;

namespace core = wing_core;
namespace proxy = wing_proxy;
namespace rfc = wing_rfc;

// Selects an untried healthy target in `slot.pool_idx` for a retry after connect failure.
fn select_retry_upstream_target(
    w:      WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    slot:   ConnSlot&,
    now_ns: u64,
) -> bool {
    let _ = now_ns;
    let pi = slot.pool_idx as i64;
    let ri = slot.route_idx as i64;
    guard !slot.indices_orphaned && pi >= 0 && pi < snap.pools.len &&
        ri >= 0 && ri < snap.routes.len else {
        return false;
    }
    let pool_cfg .= snap.pools[pi];
    let route_cfg .= snap.routes[ri];
    let worker_cap = dataplane_internal::calc_worker_target_cap(
        pool_cfg.max_conns_per_target, snap.runtime.workers,
    );
    guard dataplane_internal::has_selectable_target_masked(
        pool_cfg.cluster, slot.tried_target_mask, worker_cap,
    ) else { return false; }

    let bi = slot.h1_buf_idx as i64;
    guard bi >= 0 && bi < w.h1_bufs.len else { return false; }
    let h1 .= w.h1_bufs[bi];
    let raw_path, raw_query, has_q = h1.req_head.uri[..].split_once_byte('?');
    var rewritten_uri: u8[..2048] = [];
    guard router::rewrite_route_uri(
        raw_path, raw_query, has_q, route_cfg.strip_prefix[..], rewritten_uri,
    ) else { return false; }

    var hash_key: u8[..256] = [];
    if pool_cfg.cluster.policy == proxy::LbPolicy.ConsistentHash {
        let _ = router::extract_hash_key(
            pool_cfg.hash_key, h1.req_head.client_ip[..],
            h1.req_head.uri[..], h1.req_head.headers, hash_key,
        );
    }

    let fallback_scheme: const u8[:] = if slot.has_client_tls { "https" } else { "http" };
    let eff_scheme = if h1.req_head.scheme.len > 0 {
        h1.req_head.scheme[..]
    } else {
        fallback_scheme
    };
    let pol = dataplane_internal::RouteSerializePolicy {
        preserve_host:      route_cfg.preserve_host,
        trust_incoming_xff: snap.runtime.trust_xff,
        allow_ws:           slot.is_ws_upgrade,
        max_conns_per_t:    worker_cap,
        via_name:           dataplane_internal::resolve_via_name(snap),
    };
    var new_head: u8[>..] = [];
    let empty_spill = dataplane_internal::SpillSliceView { .. };
    let new_idx, prep_st = dataplane_internal::select_and_serialize_upstream_head(
        pool_cfg.cluster, pol, slot.tried_target_mask, worker_cap,
        h1.req_head, empty_spill, rewritten_uri[..],
        slot.client_ip[..], eff_scheme, hash_key[..], new_head,
    );
    let new_idx_i: i64 = new_idx;
    guard prep_st == rfc::STATUS_OK && new_idx_i >= 0 && new_idx_i < pool_cfg.target_ids.len else {
        return false;
    }
    guard h1.upstream_tx.try_set(new_head[..]) else {
        proxy::release_upstream_connection(pool_cfg.cluster, new_idx);
        return false;
    }
    dataplane_internal::commit_retry_upstream_target(w, pool_cfg, slot, new_idx);
    return true;
}

// Appends a HAProxy PROXY Protocol v2 header (IPv4 TCP, IPv6 TCP, or LOCAL fallback) into `out`.
// Rolls back `out.len` on capacity overflow.
//
// Example:
//   client_ip = "203.0.113.10", dst_port = 1080
//   returns: true (appends 28-byte IPv4 PROXY v2 header to `out`)
fn encode_proxy_protocol_v2(client_ip: const u8[:], dst_port: u16, out: u8[..16384]&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    guard out.try_append(PROXY_V2_SIG[..]) else { return false; }
    let ip, ok_ip = core::parse_ip_addr(client_ip);
    if ok_ip && ip.family == core::IpFamily.V4 {
        let local4: u8[4] = [127, 0, 0, 1];
        guard out.try_push(0x21) && out.try_push(0x11) &&
            dataplane_internal::try_push_be_u16(out, 12) &&
            out.try_append(ip.bytes[..4]) && out.try_append(local4[..]) &&
            dataplane_internal::try_push_be_u16(out, 0) &&
            dataplane_internal::try_push_be_u16(out, dst_port) else {
            return false;
        }
        committed = true;
        return true;
    }
    if ok_ip && ip.family == core::IpFamily.V6 {
        let local6: u8[16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        guard out.try_push(0x21) && out.try_push(0x21) &&
            dataplane_internal::try_push_be_u16(out, 36) &&
            out.try_append(ip.bytes[..16]) && out.try_append(local6[..]) &&
            dataplane_internal::try_push_be_u16(out, 0) &&
            dataplane_internal::try_push_be_u16(out, dst_port) else {
            return false;
        }
        committed = true;
        return true;
    }
    guard out.try_push(0x20) && out.try_push(0x00) &&
        dataplane_internal::try_push_be_u16(out, 0) else {
        return false;
    }
    committed = true;
    return true;
}

// Returns desired Poller interest mask for the client socket of `slot`.
fn desired_client_poll_interest(w: const WorkerRuntime&, slot: const ConnSlot&) -> core::PollInterest {
    let want_write = dataplane_internal::slot_has_client_tx_pending(w, slot);
    let bi = slot.h1_buf_idx as i64;
    let crx_room = bi < 0 || bi >= w.h1_bufs.len || w.h1_bufs[bi].client_rx.len < w.h1_bufs[bi].client_rx.cap;
    let want_read = !slot.client_eof &&
        dataplane_internal::stage_pumps_client_rx(slot.stage) &&
        crx_room &&
        (!slot.has_client_tls || dataplane_internal::tls_side_rx_has_room(w, slot.client_tls_buf_idx));
    if want_read && want_write { return core::PollInterest.ReadWrite; }
    if want_read { return core::PollInterest.Read; }
    if want_write { return core::PollInterest.Write; }
    return core::PollInterest.None;
}

// Returns true when `slot` has buffered local work or state progression without waiting on I/O.
fn conn_slot_has_pending_local_work(w: const WorkerRuntime&, slot: const ConnSlot&) -> bool {
    if slot.stage == ConnStage.ConnectUpstream && slot.upstream_fd < 0 {
        return true;
    }
    let bi = slot.h1_buf_idx as i64;
    if slot.stage == ConnStage.KeepAliveIdle &&
        bi >= 0 && bi < w.h1_bufs.len && w.h1_bufs[bi].client_rx.len > 0 {
        return true;
    }
    let c_pending = dataplane_internal::slot_has_client_tx_pending(w, slot);
    if slot.stage == ConnStage.Closing {
        return !c_pending;
    }
    if dataplane_internal::slot_tls_has_pending_local_work(w, slot) {
        return true;
    }
    return dataplane_internal::relay_buffers_have_local_work(w, slot, c_pending);
}
