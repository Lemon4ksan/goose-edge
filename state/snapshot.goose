// SPDX-License-Identifier: Apache-2.0

// Public immutable worker RuntimeSnapshot builder, wire encoder, and decoder for goose-edge.
namespace state;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.5.0";
import .types;
import .spsc;
import .snapshot_wire_internal;

namespace core = wing_core;
namespace server = wing_server;

// Builds an immutable worker `RuntimeSnapshot` from `st` and populates `out.sni`
// in the calling thread's SNI arena.
fn build_runtime_snapshot(st: const CoordinatorState&, out: RuntimeSnapshot&) -> bool {
    zeroize_runtime_snapshot(out);
    var committed = false;
    defer if !committed { zeroize_runtime_snapshot(out); };

    out.config_version = st.config_version;
    out.topology_version = st.topology_version;
    out.health_version = st.health_version;
    out.is_draining = st.is_draining;
    out.runtime = st.runtime;
    out.maintenance_html = st.maintenance_html;
    if st.acme.enabled && st.acme.storage_dir.len > 0 {
        guard out.acme_storage_dir.try_set(st.acme.storage_dir[..]) else { return false; }
    }
    out.acme_challenges = st.acme_challenges;

    for &l in st.listeners {
        out.listeners.push(l);
    }
    for &ex in st.extra_sni_certs {
        out.extra_sni_certs.push(ex);
    }
    for &pt in st.sni_passthrough {
        out.sni_passthrough.push(pt);
    }
    for &p in st.pools {
        out.pools.push(SnapshotPool {
            name:                 p.name,
            cluster:              p.cluster,
            target_ids:           p.target_ids,
            hash_key:             p.hash_key,
            max_conns_per_target: p.max_conns_per_target,
            timeouts:             p.timeouts,
            health_check:         p.health_check,
            outlier_detection:    p.outlier_detection,
            retry_budget:         p.retry_budget,
        });
    }
    for &rt in st.routes {
        out.routes.push(rt);
    }
    guard state_internal::resolve_snapshot_route_pools(out) else { return false; }

    for &sc in st.sni_certs {
        out.sni_certs.push(sc);
    }
    for &am in st.acme_alpn_certs {
        out.acme_alpn_certs.push(am);
    }
    out.sni_cert_arena.append(st.sni_cert_arena[..]);
    out.sni_key_arena.append(st.sni_key_arena[..]);
    guard state_internal::sync_snapshot_sni(out) else { return false; }

    committed = true;
    return true;
}

// Serializes `snap` into a self-contained binary payload for cross-thread SPSC transfer.
// Clears and zeroizes `out` on entry or failure.
//
// Example:
//   encode_runtime_snapshot(snap, wire_out) -> true
fn encode_runtime_snapshot(snap: const RuntimeSnapshot&, out: u8[>..]&) -> bool {
    core::secure_zeroize_slice(out[..]);
    out.clear();
    var committed = false;
    defer if !committed {
        core::secure_zeroize_slice(out[..]);
        out.clear();
    };

    guard state_internal::encode_snapshot_header_and_runtime(out, snap) else { return false; }

    out.append_u16_be(snap.listeners.len as! u16);
    for &l in snap.listeners {
        guard state_internal::encode_listener_cfg(out, l) else { return false; }
    }

    out.append_u16_be(snap.pools.len as! u16);
    for &p in snap.pools {
        guard state_internal::encode_snapshot_pool(out, p) else { return false; }
    }

    guard state_internal::encode_snapshot_routes_and_acme(out, snap) else { return false; }
    guard state_internal::encode_snapshot_sni_certs(out, snap) else { return false; }
    guard state_internal::encode_snapshot_sni_passthrough(out, snap) else { return false; }
    guard state_internal::encode_snapshot_acme_alpn_certs(out, snap) else { return false; }
    guard state_internal::encode_snapshot_extra_sni_certs(out, snap) else { return false; }
    committed = true;
    return true;
}

// Decodes a serialized snapshot payload into `out` and populates worker-local `out.sni`.
// On any framing, range, or SNI error, rolls back and zeroizes `out`.
//
// Example:
//   decode_runtime_snapshot(wire_bytes, worker_snap) -> true
fn decode_runtime_snapshot(raw: const u8[:], out: RuntimeSnapshot&) -> bool {
    server::clear_sni_registry(out.sni);
    core::secure_zeroize_slice(out.sni_key_arena[..]);
    out.acme_challenges.clear();
    out.route_pool_indices.clear();
    out.extra_sni_certs.clear();
    out.sni_passthrough.clear();
    out.sni_certs.clear();
    out.acme_alpn_certs.clear();
    out.sni_cert_arena.clear();
    out.sni_key_arena.clear();
    var committed = false;
    defer if !committed { zeroize_runtime_snapshot(out); };

    var c = core::cursor_from(raw);
    guard state_internal::decode_snapshot_header_and_runtime(c, out) else { return false; }
    guard state_internal::decode_snapshot_listeners(c, out) else { return false; }
    guard state_internal::decode_snapshot_pools(c, out) else { return false; }
    guard state_internal::decode_snapshot_routes(c, out) else { return false; }
    guard state_internal::decode_snapshot_acme_challenges(c, out) else { return false; }
    guard state_internal::decode_snapshot_sni_certs(c, out) else { return false; }
    guard state_internal::decode_snapshot_sni_passthrough(c, out) else { return false; }
    guard state_internal::decode_snapshot_acme_alpn_certs(c, out) else { return false; }
    guard state_internal::decode_snapshot_extra_sni_certs(c, out) else { return false; }
    guard core::cursor_len(c) == 0 else { return false; }
    committed = true;
    return true;
}
