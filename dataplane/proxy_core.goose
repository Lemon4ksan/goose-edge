// SPDX-License-Identifier: Apache-2.0

// Public protocol-neutral reverse-proxy request evaluation entrypoint for goose-edge.
namespace dataplane;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import config.config;
import router.router;
import state.state;
import .types;
import .proxy_core_internal;

namespace security = wing_security;

// Evaluates routing, policy, rate limiting, and target selection on `head` without an overflow arena.
fn evaluate_request_core(
    snap:         state::RuntimeSnapshot&,
    limiters:     security::EdgeRateLimiter[>..]&,
    listener_cfg: const config::ListenerConfig&,
    head:         const ProxyRequestHead&,
    now_ns:       u64,
    out_dec:      CoreDecision&,
) -> bool {
    let empty_spill = dataplane_internal::SpillSliceView { .. };
    return dataplane_internal::evaluate_request_core_slices(
        snap, limiters, listener_cfg, head, empty_spill, now_ns, out_dec,
    );
}

// Normalizes `raw_host` (stripping port/trailing dot) and verifies strict TLS SNI vs HTTP `Host`
// alignment (RFC 9110 §15.5.22 / RFC 9113 §9.1.2). Returns `false` when 421 should be emitted.
//
// Example:
//   tls_sni = "a.example.com", raw_host = "b.example.com:443" -> returns false
fn validate_sni_host_match(
    snap:         const state::RuntimeSnapshot&,
    listener_cfg: const config::ListenerConfig&,
    tls_sni:      const u8[:],
    raw_host:     const u8[:],
) -> bool {
    var norm_host: u8[..255] = [];
    guard router::normalize_host_header(raw_host, norm_host) else { return false; }
    return dataplane_internal::is_sni_host_allowed(snap, listener_cfg, tls_sni, norm_host[..]);
}
