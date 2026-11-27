// SPDX-License-Identifier: Apache-2.0

// Public protocol-neutral reverse-proxy request evaluation entrypoint for goose-edge.
namespace dataplane;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import pkg.config.config;
import pkg.state.state;
import .types;
import .proxy_core_internal;

// Evaluates routing, policy, rate limiting, and target selection on `head` without an overflow arena.
fn evaluate_request_core(
    snap:         state::RuntimeSnapshot&,
    limiters:     security::EdgeRateLimiter[>..]&,
    listener_cfg: const config::ListenerConfig&,
    head:         const ProxyRequestHead&,
    now_ns:       u64,
    out_dec:      CoreDecision&,
) -> bool {
    var empty_arena = http::OverflowArena { .. };
    return dataplane_internal::evaluate_request_core_spill(
        snap, limiters, listener_cfg, head, empty_arena, now_ns, out_dec,
    );
}
