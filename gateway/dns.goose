// SPDX-License-Identifier: Apache-2.0

// Public coordinator DNS discovery update matching and queue draining helpers.
namespace gateway;

import std;
import state.state;
import .types_internal;

// Returns true if `upd` matches an enabled discovery configuration on a coordinator pool.
abortfree fn is_dns_update_matching_pool(
    st:  const state::CoordinatorState&,
    upd: const state::DnsDiscoveryUpdate&,
) -> bool {
    let p_idx = state::find_pool_index(st, upd.pool_name[..]);
    guard p_idx >= 0 && p_idx < st.pools.len else { return false; }
    let d .= st.pools[p_idx].discovery;
    return d.enabled &&
        d.hostname[..].eq_ascii_fold(upd.hostname[..]) &&
        d.port == upd.port &&
        d.weight == upd.weight &&
        d.use_tls == upd.use_tls &&
        d.sni_host[..] == upd.sni_host[..];
}

// Discards queued stale DNS discovery updates after a configuration reload.
fn drain_stale_dns_updates() {
    for _ in gateway_internal::DNS_UPDATE_DRAIN_BATCH {
        let _, ok = qpoll<state::DnsDiscoveryUpdate>();
        if !ok { break; }
    }
}

// Applies queued DNS discovery updates matching active pools and reports whether snapshots changed.
fn drain_coordinator_dns_updates(st: state::CoordinatorState&) -> bool {
    var any_changed = false;
    for _ in gateway_internal::DNS_UPDATE_DRAIN_BATCH {
        let upd, has_upd = qpoll<state::DnsDiscoveryUpdate>();
        if !has_upd { break; }
        guard is_dns_update_matching_pool(st, upd) else { continue; }
        if state::sync_discovered_pool_targets(st, upd) {
            any_changed = true;
        }
    }
    return any_changed;
}
