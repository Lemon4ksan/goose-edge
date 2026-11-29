// SPDX-License-Identifier: Apache-2.0

// Public HTTP/2 multiplexed frontend readiness query.
namespace dataplane;

import .types;
import .runtime_types;

// Returns true when any active HTTP/2 stream slot is attached to connection `conn_idx`.
fn h2_conn_has_active_streams(w: const WorkerRuntime&, conn_idx: i32) -> bool {
    for &hs in w.h2_streams {
        if hs.in_use && hs.conn_idx == conn_idx { return true; }
    }
    return false;
}
