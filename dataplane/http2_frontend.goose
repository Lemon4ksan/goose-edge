// SPDX-License-Identifier: Apache-2.0

// Public HTTP/2 multiplexed frontend readiness query.
namespace dataplane;

import .types;
import .runtime_types;

// Returns true when any active HTTP/2 stream slot is attached to connection `conn_idx`.
abortfree fn h2_conn_has_active_streams(w: const WorkerRuntime&, conn_idx: i32) -> bool {
    let ci: i64 = conn_idx;
    guard ci >= 0 && ci < w.conns.len && w.conns[ci].in_use else { return false; }
    return w.conns[ci].h2_stream_head >= 0;
}
