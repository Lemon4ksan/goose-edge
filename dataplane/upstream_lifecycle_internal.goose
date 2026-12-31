// SPDX-License-Identifier: Apache-2.0

// Shared upstream dial, pooled-socket, and TLS attach lifecycle for H1, H2, and H3.
namespace dataplane_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import state.state;
import .types;
import .runtime_types;
import .runtime_internal;
import .conn_io_internal;

namespace net = wing_net;
namespace proxy = wing_proxy;
namespace tls = wing_tls;

struct UpstreamTlsAttach {
    ok:       bool             = false,
    endpoint: tls::TlsEndpoint = tls::TlsEndpoint { .. },
    buf_idx:  i32              = -1,
}

inline fn upstream_effective_write_ms(write_ms: u64) -> u64 {
    return if write_ms > 0 { write_ms } else { dataplane::CONN_DEFAULT_WRITE_MS };
}

abortfree fn upstream_begin_tcp_connect(target: const proxy::UpstreamTarget&) -> i64, i32 {
    var cstate: i32 = 0;
    let fd = net::tcp_connect_begin(target.host[..], target.port, cstate);
    if fd <= 0 || cstate < 0 {
        return -1, -1;
    }
    let _ = net::tcp_set_nonblocking(fd, true);
    let _ = net::tcp_set_nodelay(fd, true);
    return fd, cstate;
}

fn upstream_open_tls_attach(
    w:      dataplane::WorkerRuntime&,
    target: const proxy::UpstreamTarget&,
) -> UpstreamTlsAttach {
    let ep, ok_tls = open_client_tls_for_target(w, target);
    guard ok_tls else { return UpstreamTlsAttach { .. }; }
    let tbi, ok_tb = alloc_tls_side_buf(w);
    if !ok_tb {
        tls::tls_endpoint_close(ep);
        return UpstreamTlsAttach { .. };
    }
    return UpstreamTlsAttach { ok: true, endpoint: ep, buf_idx: tbi };
}

fn upstream_try_attach_pooled<S>(
    w:          dataplane::WorkerRuntime&,
    stream:     S&,
    target:     const proxy::UpstreamTarget&,
    owner_kind: dataplane::UpstreamOwnerKind,
    owner_idx:  i32,
    write_ms:   u64,
    now_ns:     u64,
) -> bool {
    let pooled_fd, pooled_cid, pool_hit = try_acquire_pooled_upstream(
        w, target, owner_kind, owner_idx, now_ns,
    );
    guard pool_hit else { return false; }
    guard attach_pooled_upstream_to_slot(w, stream, pooled_fd, pooled_cid) else {
        return false;
    }
    stream.deadline_ns = calc_deadline_ns(now_ns, upstream_effective_write_ms(write_ms));
    return true;
}
