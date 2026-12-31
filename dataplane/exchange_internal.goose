// SPDX-License-Identifier: Apache-2.0

// Shared exchange failure taxonomy and poll-plan helpers for all dataplane protocols.
namespace dataplane_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";

namespace core = wing_core;
namespace proxy = wing_proxy;

struct ExchangeRetryState {
    orphaned:    bool = false,
    allow_retry: bool = false,
    wrote_any:   bool = false,
    retry_count: u8   = 0,
    max_retries: u8   = 0,
}

inline fn exchange_retry_connect_allowed(st: ExchangeRetryState) -> bool {
    return !st.orphaned && st.allow_retry && !st.wrote_any &&
        st.retry_count < st.max_retries;
}

abortfree inline fn exchange_target_sni(target: const proxy::UpstreamTarget&) -> const u8[:] {
    return if target.sni_host.len > 0 { target.sni_host[..] } else { target.host[..] };
}

// Single classification for why a client/upstream exchange ended abnormally.
enum ExchangeFailureKind {
    ClientWrite,
    ClientRead,
    ClientTimeout,
    BodyRateExceeded,
    UpstreamConnect,
    UpstreamTimeout,
    UpstreamProtocol,
    LocalLimit,
}

inline fn exchange_failure_is_upstream(kind: ExchangeFailureKind) -> bool {
    return kind == ExchangeFailureKind.UpstreamConnect ||
        kind == ExchangeFailureKind.UpstreamTimeout ||
        kind == ExchangeFailureKind.UpstreamProtocol;
}

fn exchange_failure_status(kind: ExchangeFailureKind) -> i32 {
    return match kind {
        ClientTimeout => 408,
        BodyRateExceeded => 408,
        LocalLimit => 413,
        UpstreamConnect => 502,
        UpstreamTimeout => 504,
        UpstreamProtocol => 502,
        _ => 502,
    };
}

fn exchange_failure_code(kind: ExchangeFailureKind) -> const u8[:] {
    return match kind {
        ClientWrite => "client_write_err",
        ClientRead => "client_read_err",
        ClientTimeout => "request_timeout",
        BodyRateExceeded => "body_too_large",
        UpstreamConnect => "upstream_err",
        UpstreamTimeout => "upstream_timeout",
        UpstreamProtocol => "upstream_abort",
        LocalLimit => "body_too_large",
    };
}

// Explicit readiness contract for a connection or stream slot.
// `local_work` is true only for buffered data or state transitions that need no I/O.
struct PollPlan {
    want_read:   bool = false,
    want_write:  bool = false,
    local_work:  bool = false,
    deadline_ns: u64  = 0,
}

inline fn poll_interest_from_plan(plan: PollPlan) -> core::PollInterest {
    if plan.want_read && plan.want_write { return core::PollInterest.ReadWrite; }
    if plan.want_read { return core::PollInterest.Read; }
    if plan.want_write { return core::PollInterest.Write; }
    return core::PollInterest.None;
}
