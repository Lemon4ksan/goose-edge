# goose-edge architecture

This document is the reference for the runtime layout. It describes the ownership of
state, the connection lifecycle, buffer rules, and the invariants that keep hot paths
predictable. File-level responsibilities are listed in `docs/module-map.md`.

## Constraints

- Requests run without heap allocation. Buffers, queues, and connection slots are
  fixed-size Goose data-stack or static structures.
- `goose` is the only runtime process. Threads communicate through bounded SPSC rings
  and immutable `state::RuntimeSnapshot` values.
- All hot-path code lives under `dataplane/` and uses `goose-wing` protocol engines
  (`wing_http`, `wing_http2`, `wing_http3`, `wing_tls`, `wing_proxy`).
- Parsers fail closed. A malformed frame or header closes the connection or returns an
  explicit error status; it never falls through to a permissive branch.

## Threads and ownership

The gateway process has one coordinator thread, one worker thread per configured
worker, and optional control and ACME helper threads.

| State | Owner | Readers |
| :--- | :--- | :--- |
| Parsed configuration, validation | `config/` | gateway, coordinator |
| Topology, listeners, routes, pools, TLS/ACME material | coordinator (`state/coordinator*`) | workers through snapshots |
| Health, outlier ejection, target weights | coordinator | workers through snapshots |
| Connection slots, stream slots, buffers, poll registration | worker (`WorkerRuntime`) | owning worker only |
| Request outcomes, access logs, metrics deltas | worker | coordinator through telemetry batches |
| Control commands and replies | `control/` | coordinator through control requests |

A worker never mutates coordinator state directly. It emits telemetry batches and reads
the latest snapshot. A coordinator reload builds a new snapshot and publishes it to every
worker over SPSC.

## Connection lifecycle

`dataplane/conn_relay_internal.goose` drives one `ConnSlot` through the stages in
`ConnStage`:

1. `ReadProxyV2` reads a trusted PROXY v2 header, bounded to 5 seconds.
2. `SniPeek` reassembles a ClientHello to find SNI for passthrough or per-SNI mTLS.
3. `TlsHandshake` terminates TLS for HTTPS listeners.
4. `ReadClientHead` parses the HTTP/1.x request head with `max_header_bytes` limits.
5. `ConnectUpstream` dials or reuses a pooled upstream connection.
6. `UpstreamTlsHandshake` completes upstream TLS when the target uses TLS.
7. `SendUpstreamHead` writes the serialized request head to the upstream socket.
8. `RelayBody` streams request and response bodies, applies body rate limits, and
   handles early responses and keep-alive transitions. Early-response drain is capped
   at `early_response_drain_bytes` and by a 5 second close deadline.
9. `WsTunnel` carries WebSocket or L4 tunnel bytes without HTTP framing.
10. `KeepAliveIdle` waits for the next request or idle timeout.
11. `Closing` flushes the final client bytes, lingers for orderly shutdown, and frees
    all buffers and pool references.

H1/H2/H3 upstream exchanges share pooled-socket attach, non-blocking TCP dial, and TLS
endpoint/buffer setup from `dataplane/upstream_lifecycle_internal.goose`. L4 tunnel
entry, TCP target selection, tunnel relay step, EOF shutdown, and closing hooks live in
`dataplane/tunnel_internal.goose`.

HTTP/2 connections enter `H2Multiplex` after TLS or plaintext preface handling and use
`WorkerRuntime.h2_streams` for per-stream upstream exchanges. HTTP/3 connections use
`WorkerRuntime.h3_conns` and `WorkerRuntime.h3_streams` over UDP/QUIC.

## Readiness and poll contract

Each connection or stream exposes two things:

- desired poll interest: read, write, both, or none;
- whether it has local work that can run without waiting for a socket event.

Local work means buffered bytes that can be parsed or moved, a state transition that
does not require I/O, or an already-queued write. Attempting `send` or `recv` on a
socket is not local work. If a non-blocking write returns `EAGAIN`, the remaining bytes
stay in the explicit TX buffer and the poller waits for write readiness.

This rule prevents a ready queue from spinning while the event loop timeout is clamped
to zero. The regression surface includes early-response body draining, HTTP/2
fixed-length uploads over plain TCP upstreams, and TLS record spill.

## Buffers

Buffers are allocated lazily per connection or stream and returned to worker-local pools
when empty. Current size classes:

| Buffer | Size | Use |
| :--- | :--- | :--- |
| `Head4kBuf` | 4 KiB | PROXY v2, SNI peek, initial request head |
| `Head64kBuf` | 64 KiB | promoted request head larger than 4 KiB |
| `H1ConnBufs` | 64 KiB `client_rx`, 16 KiB `client_tx`, 16 KiB `upstream_rx`, 68 KiB `upstream_tx` | HTTP/1.x request body and upstream exchange |
| `TunnelConnBufs` | 4 x 16 KiB | L4 TCP streams and SNI passthrough tunnels |
| `TlsSideBufs` | 32 KiB `rx`, 68 KiB `tx` | TLS record staging |
| `StreamIoBuf` | 16 KiB | HTTP/2 and HTTP/3 stream staging |
| `StreamRelayState` | 2 x 16 KiB rings | body and tunnel relay |

An idle keep-alive connection releases its HTTP/1 and TLS staging buffers when the
buffers are empty. L4 tunnels use `TunnelConnBufs` so they do not pay the HTTP/1 head
buffer cost.

## Upstream failures and errors

Upstream health is affected only by upstream failures: connect failure, upstream
timeout, upstream protocol error, or upstream reset. A failure writing to or reading
from the client socket closes both sides and is logged as a client failure; it does not
increment passive failure counters. A pool never ejects its last live target.

HTTP/2 fixed-length request bodies spill to `upstream_tx_buf_idx` on plain TCP `EAGAIN`
so the stream keeps a pending buffer and wakes on `EPOLLOUT`.

## Configuration and snapshots

`config/types.goose` defines the parsed configuration. `config/parse*.goose` reads JSON
and environment overrides. `config/validate*.goose` checks field ranges and
cross-section references; `validate_config_detailed` reports a `ConfigError` with code,
field path, and message. `state/snapshot.goose` and
`state/snapshot_wire_internal.goose` encode the worker-side `RuntimeSnapshot`;
`state/types.goose` holds the snapshot types.

Snapshot changes are consumed by `worker_reconcile_snapshot`:

- `topology_version` tracks listeners, pools, targets, routes, TLS/ACME material and
  triggers slot remap, limiter reconcile, outlier/retry reconcile, and TLS context sync;
- `health_version` tracks health, ejection, draining, and weight changes and updates the
  worker's view without remapping live connections or touching TLS contexts;
- legacy snapshots with `topology_version == 0` fall back to full reconcile on
  `config_version` changes;
- server TLS contexts are rebuilt only when the TLS signature
  (`calc_worker_tls_ctxs_sig`) changes;
- outlier and retry budget state is preserved across reloads by pool and target ID.

Exchange failures use `dataplane_internal::ExchangeFailureKind` (`exchange_internal.goose`)
to decide whether a failure affects upstream health, which HTTP status to return, and
which access-log code to emit. Poll interest is built through `PollPlan` and
`poll_interest_from_plan` so readiness and local work stay on one contract.

Control API commands are parsed in `control/` and applied by the coordinator. Reload
rejects boot-pinned listener, control, and ACME topology changes with status 409.

## Invariants

1. One state owner. Workers do not keep a second copy of coordinator health state.
2. No blocking operations in worker loops. Sockets are non-blocking and registered with
   epoll; deadlines drive timeouts.
3. No busy-spin. A slot returns to `ready_conns` only for buffered work, state
   progression, or a poll event, never to poll a socket in a tight loop.
4. Buffer lifetime is tied to the slot. Every slot reset frees head, HTTP/1, tunnel,
   relay, TLS, and client-certificate buffers through the pool helpers.
5. Failure classification happens before side effects: client failures do not touch
   upstream health; the last live target is never ejected.
6. Snapshot identity uses pool and target IDs, not raw indices, so live connections
   survive reloads and target mutations.
7. Sensitive key material is zeroized before buffers are returned or released.
8. Bounds checks in production code are proven or covered by an explicit baseline. New
   unchecked index paths need guards that the compiler can prove.
