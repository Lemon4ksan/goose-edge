# Module map

Package dependencies follow a one-way graph. `scripts/lint_architecture.py` enforces it.

```
config
  ^
router      state      acme_mgr
  ^           ^           ^
  +-----+-----+-----------+
        |
     control (uses config, state)
        |
     dataplane (uses config, router, state, acme_mgr)
        |
     gateway (uses config, state, control, dataplane, acme_mgr)
```

`edge.goose` is the umbrella package entry and re-exports public modules.

## Packages

- `config/`: configuration types, JSON and environment parsers, validation.
- `router/`: host, wildcard, and path-prefix route matching.
- `state/`: coordinator, snapshots, snapshot wire format, SPSC transport, metrics,
  access log formatting.
- `acme_mgr/`: ACME storage, HTTP-01 and TLS-ALPN-01 challenge handling, renewal worker.
- `control/`: management HTTP server, request parsing, wire reply formatting.
- `dataplane/`: worker event loop, connection state machines, protocol relays, TLS
  contexts, upstream pools, buffers.
- `gateway/`: process bootstrap, CLI, signals, coordinator loop, worker spawn and
  lifecycle.
- `cmd/goose-edge/`: standalone binary entrypoint.
- `shim/`: small C shims for platform calls not exposed by Goose.

Forbidden dependencies:

- `config` imports no other project package.
- `router`, `state`, `acme_mgr` may import only `config`.
- `control` may import only `config` and `state`.
- `dataplane` may import `config`, `router`, `state`, `acme_mgr`; never `control` or
  `gateway`.
- `gateway` is the only package that connects control, dataplane, state, and ACME.

## dataplane file groups

The directory is flat because Goose package imports are file-based. Files are grouped
by prefix and responsibility:

Runtime and types:

- `runtime_types.goose`: `ConnSlot`, `H2StreamSlot`, `H3*Slot`, `WorkerRuntime`,
  buffer types, constants.
- `runtime_internal.goose`: slot allocation, deadlines, eviction, IP tables,
  telemetry/log emission, outlier state.
- `runtime_buffers_internal.goose`: lazy head, H1, TLS side, relay, stream-IO, and
  client-certificate buffer pools.
- `exchange_internal.goose`: `ExchangeFailureKind`, `ExchangeRetryState`, shared target
  SNI helper, exchange status/code mapping, `PollPlan` readiness contract.
- `upstream_lifecycle_internal.goose`: shared pooled-socket attach, non-blocking TCP dial,
  and upstream TLS endpoint/buffer setup for H1, H2, and H3.
- `relay_io_internal.goose`: generic relay-buffer drain helpers shared by HTTP/1 relay
  and L4 tunnel stages.
- `tunnel_buf_internal.goose`: dedicated L4 tunnel buffer allocation, reuse, and release.
- `tunnel_internal.goose`: L4 tunnel state machine for TCP stream accept/target
  selection, SNI passthrough entry, tunnel relay step, EOF shutdown, and closing hooks.
- `worker.goose`: worker init/close, snapshot reconcile, accept path, event loop step.
- `worker_internal.goose`: epoll dispatch, deadline sweep, ready queues, snapshot
  active-connection sync.
- `types.goose`: protocol-neutral request head, decision types, reset helpers.

Connection runtime:

- `conn_fsm.goose`: PROXY v2 parser/encoder, ClientHello SNI peek, poll interest,
  local-work check, retry target selection.
- `conn_io_internal.goose`: HTTP/1 wire serialization, plain/TLS receive and send pumps,
  TLS context creation and signature reconcile.
- `conn_upstream_internal.goose`: HTTP/1 dial, upstream TLS handshake, request head
  forwarding, upstream response head handling.
- `conn_relay_internal.goose`: stage dispatch, HTTP/1 body relay, early-response drain,
  WebSocket relay, deadline handling.
- `http1_frontend.goose`, `http1_parse_internal.goose`: HTTP/1 request frontend and
  parser entry points.
- `proxy_core.goose`, `proxy_core_internal.goose`: request evaluation, routing, header
  rewriting, error responses, upstream head serialization.

Shared helpers:

- `stream_shared_internal.goose`: shared stream metadata, upstream heads, request body
  budget, relay buffer helpers, PROXY/ClientHello wire helpers.

HTTP/2:

- `http2_frontend.goose`, `h2_loop_internal.goose`: H2 connection session dispatch and
  worker integration.
- `h2_slot_internal.goose`, `h2_slab_internal.goose`: H2 stream slots, slab chains, TX
  chaining, stream close paths.
- `h2_upstream_internal.goose`, `h2_relay_internal.goose`: H2 upstream dial/TLS/head,
  request and response relays.

HTTP/3:

- `http3_frontend.goose`, `h3_loop_internal.goose`: QUIC listener and connection loop
  integration.
- `h3_slot_internal.goose`, `h3_wire_internal.goose`, `h3_events_internal.goose`: H3
  slots, wire helpers, event queues.
- `h3_upstream_internal.goose`, `h3_relay_internal.goose`: H3 stream upstream exchange
  and relay.

## state file map

- `types.goose`: snapshot, coordinator, telemetry, control, and stats types.
- `state.goose`: public state facade.
- `coordinator.goose`, `coordinator_internal.goose`: control application, telemetry
  aggregation, health probing, passive recovery, DNS discovery, reload staging.
- `snapshot.goose`, `snapshot_wire_internal.goose`: snapshot build and wire codec.
- `spsc.goose`: framed SPSC transport helpers.
- `metrics.goose`, `metrics_internal.goose`: Prometheus metric rendering.
- `access_log.goose`: bounded access log entry formatting.

## config file map

- `types.goose`: config schema types and constants.
- `config.goose`: public parse/validate facade.
- `parse.goose`: top-level root member dispatch and `parse_config_json`.
- `parse_primitives_internal.goose`: bounded JSON primitive readers.
- `parse_listeners_internal.goose`: listeners, SNI certs, ALPN, trusted proxies.
- `parse_control_acme_internal.goose`: control and ACME sections.
- `parse_pools_internal.goose`: pools, targets, health checks, outlier/retry, discovery.
- `parse_routes_runtime_internal.goose`: routes, rate limit, runtime and compression.
- `env_internal.goose`: environment overrides.
- `validate.goose`: public validation facade.
- `validate_core_internal.goose`: shared domain/name validation helpers.
- `validate_listeners_internal.goose`: listener and mTLS validation.
- `validate_control_acme_internal.goose`: control and ACME validation.
- `validate_pools_internal.goose`: pool, target, health, outlier, retry validation.
- `validate_routes_runtime_internal.goose`: routes, TCP listener pool refs, runtime limits.
- `diagnostic.goose`: public `ConfigError` and `validate_config_detailed`.
- `diagnostic_internal.goose`: field-path error localization per config section.

## Test layout

`tests/lit/` contains end-to-end and unit-style Goose LIT suites. Each suite prints a
unique marker checked with `FileCheck` comments at the top. Live suites spawn local
loopback listeners and verify real wire behavior. Offline suites cover config parsing,
routing, coordinator state, snapshot round-trips, and proxy core decisions.
