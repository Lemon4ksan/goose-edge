# Architecture roadmap

The current runtime is functional but still concentrates several responsibilities in
large files and keeps duplicate health state in workers and the coordinator. The goal
is a codebase where each state has one owner, each protocol has its own narrow state
machine, and every contract is documented and tested.

## Stage status

Completed:

- Stage 1: architecture and module-map documents plus `scripts/lint_architecture.py`.
- Stage 2: config parsing and validation split by section: primitives, listeners,
  control/ACME, pools, routes/runtime; validation split into core helpers, listeners,
  control/ACME, pools, routes/runtime. Added `ConfigError` and
  `validate_config_detailed` with field paths and CLI error detail. Snapshot wire
  format is versioned (`SNAPSHOT_FORMAT_VERSION = 5`) and round-trip tested.
- Stage 3: `topology_version` and `health_version` are encoded in snapshots;
  coordinator bumps them by change kind; worker full reconcile is gated on topology
  changes; health-only updates skip remap/TLS/limiter rebuild.
- Stage 4: shared `ExchangeFailureKind`, `ExchangeRetryState`, target SNI helper, and
  `PollPlan` contracts in `exchange_internal.goose`; applied to H1/H2/H3 poll
  interest and retry decisions. Shared pooled-socket, TCP dial, and TLS attach
  lifecycle helpers live in `upstream_lifecycle_internal.goose` and are used by both
  H1 and the generic H2/H3 stream layer.
- Stage 5: dedicated `tunnel_buf_internal.goose` buffer pool helpers, 16 KiB tunnel
  buffers, and `tunnel_internal.goose` owning TCP accept/target selection, SNI
  passthrough entry, tunnel relay step, EOF shutdown, and closing hooks. Generic relay
  drain helpers moved to `relay_io_internal.goose`; HTTP/1 relay no longer branches on
  `is_tcp_stream`.
- Stage 6: split buffer pools out of `runtime_internal.goose` into
  `runtime_buffers_internal.goose`; split architecture contracts out of
  `verify_speedup_features` into `verify_architecture_contracts` and registered it in
  `just test` and CI. Kept tests for topology/health versions, diagnostics, exchange
  taxonomy, PollPlan, tunnel buffers, and last-live-target guard.

Remaining follow-ups:

- Further split `runtime_internal.goose` and large protocol LIT suites by subsystem as
  the runtime grows; the architecture gates and baselines stay current per stage.

## Gates for every stage

- `goose format --check .`
- `goose check --offline workspace.goose`, `edge.goose`, `cmd/goose-edge/main.goose`
- `python scripts/lint_invariants.py --strict-examples`
- `python scripts/lint_architecture.py`
- `just ratchet`, `just sloc-ratchet`
- Relevant LIT suites and `--check-config` on the example config
