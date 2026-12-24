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
  interest and retry decisions, alongside existing `stream_shared_internal` dial/TLS
  helpers for H2/H3.
- Stage 5: dedicated `tunnel_buf_internal.goose` buffer pool helpers, 16 KiB tunnel
  buffers, and `tunnel_internal.goose` entry state machine for TCP/SNI passthrough.
  Tunnel buffer helpers are separated from HTTP/1.
- Stage 6: split buffer pools out of `runtime_internal.goose` into
  `runtime_buffers_internal.goose`; added focused `verify_architecture_contracts`
  suite and kept architecture tests for topology/health versions, diagnostics,
  exchange taxonomy, PollPlan, tunnel buffers, and last-live-target guard.

Remaining follow-ups:

- Move the remaining HTTP/1 connection-specific dial/TLS helpers under the same
  exchange-lifecycle abstraction as H2/H3.
- Move the tunnel relay step and closing hooks into `tunnel_internal.goose` and remove
  remaining `is_tcp_stream` branches from HTTP/1 relay code.
- Continue splitting large files and LIT suites per subsystem.

## Gates for every stage

- `goose format --check .`
- `goose check --offline workspace.goose`, `edge.goose`, `cmd/goose-edge/main.goose`
- `python scripts/lint_invariants.py --strict-examples`
- `python scripts/lint_architecture.py`
- `just ratchet`, `just sloc-ratchet`
- Relevant LIT suites and `--check-config` on the example config
