# Architecture roadmap

The current runtime is functional but still concentrates several responsibilities in
large files and keeps duplicate health state in workers and the coordinator. The goal
is a codebase where each state has one owner, each protocol has its own narrow state
machine, and every contract is documented and tested.

## Stage status

Completed:

- Stage 1: architecture and module-map documents plus `scripts/lint_architecture.py`.
- Stage 2 (section grouping): config parsing and validation split by section:
  primitives, listeners, control/ACME, pools, routes/runtime; validation split into
  core helpers, listeners, control/ACME, pools, routes/runtime. Snapshot wire format
  is versioned (`SNAPSHOT_FORMAT_VERSION = 5`) and covered by round-trip tests.
- Stage 3 (version split): `topology_version` and `health_version` are encoded in
  snapshots; coordinator bumps them by change kind; worker full reconcile is gated on
  topology changes; health-only updates skip remap/TLS/limiter rebuild.
- Stage 4 (first slice): shared `ExchangeFailureKind` and `PollPlan` contracts in
  `exchange_internal.goose`, used by H1 client poll interest and client write failure
  classification.
- Stage 5 (first slice): dedicated `tunnel_internal.goose` buffer pool helpers and
  16 KiB tunnel buffers.
- Stage 6 (partial): architecture tests for health/topology versions, exchange
  taxonomy, PollPlan, tunnel buffers, and last-live-target guard.

Remaining follow-ups:

- Return structured validation errors with field paths.
- Move the remaining H1/H2/H3 dial, TLS, retry, timeout, and telemetry lifecycle
  helpers into the shared upstream layer and apply `PollPlan` to H2/H3 too.
- Move TCP tunnel state machine out of H1 relay/upstream into dedicated tunnel slot
  handlers and remove remaining `is_tcp_stream` branches from HTTP/1 code.
- Continue moving giant files into subpackage-sized groups and split large LIT suites
  by subsystem.

## Gates for every stage

- `goose format --check .`
- `goose check --offline workspace.goose`, `edge.goose`, `cmd/goose-edge/main.goose`
- `python scripts/lint_invariants.py --strict-examples`
- `python scripts/lint_architecture.py`
- `just ratchet`, `just sloc-ratchet`
- Relevant LIT suites and `--check-config` on the example config
