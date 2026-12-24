# Architecture roadmap

The current runtime is functional but still concentrates several responsibilities in
large files and keeps duplicate health state in workers and the coordinator. The goal
is a codebase where each state has one owner, each protocol has its own narrow state
machine, and every contract is documented and tested.

## Stage 1: Contracts and documentation

- `docs/architecture.md` and `docs/module-map.md` are the reference.
- `scripts/lint_architecture.py` enforces package dependency direction and namespace
  placement.
- Keep behavior unchanged.

## Stage 2: Config and snapshot consolidation

- Split config parsing and validation by section: listeners, pools, routes, runtime,
  control, ACME.
- Return structured validation errors with field paths.
- Keep snapshot wire codec next to snapshot types with an explicit format version and
  round-trip tests.
- One schema definition per field, no duplicate defaults or checks between config and
  dataplane startup.

## Stage 3: Split topology and runtime health

- Add separate topology and health versions to snapshots.
- Make the coordinator the only owner of health, ejection, and weights.
- Workers receive a compact health view and report outcomes only.
- Health changes must not rebuild TLS contexts, remap connection slots, or reset
  outlier state.
- Preserve retry budget as a worker-local limiter or move it to the coordinator, but
  keep one owner.

## Stage 4: Shared upstream lifecycle and readiness contract

- Extract protocol-neutral upstream lifecycle helpers: dial, TLS client, retry
  decision, timeout policy, failure classification, telemetry.
- Move connection readiness into one documented `PollPlan` contract.
- Apply to H1, then H2, then H3. Remove duplicate local-work logic.
- Add regression tests for early-response drain, H2 plain-TCP EAGAIN spill, and TLS
  spill ordering.

## Stage 5: Separate L4 tunnel engine

- Give TCP streams and SNI passthrough their own slot state and 16 KiB buffers.
- Remove `is_tcp_stream` branches from HTTP/1 relay and upstream code.
- Test memory per 1000 connections, half-close behavior, PROXY v2 forwarding, and
  config validation for missing `tcp_pool`.

## Stage 6: Grouping, cleanup, and tests

- Move protocol files into subpackages if Goose import rules allow, otherwise keep the
  documented prefix groups and enforce them with lint.
- Remove dead helpers, duplicate structs, and unused fields.
- Split large LIT suites by subsystem and add focused tests for each documented
  contract.
- Document limits and failure statuses in README and `config.example.json`.

## Gates for every stage

- `goose format --check .`
- `goose check --offline workspace.goose`, `edge.goose`, `cmd/goose-edge/main.goose`
- `python scripts/lint_invariants.py --strict-examples`
- `python scripts/lint_architecture.py`
- `just ratchet`, `just sloc-ratchet`
- Relevant LIT suites and `--check-config` on the example config
