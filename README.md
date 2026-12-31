# goose-edge

<p>
  <a href="https://github.com/Lemon4ksan/goose-edge/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Lemon4ksan/goose-edge/ci.yml?branch=main&style=flat-square" alt="CI"></a>
  <a href="https://github.com/Lemon4ksan/goose-edge/releases"><img src="https://img.shields.io/github/v/release/Lemon4ksan/goose-edge?style=flat-square" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-lightgrey.svg?style=flat-square" alt="License"></a>
  <a href="https://github.com/aardappel/goose"><img src="https://img.shields.io/badge/goose-v2026.8+-1f2328.svg?style=flat-square" alt="Goose"></a>
</p>

Multi-threaded HTTP/1.1, HTTP/2, HTTP/3, and TLS 1.3 reverse proxy and load balancer written in [Goose](https://github.com/aardappel/goose) on top of [`goose-wing`](https://github.com/Lemon4ksan/goose-wing) (`v0.8.0`). Tested on Linux `x86_64`, macOS `arm64`, and Windows `x86_64`.

<p>
  <img src="bench/vs-vendors/results/chart_rps-dark.svg#gh-dark-mode-only" alt="goose-edge throughput vs nginx, HAProxy, Envoy, and Caddy" width="796">
  <img src="bench/vs-vendors/results/chart_rps-light.svg#gh-light-mode-only" alt="goose-edge throughput vs nginx, HAProxy, Envoy, and Caddy" width="796">
</p>
<p><em>4 workers pinned to CPUs 2-5, AMD Ryzen 5 5500U (WSL2), 3s warmup + 15s measured, 0 errors. <a href="bench/vs-vendors/results/RESULTS.md">Full charts, latency, RSS, and raw JSON.</a></em></p>

## Quick start

### 1. Run as a standalone binary

```bash
just build
./build/goose-edge --check-config --config config.example.json
./build/goose-edge --config config.example.json
```

Flags: `--config <path>` (fallback `EDGE_CONFIG_PATH`), `--check-config`, `--help`. `SIGHUP` reloads config atomically via the same path as `POST /_lb/reload`. Shutdown signals flip `/healthz` to `503` while workers drain within `drain_timeout_sec` and zeroize secrets on exit.

### 2. Embed as a Goose library

```goose
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import cli from "Lemon4ksan/goose-cli@v0.1.0";
import goose_path from "Lemon4ksan/goose-path@v0.1.0";
import wing from "github.com/Lemon4ksan/goose-wing@v0.8.0";
import edge from "github.com/Lemon4ksan/goose-edge@v0.3.0";

fn main() {
    let ok = gateway::run_gateway_from_file(
        "config.example.json",
        wing_core::SpscRing { .. },
    );
    if !ok {
        exit(1);
    }
}
```

## Architecture

Connection acceptance, dataplane I/O, control requests, and ACME renewals run on dedicated threads communicating over bounded lock-free `core::SpscRing` queues and immutable `RuntimeSnapshot` updates, with zero heap allocations on request paths. Module ownership and invariants are documented in [`docs/architecture.md`](docs/architecture.md) and [`docs/module-map.md`](docs/module-map.md).

<p>
  <img src=".github/assets/arch-dark.svg#gh-dark-mode-only" alt="goose-edge thread architecture" width="622">
  <img src=".github/assets/arch-light.svg#gh-light-mode-only" alt="goose-edge thread architecture" width="622">
</p>

| Package | Role |
| :--- | :--- |
| `dataplane/` | Non-blocking H1, H2, H3/QUIC, WebSocket, and SSE workers, upstream pooling, TLS 1.3 SNI. |
| `router/` | Exact/wildcard host and longest-prefix path matching with `strip_prefix`. |
| `state/` | Coordinator, atomic `RuntimeSnapshot`, round-robin / P2C / consistent hash, health checks, metrics, NDJSON access logs. |
| `control/` | `epoll`-multiplexed management server (`/healthz`, `/metrics`, `/_lb/status`, `/_lb/reload`, pool target mutations). |
| `config/` | Strict JSON parser, `apply_env_overrides`, startup/reload validator. |
| `acme_mgr/` | Background RFC 8555 ACME HTTP-01 challenge publisher and live SNI renewal. |
| `gateway/`, `cmd/goose-edge/` | Multi-threaded bootstrap, signal handling, secret zeroization, CLI. |

## Benchmarks summary

Measured against `nginx 1.24.0`, `HAProxy 2.8.30`, `Envoy 1.32.2`, and `Caddy 2.9.1` under identical worker count (`4` workers), shared C `epoll` origin, shared ECDSA P-256 TLS 1.3 cert, and `error`-only access logging (`0` errors on all runs):

| Proxy | H1 64B (req/s) | TLS 1.3 H2 (req/s) | S5 64-Route (req/s) | Idle RSS (MB) | Peak RSS (MB) | 2k Idle RSS (MB) | Cold start (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **goose-edge** | 63,970 | 80,032 | 59,716 | 26.8 | 125.7 | 29.8 | 36.7 |
| nginx `1.24.0` | 48,582 | 59,461 | 44,244 | 34.2 | 69.1 | 36.7 | 12.6 |
| HAProxy `2.8.30` | 57,073 | 60,971 | 38,598 | 20.9 | 61.5 | 23.1 | 71.2 |
| Envoy `1.32.2` | 20,505 | 24,685 | 16,166 | 52.7 | 145.2 | 82.1 | 53.5 |
| Caddy `2.9.1` | 12,759 | 10,571 | 13,186 | 39.9 | 254.5 | 86.7 | 48.6 |

Reproduce locally: `python3 bench/vs-vendors/run.py --duration 15 --warmup 3`. Full S1a/S1b/S2/S3/S5 throughput, tail latency, and memory charts are in [bench/vs-vendors/results/RESULTS.md](bench/vs-vendors/results/RESULTS.md).

## Configuration and Control API

<details>
<summary>Configuration sections, access logging, and Control API endpoints</summary>

Configuration is JSON (`config.example.json`) with six top-level sections: `listeners` (TLS 1.3 ALPN `h2`/`http/1.1`, dual-stack UDP `enable_h3`, `allowed_groups`, `strict_sni_host`, `max_conns_per_ip`, `min_body_rate_bps`/`max_body_timeout_ms`, mTLS `client_auth: "required"`, RFC 9440 `Client-Cert` forwarding), `control` (`bind_host`, `bind_port`, `bearer_token`, `16` slots, `1s` pre-auth deadline), `pools` (`round_robin`, `p2c`, `consistent_hash`, `outlier_detection`, `retry_budget`), `routes` (`host`, `path_prefix`, `strip_prefix`, `allow_websocket`, `rate_limit`, `disable_response_buffering`), `acme` (RFC 8555 HTTP-01), and `runtime` (`workers`, `max_conns_per_worker`, `drain_timeout_sec`, `max_header_bytes`, `trust_xff`, `via_pseudonym`, `log_level`, `log_path`).

Access logs use bounded per-worker queues (`1024` entries, drop-on-full), stripping queries/fragments and truncating `path` at 256 bytes.

Control API (`Authorization: Bearer <token>`, except `/healthz`):

- `GET /healthz`: `200 {"status":"ok"}` or `503 {"status":"draining"}`.
- `GET /metrics`: Prometheus counters and gauges.
- `GET /_lb/status`: `config_version`, pools, and target health.
- `POST /_lb/reload`: atomic hot reload (`409` on boot-pinned listener/control/acme changes, `400` on invalid JSON).
- `POST /_lb/pools/<pool>/targets`, `POST .../<id>/drain`, `DELETE .../<id>`.

</details>

## Build and test

```bash
just fmt-check
just check
just test
just build
```

When `clutch` is on `PATH`, `just build`, `just test`, and the SLOC profile recipes use it as the C backend with `clutch.toml` (parallel shards and cached object files). Set `GOOSE_NO_CLUTCH=1` to bypass it or `GOOSE_CC` to force a compiler. Generated `.clutch-last-build.json`, `.clutch-layout.json`, and `clutch_shards/` are ignored by Git.

## License

Apache License 2.0. See [LICENSE](LICENSE).

Copyright (c) 2026 Lemon4ksan (Komolov Arsenii).
