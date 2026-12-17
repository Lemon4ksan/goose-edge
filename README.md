# goose-edge

[![Goose
Language](https://img.shields.io/badge/lang-goose-blue.svg?style=flat-square)](https://github.com/aardappel/goose)
[![License](https://img.shields.io/badge/license-Apache%202.0-lightgrey.svg?style=flat-square)](LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/Lemon4ksan/goose-edge/ci.yml?branch=main&style=flat-square)](https://github.com/Lemon4ksan/goose-edge/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Lemon4ksan/goose-edge?style=flat-square)](https://github.com/Lemon4ksan/goose-edge/releases)
[![Platform: Linux
x64](https://img.shields.io/badge/platform-Linux%20x64-blue.svg?style=flat-square)](https://github.com/Lemon4ksan/goose-edge/releases)
[![Platform: macOS
arm64](https://img.shields.io/badge/platform-macOS%20arm64-blue.svg?style=flat-square)](https://github.com/Lemon4ksan/goose-edge/releases)
[![Platform: Windows
x64](https://img.shields.io/badge/platform-Windows%20x64-blue.svg?style=flat-square)](https://github.com/Lemon4ksan/goose-edge/releases)

Multi-threaded HTTP/1.1, HTTP/2, HTTP/3, and TLS 1.3 edge reverse proxy and
load balancer written in the [Goose programming
language](https://github.com/aardappel/goose) on top of
[`goose-wing`](https://github.com/Lemon4ksan/goose-wing) (`v0.4.0` with
`SorinS/goose-crypto@v0.9.9`, requires Goose `v2026.5`).

## Architecture

`goose-edge` splits connection acceptance, dataplane I/O, control requests, and
ACME certificate management across dedicated threads communicating through
bounded lock-free `core::SpscRing` queues and immutable `RuntimeSnapshot`
updates. Connection tables, header parsers, route matchers, and access-log
buffers live in compile-time bounded data-stack arrays with zero heap
allocations on request paths.

| Thread role | Responsibility |
| :--- | :--- |
| Acceptors | Bind listening sockets with `net::tcp_listen` and dispatch packed client FDs by `fnv1a_64(client_ip) % workers` over `core::SpscRing`. |
| Dataplane workers | Drive non-blocking HTTP/1.1, HTTP/2 (`enable_h2`), HTTP/3/QUIC over UDP (`enable_h3`), WebSocket, and SSE proxy state machines across `WorkerRuntime` and `RuntimeSnapshot`, enforcing `strict_sni_host`, `max_conns_per_ip`, and `min_body_rate_bps` / `max_body_timeout_ms` across H1, H2, and H3. |
| Coordinator | Process control commands, telemetry aggregation, active backend health checks, SPSC snapshot frames (with monotonic ACME ACK correlation IDs), `SIGHUP` hot reloads, and graceful drain timeouts. |
| Control server | Serve `/healthz`, `/metrics`, `/_lb/status`, and authenticated runtime mutation endpoints on a non-blocking `epoll`-multiplexed listener (`16` slots, `1s` pre-auth deadline, bounded accept backoff). |
| ACME manager | Publish RFC 8555 HTTP-01 challenges and swap SNI certificates through the coordinator when enabled. |

## Benchmarks

### Benchmarks vs. nginx, HAProxy, Envoy, and Caddy

Measured on an AMD Ryzen 5 5500U (12 logical cores, WSL2) in a reproducible
Linux container with identical worker counts (`4` workers pinned to CPUs
`2-5`), a shared multi-threaded C `epoll` + `SO_REUSEPORT` HTTP/1.1 keep-alive
origin (CPUs `0-1`), load generator pinned to CPUs `6-9`, shared ECDSA P-256
TLS 1.3 certificate (`ALPN: h2, http/1.1`), `3s` warmup + `15s` measured per
scenario, and access logging set to `error` only across all five proxies (`0`
errors on every run):

![Throughput comparison](bench/vs-vendors/results/chart_rps.svg)

| Proxy | S1a H1 64B (c=128) | S1b H1 1KB (c=256) | S2 TLS 1.3 H1 (c=128) | S3 TLS 1.3 H2 (c=64, m=32) | S5 64-Route Strip (c=128) | Errors |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **goose-edge** | **63,970** | **59,573** | **38,826** | **80,032** | **59,716** | 0 |
| nginx `1.24.0` | 48,582 | 52,805 | 37,619 | 59,461 | 44,244 | 0 |
| HAProxy `2.8.30` | 57,073 | 50,704 | 36,573 | 60,971 | 38,598 | 0 |
| Envoy `1.32.2` | 20,505 | 19,819 | 15,912 | 24,685 | 16,166 | 0 |
| Caddy `2.9.1` | 12,759 | 11,684 | 12,659 | 10,571 | 13,186 | 0 |

Tail latency (`ms`, `p50 / p99`, H2 `mean / max`):

![Tail latency comparison](bench/vs-vendors/results/chart_p99.svg)

| Proxy | S1a p50 / p99 | S1b p50 / p99 | S2 TLS p50 / p99 | S3 H2 mean / max | S5 64-Route p50 / p99 |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **goose-edge** | **1.94 / 3.46** | **4.21 / 6.84** | 3.18 / 6.36 | **25.62** / 63.33 | **2.08 / 3.63** |
| nginx | 2.55 / 4.41 | 4.79 / 6.90 | 3.31 / 5.41 | 34.33 / 91.30 | 2.75 / 4.47 |
| HAProxy | 2.16 / 5.29 | 4.99 / 7.58 | 3.48 / **4.97** | 33.52 / **63.10** | 3.28 / 5.38 |
| Envoy | 5.90 / 10.83 | 12.24 / 20.03 | 7.83 / 12.50 | 82.84 / 183.04 | 7.51 / 15.24 |
| Caddy | 9.28 / 35.65 | 20.50 / 64.51 | 9.41 / 33.44 | 193.63 / 703.98 | 9.02 / 33.38 |

### Startup time and memory footprint

![Memory footprint comparison](bench/vs-vendors/results/chart_rss.svg)

| Proxy | Cold start (ms) | Idle RSS (MB) | Peak RSS under load (MB) | 2,000 idle conns RSS (MB) |
| :--- | ---: | ---: | ---: | ---: |
| **goose-edge** | 36.7 | 26.8 | 125.7 | 29.8 (2000/2000) |
| nginx | **12.6** | 34.2 | 69.1 | 36.7 (2000/2000) |
| HAProxy | 71.2 | **20.9** | **61.5** | **23.1** (2000/2000) |
| Envoy | 53.5 | 52.6 | 145.2 | 82.1 (2000/2000) |
| Caddy | 48.6 | 39.9 | 254.5 | 86.7 (2000/2000) |

Compared to pre-optimization `v0.3.0` (`a4705bb`) on the same Ryzen 5 5500U
host, bounded H2/H1 buffer pooling and direct head writes raised TLS H2 (`S3`)
throughput from `60,875` to `80,032` RPS, cut H2 max latency from `95.01 ms` to
`63.33 ms`, and reduced peak RSS from `196.01 MB` to `125.7 MB`.

See [bench/vs-vendors/results/RESULTS.md](bench/vs-vendors/results/RESULTS.md)
and [bench/vs-vendors/configs/](bench/vs-vendors/configs/) for full charts,
raw JSON measurements, and proxy configurations. Reproduce locally with:

```bash
python3 bench/vs-vendors/run.py --duration 15 --warmup 3
```

## Subsystems

| Subsystem | Implementation scope |
| :--- | :--- |
| `dataplane/` | Non-blocking HTTP/1.1, HTTP/2, HTTP/3/QUIC, WebSocket, and SSE proxy workers, upstream keep-alive pooling, TLS 1.3 termination with SNI, and streaming relay state machines. |
| `router/` | Host (exact and wildcard) and longest-prefix path matcher with optional `strip_prefix` rewriting and per-route policy lookup. |
| `state/` | Coordinator state machine, atomic `RuntimeSnapshot` generation, round-robin / P2C / consistent-hash target selection, active health checks, Prometheus metrics, and bounded NDJSON access-log queues. |
| `control/` | Dedicated management HTTP/TLS server for `/healthz`, `/metrics`, `/_lb/status`, atomic `/_lb/reload`, and dynamic pool target mutations. |
| `config/` | Strict JSON config parser, environment overrides (`apply_env_overrides`), and startup/hot-reload validator. |
| `acme_mgr/` | Background RFC 8555 ACME HTTP-01 challenge publisher, disk persistence, and live SNI certificate renewal. |
| `gateway/` & `cmd/goose-edge/` | Multi-threaded bootstrap, signal handling (`SIGHUP` reload, `SIGINT`/`SIGTERM` drain), secret zeroization, and CLI entrypoint. |

## Quick start

`goose-edge` can be run as a standalone gateway binary or imported as a Goose
library package (`edge.goose` + `edge.build`). Tested with Goose `v2026.5` and
`goose-wing@v0.4.0` on Linux `x86_64`, macOS `arm64`, and Windows `x86_64`.

### 1. Run as a standalone binary

```bash
just build
./build/goose-edge --check-config --config config.example.json
./build/goose-edge --config config.example.json
```

CLI flags:

- `--config <path>` or `--config=<path>`: JSON configuration path (fallback:
  `EDGE_CONFIG_PATH`).
- `--check-config`: Validate configuration and environment overrides, then
  exit.
- `--help`, `-h`: Print help text and exit.

On `SIGHUP`, the coordinator reloads configuration from the active config file
using the same atomic path as `POST /_lb/reload`. On shutdown signals,
`/healthz` transitions to `503` while workers finish active connections within
`drain_timeout_sec` and zeroize secrets on exit.

### 2. Embed as a Goose library

```goose
import std;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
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

## Configuration

Configuration is a JSON document containing six top-level sections:

- `listeners`: Array of listener entries (`name`, `bind_host`, `bind_port`,
  `protocol`, `enable_h2`, `enable_h3`, `client_ca_file`, `client_auth`,
  `client_cert_header`, `sni_certs`). HTTPS listeners negotiate `h2` and
  `http/1.1` over TLS 1.3 ALPN when `enable_h2` is true. Enabling `enable_h3`
  binds a dual-stack UDP QUIC socket on the same port, adds
  `Alt-Svc: h3=":<port>"`, emits HTTP/3 `GOAWAY` on drain, and enforces
  `strict_sni_host`, `max_conns_per_ip` with idle eviction, and
  `min_body_rate_bps` / `max_body_timeout_ms`. Setting `client_auth` to
  `"required"` (listener-level or per `sni_certs` override, with
  `client_ca_file`) verifies client certificates on TLS 1.3 and disables
  HTTP/3 UDP binding and `Alt-Svc: h3` advertisement on that listener. Setting
  `client_cert_header` to `true` forwards the verified leaf certificate in
  RFC 9440 `Client-Cert` (inbound `Client-Cert` and `Client-Cert-Chain` headers
  from clients are always stripped). With `workers >= 2`, the coordinator binds
  each UDP socket once and assigns it to worker `0` to prevent `EADDRINUSE`
  without `SO_REUSEPORT`.
- `control`: Control plane settings (`bind_host`, `bind_port`, `bearer_token`)
  served by a non-blocking `epoll`-multiplexed listener (up to `16` concurrent
  connections, `1s` pre-auth deadline, and bounded accept error backoff).
- `pools`: Backend pools (`name`, `policy` such as `round_robin`, `p2c`, or
  `consistent_hash`, optional `hash_key_source`, `health_check`,
  `outlier_detection`, `retry_budget`, `targets`). `outlier_detection` enables
  worker-local passive ejection (`enabled`, `consecutive_5xx` default `5`,
  `base_ejection_ms` default `30000`, `max_ejection_percent` default `50`).
  `retry_budget` bounds upstream retries in a sliding window (`enabled`,
  `max_retry_percent` default `20`, `min_concurrency` default `3`, `window_ms`
  default `10000`).
- `routes`: Routing rules matching `host` and `path_prefix` to a target `pool`,
  with optional `strip_prefix`, `allow_websocket`, `rate_limit`, and
  `disable_response_buffering`.
- `acme`: Optional ACME client settings (`enabled`, `directory_url`,
  `contact_email`, `storage_dir`, `domains`, `renew_before_days`,
  `accept_tos`).
- `runtime`: Worker and proxy limits (`workers`, `max_conns_per_worker`,
  `drain_timeout_sec`, `max_header_bytes`, `trust_xff`, `via_pseudonym`,
  `log_level`, `log_path`).

See [config.example.json](config.example.json) for a full reference file.

### Access logging

Workers record completed and error requests for HTTP/1.1 (`h1`), HTTP/2 (`h2`),
and HTTP/3 (`h3`). Each worker uses a bounded queue with capacity `1024`. Full
queues drop new log entries so logging never blocks traffic. The coordinator
polls queues in batches and writes NDJSON lines.

- Fields: `ts` (Unix seconds), `worker`, `listener`, `proto` (`h1`, `h2`,
  `h3`), `client_ip`, `method`, `path`, `status`, `latency_us`, `bytes`,
  `route`, `pool`, `target`, and `err`.
- Query stripping: `path` ends before the first `?` or `#` and truncates at 256
  bytes to prevent token leaks.
- Filtering (`runtime.log_level`): `debug` and `info` log all requests. `warn`
  logs `status >= 400` or errors. `error` logs `status >= 500` or errors.
- Destination (`runtime.log_path`): Non-empty paths append NDJSON batches to
  that file. Empty paths write NDJSON batches to `stdout`. File append errors
  log once to `stderr` and traffic continues.

## Control API

Mutating and operational endpoints require `Authorization: Bearer <token>`
matching `control.bearer_token`. The `/healthz` endpoint requires no token.

- `GET /healthz`: Returns `200 OK` (`{"status":"ok"}`) during normal operation,
  or `503 Service Unavailable` (`{"status":"draining"}`) during drain.
- `GET /metrics`: Emits Prometheus metrics (`edge_pool_requests_total`,
  `edge_target_requests_total`, `edge_target_health`, and connection gauges).
- `GET /_lb/status`: Returns JSON status with `config_version`, pools, and
  target health state.
- `POST /_lb/reload`: Atomically applies a JSON body or the on-disk config file
  when empty (`apply_env_overrides` runs for both paths). Hot reloads update
  `pools`, `routes`, `runtime`, `sni_certs`, and listener flags (`enable_h2`,
  `enable_h3`, `redirect_to_https`, TLS credentials) for active clients.
  Changes to boot-pinned listener sockets (`listeners` count, `bind_host`,
  `bind_port`, `protocol`), `control` (`bind_host`, `bind_port`,
  `bearer_token`, `tls`), or `acme` (`enabled`, `domains`, `directory_url`,
  `storage_dir`) return `409 Conflict`. Invalid configs return `400 Bad
  Request` and keep active traffic unaffected.
- `POST /_lb/pools/<pool>/targets`: Registers a target JSON object (`id`,
  `host`, `port`, `weight`).
- `POST /_lb/pools/<pool>/targets/<id>/drain`: Marks a target for drain so new
  requests route elsewhere while active connections finish.
- `DELETE /_lb/pools/<pool>/targets/<id>`: Removes an idle target (`200 OK`) or
  returns `409 Conflict` if active connections remain open.

## Build and test

Requires `goose`, `just`, and a C compiler (GCC or Clang). On Windows,
`Justfile` selects `../goose-wing/tools/gcc_noavx.cmd`.

```bash
just fmt-check
just check
just test
just build
```

`just build` produces `build/goose-edge` (or `build/goose-edge.exe` on
Windows). Run the static SLOC/smell radar or live RDTSC hot-path suite:

```bash
just sloc
just sloc-ratchet
just sloc-profile
```

## License

`goose-edge` uses the Apache License, Version 2.0. See [LICENSE](LICENSE) for
details.

Copyright (c) 2026 Lemon4ksan (Komolov Arsenii).
