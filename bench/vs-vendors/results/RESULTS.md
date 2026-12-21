# goose-edge vs nginx, HAProxy, Envoy, Caddy

Reproducible Linux container benchmark comparing `goose-edge` against four
production reverse proxies under identical worker count, CPU pinning, origin
server, TLS 1.3 certificate, and keep-alive settings.

## Test environment

- **Timestamp (UTC)**: `2026-12-17T13:46:27Z`
- **CPU**: `AMD Ryzen 5 5500U with Radeon Graphics` (12 logical cores)
- **Kernel**: `Linux 6.18.58.1-microsoft-standard-WSL2`
- **CPU pinning**: upstream `CPUs 0-1` (2 threads), proxy `CPUs 2-5` (4 workers), loadgen `CPUs 6-9` (4 threads)
- **Run timing**: `3s` warmup + `15s` measured per scenario
- **Access logging**: disabled (`error`-only) on all 5 proxies
- **Upstream**: shared multi-threaded C `epoll` + `SO_REUSEPORT` HTTP/1.1 keep-alive origin
- **TLS**: shared ECDSA P-256 certificate, TLS 1.3, ALPN `h2, http/1.1`
- **2,000 idle conns RSS**: measured on a clean idle proxy instance before throughput runs
- **Load generator clock**: `wrk` runs with `wrk_monotonic_gtod.so` (`CLOCK_MONOTONIC` shim, applied to `wrk` only)

### Software versions

| Component | Version |
| :--- | :--- |
| `goose-edge` | `goose-edge 8f6b025 (goose-wing v0.4.0)` |
| `nginx` | `nginx version: nginx/1.24.0 (Ubuntu)` |
| `haproxy` | `HAProxy version 2.8.30-0ubuntu0.24.04.2 2026/10/27 - https://haproxy.org/` |
| `envoy` | `envoy  version: a0504e87c5a246cb097b37049b1e4dc7706c2a90/1.32.2/Clean/RELEASE/BoringSSL` |
| `caddy` | `v2.9.1 h1:OEYiZ7DbCzAWVb6TNEkjRcSCRGHVoZsJinoDR/n9oaY=` |
| `wrk` | `wrk debian/4.1.0-4build2 [epoll] Copyright (C) 2012 Will Glozer` |
| `h2load` | `h2load nghttp2/1.59.0` |

## Throughput (requests/sec)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="chart_rps-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="chart_rps-light.svg">
  <img alt="Throughput comparison" src="chart_rps-light.svg" width="796">
</picture>

| Proxy | S1a H1 64B (c=128) | S1b H1 1KB (c=256) | S2 TLS 1.3 H1 (c=128) | S3 TLS 1.3 H2 (c=64,m=32) | S5 64-Route Strip (c=128) | Errors |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **goose-edge** | 63,970 | 59,573 | 38,826 | 80,032 | 59,716 | 0 |
| nginx | 48,582 | 52,805 | 37,619 | 59,461 | 44,244 | 0 |
| HAProxy | 57,073 | 50,704 | 36,573 | 60,971 | 38,598 | 0 |
| Envoy | 20,505 | 19,819 | 15,912 | 24,685 | 16,166 | 0 |
| Caddy | 12,759 | 11,684 | 12,659 | 10,571 | 13,186 | 0 |

## Latency (ms)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="chart_p99-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="chart_p99-light.svg">
  <img alt="Tail latency comparison" src="chart_p99-light.svg" width="760">
</picture>

| Proxy | S1a p50 / p99 | S1b p50 / p99 | S2 TLS p50 / p99 | S3 H2 mean / max | S5 64-Route p50 / p99 |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **goose-edge** | 1.94 / 3.46 | 4.21 / 6.84 | 3.18 / 6.36 | 25.62 / 63.33 | 2.08 / 3.63 |
| nginx | 2.55 / 4.41 | 4.79 / 6.90 | 3.31 / 5.41 | 34.33 / 91.30 | 2.75 / 4.47 |
| HAProxy | 2.16 / 5.29 | 4.99 / 7.58 | 3.48 / 4.97 | 33.52 / 63.10 | 3.28 / 5.38 |
| Envoy | 5.90 / 10.83 | 12.24 / 20.03 | 7.83 / 12.50 | 82.84 / 183.04 | 7.51 / 15.24 |
| Caddy | 9.28 / 35.65 | 20.50 / 64.51 | 9.41 / 33.44 | 193.63 / 703.98 | 9.02 / 33.38 |

## Startup time and memory footprint

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="chart_rss-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="chart_rss-light.svg">
  <img alt="Memory footprint comparison" src="chart_rss-light.svg" width="760">
</picture>

| Proxy | Cold start (ms) | Idle RSS (MB) | Peak RSS under load (MB) | 2,000 idle conns RSS (MB) |
| :--- | ---: | ---: | ---: | ---: |
| **goose-edge** | 36.7 | 26.8 | 125.7 | 29.8 (2000/2000) |
| nginx | 12.6 | 34.2 | 69.1 | 36.7 (2000/2000) |
| HAProxy | 71.2 | 20.9 | 61.5 | 23.1 (2000/2000) |
| Envoy | 53.5 | 52.7 | 145.2 | 82.1 (2000/2000) |
| Caddy | 48.6 | 39.9 | 254.5 | 86.7 (2000/2000) |

## Reproduction

```bash
python3 bench/vs-vendors/run.py --duration 15 --warmup 3
```
