# goose-edge vs nginx, HAProxy, Envoy, Caddy

Reproducible Linux container benchmark comparing `goose-edge` against four
production reverse proxies under identical worker count, CPU pinning, origin
server, TLS 1.3 certificate, and keep-alive settings.

## Test environment

- **Timestamp (UTC)**: `2026-11-29T15:20:50Z`
- **CPU**: `12th Gen Intel(R) Core(TM) i5-12400F` (12 logical cores)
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
| `goose-edge` | `goose-edge dcdf513 (goose-wing 116905d8)` |
| `nginx` | `nginx version: nginx/1.24.0 (Ubuntu)` |
| `haproxy` | `HAProxy version 2.8.30-0ubuntu0.24.04.2 2026/10/27 - https://haproxy.org/` |
| `envoy` | `envoy  version: a0504e87c5a246cb097b37049b1e4dc7706c2a90/1.32.2/Clean/RELEASE/BoringSSL` |
| `caddy` | `v2.9.1 h1:OEYiZ7DbCzAWVb6TNEkjRcSCRGHVoZsJinoDR/n9oaY=` |
| `wrk` | `wrk debian/4.1.0-4build2 [epoll] Copyright (C) 2012 Will Glozer` |
| `h2load` | `h2load nghttp2/1.59.0` |

## Throughput (requests/sec)

![Throughput comparison](chart_rps.svg)

| Proxy | S1a H1 64B (c=128) | S1b H1 1KB (c=256) | S2 TLS 1.3 H1 (c=128) | S3 TLS 1.3 H2 (c=64,m=32) | S5 64-Route Strip (c=128) | Errors |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **goose-edge** | 234,360 | 226,342 | 148,046 | 231,219 | 236,230 | 0 |
| nginx | 204,382 | 190,016 | 141,994 | 192,004 | 192,375 | 0 |
| HAProxy | 213,084 | 187,885 | 136,814 | 187,318 | 124,642 | 0 |
| Envoy | 62,450 | 59,459 | 56,478 | 69,860 | 59,990 | 0 |
| Caddy | 42,913 | 39,889 | 40,572 | 24,015 | 32,746 | 0 |

## Latency (ms)

![Tail latency comparison](chart_p99.svg)

| Proxy | S1a p50 / p99 | S1b p50 / p99 | S2 TLS p50 / p99 | S3 H2 mean / max | S5 64-Route p50 / p99 |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **goose-edge** | 0.51 / 1.47 | 1.08 / 2.38 | 0.82 / 1.68 | 8.77 / 28.68 | 0.52 / 0.98 |
| nginx | 0.61 / 1.06 | 1.30 / 2.25 | 0.90 / 1.45 | 10.53 / 67.10 | 0.66 / 1.38 |
| HAProxy | 0.58 / 1.00 | 1.32 / 2.38 | 0.91 / 1.76 | 11.13 / 28.55 | 1.00 / 1.72 |
| Envoy | 1.99 / 3.95 | 4.20 / 7.14 | 2.19 / 3.88 | 29.29 / 54.81 | 2.08 / 3.53 |
| Caddy | 2.76 / 9.95 | 6.08 / 17.93 | 2.90 / 10.86 | 85.30 / 285.00 | 3.62 / 12.99 |

## Startup time and memory footprint

![Memory footprint comparison](chart_rss.svg)

| Proxy | Cold start (ms) | Idle RSS (MB) | Peak RSS under load (MB) | 2,000 idle conns RSS (MB) |
| :--- | ---: | ---: | ---: | ---: |
| **goose-edge** | 10.4 | 16.2 | 102.1 | 18.1 (2000/2000) |
| nginx | 8.0 | 34.0 | 70.4 | 36.7 (2000/2000) |
| HAProxy | 50.6 | 20.7 | 61.9 | 22.9 (2000/2000) |
| Envoy | 40.7 | 52.6 | 140.3 | 82.0 (2000/2000) |
| Caddy | 31.3 | 40.7 | 236.6 | 95.9 (2000/2000) |

## goose-edge optimization delta (baseline vs current)

| Scenario | Baseline RPS | Optimized RPS | Speedup | Baseline p99 (ms) | Optimized p99 (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| S1a: HTTP/1.1 64B (c=128) | 18,300 | 234,360 | **12.81x** | 11.46 | 1.47 |
| S1b: HTTP/1.1 1KB JSON (c=256) | 17,387 | 226,342 | **13.02x** | 18.23 | 2.38 |
| S2: HTTPS TLS 1.3 HTTP/1.1 1KB (c=128) | 0 | 148,046 | **fixed** | - | 1.68 |
| S3: HTTPS TLS 1.3 HTTP/2 1KB (c=64, m=32) | 0 | 231,219 | **fixed** | - | 8.77 (mean) |
| S5: 64-Route Prefix Strip HTTP/1.1 1KB (c=128) | 16,679 | 236,230 | **14.16x** | 11.84 | 0.98 |

## Reproduction

```bash
python3 bench/vs-vendors/run.py --duration 15 --warmup 3
```
