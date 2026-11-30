# goose-edge vs nginx, HAProxy, Envoy, and Caddy

Reproducible Linux Docker benchmark suite comparing `goose-edge` against four
production edge reverse proxies under identical conditions.

## Scenarios

| ID | Workload | Client | Concurrency |
| :--- | :--- | :--- | :--- |
| `s1a` | HTTP/1.1 64B JSON | `wrk` | 4 threads, 128 connections |
| `s1b` | HTTP/1.1 1KB JSON | `wrk` | 4 threads, 256 connections |
| `s2` | HTTPS TLS 1.3 HTTP/1.1 1KB JSON | `wrk` | 4 threads, 128 connections |
| `s3` | HTTPS TLS 1.3 HTTP/2 1KB JSON | `h2load` | 4 threads, 64 conns x 32 streams |
| `s5` | 64-route prefix strip HTTP/1.1 1KB | `wrk` | 4 threads, 128 connections |
| `s6` | Cold start, idle RSS, 2,000 idle conns RSS | probe + `conn_hold.py` | 2,000 keep-alive sockets |

## Fairness guarantees

- Same host container, kernel, and multi-threaded C `epoll` + `SO_REUSEPORT`
  origin server (`upstream.c`, pinned to CPUs `0-1`).
- Identical worker count (`4`) pinned to CPUs `2-5`; load generator pinned to
  CPUs `6-9` (`taskset`).
- Upstream HTTP/1.1 keep-alive enabled and access logging disabled (`error`
  only) on all five proxies.
- Shared ECDSA P-256 TLS 1.3 certificate (`ALPN: h2, http/1.1`).
- Process-tree `VmRSS` summed across master and all worker PIDs.
- `s6` 2,000 idle keep-alive connections RSS is measured on a clean idle proxy
  instance before throughput runs so prior HTTP/2 or TLS memory is not carried
  over.
- `wrk` runs with [`wrk_monotonic_gtod.c`](wrk_monotonic_gtod.c) preloaded via
  `LD_PRELOAD` (applied identically to `wrk` only, never to proxies) to anchor
  `gettimeofday()` to `CLOCK_MONOTONIC` and avoid `wrk 4.1.0` unsigned timeout
  underflow when a VM or NTP host steps `CLOCK_REALTIME` backward.
- All proxy configs live in [`configs/`](configs/) for direct inspection.

## Quick start

```bash
# Full 5-proxy suite (builds image + runs all scenarios + writes results/RESULTS.md)
python3 bench/vs-vendors/run.py --duration 15 --warmup 3

# Run a single proxy or subset of scenarios
python3 bench/vs-vendors/run.py --proxies goose-edge,nginx --scenarios s1a,s1b --duration 10

# Pure Docker build and run (fetches pinned goose-wing release automatically)
docker build -f bench/vs-vendors/Dockerfile -t goose-edge-bench:latest .
docker run --rm --ulimit nofile=65536:65536 -v "$(pwd)/bench/vs-vendors/results:/bench/out" \
    goose-edge-bench:latest --duration 15 --warmup 3
```
