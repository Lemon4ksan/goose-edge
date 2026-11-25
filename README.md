# goose-edge

A multi-threaded HTTP and TLS edge reverse proxy and load balancer written in
Goose using `goose-wing`.

## Architecture

`goose-edge` splits connection acceptance, dataplane I/O, control requests, and
TLS certificate management across dedicated threads.

| Thread role | Responsibility |
| :--- | :--- |
| Acceptors | Bind sockets with `net::tcp_listen` and dispatch packed FDs by `fnv1a_64(client_ip) % workers` over `core::SpscRing`. |
| Dataplane workers | Run non-blocking HTTP/1.1, HTTP/2 (`enable_h2`), HTTP/3/QUIC over UDP (`enable_h3`), WebSocket, and SSE proxy state machines across `WorkerRuntime` and `RuntimeSnapshot`. |
| Coordinator | Process control commands, telemetry, health ticks, SPSC snapshot frames, `SIGHUP` reloads, and shutdown drains. |
| Control server | Serve `/healthz`, `/metrics`, `/_lb/status`, and runtime mutation endpoints on a dedicated socket. |
| ACME manager | Publish HTTP-01 challenges and swap SNI certificates through the coordinator when enabled. |

## Build and test

Requires `goose`, `just`, and a C compiler configured for your platform. On
Windows, `Justfile` selects `../goose-wing/tools/gcc_noavx.cmd`.

```bash
just fmt-check
just check
just test
just build
```

`just build` creates `build/goose-edge` (or `build/goose-edge.exe` on Windows).

### Running

```bash
./build/goose-edge --config config.example.json
./build/goose-edge --check-config --config config.example.json
./build/goose-edge --help
```

CLI flags:

- `--config <path>` or `--config=<path>`: JSON configuration path (fallback:
  `EDGE_CONFIG_PATH`).
- `--check-config`: Validate configuration and environment overrides, then exit.
- `--help`, `-h`: Print help text and exit.

On `SIGHUP`, the coordinator reloads configuration from the active config file
using the same atomic path as `POST /_lb/reload`. On shutdown signals,
`/healthz` transitions to `503` while workers finish active connections within
`drain_timeout_sec` and zeroize secrets on exit.

## Configuration

Configuration is a JSON document containing six top-level sections:

- `listeners`: Array of listener entries (`name`, `bind_host`, `bind_port`,
  `protocol`, `enable_h2`, `enable_h3`). HTTPS listeners negotiate `h2` and
  `http/1.1` over TLS 1.3 ALPN when `enable_h2` is true. Enabling `enable_h3`
  binds a dual-stack UDP QUIC socket on the same port, adds
  `Alt-Svc: h3=":<port>"`, and emits HTTP/3 `GOAWAY` on drain. With
  `workers >= 2`, the coordinator binds each UDP socket once and assigns it to
  worker `0` to prevent `EADDRINUSE` without `SO_REUSEPORT`.
- `control`: Control plane settings (`bind_host`, `bind_port`, `bearer_token`).
- `pools`: Backend pools (`name`, `policy` such as `round_robin` or
  `consistent_hash`, optional `hash_key_source`, `health_check`, `targets`).
- `routes`: Routing rules matching `host` and `path_prefix` to a target `pool`,
  with optional `disable_response_buffering`.
- `acme`: Optional ACME client settings (`enabled`, `directory_url`,
  `contact_email`, `storage_dir`, `domains`, `renew_before_days`, `accept_tos`).
- `runtime`: Worker and proxy limits (`workers`, `max_conns_per_worker`,
  `drain_timeout_sec`, `max_header_bytes`, `trust_xff`, `via_pseudonym`,
  `log_level`, `log_path`).

See [config.example.json](config.example.json) for a full reference file.

### Access logging

Workers record completed and error requests for HTTP/1.1 (`h1`), HTTP/2 (`h2`),
and HTTP/3 (`h3`). Each worker uses a bounded queue with capacity `1024`. Full
queues drop new log entries so logging never blocks traffic. The coordinator
polls queues in batches and writes NDJSON lines.

- Fields: `ts` (Unix seconds), `worker`, `listener`, `proto` (`h1`, `h2`, `h3`),
  `client_ip`, `method`, `path`, `status`, `latency_us`, `bytes`, `route`,
  `pool`, `target`, and `err`.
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
  `enable_h3`, `redirect_to_https`, TLS credentials) cleanly for active clients.
  Changes to boot-pinned listener sockets (`listeners` count, `bind_host`,
  `bind_port`, `protocol`) return `409 Conflict`. Changes to `control`
  (`bind_host`, `bind_port`, `bearer_token`, `tls`) or `acme` (`enabled`,
  `domains`, `directory_url`, `storage_dir`) also return `409 Conflict`. Invalid
  configs return `400 Bad Request` and keep active traffic unaffected.
- `POST /_lb/pools/<pool>/targets`: Registers a target JSON object (`id`,
  `host`, `port`, `weight`).
- `POST /_lb/pools/<pool>/targets/<id>/drain`: Marks a target for drain so new
  requests route elsewhere while active connections finish.
- `DELETE /_lb/pools/<pool>/targets/<id>`: Removes an idle target (`200 OK`) or
  returns `409 Conflict` if active connections remain open.
