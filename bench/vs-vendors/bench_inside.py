#!/usr/bin/env python3
"""In-container benchmark orchestrator for goose-edge vs nginx, HAProxy, Envoy, Caddy."""
import argparse
import json
import os
import platform
import re
import shutil
import signal
import socket
import ssl
import statistics
import subprocess
import sys
import threading
import time
from pathlib import Path

BENCH_DIR = Path("/bench")
CFG_SRC = BENCH_DIR / "configs"
CFG_TMP = Path("/tmp/bench_cfg")
ALL_PROXIES = ["goose-edge", "nginx", "haproxy", "envoy", "caddy"]
ALL_SCENARIOS = ["s1a", "s1b", "s2", "s3", "s5", "s6"]


def detect_cpu_pins() -> tuple[str, str, str]:
    ncpu = os.cpu_count() or 4
    if ncpu >= 10:
        return "0-1", "2-5", "6-9"
    if ncpu >= 8:
        return "0", "1-4", "5-7"
    if ncpu >= 6:
        return "0", "1-3", "4-5"
    all_range = f"0-{ncpu - 1}"
    return all_range, all_range, all_range


def get_cpu_model() -> str:
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as f:
            for line in f:
                if line.lower().startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def get_cmd_version(cmd: list[str]) -> str:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        out = (p.stdout + "\n" + p.stderr).strip()
        for line in out.splitlines():
            line = line.strip()
            if line:
                return line
    except Exception as exc:
        return f"error: {exc}"
    return "unknown"


def collect_versions() -> dict[str, str]:
    return {
        "goose-edge": os.environ.get("GOOSE_EDGE_VERSION", "goose-edge (local)"),
        "nginx": get_cmd_version(["nginx", "-v"]),
        "haproxy": get_cmd_version(["haproxy", "-v"]),
        "envoy": get_cmd_version(["envoy", "--version"]),
        "caddy": get_cmd_version(["caddy", "version"]),
        "wrk": get_cmd_version(["wrk", "--version"]),
        "h2load": get_cmd_version(["h2load", "--version"]),
    }


def get_process_tree_pids(root_pid: int) -> list[int]:
    children_map: dict[int, list[int]] = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        try:
            with open(f"/proc/{pid}/stat", encoding="utf-8") as f:
                data = f.read()
            rparen = data.rfind(")")
            if rparen < 0:
                continue
            fields = data[rparen + 2 :].split()
            ppid = int(fields[1])
            children_map.setdefault(ppid, []).append(pid)
        except OSError:
            continue
    res = []
    stack = [root_pid]
    seen = set()
    while stack:
        cur = stack.pop()
        if cur in seen or not os.path.exists(f"/proc/{cur}"):
            continue
        seen.add(cur)
        res.append(cur)
        stack.extend(children_map.get(cur, []))
    return res


def get_tree_rss_kb(root_pid: int) -> int:
    total = 0
    for pid in get_process_tree_pids(root_pid):
        try:
            with open(f"/proc/{pid}/status", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        parts = line.split()
                        if len(parts) >= 2:
                            total += int(parts[1])
                        break
        except OSError:
            continue
    return total


class RssSampler:
    def __init__(self, pid: int, interval: float = 0.2):
        self.pid = pid
        self.interval = interval
        self.peak_kb = 0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        while not self._stop.is_set():
            kb = get_tree_rss_kb(self.pid)
            if kb > self.peak_kb:
                self.peak_kb = kb
            self._stop.wait(self.interval)

    def start(self) -> None:
        self.peak_kb = get_tree_rss_kb(self.pid)
        self._thread.start()

    def stop(self) -> float:
        self._stop.set()
        self._thread.join(timeout=2.0)
        kb = get_tree_rss_kb(self.pid)
        if kb > self.peak_kb:
            self.peak_kb = kb
        return round(self.peak_kb / 1024.0, 2)


def generate_configs() -> None:
    if CFG_TMP.exists():
        shutil.rmtree(CFG_TMP)
    CFG_TMP.mkdir(parents=True, exist_ok=True)
    for d in ("nginx_body", "nginx_proxy", "nginx_fastcgi", "nginx_uwsgi", "nginx_scgi", "caddy_data", "caddy_cfg"):
        Path(f"/tmp/{d}").mkdir(parents=True, exist_ok=True)

    # Copy base configs
    for name in ("goose-edge.json", "nginx.conf", "haproxy.cfg", "envoy.yaml", "Caddyfile"):
        shutil.copy2(CFG_SRC / name, CFG_TMP / name)

    # 1. goose-edge 64-route config (MAX_ROUTES = 64)
    ge_cfg = json.loads((CFG_SRC / "goose-edge.json").read_text(encoding="utf-8"))
    ge_cfg["routes"] = [
        {
            "name": f"svc-{i:02d}",
            "host": "*",
            "path_prefix": f"/api/v1/svc-{i:02d}",
            "strip_prefix": f"/api/v1/svc-{i:02d}",
            "pool": "origin",
            "preserve_host": True,
            "allow_websocket": False,
            "max_body_bytes": 1048576,
            "retry_idempotent_on_connect_fail": 0,
        }
        for i in range(64)
    ]
    (CFG_TMP / "goose-edge-routes.json").write_text(json.dumps(ge_cfg, indent=2), encoding="utf-8")

    # 2. nginx 64-route config (exact prefix strip per route)
    nginx_locs = "\n".join(
        f"        location /api/v1/svc-{i:02d}/ {{\n"
        f"            proxy_pass http://origin/;\n"
        f"            proxy_http_version 1.1;\n"
        f"            proxy_set_header Connection \"\";\n"
        f"            proxy_set_header Host $http_host;\n"
        f"        }}"
        for i in range(64)
    )
    nginx_routes = f"""daemon off;
pid /tmp/nginx.pid;
worker_processes 4;
worker_rlimit_nofile 65536;
error_log /tmp/nginx_error.log crit;

events {{
    worker_connections 8192;
    multi_accept on;
    use epoll;
}}

http {{
    access_log off;
    server_tokens off;
    sendfile on;
    tcp_nopush on;
    tcp_nodelay on;
    keepalive_timeout 65;
    keepalive_requests 1000000;

    client_body_temp_path /tmp/nginx_body;
    proxy_temp_path /tmp/nginx_proxy;
    fastcgi_temp_path /tmp/nginx_fastcgi;
    uwsgi_temp_path /tmp/nginx_uwsgi;
    scgi_temp_path /tmp/nginx_scgi;

    upstream origin {{
        server 127.0.0.1:18080;
        keepalive 512;
        keepalive_requests 1000000;
        keepalive_timeout 60s;
    }}

    server {{
        listen 127.0.0.1:18000 reuseport backlog=4096;
        server_name _;
{nginx_locs}
    }}
}}
"""
    (CFG_TMP / "nginx-routes.conf").write_text(nginx_routes, encoding="utf-8")

    # 3. HAProxy 64-route config (all ACLs + http-request rules before use_backend)
    ha_acls = "\n".join(
        f"    acl is_svc_{i:02d} path_beg /api/v1/svc-{i:02d}/"
        for i in range(64)
    )
    ha_rewrites = "\n".join(
        f"    http-request replace-path ^/api/v1/svc-{i:02d}(/.*)$ \\1 if is_svc_{i:02d}"
        for i in range(64)
    )
    ha_routes = f"""global
    nbthread 4
    maxconn 8192

defaults
    mode http
    maxconn 8192
    option http-keep-alive
    http-reuse always
    timeout connect 5s
    timeout client 60s
    timeout server 60s
    timeout http-keep-alive 60s

frontend http_in
    bind 127.0.0.1:18000 backlog 4096
{ha_acls}
{ha_rewrites}
    default_backend origin

backend origin
    server origin-1 127.0.0.1:18080 maxconn 2048 pool-max-conn 2048
"""
    (CFG_TMP / "haproxy-routes.cfg").write_text(ha_routes, encoding="utf-8")

    # 4. Envoy 64-route config
    envoy_routes_list = "\n".join(
        f"                        - match: {{ prefix: \"/api/v1/svc-{i:02d}/\" }}\n"
        f"                          route: {{ cluster: origin, prefix_rewrite: \"/\" }}"
        for i in range(64)
    )
    envoy_routes = f"""static_resources:
  listeners:
    - name: http_in
      address:
        socket_address:
          address: 127.0.0.1
          port_value: 18000
      enable_reuse_port: true
      tcp_backlog_size: 4096
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: http_in
                codec_type: HTTP1
                route_config:
                  name: local_route
                  virtual_hosts:
                    - name: default
                      domains: ["*"]
                      routes:
{envoy_routes_list}
                http_filters:
                  - name: envoy.filters.http.router
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
                      dynamic_stats: false
  clusters:
    - name: origin
      connect_timeout: 5s
      type: STATIC
      circuit_breakers:
        thresholds:
          - max_connections: 4096
            max_pending_requests: 4096
            max_requests: 4096
      load_assignment:
        cluster_name: origin
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address:
                      address: 127.0.0.1
                      port_value: 18080
"""
    (CFG_TMP / "envoy-routes.yaml").write_text(envoy_routes, encoding="utf-8")

    # 5. Caddy 64-route config
    caddy_handlers = "\n".join(
        f"    handle_path /api/v1/svc-{i:02d}/* {{\n"
        f"        reverse_proxy 127.0.0.1:18080 {{\n"
        f"            transport http {{\n"
        f"                keepalive 60s\n"
        f"                keepalive_idle_conns 512\n"
        f"                keepalive_idle_conns_per_host 512\n"
        f"            }}\n"
        f"        }}\n"
        f"    }}"
        for i in range(64)
    )
    caddy_routes = f"""{{
    admin off
    auto_https off
    persist_config off
    log {{
        level ERROR
    }}
}}

http://:18000 {{
    bind 127.0.0.1
{caddy_handlers}
}}
"""
    (CFG_TMP / "Caddyfile-routes").write_text(caddy_routes, encoding="utf-8")


def proxy_command(proxy: str, routes_mode: bool) -> tuple[list[str], dict[str, str]]:
    env = os.environ.copy()
    if proxy == "goose-edge":
        cfg = CFG_TMP / ("goose-edge-routes.json" if routes_mode else "goose-edge.json")
        return [str(BENCH_DIR / "bin/goose-edge"), "--config", str(cfg)], env
    if proxy == "nginx":
        cfg = CFG_TMP / ("nginx-routes.conf" if routes_mode else "nginx.conf")
        return ["nginx", "-c", str(cfg)], env
    if proxy == "haproxy":
        cfg = CFG_TMP / ("haproxy-routes.cfg" if routes_mode else "haproxy.cfg")
        return ["haproxy", "-f", str(cfg)], env
    if proxy == "envoy":
        cfg = CFG_TMP / ("envoy-routes.yaml" if routes_mode else "envoy.yaml")
        return [
            "envoy", "-c", str(cfg),
            "--concurrency", "4",
            "--log-level", "error",
            "--disable-hot-restart",
        ], env
    if proxy == "caddy":
        cfg = CFG_TMP / ("Caddyfile-routes" if routes_mode else "Caddyfile")
        env["GOMAXPROCS"] = "4"
        env["XDG_DATA_HOME"] = "/tmp/caddy_data"
        env["XDG_CONFIG_HOME"] = "/tmp/caddy_cfg"
        return ["caddy", "run", "--config", str(cfg), "--adapter", "caddyfile"], env
    raise ValueError(f"unknown proxy: {proxy}")


def http_probe(host: str, port: int, path: str, use_tls: bool = False, timeout: float = 0.5) -> tuple[bool, int]:
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.settimeout(timeout)
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            s = ctx.wrap_socket(s, server_hostname="localhost")
        req = f"GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode()
        s.sendall(req)
        data = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
        s.close()
        if b"\r\n\r\n" not in data:
            return False, 0
        head, body = data.split(b"\r\n\r\n", 1)
        return (b" 200 " in head.split(b"\r\n", 1)[0]), len(body)
    except OSError:
        return False, 0


def start_pinned(cmd: list[str], cpu_pin: str, env: dict[str, str] | None = None, log_path: str = "/tmp/proc.log") -> subprocess.Popen:
    full_cmd = ["taskset", "-c", cpu_pin] + cmd
    logf = open(log_path, "wb")
    p = subprocess.Popen(
        full_cmd,
        stdout=logf,
        stderr=subprocess.STDOUT,
        env=env,
        start_new_session=True,
    )
    p._logf = logf  # type: ignore[attr-defined]
    return p


def stop_proc(p: subprocess.Popen | None) -> None:
    if p is None:
        return
    try:
        os.killpg(os.getpgid(p.pid), signal.SIGTERM)
    except OSError:
        pass
    try:
        p.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(p.pid), signal.SIGKILL)
        except OSError:
            pass
        try:
            p.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            pass
    logf = getattr(p, "_logf", None)
    if logf:
        try:
            logf.close()
        except OSError:
            pass
    time.sleep(0.15)


def wait_ready(port: int, path: str, use_tls: bool = False, timeout_s: float = 15.0) -> float | None:
    t0 = time.perf_counter()
    deadline = t0 + timeout_s
    while time.perf_counter() < deadline:
        ok, _ = http_probe("127.0.0.1", port, path, use_tls=use_tls, timeout=0.25)
        if ok:
            return (time.perf_counter() - t0) * 1000.0
        time.sleep(0.002)
    return None


def run_wrk(
    url: str,
    threads: int,
    conns: int,
    warmup_s: int,
    duration_s: int,
    load_pin: str,
    proxy_pid: int,
) -> dict:
    lua = str(BENCH_DIR / "wrk_report.lua")
    wrk_env = dict(os.environ)
    gtod_shim = BENCH_DIR / "bin" / "wrk_monotonic_gtod.so"
    if gtod_shim.exists():
        wrk_env["LD_PRELOAD"] = str(gtod_shim)
    if warmup_s > 0:
        subprocess.run(
            ["taskset", "-c", load_pin, "wrk", f"-t{threads}", f"-c{conns}", f"-d{warmup_s}s", "--timeout", "5s", url],
            capture_output=True,
            text=True,
            env=wrk_env,
            timeout=warmup_s + 30,
        )
    sampler = RssSampler(proxy_pid)
    sampler.start()
    proc = subprocess.run(
        ["taskset", "-c", load_pin, "wrk", f"-t{threads}", f"-c{conns}", f"-d{duration_s}s", "--timeout", "5s", "-s", lua, url],
        capture_output=True,
        text=True,
        env=wrk_env,
        timeout=duration_s + 45,
    )
    peak_rss_mb = sampler.stop()
    m = re.search(r"WRK_JSON:(\{.*\})", proc.stdout)
    if not m:
        return {
            "error": f"wrk parse failed (rc={proc.returncode}): {proc.stdout[-400:]} {proc.stderr[-400:]}",
            "peak_rss_mb": peak_rss_mb,
        }
    data = json.loads(m.group(1))
    data["peak_rss_mb"] = peak_rss_mb
    data["p50_ms"] = round(data["p50_us"] / 1000.0, 3)
    data["p90_ms"] = round(data["p90_us"] / 1000.0, 3)
    data["p99_ms"] = round(data["p99_us"] / 1000.0, 3)
    data["p999_ms"] = round(data["p999_us"] / 1000.0, 3)
    return data


def parse_time_to_ms(val: str) -> float:
    m = re.match(r"^([0-9.]+)(us|ms|s)$", val.strip())
    if not m:
        return 0.0
    num = float(m.group(1))
    unit = m.group(2)
    if unit == "us":
        return num / 1000.0
    if unit == "s":
        return num * 1000.0
    return num


def run_h2load(
    url: str,
    threads: int,
    clients: int,
    max_streams: int,
    warmup_s: int,
    duration_s: int,
    load_pin: str,
    proxy_pid: int,
) -> dict:
    cmd = [
        "taskset", "-c", load_pin,
        "h2load",
        f"-t{threads}",
        f"-c{clients}",
        f"-m{max_streams}",
        f"--warm-up-time={warmup_s}",
        f"-D{duration_s}",
        url,
    ]
    sampler = RssSampler(proxy_pid)
    sampler.start()
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=warmup_s + duration_s + 45)
    peak_rss_mb = sampler.stop()
    out = proc.stdout + "\n" + proc.stderr

    m_fin = re.search(r"finished in\s+[0-9.]+(?:us|ms|s),\s+([0-9.]+)\s+req/s", out)
    m_req = re.search(r"requests:\s+(\d+)\s+total,\s+(\d+)\s+started,\s+(\d+)\s+done,\s+(\d+)\s+succeeded,\s+(\d+)\s+failed,\s+(\d+)\s+errored", out)
    m_st = re.search(r"status codes:\s+(\d+)\s+2xx,\s+(\d+)\s+3xx,\s+(\d+)\s+4xx,\s+(\d+)\s+5xx", out)
    m_lat = re.search(r"time for request:\s+([0-9.]+(?:us|ms|s))\s+([0-9.]+(?:us|ms|s))\s+([0-9.]+(?:us|ms|s))\s+([0-9.]+(?:us|ms|s))", out)

    if not (m_fin and m_req and m_st):
        return {
            "error": f"h2load parse failed (rc={proc.returncode}): {out[-500:]}",
            "peak_rss_mb": peak_rss_mb,
        }
    total_req = int(m_req.group(1))
    succeeded = int(m_req.group(4))
    failed = int(m_req.group(5))
    errored = int(m_req.group(6))
    s2xx = int(m_st.group(1))
    s_non2xx = int(m_st.group(2)) + int(m_st.group(3)) + int(m_st.group(4))
    return {
        "rps": round(float(m_fin.group(1)), 2),
        "requests": succeeded,
        "total": total_req,
        "status_2xx": s2xx,
        "err_total": failed + errored + s_non2xx,
        "failed": failed,
        "errored": errored,
        "min_ms": round(parse_time_to_ms(m_lat.group(1)), 3) if m_lat else 0.0,
        "max_ms": round(parse_time_to_ms(m_lat.group(2)), 3) if m_lat else 0.0,
        "mean_ms": round(parse_time_to_ms(m_lat.group(3)), 3) if m_lat else 0.0,
        "sd_ms": round(parse_time_to_ms(m_lat.group(4)), 3) if m_lat else 0.0,
        "peak_rss_mb": peak_rss_mb,
    }


def measure_conn_hold_rss(proxy_pid: int, load_pin: str, count: int = 2000) -> dict:
    proc = subprocess.Popen(
        ["taskset", "-c", load_pin, "python3", str(BENCH_DIR / "conn_hold.py"), "127.0.0.1", "18000", str(count), "2.5"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    held_str = ""
    if proc.stdout:
        held_str = proc.stdout.readline().strip()
    time.sleep(0.5)
    rss_mb = round(get_tree_rss_kb(proxy_pid) / 1024.0, 2)
    proc.wait(timeout=30)
    ok = 0
    m = re.match(r"HELD:(\d+)/(\d+)", held_str)
    if m:
        ok = int(m.group(1))
    return {"held": ok, "target": count, "rss_mb": rss_mb}


def bench_proxy(
    proxy: str,
    scenarios: list[str],
    warmup_s: int,
    duration_s: int,
    proxy_pin: str,
    load_pin: str,
) -> dict:
    res: dict = {"proxy": proxy}
    log_path = f"/tmp/proxy_{proxy}.log"

    # S6a: Cold start (3 trials) + Idle RSS + S6b: 2000 idle keep-alive conns on clean instance
    if "s6" in scenarios:
        starts = []
        idle_rss_samples = []
        for trial in range(3):
            cmd, env = proxy_command(proxy, routes_mode=False)
            p = start_pinned(cmd, proxy_pin, env=env, log_path=log_path)
            ms = wait_ready(18000, "/small", use_tls=False, timeout_s=15.0)
            if ms is not None:
                starts.append(ms)
                time.sleep(0.4)
                idle_rss_samples.append(get_tree_rss_kb(p.pid) / 1024.0)
                if trial == 2:
                    print(f"  [{proxy}] S6 2000 idle keep-alive conns RSS...", flush=True)
                    res["s6_2k_conns"] = measure_conn_hold_rss(p.pid, load_pin, 2000)
            stop_proc(p)
        res["s6_startup_ms"] = round(statistics.median(starts), 2) if starts else None
        res["s6_idle_rss_mb"] = round(statistics.median(idle_rss_samples), 2) if idle_rss_samples else None

    # Base proxy instance for S1a, S1b, S2, S3
    need_base = any(s in scenarios for s in ("s1a", "s1b", "s2", "s3"))
    if need_base:
        cmd, env = proxy_command(proxy, routes_mode=False)
        p = start_pinned(cmd, proxy_pin, env=env, log_path=log_path)
        ready_http = wait_ready(18000, "/small", use_tls=False, timeout_s=15.0)
        ready_https = wait_ready(18443, "/json", use_tls=True, timeout_s=15.0) if ("s2" in scenarios or "s3" in scenarios) else 0.0
        if ready_http is None or ready_https is None:
            tail = Path(log_path).read_text(encoding="utf-8", errors="replace")[-800:] if Path(log_path).exists() else ""
            res["startup_error"] = f"http={ready_http} https={ready_https} log={tail}"
            stop_proc(p)
            return res

        if "s1a" in scenarios:
            print(f"  [{proxy}] S1a H1 64B (c=128)...", flush=True)
            res["s1a"] = run_wrk("http://127.0.0.1:18000/small", 4, 128, warmup_s, duration_s, load_pin, p.pid)
        if "s1b" in scenarios:
            print(f"  [{proxy}] S1b H1 1KB (c=256)...", flush=True)
            res["s1b"] = run_wrk("http://127.0.0.1:18000/json", 4, 256, warmup_s, duration_s, load_pin, p.pid)
        if "s2" in scenarios:
            print(f"  [{proxy}] S2 TLS 1.3 H1 1KB (c=128)...", flush=True)
            res["s2"] = run_wrk("https://localhost:18443/json", 4, 128, warmup_s, duration_s, load_pin, p.pid)
        if "s3" in scenarios:
            print(f"  [{proxy}] S3 TLS 1.3 H2 1KB (c=64, m=32)...", flush=True)
            res["s3"] = run_h2load("https://127.0.0.1:18443/json", 4, 64, 32, warmup_s, duration_s, load_pin, p.pid)

        stop_proc(p)

    # 64-route config instance for S5
    if "s5" in scenarios:
        cmd, env = proxy_command(proxy, routes_mode=True)
        p = start_pinned(cmd, proxy_pin, env=env, log_path=log_path + ".routes")
        ready_r = wait_ready(18000, "/api/v1/svc-63/json", use_tls=False, timeout_s=15.0)
        if ready_r is None:
            tail = Path(log_path + ".routes").read_text(encoding="utf-8", errors="replace")[-800:] if Path(log_path + ".routes").exists() else ""
            res["s5"] = {"error": f"routes startup failed: {tail}"}
        else:
            ok_len = http_probe("127.0.0.1", 18000, "/api/v1/svc-63/json", use_tls=False)
            print(f"  [{proxy}] S5 64-route strip (c=128, probe_body={ok_len[1]}B)...", flush=True)
            res["s5"] = run_wrk("http://127.0.0.1:18000/api/v1/svc-63/json", 4, 128, warmup_s, duration_s, load_pin, p.pid)
        stop_proc(p)

    return res


def print_summary(results: dict) -> None:
    print("\n=== BENCHMARK SUMMARY ===", flush=True)
    header = f"{'Proxy':<12} {'S1a(64B)':>11} {'S1b(1KB)':>11} {'S2(TLS)':>11} {'S3(H2)':>11} {'S5(64rt)':>11} {'Start':>7} {'IdleMB':>7} {'2kMB':>7}"
    print(header, flush=True)
    print("-" * len(header), flush=True)
    for name, r in results["proxies"].items():
        def fmt_rps(k: str) -> str:
            d = r.get(k)
            if not isinstance(d, dict) or "rps" not in d:
                return "ERR" if isinstance(d, dict) and "error" in d else "-"
            err = d.get("err_total", 0)
            s = f"{d['rps']:,.0f}"
            return f"{s}!" if err else s

        st = f"{r['s6_startup_ms']:.0f}ms" if r.get("s6_startup_ms") is not None else "-"
        im = f"{r['s6_idle_rss_mb']:.1f}" if r.get("s6_idle_rss_mb") is not None else "-"
        c2 = f"{r['s6_2k_conns']['rss_mb']:.1f}" if isinstance(r.get("s6_2k_conns"), dict) else "-"
        print(
            f"{name:<12} {fmt_rps('s1a'):>11} {fmt_rps('s1b'):>11} "
            f"{fmt_rps('s2'):>11} {fmt_rps('s3'):>11} {fmt_rps('s5'):>11} "
            f"{st:>7} {im:>7} {c2:>7}",
            flush=True,
        )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--proxies", default=",".join(ALL_PROXIES))
    ap.add_argument("--scenarios", default=",".join(ALL_SCENARIOS))
    ap.add_argument("--warmup", type=int, default=3)
    ap.add_argument("--duration", type=int, default=10)
    ap.add_argument("--output", default="/bench/out/raw.json")
    args = ap.parse_args()

    proxies = [p.strip() for p in args.proxies.split(",") if p.strip()]
    scenarios = [s.strip().lower() for s in args.scenarios.split(",") if s.strip()]

    up_pin, proxy_pin, load_pin = detect_cpu_pins()
    generate_configs()

    print(f"CPU: {get_cpu_model()} ({os.cpu_count()} cores)", flush=True)
    print(f"Pinning: upstream={up_pin} proxy={proxy_pin} loadgen={load_pin}", flush=True)
    print(f"Proxies: {proxies} | Scenarios: {scenarios} | warmup={args.warmup}s duration={args.duration}s", flush=True)

    # Start multi-threaded C upstream server
    upstream_proc = start_pinned([str(BENCH_DIR / "bin/upstream"), "18080", "2"], up_pin, log_path="/tmp/upstream.log")
    if wait_ready(18080, "/healthz", timeout_s=10.0) is None:
        print("ERROR: upstream failed to start", file=sys.stderr, flush=True)
        stop_proc(upstream_proc)
        return 1

    # Baseline direct-to-upstream sanity check (optional quick 2s check)
    payload: dict = {
        "meta": {
            "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "cpu_model": get_cpu_model(),
            "cpu_count": os.cpu_count(),
            "kernel": platform.release(),
            "pinning": {"upstream": up_pin, "proxy": proxy_pin, "loadgen": load_pin},
            "workers": 4,
            "warmup_s": args.warmup,
            "duration_s": args.duration,
            "versions": collect_versions(),
        },
        "proxies": {},
    }

    try:
        for proxy in proxies:
            print(f"\n--- Benchmarking {proxy} ---", flush=True)
            payload["proxies"][proxy] = bench_proxy(
                proxy, scenarios, args.warmup, args.duration, proxy_pin, load_pin
            )
    finally:
        stop_proc(upstream_proc)

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print_summary(payload)
    print(f"\nSaved raw JSON to {out_path}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
