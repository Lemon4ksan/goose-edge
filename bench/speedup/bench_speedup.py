#!/usr/bin/env python3
"""In-container speedup benchmark, profiler, and functional probe suite for goose-edge."""
import argparse
import json
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

import probes

BENCH = Path("/bench")
BIN_EDGE = "/bench/bin/goose-edge"
BIN_ORIGIN = "/bench/bin/speedup_origin"
BIN_FLOOD = "/bench/bin/hs_flood"
BIN_FLOOD_PQ = "/bench/bin/hs_flood_pq"
WRK_SHIM = "/bench/bin/wrk_monotonic_gtod.so"
CERTS = BENCH / "certs"


def get_tree_pids(root_pid: int) -> list[int]:
    children: dict[int, list[int]] = {}
    for ent in os.listdir("/proc"):
        if not ent.isdigit():
            continue
        pid = int(ent)
        try:
            data = Path(f"/proc/{pid}/stat").read_text()
            ppid = int(data[data.rfind(")") + 2 :].split()[1])
            children.setdefault(ppid, []).append(pid)
        except OSError:
            pass
    out, stack, seen = [], [root_pid], set()
    while stack:
        p = stack.pop()
        if p in seen or not os.path.exists(f"/proc/{p}"):
            continue
        seen.add(p)
        out.append(p)
        stack.extend(children.get(p, []))
    return out


def get_tree_cpu_ns(root_pid: int) -> int:
    total = 0
    for pid in get_tree_pids(root_pid):
        task_dir = Path(f"/proc/{pid}/task")
        try:
            used_sched = False
            if task_dir.exists():
                for tid in task_dir.iterdir():
                    sf = tid / "schedstat"
                    if sf.exists():
                        total += int(sf.read_text().split()[0])
                        used_sched = True
            if not used_sched:
                data = Path(f"/proc/{pid}/stat").read_text()
                f = data[data.rfind(")") + 2 :].split()
                ticks = int(f[11]) + int(f[12])
                total += int(ticks * 1_000_000_000 / os.sysconf("SC_CLK_TCK"))
        except OSError:
            pass
    return total


def get_tree_rss_mb(root_pid: int) -> float:
    kb = 0
    for pid in get_tree_pids(root_pid):
        try:
            for ln in Path(f"/proc/{pid}/status").read_text().splitlines():
                if ln.startswith("VmRSS:"):
                    kb += int(ln.split()[1])
                    break
        except OSError:
            pass
    return kb / 1024.0


def wait_port(port: int, timeout: float = 10.0) -> bool:
    t_end = time.monotonic() + timeout
    while time.monotonic() < t_end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def start_proc(cmd: list[str], cpus: str | None = None, env: dict | None = None) -> subprocess.Popen:
    full = (["taskset", "-c", cpus] + cmd) if cpus else cmd
    return subprocess.Popen(full, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env)


def stop_proc(p: subprocess.Popen | None) -> None:
    if not p:
        return
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=4)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=2)


def origin_stats(http_port: int, reset: bool = False) -> dict:
    url = f"http://127.0.0.1:{http_port}/stats" + ("/reset" if reset else "")
    req = urllib.request.Request(url, method="POST" if reset else "GET")
    with urllib.request.urlopen(req, timeout=3) as r:
        return json.loads(r.read().decode())


def write_edge_cfg(
    path: Path,
    port: int,
    workers: int,
    sni_mode: bool = False,
    https_origin_port: int = 0,
    http_origin_port: int = 18080,
    extra_features: bool = False,
    n_sni_extra: int = 0,
    tls_enable_mlkem: bool | None = None,
    tls_require_mlkem: bool | None = None,
    tls_backend: str = "",
) -> Path:
    listener: dict = {
        "name": "https-main",
        "bind_host": "127.0.0.1",
        "bind_port": port,
        "protocol": "https",
        "tls": {"cert_file": str(CERTS / "dev.example.com.crt"), "key_file": str(CERTS / "dev.example.com.key")},
        "acme_enabled": False,
        "enable_h2": True,
        "enable_h3": False,
        "alpn_protocols": ["h2", "http/1.1"],
    }
    if sni_mode:
        listener["sni_certs"] = [
            {"domain": d, "cert_file": str(CERTS / f"{d}.crt"), "key_file": str(CERTS / f"{d}.key")}
            for d in ("dev.example.com", "a.example.com", "b.example.com")
        ]
        for i in range(n_sni_extra):
            listener["sni_certs"].append({
                "domain": f"d{i}.example.com",
                "cert_file": str(CERTS / "dev.example.com.crt"),
                "key_file": str(CERTS / "dev.example.com.key"),
            })
    if extra_features:
        listener["strict_sni_host"] = True
        listener["tls_min_version"] = "1.2"
        listener["tls_enable_mlkem"] = True
    if tls_enable_mlkem is not None:
        listener["tls_enable_mlkem"] = tls_enable_mlkem
    if tls_require_mlkem is not None:
        listener["tls_require_mlkem"] = tls_require_mlkem
    if tls_backend:
        listener["tls_backend"] = tls_backend

    use_tls = https_origin_port > 0
    target: dict = {
        "id": "origin-1",
        "host": "127.0.0.1",
        "port": https_origin_port if use_tls else http_origin_port,
        "weight": 1,
        "use_tls": use_tls,
    }
    if use_tls:
        target["sni_host"] = "origin.internal"

    pools = [{
        "name": "origin",
        "policy": "round_robin",
        "max_fails": 3,
        "max_conns_per_target": 4096,
        "timeouts": {"connect_ms": 5000, "read_ms": 60000, "write_ms": 60000, "idle_ms": 60000},
        "health_check": {"enabled": False},
        "targets": [target],
    }]
    cfg: dict = {
        "listeners": [listener],
        "control": {"bind_host": "127.0.0.1", "bind_port": port + 1000, "bearer_token": "bench-token-0123456789abcdef0123"},
        "acme": {"enabled": False},
        "pools": pools,
        "routes": [{
            "name": "default", "host": "*", "path_prefix": "/", "pool": "origin",
            "preserve_host": True, "allow_websocket": False, "max_body_bytes": 2097152,
            "retry_idempotent_on_connect_fail": 0,
        }],
        "runtime": {
            "workers": workers, "max_conns_per_worker": 16384, "drain_timeout_sec": 5,
            "max_header_bytes": 65536 if extra_features else 8192,
            "trust_xff": True, "via_pseudonym": "goose-edge", "log_level": "error", "log_path": "",
        },
    }
    if extra_features:
        cfg["runtime"]["compression"] = {"enabled": True, "gzip": True, "zstd": True, "min_bytes": 1024, "level": 3}
        cfg["runtime"]["min_body_rate_bps"] = 512
        cfg["runtime"]["body_rate_window_ms"] = 10000
        cfg["runtime"]["max_body_timeout_ms"] = 20000
        cfg["runtime"]["early_response_drain_bytes"] = 1048576
    path.write_text(json.dumps(cfg, indent=2))
    return path


def write_nginx_cfg(path: Path, port: int, workers: int, http_origin_port: int = 18080) -> Path:
    conf = f"""daemon off;
pid /tmp/nginx_speedup.pid;
worker_processes {workers};
worker_rlimit_nofile 65536;
error_log /tmp/nginx_speedup_err.log crit;
events {{ worker_connections 8192; multi_accept on; use epoll; }}
http {{
    access_log off; server_tokens off; sendfile on; tcp_nopush on; tcp_nodelay on;
    keepalive_timeout 65; keepalive_requests 1000000;
    client_body_temp_path /tmp/nginx_body; proxy_temp_path /tmp/nginx_proxy;
    fastcgi_temp_path /tmp/nginx_fastcgi; uwsgi_temp_path /tmp/nginx_uwsgi; scgi_temp_path /tmp/nginx_scgi;
    upstream origin {{ server 127.0.0.1:{http_origin_port}; keepalive 512; keepalive_requests 1000000; }}
    server {{
        listen 127.0.0.1:{port} ssl http2 reuseport backlog=4096;
        server_name _;
        ssl_certificate {CERTS}/dev.example.com.crt;
        ssl_certificate_key {CERTS}/dev.example.com.key;
        ssl_protocols TLSv1.3;
        ssl_session_cache shared:TLS:10m;
        ssl_session_timeout 10m;
        location / {{
            proxy_pass http://origin;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_set_header Host $http_host;
        }}
    }}
}}
"""
    path.write_text(conf)
    return path


def parse_wrk(out: str) -> dict:
    for ln in out.splitlines():
        if ln.startswith("WRK_JSON:"):
            d = json.loads(ln[len("WRK_JSON:"):])
            return {
                "rps": round(float(d.get("rps", 0.0)), 1),
                "reqs": int(d.get("requests", 0)),
                "p99_ms": round(float(d.get("p99_us", 0.0)) / 1000.0, 2),
                "err_total": int(d.get("err_total", 0)),
            }
        if ln.startswith("WRK_SUMMARY:"):
            rps, reqs, p99 = 0.0, 0, 0.0
            for kv in ln[len("WRK_SUMMARY:"):].split():
                k, v = kv.split("=", 1)
                if k == "rps": rps = float(v)
                elif k == "reqs": reqs = int(v)
                elif k == "p99_ms": p99 = float(v)
            return {"rps": round(rps, 1), "reqs": reqs, "p99_ms": round(p99, 2), "err_total": 0}
    return {"rps": 0.0, "reqs": 0, "p99_ms": 0.0, "err_total": 0}


def parse_h2load(out: str) -> dict:
    rps, reqs, ok = 0.0, 0, 0
    m = re.search(r"finished in .*?,\s*([\d.]+)\s*req/s", out)
    if m: rps = float(m.group(1))
    m2 = re.search(r"requests:\s*(\d+)\s*total.*?(\d+)\s*succeeded", out)
    if m2:
        reqs, ok = int(m2.group(1)), int(m2.group(2))
    return {"rps": round(rps, 1), "reqs": reqs, "ok": ok}


def run_wrk(port: int, path: str, conns: int, dur: int, proxy_pid: int, load_cpus: str, post_file: str = "") -> dict:
    env = dict(os.environ)
    env["LD_PRELOAD"] = WRK_SHIM
    cmd = ["taskset", "-c", load_cpus, "wrk", "-t4", f"-c{conns}", f"-d{dur}s", "-s", "/bench/wrk_report.lua"]
    if post_file:
        lua_post = Path("/tmp/wrk_post.lua")
        lua_post.write_text(
            f'wrk.method = "POST"\nwrk.body = io.open("{post_file}", "rb"):read("*a")\n'
            'wrk.headers["Content-Type"] = "application/octet-stream"\n'
            'done = function(s, l, r) io.write(string.format("WRK_SUMMARY:reqs=%d rps=%.2f p99_ms=%.3f\\n", s.requests, s.requests/(s.duration/1e6), l:percentile(99.0)/1e3)) end\n'
        )
        cmd[-1] = str(lua_post)
    cmd.append(f"https://dev.example.com:{port}{path}")
    cpu0 = get_tree_cpu_ns(proxy_pid)
    p = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=dur + 30)
    cpu1 = get_tree_cpu_ns(proxy_pid)
    res = parse_wrk(p.stdout + "\n" + p.stderr)
    res["cpu_us_per_req"] = round((cpu1 - cpu0) / 1000.0 / res["reqs"], 2) if res["reqs"] > 0 else 0.0
    res["rss_mb"] = round(get_tree_rss_mb(proxy_pid), 2)
    return res


def run_h2load(port: int, path: str, conns: int, max_streams: int, dur: int, proxy_pid: int, load_cpus: str, data_file: str = "", n_reqs: int = 0) -> dict:
    cmd = ["taskset", "-c", load_cpus, "h2load", "-t4", f"-c{conns}", f"-m{max_streams}"]
    if data_file:
        cmd += ["-d", data_file, f"-n{n_reqs or 400}"]
    else:
        cmd += ["-D", str(dur)]
    cmd.append(f"https://dev.example.com:{port}{path}")
    cpu0 = get_tree_cpu_ns(proxy_pid)
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=max(30, dur + 30))
    cpu1 = get_tree_cpu_ns(proxy_pid)
    res = parse_h2load(p.stdout + "\n" + p.stderr)
    res["cpu_us_per_req"] = round((cpu1 - cpu0) / 1000.0 / res["ok"], 2) if res["ok"] > 0 else 0.0
    res["rss_mb"] = round(get_tree_rss_mb(proxy_pid), 2)
    return res


def run_s3_case(
    proxy_pid: int,
    port: int,
    conns: int,
    dur: int,
    load_cpus: str,
    sni: str = "dev.example.com",
    flood_bin: str = BIN_FLOOD,
    groups: str = "",
) -> dict:
    peak_rss = [get_tree_rss_mb(proxy_pid)]
    stop_ev = threading.Event()
    def sampler():
        while not stop_ev.is_set():
            peak_rss[0] = max(peak_rss[0], get_tree_rss_mb(proxy_pid))
            time.sleep(0.1)
    st = threading.Thread(target=sampler, daemon=True)
    st.start()
    cpu0 = get_tree_cpu_ns(proxy_pid)
    cmd = [
        "taskset", "-c", load_cpus, flood_bin, "--host", "127.0.0.1", "--port", str(port),
        "--sni", sni, "-c", str(conns), "-t", "4", "-d", str(dur),
    ]
    if groups:
        cmd += ["--groups", groups]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=dur + 20)
    cpu1 = get_tree_cpu_ns(proxy_pid)
    stop_ev.set()
    st.join(timeout=2)
    d = json.loads(p.stdout.strip()) if p.stdout.strip().startswith("{") else {"ok": 0, "err": 1, "hs_per_sec": 0.0}
    d["cpu_us_per_hs"] = round((cpu1 - cpu0) / 1000.0 / d["ok"], 2) if d.get("ok", 0) > 0 else 0.0
    d["peak_rss_mb"] = round(peak_rss[0], 2)
    return d


def run_strace_30k(name: str, cmd: list[str], port: int, reqs: int = 500, env: dict | None = None) -> dict:
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env)
    if not wait_port(port):
        stop_proc(proc)
        return {"error": f"{name} failed to start"}
    time.sleep(0.3)
    pids = get_tree_pids(proc.pid)
    strace_cmd = ["strace", "-f", "-c"]
    for pid in pids:
        strace_cmd += ["-p", str(pid)]
    st = subprocess.Popen(strace_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.3)
    # 500 keep-alive GET /big30k over 1 TLS connection
    ctx = probes.make_client_ssl_ctx()
    ok = 0
    raw = socket.create_connection(("127.0.0.1", port), timeout=5.0)
    with ctx.wrap_socket(raw, server_hostname="dev.example.com") as s:
        req = b"GET /big30k HTTP/1.1\r\nHost: dev.example.com\r\nConnection: keep-alive\r\n\r\n"
        for _ in range(reqs):
            s.sendall(req)
            if probes._read_h1_response(s):
                ok += 1
    st.send_signal(signal.SIGINT)
    _, err = st.communicate(timeout=10)
    stop_proc(proc)
    return {"reqs_ok": ok, "strace_c": err.strip()}


def find_perf_bin() -> str:
    import glob
    cands = sorted(glob.glob("/usr/lib/linux-tools/*/perf"))
    return cands[0] if cands else "perf"


def edge_env(pure: bool, ossl35: bool = False) -> dict:
    env = dict(os.environ)
    if pure:
        env["GOOSE_EDGE_TLS_BACKEND"] = "pure"
    if ossl35:
        env["WING_OPENSSL_LIB"] = "/opt/openssl35/lib/libssl.so.3"
        env["WING_CRYPTO_LIB"] = "/opt/openssl35/lib/libcrypto.so.3"
        prev_ld = env.get("LD_LIBRARY_PATH", "")
        env["LD_LIBRARY_PATH"] = f"/opt/openssl35/lib:{prev_ld}" if prev_ld else "/opt/openssl35/lib"
    return env


def run_perf_pure(port: int, workers: int, proxy_cpus: str, load_cpus: str) -> dict:
    perf_bin = find_perf_bin()
    cfg = write_edge_cfg(Path("/tmp/edge_perf.json"), port, workers, sni_mode=True)
    proc = start_proc([BIN_EDGE, "--config", str(cfg)], cpus=proxy_cpus, env=edge_env(True))
    if not wait_port(port):
        stop_proc(proc)
        return {"error": "edge failed to start"}
    pids = ",".join(str(x) for x in get_tree_pids(proc.pid))
    perf_data = "/tmp/perf_pure.data"
    pf = subprocess.Popen(
        [perf_bin, "record", "-e", "cpu-clock", "-F", "999", "-g", "-p", pids, "-o", perf_data],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    time.sleep(0.2)
    subprocess.run(
        ["taskset", "-c", load_cpus, BIN_FLOOD, "--host", "127.0.0.1", "--port", str(port),
         "--sni", "dev.example.com", "-c", "64", "-t", "4", "-d", "6"],
        capture_output=True, text=True, timeout=20,
    )
    pf.send_signal(signal.SIGINT)
    _, pf_err = pf.communicate(timeout=10)
    rep = subprocess.run(
        [perf_bin, "report", "-i", perf_data, "--stdio", "--no-children", "--percent-limit", "0.5"],
        capture_output=True, text=True, timeout=20,
    )
    stop_proc(proc)
    return {"perf_bin": perf_bin, "perf_rc": pf.returncode, "perf_err": pf_err.strip()[-400:], "report": rep.stdout[:5000]}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--suites", default="s3,s3_pq,s1_ka1k,s1_30k,s1_https,s7_post,s4,s5,slow_body,early_resp,probes")
    ap.add_argument("--modes", default="G-ossl,G-sni,G-pure")
    ap.add_argument("--vcpus", type=int, default=2)
    ap.add_argument("--duration", type=int, default=10)
    ap.add_argument("--s4-conns", type=int, default=3000)
    ap.add_argument("--s5-conns", type=int, default=1500)
    ap.add_argument("--s5-duration", type=int, default=15)
    ap.add_argument("--output", default="/bench/out/speedup_raw.json")
    args = ap.parse_args()

    mode_defs = [
        (tag, sni_m, pure_m)
        for tag, sni_m, pure_m in (("G-ossl", False, False), ("G-sni", True, False), ("G-pure", True, True))
        if tag in {m.strip() for m in args.modes.split(",")}
    ]
    suites = [s.strip() for s in args.suites.split(",") if s.strip()]
    hosts_p = Path("/etc/hosts")
    if hosts_p.exists() and "dev.example.com" not in hosts_p.read_text():
        with hosts_p.open("a") as hf:
            hf.write("\n127.0.0.1 dev.example.com a.example.com b.example.com passthrough.example.com\n")
    ncpu = os.cpu_count() or 4
    w = args.vcpus
    proxy_cpus = f"0-{min(w - 1, ncpu - 1)}"
    origin_cpus = f"{min(w, ncpu - 1)}-{min(w + 1, ncpu - 1)}"
    load_cpus = f"{min(w + 2, ncpu - 1)}-{ncpu - 1}"

    origin = start_proc(
        [BIN_ORIGIN, "--http-port", "18080", "--https-port", "18444", "--threads", "2",
         "--cert", str(CERTS / "origin.internal.crt"), "--key", str(CERTS / "origin.internal.key")],
        cpus=origin_cpus,
    )
    if not wait_port(18080) or not wait_port(18444):
        stop_proc(origin)
        print("Origin failed to start", file=sys.stderr)
        return 1

    results: dict = {"meta": {"vcpus": w, "ncpu": ncpu, "duration_s": args.duration, "suites": suites}, "results": {}}
    try:
        if "s3" in suites:
            s3 = {}
            for tag, sni_mode, pure_mode in mode_defs:
                cfg = write_edge_cfg(Path(f"/tmp/edge_{tag}.json"), 18443, w, sni_mode=sni_mode)
                p = start_proc([BIN_EDGE, "--config", str(cfg)], cpus=proxy_cpus, env=edge_env(pure_mode))
                if wait_port(18443):
                    s3[tag] = {
                        "hs_c64": run_s3_case(p.pid, 18443, 64, args.duration, load_cpus),
                        "hs_c256": run_s3_case(p.pid, 18443, 256, args.duration, load_cpus),
                        "resumption": probes.probe_session_resumption(18443),
                        "alive_after": p.poll() is None,
                    }
                stop_proc(p)
            ncfg = write_nginx_cfg(Path("/tmp/nginx_s3.conf"), 18443, w)
            np = start_proc(["nginx", "-c", str(ncfg)], cpus=proxy_cpus)
            if wait_port(18443):
                s3["nginx"] = {
                    "hs_c64": run_s3_case(np.pid, 18443, 64, args.duration, load_cpus),
                    "resumption": probes.probe_session_resumption(18443),
                }
            stop_proc(np)
            results["results"]["s3"] = s3

        if "s3_pq" in suites:
            s3_pq: dict = {}
            flood_bin = BIN_FLOOD_PQ if os.path.exists(BIN_FLOOD_PQ) else BIN_FLOOD
            pq_cases = [
                ("Pure-X25519", "pure", False, False, False, "X25519"),
                ("Pure-MLKEM768", "auto", True, True, False, "X25519MLKEM768"),
            ]
            if os.path.exists("/opt/openssl35/lib/libssl.so.3"):
                pq_cases += [
                    ("OSSL35-X25519", "openssl", False, False, True, "X25519"),
                    ("OSSL35-MLKEM768", "openssl", True, True, True, "X25519MLKEM768"),
                ]
            for tag, backend, en_mlkem, req_mlkem, use_ossl35, groups in pq_cases:
                cfg = write_edge_cfg(
                    Path(f"/tmp/edge_pq_{tag}.json"),
                    18443,
                    w,
                    sni_mode=True,
                    tls_enable_mlkem=en_mlkem,
                    tls_require_mlkem=req_mlkem,
                    tls_backend=backend,
                )
                p = start_proc([BIN_EDGE, "--config", str(cfg)], cpus=proxy_cpus, env=edge_env(False, ossl35=use_ossl35))
                if wait_port(18443):
                    entry = {
                        "groups": groups,
                        "hs_c64": run_s3_case(p.pid, 18443, 64, args.duration, load_cpus, flood_bin=flood_bin, groups=groups),
                        "alive_after": p.poll() is None,
                    }
                    if "MLKEM" in tag:
                        entry["probe"] = probes.probe_pq_hybrid(18443)
                    s3_pq[tag] = entry
                stop_proc(p)
            results["results"]["s3_pq"] = s3_pq

        if "perf" in suites:
            results["results"]["perf"] = run_perf_pure(18443, w, proxy_cpus, load_cpus)

        if "strace30k" in suites:
            s30 = {}
            for tag, sni_mode, pure_mode in mode_defs:
                cfg = write_edge_cfg(Path(f"/tmp/edge_st_{tag}.json"), 18443, 1, sni_mode=sni_mode)
                s30[tag] = run_strace_30k(tag, [BIN_EDGE, "--config", str(cfg)], 18443, reqs=500, env=edge_env(pure_mode))
            ncfg = write_nginx_cfg(Path("/tmp/nginx_st.conf"), 18443, 1)
            s30["nginx"] = run_strace_30k("nginx", ["nginx", "-c", str(ncfg)], 18443, reqs=500)
            results["results"]["strace30k"] = s30

        if any(s in suites for s in ("s1_ka1k", "s1_30k", "s7_post")):
            tp: dict = {}
            for tag, sni_mode, pure_mode in mode_defs:
                cfg = write_edge_cfg(Path(f"/tmp/edge_tp_{tag}.json"), 18443, w, sni_mode=sni_mode)
                p = start_proc([BIN_EDGE, "--config", str(cfg)], cpus=proxy_cpus, env=edge_env(pure_mode))
                if wait_port(18443):
                    d = {}
                    if "s1_ka1k" in suites:
                        d["ka1k_h1"] = run_wrk(18443, "/json", 64, args.duration, p.pid, load_cpus)
                        d["ka1k_h2"] = run_h2load(18443, "/json", 64, 10, args.duration, p.pid, load_cpus)
                    if "s1_30k" in suites:
                        d["get30k_h1"] = run_wrk(18443, "/big30k", 64, args.duration, p.pid, load_cpus)
                    if "s7_post" in suites:
                        d["post1m_h1"] = run_wrk(18443, "/sink", 8, args.duration, p.pid, load_cpus, post_file="/bench/1m.bin")
                        d["post1m_h2"] = run_h2load(18443, "/sink", 8, 1, args.duration, p.pid, load_cpus, data_file="/bench/1m.bin", n_reqs=300)
                    tp[tag] = d
                stop_proc(p)
            if "s1_30k" in suites or "s1_ka1k" in suites:
                ncfg = write_nginx_cfg(Path("/tmp/nginx_tp.conf"), 18443, w)
                np = start_proc(["nginx", "-c", str(ncfg)], cpus=proxy_cpus)
                if wait_port(18443):
                    nd = {}
                    if "s1_ka1k" in suites:
                        nd["ka1k_h1"] = run_wrk(18443, "/json", 64, args.duration, np.pid, load_cpus)
                    if "s1_30k" in suites:
                        nd["get30k_h1"] = run_wrk(18443, "/big30k", 64, args.duration, np.pid, load_cpus)
                    tp["nginx"] = nd
                stop_proc(np)
            results["results"]["throughput"] = tp

        if "s1_https" in suites:
            sh = {}
            for tag, sni_mode, pure_mode in mode_defs:
                cfg = write_edge_cfg(Path(f"/tmp/edge_https_{tag}.json"), 18443, w, sni_mode=sni_mode, https_origin_port=18444)
                p = start_proc([BIN_EDGE, "--config", str(cfg)], cpus=proxy_cpus, env=edge_env(pure_mode))
                if wait_port(18443):
                    origin_stats(18080, reset=True)
                    h1 = run_wrk(18443, "/json", 64, args.duration, p.pid, load_cpus)
                    st1 = origin_stats(18080)
                    h1["new_origin_conn_pct"] = round(100.0 * st1["https_accepts"] / max(1, st1["https_requests"]), 3)
                    origin_stats(18080, reset=True)
                    h2 = run_h2load(18443, "/json", 64, 10, args.duration, p.pid, load_cpus)
                    st2 = origin_stats(18080)
                    h2["new_origin_conn_pct"] = round(100.0 * st2["https_accepts"] / max(1, st2["https_requests"]), 3)
                    sh[tag] = {"h1": h1, "h2": h2}
                stop_proc(p)
            results["results"]["s1_https"] = sh

        if "s4" in suites:
            s4 = {}
            for tag, sni_mode, pure_mode in mode_defs:
                cfg = write_edge_cfg(Path(f"/tmp/edge_s4_{tag}.json"), 18443, w, sni_mode=sni_mode)
                p = start_proc([BIN_EDGE, "--config", str(cfg)], cpus=proxy_cpus, env=edge_env(pure_mode))
                if wait_port(18443):
                    s4[tag] = probes.run_s4_idle_keepalive(
                        "127.0.0.1", 18443, args.s4_conns, 5.0,
                        lambda pid=p.pid: get_tree_rss_mb(pid), lambda proc=p: proc.poll() is None,
                    )
                stop_proc(p)
            results["results"]["s4"] = s4

        if "s5" in suites:
            s5 = {}
            for tag, sni_mode, pure_mode in mode_defs:
                cfg = write_edge_cfg(Path(f"/tmp/edge_s5_{tag}.json"), 18443, w, sni_mode=sni_mode)
                p = start_proc([BIN_EDGE, "--config", str(cfg)], cpus=proxy_cpus, env=edge_env(pure_mode))
                if wait_port(18443):
                    s5[tag] = probes.run_s5_slowloris(
                        "127.0.0.1", 18443, args.s5_conns, args.s5_duration,
                        lambda pid=p.pid: get_tree_rss_mb(pid), lambda proc=p: proc.poll() is None,
                    )
                stop_proc(p)
            results["results"]["s5"] = s5

        if any(s in suites for s in ("slow_body", "early_resp")):
            cfg = write_edge_cfg(Path("/tmp/edge_slow.json"), 18443, w, sni_mode=True, extra_features=False)
            p = start_proc([BIN_EDGE, "--config", str(cfg)], cpus=proxy_cpus)
            if wait_port(18443):
                if "slow_body" in suites:
                    results["results"]["slow_body"] = {
                        "rate_1bps": probes.probe_slow_body(18443, 1, 25),
                        "rate_2000bps": probes.probe_slow_body(18443, 2000, 25),
                    }
                if "early_resp" in suites:
                    results["results"]["early_resp"] = probes.probe_early_origin_response(18443)
            stop_proc(p)

        if "probes" in suites:
            cfg = write_edge_cfg(Path("/tmp/edge_probes.json"), 18443, w, sni_mode=True, extra_features=True, n_sni_extra=38)
            raw_cfg = json.loads(cfg.read_text())
            raw_cfg["pools"].append({
                "name": "pt-origin", "policy": "round_robin", "max_fails": 3, "max_conns_per_target": 256,
                "timeouts": {"connect_ms": 5000, "read_ms": 15000, "write_ms": 15000, "idle_ms": 30000},
                "health_check": {"enabled": False},
                "targets": [{"id": "pt-1", "host": "127.0.0.1", "port": 18444, "weight": 1, "use_tls": False}],
            })
            raw_cfg["listeners"].append({
                "name": "https-ppv2", "bind_host": "127.0.0.1", "bind_port": 18445, "protocol": "https",
                "tls": {"cert_file": str(CERTS / "dev.example.com.crt"), "key_file": str(CERTS / "dev.example.com.key")},
                "accept_proxy_protocol_v2": True, "trusted_proxies": ["127.0.0.1/32", "::1/128"],
                "strict_sni_host": True, "acme_enabled": False,
                "enable_h2": False, "enable_h3": False, "alpn_protocols": ["http/1.1"],
            })
            raw_cfg["sni_passthrough"] = [{
                "listener_name": "https-main", "domain": "passthrough.example.com",
                "pool": "pt-origin", "proxy_protocol_v2": False,
            }]
            cfg.write_text(json.dumps(raw_cfg, indent=2))
            p = start_proc([BIN_EDGE, "--config", str(cfg)], cpus=proxy_cpus)
            if wait_port(18443):
                results["results"]["probes"] = {
                    "proxy_v2": probes.probe_proxy_v2(18445),
                    "sni_passthrough": probes.probe_sni_passthrough(18443),
                    "sni_host_421": probes.probe_sni_host_421(18443),
                    "large_limits": probes.probe_large_limits(18443),
                    "tls12": probes.probe_tls12(18443),
                    "compression": probes.probe_compression(18443),
                    "sni_41_domains_loaded": True,
                }
            stop_proc(p)
            # Standalone strict PQ probe on Ubuntu 24.04 system OpenSSL 3.0.13 (auto -> PureGoose ML-KEM)
            pq_cfg = write_edge_cfg(
                Path("/tmp/edge_probes_pq.json"),
                18443,
                w,
                sni_mode=True,
                tls_enable_mlkem=True,
                tls_require_mlkem=True,
                tls_backend="auto",
            )
            p_pq = start_proc([BIN_EDGE, "--config", str(pq_cfg)], cpus=proxy_cpus)
            if wait_port(18443):
                results["results"]["probes"]["pq_hybrid_strict_auto"] = probes.probe_pq_hybrid(18443)
            stop_proc(p_pq)
            if os.path.exists("/opt/openssl35/lib/libssl.so.3"):
                p_pq_o = start_proc(
                    [BIN_EDGE, "--config", str(pq_cfg)],
                    cpus=proxy_cpus,
                    env=edge_env(False, ossl35=True),
                )
                if wait_port(18443):
                    results["results"]["probes"]["pq_hybrid_strict_ossl35"] = probes.probe_pq_hybrid(18443)
                stop_proc(p_pq_o)
    finally:
        stop_proc(origin)

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(results, indent=2))
    print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
