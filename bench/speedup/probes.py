#!/usr/bin/env python3
"""Memory/DoS benchmarks (S4, S5), slow-body, early-response, and Section 5 probes."""
import gzip
import http.client
import json
import os
import select
import socket
import ssl
import statistics
import struct
import subprocess
import threading
import time
import urllib.request
from pathlib import Path


def make_client_ssl_ctx(tls12_only: bool = False, alpn: list[str] | None = None) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if tls12_only:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    if alpn:
        ctx.set_alpn_protocols(alpn)
    return ctx


def probe_visitor_once(host: str, port: int, sni: str = "dev.example.com", timeout: float = 3.0) -> tuple[bool, float]:
    t0 = time.monotonic()
    ctx = make_client_ssl_ctx()
    try:
        raw = socket.create_connection((host, port), timeout=timeout)
        raw.settimeout(timeout)
        with ctx.wrap_socket(raw, server_hostname=sni) as s:
            req = f"GET /small HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n".encode()
            s.sendall(req)
            data = s.recv(4096)
            ok = b" 200 " in data.split(b"\r\n", 1)[0]
            return ok, (time.monotonic() - t0) * 1000.0
    except OSError:
        return False, (time.monotonic() - t0) * 1000.0


def run_visitor_loop(host: str, port: int, stop_ev: threading.Event, out: dict, sni: str = "dev.example.com") -> None:
    lats: list[float] = []
    ok = 0
    total = 0
    while not stop_ev.is_set():
        success, ms = probe_visitor_once(host, port, sni=sni, timeout=3.0)
        total += 1
        if success:
            ok += 1
            lats.append(ms)
        time.sleep(0.05)
    lats.sort()
    p99 = lats[min(len(lats) - 1, int(len(lats) * 0.99))] if lats else 0.0
    out["visitor_ok"] = ok
    out["visitor_total"] = total
    out["visitor_ok_pct"] = round(100.0 * ok / total, 2) if total else 0.0
    out["visitor_p99_ms"] = round(p99, 2)


def _read_h1_response(sock: ssl.SSLSocket) -> bool:
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            return False
        buf += chunk
    head, body = buf.split(b"\r\n\r\n", 1)
    if b" 200 " not in head.split(b"\r\n", 1)[0]:
        return False
    cl = 0
    for line in head.split(b"\r\n")[1:]:
        if line.lower().startswith(b"content-length:"):
            cl = int(line.split(b":", 1)[1].strip())
            break
    while len(body) < cl:
        chunk = sock.recv(4096)
        if not chunk:
            return False
        body += chunk
    return True


def run_s4_idle_keepalive(
    host: str,
    port: int,
    target_conns: int,
    hold_sec: float,
    get_rss_mb,
    is_alive,
    sni: str = "dev.example.com",
) -> dict:
    """S4: open N TLS keep-alive conns, 1 GET each, hold idle, measure MiB/1000 + visitor."""
    base_rss = get_rss_mb()
    ctx = make_client_ssl_ctx()
    req = f"GET /small HTTP/1.1\r\nHost: {sni}\r\nConnection: keep-alive\r\n\r\n".encode()

    socks: list[ssl.SSLSocket] = []
    lock = threading.Lock()
    stop_vis = threading.Event()
    vis_ramp: dict = {}
    vis_hold: dict = {}

    vt = threading.Thread(target=run_visitor_loop, args=(host, port, stop_vis, vis_ramp, sni), daemon=True)
    vt.start()

    failed = 0
    peak_rss = base_rss
    # Open in worker threads for fast ramp-up
    n_threads = min(16, max(1, target_conns // 100))
    per_t = target_conns // n_threads
    rem = target_conns % n_threads

    def opener(cnt: int) -> None:
        nonlocal failed
        local_socks: list[ssl.SSLSocket] = []
        local_fail = 0
        for _ in range(cnt):
            if not is_alive():
                local_fail += 1
                continue
            try:
                raw = socket.create_connection((host, port), timeout=4.0)
                raw.settimeout(4.0)
                s = ctx.wrap_socket(raw, server_hostname=sni)
                s.sendall(req)
                if _read_h1_response(s):
                    local_socks.append(s)
                else:
                    s.close()
                    local_fail += 1
            except OSError:
                local_fail += 1
        with lock:
            socks.extend(local_socks)
            failed += local_fail

    threads = []
    for i in range(n_threads):
        t = threading.Thread(target=opener, args=(per_t + (1 if i < rem else 0),))
        t.start()
        threads.append(t)
    while any(t.is_alive() for t in threads):
        peak_rss = max(peak_rss, get_rss_mb())
        time.sleep(0.15)
    for t in threads:
        t.join()

    stop_vis.set()
    vt.join(timeout=5.0)

    held = len(socks)
    idle_rss = get_rss_mb()
    peak_rss = max(peak_rss, idle_rss)

    # Hold phase with concurrent visitor
    stop_hold_vis = threading.Event()
    vt2 = threading.Thread(target=run_visitor_loop, args=(host, port, stop_hold_vis, vis_hold, sni), daemon=True)
    vt2.start()
    t_end = time.monotonic() + hold_sec
    while time.monotonic() < t_end and is_alive():
        peak_rss = max(peak_rss, get_rss_mb())
        time.sleep(0.2)
    stop_hold_vis.set()
    vt2.join(timeout=5.0)

    alive_after = is_alive()
    rss_end = get_rss_mb()
    delta_rss = max(0.0, idle_rss - base_rss)
    mib_per_1k = (delta_rss / held * 1000.0) if held > 0 else 0.0
    total_mib_per_1k = (idle_rss / held * 1000.0) if held > 0 else 0.0

    for s in socks:
        try:
            s.close()
        except OSError:
            pass

    return {
        "target_conns": target_conns,
        "held": held,
        "failed": failed,
        "base_rss_mb": round(base_rss, 2),
        "idle_rss_mb": round(idle_rss, 2),
        "end_rss_mb": round(rss_end, 2),
        "peak_rss_mb": round(peak_rss, 2),
        "delta_mib_per_1000": round(mib_per_1k, 2),
        "total_mib_per_1000": round(total_mib_per_1k, 2),
        "alive_after": alive_after,
        "visitor_ramp": vis_ramp,
        "visitor_hold": vis_hold,
    }


def run_s5_slowloris(
    host: str,
    port: int,
    target_conns: int,
    duration_s: float,
    get_rss_mb,
    is_alive,
    sni: str = "dev.example.com",
) -> dict:
    """S5: N TLS slowloris conns sending 1 header line every 3s + concurrent visitor."""
    base_rss = get_rss_mb()
    ctx = make_client_ssl_ctx()
    init_hdr = f"GET /small HTTP/1.1\r\nHost: {sni}\r\n".encode()
    socks: list[ssl.SSLSocket] = []
    lock = threading.Lock()

    stop_vis = threading.Event()
    vis: dict = {}
    vt = threading.Thread(target=run_visitor_loop, args=(host, port, stop_vis, vis, sni), daemon=True)
    vt.start()

    n_threads = min(16, max(1, target_conns // 100))
    per_t = target_conns // n_threads
    rem = target_conns % n_threads

    def opener(cnt: int) -> None:
        local: list[ssl.SSLSocket] = []
        for _ in range(cnt):
            if not is_alive():
                break
            try:
                raw = socket.create_connection((host, port), timeout=4.0)
                raw.settimeout(4.0)
                s = ctx.wrap_socket(raw, server_hostname=sni)
                s.sendall(init_hdr)
                s.settimeout(1.0)
                local.append(s)
            except OSError:
                pass
        with lock:
            socks.extend(local)

    threads = []
    for i in range(n_threads):
        t = threading.Thread(target=opener, args=(per_t + (1 if i < rem else 0),))
        t.start()
        threads.append(t)
    peak_rss = base_rss
    while any(t.is_alive() for t in threads):
        peak_rss = max(peak_rss, get_rss_mb())
        time.sleep(0.15)
    for t in threads:
        t.join()

    opened = len(socks)
    t_end = time.monotonic() + duration_s
    tick = 0
    while time.monotonic() < t_end and is_alive():
        time.sleep(min(3.0, max(0.1, t_end - time.monotonic())))
        tick += 1
        line = f"X-Slow-{tick}: val\r\n".encode()
        alive_socks = []
        for s in socks:
            try:
                s.sendall(line)
                alive_socks.append(s)
            except OSError:
                try:
                    s.close()
                except OSError:
                    pass
        socks = alive_socks
        peak_rss = max(peak_rss, get_rss_mb())

    stop_vis.set()
    vt.join(timeout=5.0)
    alive_after = is_alive()
    final_rss = get_rss_mb()

    for s in socks:
        try:
            s.close()
        except OSError:
            pass

    mib_per_1k = (peak_rss / opened * 1000.0) if opened > 0 else 0.0
    return {
        "target_conns": target_conns,
        "opened": opened,
        "surviving_at_end": len(socks),
        "base_rss_mb": round(base_rss, 2),
        "peak_rss_mb": round(peak_rss, 2),
        "final_rss_mb": round(final_rss, 2),
        "peak_mib_per_1000": round(mib_per_1k, 2),
        "alive_after": alive_after,
        "visitor": vis,
    }


def probe_session_resumption(port: int, sni: str = "dev.example.com") -> dict:
    sess_file = "/tmp/bench_tls_sess.pem"
    try:
        os.remove(sess_file)
    except OSError:
        pass
    req = f"GET /healthz HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n".encode()
    cmd1 = [
        "openssl", "s_client", "-connect", f"127.0.0.1:{port}",
        "-servername", sni, "-tls1_3", "-ign_eof", "-sess_out", sess_file,
    ]
    p1 = subprocess.run(cmd1, input=req, capture_output=True, timeout=10)
    has_sess = Path(sess_file).exists() and Path(sess_file).stat().st_size > 0
    if not has_sess:
        return {"resumed": False, "has_session_ticket": False, "stderr": p1.stderr.decode(errors="replace")[-300:]}
    cmd2 = [
        "openssl", "s_client", "-connect", f"127.0.0.1:{port}",
        "-servername", sni, "-tls1_3", "-ign_eof", "-sess_in", sess_file,
    ]
    p2 = subprocess.run(cmd2, input=req, capture_output=True, timeout=10)
    out2 = p2.stdout.decode(errors="replace") + "\n" + p2.stderr.decode(errors="replace")
    reused = "Reused," in out2 or "Reused\n" in out2 or "Reused " in out2
    return {"resumed": reused, "has_session_ticket": True}


def probe_pq_hybrid(
    port: int,
    sni: str = "dev.example.com",
    openssl_bin: str = "/opt/openssl35/bin/openssl",
    path: str = "/json",
) -> dict:
    if not os.path.exists(openssl_bin):
        return {"ok": False, "skipped": True, "reason": f"missing {openssl_bin}"}
    req = f"GET {path} HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n".encode()
    ossl_dir = str(Path(openssl_bin).resolve().parent.parent)
    ossl_env = dict(os.environ)
    ossl_env["LD_LIBRARY_PATH"] = f"{ossl_dir}/lib:{ossl_dir}/lib64:" + ossl_env.get("LD_LIBRARY_PATH", "")
    res: dict = {}
    for label, groups in (
        ("x25519mlkem768", "X25519MLKEM768"),
        ("hrr_p256_mlkem", "P-256:X25519MLKEM768"),
        ("x25519_fallback", "X25519"),
    ):
        cmd = [
            openssl_bin, "s_client", "-connect", f"127.0.0.1:{port}",
            "-servername", sni, "-tls1_3", "-groups", groups, "-ign_eof",
        ]
        p = subprocess.run(cmd, input=req, capture_output=True, env=ossl_env, timeout=10)
        out = p.stdout.decode(errors="replace")
        err = p.stderr.decode(errors="replace")
        combined = out + "\n" + err
        neg_line = ""
        for ln in combined.splitlines():
            if (
                "Negotiated TLS1.3 group:" in ln
                or "Negotiated TLS13 group:" in ln
                or "Peer Temp Key:" in ln
                or "Server Temp Key:" in ln
            ):
                neg_line = ln.strip()
        res[label] = {
            "rc": p.returncode,
            "http_200": "200 OK" in out,
            "negotiated_line": neg_line,
            "has_mlkem": "X25519MLKEM768" in combined,
        }
    ok = (
        res["x25519mlkem768"]["http_200"]
        and res["x25519mlkem768"]["has_mlkem"]
        and res["x25519_fallback"]["http_200"]
    )
    res["ok"] = ok
    return res


def probe_slow_body(port: int, rate_bps: int, max_time_s: int = 35, sni: str = "dev.example.com") -> dict:
    t0 = time.monotonic()
    cmd = [
        "curl", "-sk", "--http1.1",
        "--resolve", f"{sni}:{port}:127.0.0.1",
        "--limit-rate", str(rate_bps),
        "--data-binary", "@/bench/1m.bin",
        "-m", str(max_time_s),
        "-o", "/dev/null",
        "-w", "%{http_code} %{time_total}",
        f"https://{sni}:{port}/sink",
    ]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=max_time_s + 10)
    elapsed = time.monotonic() - t0
    parts = p.stdout.strip().split()
    code = int(parts[0]) if parts and parts[0].isdigit() else 0
    return {
        "rate_bps": rate_bps,
        "http_code": code,
        "curl_rc": p.returncode,
        "elapsed_s": round(elapsed, 2),
        "aborted_before_limit": elapsed < (max_time_s - 2.0),
    }


def probe_early_origin_response(port: int, sni: str = "dev.example.com") -> dict:
    # 256 KiB payload posted to /early, followed by GET /small on same connection via --next
    payload_path = "/tmp/bench_256k.bin"
    if not os.path.exists(payload_path):
        with open(payload_path, "wb") as f:
            f.write(b"A" * 262144)
    cmd = [
        "curl", "-sk", "--http1.1",
        "--resolve", f"{sni}:{port}:127.0.0.1",
        "-X", "POST", "--data-binary", f"@{payload_path}",
        "-o", "/dev/null", "-w", "%{http_code}:%{num_connects}\n",
        f"https://{sni}:{port}/early",
        "--next",
        "-sk", "--http1.1",
        "--resolve", f"{sni}:{port}:127.0.0.1",
        "-o", "/dev/null", "-w", "%{http_code}:%{num_connects}\n",
        f"https://{sni}:{port}/small",
    ]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    lines = [ln.strip() for ln in p.stdout.strip().splitlines() if ln.strip()]
    ok = (len(lines) == 2 and lines[0] == "200:1" and lines[1] == "200:0")
    return {
        "ok": ok,
        "curl_rc": p.returncode,
        "results": lines,
        "stderr": p.stderr.strip()[-200:],
    }


def build_proxy_v2_ipv4(src_ip: str, dst_ip: str, src_port: int, dst_port: int) -> bytes:
    sig = b"\r\n\r\n\x00\r\nQUIT\n"
    ver_cmd = 0x21  # v2 + PROXY
    fam_proto = 0x11  # AF_INET + STREAM
    addr = socket.inet_aton(src_ip) + socket.inet_aton(dst_ip) + struct.pack("!HH", src_port, dst_port)
    return sig + struct.pack("!BBH", ver_cmd, fam_proto, len(addr)) + addr


def probe_proxy_v2(port: int, sni: str = "dev.example.com") -> dict:
    hdr = build_proxy_v2_ipv4("203.0.113.42", "127.0.0.1", 54321, port)
    ctx = make_client_ssl_ctx()
    try:
        raw = socket.create_connection(("127.0.0.1", port), timeout=5.0)
        raw.sendall(hdr)
        with ctx.wrap_socket(raw, server_hostname=sni) as s:
            req = f"GET /echo HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n".encode()
            s.sendall(req)
            resp = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                resp += chunk
        head, body = resp.split(b"\r\n\r\n", 1)
        data = json.loads(body.decode())
        ok = "203.0.113.42" in data.get("xff", "")
        return {"ok": ok, "xff": data.get("xff", ""), "status": head.split(b"\r\n", 1)[0].decode()}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def probe_sni_passthrough(port: int, sni: str = "passthrough.example.com") -> dict:
    cmd = [
        "openssl", "s_client", "-connect", f"127.0.0.1:{port}",
        "-servername", sni,
    ]
    p = subprocess.run(cmd, input=b"Q\n", capture_output=True, timeout=10)
    out = p.stdout.decode(errors="replace") + "\n" + p.stderr.decode(errors="replace")
    ok = "CN=origin.internal" in out or "CN = origin.internal" in out
    return {"ok": ok, "matched_origin_cert": ok}


def probe_sni_host_421(port: int) -> dict:
    ctx = make_client_ssl_ctx()
    try:
        raw = socket.create_connection(("127.0.0.1", port), timeout=5.0)
        with ctx.wrap_socket(raw, server_hostname="dev.example.com") as s:
            req = b"GET /echo HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n"
            s.sendall(req)
            data = s.recv(4096)
        status_line = data.split(b"\r\n", 1)[0].decode(errors="replace")
        return {"ok": " 421 " in status_line, "status_line": status_line}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def probe_large_limits(port: int, sni: str = "dev.example.com") -> dict:
    cases = {
        "cookie_12k": ("/echo", {"Cookie": "c=" + ("a" * 12286)}),
        "cookie_16k": ("/echo", {"Cookie": "c=" + ("b" * 16382)}),
        "uri_3000b": ("/echo/" + ("u" * 2994), {}),
        "hdr_5000b": ("/echo", {"X-Big": "v" * 5000}),
    }
    res = {}
    ctx = make_client_ssl_ctx()
    for name, (path, hdrs) in cases.items():
        try:
            raw = socket.create_connection(("127.0.0.1", port), timeout=5.0)
            with ctx.wrap_socket(raw, server_hostname=sni) as s:
                lines = [f"GET {path} HTTP/1.1", f"Host: {sni}", "Connection: close"]
                for k, v in hdrs.items():
                    lines.append(f"{k}: {v}")
                s.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
                resp = b""
                while True:
                    chunk = s.recv(8192)
                    if not chunk:
                        break
                    resp += chunk
            head, body = resp.split(b"\r\n\r\n", 1)
            status_line = head.split(b"\r\n", 1)[0].decode(errors="replace")
            ok = " 200 " in status_line
            res[name] = {"ok": ok, "status": status_line, "body": body.decode(errors="replace")[:160]}
        except Exception as exc:
            res[name] = {"ok": False, "error": str(exc)}
    return res


def probe_tls12(port: int, sni: str = "dev.example.com") -> dict:
    cmd = [
        "openssl", "s_client", "-connect", f"127.0.0.1:{port}",
        "-servername", sni, "-tls1_2",
    ]
    p = subprocess.run(cmd, input=b"Q\n", capture_output=True, timeout=10)
    out = p.stdout.decode(errors="replace") + "\n" + p.stderr.decode(errors="replace")
    ok = ("TLSv1.2" in out) and ("Cipher is" in out and "Cipher is (NONE)" not in out)
    return {"ok": ok}


def probe_compression(port: int, sni: str = "dev.example.com") -> dict:
    res = {}
    ctx = make_client_ssl_ctx()
    for enc in ("gzip", "zstd"):
        try:
            raw = socket.create_connection(("127.0.0.1", port), timeout=5.0)
            with ctx.wrap_socket(raw, server_hostname=sni) as s:
                req = (
                    f"GET /big30k HTTP/1.1\r\nHost: {sni}\r\n"
                    f"Accept-Encoding: {enc}\r\nConnection: close\r\n\r\n"
                ).encode()
                s.sendall(req)
                resp = b""
                while True:
                    chunk = s.recv(16384)
                    if not chunk:
                        break
                    resp += chunk
            head, body = resp.split(b"\r\n\r\n", 1)
            hdrs = {}
            for line in head.split(b"\r\n")[1:]:
                if b":" in line:
                    k, v = line.split(b":", 1)
                    hdrs[k.decode().strip().lower()] = v.decode().strip().lower()
            ce = hdrs.get("content-encoding", "")
            vary = hdrs.get("vary", "")
            dec_len = 0
            if ce == "gzip":
                dec_len = len(gzip.decompress(body))
            elif ce == "zstd":
                p = subprocess.run(["zstd", "-d", "-c"], input=body, capture_output=True, timeout=5)
                if p.returncode == 0:
                    dec_len = len(p.stdout)
            res[enc] = {
                "ok": (ce == enc and "accept-encoding" in vary and dec_len == 30720),
                "content_encoding": ce,
                "vary": vary,
                "wire_bytes": len(body),
                "decompressed_bytes": dec_len,
            }
        except Exception as exc:
            res[enc] = {"ok": False, "error": str(exc)}
    return res
