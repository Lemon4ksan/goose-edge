#!/usr/bin/env python3
"""Open N keep-alive HTTP/1.1 connections, complete 1 request on each, and hold."""
import socket
import sys
import time


def read_one_response(s: socket.socket) -> bool:
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = s.recv(4096)
        if not chunk:
            return False
        buf += chunk
    head, body = buf.split(b"\r\n\r\n", 1)
    if b" 200 " not in head.split(b"\r\n", 1)[0]:
        return False
    cl = 0
    for line in head.split(b"\r\n")[1:]:
        low = line.lower()
        if low.startswith(b"content-length:"):
            cl = int(low.split(b":", 1)[1].strip())
            break
    while len(body) < cl:
        chunk = s.recv(4096)
        if not chunk:
            return False
        body += chunk
    return True


def main() -> int:
    host = sys.argv[1]
    port = int(sys.argv[2])
    count = int(sys.argv[3])
    hold_sec = float(sys.argv[4])

    req = (
        f"GET /small HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        f"Connection: keep-alive\r\n\r\n"
    ).encode()

    socks = []
    ok = 0
    for _ in range(count):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(5.0)
        try:
            s.connect((host, port))
            s.sendall(req)
            if read_one_response(s):
                ok += 1
                socks.append(s)
            else:
                s.close()
        except OSError:
            s.close()

    print(f"HELD:{ok}/{count}", flush=True)
    time.sleep(hold_sec)
    for s in socks:
        try:
            s.close()
        except OSError:
            pass
    return 0 if ok == count else 1


if __name__ == "__main__":
    raise SystemExit(main())
