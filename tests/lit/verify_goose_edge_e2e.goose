// SPDX-License-Identifier: Apache-2.0
// RUN: goose build --offline -O0 --cc gcc %s -o %t.exe
// RUN: %t.exe | %FileCheck %s
// CHECK: EDGE_E2E_OK

import std;
import json;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import cli from "Lemon4ksan/goose-cli@v0.1.0";
import goose_path from "Lemon4ksan/goose-path@v0.1.0";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import edge from "../..";

namespace core = wing_core;
namespace net = wing_net;

const E2E_TOKEN: const u8[:] = "e2e-gateway-secret-token-0123456789";

fn bind_ephemeral_port_on(host: const u8[:]) -> i64, u16, bool {
    let fd = net::tcp_listen(host, 0, 64);
    guard fd > 0 else { return -1, 0, false; }
    let port = net::tcp_getsockname_port(fd);
    guard port > 0 else {
        net::tcp_close(fd);
        return -1, 0, false;
    }
    guard net::tcp_set_nonblocking(fd, true) else {
        net::tcp_close(fd);
        return -1, 0, false;
    }
    return fd, port, true;
}

fn reserve_free_port_on(host: const u8[:]) -> u16, bool {
    let fd, port, ok = bind_ephemeral_port_on(host);
    guard ok else { return 0, false; }
    net::tcp_close(fd);
    return port, true;
}

fn send_all_blocking(fd: i64, data: const u8[:]) -> bool {
    var sent: i64 = 0;
    while sent < data.len {
        let n = net::tcp_send(fd, data[sent..]);
        if n > 0 {
            sent += n;
        } else if n == -2 {
            core::sleep(core::millis(1));
        } else {
            return false;
        }
    }
    return true;
}

fn recv_some_blocking(fd: i64, dst: u8[:]) -> i64 {
    var tries: i32 = 0;
    while tries < 5000 {
        let n = net::tcp_recv_nonblocking_slice(fd, dst);
        if n >= 0 {
            return n;
        }
        if n == -2 {
            core::sleep(core::millis(1));
            tries += 1;
        } else {
            return -1;
        }
    }
    return -1;
}

fn recv_until_pattern(fd: i64, buf: u8[..65536]&, needle: const u8[:]) -> bool {
    var scratch: u8[4096] = [0; 4096];
    while goose_core::find(buf[..], needle) < 0 {
        let n = recv_some_blocking(fd, scratch[..]);
        if n <= 0 {
            return false;
        }
        guard buf.try_append(scratch[..n]) else { return false; }
    }
    return true;
}

fn recv_all_eof(fd: i64, buf: u8[..65536]&) {
    var scratch: u8[4096] = [0; 4096];
    for _ in 64 {
        let n = recv_some_blocking(fd, scratch[..]);
        if n <= 0 { break; }
        guard buf.try_append(scratch[..n]) else { break; }
    }
}

fn connect_loopback(host: const u8[:], port: u16, fam: net::IpFamily) -> i64 {
    let fd = net::tcp_connect_ip(host, port, 3000, fam);
    guard fd > 0 else { return -1; }
    let _ = net::tcp_set_nonblocking(fd, true);
    let _ = net::tcp_set_nodelay(fd, true);
    return fd;
}

fn send_http_request(
    host:    const u8[:],
    port:    u16,
    fam:     net::IpFamily,
    raw_req: const u8[:],
    out_rx:  u8[..65536]&,
) -> bool {
    out_rx.clear();
    let fd = connect_loopback(host, port, fam);
    guard fd > 0 else { return false; }
    defer net::tcp_close(fd);
    guard send_all_blocking(fd, raw_req) else { return false; }
    recv_all_eof(fd, out_rx);
    return out_rx.len > 0;
}

fn send_ctrl_request(
    ctrl_port: u16,
    method:    const u8[:],
    path:      const u8[:],
    with_auth: bool,
    body:      const u8[:],
    out_rx:    u8[..65536]&,
) -> bool {
    var req: u8[>..] = [];
    req.append(method);
    req.push(' ');
    req.append(path);
    req.append(" HTTP/1.1\r\nHost: 127.0.0.1\r\n");
    if with_auth {
        req.append("Authorization: Bearer ");
        req.append(E2E_TOKEN);
        req.append("\r\n");
    }
    if body.len > 0 {
        req.append("Content-Type: application/json\r\nContent-Length: ");
        (body.len as u64).format_u64_dec(req);
        req.append("\r\n");
    }
    req.append("Connection: close\r\n\r\n");
    if body.len > 0 {
        req.append(body);
    }
    return send_http_request("127.0.0.1", ctrl_port, net::IpFamily.Ipv4Only, req[..], out_rx);
}

// Splits a raw HTTP response wire buffer at the `\r\n\r\n` header terminator.
// Returns `(head_without_crlfcrlf, body, true)` or `("", "", false)` if incomplete.
//
// Example:
//   raw = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
//   returns: "HTTP/1.1 200 OK\r\nContent-Length: 2", "ok", true
fn split_http_response(raw: const u8[:]) -> const u8[:], const u8[:], bool {
    let hdr_end = goose_core::fast_find_crlfcrlf(raw);
    guard hdr_end > 0 else { return "", "", false; }
    return raw[..hdr_end], raw[(hdr_end + 4)..], true;
}

// ---- Multi-Target Mock Upstream Thread (n1, n2, n3) ------------------------

enum MockUpMode {
    Closed,
    ReadHead,
    SseOpen,
    HoldFinal,
}

struct MockUpConn {
    fd:          i64        = -1,
    target_idx:  i32        = 0,
    mode:        MockUpMode = MockUpMode.Closed,
    rx:          u8[..8192] = [],
    sse_flushed: bool       = false,
}

struct MockMultiUpArgs {
    listen_fds:    i64[3]         = [-1; 3],
    stop_ring:     core::SpscRing = core::SpscRing { .. },
    sse_rel_ring:  core::SpscRing = core::SpscRing { .. },
    hold_rel_ring: core::SpscRing = core::SpscRing { .. },
}

fn mock_target_name(idx: i32) -> const u8[:] {
    if idx == 0 { return "n1"; }
    if idx == 1 { return "n2"; }
    return "n3";
}

fn close_mock_up_conn(c: MockUpConn&) {
    if c.fd > 0 {
        net::tcp_close(c.fd);
        c.fd = -1;
    }
    c.mode = MockUpMode.Closed;
    c.rx.clear();
    c.sse_flushed = false;
}

fn send_mock_plain_resp(fd: i64, status: const u8[:], body: const u8[:]) {
    var out: u8[>..] = [];
    out.append(status);
    out.append("\r\nContent-Length: ");
    (body.len as u64).format_u64_dec(out);
    out.append("\r\nConnection: close\r\n\r\n");
    out.append(body);
    let _ = send_all_blocking(fd, out[..]);
}

// Extracts the HTTP request-target path from a serialized HTTP/1.1 request head.
// Falls back to `"/"` if the request line is malformed.
//
// Example:
//   head = "GET /rr/ping HTTP/1.1\r\nHost: localhost\r\n\r\n"
//   returns: "/rr/ping"
fn extract_req_path(head: const u8[:]) -> const u8[:] {
    let sp1 = head.index_of_byte(' ');
    guard sp1 > 0 else { return "/"; }
    let rest = head[(sp1 + 1)..];
    let sp2 = rest.index_of_byte(' ');
    guard sp2 > 0 else { return "/"; }
    return rest[..sp2];
}

struct MockUpReleaseFlags {
    sse_released:  bool = false,
    hold_released: bool = false,
}

fn handle_mock_up_head(
    c:   MockUpConn&,
    rel: MockUpReleaseFlags,
) {
    let hend = goose_core::fast_find_crlfcrlf(c.rx[..]);
    guard hend >= 0 else { return; }
    let head = c.rx[..(hend + 4)];
    let path = extract_req_path(head);
    let tname = mock_target_name(c.target_idx);

    if path == "/sse" {
        let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nTransfer-Encoding: chunked\r\n\r\n";
        let open_ev = str("data: open target=", tname, "\n\n");
        var chunk: u8[>..] = [];
        (open_ev.len as u64).format_u64_hex(chunk, false);
        chunk.append("\r\n");
        chunk.append(open_ev[..]);
        chunk.append("\r\n");
        if !send_all_blocking(c.fd, hdr) || !send_all_blocking(c.fd, chunk[..]) {
            close_mock_up_conn(c);
            return;
        }
        c.mode = MockUpMode.SseOpen;
        if rel.sse_released {
            let _ = send_all_blocking(c.fd, "d\r\ndata: close\n\n\r\n0\r\n\r\n");
            close_mock_up_conn(c);
        }
        return;
    }

    if path == "/hold" {
        let h103 = "HTTP/1.1 103 Early Hints\r\nLink: </app.css>; rel=preload\r\n\r\n";
        if !send_all_blocking(c.fd, h103) {
            close_mock_up_conn(c);
            return;
        }
        c.mode = MockUpMode.HoldFinal;
        if rel.hold_released {
            send_mock_plain_resp(c.fd, "HTTP/1.1 200 OK", "drain-ok");
            close_mock_up_conn(c);
        }
        return;
    }

    if path == "/who" {
        send_mock_plain_resp(c.fd, "HTTP/1.1 200 OK", tname);
        close_mock_up_conn(c);
        return;
    }

    if path == "/echo-headers" {
        send_mock_plain_resp(c.fd, "HTTP/1.1 200 OK", head);
        close_mock_up_conn(c);
        return;
    }

    let body = str(tname, ":", path);
    send_mock_plain_resp(c.fd, "HTTP/1.1 200 OK", body[..]);
    close_mock_up_conn(c);
}

fn place_mock_up_conn(conns: MockUpConn[32]&, cfd: i64, target_idx: i32) -> bool {
    for ci in 32 {
        if conns[ci].mode != MockUpMode.Closed { continue; }
        conns[ci] = MockUpConn {
            fd:         cfd,
            target_idx: target_idx,
            mode:       MockUpMode.ReadHead,
            ..
        };
        return true;
    }
    return false;
}

fn accept_mock_up_listeners(args: const MockMultiUpArgs&, conns: MockUpConn[32]&) {
    for li in 3 {
        let lfd = args.listen_fds[li];
        if lfd <= 0 { continue; }
        let cfd = net::tcp_accept_nonblocking(lfd);
        if cfd <= 0 { continue; }
        let _ = net::tcp_set_nonblocking(cfd, true);
        let _ = net::tcp_set_nodelay(cfd, true);
        if !place_mock_up_conn(conns, cfd, li as i32) {
            net::tcp_close(cfd);
        }
    }
}

thread_fn mock_multi_upstream_worker(args: MockMultiUpArgs) {
    var conns: MockUpConn[32] = [MockUpConn { .. }; 32];
    var rel = MockUpReleaseFlags { .. };
    var stop_val: u64      = 0;
    var scratch:  u8[4096] = [0; 4096];

    while !core::spsc_pop(args.stop_ring, stop_val) {
        var rel_v: u64 = 0;
        if core::spsc_pop(args.sse_rel_ring, rel_v) {
            rel.sse_released = true;
            for i in 32 {
                if conns[i].mode == MockUpMode.SseOpen && !conns[i].sse_flushed {
                    let _ = send_all_blocking(conns[i].fd, "d\r\ndata: close\n\n\r\n0\r\n\r\n");
                    close_mock_up_conn(conns[i]);
                }
            }
        }
        if core::spsc_pop(args.hold_rel_ring, rel_v) {
            rel.hold_released = true;
            for i in 32 {
                if conns[i].mode == MockUpMode.HoldFinal {
                    send_mock_plain_resp(conns[i].fd, "HTTP/1.1 200 OK", "drain-ok");
                    close_mock_up_conn(conns[i]);
                }
            }
        }

        accept_mock_up_listeners(args, conns);

        for i in 32 {
            if conns[i].mode == MockUpMode.Closed { continue; }
            let nr = net::tcp_recv_nonblocking_slice(conns[i].fd, scratch[..]);
            if nr == 0 || (nr < 0 && nr != -2) {
                close_mock_up_conn(conns[i]);
                continue;
            }
            if nr > 0 && conns[i].mode == MockUpMode.ReadHead {
                guard conns[i].rx.try_append(scratch[..nr]) else {
                    close_mock_up_conn(conns[i]);
                    continue;
                }
                handle_mock_up_head(conns[i], rel);
            }
        }
        core::sleep(core::millis(1));
    }

    for i in 32 {
        close_mock_up_conn(conns[i]);
    }
}

// ---- Gateway Service Thread & Config Builders ------------------------------

struct E2eGatewayThreadArgs {
    config_path: u8[..256]      = [],
    ready_ring:  core::SpscRing = core::SpscRing { .. },
}

thread_fn e2e_gateway_thread(args: E2eGatewayThreadArgs) {
    let ok = gateway::run_gateway_from_file(args.config_path[..], args.ready_ring);
    assert(ok);
}

fn append_listener_json(
    out:  u8[>..]&,
    name: const u8[:],
    host: const u8[:],
    port: u16,
) {
    out.append("{\"name\":\"");
    out.append(name);
    out.append("\",\"bind_host\":\"");
    out.append(host);
    out.append("\",\"bind_port\":");
    goose_core::format_u64_dec(port, out);
    out.append(",\"protocol\":\"http\"}");
}

fn append_target_json(out: u8[>..]&, id: const u8[:], port: u16) {
    out.append("{\"id\":\"");
    out.append(id);
    out.append("\",\"host\":\"127.0.0.1\",\"port\":");
    goose_core::format_u64_dec(port, out);
    out.append(",\"weight\":1}");
}

fn build_initial_e2e_config(
    fe_v4_port: u16,
    has_v6:     bool,
    fe_v6_port: u16,
    ctrl_port:  u16,
    n1_port:    u16,
    n2_port:    u16,
    out:        u8[>..]&,
) {
    out.clear();
    out.append("{\"listeners\":[");
    append_listener_json(out, "http-v4", "127.0.0.1", fe_v4_port);
    if has_v6 {
        out.push(',');
        append_listener_json(out, "http-v6", "::1", fe_v6_port);
    }
    out.append("],\"control\":{\"bind_host\":\"127.0.0.1\",\"bind_port\":");
    goose_core::format_u64_dec(ctrl_port, out);
    out.append(",\"bearer_token\":\"");
    out.append(E2E_TOKEN);
    out.append("\"},\"pools\":[{\"name\":\"rr_pool\",\"policy\":\"round_robin\",");
    out.append("\"health_check\":{\"enabled\":false},\"targets\":[");
    append_target_json(out, "n1", n1_port);
    out.push(',');
    append_target_json(out, "n2", n2_port);
    out.append("]},{\"name\":\"app\",\"policy\":\"consistent_hash\",");
    out.append("\"hash_key_source\":\"header:X-Key\",\"health_check\":{\"enabled\":false},\"targets\":[");
    append_target_json(out, "n1", n1_port);
    out.push(',');
    append_target_json(out, "n2", n2_port);
    out.append("]}],\"routes\":[{\"name\":\"rr\",\"host\":\"*\",\"path_prefix\":\"/rr\",");
    out.append("\"pool\":\"rr_pool\"},{\"name\":\"app\",\"host\":\"*\",\"path_prefix\":\"/\",");
    out.append("\"pool\":\"app\",\"disable_response_buffering\":true}],");
    out.append("\"runtime\":{\"workers\":2,\"max_conns_per_worker\":128,");
    out.append("\"drain_timeout_sec\":5,\"max_header_bytes\":8192,");
    out.append("\"trust_xff\":false,\"via_pseudonym\":\"goose-edge\",");
    out.append("\"log_path\":\"build/tmp_e2e_access.log\"}}");
}

fn build_reloaded_e2e_config(
    fe_v4_port: u16,
    has_v6:     bool,
    fe_v6_port: u16,
    ctrl_port:  u16,
    n2_port:    u16,
    n3_port:    u16,
    out:        u8[>..]&,
) {
    out.clear();
    out.append("{\"listeners\":[");
    append_listener_json(out, "http-v4", "127.0.0.1", fe_v4_port);
    if has_v6 {
        out.push(',');
        append_listener_json(out, "http-v6", "::1", fe_v6_port);
    }
    out.append("],\"control\":{\"bind_host\":\"127.0.0.1\",\"bind_port\":");
    goose_core::format_u64_dec(ctrl_port, out);
    out.append(",\"bearer_token\":\"");
    out.append(E2E_TOKEN);
    out.append("\"},\"pools\":[{\"name\":\"v2_pool\",\"policy\":\"round_robin\",");
    out.append("\"health_check\":{\"enabled\":false},\"targets\":[");
    append_target_json(out, "n3", n3_port);
    out.append("]},{\"name\":\"app\",\"policy\":\"consistent_hash\",");
    out.append("\"hash_key_source\":\"header:X-Key\",\"health_check\":{\"enabled\":false},\"targets\":[");
    append_target_json(out, "n2", n2_port);
    out.push(',');
    append_target_json(out, "n3", n3_port);
    out.append("]},{\"name\":\"dns_pool\",\"policy\":\"round_robin\",");
    out.append("\"health_check\":{\"enabled\":false},\"discovery\":{\"enabled\":true,");
    out.append("\"hostname\":\"127.0.0.1\",\"port\":");
    goose_core::format_u64_dec(n2_port, out);
    out.append(",\"interval_ms\":500},\"targets\":[]}],\"routes\":[{\"name\":\"v2\",");
    out.append("\"host\":\"*\",\"path_prefix\":\"/v2\",\"pool\":\"v2_pool\"},");
    out.append("{\"name\":\"dns\",\"host\":\"*\",\"path_prefix\":\"/dns\",\"pool\":\"dns_pool\"},");
    out.append("{\"name\":\"app\",\"host\":\"*\",\"path_prefix\":\"/\",");
    out.append("\"pool\":\"app\",\"disable_response_buffering\":true}],");
    out.append("\"runtime\":{\"workers\":2,\"max_conns_per_worker\":128,");
    out.append("\"drain_timeout_sec\":5,\"max_header_bytes\":8192,");
    out.append("\"trust_xff\":false,\"via_pseudonym\":\"goose-edge\",");
    out.append("\"log_path\":\"build/tmp_e2e_access.log\"}}");
}

// ---- Test Helpers & Scenario Verification ----------------------------------

fn send_keyed_who(fe_port: u16, x_key: const u8[:], out_body: u8[..64]&) -> bool {
    out_body.clear();
    var req: u8[>..] = [];
    req.append("GET /who HTTP/1.1\r\nHost: localhost\r\nX-Key: ");
    req.append(x_key);
    req.append("\r\nConnection: close\r\n\r\n");

    var raw: u8[..65536] = [];
    guard send_http_request("127.0.0.1", fe_port, net::IpFamily.Ipv4Only, req[..], raw) else {
        return false;
    }
    let hdr, body, ok = split_http_response(raw[..]);
    guard ok && goose_core::starts_with(hdr, "HTTP/1.1 200 OK") else { return false; }
    return out_body.try_set(body);
}

fn verify_round_robin_and_consistent_hash(
    fe_v4_port: u16,
    out_key_n1: u8[..32]&,
    out_key_n2: u8[..32]&,
) {
    // 1. RoundRobin across n1 and n2
    var n1_rr: i32         = 0;
    var n2_rr: i32         = 0;
    var raw:   u8[..65536] = [];
    for _ in 4 {
        assert(send_http_request(
            "127.0.0.1",
            fe_v4_port,
            net::IpFamily.Ipv4Only,
            "GET /rr/ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            raw,
        ));
        let hdr, body, ok = split_http_response(raw[..]);
        assert(ok && goose_core::starts_with(hdr, "HTTP/1.1 200 OK"));
        if body == "n1:/rr/ping" {
            n1_rr += 1;
        } else if body == "n2:/rr/ping" {
            n2_rr += 1;
        } else {
            assert(false);
        }
    }
    assert(n1_rr == 2 && n2_rr == 2);

    // 2. ConsistentHash (header:X-Key) across n1 and n2
    out_key_n1.clear();
    out_key_n2.clear();
    var body_buf: u8[..64] = [];
    for idx in 64 {
        var k: u8[..32] = [];
        assert(k.try_append("tenant-"));
        (idx as u64).format_u64_dec(k);
        assert(send_keyed_who(fe_v4_port, k[..], body_buf));
        if body_buf[..] == "n1" && out_key_n1.len == 0 {
            assert(out_key_n1.try_set(k[..]));
        } else if body_buf[..] == "n2" && out_key_n2.len == 0 {
            assert(out_key_n2.try_set(k[..]));
        }
        if out_key_n1.len > 0 && out_key_n2.len > 0 { break; }
    }
    assert(out_key_n1.len > 0 && out_key_n2.len > 0);

    for _ in 4 {
        assert(send_keyed_who(fe_v4_port, out_key_n1[..], body_buf) && body_buf[..] == "n1");
        assert(send_keyed_who(fe_v4_port, out_key_n2[..], body_buf) && body_buf[..] == "n2");
    }
}

fn verify_ipv6_xff(has_v6: bool, fe_v6_port: u16) {
    guard has_v6 else { return; }
    var raw: u8[..65536] = [];
    assert(send_http_request(
        "::1",
        fe_v6_port,
        net::IpFamily.Ipv6Only,
        "GET /echo-headers HTTP/1.1\r\nHost: [::1]\r\nConnection: close\r\n\r\n",
        raw,
    ));
    let hdr, body, ok = split_http_response(raw[..]);
    assert(ok && goose_core::starts_with(hdr, "HTTP/1.1 200 OK"));
    assert(body.contains_fold("x-forwarded-for: ::1"));
}

fn verify_sse_drain_and_delete(
    fe_v4_port:   u16,
    ctrl_port:    u16,
    key_n1:       const u8[:],
    key_n2:       const u8[:],
    sse_rel_ring: const core::SpscRing&,
) {
    let sse_fd = connect_loopback("127.0.0.1", fe_v4_port, net::IpFamily.Ipv4Only);
    assert(sse_fd > 0);
    var sse_req: u8[>..] = [];
    sse_req.append("GET /sse HTTP/1.1\r\nHost: localhost\r\nX-Key: ");
    sse_req.append(key_n1);
    sse_req.append("\r\nAccept: text/event-stream\r\n\r\n");
    assert(send_all_blocking(sse_fd, sse_req[..]));

    var sse_buf: u8[..65536] = [];
    assert(recv_until_pattern(sse_fd, sse_buf, "data: open target=n1\n\n"));

    var ctrl_rx: u8[..65536] = [];
    assert(send_ctrl_request(
        ctrl_port, "POST", "/_lb/pools/app/targets/n1/drain", true, "{\"drain\":true}", ctrl_rx,
    ));
    assert(goose_core::starts_with(ctrl_rx[..], "HTTP/1.1 200 OK"));

    // Draining n1 must route both key_n1 and key_n2 only to n2.
    var body_buf: u8[..64] = [];
    for _ in 4 {
        assert(send_keyed_who(fe_v4_port, key_n1, body_buf) && body_buf[..] == "n2");
        assert(send_keyed_who(fe_v4_port, key_n2, body_buf) && body_buf[..] == "n2");
    }

    // Active SSE stream on n1 must block DELETE with 409 Conflict.
    assert(send_ctrl_request(
        ctrl_port, "DELETE", "/_lb/pools/app/targets/n1", true, "", ctrl_rx,
    ));
    assert(goose_core::starts_with(ctrl_rx[..], "HTTP/1.1 409 Conflict"));

    // Release & close SSE, then retry DELETE -> 200 OK.
    assert(core::spsc_push(sse_rel_ring, 1));
    assert(recv_until_pattern(sse_fd, sse_buf, "0\r\n\r\n"));
    assert(goose_core::contains(sse_buf[..], "data: close\n\n"));
    net::tcp_close(sse_fd);

    var deleted = false;
    for _ in 30 {
        core::sleep(core::millis(10));
        assert(send_ctrl_request(
            ctrl_port, "DELETE", "/_lb/pools/app/targets/n1", true, "", ctrl_rx,
        ));
        if goose_core::starts_with(ctrl_rx[..], "HTTP/1.1 200 OK") {
            deleted = true;
            break;
        }
    }
    assert(deleted);
}

fn pool_node_has_target(tgts_node: json::Node?, target_id: const u8[:]) -> bool {
    guard tgts_node else { return false; }
    var tgt_node = tgts_node.first;
    while tgt_node {
        let tid, ok_tid = json::as_string(json::member(tgt_node, "id"));
        if ok_tid && tid == target_id {
            return true;
        }
        tgt_node .= tgt_node.next;
    }
    return false;
}

fn status_json_has_pool_target(
    jroot:     json::Node?,
    pool_name: const u8[:],
    target_id: const u8[:],
) -> bool {
    let pools_node = json::member(jroot, "pools");
    guard pools_node else { return false; }
    var pool_node = pools_node.first;
    while pool_node {
        let pname, ok_pn = json::as_string(json::member(pool_node, "name"));
        if ok_pn && pname == pool_name &&
           pool_node_has_target(json::member(pool_node, "targets"), target_id) {
            return true;
        }
        pool_node .= pool_node.next;
    }
    return false;
}

fn verify_metrics_exposition(m_body: const u8[:]) {
    var seen_pool = false;
    var seen_tgt_n3 = false;
    var seen_health_n3 = false;
    var tok = goose_core::make_byte_tokenizer(m_body, '\n');
    while true {
        let raw_line, ok_l = goose_core::token_next(tok);
        if !ok_l { break; }
        let line = raw_line.trim_end_byte('\r');
        let metric_key, metric_val, has_sp = line.split_once_byte(' ');
        guard has_sp else { continue; }
        if metric_key == "edge_pool_requests_total{pool=\"app\"}" {
            seen_pool = true;
        } else if metric_key == "edge_target_requests_total{pool=\"app\",target=\"n3\"}" {
            seen_tgt_n3 = true;
        } else if metric_key == "edge_target_health{pool=\"app\",target=\"n3\"}" &&
                  metric_val == "1" {
            seen_health_n3 = true;
        }
    }
    assert(seen_pool && seen_tgt_n3 && seen_health_n3);
}

fn assert_healthz_status(
    raw_resp:             const u8[:],
    expected_status_line: const u8[:],
    expected:             const u8[:],
) {
    let hdr, body, ok_s = split_http_response(raw_resp);
    assert(ok_s && goose_core::starts_with(hdr, expected_status_line));
    var doc: json::Node[>..] = [];
    var dec: u8[>..]         = [];
    let root, err = json::parse(body, doc, dec);
    assert(err.len == 0);
    let st_val, ok_v = json::as_string(json::member(root, "status"));
    assert(ok_v && st_val == expected);
}

fn verify_add_target_status_and_metrics(
    fe_v4_port: u16,
    ctrl_port:  u16,
    n3_port:    u16,
) {
    var add_body: u8[>..] = [];
    add_body.append("{\"id\":\"n3\",\"host\":\"127.0.0.1\",\"port\":");
    goose_core::format_u64_dec(n3_port, add_body);
    add_body.append(",\"weight\":1}");

    var ctrl_rx: u8[..65536] = [];
    assert(send_ctrl_request(
        ctrl_port, "POST", "/_lb/pools/app/targets", true, add_body[..], ctrl_rx,
    ));
    assert(goose_core::starts_with(ctrl_rx[..], "HTTP/1.1 200 OK"));

    var reached_n3 = false;
    var body_buf: u8[..64] = [];
    for idx in 64 {
        var k: u8[..32] = [];
        assert(k.try_append("probe-n3-"));
        (idx as u64).format_u64_dec(k);
        assert(send_keyed_who(fe_v4_port, k[..], body_buf));
        if body_buf[..] == "n3" {
            reached_n3 = true;
            break;
        }
    }
    assert(reached_n3);

    assert(send_ctrl_request(ctrl_port, "GET", "/_lb/status", true, "", ctrl_rx));
    let st_hdr, st_body, ok_st = split_http_response(ctrl_rx[..]);
    assert(ok_st && goose_core::starts_with(st_hdr, "HTTP/1.1 200 OK"));
    var jdoc: json::Node[>..] = [];
    var jdec: u8[>..]         = [];
    let jroot, jerr = json::parse(st_body, jdoc, jdec);
    assert(jerr.len == 0);
    let cfg_ver, ok_cv = json::as_i64(json::member(jroot, "config_version"));
    assert(ok_cv && cfg_ver >= 4);
    assert(status_json_has_pool_target(jroot, "app", "n3"));

    assert(send_ctrl_request(ctrl_port, "GET", "/metrics", true, "", ctrl_rx));
    let m_hdr, m_body, ok_m = split_http_response(ctrl_rx[..]);
    assert(ok_m && goose_core::starts_with(m_hdr, "HTTP/1.1 200 OK"));
    verify_metrics_exposition(m_body);
}

fn verify_reload_and_graceful_drain(
    fe_v4_port:    u16,
    has_v6:        bool,
    fe_v6_port:    u16,
    ctrl_port:     u16,
    n2_port:       u16,
    n3_port:       u16,
    hold_rel_ring: const core::SpscRing&,
    gw_tid:        i64,
) {
    var ctrl_rx: u8[..65536] = [];
    assert(send_ctrl_request(ctrl_port, "POST", "/_lb/reload", true, "{broken", ctrl_rx));
    assert(goose_core::starts_with(ctrl_rx[..], "HTTP/1.1 400 Bad Request"));

    assert(send_ctrl_request(
        ctrl_port, "POST", "/_lb/reload", true, "{\"listeners\":[],\"pools\":[]}", ctrl_rx,
    ));
    assert(goose_core::starts_with(ctrl_rx[..], "HTTP/1.1 400 Bad Request"));

    // Boot-pinned listener port mutation must fail cleanly with 409 Conflict without dropping traffic.
    var bad_port_json: u8[>..] = [];
    build_reloaded_e2e_config(
        goose_core::add_sat_u64(fe_v4_port, 1) as! u16, has_v6, fe_v6_port, ctrl_port, n2_port, n3_port,
        bad_port_json,
    );
    assert(send_ctrl_request(
        ctrl_port, "POST", "/_lb/reload", true, bad_port_json[..], ctrl_rx,
    ));
    assert(goose_core::starts_with(ctrl_rx[..], "HTTP/1.1 409 Conflict"));

    // Existing traffic remains uninterrupted after failed reloads.
    var body_buf: u8[..64] = [];
    assert(send_keyed_who(fe_v4_port, "steady-check", body_buf));
    assert(body_buf[..] == "n2" || body_buf[..] == "n3");

    var reload_json: u8[>..] = [];
    build_reloaded_e2e_config(
        fe_v4_port, has_v6, fe_v6_port, ctrl_port, n2_port, n3_port, reload_json,
    );
    assert(send_ctrl_request(
        ctrl_port, "POST", "/_lb/reload", true, reload_json[..], ctrl_rx,
    ));
    assert(goose_core::starts_with(ctrl_rx[..], "HTTP/1.1 200 OK"));

    var v2_rx: u8[..65536] = [];
    assert(send_http_request(
        "127.0.0.1",
        fe_v4_port,
        net::IpFamily.Ipv4Only,
        "GET /v2/ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        v2_rx,
    ));
    let v2_hdr, v2_body, ok_v2 = split_http_response(v2_rx[..]);
    assert(ok_v2 && goose_core::starts_with(v2_hdr, "HTTP/1.1 200 OK") && v2_body == "n3:/v2/ping");

    // Verify background DNS discovery populates `dns_pool` ("dns:127.0.0.1") after reload.
    var dns_ok = false;
    for _ in 200 {
        var dns_rx: u8[..65536] = [];
        if send_http_request(
            "127.0.0.1",
            fe_v4_port,
            net::IpFamily.Ipv4Only,
            "GET /dns/ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            dns_rx,
        ) {
            let d_hdr, d_body, ok_d = split_http_response(dns_rx[..]);
            if ok_d && goose_core::starts_with(d_hdr, "HTTP/1.1 200 OK") && d_body == "n2:/dns/ping" {
                dns_ok = true;
                break;
            }
        }
        core::sleep(core::millis(10));
    }
    assert(dns_ok);
    assert(send_ctrl_request(ctrl_port, "GET", "/_lb/status", true, "", ctrl_rx));
    let dst_hdr, dst_body, ok_dst = split_http_response(ctrl_rx[..]);
    assert(ok_dst && goose_core::starts_with(dst_hdr, "HTTP/1.1 200 OK"));
    var d_jdoc: json::Node[>..] = [];
    var d_jdec: u8[>..]         = [];
    let d_root, d_err = json::parse(dst_body, d_jdoc, d_jdec);
    assert(d_err.len == 0 && status_json_has_pool_target(d_root, "dns_pool", "dns:127.0.0.1"));

    // In-flight request held at 103 Early Hints before graceful shutdown drain.
    let hold_fd = connect_loopback("127.0.0.1", fe_v4_port, net::IpFamily.Ipv4Only);
    assert(hold_fd > 0);
    assert(send_all_blocking(
        hold_fd, "GET /hold HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    ));
    var hold_rx: u8[..65536] = [];
    assert(recv_until_pattern(hold_fd, hold_rx, "103 Early Hints"));
    assert(!goose_core::contains(hold_rx[..], "drain-ok"));

    net::request_shutdown();

    assert(send_ctrl_request(ctrl_port, "GET", "/healthz", false, "", ctrl_rx));
    assert_healthz_status(ctrl_rx[..], "HTTP/1.1 503 Service Unavailable", "draining");

    assert(core::spsc_push(hold_rel_ring, 1));
    assert(recv_until_pattern(hold_fd, hold_rx, "drain-ok"));
    assert(goose_core::contains(hold_rx[..], "HTTP/1.1 200 OK"));
    net::tcp_close(hold_fd);

    assert(thread_wait(gw_tid));
}

fn verify_cli_flag_parser() {
    var cli = gateway::CliArgs { .. };
    let args_help: const u8[:][2] = ["goose-edge", "--help"];
    assert(gateway::parse_cli_flags(args_help[..], cli) && cli.show_help);

    let args_help_bad: const u8[:][2] = ["goose-edge", "--help=1"];
    assert(!gateway::parse_cli_flags(args_help_bad[..], cli));

    let args_cfg: const u8[:][4] = ["goose-edge", "--check-config", "--config", "cfg.json"];
    assert(gateway::parse_cli_flags(args_cfg[..], cli));
    assert(cli.check_config && !cli.show_help && cli.config_path[..] == "cfg.json");

    let args_cfg_eq: const u8[:][2] = ["goose-edge", "--config=edge.json"];
    assert(gateway::parse_cli_flags(args_cfg_eq[..], cli));
    assert(!cli.check_config && !cli.show_help && cli.config_path[..] == "edge.json");

    let args_cfg_ctl: const u8[:][3] = ["goose-edge", "--config", "bad\x01.json"];
    assert(!gateway::parse_cli_flags(args_cfg_ctl[..], cli));

    let args_bad: const u8[:][2] = ["goose-edge", "--bogus"];
    assert(!gateway::parse_cli_flags(args_bad[..], cli));

    let _, ok_reserved = acme_mgr_internal::validate_and_normalize_domain_stem("CON.example");
    assert(!ok_reserved);
    let _, ok_valid_dom = acme_mgr_internal::validate_and_normalize_domain_stem("Edge.Example");
    assert(ok_valid_dom);
}

fn wait_gateway_ready(gw_ready: const core::SpscRing&) -> bool {
    var ready_val: u64 = 0;
    for _ in 5000 {
        if core::spsc_pop(gw_ready, ready_val) {
            return ready_val == 1;
        }
        core::sleep(core::millis(1));
    }
    return false;
}

fn verify_access_log_hook_request(fe_v4_port: u16) {
    let fd = connect_loopback("127.0.0.1", fe_v4_port, net::IpFamily.Ipv4Only);
    assert(fd > 0);
    assert(send_all_blocking(
        fd,
        "GET /hook/endpoint?token=secret HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    ));
    var rx: u8[..65536] = [];
    assert(recv_until_pattern(fd, rx, ":/hook/endpoint?token=secret"));
    assert(goose_core::contains(rx[..], "HTTP/1.1 200 OK"));
    net::tcp_close(fd);
}

fn verify_e2e_access_log_line(
    line: const u8[:],
    jdec: u8[>..]&,
) -> bool {
    var jdoc: json::Node[>..] = [];
    let root, err = json::parse(line, jdoc, jdec);
    assert(err.len == 0);

    let ts, ok_ts = json::as_i64(json::member(root, "ts"));
    let _, ok_wk = json::as_i64(json::member(root, "worker"));
    let listener, ok_ls = json::as_string(json::member(root, "listener"));
    let proto, ok_pr = json::as_string(json::member(root, "proto"));
    let cip, ok_ip = json::as_string(json::member(root, "client_ip"));
    let method, ok_mt = json::as_string(json::member(root, "method"));
    let req_path, ok_pa = json::as_string(json::member(root, "path"));
    let status, ok_st = json::as_i64(json::member(root, "status"));
    let lat_us, ok_la = json::as_i64(json::member(root, "latency_us"));
    let nbytes, ok_by = json::as_i64(json::member(root, "bytes"));
    let route, ok_rt = json::as_string(json::member(root, "route"));
    let pool, ok_pl = json::as_string(json::member(root, "pool"));
    let target, ok_tg = json::as_string(json::member(root, "target"));
    let err_s, ok_er = json::as_string(json::member(root, "err"));
    assert(ok_ts && ts > 0 && ok_wk && ok_ls && listener.len > 0 && ok_pr && proto == "h1");
    assert(ok_ip && cip.len > 0 && ok_mt && ok_pa && ok_st && ok_la && lat_us >= 0 && ok_by);
    assert(ok_rt && ok_pl && ok_tg && ok_er);
    guard req_path == "/hook/endpoint" else { return false; }
    assert(method == "GET" && status == 200);
    assert(route == "app" && pool == "app" && target.len > 0 && nbytes > 0);
    assert(err_s.len == 0);
    return true;
}

fn verify_e2e_access_log_file(path: const u8[:]) {
    var raw: u8[>..] = [];
    assert(read_file(path, raw));
    assert(raw.len > 0);
    assert(!goose_core::contains(raw[..], "token=secret"));

    var pos:      i64 = 0;
    var lines_ok: i64 = 0;
    var seen_hook = false;
    // jdec is hoisted across iterations; jdoc stays scoped per line so §5.1 allows jdec.clear().
    var jdec: u8[>..] = [];
    while pos < raw.len {
        jdec.clear();
        let rel = raw[pos..].index_of_byte('\n');
        assert(rel > 0);
        let line = raw[pos..(pos + rel)];
        pos = pos + rel + 1;
        if verify_e2e_access_log_line(line, jdec) {
            seen_hook = true;
        }
        lines_ok += 1;
    }
    assert(lines_ok >= 5 && seen_hook);
}

fn run_e2e_suite(
    fe_v4_port: u16,
    has_v6:     bool,
    fe_v6_port: u16,
    ctrl_port:  u16,
    n1_port:    u16,
    n2_port:    u16,
    n3_port:    u16,
    cfg_path:   const u8[:],
    gw_ready:   const core::SpscRing&,
    sse_rel:    const core::SpscRing&,
    hold_rel:   const core::SpscRing&,
) {
    var gw_args = E2eGatewayThreadArgs { ready_ring: gw_ready, .. };
    assert(gw_args.config_path.try_set(cfg_path));
    let gw_tid = thread_spawn(e2e_gateway_thread, gw_args);
    assert(wait_gateway_ready(gw_ready));

    var ctrl_rx: u8[..65536] = [];
    assert(send_ctrl_request(ctrl_port, "GET", "/healthz", false, "", ctrl_rx));
    assert_healthz_status(ctrl_rx[..], "HTTP/1.1 200 OK", "ok");

    var key_n1: u8[..32] = [];
    var key_n2: u8[..32] = [];
    verify_round_robin_and_consistent_hash(fe_v4_port, key_n1, key_n2);
    verify_access_log_hook_request(fe_v4_port);
    verify_ipv6_xff(has_v6, fe_v6_port);
    verify_sse_drain_and_delete(fe_v4_port, ctrl_port, key_n1[..], key_n2[..], sse_rel);
    verify_add_target_status_and_metrics(fe_v4_port, ctrl_port, n3_port);
    verify_reload_and_graceful_drain(
        fe_v4_port, has_v6, fe_v6_port, ctrl_port, n2_port, n3_port, hold_rel, gw_tid,
    );
    verify_e2e_access_log_file("build/tmp_e2e_access.log");
}

fn main() {
    verify_cli_flag_parser();

    net::reset_shutdown_signals();
    defer net::reset_shutdown_signals();

    let n1_lfd, n1_port, ok1 = bind_ephemeral_port_on("127.0.0.1");
    let n2_lfd, n2_port, ok2 = bind_ephemeral_port_on("127.0.0.1");
    let n3_lfd, n3_port, ok3 = bind_ephemeral_port_on("127.0.0.1");
    assert(ok1 && ok2 && ok3);
    defer {
        net::tcp_close(n1_lfd);
        net::tcp_close(n2_lfd);
        net::tcp_close(n3_lfd);
    };

    let fe_v4_port, ok_fe4 = reserve_free_port_on("127.0.0.1");
    let fe_v6_port, has_v6 = reserve_free_port_on("::1");
    let ctrl_port, ok_ctrl = reserve_free_port_on("127.0.0.1");
    assert(ok_fe4 && ok_ctrl);

    let _ = make_dir("build");
    let log_path = "build/tmp_e2e_access.log";
    let _ = delete_file(log_path);
    defer { let _ = delete_file(log_path); };
    let cfg_path = "build/tmp_goose_edge_e2e.json";
    var cfg_json: u8[>..] = [];
    build_initial_e2e_config(fe_v4_port, has_v6, fe_v6_port, ctrl_port, n1_port, n2_port, cfg_json);
    assert(write_file(cfg_path, cfg_json[..]));
    defer { let _ = delete_file(cfg_path); };

    var up_stop, ok_us = core::spsc_init(4);
    var sse_rel, ok_sr = core::spsc_init(4);
    var hold_rel, ok_hr = core::spsc_init(4);
    var gw_ready, ok_gr = core::spsc_init(4);
    assert(ok_us && ok_sr && ok_hr && ok_gr);
    defer {
        core::spsc_close(up_stop);
        core::spsc_close(sse_rel);
        core::spsc_close(hold_rel);
        core::spsc_close(gw_ready);
    };

    let up_tid = thread_spawn(mock_multi_upstream_worker, MockMultiUpArgs {
        listen_fds:    [n1_lfd, n2_lfd, n3_lfd],
        stop_ring:     up_stop,
        sse_rel_ring:  sse_rel,
        hold_rel_ring: hold_rel,
    });

    run_e2e_suite(
        fe_v4_port, has_v6, fe_v6_port, ctrl_port, n1_port, n2_port, n3_port,
        cfg_path, gw_ready, sse_rel, hold_rel,
    );

    assert(core::spsc_push(up_stop, 1));
    assert(thread_wait(up_tid));
    print("EDGE_E2E_OK\n");
}
