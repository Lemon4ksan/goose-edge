// SPDX-License-Identifier: Apache-2.0
// RUN: goose build --offline -O0 --cc gcc %s -o %t.exe
// RUN: %t.exe | %FileCheck %s
// CHECK: DATAPLANE_H2_MULTIPLEX_OK

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import cli from "Lemon4ksan/goose-cli@v0.1.0";
import goose_path from "Lemon4ksan/goose-path@v0.1.0";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import edge from "../..";

namespace core = wing_core;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace tls = wing_tls;
namespace wire = wing_wire;

const H2_CLIENT_PREFACE:   const u8[:] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const H2_LARGE_BODY_LEN:   i64         = 65536;
const H2_LARGE_DL_LEN:     i64         = 393216;
const H2_SMALL_WIN_SZ:     i64         = 4096;
const H2_BURST_FRAMES:     i64         = 72;
const H2_BIG_HDR_LEN:      i64         = 9000;
const H2_BIG_RESP_HDR_LEN: i64         = 9500;
const H2_WIN_REPLENISH:    i64         = 16384;
const H2_RAPID_RST_COUNT:  u32         = 1100;
const HTTP_TAG_SSE_OPEN:   u32         = 1;
const HTTP_TAG_SSE_FREE:   u32         = 2;
const HTTP_TAG_LIVE_QUERY: u32         = 3;
const HTTP_TAG_LIVE_FINAL: u32         = 4;
const HTTP_TAG_ALOG_CHK:   u32         = 5;
const HTTP_TAG_STOP:       u32         = 99;
const WAIT_TIMEOUT_NS:     u64         = 10000000000;

fn wait_deadline_ns() -> u64 {
    return goose_core::add_sat_u64(core::as_nanos(core::monotonic_now()), WAIT_TIMEOUT_NS);
}

fn append_pem_block(label: const u8[:], der: const u8[:], out: u8[>..]&) {
    out.append("-----BEGIN ");
    out.append(label);
    out.append("-----\n");
    var b64: u8[>..] = [];
    core::base64_encode(der, b64);
    var pos: i64 = 0;
    while pos < b64.len {
        let end = min(pos + 64, b64.len);
        out.append(b64[pos..end]);
        out.push('\n');
        pos = end;
    }
    out.append("-----END ");
    out.append(label);
    out.append("-----\n");
}

fn build_ed25519_pem_pair(
    seed:     const u8[32]&,
    domain:   const u8[:],
    out_cert: u8[>..]&,
    out_key:  u8[>..]&,
) {
    out_cert.clear();
    out_key.clear();
    var cert_der: u8[..2048] = [];
    assert(tls::build_test_ed25519_cert_der(seed, domain, domain, "127.0.0.1", cert_der));
    append_pem_block("CERTIFICATE", cert_der[..], out_cert);

    var key_der: u8[>..] = [
        0x30, 0x2E, 0x02, 0x01, 0x00,
        0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70,
        0x04, 0x22, 0x04, 0x20,
    ];
    for i in 32 { key_der.push(seed[i]); }
    append_pem_block("PRIVATE KEY", key_der[..], out_key);
    core::secure_zeroize_slice(key_der[..]);
}

fn bind_loopback_listener() -> i64, u16 {
    let fd = net::tcp_listen("127.0.0.1", 0, 128);
    assert(fd > 0);
    let port = net::tcp_getsockname_port(fd);
    assert(port > 0);
    assert(net::tcp_set_nonblocking(fd, true));
    return fd, port;
}

fn connect_blocking_loopback(port: u16) -> i64 {
    let fd = net::tcp_connect("127.0.0.1", port);
    assert(fd >= 0);
    assert(net::tcp_set_nonblocking(fd, true));
    return fd;
}

fn pattern_byte_at(idx: i64) -> u8 {
    return ('A' + (idx % 26)) as u8;
}

fn send_all_nb(fd: i64, data: const u8[:]) -> bool {
    var off:   i64 = 0;
    var tries: i64 = 0;
    while off < data.len && tries < 4000 {
        let n = net::tcp_send(fd, data[off..]);
        if n > 0 {
            off += n;
            continue;
        }
        if n == -2 {
            core::sleep(core::millis(1));
            tries += 1;
            continue;
        }
        return false;
    }
    return off == data.len;
}

// ---- Mock Upstream HTTP/1.1 + Chunked + SSE + WebSocket Server ----------

enum MockConnMode {
    ReadHead,
    ReadClBody,
    ReadChunkedBody,
    SseHold,
    SseWaitDone,
    WsTunnel,
    WriteReply,
    StreamLarge,
    Closing,
}

struct MockUpstreamConn {
    in_use:        bool         = false,
    fd:            i64          = -1,
    mode:          MockConnMode = MockConnMode.ReadHead,
    rx:            u8[..81920]  = [],
    tx:            u8[..81920]  = [],
    tx_off:        i64          = 0,
    cl_need:       i64          = 0,
    body_start:    i64          = 0,
    chunk_cursor:  i64          = 0,
    big_hdr_len:   i64          = 0,
    is_post_64k:   bool         = false,
    body_verified: bool         = true,
    body_seen:     i64          = 0,
    large_rem:     i64          = 0,
    large_sent:    i64          = 0,
}

struct MockServerArgs {
    listen_fd:   i64            = -1,
    tls_eof_fd:  i64            = -1,
    sse_open_tx: core::SpscRing = core::SpscRing {},
    sse_free_rx: core::SpscRing = core::SpscRing {},
    stop_rx:     core::SpscRing = core::SpscRing {},
}

root struct MockUpstreamServer {
    listen_fd:    i64                   = -1,
    tls_eof_fd:   i64                   = -1,
    sse_open_tx:  core::SpscRing        = core::SpscRing {},
    sse_free_rx:  core::SpscRing        = core::SpscRing {},
    stop_rx:      core::SpscRing        = core::SpscRing {},
    conns:        MockUpstreamConn[>..] = [],
    sse_released: bool                  = false,
}

fn reset_mock_conn(c: MockUpstreamConn&) {
    if c.fd >= 0 { net::tcp_close(c.fd); }
    c.in_use = false;
    c.fd = -1;
    c.mode = MockConnMode.ReadHead;
    c.rx.clear();
    c.tx.clear();
    c.tx_off = 0;
    c.cl_need = 0;
    c.body_start = 0;
    c.chunk_cursor = 0;
    c.big_hdr_len = 0;
    c.is_post_64k = false;
    c.body_verified = true;
    c.body_seen = 0;
    c.large_rem = 0;
    c.large_sent = 0;
}

// Parses a decimal header value starting at `idx` and advances `idx` past CRLF.
//
// Example:
//   raw = "65536\r\n", idx = 0
//   returns: 65536, true, idx = 7
fn parse_dec_line_value(raw: const u8[:], idx: i64&) -> i64, bool {
    let saved = idx;
    var val:    i64 = 0;
    var digits: i64 = 0;
    while idx < raw.len && goose_core::is_ascii_digit(raw[idx]) {
        val = val * 10 + (raw[idx] - '0');
        digits += 1;
        idx += 1;
    }
    if digits == 0 {
        idx = saved;
        return 0, false;
    }
    return val, true;
}

fn inspect_request_headers(
    head:        const u8[:],
    out_cl:      i64&,
    out_chunked: bool&,
    out_big_len: i64&,
) {
    out_cl = -1;
    out_chunked = false;
    out_big_len = 0;
    let cl_pos = head.index_of_fold("content-length:");
    if cl_pos >= 0 {
        var pos = cl_pos + 15;
        while pos < head.len && goose_core::is_lws(head[pos]) { pos += 1; }
        let v, ok = parse_dec_line_value(head, pos);
        if ok { out_cl = v; }
    }
    if head.contains_fold("transfer-encoding: chunked") {
        out_chunked = true;
    }
    let big_pos = head.index_of_fold("x-big-hdr:");
    if big_pos >= 0 {
        var pos = big_pos + 10;
        while pos < head.len && goose_core::is_lws(head[pos]) { pos += 1; }
        let end_eol = goose_core::find(head[pos..], "\r\n");
        out_big_len = if end_eol >= 0 { end_eol } else { head.len - pos };
    }
}

fn queue_mock_64k_echo_reply(c: MockUpstreamConn&) {
    c.tx.clear();
    c.tx_off = 0;
    if !c.body_verified || c.body_seen != H2_LARGE_BODY_LEN {
        assert(c.tx.try_append("HTTP/1.1 400 Bad Request\r\nContent-Length: 7\r\n\r\nbadbody"));
        c.mode = MockConnMode.WriteReply;
        return;
    }
    assert(c.tx.try_append("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 65536\r\n\r\n"));
    for i in H2_LARGE_BODY_LEN {
        assert(c.tx.try_push(pattern_byte_at(i)));
    }
    c.mode = MockConnMode.WriteReply;
}

fn queue_mock_big_resp_headers(c: MockUpstreamConn&) {
    c.tx.clear();
    c.tx_off = 0;
    assert(c.tx.try_append("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"));
    assert(c.tx.try_append("Connection: x-secret-hop, keep-alive\r\n"));
    assert(c.tx.try_append("Location:   https://edge.local/big-redirect  \r\n"));
    assert(c.tx.try_append("X-Secret-Hop: scrub-me\r\nX-Big-Resp: "));
    for _ in H2_BIG_RESP_HDR_LEN {
        assert(c.tx.try_push('q'));
    }
    assert(c.tx.try_append("\r\nContent-Length: 7\r\n\r\nbighead"));
    c.mode = MockConnMode.WriteReply;
}

fn queue_mock_simple_reply(c: MockUpstreamConn&, path: const u8[:]) {
    c.tx.clear();
    c.tx_off = 0;
    if path == "/get-a" {
        assert(c.tx.try_append("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nConnection: close\r\n\r\nalpha"));
        c.mode = MockConnMode.WriteReply;
        return;
    }
    if path == "/get-b" {
        var hdr: u8[..256] = [];
        assert(hdr.try_append("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Big-Len: "));
        c.big_hdr_len.format_i64_dec(hdr);
        assert(hdr.try_append("\r\nContent-Length: 5\r\nConnection: close\r\n\r\nbravo"));
        assert(c.tx.try_set(hdr[..]));
        c.mode = MockConnMode.WriteReply;
        return;
    }
    assert(c.tx.try_append("HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnope"));
    c.mode = MockConnMode.WriteReply;
}

fn step_mock_read_head(srv: MockUpstreamServer&, c: MockUpstreamConn&) {
    let hdr_end = goose_core::fast_find_crlfcrlf(c.rx[..]);
    guard hdr_end >= 0 else { return; }
    let body_off = hdr_end + 4;
    let head = c.rx[..hdr_end];
    let sp1 = head.index_of_byte(' ');
    guard sp1 > 0 else { c.mode = MockConnMode.Closing; return; }
    let after_m = head[(sp1 + 1)..];
    let sp2 = after_m.index_of_byte(' ');
    guard sp2 > 0 else { c.mode = MockConnMode.Closing; return; }
    let path = after_m[..sp2];

    if path == "/ws" {
        assert(c.tx.try_set("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"));
        c.tx_off = 0;
        c.rx.clear();
        c.mode = MockConnMode.WsTunnel;
        return;
    }
    if path == "/eof-early" {
        c.mode = MockConnMode.Closing;
        return;
    }
    if path == "/trunc-cl" {
        assert(c.tx.try_set(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 1000\r\nConnection: close\r\n\r\npartial-50",
        ));
        c.tx_off = 0;
        c.mode = MockConnMode.WriteReply;
        return;
    }
    if path == "/trunc-chunked" {
        assert(c.tx.try_set(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n5\r\n",
        ));
        c.tx_off = 0;
        c.mode = MockConnMode.WriteReply;
        return;
    }
    if path == "/bad-1xx-te" {
        assert(c.tx.try_set(
            "HTTP/1.1 100 Continue\r\nTransfer-Encoding: chunked\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        ));
        c.tx_off = 0;
        c.mode = MockConnMode.WriteReply;
        return;
    }
    if path == "/bad-1xx-cl" {
        assert(c.tx.try_set(
            "HTTP/1.1 103 Early Hints\r\nContent-Length: 5\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        ));
        c.tx_off = 0;
        c.mode = MockConnMode.WriteReply;
        return;
    }
    if path == "/large-384k" {
        assert(c.tx.try_set(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 393216\r\nConnection: close\r\n\r\n",
        ));
        c.tx_off = 0;
        c.large_rem = H2_LARGE_DL_LEN;
        c.large_sent = 0;
        c.mode = MockConnMode.StreamLarge;
        return;
    }
    if path == "/big-resp-hdrs" {
        queue_mock_big_resp_headers(c);
        return;
    }
    if path == "/sse" {
        assert(c.tx.try_set("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nTransfer-Encoding: chunked\r\n\r\ne\r\ndata: tick-1\n\n\r\n"));
        c.tx_off = 0;
        c.mode = MockConnMode.SseHold;
        let _ = state::spsc_send_framed_msg(srv.sse_open_tx, HTTP_TAG_SSE_OPEN, "1");
        return;
    }

    var cl: i64 = -1;
    var chunked = false;
    var big_len: i64 = 0;
    inspect_request_headers(head, cl, chunked, big_len);
    c.big_hdr_len = big_len;
    if path == "/post-burst-72" {
        c.body_start = body_off;
        c.body_seen = 0;
        c.body_verified = true;
        c.cl_need = H2_BURST_FRAMES;
        c.mode = MockConnMode.ReadClBody;
        return;
    }
    if path == "/post-64k" {
        c.is_post_64k = true;
        c.body_start = body_off;
        c.chunk_cursor = body_off;
        c.body_seen = 0;
        c.body_verified = true;
        if chunked {
            c.mode = MockConnMode.ReadChunkedBody;
        } else {
            c.cl_need = if cl >= 0 { cl } else { H2_LARGE_BODY_LEN };
            c.mode = MockConnMode.ReadClBody;
        }
        return;
    }
    queue_mock_simple_reply(c, path);
}

fn step_mock_cl_body(c: MockUpstreamConn&) {
    let avail = c.rx.len - c.body_start;
    guard avail >= c.cl_need else { return; }
    for i in c.cl_need {
        if c.rx[c.body_start + i] != pattern_byte_at(i) {
            c.body_verified = false;
        }
    }
    c.body_seen = c.cl_need;
    if c.cl_need == H2_BURST_FRAMES {
        c.tx.clear();
        c.tx_off = 0;
        if c.body_verified {
            assert(c.tx.try_set("HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nburst72"));
        } else {
            assert(c.tx.try_set("HTTP/1.1 400 Bad Request\r\nContent-Length: 7\r\n\r\nbadbody"));
        }
        c.mode = MockConnMode.WriteReply;
        return;
    }
    queue_mock_64k_echo_reply(c);
}

fn step_mock_chunked_body(c: MockUpstreamConn&) {
    while c.chunk_cursor < c.rx.len {
        let crlf = goose_core::find(c.rx[c.chunk_cursor..], "\r\n");
        guard crlf >= 0 else { return; }
        let hex_slice = c.rx[c.chunk_cursor..(c.chunk_cursor + crlf)];
        let chunk_len_u64, ok_hex = hex_slice.parse_u64_hex();
        guard ok_hex else { c.mode = MockConnMode.Closing; return; }
        let chunk_len = chunk_len_u64 as i64;
        let data_off = c.chunk_cursor + crlf + 2;
        if chunk_len == 0 {
            guard c.rx.len >= data_off + 2 else { return; }
            queue_mock_64k_echo_reply(c);
            return;
        }
        guard c.rx.len >= data_off + chunk_len + 2 else { return; }
        for i in chunk_len {
            if c.rx[data_off + i] != pattern_byte_at(c.body_seen + i) {
                c.body_verified = false;
            }
        }
        c.body_seen += chunk_len;
        c.chunk_cursor = data_off + chunk_len + 2;
    }
}

fn step_mock_write(c: MockUpstreamConn&) {
    while c.tx_off < c.tx.len {
        let n = net::tcp_send(c.fd, c.tx[c.tx_off..]);
        if n > 0 {
            c.tx_off += n;
            continue;
        }
        if n == -2 { return; }
        c.mode = MockConnMode.Closing;
        return;
    }
    if c.mode == MockConnMode.StreamLarge {
        if c.large_rem > 0 {
            c.tx.clear();
            c.tx_off = 0;
            let take = min(c.large_rem, 16384);
            for i in take {
                assert(c.tx.try_push(pattern_byte_at(c.large_sent + i)));
            }
            c.large_sent += take;
            c.large_rem -= take;
            return;
        }
        c.mode = MockConnMode.Closing;
        return;
    }
    if c.mode == MockConnMode.WriteReply {
        c.mode = MockConnMode.Closing;
    } else if c.mode == MockConnMode.SseWaitDone {
        c.mode = MockConnMode.Closing;
    }
}

fn step_mock_conn(srv: MockUpstreamServer&, c: MockUpstreamConn&) {
    if c.mode == MockConnMode.SseHold && srv.sse_released && c.tx_off >= c.tx.len {
        c.tx.clear();
        c.tx_off = 0;
        assert(c.tx.try_append("e\r\ndata: tick-2\n\n\r\n0\r\n\r\n"));
        c.mode = MockConnMode.SseWaitDone;
    }
    if c.tx_off < c.tx.len {
        step_mock_write(c);
        if c.mode == MockConnMode.Closing { return; }
    }
    var tmp: u8[8192] = [0; 8192];
    let n = net::tcp_recv_nonblocking_slice(c.fd, tmp[..]);
    if n > 0 {
        if c.mode == MockConnMode.WsTunnel {
            let _ = c.tx.try_append(tmp[..n]);
            step_mock_write(c);
            return;
        }
        if !c.rx.try_append(tmp[..n]) {
            c.mode = MockConnMode.Closing;
            return;
        }
    } else if n == 0 {
        if c.mode == MockConnMode.WsTunnel || c.mode == MockConnMode.SseHold {
            c.mode = MockConnMode.Closing;
            return;
        }
        if c.tx_off >= c.tx.len && c.mode != MockConnMode.ReadClBody && c.mode != MockConnMode.ReadChunkedBody {
            c.mode = MockConnMode.Closing;
            return;
        }
    }
    if c.mode == MockConnMode.ReadHead { step_mock_read_head(srv, c); }
    if c.mode == MockConnMode.ReadClBody { step_mock_cl_body(c); }
    if c.mode == MockConnMode.ReadChunkedBody { step_mock_chunked_body(c); }
    if c.tx_off < c.tx.len { step_mock_write(c); }
}

fn accept_mock_upstreams(srv: MockUpstreamServer&) {
    if srv.tls_eof_fd >= 0 {
        for _ in 8 {
            let efd = net::tcp_accept(srv.tls_eof_fd);
            guard efd >= 0 else { break; }
            net::tcp_close(efd);
        }
    }
    for _ in 8 {
        let cfd = net::tcp_accept(srv.listen_fd);
        guard cfd >= 0 else { return; }
        assert(net::tcp_set_nonblocking(cfd, true));
        var placed = false;
        for &slot in srv.conns {
            if !slot.in_use {
                reset_mock_conn(slot);
                slot.in_use = true;
                slot.fd = cfd;
                placed = true;
                break;
            }
        }
        if !placed { net::tcp_close(cfd); }
    }
}

thread_fn run_mock_upstream_loop(args: MockServerArgs) {
    var srv = MockUpstreamServer {
        listen_fd:   args.listen_fd,
        tls_eof_fd:  args.tls_eof_fd,
        sse_open_tx: args.sse_open_tx,
        sse_free_rx: args.sse_free_rx,
        stop_rx:     args.stop_rx,
        ..
    };
    for _ in 32 { srv.conns.push(MockUpstreamConn { .. }); }
    var tag: u32     = 0;
    var msg: u8[>..] = [];
    while true {
        if state::spsc_try_recv_framed_msg(srv.stop_rx, tag, msg) && tag == HTTP_TAG_STOP {
            break;
        }
        if state::spsc_try_recv_framed_msg(srv.sse_free_rx, tag, msg) && tag == HTTP_TAG_SSE_FREE {
            srv.sse_released = true;
        }
        accept_mock_upstreams(srv);
        for &c in srv.conns {
            guard c.in_use else { continue; }
            step_mock_conn(srv, c);
            if c.mode == MockConnMode.Closing { reset_mock_conn(c); }
        }
        core::sleep(core::millis(1));
    }
    for &c in srv.conns {
        if c.in_use { reset_mock_conn(c); }
    }
}

// ---- Worker Thread Harness ----------------------------------------------

struct WorkerRunnerArgs {
    listen_fd: i64            = -1,
    up_ca_der: u8[..2048]     = [],
    snap_rx:   core::SpscRing = core::SpscRing {},
    stop_rx:   core::SpscRing = core::SpscRing {},
    live_tx:   core::SpscRing = core::SpscRing {},
}

fn drain_h2_worker_access_logs(
    w:     dataplane::WorkerRuntime&,
    batch: state::AccessLogEntry[>..]&,
    all:   state::AccessLogEntry[>..]&,
) {
    guard dataplane::worker_drain_access_logs(w, batch) > 0 else { return; }
    for &entry in batch {
        all.push(entry);
    }
    batch.clear();
}

fn check_h2_worker_access_logs(all: const state::AccessLogEntry[:]) -> i64 {
    var seen_200 = false;
    var seen_hook = false;
    var seen_404 = false;
    var seen_502 = false;
    var seen_503 = false;
    for &e in all {
        if e.proto != state::AccessLogProto.Http2 { continue; }
        if e.status_code == 200 && e.path[..] == "/get-a" && e.route[..] == "root" &&
           e.pool[..] == "up" && e.target[..] == "t0" && e.bytes_sent > 0 {
            seen_200 = true;
        }
        if e.status_code == 404 && e.path[..] == "/hook/endpoint" && e.route[..] == "root" &&
           e.pool[..] == "up" && e.target[..] == "t0" && e.bytes_sent > 0 {
            seen_hook = true;
        }
        if e.status_code == 421 { seen_404 = true; }
        if e.status_code == 502 { seen_502 = true; }
        if e.status_code == 503 { seen_503 = true; }
    }
    return if seen_200 && seen_hook && seen_404 && seen_502 && seen_503 { 1 } else { 0 };
}

thread_fn run_single_worker_loop(args: WorkerRunnerArgs) {
    var w = dataplane::WorkerRuntime { .. };
    assert(dataplane::worker_init(w, 0));
    defer dataplane::worker_close(w);
    if args.up_ca_der.len > 0 {
        let ts, ok_ts = tls::trust_store_alloc();
        assert(ok_ts);
        w.upstream_trust_store = ts;
        assert(tls::trust_store_add_cert_der(w.upstream_trust_store, args.up_ca_der[..]));
    }

    var snap = state::RuntimeSnapshot { .. };
    var dec = dataplane::CoreDecision { .. };
    var tag:  u32     = 0;
    var wire: u8[>..] = [];
    while !state::spsc_try_recv_framed_msg(args.snap_rx, tag, wire) {
        if state::spsc_try_recv_framed_msg(args.stop_rx, tag, wire) { return; }
        core::sleep(core::millis(1));
    }
    assert(state::decode_runtime_snapshot(wire[..], snap));
    dataplane::worker_reconcile_snapshot(w, snap);

    var dec_buf:    u8[>..]                    = [];
    var alog_batch: state::AccessLogEntry[>..] = [];
    var alogs:      state::AccessLogEntry[>..] = [];
    while true {
        if state::spsc_try_recv_framed_msg(args.stop_rx, tag, dec_buf) {
            if tag == HTTP_TAG_STOP { break; }
            if tag == HTTP_TAG_LIVE_QUERY {
                var qmsg: u8[..32] = [];
                let live_cnt = dataplane::worker_live_target_conns(w, 0, 0) as i64;
                live_cnt.format_i64_dec(qmsg);
                let _ = state::spsc_send_framed_msg(args.live_tx, HTTP_TAG_LIVE_QUERY, qmsg[..]);
            }
            if tag == HTTP_TAG_ALOG_CHK {
                drain_h2_worker_access_logs(w, alog_batch, alogs);
                var amsg: u8[..32] = [];
                let ok_a = check_h2_worker_access_logs(alogs[..]);
                ok_a.format_i64_dec(amsg);
                let _ = state::spsc_send_framed_msg(args.live_tx, HTTP_TAG_ALOG_CHK, amsg[..]);
            }
        }
        if state::spsc_try_recv_framed_msg(args.snap_rx, tag, wire) && tag == state::SPSC_MSG_SNAPSHOT {
            if state::decode_runtime_snapshot(wire[..], snap) {
                dataplane::worker_reconcile_snapshot(w, snap);
            }
        }
        for _ in 8 {
            let cfd = net::tcp_accept(args.listen_fd);
            guard cfd >= 0 else { break; }
            assert(net::tcp_set_nonblocking(cfd, true));
            let now_ns = core::as_nanos(core::monotonic_now());
            let ok_acc = dataplane::worker_accept_conn(w, snap, cfd, 0, "127.0.0.1", now_ns);
            if !ok_acc { net::tcp_close(cfd); }
        }
        let _ = dataplane::worker_step_once(w, snap, dec, 2, core::as_nanos(core::monotonic_now()));
        drain_h2_worker_access_logs(w, alog_batch, alogs);
    }

    var live_msg: u8[..32] = [];
    let total_live = (dataplane::worker_live_target_conns(w, 0, 0) as i64) + w.active_conn_count;
    total_live.format_i64_dec(live_msg);
    let _ = state::spsc_send_framed_msg(args.live_tx, HTTP_TAG_LIVE_FINAL, live_msg[..]);
}

// ---- TLS 1.3 + HTTP/2 + HTTP/1.1 Test Clients ---------------------------

fn pump_tls_drain_rx(
    fd:      i64,
    ep:      tls::TlsEndpoint&,
    tls_rx:  u8[..16384]&,
    saw_eof: bool&,
) -> bool {
    saw_eof = false;
    var tx_wire: u8[16384] = [0; 16384];
    while tls::tls_endpoint_pending_wire(ep) > 0 {
        let wn, st = tls::tls_endpoint_drain_wire(ep, tx_wire[..]);
        if st != tls::TlsBackendStatus.Ok && st != tls::TlsBackendStatus.WantRead &&
            st != tls::TlsBackendStatus.WantWrite {
            return false;
        }
        guard wn > 0 else { break; }
        if !send_all_nb(fd, tx_wire[..wn]) {
            saw_eof = true;
            break;
        }
    }
    let space = goose_core::sub_sat_i64(tls_rx.cap, tls_rx.len);
    if space > 0 {
        var tmp: u8[16384] = [0; 16384];
        let rn = net::tcp_recv_nonblocking_slice(fd, tmp[..space]);
        if rn > 0 {
            guard tls_rx.try_append(tmp[..rn]) else { return false; }
        } else if rn == 0 || rn != -2 {
            saw_eof = true;
        }
    }
    while tls_rx.len > 0 {
        let cons, fst = tls::tls_endpoint_feed_wire(ep, tls_rx[..]);
        if cons > 0 {
            tls_rx.compact_wire_buffer(cons);
        }
        let ok_st = fst == tls::TlsBackendStatus.Ok || fst == tls::TlsBackendStatus.WantRead ||
            fst == tls::TlsBackendStatus.WantWrite;
        guard ok_st else { return false; }
        if cons == 0 { break; }
    }
    return true;
}

fn tls_pump_step(fd: i64, ep: tls::TlsEndpoint&, tls_rx: u8[..16384]&) -> bool {
    var saw_eof = false;
    guard pump_tls_drain_rx(fd, ep, tls_rx, saw_eof) else { return false; }
    return !saw_eof;
}

fn tls_connect_alpn(
    port:      u16,
    alpn_wire: const u8[:],
    ca_der:    const u8[:],
    out_fd:    i64&,
    out_ep:    tls::TlsEndpoint&,
) -> bool {
    out_fd = connect_blocking_loopback(port);
    let trust, ok_trust = tls::trust_store_alloc();
    assert(ok_trust);
    defer tls::trust_store_release(trust);
    assert(tls::trust_store_add_cert_der(trust, ca_der));
    var cfg = tls::TlsBackendConfig {
        kind:             tls::TlsBackendKind.PureGoose,
        use_system_roots: false,
        trust_store:      trust,
        ..
    };
    assert(cfg.server_name.try_set("edge.local"));
    assert(cfg.alpn_wire.try_set(alpn_wire));
    let ep, st = tls::tls_endpoint_open(cfg);
    assert(st == tls::TlsBackendStatus.Ok);
    out_ep = ep;

    var tls_rx: u8[..16384] = [];
    let dl = wait_deadline_ns();
    while core::as_nanos(core::monotonic_now()) < dl {
        let hs = tls::tls_endpoint_step_handshake(out_ep);
        guard hs == tls::TlsBackendStatus.Ok || hs == tls::TlsBackendStatus.WantRead ||
            hs == tls::TlsBackendStatus.WantWrite else {
            return false;
        }
        guard tls_pump_step(out_fd, out_ep, tls_rx) else { return false; }
        if tls::tls_endpoint_is_established(out_ep) &&
            tls::tls_endpoint_pending_wire(out_ep) == 0 && tls_rx.len == 0 {
            return true;
        }
        core::sleep(core::millis(1));
    }
    return false;
}

fn tls_send_app_all(
    fd:     i64,
    ep:     tls::TlsEndpoint&,
    tls_rx: u8[..16384]&,
    data:   const u8[:],
) -> bool {
    var off: i64 = 0;
    let dl = wait_deadline_ns();
    while off < data.len && core::as_nanos(core::monotonic_now()) < dl {
        let wn, st = tls::tls_endpoint_write_app(ep, data[off..]);
        guard st == tls::TlsBackendStatus.Ok || st == tls::TlsBackendStatus.WantWrite else {
            return false;
        }
        if wn > 0 { off += wn; }
        guard tls_pump_step(fd, ep, tls_rx) else { return false; }
        if wn == 0 { core::sleep(core::millis(1)); }
    }
    var tx_wire: u8[16384] = [0; 16384];
    while tls::tls_endpoint_pending_wire(ep) > 0 {
        let dn, _ = tls::tls_endpoint_drain_wire(ep, tx_wire[..]);
        guard dn > 0 else { break; }
        guard send_all_nb(fd, tx_wire[..dn]) else { return false; }
    }
    return off == data.len;
}

struct H2ClientStream {
    id:             u32       = 0,
    status:         i32       = 0,
    alt_svc:        u8[..128] = [],
    x_big_len:      u8[..32]  = [],
    location:       u8[..256] = [],
    big_resp_len:   i64       = 0,
    has_secret_hop: bool      = false,
    has_conn_hdr:   bool      = false,
    body_len:       i64       = 0,
    body_bad:       bool      = false,
    body_head:      u8[..256] = [],
    body_head_full: bool      = false,
    got_head:       bool      = false,
    got_end:        bool      = false,
    got_rst:        bool      = false,
    rst_err:        u32       = 0,
    unacked:        i64       = 0,
    send_win:       i64       = 65535,
}

root struct H2TestClient {
    fd:                i64                  = -1,
    ep:                tls::TlsEndpoint     = tls::TlsEndpoint { .. },
    tls_rx:            u8[..16384]          = [],
    hpack_enc:         wire::WireHpackState = wire::WireHpackState {},
    hpack_dec:         http2::DynamicTable  = http2::new_dynamic_table(4096),
    app_rx:            u8[>..]              = [],
    hdr_acc:           u8[..65536]          = [],
    hdr_acc_sid:       u32                  = 0,
    hdr_acc_fin:       bool                 = false,
    hdr_in_prog:       bool                 = false,
    streams:           H2ClientStream[..32] = [],
    got_set:           bool                 = false,
    got_goaway:        bool                 = false,
    goaway_err:        u32                  = 0,
    conn_unack:        i64                  = 0,
    conn_send_win:     i64                  = 65535,
    win_replenish:     i64                  = H2_WIN_REPLENISH,
    check_pattern_all: bool                 = false,
}

fn find_or_add_h2_stream(cli: H2TestClient&, sid: u32) -> i64 {
    for &st, i in cli.streams {
        if st.id == sid { return i; }
    }
    assert(cli.streams.try_push(H2ClientStream { id: sid, .. }));
    return cli.streams.len - 1;
}

fn record_h2_response_headers(
    cli:       H2TestClient&,
    sid:       u32,
    hdr_block: const u8[:],
    is_fin:    bool,
) {
    let idx = find_or_add_h2_stream(cli, sid);
    var pseudo = http2::PseudoHeaders { .. };
    var hmap = http::HeaderMap { .. };
    var arena = http::OverflowArena { .. };
    defer http::reset_overflow_arena(arena);
    let derr = http2::decode_hpack_to_map_spill(
        cli.hpack_dec, hdr_block, pseudo, hmap, arena, 65535, true,
    );
    assert(derr == 0);
    let st .= cli.streams[idx];
    st.got_head = true;
    st.status = pseudo.status;
    let asvc = http::get_header_spill(hmap, arena, "alt-svc");
    if asvc.len > 0 { assert(st.alt_svc.try_set(asvc)); }
    let xbig = http::get_header_spill(hmap, arena, "x-big-len");
    if xbig.len > 0 { assert(st.x_big_len.try_set(xbig)); }
    let loc = http::get_header_spill(hmap, arena, "location");
    if loc.len > 0 { assert(st.location.try_set(loc)); }
    let xbr = http::get_header_spill(hmap, arena, "x-big-resp");
    if xbr.len > 0 { st.big_resp_len = xbr.len; }
    if http::has_header_spill(hmap, arena, "x-secret-hop") { st.has_secret_hop = true; }
    if http::has_header_spill(hmap, arena, "connection") { st.has_conn_hdr = true; }
    if is_fin { st.got_end = true; }
}

fn send_h2_window_updates_if_needed(cli: H2TestClient&, sid: u32) {
    var wu: u8[..64] = [];
    if cli.conn_unack >= cli.win_replenish {
        assert(wire::encode_window_update_frame(0, cli.conn_unack as u32, wu));
        cli.conn_unack = 0;
    }
    if sid > 0 {
        let idx = find_or_add_h2_stream(cli, sid);
        if cli.streams[idx].unacked >= cli.win_replenish {
            assert(wire::encode_window_update_frame(sid, cli.streams[idx].unacked as u32, wu));
            cli.streams[idx].unacked = 0;
        }
    }
    if wu.len > 0 {
        assert(tls_send_app_all(cli.fd, cli.ep, cli.tls_rx, wu[..]));
    }
}

fn process_h2_data_frame(
    cli:     H2TestClient&,
    sid:     u32,
    flags:   u8,
    payload: const u8[:],
) {
    let idx = find_or_add_h2_stream(cli, sid);
    let st .= cli.streams[idx];
    let check_pattern = cli.check_pattern_all || sid == 5 || sid == 11;
    for b, i in payload {
        if check_pattern && b != pattern_byte_at(st.body_len + i) {
            st.body_bad = true;
        }
        if !st.body_head_full && !st.body_head.try_push(b) {
            st.body_head_full = true;
        }
    }
    st.body_len += payload.len;
    st.unacked += payload.len;
    cli.conn_unack += payload.len;
    if (flags & rfc::H2_FLAG_END_STREAM) != 0 { st.got_end = true; }
    send_h2_window_updates_if_needed(cli, sid);
}

fn process_h2_frame(cli: H2TestClient&, fh: const wire::WireFrameHeader&, payload: const u8[:]) {
    if fh.frame_type == rfc::H2_FRAME_SETTINGS {
        if (fh.flags & rfc::H2_FLAG_ACK) == 0 {
            cli.got_set = true;
            var ack: u8[..16] = [];
            let ack_hdr = wire::WireFrameHeader {
                length:     0,
                frame_type: rfc::H2_FRAME_SETTINGS,
                flags:      rfc::H2_FLAG_ACK,
                stream_id:  0,
            };
            assert(wire::encode_frame_header(ack_hdr, ack));
            assert(tls_send_app_all(cli.fd, cli.ep, cli.tls_rx, ack[..]));
        }
        return;
    }
    if fh.frame_type == rfc::H2_FRAME_PING && (fh.flags & rfc::H2_FLAG_ACK) == 0 && payload.len == 8 {
        var pong: u8[..24] = [];
        let phdr = wire::WireFrameHeader {
            length:     8,
            frame_type: rfc::H2_FRAME_PING,
            flags:      rfc::H2_FLAG_ACK,
            stream_id:  0,
        };
        assert(wire::encode_frame_header(phdr, pong) && pong.try_append(payload));
        assert(tls_send_app_all(cli.fd, cli.ep, cli.tls_rx, pong[..]));
        return;
    }
    if fh.frame_type == rfc::H2_FRAME_GOAWAY && payload.len >= 8 {
        cli.got_goaway = true;
        cli.goaway_err = goose_core::read_be_u32(payload, 4);
        return;
    }
    if fh.frame_type == rfc::H2_FRAME_RST_STREAM && payload.len == 4 && fh.stream_id > 0 {
        let idx = find_or_add_h2_stream(cli, fh.stream_id);
        let st .= cli.streams[idx];
        st.got_rst = true;
        st.rst_err = goose_core::read_be_u32(payload, 0);
        st.got_end = true;
        return;
    }
    if fh.frame_type == rfc::H2_FRAME_WINDOW_UPDATE && payload.len == 4 {
        let inc = (goose_core::read_be_u32(payload, 0) & 0x7FFFFFFF) as i64;
        if fh.stream_id == 0 {
            cli.conn_send_win += inc;
        } else {
            let idx = find_or_add_h2_stream(cli, fh.stream_id);
            cli.streams[idx].send_win += inc;
        }
        return;
    }
    if fh.frame_type == rfc::H2_FRAME_HEADERS {
        let end_h = (fh.flags & rfc::H2_FLAG_END_HEADERS) != 0;
        let end_s = (fh.flags & rfc::H2_FLAG_END_STREAM) != 0;
        if end_h {
            record_h2_response_headers(cli, fh.stream_id, payload, end_s);
        } else {
            cli.hdr_acc.clear();
            assert(cli.hdr_acc.try_set(payload));
            cli.hdr_acc_sid = fh.stream_id;
            cli.hdr_acc_fin = end_s;
            cli.hdr_in_prog = true;
        }
        return;
    }
    if fh.frame_type == rfc::H2_FRAME_CONTINUATION && cli.hdr_in_prog {
        assert(cli.hdr_acc.try_append(payload));
        if (fh.flags & rfc::H2_FLAG_END_HEADERS) != 0 {
            cli.hdr_in_prog = false;
            record_h2_response_headers(cli, cli.hdr_acc_sid, cli.hdr_acc[..], cli.hdr_acc_fin);
        }
        return;
    }
    if fh.frame_type == rfc::H2_FRAME_DATA && fh.stream_id > 0 {
        process_h2_data_frame(cli, fh.stream_id, fh.flags, payload);
    }
}

fn h2_client_pump_once(cli: H2TestClient&) -> bool {
    var saw_eof = false;
    let ok_rx = pump_tls_drain_rx(cli.fd, cli.ep, cli.tls_rx, saw_eof);
    var app_tmp: u8[16384] = [0; 16384];
    while true {
        let n, st = tls::tls_endpoint_read_app(cli.ep, app_tmp[..]);
        if n > 0 {
            cli.app_rx.append(app_tmp[..n]);
            var dummy_eof = false;
            let _ = pump_tls_drain_rx(cli.fd, cli.ep, cli.tls_rx, dummy_eof);
            continue;
        }
        if st == tls::TlsBackendStatus.Closed {
            saw_eof = true;
            break;
        }
        guard st == tls::TlsBackendStatus.Ok || st == tls::TlsBackendStatus.WantRead else {
            return false;
        }
        break;
    }
    var off: i64 = 0;
    while cli.app_rx.len - off >= rfc::H2_FRAME_HEADER_LEN {
        let fh, _, ok_fh = wire::parse_frame_header(cli.app_rx[off..(off + rfc::H2_FRAME_HEADER_LEN)]);
        guard ok_fh else { return false; }
        let frame_total = rfc::H2_FRAME_HEADER_LEN + fh.length;
        guard cli.app_rx.len - off >= frame_total else { break; }
        let payload = cli.app_rx[(off + rfc::H2_FRAME_HEADER_LEN)..(off + frame_total)];
        process_h2_frame(cli, fh, payload);
        off += frame_total;
    }
    if off > 0 {
        let rem = cli.app_rx.len - off;
        for i in rem { cli.app_rx[i] = cli.app_rx[off + i]; }
        cli.app_rx.resize(rem);
    }
    return ok_rx && !saw_eof;
}

fn h2_send_request_headers(
    cli:     H2TestClient&,
    sid:     u32,
    method:  const u8[:],
    path:    const u8[:],
    cl_val:  const u8[:],
    extra_k: const u8[:],
    extra_v: const u8[:],
    end_s:   bool,
) {
    let p, ok_p = wire::make_h2_request_pseudo(method, "https", "edge.local", path);
    assert(ok_p);
    var hmap = http::HeaderMap { .. };
    if cl_val.len > 0 {
        assert(http::append_header(hmap, "content-length", cl_val));
    }
    var hpack_bytes: u8[>..] = [];
    assert(wire::hpack_encode_header_block(cli.hpack_enc, p, hmap, hpack_bytes, false));
    if extra_k.len > 0 {
        assert(wire::hpack_encode_literal_without_indexing(hpack_bytes, extra_k, extra_v));
    }
    var wire_out: u8[>..] = [];
    assert(wire::emit_h2_headers_chunks(sid, hpack_bytes[..], end_s, wire_out, 16384));
    assert(tls_send_app_all(cli.fd, cli.ep, cli.tls_rx, wire_out[..]));
}

struct MockTlsUpArgs {
    listen_fd: i64            = -1,
    cert_pem:  u8[..4096]     = [],
    key_pem:   u8[..4096]     = [],
    stop_rx:   core::SpscRing = core::SpscRing {},
}

fn tls_mock_server_handshake(
    fd:       i64,
    ep:       tls::TlsEndpoint&,
    tls_rx:   u8[..16384]&,
    cert_pem: const u8[:],
    key_pem:  const u8[:],
) -> bool {
    let dl = wait_deadline_ns();
    while core::as_nanos(core::monotonic_now()) < dl {
        let hs = tls::tls_endpoint_step_handshake(ep);
        if hs == tls::TlsBackendStatus.NeedSniCredentials {
            guard tls::tls_endpoint_set_server_credentials_pem(ep, cert_pem, key_pem) ==
                tls::TlsBackendStatus.Ok else { return false; }
            continue;
        }
        guard hs == tls::TlsBackendStatus.Ok || hs == tls::TlsBackendStatus.WantRead ||
            hs == tls::TlsBackendStatus.WantWrite else { return false; }
        var saw_eof = false;
        guard pump_tls_drain_rx(fd, ep, tls_rx, saw_eof) else { return false; }
        if tls::tls_endpoint_is_established(ep) { return true; }
        if saw_eof && tls_rx.len == 0 { return false; }
        core::sleep(core::millis(1));
    }
    return false;
}

fn send_tls_mock_large_response(fd: i64, ep: tls::TlsEndpoint&, tls_rx: u8[..16384]&) {
    let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 393216\r\nConnection: close\r\n\r\n";
    guard tls_send_app_all(fd, ep, tls_rx, hdr) else { return; }
    var sent:  i64         = 0;
    var chunk: u8[..16384] = [];
    while sent < H2_LARGE_DL_LEN {
        chunk.clear();
        let take = min(H2_LARGE_DL_LEN - sent, 16384);
        for i in take { assert(chunk.try_push(pattern_byte_at(sent + i))); }
        guard tls_send_app_all(fd, ep, tls_rx, chunk[..]) else { return; }
        sent += take;
    }
}

fn serve_one_tls_mock_conn(fd: i64, cert_pem: const u8[:], key_pem: const u8[:]) {
    defer net::tcp_close(fd);
    assert(net::tcp_set_nonblocking(fd, true));
    var cfg = tls::TlsBackendConfig {
        kind:                   tls::TlsBackendKind.PureGoose,
        min_version:            tls::TlsMinVersion.Tls13,
        is_server:              true,
        defer_sni_credentials:  true,
        use_system_roots:       false,
        enable_session_tickets: false,
        ..
    };
    assert(cfg.alpn_wire.try_set("\x08http/1.1"));
    var ep, st = tls::tls_endpoint_open(cfg);
    guard st == tls::TlsBackendStatus.Ok else { return; }
    defer tls::tls_endpoint_close(ep);

    var tls_rx: u8[..16384] = [];
    guard tls_mock_server_handshake(fd, ep, tls_rx, cert_pem, key_pem) else { return; }

    var app_rx: u8[..8192] = [];
    var atmp:   u8[4096]   = [0; 4096];
    let dl = wait_deadline_ns();
    while core::as_nanos(core::monotonic_now()) < dl {
        var saw_eof = false;
        guard pump_tls_drain_rx(fd, ep, tls_rx, saw_eof) else { return; }
        let rn, rst = tls::tls_endpoint_read_app(ep, atmp[..]);
        if rn > 0 { guard app_rx.try_append(atmp[..rn]) else { return; } }
        if goose_core::fast_find_crlfcrlf(app_rx[..]) >= 0 { break; }
        if saw_eof && rst == tls::TlsBackendStatus.Closed { return; }
        core::sleep(core::millis(1));
    }
    if goose_core::contains(app_rx[..], "/tls-large-384k") {
        send_tls_mock_large_response(fd, ep, tls_rx);
    } else if !goose_core::contains(app_rx[..], "/tls-post-eof") {
        let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 6\r\nConnection: close\r\n\r\ntls-ok";
        let _ = tls_send_app_all(fd, ep, tls_rx, resp);
    }
    let _ = tls::tls_endpoint_shutdown(ep);
    var dn_buf: u8[4096] = [0; 4096];
    for _ in 4 {
        let dn, _ = tls::tls_endpoint_drain_wire(ep, dn_buf[..]);
        if dn <= 0 { break; }
        let _ = send_all_nb(fd, dn_buf[..dn]);
    }
}

thread_fn mock_tls_upstream_loop(args: MockTlsUpArgs) {
    var tag: u32     = 0;
    var msg: u8[>..] = [];
    while true {
        if state::spsc_try_recv_framed_msg(args.stop_rx, tag, msg) && tag == HTTP_TAG_STOP {
            break;
        }
        let cfd = net::tcp_accept(args.listen_fd);
        if cfd >= 0 {
            serve_one_tls_mock_conn(cfd, args.cert_pem[..], args.key_pem[..]);
        } else {
            core::sleep(core::millis(1));
        }
    }
}

fn h2_init_client_with_win(
    port:      u16,
    ca_der:    const u8[:],
    init_win:  u32,
    replenish: i64,
    cli:       H2TestClient&,
) {
    var fd: i64 = -1;
    var ep = tls::TlsEndpoint { .. };
    assert(tls_connect_alpn(port, "\x02h2\x08http/1.1", ca_der, fd, ep));
    let alpn = tls::tls_endpoint_selected_alpn(ep);
    assert(alpn[..] == "h2");
    cli.fd = fd;
    cli.ep = ep;
    cli.win_replenish = replenish;
    let enc, ok_e = wire::init_hpack_state(4096, 65535);
    assert(ok_e);
    cli.hpack_enc = enc;
    cli.hpack_dec = http2::new_dynamic_table(4096);

    var init_wire: u8[>..] = [];
    init_wire.append(H2_CLIENT_PREFACE);
    var settings: wire::WireSetting[2] = [
        wire::h2_setting(rfc::H2_SETTING_INITIAL_WINDOW_SIZE, init_win),
        wire::h2_setting(rfc::H2_SETTING_MAX_HEADER_LIST_SIZE, 65535),
    ];
    assert(wire::encode_settings_frame(settings[..], init_wire));
    assert(tls_send_app_all(cli.fd, cli.ep, cli.tls_rx, init_wire[..]));

    let dl = wait_deadline_ns();
    while core::as_nanos(core::monotonic_now()) < dl {
        assert(h2_client_pump_once(cli));
        if cli.got_set { break; }
        core::sleep(core::millis(1));
    }
    assert(cli.got_set);
}

fn h2_init_client(port: u16, ca_der: const u8[:], cli: H2TestClient&) {
    h2_init_client_with_win(port, ca_der, 65535, H2_WIN_REPLENISH, cli);
}

fn tls_h1_roundtrip(
    port:     u16,
    ca_der:   const u8[:],
    req_raw:  const u8[:],
    needle:   const u8[:],
    out_resp: u8[..16384]&,
) -> bool {
    var fd: i64 = -1;
    var ep = tls::TlsEndpoint { .. };
    guard tls_connect_alpn(port, "\x08http/1.1", ca_der, fd, ep) else { return false; }
    defer {
        tls::tls_endpoint_close(ep);
        net::tcp_close(fd);
    };
    let alpn = tls::tls_endpoint_selected_alpn(ep);
    guard alpn[..] == "http/1.1" else { return false; }
    var tls_rx: u8[..16384] = [];
    guard tls_send_app_all(fd, ep, tls_rx, req_raw) else { return false; }

    out_resp.clear();
    var app_tmp: u8[16384] = [0; 16384];
    for _ in 3000 {
        let _ = tls_pump_step(fd, ep, tls_rx);
        let n, _ = tls::tls_endpoint_read_app(ep, app_tmp[..]);
        if n > 0 {
            let _ = out_resp.try_append(app_tmp[..n]);
            if goose_core::contains(out_resp[..], needle) { return true; }
        }
        core::sleep(core::millis(1));
    }
    return false;
}

fn run_concurrent_h1_and_ws_over_tls(fe_port: u16, ca_der: const u8[:], expected_altsvc: const u8[:]) {
    var h1_resp: u8[..16384] = [];
    assert(tls_h1_roundtrip(
        fe_port,
        ca_der,
        "GET /get-a HTTP/1.1\r\nHost: edge.local\r\nConnection: close\r\n\r\n",
        "alpha",
        h1_resp,
    ));
    assert(goose_core::contains(h1_resp[..], "HTTP/1.1 200 OK"));
    assert(goose_core::contains(h1_resp[..], expected_altsvc));

    var ws_fd: i64 = -1;
    var ws_ep = tls::TlsEndpoint { .. };
    assert(tls_connect_alpn(fe_port, "\x08http/1.1", ca_der, ws_fd, ws_ep));
    defer {
        tls::tls_endpoint_close(ws_ep);
        net::tcp_close(ws_fd);
    };
    assert(tls::tls_endpoint_selected_alpn(ws_ep)[..] == "http/1.1");
    var ws_tls_rx: u8[..16384] = [];
    let ws_req = "GET /ws HTTP/1.1\r\nHost: edge.local\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    assert(tls_send_app_all(ws_fd, ws_ep, ws_tls_rx, ws_req));

    var app_tmp: u8[16384]   = [0; 16384];
    var ws_rx:   u8[..16384] = [];
    for _ in 3000 {
        let _ = tls_pump_step(ws_fd, ws_ep, ws_tls_rx);
        let n, _ = tls::tls_endpoint_read_app(ws_ep, app_tmp[..]);
        if n > 0 {
            let _ = ws_rx.try_append(app_tmp[..n]);
            if goose_core::contains(ws_rx[..], "\r\n\r\n") { break; }
        }
        core::sleep(core::millis(1));
    }
    assert(goose_core::contains(ws_rx[..], "HTTP/1.1 101 Switching Protocols"));
    assert(tls_send_app_all(ws_fd, ws_ep, ws_tls_rx, "ping-ws-echo"));
    ws_rx.clear();
    for _ in 3000 {
        let _ = tls_pump_step(ws_fd, ws_ep, ws_tls_rx);
        let n, _ = tls::tls_endpoint_read_app(ws_ep, app_tmp[..]);
        if n > 0 {
            let _ = ws_rx.try_append(app_tmp[..n]);
            if goose_core::contains(ws_rx[..], "ping-ws-echo") { break; }
        }
        core::sleep(core::millis(1));
    }
    assert(goose_core::contains(ws_rx[..], "ping-ws-echo"));
}

struct H2TestConfigOpts {
    fe_port:        u16         = 0,
    up_port:        u16         = 0,
    up_tls_port:    u16         = 0,
    up_tlseof_port: u16         = 0,
    enable_h2:      bool        = true,
    enable_h3:      bool        = true,
    listener_name:  const u8[:] = "https",
    route_name:     const u8[:] = "root",
}

fn append_tls_test_pools_and_routes(opts: H2TestConfigOpts, j: u8[>..]&) {
    if opts.up_tls_port > 0 {
        j.append(",{\"name\":\"up_tls\",\"max_fails\":5,\"targets\":[");
        j.append("{\"id\":\"t_tls\",\"host\":\"127.0.0.1\",\"port\":");
        goose_core::format_u64_dec(opts.up_tls_port, j);
        j.append(",\"use_tls\":true,\"sni_host\":\"edge.local\"}]}");
    }
    if opts.up_tlseof_port > 0 {
        j.append(",{\"name\":\"up_tlseof\",\"max_fails\":5,\"targets\":[");
        j.append("{\"id\":\"t_eof\",\"host\":\"127.0.0.1\",\"port\":");
        goose_core::format_u64_dec(opts.up_tlseof_port, j);
        j.append(",\"use_tls\":true,\"sni_host\":\"edge.local\"}]}");
    }
    if opts.up_tls_port > 0 && opts.up_tlseof_port > 0 {
        j.append(",{\"name\":\"up_tls_retry\",\"policy\":\"round_robin\",\"max_fails\":5,");
        j.append("\"targets\":[{\"id\":\"tr0\",\"host\":\"127.0.0.1\",\"port\":");
        goose_core::format_u64_dec(opts.up_tlseof_port, j);
        j.append(",\"use_tls\":true,\"sni_host\":\"edge.local\"},");
        j.append("{\"id\":\"tr1\",\"host\":\"127.0.0.1\",\"port\":");
        goose_core::format_u64_dec(opts.up_tls_port, j);
        j.append(",\"use_tls\":true,\"sni_host\":\"edge.local\"}]}");
    }
}

fn append_tls_test_routes(opts: H2TestConfigOpts, j: u8[>..]&) {
    if opts.up_tls_port > 0 {
        j.append("{\"name\":\"tls_ok\",\"host\":\"edge.local\",\"path_prefix\":\"/tls-ok\",");
        j.append("\"pool\":\"up_tls\"},");
        j.append("{\"name\":\"tls_peof\",\"host\":\"edge.local\",\"path_prefix\":\"/tls-post-eof\",");
        j.append("\"pool\":\"up_tls\"},");
        j.append("{\"name\":\"tls_lg\",\"host\":\"edge.local\",\"path_prefix\":\"/tls-large-384k\",");
        j.append("\"pool\":\"up_tls\"},");
    }
    if opts.up_tlseof_port > 0 {
        j.append("{\"name\":\"tls_heof\",\"host\":\"edge.local\",\"path_prefix\":\"/tls-hs-eof\",");
        j.append("\"pool\":\"up_tlseof\"},");
    }
    if opts.up_tls_port > 0 && opts.up_tlseof_port > 0 {
        j.append("{\"name\":\"tls_rty\",\"host\":\"edge.local\",\"path_prefix\":\"/tls-retry\",");
        j.append("\"pool\":\"up_tls_retry\",\"retry_idempotent_on_connect_fail\":1},");
    }
}

fn build_test_config_json(opts: H2TestConfigOpts, out_cfg: config::EdgeConfig&) {
    var j: u8[>..] = [];
    j.append("{\"listeners\":[{\"name\":\"");
    j.append(opts.listener_name);
    j.append("\",\"bind_host\":\"127.0.0.1\",\"bind_port\":");
    goose_core::format_u64_dec(opts.fe_port, j);
    j.append(",\"protocol\":\"https\",\"acme_enabled\":true,\"enable_h2\":");
    j.append(if opts.enable_h2 { "true" } else { "false" });
    j.append(",\"enable_h3\":");
    j.append(if opts.enable_h3 { "true" } else { "false" });
    j.append("}],\"acme\":{\"enabled\":true,\"directory_url\":\"https://acme.test/dir\",");
    j.append("\"contact_email\":\"ops@example.test\",\"storage_dir\":\"build/acme\",");
    j.append("\"domains\":[\"edge.local\"],\"accept_tos\":true},");
    j.append("\"control\":{\"bearer_token\":\"0123456789abcdef\"},");
    j.append("\"pools\":[{\"name\":\"up\",\"max_fails\":5,\"max_conns_per_target\":64,");
    j.append("\"timeouts\":{\"connect_ms\":2000,\"read_ms\":5000,\"write_ms\":5000,\"idle_ms\":10000},");
    j.append("\"targets\":[{\"id\":\"t0\",\"host\":\"127.0.0.1\",\"port\":");
    goose_core::format_u64_dec(opts.up_port, j);
    j.append("}]}");
    append_tls_test_pools_and_routes(opts, j);
    j.append("],\"routes\":[");
    append_tls_test_routes(opts, j);
    j.append("{\"name\":\"");
    j.append(opts.route_name);
    j.append("\",\"host\":\"edge.local\",\"path_prefix\":\"/\",");
    j.append("\"pool\":\"up\",\"allow_websocket\":true,\"disable_response_buffering\":true,");
    j.append("\"max_body_bytes\":262144}],\"runtime\":{\"workers\":1,\"max_conns_per_worker\":128,");
    j.append("\"max_header_bytes\":8192}}");
    assert(config::parse_config_json(j[..], out_cfg));
    assert(config::validate_config(out_cfg));
    assert(out_cfg.listeners[0].enable_h2 == opts.enable_h2);
    assert(out_cfg.listeners[0].enable_h3 == opts.enable_h3);
}

fn push_test_snapshot_with_coord(
    cfg:       const config::EdgeConfig&,
    cert_pem:  const u8[:],
    key_pem:   const u8[:],
    snap_ring: const core::SpscRing&,
    snap_ver:  u64&,
    out_coord: state::CoordinatorState&,
) {
    assert(state::init_coordinator_state(cfg, 1700000000, out_coord));
    assert(state::upsert_sni_cert_storage(
        out_coord, "edge.local", cert_pem, key_pem, 0, state::SniCertKind.DefaultListener,
    ));
    snap_ver += 1;
    out_coord.config_version = snap_ver;
    var snap = state::RuntimeSnapshot { .. };
    defer state::zeroize_runtime_snapshot(snap);
    assert(state::build_runtime_snapshot(out_coord, snap));
    var wire: u8[>..] = [];
    assert(state::encode_runtime_snapshot(snap, wire));
    assert(state::spsc_send_framed_msg(snap_ring, state::SPSC_MSG_SNAPSHOT, wire[..]));
}

fn push_test_snapshot(
    cfg:       const config::EdgeConfig&,
    cert_pem:  const u8[:],
    key_pem:   const u8[:],
    snap_ring: const core::SpscRing&,
    snap_ver:  u64&,
) {
    var coord = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(coord);
    push_test_snapshot_with_coord(cfg, cert_pem, key_pem, snap_ring, snap_ver, coord);
}

fn query_worker_live_target_conns(
    w_cmd_ring: const core::SpscRing&,
    live_ring:  const core::SpscRing&,
) -> i32 {
    assert(state::spsc_send_framed_msg(w_cmd_ring, HTTP_TAG_LIVE_QUERY, "q"));
    var qtag: u32     = 0;
    var qmsg: u8[>..] = [];
    let dl = wait_deadline_ns();
    while core::as_nanos(core::monotonic_now()) < dl {
        if state::spsc_try_recv_framed_msg(live_ring, qtag, qmsg) && qtag == HTTP_TAG_LIVE_QUERY {
            let v, ok = qmsg[..].parse_i64_dec();
            assert(ok);
            return v as i32;
        }
        core::sleep(core::millis(1));
    }
    assert(false);
    return -1;
}

fn wait_worker_live_target_conns(
    w_cmd_ring: const core::SpscRing&,
    live_ring:  const core::SpscRing&,
    expected:   i32,
) -> i32 {
    let dl = wait_deadline_ns();
    while core::as_nanos(core::monotonic_now()) < dl {
        let cnt = query_worker_live_target_conns(w_cmd_ring, live_ring);
        if cnt == expected { return cnt; }
        core::sleep(core::millis(2));
    }
    assert(false);
    return -1;
}

fn send_post_64k_chunks(cli: H2TestClient&, sid: u32, start: i64, end: i64) {
    var off = start;
    var chunk: u8[..16384] = [];
    var frame: u8[>..]     = [];
    let dl = wait_deadline_ns();
    while off < end && core::as_nanos(core::monotonic_now()) < dl {
        assert(h2_client_pump_once(cli));
        let idx = find_or_add_h2_stream(cli, sid);
        let avail = min(cli.streams[idx].send_win, cli.conn_send_win);
        if avail <= 0 {
            core::sleep(core::millis(1));
            continue;
        }
        chunk.clear();
        frame.clear();
        let take = min(min(8192, end - off), avail);
        for i in take { assert(chunk.try_push(pattern_byte_at(off + i))); }
        let is_fin = (off + take) == H2_LARGE_BODY_LEN;
        assert(wire::encode_data_frame(sid, chunk[..], is_fin, frame));
        assert(tls_send_app_all(cli.fd, cli.ep, cli.tls_rx, frame[..]));
        cli.streams[idx].send_win -= take;
        cli.conn_send_win -= take;
        off += take;
        assert(h2_client_pump_once(cli));
    }
    assert(off == end);
}

fn pump_h2_until_stream_end(cli: H2TestClient&, sid: u32) {
    let dl = wait_deadline_ns();
    while core::as_nanos(core::monotonic_now()) < dl {
        assert(h2_client_pump_once(cli));
        let idx = find_or_add_h2_stream(cli, sid);
        if cli.streams[idx].got_end { return; }
        core::sleep(core::millis(1));
    }
    assert(false);
}

fn pump_h2_until_body_substr(cli: H2TestClient&, sid: u32, sub: const u8[:]) {
    let dl = wait_deadline_ns();
    while core::as_nanos(core::monotonic_now()) < dl {
        assert(h2_client_pump_once(cli));
        let idx = find_or_add_h2_stream(cli, sid);
        if goose_core::contains(cli.streams[idx].body_head[..], sub) { return; }
        core::sleep(core::millis(1));
    }
    assert(false);
}

fn run_h2_multiplex_and_h1_phase(
    cli:             H2TestClient&,
    fe_port:         u16,
    cert_der:        const u8[:],
    expected_altsvc: const u8[:],
) {
    var big_val: u8[>..] = [];
    for _ in H2_BIG_HDR_LEN { big_val.push('z'); }

    h2_send_request_headers(cli, 1, "GET", "/get-a", "", "", "", true);
    h2_send_request_headers(cli, 3, "GET", "/sse", "", "", "", true);
    h2_send_request_headers(cli, 5, "POST", "/post-64k", "65536", "", "", false);
    h2_send_request_headers(cli, 7, "GET", "/get-b", "", "x-big-hdr", big_val[..], true);
    send_post_64k_chunks(cli, 5, 0, 32768);

    // Wait for SSE tick-1 while stream 5 is still open and uploading!
    pump_h2_until_body_substr(cli, 3, "data: tick-1");
    pump_h2_until_stream_end(cli, 1);
    pump_h2_until_stream_end(cli, 7);

    // Concurrent "http/1.1" + WebSocket 101 client on the same TLS listener.
    var expected_h1_hdr: u8[..96] = [];
    assert(expected_h1_hdr.try_append("Alt-Svc: "));
    assert(expected_h1_hdr.try_append(expected_altsvc));
    run_concurrent_h1_and_ws_over_tls(fe_port, cert_der, expected_h1_hdr[..]);

    send_post_64k_chunks(cli, 5, 32768, H2_LARGE_BODY_LEN);
    pump_h2_until_stream_end(cli, 5);

    let s1 .= cli.streams[find_or_add_h2_stream(cli, 1)];
    let s5 .= cli.streams[find_or_add_h2_stream(cli, 5)];
    let s7 .= cli.streams[find_or_add_h2_stream(cli, 7)];
    assert(s1.status == rfc::STATUS_OK && s1.body_head[..] == "alpha");
    assert(s1.alt_svc[..] == expected_altsvc);
    assert(s5.status == rfc::STATUS_OK && s5.body_len == H2_LARGE_BODY_LEN);
    assert(!s5.body_bad && s5.alt_svc[..] == expected_altsvc);
    assert(s7.status == rfc::STATUS_OK && s7.body_head[..] == "bravo");
    assert(s7.x_big_len[..] == "9000" && s7.alt_svc[..] == expected_altsvc);
}

fn run_h2_burst72_check(cli: H2TestClient&) {
    h2_send_request_headers(cli, 25, "POST", "/post-burst-72", "72", "", "", false);
    var burst72: u8[>..] = [];
    var one_b:   u8[1]   = [0];
    for i in H2_BURST_FRAMES {
        one_b[0] = pattern_byte_at(i);
        assert(wire::encode_data_frame(25, one_b[..], i == (H2_BURST_FRAMES - 1), burst72));
    }
    assert(tls_send_app_all(cli.fd, cli.ep, cli.tls_rx, burst72[..]));
    pump_h2_until_stream_end(cli, 25);
    let s25 .= cli.streams[find_or_add_h2_stream(cli, 25)];
    assert(s25.status == rfc::STATUS_OK && s25.body_head[..] == "burst72");
}

fn run_h2_chunked_eof_and_spill_cases(cli: H2TestClient&, expected_altsvc: const u8[:]) {
    let p_miss, ok_pm = wire::make_h2_request_pseudo("GET", "https", "missing.local", "/get-a");
    assert(ok_pm);
    var miss_h:    http::HeaderMap = http::HeaderMap { .. };
    var miss_wire: u8[>..]         = [];
    assert(wire::encode_h2_headers_frame_from_map(cli.hpack_enc, 9, p_miss, miss_h, true, miss_wire));
    assert(tls_send_app_all(cli.fd, cli.ep, cli.tls_rx, miss_wire[..]));
    pump_h2_until_stream_end(cli, 9);
    let s9 .= cli.streams[find_or_add_h2_stream(cli, 9)];
    // Strict SNI vs :authority mismatch (TLS SNI is edge.local) -> 421 Misdirected Request
    assert(s9.status == 421 && s9.alt_svc[..] == expected_altsvc);

    // Chunked H2 POST (no Content-Length) verifying 0\r\n\r\n delivery & 64 KiB echo
    h2_send_request_headers(cli, 11, "POST", "/post-64k", "", "", "", false);
    send_post_64k_chunks(cli, 11, 0, H2_LARGE_BODY_LEN);
    pump_h2_until_stream_end(cli, 11);
    let s11 .= cli.streams[find_or_add_h2_stream(cli, 11)];
    assert(s11.status == rfc::STATUS_OK && s11.body_len == H2_LARGE_BODY_LEN);
    assert(!s11.body_bad && s11.alt_svc[..] == expected_altsvc);

    // Premature upstream EOF before response head -> 502 Bad Gateway
    h2_send_request_headers(cli, 13, "GET", "/eof-early", "", "", "", true);
    pump_h2_until_stream_end(cli, 13);
    let s13 .= cli.streams[find_or_add_h2_stream(cli, 13)];
    assert(s13.status == rfc::STATUS_BAD_GATEWAY && s13.alt_svc[..] == expected_altsvc);

    // Truncated Content-Length body -> sends partial bytes then RST_STREAM(CANCEL)
    h2_send_request_headers(cli, 15, "GET", "/trunc-cl", "", "", "", true);
    pump_h2_until_stream_end(cli, 15);
    let s15 .= cli.streams[find_or_add_h2_stream(cli, 15)];
    assert(s15.status == rfc::STATUS_OK && s15.body_head[..] == "partial-50");
    assert(s15.got_rst && s15.rst_err == rfc::H2_ERR_CANCEL);

    // >8 KiB upstream response headers with Connection-nominated scrub + Location trim/rewrite
    h2_send_request_headers(cli, 17, "GET", "/big-resp-hdrs", "", "", "", true);
    pump_h2_until_stream_end(cli, 17);
    let s17 .= cli.streams[find_or_add_h2_stream(cli, 17)];
    assert(s17.status == rfc::STATUS_OK && s17.body_head[..] == "bighead");
    assert(s17.big_resp_len == H2_BIG_RESP_HDR_LEN);
    assert(!s17.has_secret_hop && !s17.has_conn_hdr);
    assert(s17.location[..] == "https://edge.local/big-redirect");
    assert(s17.alt_svc[..] == expected_altsvc);

    // Truncated chunked upstream body -> RST_STREAM(CANCEL)
    h2_send_request_headers(cli, 19, "GET", "/trunc-chunked", "", "", "", true);
    pump_h2_until_stream_end(cli, 19);
    let s19 .= cli.streams[find_or_add_h2_stream(cli, 19)];
    assert(s19.status == rfc::STATUS_OK && s19.body_head[..] == "hello");
    assert(s19.got_rst && s19.rst_err == rfc::H2_ERR_CANCEL);

    // 1xx responses carrying Transfer-Encoding or Content-Length rejected with 502
    h2_send_request_headers(cli, 21, "GET", "/bad-1xx-te", "", "", "", true);
    pump_h2_until_stream_end(cli, 21);
    let s21 .= cli.streams[find_or_add_h2_stream(cli, 21)];
    assert(s21.status == rfc::STATUS_BAD_GATEWAY && s21.got_end);

    h2_send_request_headers(cli, 23, "GET", "/bad-1xx-cl", "", "", "", true);
    pump_h2_until_stream_end(cli, 23);
    let s23 .= cli.streams[find_or_add_h2_stream(cli, 23)];
    assert(s23.status == rfc::STATUS_BAD_GATEWAY && s23.got_end);

    // >64 H2 DATA frames queued in a single TLS write burst -> exercises h2_needs_step
    run_h2_burst72_check(cli);
}

fn run_h2_upstream_tls_cases(cli: H2TestClient&, expected_altsvc: const u8[:]) {
    // Healthy upstream TLS 1.3 (use_tls = true)
    h2_send_request_headers(cli, 27, "GET", "/tls-ok", "", "", "", true);
    pump_h2_until_stream_end(cli, 27);
    let s27 .= cli.streams[find_or_add_h2_stream(cli, 27)];
    assert(s27.status == rfc::STATUS_OK && s27.body_head[..] == "tls-ok");
    assert(s27.alt_svc[..] == expected_altsvc);

    // Premature TCP/TLS EOF during UpstreamTlsHandshake -> 502 Bad Gateway
    h2_send_request_headers(cli, 29, "GET", "/tls-hs-eof", "", "", "", true);
    pump_h2_until_stream_end(cli, 29);
    let s29 .= cli.streams[find_or_add_h2_stream(cli, 29)];
    assert(s29.status == rfc::STATUS_BAD_GATEWAY && s29.got_end);

    // Premature TLS close_notify after handshake before response head -> 502 Bad Gateway
    h2_send_request_headers(cli, 31, "GET", "/tls-post-eof", "", "", "", true);
    pump_h2_until_stream_end(cli, 31);
    let s31 .= cli.streams[find_or_add_h2_stream(cli, 31)];
    assert(s31.status == rfc::STATUS_BAD_GATEWAY && s31.got_end);

    // 2-target TLS upstream: Target 0 fails TLS handshake EOF -> GET retries cleanly on Target 1
    h2_send_request_headers(cli, 33, "GET", "/tls-retry", "", "", "", true);
    pump_h2_until_stream_end(cli, 33);
    let s33 .= cli.streams[find_or_add_h2_stream(cli, 33)];
    assert(s33.status == rfc::STATUS_OK && s33.body_head[..] == "tls-ok");
    assert(s33.alt_svc[..] == expected_altsvc);
}

fn run_h2_removed_listener_503_check(
    opts_base: H2TestConfigOpts,
    cert_pem:  const u8[:],
    key_pem:   const u8[:],
    snap_ring: const core::SpscRing&,
    snap_ver:  u64&,
    cli:       H2TestClient&,
) {
    var opts_rm = opts_base;
    opts_rm.listener_name = "https-removed";
    var cfg_rm = config::EdgeConfig { .. };
    build_test_config_json(opts_rm, cfg_rm);
    push_test_snapshot(cfg_rm, cert_pem, key_pem, snap_ring, snap_ver);
    core::sleep(core::millis(20));

    h2_send_request_headers(cli, 35, "GET", "/get-a", "", "", "", true);
    pump_h2_until_stream_end(cli, 35);
    let s35 .= cli.streams[find_or_add_h2_stream(cli, 35)];
    assert(s35.status == rfc::STATUS_SERVICE_UNAVAILABLE && s35.got_end);

    var cfg_restore = config::EdgeConfig { .. };
    build_test_config_json(opts_base, cfg_restore);
    push_test_snapshot(cfg_restore, cert_pem, key_pem, snap_ring, snap_ver);
    core::sleep(core::millis(20));
}

fn run_h2_backpressure_path(
    fe_port:         u16,
    cert_der:        const u8[:],
    expected_altsvc: const u8[:],
    path:            const u8[:],
) {
    var bp = H2TestClient { check_pattern_all: true, .. };
    h2_init_client_with_win(fe_port, cert_der, H2_SMALL_WIN_SZ as u32, 9999999, bp);
    defer {
        tls::tls_endpoint_close(bp.ep);
        net::tcp_close(bp.fd);
    };

    // Stream 1: stall at 4096 peer send window while upstream serves 384 KiB, then resume via WINDOW_UPDATE
    h2_send_request_headers(bp, 1, "GET", path, "", "", "", true);
    let dl1 = wait_deadline_ns();
    while core::as_nanos(core::monotonic_now()) < dl1 {
        assert(h2_client_pump_once(bp));
        let idx = find_or_add_h2_stream(bp, 1);
        if bp.streams[idx].body_len >= H2_SMALL_WIN_SZ { break; }
        core::sleep(core::millis(1));
    }
    assert(bp.streams[find_or_add_h2_stream(bp, 1)].body_len == H2_SMALL_WIN_SZ);
    core::sleep(core::millis(30));
    bp.win_replenish = 2048;
    send_h2_window_updates_if_needed(bp, 1);
    pump_h2_until_stream_end(bp, 1);
    let s1 .= bp.streams[find_or_add_h2_stream(bp, 1)];
    assert(s1.status == rfc::STATUS_OK && s1.body_len == H2_LARGE_DL_LEN && !s1.body_bad);
    assert(s1.alt_svc[..] == expected_altsvc);

    // Stream 3: open large send window (524288) while client stops reading for 40ms (> 256 KiB TX slab limit)
    h2_send_request_headers(bp, 3, "GET", path, "", "", "", true);
    var wu: u8[..64] = [];
    assert(wire::encode_window_update_frame(0, 524288, wu));
    assert(wire::encode_window_update_frame(3, 524288, wu));
    assert(tls_send_app_all(bp.fd, bp.ep, bp.tls_rx, wu[..]));
    core::sleep(core::millis(40));
    bp.win_replenish = H2_WIN_REPLENISH;
    pump_h2_until_stream_end(bp, 3);
    let s3 .= bp.streams[find_or_add_h2_stream(bp, 3)];
    assert(s3.status == rfc::STATUS_OK && s3.body_len == H2_LARGE_DL_LEN && !s3.body_bad);
}

fn run_h2_backpressure_and_resume_check(
    fe_port:         u16,
    cert_der:        const u8[:],
    expected_altsvc: const u8[:],
) {
    run_h2_backpressure_path(fe_port, cert_der, expected_altsvc, "/large-384k");
    run_h2_backpressure_path(fe_port, cert_der, expected_altsvc, "/tls-large-384k");
}

fn run_h2_reload_and_delete_target_conflict(
    fe_port:         u16,
    up_port:         u16,
    cert_pem:        const u8[:],
    key_pem:         const u8[:],
    snap_ring:       const core::SpscRing&,
    snap_ver:        u64&,
    w_stop_ring:     const core::SpscRing&,
    live_ring:       const core::SpscRing&,
    sse_free_ring:   const core::SpscRing&,
    cli:             H2TestClient&,
    expected_altsvc: const u8[:],
) {
    // Only SSE stream 3 remains active: reload renamed route, keep target active -> 409 Conflict
    let live_before = wait_worker_live_target_conns(w_stop_ring, live_ring, 1);
    assert(live_before == 1);

    var cfg_ren = config::EdgeConfig { .. };
    build_test_config_json(
        H2TestConfigOpts { fe_port: fe_port, up_port: up_port, route_name: "root-renamed", .. },
        cfg_ren,
    );
    var coord_live = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(coord_live);
    push_test_snapshot_with_coord(cfg_ren, cert_pem, key_pem, snap_ring, snap_ver, coord_live);
    core::sleep(core::millis(20));
    assert(query_worker_live_target_conns(w_stop_ring, live_ring) == 1);

    var del_cmd = state::ControlCmd { req_id: 700, op: state::ControlOp.DeleteTarget, .. };
    assert(del_cmd.pool_name.try_set("up") && del_cmd.target_id.try_set("t0"));
    var del_reply = state::ControlReply { .. };
    assert(!state::apply_control_cmd(coord_live, del_cmd, 1, 1700000010, del_reply));
    assert(del_reply.status_code == rfc::STATUS_CONFLICT);

    // Release SSE stream 3 -> completes cleanly after reload -> live count drops to 0 -> 200 OK
    assert(state::spsc_send_framed_msg(sse_free_ring, HTTP_TAG_SSE_FREE, "go"));
    pump_h2_until_stream_end(cli, 3);
    let s3 .= cli.streams[find_or_add_h2_stream(cli, 3)];
    assert(s3.status == rfc::STATUS_OK && goose_core::contains(s3.body_head[..], "tick-2"));
    assert(s3.alt_svc[..] == expected_altsvc);

    assert(wait_worker_live_target_conns(w_stop_ring, live_ring, 0) == 0);
    assert(state::apply_control_cmd(coord_live, del_cmd, 0, 1700000011, del_reply));
    assert(del_reply.status_code == rfc::STATUS_OK);
}

fn run_rapid_reset_burst(atk: H2TestClient&) {
    var sid_atk: u32 = 1;
    var hm = http::HeaderMap { .. };
    var burst: u8[>..] = [];
    for _ in H2_RAPID_RST_COUNT {
        let pa, ok_pa = wire::make_h2_request_pseudo("GET", "https", "edge.local", "/get-a");
        assert(ok_pa);
        assert(wire::encode_h2_headers_frame_from_map(atk.hpack_enc, sid_atk, pa, hm, false, burst));
        assert(wire::encode_rst_stream_frame(sid_atk, rfc::H2_ERR_CANCEL, burst));
        sid_atk += 2;
        if burst.len >= 8192 {
            if !tls_send_app_all(atk.fd, atk.ep, atk.tls_rx, burst[..]) { break; }
            burst.clear();
            if !h2_client_pump_once(atk) || atk.got_goaway { break; }
        }
    }
    if burst.len > 0 && !atk.got_goaway {
        let _ = tls_send_app_all(atk.fd, atk.ep, atk.tls_rx, burst[..]);
    }
}

fn run_rapid_reset_check(fe_port: u16, cert_der: const u8[:]) {
    var atk = H2TestClient { .. };
    h2_init_client(fe_port, cert_der, atk);
    defer {
        tls::tls_endpoint_close(atk.ep);
        net::tcp_close(atk.fd);
    };
    run_rapid_reset_burst(atk);
    let dl_atk = wait_deadline_ns();
    while core::as_nanos(core::monotonic_now()) < dl_atk {
        let _ = h2_client_pump_once(atk);
        if atk.got_goaway { break; }
        core::sleep(core::millis(1));
    }
    assert(atk.got_goaway && atk.goaway_err == rfc::H2_ERR_ENHANCE_YOUR_CALM);

    var post_atk_h1: u8[..16384] = [];
    assert(tls_h1_roundtrip(
        fe_port,
        cert_der,
        "GET /get-a HTTP/1.1\r\nHost: edge.local\r\nConnection: close\r\n\r\n",
        "alpha",
        post_atk_h1,
    ));
}

fn run_h2_downgrade_check(
    fe_port:   u16,
    up_port:   u16,
    cert_pem:  const u8[:],
    key_pem:   const u8[:],
    cert_der:  const u8[:],
    snap_ring: const core::SpscRing&,
    snap_ver:  u64&,
) {
    var cfg_off = config::EdgeConfig { .. };
    build_test_config_json(
        H2TestConfigOpts { fe_port: fe_port, up_port: up_port, enable_h2: false, enable_h3: false, .. },
        cfg_off,
    );
    push_test_snapshot(cfg_off, cert_pem, key_pem, snap_ring, snap_ver);
    core::sleep(core::millis(20));

    var dow_fd: i64 = -1;
    var dow_ep = tls::TlsEndpoint { .. };
    assert(tls_connect_alpn(fe_port, "\x02h2\x08http/1.1", cert_der, dow_fd, dow_ep));
    defer {
        tls::tls_endpoint_close(dow_ep);
        net::tcp_close(dow_fd);
    };
    assert(tls::tls_endpoint_selected_alpn(dow_ep)[..] == "http/1.1");
    var dow_rx: u8[..16384] = [];
    assert(tls_send_app_all(
        dow_fd, dow_ep, dow_rx, "GET /get-a HTTP/1.1\r\nHost: edge.local\r\nConnection: close\r\n\r\n",
    ));
    var dow_resp: u8[..16384] = [];
    var atmp:     u8[16384]   = [0; 16384];
    let dl_dow = wait_deadline_ns();
    while core::as_nanos(core::monotonic_now()) < dl_dow {
        let _ = tls_pump_step(dow_fd, dow_ep, dow_rx);
        let rn, _ = tls::tls_endpoint_read_app(dow_ep, atmp[..]);
        if rn > 0 {
            let _ = dow_resp.try_append(atmp[..rn]);
            if goose_core::contains(dow_resp[..], "alpha") { break; }
        }
        core::sleep(core::millis(1));
    }
    assert(goose_core::contains(dow_resp[..], "HTTP/1.1 200 OK"));
    assert(!dow_resp[..].contains_fold("alt-svc:"));
}

fn verify_h2_worker_access_logs(
    w_stop_ring: core::SpscRing&,
    live_ring:   core::SpscRing&,
) {
    core::sleep(core::millis(20));
    assert(state::spsc_send_framed_msg(w_stop_ring, HTTP_TAG_ALOG_CHK, "alog"));
    var got_alog_ok = false;
    var atag: u32     = 0;
    var amsg: u8[>..] = [];
    for _ in 200 {
        if state::spsc_try_recv_framed_msg(live_ring, atag, amsg) && atag == HTTP_TAG_ALOG_CHK {
            assert(amsg[..] == "1");
            got_alog_ok = true;
            break;
        }
        core::sleep(core::millis(2));
    }
    assert(got_alog_ok);
}

fn test_multiplex_alt_svc_and_rapid_reset() {
    let up_fd, up_port = bind_loopback_listener();
    let up_tls_fd, up_tls_port = bind_loopback_listener();
    let up_tlseof_fd, up_tlseof_port = bind_loopback_listener();
    let fe_fd, fe_port = bind_loopback_listener();
    defer {
        net::tcp_close(fe_fd);
        net::tcp_close(up_tlseof_fd);
        net::tcp_close(up_tls_fd);
        net::tcp_close(up_fd);
    };

    let seed: u8[32] = [0x33; 32];
    var cert_pem: u8[>..] = [];
    var key_pem:  u8[>..] = [];
    build_ed25519_pem_pair(seed, "edge.local", cert_pem, key_pem);
    var cert_der: u8[..2048] = [];
    assert(tls::build_test_ed25519_cert_der(seed, "edge.local", "edge.local", "127.0.0.1", cert_der));

    var sse_open_ring, ok1 = core::spsc_init(8);
    var sse_free_ring, ok2 = core::spsc_init(8);
    var up_stop_ring, ok3 = core::spsc_init(8);
    var tls_stop_ring, ok3b = core::spsc_init(8);
    var snap_ring, ok4 = core::spsc_init(4096);
    var w_stop_ring, ok5 = core::spsc_init(8);
    var live_ring, ok6 = core::spsc_init(64);
    assert(ok1 && ok2 && ok3 && ok3b && ok4 && ok5 && ok6);
    defer core::spsc_close(sse_open_ring);
    defer core::spsc_close(sse_free_ring);
    defer core::spsc_close(up_stop_ring);
    defer core::spsc_close(tls_stop_ring);
    defer {
        state::spsc_discard_framed_rx(snap_ring);
        core::spsc_close(snap_ring);
    };
    defer core::spsc_close(w_stop_ring);
    defer core::spsc_close(live_ring);

    let up_tid = thread_spawn(run_mock_upstream_loop, MockServerArgs {
        listen_fd:   up_fd,
        tls_eof_fd:  up_tlseof_fd,
        sse_open_tx: sse_open_ring,
        sse_free_rx: sse_free_ring,
        stop_rx:     up_stop_ring,
    });
    var tls_args = MockTlsUpArgs { listen_fd: up_tls_fd, stop_rx: tls_stop_ring, .. };
    assert(tls_args.cert_pem.try_set(cert_pem[..]) && tls_args.key_pem.try_set(key_pem[..]));
    let up_tls_tid = thread_spawn(mock_tls_upstream_loop, tls_args);
    let w_tid = thread_spawn(run_single_worker_loop, WorkerRunnerArgs {
        listen_fd: fe_fd,
        up_ca_der: cert_der,
        snap_rx:   snap_ring,
        stop_rx:   w_stop_ring,
        live_tx:   live_ring,
    });

    let base_opts = H2TestConfigOpts {
        fe_port:        fe_port,
        up_port:        up_port,
        up_tls_port:    up_tls_port,
        up_tlseof_port: up_tlseof_port,
        ..
    };
    var snap_ver: u64 = 1;
    var cfg = config::EdgeConfig { .. };
    build_test_config_json(base_opts, cfg);
    push_test_snapshot(cfg, cert_pem[..], key_pem[..], snap_ring, snap_ver);

    var expected_altsvc: u8[..64] = [];
    assert(expected_altsvc.try_append("h3=\":"));
    fe_port.format_u64_dec(expected_altsvc);
    assert(expected_altsvc.try_append("\"; ma=86400"));

    var cli = H2TestClient { .. };
    h2_init_client(fe_port, cert_der[..], cli);
    run_h2_multiplex_and_h1_phase(cli, fe_port, cert_der[..], expected_altsvc[..]);
    run_h2_chunked_eof_and_spill_cases(cli, expected_altsvc[..]);
    run_h2_upstream_tls_cases(cli, expected_altsvc[..]);
    run_h2_reload_and_delete_target_conflict(
        fe_port, up_port, cert_pem[..], key_pem[..],
        snap_ring, snap_ver, w_stop_ring, live_ring, sse_free_ring, cli, expected_altsvc[..],
    );
    run_h2_removed_listener_503_check(base_opts, cert_pem[..], key_pem[..], snap_ring, snap_ver, cli);
    h2_send_request_headers(cli, 37, "GET", "/hook/endpoint?token=secret", "", "", "", true);
    pump_h2_until_stream_end(cli, 37);
    let s37 .= cli.streams[find_or_add_h2_stream(cli, 37)];
    assert(s37.status == rfc::STATUS_NOT_FOUND && s37.got_end);
    tls::tls_endpoint_close(cli.ep);
    net::tcp_close(cli.fd);

    run_h2_backpressure_and_resume_check(fe_port, cert_der[..], expected_altsvc[..]);
    run_rapid_reset_check(fe_port, cert_der[..]);
    run_h2_downgrade_check(
        fe_port, up_port, cert_pem[..], key_pem[..], cert_der[..], snap_ring, snap_ver,
    );
    verify_h2_worker_access_logs(w_stop_ring, live_ring);

    assert(state::spsc_send_framed_msg(w_stop_ring, HTTP_TAG_STOP, "stop"));
    assert(state::spsc_send_framed_msg(up_stop_ring, HTTP_TAG_STOP, "stop"));
    assert(state::spsc_send_framed_msg(tls_stop_ring, HTTP_TAG_STOP, "stop"));
    assert(thread_wait(w_tid));
    assert(thread_wait(up_tid));
    assert(thread_wait(up_tls_tid));

    var ltag: u32     = 0;
    var lmsg: u8[>..] = [];
    assert(state::spsc_try_recv_framed_msg(live_ring, ltag, lmsg));
    assert(ltag == HTTP_TAG_LIVE_FINAL && lmsg[..] == "0");
}

fn main() {
    test_multiplex_alt_svc_and_rapid_reset();
    print("DATAPLANE_H2_MULTIPLEX_OK\n");
}
