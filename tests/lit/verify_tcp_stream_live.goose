// SPDX-License-Identifier: Apache-2.0
// RUN: goose build --offline -O0 --cc gcc %s -o %t.exe
// RUN: %t.exe | %FileCheck %s
// CHECK: TCP_CONFIG_SNAPSHOT_OK
// CHECK: TCP_PROXY_V2_OK
// CHECK: TCP_LIVE_E2E_OK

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

const TCP_CTRL_TOKEN: const u8[:] = "tcp-stream-control-token-0123456789";

fn bind_ephemeral_loopback() -> i64, u16, bool {
    let fd = net::tcp_listen("127.0.0.1", 0, 64);
    guard fd > 0 else { return -1, 0, false; }
    let port = net::tcp_getsockname_port(fd);
    guard port > 0 && net::tcp_set_nonblocking(fd, true) else {
        net::tcp_close(fd);
        return -1, 0, false;
    }
    return fd, port, true;
}

fn reserve_free_port() -> u16, bool {
    let fd, port, ok = bind_ephemeral_loopback();
    guard ok else { return 0, false; }
    net::tcp_close(fd);
    return port, true;
}

fn send_all_nb(fd: i64, data: const u8[:]) -> bool {
    var off: i64 = 0;
    while off < data.len {
        let n = net::tcp_send(fd, data[off..]);
        if n > 0 {
            off = goose_core::add_sat_i64(off, n);
        } else if n == -2 {
            core::sleep(core::millis(1));
        } else {
            return false;
        }
    }
    return true;
}

fn recv_some_nb(fd: i64, dst: u8[:]) -> i64 {
    for _ in 4000 {
        let n = net::tcp_recv_nonblocking_slice(fd, dst);
        if n >= 0 { return n; }
        if n == -2 {
            core::sleep(core::millis(1));
        } else {
            return -1;
        }
    }
    return -1;
}

fn recv_until_byte(fd: i64, buf: u8[..4096]&, delim: u8) -> bool {
    var scratch: u8[1024] = [0; 1024];
    while !buf[..].contains_byte(delim) {
        let n = recv_some_nb(fd, scratch[..]);
        guard n > 0 && buf.try_append(scratch[..n]) else { return false; }
    }
    return true;
}

fn send_ctrl_req(
    ctrl_port: u16,
    method:    const u8[:],
    path:      const u8[:],
    body:      const u8[:],
    out_rx:    u8[..65536]&,
) -> bool {
    out_rx.clear();
    let fd = net::tcp_connect_ip("127.0.0.1", ctrl_port, 3000, net::IpFamily.Ipv4Only);
    guard fd > 0 else { return false; }
    defer net::tcp_close(fd);
    let _ = net::tcp_set_nonblocking(fd, true);

    var req: u8[>..] = [];
    req.append(method);
    req.push(' ');
    req.append(path);
    req.append(" HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer ");
    req.append(TCP_CTRL_TOKEN);
    req.append("\r\n");
    if body.len > 0 {
        req.append("Content-Type: application/json\r\nContent-Length: ");
        (body.len as u64).format_u64_dec(req);
        req.append("\r\n");
    }
    req.append("Connection: close\r\n\r\n");
    if body.len > 0 { req.append(body); }
    guard send_all_nb(fd, req[..]) else { return false; }

    var scratch: u8[4096] = [0; 4096];
    for _ in 64 {
        let n = recv_some_nb(fd, scratch[..]);
        if n <= 0 { break; }
        guard out_rx.try_append(scratch[..n]) else { break; }
    }
    return out_rx.len > 0;
}

fn test_tcp_config_and_snapshot() {
    var cfg = config::EdgeConfig { .. };
    defer config::reset_edge_config(cfg);

    let valid_tcp = "{\"listeners\":[{\"name\":\"socks-edge\",\"bind_host\":\"127.0.0.1\",\"bind_port\":1080,\"protocol\":\"tcp\",\"tcp_pool\":\"chimera\",\"proxy_protocol_v2\":true}],\"control\":{\"bearer_token\":\"0123456789abcdef\"},\"pools\":[{\"name\":\"chimera\",\"policy\":\"p2c\",\"health_check\":{\"enabled\":true,\"mode\":\"tcp\",\"path\":\"\",\"interval_ms\":1000,\"timeout_ms\":200,\"healthy_threshold\":1,\"unhealthy_threshold\":2},\"targets\":[{\"id\":\"c0\",\"host\":\"127.0.0.1\",\"port\":11001,\"weight\":10}]}]}";
    assert(config::parse_config_json(valid_tcp, cfg));
    assert(config::validate_config(cfg));
    assert(cfg.listeners[0].protocol == config::ListenerProtocol.Tcp);
    assert(cfg.listeners[0].tcp_pool[..] == "chimera");
    assert(cfg.listeners[0].proxy_protocol_v2);
    assert(cfg.pools[0].health_check.mode == config::HealthCheckMode.Tcp);

    var st = state::CoordinatorState { .. };
    var snap = state::RuntimeSnapshot { .. };
    var dec_snap = state::RuntimeSnapshot { .. };
    defer {
        state::zeroize_coordinator_state(st);
        state::zeroize_runtime_snapshot(snap);
        state::zeroize_runtime_snapshot(dec_snap);
    };
    assert(state::init_coordinator_state(cfg, 1700000000, st));
    assert(state::build_runtime_snapshot(st, snap));
    var wire: u8[>..] = [];
    assert(state::encode_runtime_snapshot(snap, wire));
    assert(state::decode_runtime_snapshot(wire[..], dec_snap));
    assert(dec_snap.listeners.len == 1);
    assert(dec_snap.listeners[0].protocol == config::ListenerProtocol.Tcp);
    assert(dec_snap.listeners[0].tcp_pool[..] == "chimera");
    assert(dec_snap.listeners[0].proxy_protocol_v2);
    assert(dec_snap.pools[0].health_check.mode == config::HealthCheckMode.Tcp);

    // Reject missing tcp_pool, TLS on TCP listener, missing pool ref, invalid health mode, and proxy_v2 on HTTP.
    assert(!config::parse_config_json("{\"pools\":[{\"name\":\"p\",\"health_check\":{\"mode\":\"icmp\"}}]}", cfg));
    assert(config::parse_config_json("{\"listeners\":[{\"name\":\"t\",\"bind_port\":1080,\"protocol\":\"tcp\"}],\"control\":{\"bearer_token\":\"0123456789abcdef\"},\"pools\":[{\"name\":\"chimera\",\"targets\":[{\"id\":\"c0\",\"host\":\"127.0.0.1\",\"port\":11001}]}]}", cfg));
    assert(!config::validate_config(cfg));
    assert(config::parse_config_json("{\"listeners\":[{\"name\":\"t\",\"bind_port\":1080,\"protocol\":\"tcp\",\"tcp_pool\":\"missing\"}],\"control\":{\"bearer_token\":\"0123456789abcdef\"},\"pools\":[{\"name\":\"chimera\",\"targets\":[{\"id\":\"c0\",\"host\":\"127.0.0.1\",\"port\":11001}]}]}", cfg));
    assert(!config::validate_config(cfg));
    // TCP listener with sni_passthrough still requires tcp_pool (otherwise every connection closes).
    assert(config::parse_config_json("{\"listeners\":[{\"name\":\"t\",\"bind_port\":1080,\"protocol\":\"tcp\"}],\"control\":{\"bearer_token\":\"0123456789abcdef\"},\"pools\":[{\"name\":\"chimera\",\"targets\":[{\"id\":\"c0\",\"host\":\"127.0.0.1\",\"port\":11001}]}],\"sni_passthrough\":[{\"listener_name\":\"t\",\"domain\":\"pt.example.com\",\"pool\":\"chimera\"}]}", cfg));
    assert(!config::validate_config(cfg));
    assert(config::parse_config_json("{\"listeners\":[{\"name\":\"t\",\"bind_port\":1080,\"protocol\":\"tcp\",\"tcp_pool\":\"chimera\",\"tls\":{\"cert_file\":\"a.crt\",\"key_file\":\"a.key\"}}],\"control\":{\"bearer_token\":\"0123456789abcdef\"},\"pools\":[{\"name\":\"chimera\",\"targets\":[{\"id\":\"c0\",\"host\":\"127.0.0.1\",\"port\":11001}]}]}", cfg));
    assert(!config::validate_config(cfg));
    assert(config::parse_config_json("{\"listeners\":[{\"name\":\"h\",\"bind_port\":8080,\"protocol\":\"http\",\"proxy_protocol_v2\":true}],\"control\":{\"bearer_token\":\"0123456789abcdef\"},\"pools\":[{\"name\":\"chimera\",\"targets\":[{\"id\":\"c0\",\"host\":\"127.0.0.1\",\"port\":11001}]}],\"routes\":[{\"name\":\"r\",\"host\":\"*\",\"path_prefix\":\"/\",\"pool\":\"chimera\"}]}", cfg));
    assert(!config::validate_config(cfg));

    // Dynamic target pools permit initial empty targets when dynamic_targets=true, and reject otherwise.
    assert(config::parse_config_json("{\"listeners\":[{\"name\":\"t\",\"bind_port\":1080,\"protocol\":\"tcp\",\"tcp_pool\":\"chimera\",\"proxy_protocol_v2\":true}],\"control\":{\"bearer_token\":\"0123456789abcdef\"},\"pools\":[{\"name\":\"chimera\",\"dynamic_targets\":true,\"health_check\":{\"enabled\":true,\"mode\":\"tcp\"},\"targets\":[]}]}", cfg));
    assert(config::validate_config(cfg));
    assert(config::parse_config_json("{\"listeners\":[{\"name\":\"t\",\"bind_port\":1080,\"protocol\":\"tcp\",\"tcp_pool\":\"chimera\"}],\"control\":{\"bearer_token\":\"0123456789abcdef\"},\"pools\":[{\"name\":\"chimera\",\"targets\":[]}]}", cfg));
    assert(!config::validate_config(cfg));

    print("TCP_CONFIG_SNAPSHOT_OK\n");
}

fn test_encode_proxy_v2() {
    var out4: u8[..16384] = [];
    assert(dataplane::encode_proxy_protocol_v2("203.0.113.10", 1080, out4));
    assert(out4.len == 28);
    assert(out4[12] == 0x21 && out4[13] == 0x11 && out4[14] == 0x00 && out4[15] == 12);
    assert(out4[16] == 203 && out4[17] == 0 && out4[18] == 113 && out4[19] == 10);
    assert(out4[20] == 127 && out4[21] == 0 && out4[22] == 0 && out4[23] == 1);
    assert(out4[26] == 0x04 && out4[27] == 0x38);

    var out6: u8[..16384] = [];
    assert(dataplane::encode_proxy_protocol_v2("2001:db8::1", 8443, out6));
    assert(out6.len == 52);
    assert(out6[12] == 0x21 && out6[13] == 0x21 && out6[14] == 0x00 && out6[15] == 36);

    var out_loc: u8[..16384] = [];
    assert(dataplane::encode_proxy_protocol_v2("", 0, out_loc));
    assert(out_loc.len == 16);
    assert(out_loc[12] == 0x20 && out_loc[13] == 0x00 && out_loc[14] == 0x00 && out_loc[15] == 0x00);

    print("TCP_PROXY_V2_OK\n");
}

struct TcpEchoArgs {
    listen_fds: i64[3]         = [-1; 3],
    stop_ring:  core::SpscRing = core::SpscRing { .. },
    close_n3:   core::SpscRing = core::SpscRing { .. },
}

struct EchoConn {
    fd:         i64        = -1,
    tag_idx:    i32        = 0,
    rx:         u8[..4096] = [],
    pp2_parsed: bool       = false,
    client_eof: bool       = false,
}

fn echo_tag_name(idx: i32) -> const u8[:] {
    if idx == 0 { return "n1:"; }
    if idx == 1 { return "n2:"; }
    return "n3:";
}

fn close_echo_conn(c: EchoConn&) {
    if c.fd > 0 { net::tcp_close(c.fd); c.fd = -1; }
    c.rx.clear();
    c.pp2_parsed = false;
    c.client_eof = false;
}

fn verify_and_consume_pp2_header(buf: u8[..4096]&) -> i32 {
    if buf.len < 28 { return 0; }
    let sig: const u8[12] = [0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A];
    for i in 12 {
        if buf[i] != sig[i] { return -1; }
    }
    if buf[12] != 0x21 || buf[13] != 0x11 || buf[14] != 0 || buf[15] != 12 { return -1; }
    if buf[16] != 127 || buf[17] != 0 || buf[18] != 0 || buf[19] != 1 { return -1; }
    buf.compact_wire_buffer(28);
    return 1;
}

fn step_echo_conn(c: EchoConn&) {
    guard c.fd > 0 else { return; }
    var scratch: u8[1024] = [0; 1024];
    for _ in 4 {
        let n = net::tcp_recv_nonblocking_slice(c.fd, scratch[..]);
        if n > 0 {
            if !c.rx.try_append(scratch[..n]) { close_echo_conn(c); return; }
        } else if n == 0 {
            c.client_eof = true;
            break;
        } else {
            if n != -2 { close_echo_conn(c); return; }
            break;
        }
    }
    if !c.pp2_parsed {
        let pr = verify_and_consume_pp2_header(c.rx);
        if pr < 0 { close_echo_conn(c); return; }
        if pr == 0 {
            if c.client_eof { close_echo_conn(c); }
            return;
        }
        c.pp2_parsed = true;
    }
    if c.rx.len > 0 {
        var out: u8[..4096] = [];
        let _ = out.try_append(echo_tag_name(c.tag_idx));
        if out.try_append(c.rx[..]) {
            let _ = send_all_nb(c.fd, out[..]);
        }
        c.rx.clear();
    }
    if c.client_eof {
        close_echo_conn(c);
    }
}

thread_fn tcp_echo_server_thread(args: TcpEchoArgs) {
    var lfds = args.listen_fds;
    var conns:    EchoConn[32] = [EchoConn { .. }; 32];
    var stop_v:   u64          = 0;
    var close3_v: u64          = 0;

    while !core::spsc_pop(args.stop_ring, stop_v) {
        if core::spsc_pop(args.close_n3, close3_v) && lfds[2] > 0 {
            net::tcp_close(lfds[2]);
            lfds[2] = -1;
        }
        for li in 3 {
            guard lfds[li] > 0 else { continue; }
            let cfd = net::tcp_accept(lfds[li], 0);
            guard cfd > 0 else { continue; }
            let _ = net::tcp_set_nonblocking(cfd, true);
            let _ = net::tcp_set_nodelay(cfd, true);
            var stored = false;
            for &c in conns {
                if c.fd < 0 {
                    c = EchoConn { fd: cfd, tag_idx: li as i32, .. };
                    stored = true;
                    break;
                }
            }
            if !stored { net::tcp_close(cfd); }
        }
        for &c in conns {
            if c.fd > 0 { step_echo_conn(c); }
        }
        core::sleep(core::millis(1));
    }
    for &c in conns { close_echo_conn(c); }
    if lfds[2] > 0 { net::tcp_close(lfds[2]); }
}

struct GwThreadArgs {
    config_path: u8[..256]      = [],
    ready_ring:  core::SpscRing = core::SpscRing { .. },
}

thread_fn tcp_gw_thread(args: GwThreadArgs) {
    let _ = gateway::run_gateway_from_file(args.config_path[..], args.ready_ring);
}

fn build_live_tcp_cfg(
    fe_port:   u16,
    ctrl_port: u16,
    n1_port:   u16,
    n2_port:   u16,
    out:       u8[>..]&,
) {
    out.clear();
    out.append("{\"listeners\":[{\"name\":\"tcp-front\",\"bind_host\":\"127.0.0.1\",\"bind_port\":");
    fe_port.format_u64_dec(out);
    out.append(",\"protocol\":\"tcp\",\"tcp_pool\":\"tcp_app\",\"proxy_protocol_v2\":true}],");
    out.append("\"control\":{\"bind_host\":\"127.0.0.1\",\"bind_port\":");
    ctrl_port.format_u64_dec(out);
    out.append(",\"bearer_token\":\"");
    out.append(TCP_CTRL_TOKEN);
    out.append("\"},\"pools\":[{\"name\":\"tcp_app\",\"policy\":\"round_robin\",");
    out.append("\"timeouts\":{\"connect_ms\":1000,\"read_ms\":5000,\"write_ms\":5000,\"idle_ms\":15000},");
    out.append("\"health_check\":{\"enabled\":true,\"mode\":\"tcp\",\"path\":\"\",");
    out.append("\"interval_ms\":150,\"timeout_ms\":100,\"healthy_threshold\":1,\"unhealthy_threshold\":2},");
    out.append("\"targets\":[{\"id\":\"n1\",\"host\":\"127.0.0.1\",\"port\":");
    n1_port.format_u64_dec(out);
    out.append(",\"weight\":1},{\"id\":\"n2\",\"host\":\"127.0.0.1\",\"port\":");
    n2_port.format_u64_dec(out);
    out.append(",\"weight\":1}]}],\"runtime\":{\"workers\":2,\"drain_timeout_sec\":3,\"log_level\":\"error\"}}");
}

fn status_target_healthy(body: const u8[:], tid: const u8[:]) -> bool, bool {
    var jdoc: json::Node[>..] = [];
    var jdec: u8[>..]         = [];
    let root, err = json::parse(body, jdoc, jdec);
    guard err.len == 0 else { return false, false; }
    let pools = json::member(root, "pools");
    guard pools else { return false, false; }
    var pn = pools.first;
    while pn {
        let tgts = json::member(pn, "targets");
        if tgts {
            var tn = tgts.first;
            while tn {
                let id_s, ok_i = json::as_string(json::member(tn, "id"));
                let h_b, ok_h = json::as_bool(json::member(tn, "healthy"));
                if ok_i && id_s == tid && ok_h { return true, h_b; }
                tn .= tn.next;
            }
        }
        pn .= pn.next;
    }
    return false, false;
}

fn run_live_tcp_test() {
    net::reset_shutdown_signals();
    defer net::reset_shutdown_signals();

    let n1_lfd, n1_port, ok1 = bind_ephemeral_loopback();
    let n2_lfd, n2_port, ok2 = bind_ephemeral_loopback();
    let n3_lfd, n3_port, ok3 = bind_ephemeral_loopback();
    let fe_port, ok_fe = reserve_free_port();
    let ctrl_port, ok_ct = reserve_free_port();
    assert(ok1 && ok2 && ok3 && ok_fe && ok_ct);
    defer { net::tcp_close(n1_lfd); net::tcp_close(n2_lfd); }

    let _ = make_dir("build");
    let cfg_path = "build/tmp_tcp_stream_live.json";
    var cfg_json: u8[>..] = [];
    build_live_tcp_cfg(fe_port, ctrl_port, n1_port, n2_port, cfg_json);
    assert(write_file(cfg_path, cfg_json[..]));
    defer { let _ = delete_file(cfg_path); };

    var up_stop, ok_us = core::spsc_init(4);
    var close3_ring, ok_c3 = core::spsc_init(4);
    var gw_ready, ok_gr = core::spsc_init(4);
    assert(ok_us && ok_c3 && ok_gr);
    defer {
        core::spsc_close(up_stop);
        core::spsc_close(close3_ring);
        core::spsc_close(gw_ready);
    };

    let up_tid = thread_spawn(tcp_echo_server_thread, TcpEchoArgs {
        listen_fds: [n1_lfd, n2_lfd, n3_lfd],
        stop_ring:  up_stop,
        close_n3:   close3_ring,
    });
    var gw_args = GwThreadArgs { ready_ring: gw_ready, .. };
    assert(gw_args.config_path.try_set(cfg_path));
    let gw_tid = thread_spawn(tcp_gw_thread, gw_args);

    var ready_val: u64 = 0;
    var booted = false;
    for _ in 5000 {
        if core::spsc_pop(gw_ready, ready_val) {
            booted = ready_val == 1;
            break;
        }
        core::sleep(core::millis(1));
    }
    assert(booted);

    // 1. Hold open a live TCP tunnel on first round-robin target (n1).
    let hold_fd = net::tcp_connect_ip("127.0.0.1", fe_port, 3000, net::IpFamily.Ipv4Only);
    assert(hold_fd > 0);
    let _ = net::tcp_set_nonblocking(hold_fd, true);
    assert(send_all_nb(hold_fd, "HOLD1\n"));
    var hold_rx: u8[..4096] = [];
    assert(recv_until_byte(hold_fd, hold_rx, '\n'));
    let held_is_n1 = goose_core::starts_with(hold_rx[..], "n1:HOLD1\n");
    let held_tid:  const u8[:] = if held_is_n1 { "n1" } else { "n2" };
    let other_tid: const u8[:] = if held_is_n1 { "n2" } else { "n1" };

    // 2. Drain the held target, verify DELETE returns 409 Conflict while TCP tunnel is active.
    var ctrl_rx: u8[..65536] = [];
    let drain_path = str("/_lb/pools/tcp_app/targets/", held_tid, "/drain");
    assert(send_ctrl_req(ctrl_port, "POST", drain_path[..], "{\"drain\":true}", ctrl_rx));
    assert(goose_core::starts_with(ctrl_rx[..], "HTTP/1.1 200 OK"));

    let del_path = str("/_lb/pools/tcp_app/targets/", held_tid);
    assert(send_ctrl_req(ctrl_port, "DELETE", del_path[..], "", ctrl_rx));
    assert(goose_core::starts_with(ctrl_rx[..], "HTTP/1.1 409 Conflict"));

    // 3. New TCP half-closed echo goes strictly to the remaining healthy target.
    let half_fd = net::tcp_connect_ip("127.0.0.1", fe_port, 3000, net::IpFamily.Ipv4Only);
    assert(half_fd > 0);
    let _ = net::tcp_set_nonblocking(half_fd, true);
    assert(send_all_nb(half_fd, "PING\n"));
    let _ = net::tcp_shutdown(half_fd, net::SHUT_WR);
    var half_rx: u8[..4096] = [];
    assert(recv_until_byte(half_fd, half_rx, '\n'));
    assert(goose_core::starts_with(half_rx[..], echo_tag_name(if held_is_n1 { 1 } else { 0 })));
    net::tcp_close(half_fd);

    // 4. Close held tunnel and confirm DELETE returns 200 OK.
    net::tcp_close(hold_fd);
    var deleted = false;
    for _ in 100 {
        assert(send_ctrl_req(ctrl_port, "DELETE", del_path[..], "", ctrl_rx));
        if goose_core::starts_with(ctrl_rx[..], "HTTP/1.1 200 OK") {
            deleted = true;
            break;
        }
        core::sleep(core::millis(10));
    }
    assert(deleted);

    // 5. Dynamically register n3 via POST /_lb/pools/tcp_app/targets and verify routing + TCP health failure.
    var add_body: u8[>..] = [];
    add_body.append("{\"id\":\"n3\",\"host\":\"127.0.0.1\",\"port\":");
    n3_port.format_u64_dec(add_body);
    add_body.append(",\"weight\":1}");
    assert(send_ctrl_req(ctrl_port, "POST", "/_lb/pools/tcp_app/targets", add_body[..], ctrl_rx));
    assert(goose_core::starts_with(ctrl_rx[..], "HTTP/1.1 200 OK"));

    assert(send_ctrl_req(ctrl_port, "POST", str("/_lb/pools/tcp_app/targets/", other_tid, "/drain")[..], "{\"drain\":true}", ctrl_rx));
    assert(goose_core::starts_with(ctrl_rx[..], "HTTP/1.1 200 OK"));

    let fd3 = net::tcp_connect_ip("127.0.0.1", fe_port, 3000, net::IpFamily.Ipv4Only);
    assert(fd3 > 0);
    let _ = net::tcp_set_nonblocking(fd3, true);
    assert(send_all_nb(fd3, "THREE\n"));
    var rx3: u8[..4096] = [];
    assert(recv_until_byte(fd3, rx3, '\n'));
    assert(goose_core::starts_with(rx3[..], "n3:THREE\n"));
    net::tcp_close(fd3);

    // Kill n3 listener and wait for active TCP health probes to mark n3 unhealthy.
    assert(core::spsc_push(close3_ring, 1));
    var marked_down = false;
    for _ in 100 {
        assert(send_ctrl_req(ctrl_port, "GET", "/_lb/status", "", ctrl_rx));
        let sep = goose_core::fast_find_crlfcrlf(ctrl_rx[..]);
        if sep > 0 {
            let found, h = status_target_healthy(ctrl_rx[(sep + 4)..], "n3");
            if found && !h {
                marked_down = true;
                break;
            }
        }
        core::sleep(core::millis(30));
    }
    assert(marked_down);

    net::request_shutdown();
    assert(thread_wait(gw_tid));
    assert(core::spsc_push(up_stop, 1));
    assert(thread_wait(up_tid));
    print("TCP_LIVE_E2E_OK\n");
}

fn main() {
    test_tcp_config_and_snapshot();
    test_encode_proxy_v2();
    run_live_tcp_test();
}
