// SPDX-License-Identifier: Apache-2.0
// RUN: goose build --offline -O0 --cc gcc %s -o %t.exe
// RUN: %t.exe | %FileCheck %s
// CHECK: EDGE_STATE_OK

import std;
import json;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import cli from "Lemon4ksan/goose-cli@v0.1.0";
import goose_path from "Lemon4ksan/goose-path@v0.1.0";
import wing from "github.com/Lemon4ksan/goose-wing@v0.8.0";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import edge from "../..";

namespace core = wing_core;
namespace dns = wing_dns;
namespace net = wing_net;
namespace proxy = wing_proxy;
namespace server = wing_server;
namespace tls = wing_tls;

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

fn build_test_ed25519_pem_pair(
    seed:     const u8[32]&,
    domain:   const u8[:],
    out_cert: u8[>..]&,
    out_key:  u8[..8192]&,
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
    var key_pem: u8[>..] = [];
    append_pem_block("PRIVATE KEY", key_der[..], key_pem);
    assert(out_key.try_set(key_pem[..]));
    core::secure_zeroize_slice(key_der[..]);
    core::secure_zeroize_slice(key_pem[..]);
}

enum PromMatchMode {
    Exact,
    Prefix,
}

fn pool_node_has_target(tgts_node: json::Node?, target_id: const u8[:]) -> bool {
    guard tgts_node else { return false; }
    var t_node = tgts_node.first;
    while t_node {
        let tid, ok_tid = json::as_string(json::member(t_node, "id"));
        if ok_tid && tid == target_id { return true; }
        t_node .= t_node.next;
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
    var p_node = pools_node.first;
    while p_node {
        let pname, ok_pn = json::as_string(json::member(p_node, "name"));
        if ok_pn && pname == pool_name &&
           pool_node_has_target(json::member(p_node, "targets"), target_id) {
            return true;
        }
        p_node .= p_node.next;
    }
    return false;
}

fn prom_has_line(prom: const u8[:], needle: const u8[:], mode: PromMatchMode) -> bool {
    var tok = goose_core::make_byte_tokenizer(prom, '\n');
    while true {
        let line_raw, ok = goose_core::token_next(tok);
        guard ok else { return false; }
        let line = line_raw.trim_end_byte('\r');
        match mode {
            Exact => {
                if line == needle { return true; }
            },
            Prefix => {
                if goose_core::starts_with(line, needle) { return true; }
            },
        }
    }
    return false;
}

fn append_base_config_json(out: u8[>..]&) {
    out.clear();
    out.append("{\"listeners\":[{\"name\":\"http-in\",\"bind_host\":\"127.0.0.1\",");
    out.append("\"bind_port\":8080,\"protocol\":\"http\"}],");
    out.append("\"control\":{\"bearer_token\":\"0123456789abcdef\"},");
    out.append("\"pools\":[{\"name\":\"app\",\"policy\":\"consistent_hash\",");
    out.append("\"hash_key_source\":\"header:X-Key\",\"max_fails\":2,");
    out.append("\"health_check\":{\"enabled\":true,\"path\":\"/healthz\",");
    out.append("\"interval_ms\":1000,\"timeout_ms\":500,\"healthy_threshold\":2,");
    out.append("\"unhealthy_threshold\":2,\"expected_status\":200},");
    out.append("\"targets\":[{\"id\":\"n1\",\"host\":\"127.0.0.1\",\"port\":19001,\"weight\":10}]}],");
    out.append("\"routes\":[{\"name\":\"root\",\"host\":\"*\",\"path_prefix\":\"/\",\"pool\":\"app\"}]}");
}

fn append_reloaded_config_json(out: u8[>..]&) {
    out.clear();
    out.append("{\"listeners\":[{\"name\":\"http-in\",\"bind_host\":\"127.0.0.1\",");
    out.append("\"bind_port\":8080,\"protocol\":\"http\"}],");
    out.append("\"control\":{\"bearer_token\":\"0123456789abcdef\"},");
    out.append("\"pools\":[{\"name\":\"v2pool\",\"policy\":\"p2c\",");
    out.append("\"targets\":[{\"id\":\"b1\",\"host\":\"127.0.0.1\",\"port\":19099,\"weight\":5}]}],");
    out.append("\"routes\":[{\"name\":\"root\",\"host\":\"*\",\"path_prefix\":\"/\",\"pool\":\"v2pool\"}]}");
}

fn pick_unused_loopback_port() -> u16 {
    let fd = net::tcp_listen("127.0.0.1", 0, 1);
    assert(fd > 0);
    let port = net::tcp_getsockname_port(fd);
    net::tcp_close(fd);
    assert(port > 0);
    return port;
}

fn test_spsc_basic_and_overflow(ring: const core::SpscRing&, rx_tag: u32&, rx_buf: u8[>..]&) {
    assert(!state::spsc_try_recv_framed_msg(ring, rx_tag, rx_buf));

    // Empty 0-byte payload round-trip
    assert(state::spsc_send_framed_msg(ring, 42, ""));
    assert(state::spsc_try_recv_framed_msg(ring, rx_tag, rx_buf));
    assert(rx_tag == 42 && rx_buf.len == 0);

    // Unaligned lengths: 1, 7, 9, 19 bytes
    let payloads: const u8[:][4] = ["A", "1234567", "123456789", "hello-framed-world!"];
    for p, idx in payloads {
        assert(state::spsc_send_framed_msg(ring, (100 + idx) as! u32, p));
        assert(state::spsc_try_recv_framed_msg(ring, rx_tag, rx_buf));
        assert(rx_tag == ((100 + idx) as! u32) && rx_buf[..] == p);
    }

    // Overflow guard 1: message larger than total ring capacity must fail cleanly.
    var too_big: u8[>..] = [];
    let oversize_bytes = (ring.capacity as i64) * 8;
    for _ in oversize_bytes { too_big.push('Z'); }
    let before_cnt = core::spsc_count(ring);
    assert(!state::spsc_send_framed_msg(ring, 77, too_big[..]));
    assert(core::spsc_count(ring) == before_cnt);

    // Overflow guard 2: partial free space (< total_words) must fail without partial push.
    while core::spsc_available(ring) >= 3 {
        assert(state::spsc_send_framed_msg(ring, 88, "pad-word"));
    }
    let cnt_full = core::spsc_count(ring);
    assert(!state::spsc_send_framed_msg(ring, 89, "0123456789abcdef"));
    assert(core::spsc_count(ring) == cnt_full);

    // Drain pad frames before split-frame reassembly tests.
    while core::spsc_count(ring) > 0 {
        assert(state::spsc_try_recv_framed_msg(ring, rx_tag, rx_buf));
        assert(rx_tag == 88 && rx_buf[..] == "pad-word");
    }

    // Corrupted oversize header must fail cleanly without creating partial slot state.
    let bad_hdr: u64 = ((0xDEAD as u64) << 32) | 0x0FFFFFFF;
    assert(core::spsc_push(ring, bad_hdr));
    assert(rx_buf.try_set("stale-before-bad"));
    assert(!state::spsc_try_recv_framed_msg(ring, rx_tag, rx_buf));
    assert(rx_tag == 0 && rx_buf.len == 0);
}

fn test_spsc_split_frame_interleave(ring: const core::SpscRing&, rx_tag: u32&, rx_buf: u8[>..]&) {
    var ring2, ok_r2 = core::spsc_init(8);
    assert(ok_r2);
    defer core::spsc_close(ring2);

    let split_msg: const u8[:] = "split-payload-part1-part2!!";
    assert(split_msg.len == 27);
    let split_hdr: u64 = ((0xCAFE as u64) << 32) | (split_msg.len as u64);
    let w0 = goose_core::read_le_u64(split_msg, 0);
    let w1 = goose_core::read_le_u64(split_msg, 8);
    let w2 = goose_core::read_le_u64(split_msg, 16);
    var w3: u64 = 0;
    for b, i in split_msg[24..] {
        w3 |= (b as u64) << ((i as u64) * 8);
    }

    assert(core::spsc_push(ring, split_hdr));
    assert(rx_buf.try_set("stale-secret"));
    assert(!state::spsc_try_recv_framed_msg(ring, rx_tag, rx_buf));
    assert(rx_tag == 0 && rx_buf.len == 0);

    assert(core::spsc_push(ring, w0));
    assert(core::spsc_push(ring, w1));
    assert(rx_buf.try_set("stale-secret-2"));
    assert(!state::spsc_try_recv_framed_msg(ring, rx_tag, rx_buf));
    assert(rx_tag == 0 && rx_buf.len == 0);

    let msg2: const u8[:] = "two-ring-spsc";
    let hdr2: u64         = ((0xD00D as u64) << 32) | (msg2.len as u64);
    let u0 = goose_core::read_le_u64(msg2, 0);
    var u1: u64 = 0;
    for b, i in msg2[8..] {
        u1 |= (b as u64) << ((i as u64) * 8);
    }
    assert(core::spsc_push(ring2, hdr2));
    assert(core::spsc_push(ring2, u0));
    assert(!state::spsc_try_recv_framed_msg(ring2, rx_tag, rx_buf));
    assert(rx_tag == 0 && rx_buf.len == 0);

    assert(core::spsc_push(ring, w2));
    assert(core::spsc_push(ring, w3));
    assert(state::spsc_try_recv_framed_msg(ring, rx_tag, rx_buf));
    assert(rx_tag == 0xCAFE && rx_buf[..] == split_msg);

    assert(core::spsc_push(ring2, u1));
    assert(state::spsc_try_recv_framed_msg(ring2, rx_tag, rx_buf));
    assert(rx_tag == 0xD00D && rx_buf[..] == msg2);

    assert(state::spsc_send_framed_msg(ring, 0xBEEF, "after-split-ok"));
    assert(state::spsc_try_recv_framed_msg(ring, rx_tag, rx_buf));
    assert(rx_tag == 0xBEEF && rx_buf[..] == "after-split-ok");

    assert(state::spsc_send_framed_msg(ring2, 0xF00D, "ring2-ok"));
    assert(state::spsc_try_recv_framed_msg(ring2, rx_tag, rx_buf));
    assert(rx_tag == 0xF00D && rx_buf[..] == "ring2-ok");
}

fn test_spsc_framed_messaging() {
    var ring, ok_init = core::spsc_init(8);
    assert(ok_init);
    defer core::spsc_close(ring);

    var rx_tag: u32     = 99;
    var rx_buf: u8[>..] = [];
    test_spsc_basic_and_overflow(ring, rx_tag, rx_buf);
    test_spsc_split_frame_interleave(ring, rx_tag, rx_buf);
}

fn push_msg_words_range(
    ring:        const core::SpscRing&,
    tag:         u32,
    msg:         const u8[:],
    include_hdr: bool,
    w_start:     i64,
    w_end:       i64,
) {
    if include_hdr {
        let hdr: u64 = ((tag as u64) << 32) | (msg.len as u64);
        assert(core::spsc_push(ring, hdr));
    }
    var w = w_start;
    while w < w_end {
        let off = w * 8;
        var word: u64 = 0;
        if off + 8 <= msg.len {
            word = goose_core::read_le_u64(msg, off);
        } else {
            for b, j in msg[off..] {
                word |= (b as u64) << ((j as u64) * 8);
            }
        }
        assert(core::spsc_push(ring, word));
        w += 1;
    }
}

fn test_spsc_discard_before_close(rx_tag: u32&, rx_buf: u8[>..]&) {
    for _ in 4 {
        var r_tmp, ok_tmp = core::spsc_init(16);
        assert(ok_tmp);
        let secret_msg: const u8[:] = "abandoned-secret-token-value-1234";
        push_msg_words_range(r_tmp, 0x7777, secret_msg, true, 0, 2);
        assert(!state::spsc_try_recv_framed_msg(r_tmp, rx_tag, rx_buf));
        assert(rx_tag == 0 && rx_buf.len == 0);
        state::spsc_discard_framed_rx(r_tmp);
        core::spsc_close(r_tmp);
    }
    var r_fresh, ok_fresh = core::spsc_init(16);
    assert(ok_fresh);
    defer {
        state::spsc_discard_framed_rx(r_fresh);
        core::spsc_close(r_fresh);
    };
    assert(state::spsc_send_framed_msg(r_fresh, 0x1111, "clean-after-discard"));
    assert(state::spsc_try_recv_framed_msg(r_fresh, rx_tag, rx_buf));
    assert(rx_tag == 0x1111 && rx_buf[..] == "clean-after-discard");
}

fn test_spsc_partial_slab_reuse(rx_tag: u32&, rx_buf: u8[>..]&) {
    var ring_a, ok_a = core::spsc_init(2048);
    var ring_b, ok_b = core::spsc_init(4096);
    assert(ok_a && ok_b);
    defer {
        state::spsc_discard_framed_rx(ring_a);
        core::spsc_close(ring_a);
        state::spsc_discard_framed_rx(ring_b);
        core::spsc_close(ring_b);
    };

    var msg_a: u8[>..] = [];
    for i in 10000 { msg_a.push(('A' + (i % 26)) as! u8); }
    let words_a = (msg_a.len + 7) >> 3;
    push_msg_words_range(ring_a, 0xAAAA, msg_a[..], true, 0, 625);
    assert(!state::spsc_try_recv_framed_msg(ring_a, rx_tag, rx_buf));

    let sizes: i64[6] = [4500, 9000, 17000, 25000, 32000, 32000];
    var peak_slabs: i64     = 0;
    var msg_b:      u8[>..] = [];
    for cyc in 24 {
        let sz = if cyc < 5 { sizes[cyc] } else { 32000 };
        msg_b.clear();
        for i in sz { msg_b.push(('0' + ((i + cyc) % 10)) as! u8); }
        let words_b = (msg_b.len + 7) >> 3;
        let half_b = words_b / 2;
        push_msg_words_range(ring_b, (200 + cyc) as! u32, msg_b[..], true, 0, half_b);
        assert(!state::spsc_try_recv_framed_msg(ring_b, rx_tag, rx_buf));
        push_msg_words_range(ring_b, (200 + cyc) as! u32, msg_b[..], false, half_b, words_b);
        assert(state::spsc_try_recv_framed_msg(ring_b, rx_tag, rx_buf));
        assert(rx_tag == ((200 + cyc) as! u32) && rx_buf[..] == msg_b[..]);
        if cyc == 4 {
            peak_slabs = state::g_spsc_partial_slabs.len;
            assert(peak_slabs > 0 && peak_slabs <= 12);
        } else if cyc > 4 {
            assert(state::g_spsc_partial_slabs.len == peak_slabs);
        }
    }

    push_msg_words_range(ring_a, 0xAAAA, msg_a[..], false, 625, words_a);
    assert(state::spsc_try_recv_framed_msg(ring_a, rx_tag, rx_buf));
    assert(rx_tag == 0xAAAA && rx_buf[..] == msg_a[..]);
    for &slab in state::g_spsc_partial_slabs {
        assert(!slab.active);
        for b in slab.data { assert(b == 0); }
    }
}

fn test_spsc_partial_slot_saturation(rx_tag: u32&, rx_buf: u8[>..]&) {
    var sat_rings: core::SpscRing[>..] = [];
    defer {
        for &r in sat_rings {
            state::spsc_discard_framed_rx(r);
            core::spsc_close(r);
        }
    };
    let sat_msg: const u8[:] = "slot-occupied-16";
    for i in 128 {
        var r_i, ok_i = core::spsc_init(8);
        assert(ok_i);
        push_msg_words_range(r_i, (5000 + i) as! u32, sat_msg, true, 0, 1);
        assert(!state::spsc_try_recv_framed_msg(r_i, rx_tag, rx_buf));
        sat_rings.push(r_i);
    }

    var ring_129, ok_129 = core::spsc_init(8);
    assert(ok_129);
    defer {
        state::spsc_discard_framed_rx(ring_129);
        core::spsc_close(ring_129);
    };
    assert(state::spsc_send_framed_msg(ring_129, 0x9999, "129th-frame-intact"));
    let cnt_129_before = core::spsc_count(ring_129);
    assert(!state::spsc_try_recv_framed_msg(ring_129, rx_tag, rx_buf));
    assert(rx_tag == 0 && rx_buf.len == 0);
    assert(core::spsc_count(ring_129) == cnt_129_before);

    state::spsc_discard_framed_rx(sat_rings[0]);
    assert(state::spsc_try_recv_framed_msg(ring_129, rx_tag, rx_buf));
    assert(rx_tag == 0x9999 && rx_buf[..] == "129th-frame-intact");
}

fn test_spsc_slab_pool_discard_and_capacity() {
    var rx_tag: u32     = 0;
    var rx_buf: u8[>..] = [];
    test_spsc_discard_before_close(rx_tag, rx_buf);
    test_spsc_partial_slab_reuse(rx_tag, rx_buf);
    test_spsc_partial_slot_saturation(rx_tag, rx_buf);
}

fn test_control_mutations_and_metrics() {
    var base_cfg: u8[>..] = [];
    append_base_config_json(base_cfg);
    var cfg = config::EdgeConfig { .. };
    assert(config::parse_config_json(base_cfg[..], cfg));
    assert(config::validate_config(cfg));

    var st = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(st);
    assert(state::init_coordinator_state(cfg, 1000, st));
    assert(st.config_version == 1);
    assert(st.pools.len == 1);
    assert(st.pools[0].health_checker.slots.len == 1);

    var reply = state::ControlReply { .. };

    // 1. AddTarget
    var add_cmd = state::ControlCmd {
        op:     state::ControlOp.AddTarget,
        port:   19002,
        weight: 20,
        ..
    };
    assert(add_cmd.pool_name.try_set("app"));
    assert(add_cmd.target_id.try_set("n2"));
    assert(add_cmd.host.try_set("127.0.0.1"));
    assert(state::apply_control_cmd(st, add_cmd, 0, 1005, reply));
    assert(reply.status_code == 200);
    assert(st.config_version == 2);
    assert(st.pools[0].cluster.targets.len == 2);
    assert(st.pools[0].health_checker.slots.len == 2);
    assert(st.pools[0].target_ids[1][..] == "n2");

    // Duplicate target id returns 409 without bumping version
    assert(!state::apply_control_cmd(st, add_cmd, 0, 1005, reply));
    assert(reply.status_code == 409 && st.config_version == 2);

    // 2. Telemetry batch aggregation across 2 workers + passive failure
    let b0 = state::TelemetryBatch {
        worker_id:             0,
        pool_idx:              0,
        target_idx:            1,
        requests_delta:        10,
        status_2xx_delta:      8,
        status_4xx_delta:      1,
        status_5xx_delta:      1,
        rate_limited_delta:    2,
        active_conns_snapshot: 3,
        last_rtt_us:           420,
        passive_failure:       false,
    };
    state::apply_telemetry_batch(st, b0, 1006);
    let b1 = state::TelemetryBatch {
        worker_id:             1,
        pool_idx:              0,
        target_idx:            1,
        requests_delta:        5,
        status_2xx_delta:      5,
        active_conns_snapshot: 4,
        last_rtt_us:           310,
        ..
    };
    state::apply_telemetry_batch(st, b1, 1007);
    assert(st.pools[0].target_stats[1].requests_total == 15);
    assert(st.pools[0].target_stats[1].active_conns == 7);
    assert(st.pools[0].target_stats[1].last_rtt_us == 310);

    // 3. Install SNI cert via ACME event so cert expiry metric is populated
    var acme_ev = state::AcmeCoordinatorEvent { kind: state::AcmeEventKind.InstallSniCert, .. };
    assert(acme_ev.domain.try_set("api.example.test"));
    let seed: u8[32] = [0x33; 32];
    build_test_ed25519_pem_pair(seed, "api.example.test", acme_ev.cert_pem, acme_ev.key_pem);
    assert(state::apply_acme_event(st, acme_ev));
    state::zeroize_acme_event(acme_ev);
    assert(st.config_version == 3);

    // Publish & clear HTTP-01 challenge
    var chall_pub = state::AcmeCoordinatorEvent { kind: state::AcmeEventKind.PublishHttp01, .. };
    assert(chall_pub.token.try_set("LoqXcYV8q5ONbJQxbmR7SC"));
    assert(chall_pub.key_auth.try_set("LoqXcYV8q5ONbJQxbmR7SC.thumb"));
    assert(state::apply_acme_event(st, chall_pub));
    assert(st.acme_challenges.len == 1 && st.config_version == 4);

    // Verify status JSON & Prometheus metrics via both direct calls and apply_control_cmd
    var status_cmd = state::ControlCmd { req_id: 101, op: state::ControlOp.GetStatus, .. };
    assert(!state::apply_control_cmd(st, status_cmd, 0, 1010, reply));
    assert(reply.status_code == 200 && reply.content_type[..] == "application/json");

    var status_json: u8[>..] = [];
    state::render_status_json(st, 1010, status_json);
    assert(status_json[..] == reply.body[..]);
    var jdoc: json::Node[>..] = [];
    var jdec: u8[>..]         = [];
    let jroot, jerr = json::parse(status_json[..], jdoc, jdec);
    assert(jerr.len == 0);
    let ver_i64, ok_ver = json::as_i64(json::member(jroot, "config_version"));
    assert(ok_ver && ver_i64 == 4);
    assert(status_json_has_pool_target(jroot, "app", "n2"));

    var metrics_cmd = state::ControlCmd { req_id: 102, op: state::ControlOp.GetMetrics, .. };
    assert(!state::apply_control_cmd(st, metrics_cmd, 0, 1010, reply));
    assert(reply.status_code == 200);
    assert(goose_core::starts_with(reply.content_type[..], "text/plain"));

    var prom: u8[>..] = [];
    state::render_prometheus_metrics(st, 1010, prom);
    assert(prom[..] == reply.body[..]);
    assert(prom_has_line(prom[..], "edge_pool_requests_total{pool=\"app\"} 15", PromMatchMode.Exact));
    assert(prom_has_line(prom[..], "edge_target_health{pool=\"app\",target=\"n2\"} 1", PromMatchMode.Exact));
    assert(prom_has_line(
        prom[..], "edge_target_active_conns{pool=\"app\",target=\"n2\"} 7", PromMatchMode.Exact,
    ));
    assert(prom_has_line(prom[..], "edge_target_rtt_us{pool=\"app\",target=\"n2\"} 310", PromMatchMode.Exact));
    assert(prom_has_line(
        prom[..], "edge_cert_expiry_timestamp_seconds{domain=\"api.example.test\"}", PromMatchMode.Prefix,
    ));

    // 4. Snapshot encode/decode + SPSC transfer round-trip
    var snap_tx = state::RuntimeSnapshot { .. };
    defer state::zeroize_runtime_snapshot(snap_tx);
    assert(state::build_runtime_snapshot(st, snap_tx));

    var wire: u8[>..] = [];
    assert(state::encode_runtime_snapshot(snap_tx, wire));

    var snap_ring, ok_sring = core::spsc_init(4096);
    assert(ok_sring);
    defer core::spsc_close(snap_ring);
    assert(state::spsc_send_framed_msg(snap_ring, state::SPSC_MSG_SNAPSHOT, wire[..]));

    var rx_tag:  u32     = 0;
    var rx_wire: u8[>..] = [];
    assert(state::spsc_try_recv_framed_msg(snap_ring, rx_tag, rx_wire));
    assert(rx_tag == state::SPSC_MSG_SNAPSHOT);

    var snap_rx = state::RuntimeSnapshot { .. };
    defer state::zeroize_runtime_snapshot(snap_rx);
    assert(state::decode_runtime_snapshot(rx_wire[..], snap_rx));
    assert(snap_rx.config_version == 4);
    assert(snap_rx.listeners.len == 1 && snap_rx.listeners[0].enable_h2 && snap_rx.listeners[0].enable_h3);

    var snap_dis = state::RuntimeSnapshot { .. };
    defer state::zeroize_runtime_snapshot(snap_dis);
    snap_tx.listeners[0].enable_h2 = false;
    snap_tx.listeners[0].enable_h3 = false;
    var wire_dis: u8[>..] = [];
    assert(state::encode_runtime_snapshot(snap_tx, wire_dis));
    assert(state::decode_runtime_snapshot(wire_dis[..], snap_dis));
    assert(!snap_dis.listeners[0].enable_h2 && !snap_dis.listeners[0].enable_h3);
    snap_tx.listeners[0].enable_h2 = true;
    snap_tx.listeners[0].enable_h3 = true;
    assert(snap_rx.pools.len == 1 && snap_rx.pools[0].cluster.targets.len == 2);
    assert(snap_rx.pools[0].cluster.ketama_ring.points.len > 0);
    assert(snap_rx.route_pool_indices.len == 1 && snap_rx.route_pool_indices[0] == 0);
    assert(snap_rx.acme_challenges.len == 1);
    let sni_creds, ok_sni = server::resolve_sni_registry(snap_rx.sni, "api.example.test");
    assert(ok_sni && sni_creds.cert_pem.len > 0 && sni_creds.key_pem.len > 0);

    // Clear HTTP-01 challenge
    var chall_clr = state::AcmeCoordinatorEvent { kind: state::AcmeEventKind.ClearHttp01, .. };
    assert(chall_clr.token.try_set("LoqXcYV8q5ONbJQxbmR7SC"));
    assert(state::apply_acme_event(st, chall_clr));
    assert(st.acme_challenges.len == 0 && st.config_version == 5);

    // Truncated snapshot fails cleanly and zeroizes partial decode
    assert(!state::decode_runtime_snapshot(rx_wire[..12], snap_rx));
    assert(server::sni_registry_count(snap_rx.sni) == 0 && snap_rx.sni_key_arena.len == 0);

    // 5. SetDrain on target n1, un-drain, and global drain
    var drain_cmd = state::ControlCmd {
        op:       state::ControlOp.SetDrain,
        draining: true,
        ..
    };
    assert(drain_cmd.pool_name.try_set("app"));
    assert(drain_cmd.target_id.try_set("n1"));
    assert(state::apply_control_cmd(st, drain_cmd, 0, 1011, reply));
    assert(reply.status_code == 200 && st.config_version == 6);
    assert(st.pools[0].cluster.targets[0].draining);

    drain_cmd.draining = false;
    assert(state::apply_control_cmd(st, drain_cmd, 0, 1011, reply));
    assert(reply.status_code == 200 && st.config_version == 7);
    assert(!st.pools[0].cluster.targets[0].draining);

    // Global SetDrain (empty pool_name & target_id) toggles st.is_draining, snapshot, and metrics
    var global_drain = state::ControlCmd {
        op:       state::ControlOp.SetDrain,
        draining: true,
        ..
    };
    assert(state::apply_control_cmd(st, global_drain, 0, 1011, reply));
    assert(reply.status_code == 200 && st.config_version == 8 && st.is_draining);
    assert(state::build_runtime_snapshot(st, snap_tx));
    assert(snap_tx.is_draining);
    var drain_wire: u8[>..] = [];
    assert(state::encode_runtime_snapshot(snap_tx, drain_wire));
    assert(state::decode_runtime_snapshot(drain_wire[..], snap_rx));
    assert(snap_rx.is_draining);
    state::render_prometheus_metrics(st, 1011, prom);
    assert(goose_core::contains(prom[..], "edge_gateway_draining 1"));

    global_drain.draining = false;
    assert(state::apply_control_cmd(st, global_drain, 0, 1011, reply));
    assert(reply.status_code == 200 && st.config_version == 9 && !st.is_draining);
    state::render_prometheus_metrics(st, 1011, prom);
    assert(goose_core::contains(prom[..], "edge_gateway_draining 0"));

    // 6. SetWeight validation (1..1000) and rejection of 0 / 1001
    var w_cmd = state::ControlCmd {
        op:     state::ControlOp.SetWeight,
        weight: 250,
        ..
    };
    assert(w_cmd.pool_name.try_set("app"));
    assert(w_cmd.target_id.try_set("n2"));
    assert(state::apply_control_cmd(st, w_cmd, 0, 1012, reply));
    assert(reply.status_code == 200 && st.config_version == 10);
    assert(st.pools[0].cluster.targets[1].weight == 250);

    w_cmd.weight = 0;
    assert(!state::apply_control_cmd(st, w_cmd, 0, 1012, reply));
    assert(reply.status_code == 400 && st.config_version == 10);

    w_cmd.weight = 1001;
    assert(!state::apply_control_cmd(st, w_cmd, 0, 1012, reply));
    assert(reply.status_code == 400 && st.config_version == 10);
    assert(st.pools[0].cluster.targets[1].weight == 250);

    // 7. DeleteTarget: 409 when live_target_conns == 1 && !force, 200 when 0 or force
    var del_cmd = state::ControlCmd {
        op:    state::ControlOp.DeleteTarget,
        force: false,
        ..
    };
    assert(del_cmd.pool_name.try_set("app"));
    assert(del_cmd.target_id.try_set("n1"));
    assert(!state::apply_control_cmd(st, del_cmd, 1, 1013, reply));
    assert(reply.status_code == 409 && st.config_version == 10);
    assert(st.pools[0].cluster.targets.len == 2);

    assert(state::apply_control_cmd(st, del_cmd, 0, 1014, reply));
    assert(reply.status_code == 200 && st.config_version == 11);
    assert(st.pools[0].cluster.targets.len == 1);
    assert(st.pools[0].health_checker.slots.len == 1);
    assert(st.pools[0].health_checker.slots[0].target_idx == 0);
    assert(st.pools[0].target_ids[0][..] == "n2");

    // Add n3 and delete with force == true while live_target_conns == 3
    assert(add_cmd.target_id.try_set("n3"));
    assert(state::apply_control_cmd(st, add_cmd, 0, 1015, reply));
    assert(st.pools[0].cluster.targets.len == 2 && st.config_version == 12);
    assert(del_cmd.target_id.try_set("n3"));
    del_cmd.force = true;
    assert(state::apply_control_cmd(st, del_cmd, 3, 1016, reply));
    assert(reply.status_code == 200 && st.config_version == 13);
    assert(st.pools[0].cluster.targets.len == 1);

    // 8. ReloadConfig: invalid JSON / invalid semantic config returns 400 and keeps state
    var bad_reload = state::ControlCmd { op: state::ControlOp.ReloadConfig, .. };
    assert(bad_reload.config_json.try_set("{broken json"));
    assert(!state::apply_control_cmd(st, bad_reload, 0, 1017, reply));
    assert(reply.status_code == 400 && st.config_version == 13);
    assert(st.pools[0].name[..] == "app");

    let bad_sem_cfg = "{\"listeners\":[],\"control\":{\"bearer_token\":\"short\"},\"pools\":[],\"routes\":[]}";
    assert(bad_reload.config_json.try_set(bad_sem_cfg));
    assert(!state::apply_control_cmd(st, bad_reload, 0, 1018, reply));
    assert(reply.status_code == 400 && st.config_version == 13);
    assert(st.pools[0].name[..] == "app" && st.pools[0].target_ids[0][..] == "n2");

    // ReloadConfig with missing TLS cert/key files on disk must fail closed (400)
    var missing_cert_cfg: u8[>..] = [];
    missing_cert_cfg.append("{\"listeners\":[{\"name\":\"https-in\",\"bind_host\":\"127.0.0.1\",");
    missing_cert_cfg.append("\"bind_port\":8443,\"protocol\":\"https\",");
    missing_cert_cfg.append("\"tls\":{\"cert_file\":\"build/does_not_exist_999.crt\",");
    missing_cert_cfg.append("\"key_file\":\"build/does_not_exist_999.key\"}}],");
    missing_cert_cfg.append("\"control\":{\"bearer_token\":\"0123456789abcdef\"},");
    missing_cert_cfg.append("\"pools\":[{\"name\":\"newp\",\"targets\":[");
    missing_cert_cfg.append("{\"id\":\"x1\",\"host\":\"127.0.0.1\",\"port\":19005}]}],");
    missing_cert_cfg.append("\"routes\":[{\"name\":\"root\",\"host\":\"*\",\"path_prefix\":\"/\",\"pool\":\"newp\"}]}");
    assert(bad_reload.config_json.try_set(missing_cert_cfg[..]));
    assert(!state::apply_control_cmd(st, bad_reload, 0, 1018, reply));
    assert(reply.status_code == 400 && st.config_version == 13);
    assert(st.pools[0].name[..] == "app" && st.pools[0].target_ids[0][..] == "n2");

    // Valid ReloadConfig replaces pools, preserves ACME SNI cert, and bumps config_version
    var reload_cfg_json: u8[>..] = [];
    append_reloaded_config_json(reload_cfg_json);
    var good_reload = state::ControlCmd { op: state::ControlOp.ReloadConfig, .. };
    assert(good_reload.config_json.try_set(reload_cfg_json[..]));
    let topo_before_reload = st.topology_version;
    let health_before_reload = st.health_version;
    assert(state::apply_control_cmd(st, good_reload, 0, 1019, reply));
    assert(reply.status_code == 200 && st.config_version == 14);
    assert(st.topology_version == topo_before_reload + 1);
    assert(st.health_version == health_before_reload + 1);
    assert(st.pools[0].name[..] == "v2pool" && st.pools[0].target_ids[0][..] == "b1");
    let preserved_sni, ok_pres = server::resolve_sni_registry(st.sni, "api.example.test");
    assert(ok_pres && preserved_sni.cert_pem.len > 0);

    // ReloadConfig from config_path file on disk, then empty-cmd reload from stored st.config_path
    let _ = make_dir("build");
    let reload_path = "build/test_state_reload.json";
    var base_cfg_disk: u8[>..] = [];
    append_base_config_json(base_cfg_disk);
    assert(write_file(reload_path, base_cfg_disk[..]));
    defer { let _ = delete_file(reload_path); };
    var path_reload = state::ControlCmd { op: state::ControlOp.ReloadConfig, .. };
    assert(path_reload.config_path.try_set(reload_path));
    assert(state::apply_control_cmd(st, path_reload, 0, 1020, reply));
    assert(reply.status_code == 200 && st.config_version == 15);
    assert(st.pools[0].name[..] == "app" && st.config_path[..] == reload_path);

    var sighup_reload = state::ControlCmd { op: state::ControlOp.ReloadConfig, .. };
    assert(state::apply_control_cmd(st, sighup_reload, 0, 1021, reply));
    assert(reply.status_code == 200 && st.config_version == 16);

    // Boot-pinned listener bind_port, control bearer_token, and acme enablement changes -> 409 Conflict
    let h1, t1, ok_sp1 = base_cfg_disk[..].split_once("\"bind_port\":8080");
    assert(ok_sp1);
    let bad_port_json = str(h1, "\"bind_port\":8081", t1);
    var bad_port_cmd = state::ControlCmd { op: state::ControlOp.ReloadConfig, .. };
    assert(bad_port_cmd.config_json.try_set(bad_port_json[..]));
    assert(!state::apply_control_cmd(st, bad_port_cmd, 0, 1022, reply));
    assert(reply.status_code == 409 && st.config_version == 16);

    let h2, t2, ok_sp2 = base_cfg_disk[..].split_once("0123456789abcdef");
    assert(ok_sp2);
    let bad_tok_json = str(h2, "fedcba9876543210", t2);
    var bad_tok_cmd = state::ControlCmd { op: state::ControlOp.ReloadConfig, .. };
    assert(bad_tok_cmd.config_json.try_set(bad_tok_json[..]));
    assert(!state::apply_control_cmd(st, bad_tok_cmd, 0, 1023, reply));
    assert(reply.status_code == 409 && st.config_version == 16);
}

fn test_active_health_stepping() {
    let closed_port = pick_unused_loopback_port();

    var cfg = config::EdgeConfig { .. };
    var pool_cfg = config::PoolConfig {
        max_fails: 2,
        health_check: config::HealthCheckConfig {
            enabled:             true,
            interval_ms:         1000,
            timeout_ms:          250,
            healthy_threshold:   2,
            unhealthy_threshold: 2,
            expected_status:     200,
            ..
        },
        ..
    };
    assert(pool_cfg.name.try_set("probe-pool"));
    var tgt_cfg = config::TargetConfig { port: closed_port, weight: 1, .. };
    assert(tgt_cfg.id.try_set("h1"));
    assert(tgt_cfg.host.try_set("127.0.0.1"));
    assert(pool_cfg.targets.try_push(tgt_cfg));
    cfg.pools.push(pool_cfg);

    var st = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(st);
    assert(state::init_coordinator_state(cfg, 2000, st));
    assert(st.topology_version == 1 && st.health_version == 1);

    // Probe 1 at t=1000: connection refused -> 1/2 failures (still Up, no version bump).
    assert(!state::step_coordinator_health(st, 1000));
    assert(st.pools[0].cluster.targets[0].is_healthy);
    assert(st.pools[0].health_checker.slots[0].health.consecutive_failures == 1);
    assert(st.config_version == 1);

    // Not due at t=1500 (< interval_ms 1000).
    assert(!state::step_coordinator_health(st, 1500));
    assert(st.pools[0].health_checker.total_checks_dispatched == 1);

    // Probe 2 at t=2000: connection refused -> 2/2 failures -> trips Down & bumps config_version.
    assert(state::step_coordinator_health(st, 2000));
    assert(!st.pools[0].cluster.targets[0].is_healthy);
    assert(st.pools[0].cluster.targets[0].health_state == proxy::UpstreamHealthState.Down);
    assert(st.pools[0].cluster.circuit_open);
    assert(st.config_version == 2);
    assert(st.topology_version == 1 && st.health_version == 2);

    var prom: u8[>..] = [];
    state::render_prometheus_metrics(st, 2005, prom);
    assert(prom_has_line(prom[..], "edge_target_health{pool=\"probe-pool\",target=\"h1\"} 0", PromMatchMode.Exact));

    // Passive failure via TelemetryBatch trips a healthy target Down and bumps config_version.
    let _ = proxy::on_probe_success(st.pools[0].health_checker, st.pools[0].cluster, 0, 120);
    let _ = proxy::on_probe_success(st.pools[0].health_checker, st.pools[0].cluster, 0, 120);
    assert(st.pools[0].cluster.targets[0].is_healthy);
    let pass_fail = state::TelemetryBatch {
        worker_id:       0,
        pool_idx:        0,
        target_idx:      0,
        passive_failure: true,
        ..
    };
    state::apply_telemetry_batch(st, pass_fail, 2010);
    // Last live target is never ejected by passive failures, even past max_fails.
    assert(st.pools[0].cluster.targets[0].is_healthy);
    state::apply_telemetry_batch(st, pass_fail, 2011);
    assert(st.pools[0].cluster.targets[0].is_healthy);
    assert(st.pools[0].cluster.targets[0].fails == 0);
    assert(st.config_version == 2);
    assert(st.topology_version == 1 && st.health_version == 2);
}

fn test_disk_certs_and_snapshot_default_cert() {
    let _ = make_dir("build");
    let cert_path = "build/test_state_def.crt";
    let key_path = "build/test_state_def.key";
    let sni_cert_path = "build/test_state_sni.crt";
    let sni_key_path = "build/test_state_sni.key";
    defer {
        let _ = delete_file(cert_path);
        let _ = delete_file(key_path);
        let _ = delete_file(sni_cert_path);
        let _ = delete_file(sni_key_path);
    };

    var def_cert: u8[>..]    = [];
    var def_key:  u8[..8192] = [];
    let seed0: u8[32] = [0x11; 32];
    build_test_ed25519_pem_pair(seed0, "default.example.test", def_cert, def_key);
    assert(write_file(cert_path, def_cert[..]));
    assert(write_file(key_path, def_key[..]));

    var sni_cert: u8[>..]    = [];
    var sni_key:  u8[..8192] = [];
    let seed1: u8[32] = [0x22; 32];
    build_test_ed25519_pem_pair(seed1, "*.wild.example.test", sni_cert, sni_key);
    assert(write_file(sni_cert_path, sni_cert[..]));
    assert(write_file(sni_key_path, sni_key[..]));

    var cfg = config::EdgeConfig { .. };
    var l = config::ListenerConfig {
        name:      "https-in",
        bind_port: 8443,
        protocol:  config::ListenerProtocol.Https,
        ..
    };
    assert(l.tls.cert_file.try_set(cert_path));
    assert(l.tls.key_file.try_set(key_path));
    var sc = config::SniCertConfig { .. };
    assert(sc.domain.try_set("*.wild.example.test"));
    assert(sc.cert_file.try_set(sni_cert_path));
    assert(sc.key_file.try_set(sni_key_path));
    assert(l.sni_certs.try_push(sc));
    cfg.listeners.push(l);

    var st = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(st);
    assert(state::init_coordinator_state(cfg, 3000, st));
    assert(st.sni_certs.len == 2);
    assert(st.sni_certs[0].not_after_unix > 0);
    assert(st.sni_certs[1].not_after_unix > 0);

    var snap = state::RuntimeSnapshot { .. };
    defer state::zeroize_runtime_snapshot(snap);
    assert(state::build_runtime_snapshot(st, snap));
    let def_creds, ok_def = state::resolve_default_listener_cert(snap, 0);
    assert(ok_def && def_creds.cert_pem == def_cert[..] && def_creds.key_pem == def_key[..]);
    let wild_creds, ok_wild = server::resolve_sni_registry(snap.sni, "edge.wild.example.test");
    assert(ok_wild && wild_creds.cert_pem == sni_cert[..] && wild_creds.key_pem == sni_key[..]);

    // Missing disk cert/key paths must fail init_coordinator_state
    var missing_cfg = config::EdgeConfig { .. };
    var missing_l = config::ListenerConfig {
        name:      "https-missing",
        bind_port: 8444,
        protocol:  config::ListenerProtocol.Https,
        ..
    };
    assert(missing_l.tls.cert_file.try_set("build/nonexistent_cert_999.crt"));
    assert(missing_l.tls.key_file.try_set("build/nonexistent_key_999.key"));
    missing_cfg.listeners.push(missing_l);
    var bad_st = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(bad_st);
    assert(!state::init_coordinator_state(missing_cfg, 3000, bad_st));
}

fn fill_remaining_sni_slots_to_cap(
    st:       state::CoordinatorState&,
    cert_pem: const u8[:],
    key_pem:  const u8[:],
    count:    i64,
) {
    var dom: u8[>..] = [];
    for idx in count {
        var ev_i = state::AcmeCoordinatorEvent { kind: state::AcmeEventKind.InstallSniCert, .. };
        dom.clear();
        dom.append("host");
        idx.format_i64_dec(dom);
        dom.append(".example.test");
        assert(ev_i.domain.try_set(dom[..]));
        assert(ev_i.cert_pem.try_set(cert_pem));
        assert(ev_i.key_pem.try_set(key_pem));
        assert(state::apply_acme_event(st, ev_i));
    }
}

fn verify_sni_trailing_dot_and_overflow(st: state::CoordinatorState&, def_key: const u8[:]) {
    var bad_ev = state::AcmeCoordinatorEvent { kind: state::AcmeEventKind.InstallSniCert, .. };
    assert(bad_ev.domain.try_set("bad.example.test"));
    assert(bad_ev.cert_pem.try_set("NOT-A-VALID-CERT-PEM"));
    assert(bad_ev.key_pem.try_set(def_key));
    assert(!state::apply_acme_event(st, bad_ev));
    assert(st.sni_certs.len == 1 && server::sni_registry_count(st.sni) == 0);

    var ev_dot = state::AcmeCoordinatorEvent { kind: state::AcmeEventKind.InstallSniCert, .. };
    assert(ev_dot.domain.try_set("dup.example.test."));
    let seed_a: u8[32] = [0x41; 32];
    build_test_ed25519_pem_pair(seed_a, "dup.example.test", ev_dot.cert_pem, ev_dot.key_pem);
    assert(state::apply_acme_event(st, ev_dot));
    assert(st.sni_certs.len == 2 && server::sni_registry_count(st.sni) == 1);
    assert(st.sni_certs[1].domain[..] == "dup.example.test");

    var ev_nodot = state::AcmeCoordinatorEvent { kind: state::AcmeEventKind.InstallSniCert, .. };
    assert(ev_nodot.domain.try_set("dup.example.test"));
    let seed_b: u8[32] = [0x42; 32];
    build_test_ed25519_pem_pair(seed_b, "dup.example.test", ev_nodot.cert_pem, ev_nodot.key_pem);
    assert(state::apply_acme_event(st, ev_nodot));
    assert(st.sni_certs.len == 2 && server::sni_registry_count(st.sni) == 1);
    let resolved_dup, ok_dup = server::resolve_sni_registry(st.sni, "dup.example.test");
    assert(ok_dup && resolved_dup.cert_pem == ev_nodot.cert_pem[..]);

    let max_sni = min(state::MAX_SNI_CERT_ENTRIES - 1, server::MAX_SNI_DOMAINS);
    fill_remaining_sni_slots_to_cap(st, ev_nodot.cert_pem[..], ev_nodot.key_pem[..], max_sni - 1);
    assert(st.sni_certs.len == (max_sni + 1) && server::sni_registry_count(st.sni) == max_sni);

    let ver_before = st.config_version;
    var ev_over = state::AcmeCoordinatorEvent { kind: state::AcmeEventKind.InstallSniCert, .. };
    assert(ev_over.domain.try_set("overflow.example.test"));
    assert(ev_over.cert_pem.try_set(ev_nodot.cert_pem[..]));
    assert(ev_over.key_pem.try_set(ev_nodot.key_pem[..]));
    assert(!state::apply_acme_event(st, ev_over));
    assert(st.config_version == ver_before);
    assert(st.sni_certs.len == (max_sni + 1) && server::sni_registry_count(st.sni) == max_sni);
    let _, ok_over = server::resolve_sni_registry(st.sni, "overflow.example.test");
    assert(!ok_over);

    assert(state::apply_acme_event(st, ev_dot));
    assert(st.sni_certs.len == (max_sni + 1) && server::sni_registry_count(st.sni) == max_sni);
    state::zeroize_acme_event(bad_ev);
    state::zeroize_acme_event(ev_dot);
    state::zeroize_acme_event(ev_nodot);
    state::zeroize_acme_event(ev_over);
}

fn test_sni_trailing_dot_and_capacity_rollback() {
    let _ = make_dir("build");
    let cert_path = "build/test_cap_def.crt";
    let key_path = "build/test_cap_def.key";
    defer {
        let _ = delete_file(cert_path);
        let _ = delete_file(key_path);
    };

    var def_cert: u8[>..]    = [];
    var def_key:  u8[..8192] = [];
    let seed0: u8[32] = [0x12; 32];
    build_test_ed25519_pem_pair(seed0, "def.example.test", def_cert, def_key);
    assert(write_file(cert_path, def_cert[..]));
    assert(write_file(key_path, def_key[..]));

    var cfg = config::EdgeConfig { .. };
    var l = config::ListenerConfig {
        name:      "https-cap",
        bind_port: 8445,
        protocol:  config::ListenerProtocol.Https,
        ..
    };
    assert(l.tls.cert_file.try_set(cert_path));
    assert(l.tls.key_file.try_set(key_path));
    cfg.listeners.push(l);

    var st = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(st);
    assert(state::init_coordinator_state(cfg, 4000, st));
    assert(st.sni_certs.len == 1 && server::sni_registry_count(st.sni) == 0);
    verify_sni_trailing_dot_and_overflow(st, def_key[..]);
}

fn check_ndjson_str(root: json::Node?, key: const u8[:], want: const u8[:]) {
    let v, ok = json::as_string(json::member(root, key));
    assert(ok && v == want);
}

fn check_ndjson_i64(root: json::Node?, key: const u8[:], want: i64) {
    let v, ok = json::as_i64(json::member(root, key));
    assert(ok && v == want);
}

fn check_ndjson_proto(entry: const state::AccessLogEntry&, want_proto: const u8[:]) {
    var ndjson: u8[>..] = [];
    state::format_access_log_json_line(entry, ndjson);
    assert(ndjson.len > 0 && ndjson[ndjson.len - 1] == '\n');
    var jdoc: json::Node[>..] = [];
    var jdec: u8[>..]         = [];
    let root, err = json::parse(ndjson[..ndjson.len - 1], jdoc, jdec);
    assert(err.len == 0);
    check_ndjson_str(root, "proto", want_proto);
}

fn test_access_log_level_matrix() {
    assert(state::should_emit_access_log("debug", 200, false));
    assert(state::should_emit_access_log("info", 200, false));
    assert(!state::should_emit_access_log("warn", 200, false));
    assert(!state::should_emit_access_log("warn", 399, false));
    assert(state::should_emit_access_log("warn", 400, false));
    assert(state::should_emit_access_log("warn", 500, false));
    assert(state::should_emit_access_log("warn", 200, true));
    assert(!state::should_emit_access_log("error", 404, false));
    assert(state::should_emit_access_log("error", 500, false));
    assert(state::should_emit_access_log("error", 200, true));
}

fn test_access_log_query_strip_and_truncation() {
    assert(state::strip_query_for_access_log("/hook/endpoint?token=secret#frag") == "/hook/endpoint");
    assert(state::strip_query_for_access_log("/frag#sec?q=1") == "/frag");
    assert(state::strip_query_for_access_log("/plain/path") == "/plain/path");

    var long_uri: u8[>..] = [];
    for _ in 270 {
        long_uri.push('a');
    }
    long_uri.append("?secret=1");
    let stripped_long = state::strip_query_for_access_log(long_uri[..]);
    assert(stripped_long.len == 256 && stripped_long[0] == 'a' && stripped_long[255] == 'a');
}

fn test_access_log_ndjson_roundtrip() {
    var entry = state::AccessLogEntry {
        ts_sec:      1700000123,
        worker_id:   2,
        proto:       state::AccessLogProto.Http2,
        status_code: 404,
        latency_us:  915,
        bytes_sent:  512,
        ..
    };
    assert(entry.client_ip.try_set("2001:db8::1"));
    assert(entry.listener.try_set("https"));
    assert(entry.method.try_set("G\"E\r\nT"));
    assert(entry.path.try_set("/a\"b\r\nc"));
    assert(entry.route.try_set("r1"));
    assert(entry.pool.try_set("p1"));
    assert(entry.target.try_set("t1"));
    assert(entry.err_code.try_set("no_route"));

    var ndjson: u8[>..] = [];
    state::format_access_log_json_line(entry, ndjson);
    assert(ndjson.len > 0 && ndjson[ndjson.len - 1] == '\n');

    var jdoc: json::Node[>..] = [];
    var jdec: u8[>..]         = [];
    let root, err = json::parse(ndjson[..ndjson.len - 1], jdoc, jdec);
    assert(err.len == 0);
    check_ndjson_i64(root, "ts", 1700000123);
    check_ndjson_i64(root, "worker", 2);
    check_ndjson_str(root, "listener", "https");
    check_ndjson_str(root, "proto", "h2");
    check_ndjson_str(root, "client_ip", "2001:db8::1");
    check_ndjson_str(root, "method", "G\"E\r\nT");
    check_ndjson_str(root, "path", "/a\"b\r\nc");
    check_ndjson_i64(root, "status", 404);
    check_ndjson_i64(root, "latency_us", 915);
    check_ndjson_i64(root, "bytes", 512);
    check_ndjson_str(root, "route", "r1");
    check_ndjson_str(root, "pool", "p1");
    check_ndjson_str(root, "target", "t1");
    check_ndjson_str(root, "err", "no_route");

    entry.proto = state::AccessLogProto.Http1;
    check_ndjson_proto(entry, "h1");

    entry.proto = state::AccessLogProto.Http3;
    check_ndjson_proto(entry, "h3");
}

fn test_access_log_filtering_and_ndjson() {
    test_access_log_level_matrix();
    test_access_log_query_strip_and_truncation();
    test_access_log_ndjson_roundtrip();
}

fn make_ip_slice(list: const u8[:][:]) -> u8[..64][..16] {
    var out: u8[..64][..16] = [];
    for s in list {
        var entry: u8[..64] = [];
        assert(entry.try_set(s));
        assert(out.try_push(entry));
    }
    return out;
}

fn make_dns_update(
    pool_name: const u8[:],
    raw_ips:   const u8[:][:],
    port:      u16,
    weight:    u16,
    use_tls:   bool,
    sni_host:  const u8[:],
) -> state::DnsDiscoveryUpdate {
    var upd = state::DnsDiscoveryUpdate {
        ips:     make_ip_slice(raw_ips),
        port:    port,
        weight:  weight,
        use_tls: use_tls,
        ..
    };
    assert(upd.pool_name.try_set(pool_name));
    assert(upd.sni_host.try_set(sni_host));
    return upd;
}

fn test_dns_discovery_sync_basic(st: state::CoordinatorState&) {
    // 1. Initial add from empty pool
    let ips_1: const u8[:][1] = ["10.0.0.1"];
    let upd1 = make_dns_update("disc-pool", ips_1[..], 8081, 5, true, "svc.internal");
    assert(state::sync_discovered_pool_targets(st, upd1));
    assert(st.config_version == 2);
    let p .= st.pools[0];
    assert(p.cluster.targets.len == 1 && p.target_ids.len == 1 && p.target_stats.len == 1);
    assert(p.health_checker.slots.len == 1);
    assert(p.target_ids[0][..] == "dns:10.0.0.1");
    assert(p.cluster.targets[0].host[..] == "10.0.0.1");
    assert(p.cluster.targets[0].port == 8081 && p.cluster.targets[0].weight == 5);
    assert(p.cluster.targets[0].use_tls && p.cluster.targets[0].sni_host[..] == "svc.internal");

    // 2. Idempotent no-op (with duplicate IP in update) must NOT bump config_version
    let ips_dup: const u8[:][2] = ["10.0.0.1", "10.0.0.1"];
    let upd_dup = make_dns_update(
        "disc-pool", ips_dup[..], 8081, 5, true, "svc.internal",
    );
    assert(!state::sync_discovered_pool_targets(st, upd_dup));
    assert(st.config_version == 2);

    // 3. Scale-up to multiple IPs (IPv4 + IPv6) preserves existing target stats/health
    let tb0 = state::TelemetryBatch {
        worker_id:             0,
        pool_idx:              0,
        target_idx:            0,
        requests_delta:        11,
        active_conns_snapshot: 2,
        last_rtt_us:           150,
        ..
    };
    state::apply_telemetry_batch(st, tb0, 5001);
    let ips_up: const u8[:][3] = ["10.0.0.1", "10.0.0.2", "::1"];
    let upd_up = make_dns_update(
        "disc-pool", ips_up[..], 8081, 5, true, "svc.internal",
    );
    assert(state::sync_discovered_pool_targets(st, upd_up));
    assert(st.config_version == 3);
    assert(p.cluster.targets.len == 3 && p.health_checker.slots.len == 3);
    assert(p.target_ids[1][..] == "dns:10.0.0.2" && p.target_ids[2][..] == "dns:::1");
    assert(p.target_stats[0].requests_total == 11 && p.target_stats[0].last_rtt_us == 150);

    // 4. Reordered identical IPs are a no-op
    let ips_reord: const u8[:][3] = ["::1", "10.0.0.2", "10.0.0.1"];
    let upd_reord = make_dns_update(
        "disc-pool", ips_reord[..], 8081, 5, true, "svc.internal",
    );
    assert(!state::sync_discovered_pool_targets(st, upd_reord));
    assert(st.config_version == 3);

    // 5. Scale-down removes stale IPs while keeping remaining target's stats and probe index consistent
    let tb1 = state::TelemetryBatch {
        worker_id:             0,
        pool_idx:              0,
        target_idx:            1,
        requests_delta:        42,
        active_conns_snapshot: 3,
        last_rtt_us:           250,
        ..
    };
    state::apply_telemetry_batch(st, tb1, 5002);
    let ips_down: const u8[:][1] = ["10.0.0.2"];
    let upd_down = make_dns_update("disc-pool", ips_down[..], 8081, 5, true, "svc.internal");
    assert(state::sync_discovered_pool_targets(st, upd_down));
    assert(st.config_version == 4);
    assert(p.cluster.targets.len == 1 && p.target_ids.len == 1 && p.target_stats.len == 1);
    assert(p.health_checker.slots.len == 1 && p.health_checker.slots[0].target_idx == 0);
    assert(p.target_ids[0][..] == "dns:10.0.0.2");
    assert(p.target_stats[0].requests_total == 42 && p.target_stats[0].last_rtt_us == 250);
    assert(p.target_stats[0].active_conns == 3 && p.stats.active_conns == 3);

    // 6. Empty DNS fail-safe preserves live targets without bumping version
    var upd_empty = state::DnsDiscoveryUpdate { port: 8081, weight: 5, use_tls: true, .. };
    assert(upd_empty.pool_name.try_set("disc-pool"));
    assert(upd_empty.sni_host.try_set("svc.internal"));
    assert(!state::sync_discovered_pool_targets(st, upd_empty));
    assert(st.config_version == 4 && p.cluster.targets.len == 1);

    // 7. Unknown pool is ignored
    let ips_miss: const u8[:][1] = ["10.0.0.9"];
    let upd_missing = make_dns_update("no-such-pool", ips_miss[..], 8081, 5, false, "");
    assert(!state::sync_discovered_pool_targets(st, upd_missing));
    assert(st.config_version == 4);
}

fn test_dns_discovery_sync_mixed_and_cap() {
    var cfg_json: u8[>..] = [];
    cfg_json.append("{\"listeners\":[{\"name\":\"http-in\",\"bind_host\":\"127.0.0.1\",");
    cfg_json.append("\"bind_port\":8080,\"protocol\":\"http\"}],");
    cfg_json.append("\"control\":{\"bearer_token\":\"0123456789abcdef\"},");
    cfg_json.append("\"pools\":[{\"name\":\"mixed\",\"discovery\":{\"enabled\":true,");
    cfg_json.append("\"hostname\":\"svc.internal\",\"port\":9001,\"interval_ms\":1000},");
    cfg_json.append("\"targets\":[{\"id\":\"static-1\",\"host\":\"127.0.0.1\",\"port\":19001}]}],");
    cfg_json.append("\"routes\":[{\"name\":\"root\",\"host\":\"*\",\"path_prefix\":\"/\",\"pool\":\"mixed\"}]}");
    var cfg = config::EdgeConfig { .. };
    assert(config::parse_config_json(cfg_json[..], cfg) && config::validate_config(cfg));

    var st = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(st);
    assert(state::init_coordinator_state(cfg, 6000, st));
    assert(st.pools[0].discovery.enabled);

    // Sync adds DNS targets alongside static-1, leaving static-1 untouched
    let ips_m1: const u8[:][2] = ["10.1.0.1", "10.1.0.2"];
    let upd1 = make_dns_update("mixed", ips_m1[..], 9001, 1, false, "");
    assert(state::sync_discovered_pool_targets(st, upd1));
    assert(st.pools[0].cluster.targets.len == 3);
    assert(st.pools[0].target_ids[0][..] == "static-1");
    assert(st.pools[0].target_ids[1][..] == "dns:10.1.0.1");
    assert(st.pools[0].target_ids[2][..] == "dns:10.1.0.2");

    // Port change replaces DNS targets while preserving static-1
    let ips_m2: const u8[:][1] = ["10.1.0.1"];
    let upd_port = make_dns_update("mixed", ips_m2[..], 9002, 1, false, "");
    assert(state::sync_discovered_pool_targets(st, upd_port));
    assert(st.pools[0].cluster.targets.len == 2);
    assert(st.pools[0].target_ids[0][..] == "static-1");
    assert(st.pools[0].target_ids[1][..] == "dns:10.1.0.1");
    assert(st.pools[0].cluster.targets[1].port == 9002);

    // Capacity cap: 1 static + 16 DNS IPs caps cleanly at MAX_TARGETS_PER_POOL (16)
    var ips16: u8[..64][..16] = [];
    for idx in 16 {
        var ip: u8[..64] = [];
        assert(ip.try_set("10.2.0."));
        (idx + 1).format_i64_dec(ip);
        assert(ips16.try_push(ip));
    }
    var upd_cap = state::DnsDiscoveryUpdate {
        ips:    ips16,
        port:   9002,
        weight: 1,
        ..
    };
    assert(upd_cap.pool_name.try_set("mixed"));
    assert(state::sync_discovered_pool_targets(st, upd_cap));
    assert(st.pools[0].cluster.targets.len == config::MAX_TARGETS_PER_POOL);
    assert(st.pools[0].target_ids[0][..] == "static-1");
}

fn test_dns_discovery_sync() {
    var cfg_json: u8[>..] = [];
    cfg_json.append("{\"listeners\":[{\"name\":\"http-in\",\"bind_host\":\"127.0.0.1\",");
    cfg_json.append("\"bind_port\":8080,\"protocol\":\"http\"}],");
    cfg_json.append("\"control\":{\"bearer_token\":\"0123456789abcdef\"},");
    cfg_json.append("\"pools\":[{\"name\":\"disc-pool\",\"discovery\":{\"enabled\":true,");
    cfg_json.append("\"hostname\":\"backend.internal\",\"port\":8081,\"interval_ms\":1000,");
    cfg_json.append("\"weight\":5,\"use_tls\":true,\"sni_host\":\"svc.internal\"},\"targets\":[]}],");
    cfg_json.append("\"routes\":[{\"name\":\"root\",\"host\":\"*\",\"path_prefix\":\"/\",\"pool\":\"disc-pool\"}]}");
    var cfg = config::EdgeConfig { .. };
    assert(config::parse_config_json(cfg_json[..], cfg) && config::validate_config(cfg));

    var st = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(st);
    assert(state::init_coordinator_state(cfg, 5000, st));
    assert(st.pools[0].discovery.enabled && st.pools[0].cluster.targets.len == 0);

    // ReloadConfig with empty-target discovery pool keeps discovery config & builds empty-target snapshot
    var reply = state::ControlReply { .. };
    var reload_cmd = state::ControlCmd { op: state::ControlOp.ReloadConfig, .. };
    assert(reload_cmd.config_json.try_set(cfg_json[..]));
    assert(state::apply_control_cmd(st, reload_cmd, 0, 5000, reply));
    assert(reply.status_code == 200 && st.pools[0].discovery.enabled);
    st.config_version = 1;

    var snap = state::RuntimeSnapshot { .. };
    defer state::zeroize_runtime_snapshot(snap);
    assert(state::build_runtime_snapshot(st, snap));
    assert(snap.pools[0].cluster.targets.len == 0);

    test_dns_discovery_sync_basic(st);
    test_dns_discovery_sync_mixed_and_cap();
}

fn test_dns_discovery_hostname_guard() {
    gateway::drain_stale_dns_updates();
    defer gateway::drain_stale_dns_updates();

    var cfg_json: u8[>..] = [];
    cfg_json.append("{\"listeners\":[{\"name\":\"http-in\",\"bind_host\":\"127.0.0.1\",");
    cfg_json.append("\"bind_port\":8080,\"protocol\":\"http\"}],");
    cfg_json.append("\"control\":{\"bearer_token\":\"0123456789abcdef\"},");
    cfg_json.append("\"pools\":[{\"name\":\"disc-pool\",\"discovery\":{\"enabled\":true,");
    cfg_json.append("\"hostname\":\"backend.internal\",\"port\":8081,\"interval_ms\":1000,");
    cfg_json.append("\"weight\":5,\"use_tls\":true,\"sni_host\":\"svc.internal\"},\"targets\":[]}],");
    cfg_json.append("\"routes\":[{\"name\":\"root\",\"host\":\"*\",\"path_prefix\":\"/\",\"pool\":\"disc-pool\"}]}");
    var cfg = config::EdgeConfig { .. };
    assert(config::parse_config_json(cfg_json[..], cfg) && config::validate_config(cfg));

    var st = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(st);
    assert(state::init_coordinator_state(cfg, 7000, st));

    let ips_ok: const u8[:][1] = ["10.7.0.1"];
    var upd_match = make_dns_update("disc-pool", ips_ok[..], 8081, 5, true, "svc.internal");
    assert(upd_match.hostname.try_set("BACKEND.INTERNAL"));
    assert(gateway::is_dns_update_matching_pool(st, upd_match));

    var upd_stale = make_dns_update("disc-pool", ips_ok[..], 8081, 5, true, "svc.internal");
    assert(upd_stale.hostname.try_set("old-backend.internal"));
    assert(!gateway::is_dns_update_matching_pool(st, upd_stale));

    var upd_empty_host = make_dns_update("disc-pool", ips_ok[..], 8081, 5, true, "svc.internal");
    assert(!gateway::is_dns_update_matching_pool(st, upd_empty_host));

    // Reload changing only discovery.hostname must drop queued stale updates for old hostname
    let h_cfg, t_cfg, ok_split = cfg_json[..].split_once("backend.internal");
    assert(ok_split);
    let reload_json = str(h_cfg, "reloaded.internal", t_cfg);
    var reply = state::ControlReply { .. };
    var reload_cmd = state::ControlCmd { op: state::ControlOp.ReloadConfig, .. };
    assert(reload_cmd.config_json.try_set(reload_json[..]));
    assert(state::apply_control_cmd(st, reload_cmd, 0, 7001, reply) && reply.status_code == 200);

    let ver_after_reload = st.config_version;
    var stale_queued = make_dns_update("disc-pool", ips_ok[..], 8081, 5, true, "svc.internal");
    assert(stale_queued.hostname.try_set("backend.internal"));
    assert(qput(stale_queued));
    assert(!gateway::drain_coordinator_dns_updates(st));
    assert(st.config_version == ver_after_reload);
    assert(st.pools[0].cluster.targets.len == 0);

    let ips_fresh: const u8[:][1] = ["10.7.0.2"];
    var fresh_queued = make_dns_update("disc-pool", ips_fresh[..], 8081, 5, true, "svc.internal");
    assert(fresh_queued.hostname.try_set("reloaded.internal"));
    assert(qput(fresh_queued));
    assert(gateway::drain_coordinator_dns_updates(st));
    assert(st.config_version == ver_after_reload + 1);
    assert(st.pools[0].cluster.targets.len == 1);
    assert(st.pools[0].cluster.targets[0].host[..] == "10.7.0.2");
}

fn test_passive_fail_recovery_and_outlier_guard() {
    var js: u8[>..] = [];
    js.append("{\"listeners\":[{\"name\":\"http-in\",\"bind_host\":\"127.0.0.1\",");
    js.append("\"bind_port\":8080,\"protocol\":\"http\"}],");
    js.append("\"control\":{\"bearer_token\":\"0123456789abcdef\"},");
    js.append("\"pools\":[{\"name\":\"p-plain\",\"max_fails\":3,\"health_check\":{\"enabled\":false},");
    js.append("\"targets\":[{\"id\":\"t1\",\"host\":\"127.0.0.1\",\"port\":18081},");
    js.append("{\"id\":\"t1b\",\"host\":\"127.0.0.1\",\"port\":18083}]},");
    js.append("{\"name\":\"p-out\",\"max_fails\":3,\"health_check\":{\"enabled\":false},");
    js.append("\"outlier_detection\":{\"enabled\":true,\"consecutive_5xx\":3},");
    js.append("\"targets\":[{\"id\":\"t2\",\"host\":\"127.0.0.1\",\"port\":18082}]}],");
    js.append("\"routes\":[{\"name\":\"r\",\"host\":\"*\",\"path_prefix\":\"/\",\"pool\":\"p-plain\"}]}");
    var cfg = config::EdgeConfig { .. };
    assert(config::parse_config_json(js[..], cfg) && config::validate_config(cfg));

    var st = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(st);
    assert(state::init_coordinator_state(cfg, 9000, st));

    let fail_out = state::TelemetryBatch {
        worker_id: 0, pool_idx: 1, target_idx: 0, passive_failure: true, ..
    };
    for _ in 3 {
        state::apply_telemetry_batch(st, fail_out, 9001);
    }
    assert(st.pools[1].cluster.targets[0].is_healthy);

    let fail_plain = state::TelemetryBatch {
        worker_id: 0, pool_idx: 0, target_idx: 0, passive_failure: true, ..
    };
    for _ in 3 {
        state::apply_telemetry_batch(st, fail_plain, 9002);
    }
    assert(!st.pools[0].cluster.targets[0].is_healthy);
    assert(st.pools[0].cluster.targets[0].health_state == proxy::UpstreamHealthState.Down);
    assert(st.pools[0].cluster.targets[0].ejected_until_ms == 0);

    // First tick arms the 10s passive recovery window; remains Down until 11000ms.
    assert(!state::step_coordinator_health(st, 1000));
    assert(st.pools[0].cluster.targets[0].ejected_until_ms == 11000);
    assert(!state::step_coordinator_health(st, 10999));
    assert(st.pools[0].cluster.targets[0].health_state == proxy::UpstreamHealthState.Down);

    // At 11000ms transitions Down -> Probing and bumps config_version.
    let ver_before = st.config_version;
    assert(state::step_coordinator_health(st, 11000));
    assert(st.pools[0].cluster.targets[0].health_state == proxy::UpstreamHealthState.Probing);
    assert(st.config_version == ver_before + 1);

    // A 2xx telemetry delta while Probing promotes target back to Up.
    let ok_batch = state::TelemetryBatch {
        worker_id: 0, pool_idx: 0, target_idx: 0, status_2xx_delta: 1, ..
    };
    state::apply_telemetry_batch(st, ok_batch, 9012);
    assert(st.pools[0].cluster.targets[0].is_healthy);
    assert(st.pools[0].cluster.targets[0].health_state == proxy::UpstreamHealthState.Up);
    assert(st.config_version == ver_before + 2);
}

fn main() {
    test_spsc_framed_messaging();
    test_spsc_slab_pool_discard_and_capacity();
    test_control_mutations_and_metrics();
    test_active_health_stepping();
    test_disk_certs_and_snapshot_default_cert();
    test_sni_trailing_dot_and_capacity_rollback();
    test_access_log_filtering_and_ndjson();
    test_dns_discovery_sync();
    test_dns_discovery_hostname_guard();
    test_passive_fail_recovery_and_outlier_guard();
    print("EDGE_STATE_OK\n");
}
