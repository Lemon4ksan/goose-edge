// SPDX-License-Identifier: Apache-2.0
// RUN: goose build --offline -O0 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s
// CHECK: SPEEDUP_FEATURES_OK

import std;
import os;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import cli from "Lemon4ksan/goose-cli@v0.1.0";
import goose_path from "Lemon4ksan/goose-path@v0.1.0";
import wing from "github.com/Lemon4ksan/goose-wing@v0.8.0";
import edge from "../..";

namespace client = wing_client;
namespace core = wing_core;
namespace http = wing_http;
namespace proxy = wing_proxy;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

struct AlpnMockBridge {
    install_count: i32       = 0,
    installed_dom: u8[..255] = [],
}

fn wing_client::acme_publish_http01(b: AlpnMockBridge&, token: const u8[:], key_auth: const u8[:]) -> bool {
    return false;
}

fn wing_client::acme_clear_http01(b: AlpnMockBridge&, token: const u8[:]) {}

fn acme_mgr::acme_publish_tls_alpn01(
    b:        AlpnMockBridge&,
    domain:   const u8[:],
    cert_pem: const u8[:],
    key_pem:  const u8[:],
) -> bool {
    return false;
}

fn acme_mgr::acme_clear_tls_alpn01(b: AlpnMockBridge&, domain: const u8[:]) {}

fn acme_mgr::acme_install_sni_cert(
    b:        AlpnMockBridge&,
    domain:   const u8[:],
    cert_pem: const u8[:],
    key_pem:  const u8[:],
) -> bool {
    b.install_count += 1;
    return b.installed_dom.try_set(domain);
}

fn test_proxy_v2_roundtrip_and_errors() {
    var hdr4: u8[..128] = [];
    assert(dataplane::encode_proxy_protocol_v2("203.0.113.42", 443, hdr4));
    var out = dataplane::ProxyV2Header { .. };
    assert(dataplane::parse_proxy_protocol_v2(hdr4[..], out) == dataplane::ProxyV2ParseStatus.Ok);
    assert(out.command == dataplane::ProxyV2Command.Proxy);
    assert(out.has_addr && out.src_ip[..] == "203.0.113.42" && out.dst_port == 443);
    assert(out.consumed == hdr4.len);

    // Truncated -> NeedMore
    assert(dataplane::parse_proxy_protocol_v2(hdr4[..10], out) == dataplane::ProxyV2ParseStatus.NeedMore);

    // Corrupt signature -> Invalid
    var bad = hdr4;
    bad[0] = 0x58;
    assert(dataplane::parse_proxy_protocol_v2(bad[..], out) == dataplane::ProxyV2ParseStatus.Invalid);

    // DGRAM protocol over TCP listener -> Invalid (reject protocol smuggling).
    var dgram = hdr4;
    dgram[13] = 0x12;
    assert(dataplane::parse_proxy_protocol_v2(dgram[..], out) == dataplane::ProxyV2ParseStatus.Invalid);

    // IPv6 roundtrip
    var hdr6: u8[..128] = [];
    assert(dataplane::encode_proxy_protocol_v2("2001:db8::42", 8443, hdr6));
    assert(dataplane::parse_proxy_protocol_v2(hdr6[..], out) == dataplane::ProxyV2ParseStatus.Ok);
    assert(out.has_addr && out.dst_port == 8443 && out.consumed == hdr6.len);
}

fn test_large_http1_limits_spill() {
    var req: u8[>..] = [];
    req.append("GET /echo/");
    for _ in 2994 {
        req.push('u');
    }
    req.append(" HTTP/1.1\r\nHost: dev.example.com\r\nCookie: c=");
    for _ in 16382 {
        req.push('b');
    }
    req.append("\r\nX-Big: ");
    for _ in 5000 {
        req.push('v');
    }
    req.append("\r\nConnection: keep-alive\r\n\r\n");

    var head = dataplane::ProxyRequestHead { .. };
    var arena = http::OverflowArena { .. };
    var body_off: i64 = 0;
    let rc = dataplane::parse_http1_request_head_spill(
        req[..], 65536, "127.0.0.1", true, head, arena, body_off, 8192, 32768,
    );
    assert(rc == dataplane::H1_PARSE_OK);
    assert(head.uri.len == 3000);
    assert(body_off == req.len);
    assert(head.norm_host[..] == "dev.example.com");
}

fn test_sni_passthrough_matcher() {
    var routes: config::SniPassthroughRoute[..4] = [];
    var r1 = config::SniPassthroughRoute { proxy_protocol_v2: true, .. };
    assert(r1.listener_name.try_set("https-main"));
    assert(r1.domain.try_set("passthrough.example.com"));
    assert(r1.pool.try_set("pt-origin"));
    assert(routes.try_push(r1));

    var r2 = config::SniPassthroughRoute { proxy_protocol_v2: false, .. };
    assert(r2.listener_name.try_set("https-main"));
    assert(r2.domain.try_set("*.wild.example.com"));
    assert(r2.pool.try_set("wild-origin"));
    assert(routes.try_push(r2));

    assert(router::match_sni_passthrough_route(routes[..], "https-main", "passthrough.example.com") == 0);
    assert(router::match_sni_passthrough_route(routes[..], "https-main", "sub.wild.example.com") == 1);
    assert(router::match_sni_passthrough_route(routes[..], "https-main", "other.example.com") == -1);
    assert(router::match_sni_passthrough_route(routes[..], "other-listener", "passthrough.example.com") == -1);
}

fn test_sni_host_421_policy() {
    var snap = state::RuntimeSnapshot { .. };
    var lcfg = config::ListenerConfig {
        protocol:        config::ListenerProtocol.Https,
        strict_sni_host: true,
        ..
    };
    assert(dataplane::validate_sni_host_match(snap, lcfg, "dev.example.com", "dev.example.com"));
    assert(dataplane::validate_sni_host_match(snap, lcfg, "dev.example.com", "DEV.EXAMPLE.COM:443"));
    assert(!dataplane::validate_sni_host_match(snap, lcfg, "dev.example.com", "other.example.com"));
}

fn test_acme_tls_alpn01_cert_gen() {
    var cert_pem: u8[>..] = [];
    var key_pem:  u8[>..] = [];
    assert(acme_mgr::build_tls_alpn01_cert_pem("alpn.example.test", "token.thumbprint", 1704067200, cert_pem, key_pem));
    assert(cert_pem.len > 100 && key_pem.len > 60);
    var parsed = tls::ServerHandshakeConfig { .. };
    defer tls::release_server_credentials(parsed);
    assert(tls::load_server_credentials_pem(cert_pem[..], key_pem[..], parsed));

    // Verify reconcile_acme_domains_alpn handles disabled configs, >32 extra domains, and cached certs.
    let store_dir = "tmp_speedup_alpn_test";
    defer {
        let _ = delete_file("tmp_speedup_alpn_test/extra33.example.test.fullchain.pem");
        let _ = delete_file("tmp_speedup_alpn_test/extra33.example.test.key.pem");
        let _ = delete_dir(store_dir);
    };
    var extra_doms: u8[..255][1] = [[]];
    assert(extra_doms[0].try_set("extra33.example.test"));

    var sess = client::new_session(client::Config { timeout_ms: 1000, .. });
    defer sess.close();
    var bridge = AlpnMockBridge { .. };

    var off_cfg = config::AcmeConfig { enabled: false, .. };
    assert(acme_mgr::reconcile_acme_domains_alpn(off_cfg, extra_doms[..], sess, 1704067200, bridge) == 0);

    var alpn_cert: u8[>..] = [];
    var alpn_key:  u8[>..] = [];
    assert(acme_mgr::build_tls_alpn01_cert_pem("extra33.example.test", "t2.thumb", 1704067200, alpn_cert, alpn_key));
    assert(acme_mgr::save_domain_cert_atomic(store_dir, "extra33.example.test", alpn_cert[..], alpn_key[..]));

    var on_cfg = config::AcmeConfig {
        enabled:           true,
        directory_url:     "https://127.0.0.1:9443/dir",
        contact_email:     "ops@example.test",
        renew_before_days: 0,
        accept_tos:        true,
        challenge_type:    config::AcmeChallengeType.TlsAlpn01,
        ..
    };
    assert(on_cfg.storage_dir.try_set(store_dir));
    assert(acme_mgr::reconcile_acme_domains_alpn(on_cfg, extra_doms[..], sess, 1704067200, bridge) == 0);
    assert(bridge.install_count == 1 && bridge.installed_dom[..] == "extra33.example.test");
}

fn test_config_40_sni_and_speedup_knobs() {
    var js: u8[>..] = [];
    js.append("{\"listeners\":[{\"name\":\"https\",\"bind_host\":\"127.0.0.1\",\"bind_port\":8443,");
    js.append("\"protocol\":\"https\",\"accept_proxy_protocol_v2\":true,\"strict_sni_host\":true,");
    js.append("\"tls_min_version\":\"1.2\",\"tls_enable_mlkem\":true,");
    js.append("\"tls\":{\"cert_file\":\"/c.pem\",\"key_file\":\"/k.pem\"},\"sni_certs\":[");
    for i in 40 {
        if i > 0 {
            js.push(',');
        }
        js.append("{\"domain\":\"d");
        i.format_i64_dec(js);
        js.append(".example.com\",\"cert_file\":\"/c.pem\",\"key_file\":\"/k.pem\"}");
    }
    js.append("]}],\"control\":{\"bind_host\":\"127.0.0.1\",\"bind_port\":9090,");
    js.append("\"bearer_token\":\"0123456789abcdef0123456789abcdef\"},");
    js.append("\"acme\":{\"enabled\":false,\"challenge_type\":\"tls-alpn-01\"},");
    js.append("\"pools\":[{\"name\":\"p\",\"targets\":[{\"id\":\"t1\",\"host\":\"127.0.0.1\",\"port\":8080}]}],");
    js.append("\"routes\":[{\"name\":\"r\",\"host\":\"*\",\"path_prefix\":\"/\",\"pool\":\"p\"}],");
    js.append("\"sni_passthrough\":[{\"listener_name\":\"https\",\"domain\":\"pt.example.com\",");
    js.append("\"pool\":\"p\",\"proxy_protocol_v2\":true}],");
    js.append("\"runtime\":{\"workers\":2,\"max_header_bytes\":65536,\"max_uri_bytes\":8192,");
    js.append("\"max_header_value_bytes\":32768,\"min_body_rate_bps\":512,\"body_rate_window_ms\":10000,");
    js.append("\"max_body_timeout_ms\":20000,\"early_response_drain_bytes\":1048576,");
    js.append("\"compression\":{\"enabled\":true,\"gzip\":true,\"zstd\":true,\"min_bytes\":1024,\"level\":3}}}");

    var cfg = config::EdgeConfig { .. };
    assert(config::parse_config_json(js[..], cfg));
    assert(config::validate_config(cfg));
    assert(cfg.listeners[0].sni_certs.len == 32);
    assert(cfg.extra_sni_certs.len == 8);
    assert(cfg.sni_passthrough.len == 1);
    assert(cfg.listeners[0].accept_proxy_protocol_v2);
    assert(cfg.listeners[0].tls_min_version == tls::TlsMinVersion.Tls12);
    assert(cfg.acme.challenge_type == config::AcmeChallengeType.TlsAlpn01);
    assert(cfg.runtime.compression.enabled && cfg.runtime.compression.gzip && cfg.runtime.compression.zstd);
}

fn pq_pump_tls(src: tls::TlsEndpoint&, dst: tls::TlsEndpoint&) {
    var buf: u8[16384] = [0; 16384];
    while true {
        let n, st_d = tls::tls_endpoint_drain_wire(src, buf[..]);
        assert(st_d == tls::TlsBackendStatus.Ok);
        if n <= 0 { break; }
        let fed, st_f = tls::tls_endpoint_feed_wire(dst, buf[..n]);
        assert(st_f == tls::TlsBackendStatus.Ok && fed == n);
    }
}

fn pq_complete_edge_handshake(
    cli:      tls::TlsEndpoint&,
    srv:      tls::TlsEndpoint&,
    cert_pem: const u8[:],
    key_pem:  const u8[:],
) {
    var cred_loaded = false;
    for _ in 16 {
        let cs = tls::tls_endpoint_step_handshake(cli);
        assert(cs == tls::TlsBackendStatus.Ok || cs == tls::TlsBackendStatus.WantRead);
        pq_pump_tls(cli, srv);
        var ss = tls::tls_endpoint_step_handshake(srv);
        if ss == tls::TlsBackendStatus.NeedSniCredentials {
            assert(!cred_loaded);
            assert(tls::tls_endpoint_set_server_credentials_pem(srv, cert_pem, key_pem) == tls::TlsBackendStatus.Ok);
            cred_loaded = true;
            ss = tls::tls_endpoint_step_handshake(srv);
        }
        assert(ss == tls::TlsBackendStatus.Ok || ss == tls::TlsBackendStatus.WantRead);
        pq_pump_tls(srv, cli);
        if tls::tls_endpoint_is_established(cli) && tls::tls_endpoint_is_established(srv) {
            break;
        }
    }
    assert(tls::tls_endpoint_is_established(cli) && tls::tls_endpoint_is_established(srv));
}

fn test_pq_hybrid_config_and_snapshot() {
    var cert_pem: u8[>..] = [];
    var key_pem:  u8[>..] = [];
    assert(acme_mgr::build_tls_alpn01_cert_pem("pq-edge.example.test", "pq.thumb", 1704067200, cert_pem, key_pem));
    let cert_path = "tmp_pq_edge_cfg.crt";
    let key_path = "tmp_pq_edge_cfg.key";
    defer {
        let _ = delete_file(cert_path);
        let _ = delete_file(key_path);
    };
    assert(write_file(cert_path, cert_pem[..]) && write_file(key_path, key_pem[..]));

    var js: u8[>..] = [];
    js.append("{\"listeners\":[{\"name\":\"pq-https\",\"bind_host\":\"127.0.0.1\",\"bind_port\":8443,");
    js.append("\"protocol\":\"https\",\"tls_enable_mlkem\":true,\"tls_require_mlkem\":true,");
    js.append("\"tls_backend\":\"pure\",\"tls\":{\"cert_file\":\"tmp_pq_edge_cfg.crt\",");
    js.append("\"key_file\":\"tmp_pq_edge_cfg.key\"}}],\"control\":{\"bind_host\":\"127.0.0.1\",");
    js.append("\"bind_port\":9090,\"bearer_token\":\"0123456789abcdef0123456789abcdef\"},");
    js.append("\"pools\":[{\"name\":\"p\",\"targets\":[{\"id\":\"t1\",\"host\":\"127.0.0.1\",\"port\":8080}]}],");
    js.append("\"routes\":[{\"name\":\"r\",\"host\":\"*\",\"path_prefix\":\"/\",\"pool\":\"p\"}]}");

    var cfg = config::EdgeConfig { .. };
    assert(config::parse_config_json(js[..], cfg));
    assert(config::validate_config(cfg));
    assert(cfg.listeners[0].tls_backend == config::TlsBackendPolicy.Pure);
    assert(cfg.listeners[0].tls_require_mlkem && cfg.listeners[0].tls_enable_mlkem);

    var st = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(st);
    assert(state::init_coordinator_state(cfg, 4000, st));
    var snap = state::RuntimeSnapshot { .. };
    var snap_dec = state::RuntimeSnapshot { .. };
    defer state::zeroize_runtime_snapshot(snap);
    defer state::zeroize_runtime_snapshot(snap_dec);
    assert(state::build_runtime_snapshot(st, snap));
    var wire: u8[>..] = [];
    assert(state::encode_runtime_snapshot(snap, wire));
    assert(state::decode_runtime_snapshot(wire[..], snap_dec));
    assert(snap_dec.listeners[0].tls_backend == config::TlsBackendPolicy.Pure);
    assert(snap_dec.listeners[0].tls_require_mlkem && snap_dec.listeners[0].tls_enable_mlkem);

    // Reject unknown tls_backend and contradictory tls_require_mlkem && !tls_enable_mlkem.
    var bad_backend_js: u8[>..] = [];
    bad_backend_js.append("{\"listeners\":[{\"name\":\"b\",\"bind_host\":\"127.0.0.1\",\"bind_port\":8443,");
    bad_backend_js.append("\"protocol\":\"https\",\"tls_backend\":\"unknown\",");
    bad_backend_js.append("\"tls\":{\"cert_file\":\"tmp_pq_edge_cfg.crt\",\"key_file\":\"tmp_pq_edge_cfg.key\"}}],");
    bad_backend_js.append("\"control\":{\"bind_host\":\"127.0.0.1\",\"bind_port\":9090,");
    bad_backend_js.append("\"bearer_token\":\"0123456789abcdef0123456789abcdef\"},");
    bad_backend_js.append("\"pools\":[{\"name\":\"p\",\"targets\":[{\"id\":\"t1\",\"host\":\"127.0.0.1\",\"port\":8080}]}],");
    bad_backend_js.append("\"routes\":[{\"name\":\"r\",\"host\":\"*\",\"path_prefix\":\"/\",\"pool\":\"p\"}]}");
    var bad_cfg = config::EdgeConfig { .. };
    assert(!config::parse_config_json(bad_backend_js[..], bad_cfg));

    cfg.listeners[0].tls_enable_mlkem = false;
    cfg.listeners[0].tls_require_mlkem = true;
    assert(!config::validate_config(cfg));
}

fn test_pq_hybrid_dataplane_endpoints() {
    var scratch = tls::TlsBackendConfig { enable_pq_hybrid: true, .. };
    assert(scratch.allowed_groups.try_push(rfc::GROUP_X25519_MLKEM768));
    dataplane_internal::reset_worker_tls_cfg_scratch(scratch);
    assert(!scratch.enable_pq_hybrid);
    assert(scratch.allowed_groups.len == 0);

    var cert_pem: u8[>..] = [];
    var key_pem:  u8[>..] = [];
    assert(acme_mgr::build_tls_alpn01_cert_pem("pq-edge.example.test", "pq.thumb", 1704067200, cert_pem, key_pem));

    var w = dataplane::WorkerRuntime { force_pure_tls: false, upstream_insecure_skip_verify: true, .. };
    defer dataplane_internal::release_worker_tls_ctxs(w);

    var snap = state::RuntimeSnapshot { .. };
    defer state::zeroize_runtime_snapshot(snap);
    var l = config::ListenerConfig {
        name:              "pq-pure",
        bind_host:         "127.0.0.1",
        bind_port:         8443,
        protocol:          config::ListenerProtocol.Https,
        tls_enable_mlkem:  true,
        tls_require_mlkem: true,
        tls_backend:       config::TlsBackendPolicy.Pure,
        ..
    };
    assert(l.alpn_protocols.try_push("http/1.1"));
    snap.listeners.push(l);

    // Fail closed if OpenSSL override is forced while ML-KEM is required on pre-3.5 OpenSSL.
    if !tls::tls_openssl_supports_mlkem() {
        snap.listeners[0].tls_backend = config::TlsBackendPolicy.OpenSsl;
        var fail_srv, ok_fail = dataplane_internal::open_server_tls_for_slot(w, snap, 0);
        assert(!ok_fail);
        tls::tls_endpoint_close(fail_srv);
    }

    // Auto + tls_require_mlkem negotiates X25519MLKEM768 end-to-end (PureGoose fallback when OpenSSL < 3.5).
    snap.listeners[0].tls_backend = config::TlsBackendPolicy.Auto;
    var srv, ok_srv = dataplane_internal::open_server_tls_for_slot(w, snap, 0);
    assert(ok_srv);
    defer tls::tls_endpoint_close(srv);

    w.force_pure_tls = true;
    let target = proxy::UpstreamTarget {
        host:     "pq-edge.example.test",
        port:     8443,
        sni_host: "pq-edge.example.test",
        use_tls:  true,
        ..
    };
    var cli, ok_cli = dataplane_internal::open_client_tls_for_target(w, target);
    assert(ok_cli);
    defer tls::tls_endpoint_close(cli);

    pq_complete_edge_handshake(cli, srv, cert_pem[..], key_pem[..]);
    assert(tls::tls_endpoint_selected_group(cli) == rfc::GROUP_X25519_MLKEM768);
    assert(tls::tls_endpoint_selected_group(srv) == rfc::GROUP_X25519_MLKEM768);
}

fn build_test_ch_msg(sni: const u8[:], pad_len: i64, out: u8[>..]&) {
    out.clear();
    let sni_list_len = 3 + sni.len;
    let ext_sni_len = 2 + sni_list_len;
    let pad_ext_total = if pad_len > 0 { 4 + pad_len } else { 0 };
    let exts_len = 4 + ext_sni_len + pad_ext_total;
    let body_len = 2 + 32 + 1 + 4 + 2 + 2 + exts_len;
    out.push(0x01);
    out.push(((body_len >> 16) & 0xFF) as u8);
    out.push(((body_len >> 8) & 0xFF) as u8);
    out.push((body_len & 0xFF) as u8);
    out.push(0x03);
    out.push(0x03);
    for _ in 32 { out.push(0x11); }
    out.push(0x00);
    out.push(0x00);
    out.push(0x02);
    out.push(0x13);
    out.push(0x01);
    out.push(0x01);
    out.push(0x00);
    out.push(((exts_len >> 8) & 0xFF) as u8);
    out.push((exts_len & 0xFF) as u8);
    out.push(0x00);
    out.push(0x00);
    out.push(((ext_sni_len >> 8) & 0xFF) as u8);
    out.push((ext_sni_len & 0xFF) as u8);
    out.push(((sni_list_len >> 8) & 0xFF) as u8);
    out.push((sni_list_len & 0xFF) as u8);
    out.push(0x00);
    out.push(((sni.len >> 8) & 0xFF) as u8);
    out.push((sni.len & 0xFF) as u8);
    out.append(sni);
    if pad_len > 0 {
        out.push(0x00);
        out.push(0x15);
        out.push(((pad_len >> 8) & 0xFF) as u8);
        out.push((pad_len & 0xFF) as u8);
        for _ in pad_len { out.push(0x00); }
    }
}

fn push_test_tls_record(frag: const u8[:], out: u8[>..]&) {
    out.push(0x16);
    out.push(0x03);
    out.push(0x01);
    out.push(((frag.len >> 8) & 0xFF) as u8);
    out.push((frag.len & 0xFF) as u8);
    out.append(frag);
}

fn test_trusted_proxy_and_client_hello_reasm() {
    var empty_tp: u8[..64][..4] = [];
    assert(!dataplane_internal::is_trusted_proxy_peer(empty_tp[..], "127.0.0.1"));
    var tp: u8[..64][..4] = [];
    assert(tp.try_push("127.0.0.1/32"));
    assert(tp.try_push("::1/128"));
    assert(dataplane_internal::is_trusted_proxy_peer(tp[..], "127.0.0.1"));
    assert(!dataplane_internal::is_trusted_proxy_peer(tp[..], "127.0.0.2"));
    assert(dataplane_internal::is_trusted_proxy_peer(tp[..], "::1"));
    assert(dataplane_internal::is_trusted_proxy_peer(tp[..], "::ffff:127.0.0.1"));
    assert(!dataplane_internal::is_trusted_proxy_peer(tp[..], "2001:db8::1"));

    var ch: u8[>..] = [];
    build_test_ch_msg("pass.example.com", 0, ch);
    let mid = ch.len / 2;
    var split_wire: u8[>..] = [];
    push_test_tls_record(ch[..mid], split_wire);
    push_test_tls_record(ch[mid..], split_wire);
    var reasm:   u8[8192]  = [0; 8192];
    var sni_out: u8[..255] = [];
    let st1 = dataplane::peek_client_hello_sni_into(split_wire[..], sni_out, reasm[..]);
    assert(st1 == dataplane::ClientHelloPeekStatus.Found && sni_out[..] == "pass.example.com");

    // Truncated multi-record ClientHello requests more bytes.
    let st_t = dataplane::peek_client_hello_sni_into(split_wire[..(mid + 5)], sni_out, reasm[..]);
    assert(st_t == dataplane::ClientHelloPeekStatus.NeedMore);

    // 65+ tiny TLS records exceed the 64-record reassembly cap and must fail closed (Invalid).
    var frag65: u8[>..] = [];
    var foff:   i64     = 0;
    var recs:   i64     = 0;
    while foff < ch.len {
        let step = if recs < 64 && ch.len - foff > 1 { 1 } else { ch.len - foff };
        push_test_tls_record(ch[foff..(foff + step)], frag65);
        foff += step;
        recs += 1;
    }
    assert(recs >= 65);
    let st_frag = dataplane::peek_client_hello_sni_into(frag65[..], sni_out, reasm[..]);
    assert(st_frag == dataplane::ClientHelloPeekStatus.Invalid);

    // ClientHello with zero extensions returns NotFound (distinct from Invalid).
    var no_ext_ch: u8[>..] = [];
    no_ext_ch.push(0x01);
    no_ext_ch.push(0x00);
    no_ext_ch.push(0x00);
    no_ext_ch.push(41);
    no_ext_ch.push(0x03);
    no_ext_ch.push(0x03);
    for _ in 32 { no_ext_ch.push(0x22); }
    no_ext_ch.push(0x00);
    no_ext_ch.push(0x00);
    no_ext_ch.push(0x02);
    no_ext_ch.push(0x13);
    no_ext_ch.push(0x01);
    no_ext_ch.push(0x01);
    no_ext_ch.push(0x00);
    var no_ext_wire: u8[>..] = [];
    push_test_tls_record(no_ext_ch[..], no_ext_wire);
    let st_none = dataplane::peek_client_hello_sni_into(no_ext_wire[..], sni_out, reasm[..]);
    assert(st_none == dataplane::ClientHelloPeekStatus.NotFound);

    // ClientHello > 4 KiB (5000+ bytes with RFC 7685 padding) parses cleanly.
    build_test_ch_msg("big.example.com", 4950, ch);
    var big_wire: u8[>..] = [];
    push_test_tls_record(ch[..], big_wire);
    assert(big_wire.len > 4096);
    let st2 = dataplane::peek_client_hello_sni_into(big_wire[..], sni_out, reasm[..]);
    assert(st2 == dataplane::ClientHelloPeekStatus.Found && sni_out[..] == "big.example.com");

    // >32 KiB ClientHello spilled across tls_bufs.rx and head_64k_buf must drain without livelock.
    var w = dataplane::WorkerRuntime { .. };
    defer dataplane_internal::release_worker_tls_ctxs(w);
    var snap = state::RuntimeSnapshot { .. };
    defer state::zeroize_runtime_snapshot(snap);
    var l = config::ListenerConfig {
        name:        "big-ch",
        bind_host:   "127.0.0.1",
        bind_port:   8443,
        protocol:    config::ListenerProtocol.Https,
        tls_backend: config::TlsBackendPolicy.Pure,
        ..
    };
    assert(l.alpn_protocols.try_push("http/1.1"));
    snap.listeners.push(l);
    var srv, ok_srv = dataplane_internal::open_server_tls_for_slot(w, snap, 0);
    assert(ok_srv);
    defer tls::tls_endpoint_close(srv);
    var big36: u8[>..] = [];
    build_test_ch_msg("huge.example.com", 35000, ch);
    var p_off: i64 = 0;
    while p_off < ch.len {
        let take = min(ch.len - p_off, 16000);
        push_test_tls_record(ch[p_off..(p_off + take)], big36);
        p_off += take;
    }
    assert(big36.len > 32768 && big36.len <= 65536);
    var hslot = dataplane::ConnSlot {
        in_use:         true,
        stage:          dataplane::ConnStage.TlsHandshake,
        client_fd:      -1,
        has_client_tls: true,
        client_tls:     srv,
        client_eof:     true,
        ..
    };
    assert(dataplane_internal::ensure_conn_head_64k_buf(w, hslot));
    assert(w.head_64k_bufs[hslot.head_64k_buf_idx as i64].data.try_append(big36[..]));
    let tbi, ok_tb = dataplane_internal::alloc_tls_side_buf(w);
    assert(ok_tb);
    hslot.client_tls_buf_idx = tbi;
    assert(dataplane_internal::seed_tls_rx_from_head_bufs(w, hslot, tbi));
    assert(hslot.head_64k_buf_idx >= 0);
    let _ = dataplane_internal::pump_client_tls_handshake_rx(w, hslot);
    assert(hslot.head_64k_buf_idx < 0 || !hslot.client_tls_more_in);

    let drain_slot = dataplane::ConnSlot {
        in_use:            true,
        stage:             dataplane::ConnStage.RelayBody,
        upstream_fd:       -1,
        req_body_draining: true,
        ..
    };
    assert(dataplane_internal::evict_tier_for_slot(drain_slot) == 6);

    // Idle completed keep-alive visitors must be evicted before unfinished handshakes.
    let hs_slot = dataplane::ConnSlot {
        in_use:      true,
        stage:       dataplane::ConnStage.TlsHandshake,
        upstream_fd: -1,
        ..
    };
    let idle_slot = dataplane::ConnSlot {
        in_use:         true,
        stage:          dataplane::ConnStage.KeepAliveIdle,
        upstream_fd:    -1,
        completed_reqs: 2,
        ..
    };
    assert(dataplane_internal::evict_tier_for_slot(idle_slot) <
        dataplane_internal::evict_tier_for_slot(hs_slot));
}

fn try_edge_handshake_with_group(
    srv:       tls::TlsEndpoint&,
    cli_group: u16,
    cert_pem:  const u8[:],
    key_pem:   const u8[:],
) -> bool, u16 {
    var ccfg = tls::TlsBackendConfig {
        kind:                 tls::TlsBackendKind.PureGoose,
        min_version:          tls::TlsMinVersion.Tls13,
        is_server:            false,
        insecure_skip_verify: true,
        enable_pq_hybrid:     cli_group == rfc::GROUP_X25519_MLKEM768,
        ..
    };
    assert(ccfg.server_name.try_set("groups.example.test"));
    assert(ccfg.alpn_wire.try_set("\x08http/1.1"));
    assert(ccfg.allowed_groups.try_push(cli_group));
    var cli, cst = tls::tls_endpoint_open(ccfg);
    guard cst == tls::TlsBackendStatus.Ok else { return false, 0; }
    defer tls::tls_endpoint_close(cli);

    var cred_loaded = false;
    var buf: u8[16384] = [0; 16384];
    for _ in 16 {
        let cs = tls::tls_endpoint_step_handshake(cli);
        if cs != tls::TlsBackendStatus.Ok && cs != tls::TlsBackendStatus.WantRead {
            return false, 0;
        }
        while true {
            let n, sd = tls::tls_endpoint_drain_wire(cli, buf[..]);
            if sd != tls::TlsBackendStatus.Ok || n <= 0 { break; }
            let fed, sf = tls::tls_endpoint_feed_wire(srv, buf[..n]);
            if sf != tls::TlsBackendStatus.Ok || fed != n { return false, 0; }
        }
        var ss = tls::tls_endpoint_step_handshake(srv);
        if ss == tls::TlsBackendStatus.NeedSniCredentials {
            if cred_loaded { return false, 0; }
            if tls::tls_endpoint_set_server_credentials_pem(srv, cert_pem, key_pem) !=
                tls::TlsBackendStatus.Ok {
                return false, 0;
            }
            cred_loaded = true;
            ss = tls::tls_endpoint_step_handshake(srv);
        }
        if ss != tls::TlsBackendStatus.Ok && ss != tls::TlsBackendStatus.WantRead {
            return false, 0;
        }
        while true {
            let n, sd = tls::tls_endpoint_drain_wire(srv, buf[..]);
            if sd != tls::TlsBackendStatus.Ok || n <= 0 { break; }
            let fed, sf = tls::tls_endpoint_feed_wire(cli, buf[..n]);
            if sf != tls::TlsBackendStatus.Ok || fed != n { return false, 0; }
        }
        if tls::tls_endpoint_is_established(cli) && tls::tls_endpoint_is_established(srv) {
            return true, tls::tls_endpoint_selected_group(cli);
        }
    }
    return false, 0;
}

fn check_listener_groups_policy_for_backend(
    backend:   config::TlsBackendPolicy,
    cert_path: const u8[:],
    key_path:  const u8[:],
    cert_pem:  const u8[:],
    key_pem:   const u8[:],
) {
    var w = dataplane::WorkerRuntime { force_pure_tls: false, .. };
    defer dataplane_internal::release_worker_tls_ctxs(w);
    var snap = state::RuntimeSnapshot { .. };
    defer state::zeroize_runtime_snapshot(snap);
    var l = config::ListenerConfig {
        name:             "grp-https",
        bind_host:        "127.0.0.1",
        bind_port:        8443,
        protocol:         config::ListenerProtocol.Https,
        tls_enable_mlkem: true,
        tls_backend:      backend,
        ..
    };
    assert(l.tls.cert_file.try_set(cert_path));
    assert(l.tls.key_file.try_set(key_path));
    assert(l.alpn_protocols.try_push("http/1.1"));
    assert(l.allowed_groups.try_push(rfc::GROUP_X25519));
    assert(l.allowed_groups.try_push(rfc::GROUP_SECP256R1));
    snap.listeners.push(l);

    // P-384 is excluded from allowed_groups and must be rejected.
    var srv_rej, ok_rej = dataplane_internal::open_server_tls_for_slot(w, snap, 0);
    assert(ok_rej);
    let ok_p384, _ = try_edge_handshake_with_group(
        srv_rej, rfc::GROUP_SECP384R1, cert_pem, key_pem,
    );
    tls::tls_endpoint_close(srv_rej);
    assert(!ok_p384);

    // X25519 is in allowed_groups and must negotiate cleanly.
    var srv_ok, ok_s = dataplane_internal::open_server_tls_for_slot(w, snap, 0);
    assert(ok_s);
    let ok_x25519, grp = try_edge_handshake_with_group(
        srv_ok, rfc::GROUP_X25519, cert_pem, key_pem,
    );
    tls::tls_endpoint_close(srv_ok);
    assert(ok_x25519 && grp == rfc::GROUP_X25519);
}

fn test_allowed_groups_config_and_handshake() {
    var cert_pem: u8[>..] = [];
    var key_pem:  u8[>..] = [];
    assert(acme_mgr::build_tls_alpn01_cert_pem("groups.example.test", "grp.thumb", 1704067200, cert_pem, key_pem));
    let cert_path = "tmp_grp_edge_cfg.crt";
    let key_path = "tmp_grp_edge_cfg.key";
    defer {
        let _ = delete_file(cert_path);
        let _ = delete_file(key_path);
    };
    assert(write_file(cert_path, cert_pem[..]) && write_file(key_path, key_pem[..]));

    // Array form + default tls_enable_mlkem=true parses, validates, and round-trips via snapshot.
    var js_arr: u8[>..] = [];
    js_arr.append("{\"listeners\":[{\"name\":\"h\",\"bind_host\":\"127.0.0.1\",\"bind_port\":8443,");
    js_arr.append("\"protocol\":\"https\",\"allowed_groups\":[\"X25519\",\"P-256\"],");
    js_arr.append("\"tls\":{\"cert_file\":\"tmp_grp_edge_cfg.crt\",\"key_file\":\"tmp_grp_edge_cfg.key\"}}],");
    js_arr.append("\"control\":{\"bind_host\":\"127.0.0.1\",\"bind_port\":9090,");
    js_arr.append("\"bearer_token\":\"0123456789abcdef0123456789abcdef\"},");
    js_arr.append("\"pools\":[{\"name\":\"p\",\"targets\":[{\"id\":\"t1\",\"host\":\"127.0.0.1\",\"port\":8080}]}],");
    js_arr.append("\"routes\":[{\"name\":\"r\",\"host\":\"*\",\"path_prefix\":\"/\",\"pool\":\"p\"}]}");
    var cfg = config::EdgeConfig { .. };
    defer config::reset_edge_config(cfg);
    assert(config::parse_config_json(js_arr[..], cfg));
    assert(config::validate_config(cfg));
    assert(cfg.listeners[0].allowed_groups.len == 2);
    assert(cfg.listeners[0].allowed_groups[0] == rfc::GROUP_X25519);
    assert(cfg.listeners[0].allowed_groups[1] == rfc::GROUP_SECP256R1);

    var st = state::CoordinatorState { .. };
    var snap = state::RuntimeSnapshot { .. };
    var snap_dec = state::RuntimeSnapshot { .. };
    defer {
        state::zeroize_coordinator_state(st);
        state::zeroize_runtime_snapshot(snap);
        state::zeroize_runtime_snapshot(snap_dec);
    };
    assert(state::init_coordinator_state(cfg, 4100, st));
    assert(state::build_runtime_snapshot(st, snap));
    var wire: u8[>..] = [];
    assert(state::encode_runtime_snapshot(snap, wire));
    assert(state::decode_runtime_snapshot(wire[..], snap_dec));
    assert(snap_dec.listeners[0].allowed_groups.len == 2);
    assert(snap_dec.listeners[0].allowed_groups[0] == rfc::GROUP_X25519);
    assert(snap_dec.listeners[0].allowed_groups[1] == rfc::GROUP_SECP256R1);

    // Colon-separated string form parses identically.
    var js_str: u8[>..] = [];
    js_str.append("{\"listeners\":[{\"name\":\"h\",\"bind_host\":\"127.0.0.1\",\"bind_port\":8443,");
    js_str.append("\"protocol\":\"https\",\"allowed_groups\":\"X25519:P-256\",");
    js_str.append("\"tls\":{\"cert_file\":\"tmp_grp_edge_cfg.crt\",\"key_file\":\"tmp_grp_edge_cfg.key\"}}],");
    js_str.append("\"control\":{\"bind_host\":\"127.0.0.1\",\"bind_port\":9090,");
    js_str.append("\"bearer_token\":\"0123456789abcdef0123456789abcdef\"},");
    js_str.append("\"pools\":[{\"name\":\"p\",\"targets\":[{\"id\":\"t1\",\"host\":\"127.0.0.1\",\"port\":8080}]}],");
    js_str.append("\"routes\":[{\"name\":\"r\",\"host\":\"*\",\"path_prefix\":\"/\",\"pool\":\"p\"}]}");
    assert(config::parse_config_json(js_str[..], cfg));
    assert(config::validate_config(cfg));
    assert(cfg.listeners[0].allowed_groups.len == 2);
    assert(cfg.listeners[0].allowed_groups[0] == rfc::GROUP_X25519);
    assert(cfg.listeners[0].allowed_groups[1] == rfc::GROUP_SECP256R1);

    // Invalid group token and comma inside an array item fail parsing.
    assert(!config::parse_config_json("{\"listeners\":[{\"name\":\"h\",\"allowed_groups\":[\"BOGUS\"]}]}", cfg));
    assert(!config::parse_config_json("{\"listeners\":[{\"name\":\"h\",\"allowed_groups\":[\"X25519,P-256\"]}]}", cfg));
    assert(!config::parse_config_json("{\"listeners\":[{\"name\":\"h\",\"allowed_groups\":123}]}", cfg));

    // Contradictory tls_require_mlkem or non-HTTPS allowed_groups fail with `.allowed_groups`.
    assert(config::parse_config_json(js_arr[..], cfg));
    cfg.listeners[0].tls_require_mlkem = true;
    var err = config::ConfigError { .. };
    assert(!config::validate_config_detailed(cfg, err));
    assert(err.path[..] == "listeners[0].allowed_groups");

    cfg.listeners[0].tls_require_mlkem = false;
    cfg.listeners[0].protocol = config::ListenerProtocol.Http;
    cfg.listeners[0].tls.cert_file.clear();
    cfg.listeners[0].tls.key_file.clear();
    assert(!config::validate_config_detailed(cfg, err));
    assert(err.path[..] == "listeners[0].allowed_groups");

    check_listener_groups_policy_for_backend(
        config::TlsBackendPolicy.Pure, cert_path, key_path, cert_pem[..], key_pem[..],
    );
    if tls::tls_backend_available(tls::TlsBackendKind.SystemOpenSsl) {
        check_listener_groups_policy_for_backend(
            config::TlsBackendPolicy.OpenSsl, cert_path, key_path, cert_pem[..], key_pem[..],
        );
    }
}

fn deliver_peer_close_notify(sender: tls::TlsEndpoint&, receiver: tls::TlsEndpoint&) {
    let _ = tls::tls_endpoint_shutdown(sender);
    pq_pump_tls(sender, receiver);
    var drain_buf: u8[64] = [0; 64];
    let rn, rst = tls::tls_endpoint_read_app(receiver, drain_buf[..]);
    assert(rn == 0 && rst == tls::TlsBackendStatus.Closed);
    assert(receiver.peer_closed && !tls::tls_endpoint_is_established(receiver));
}

fn check_peer_eof_tx_for_backend(
    backend:   config::TlsBackendPolicy,
    cert_path: const u8[:],
    key_path:  const u8[:],
    cert_pem:  const u8[:],
    key_pem:   const u8[:],
) {
    var w = dataplane::WorkerRuntime { force_pure_tls: false, upstream_insecure_skip_verify: true, .. };
    defer dataplane_internal::release_worker_tls_ctxs(w);
    var snap = state::RuntimeSnapshot { .. };
    defer state::zeroize_runtime_snapshot(snap);
    var l = config::ListenerConfig {
        name:        "eof-https",
        bind_host:   "127.0.0.1",
        bind_port:   8443,
        protocol:    config::ListenerProtocol.Https,
        tls_backend: backend,
        ..
    };
    assert(l.tls.cert_file.try_set(cert_path));
    assert(l.tls.key_file.try_set(key_path));
    assert(l.alpn_protocols.try_push("http/1.1"));
    snap.listeners.push(l);

    var srv, ok_srv = dataplane_internal::open_server_tls_for_slot(w, snap, 0);
    assert(ok_srv);
    defer tls::tls_endpoint_close(srv);

    // Pre-handshake coalesce_tls_app_tx returns true while awaiting handshake completion.
    var app_tx: u8[..1024]  = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    var tls_tx: u8[..69632] = [];
    var wire_p = false;
    assert(dataplane_internal::coalesce_tls_app_tx(
        srv, app_tx, tls_tx, wire_p, w.io_scratch[..],
    ));

    var ccfg = tls::TlsBackendConfig {
        kind:                 tls::TlsBackendKind.PureGoose,
        min_version:          tls::TlsMinVersion.Tls13,
        is_server:            false,
        insecure_skip_verify: true,
        ..
    };
    assert(ccfg.server_name.try_set("eof.example.test"));
    assert(ccfg.alpn_wire.try_set("\x08http/1.1"));
    var cli, cst = tls::tls_endpoint_open(ccfg);
    assert(cst == tls::TlsBackendStatus.Ok);
    defer tls::tls_endpoint_close(cli);

    pq_complete_edge_handshake(cli, srv, cert_pem, key_pem);

    // Client sends close_notify -> server-side H1 coalesce and H2 write must fail immediately.
    deliver_peer_close_notify(cli, srv);
    assert(!dataplane_internal::coalesce_tls_app_tx(
        srv, app_tx, tls_tx, wire_p, w.io_scratch[..],
    ));

    let tbi, ok_tb = dataplane_internal::alloc_tls_side_buf(w);
    assert(ok_tb);
    var slot = dataplane::ConnSlot {
        in_use:             true,
        client_fd:          -1,
        client_tls_buf_idx: tbi,
        has_client_tls:     true,
        client_tls:         srv,
        ..
    };
    var batch_w: i64 = 0;
    var out_wn:  i64 = 0;
    let h2_rc = dataplane_internal::step_h2_tls_app_write(w, slot, "frame", batch_w, out_wn);
    assert(h2_rc < 0 && out_wn == 0);

    // Fresh pair where server sends close_notify -> client-side (upstream) H2/H3 writers fail immediately.
    var srv2, ok_srv2 = dataplane_internal::open_server_tls_for_slot(w, snap, 0);
    assert(ok_srv2);
    defer tls::tls_endpoint_close(srv2);
    var cli2, cst2 = tls::tls_endpoint_open(ccfg);
    assert(cst2 == tls::TlsBackendStatus.Ok);
    defer tls::tls_endpoint_close(cli2);
    pq_complete_edge_handshake(cli2, srv2, cert_pem, key_pem);
    deliver_peer_close_notify(srv2, cli2);

    let utbi, ok_utb = dataplane_internal::alloc_tls_side_buf(w);
    let uio, ok_uio = dataplane_internal::alloc_stream_io_buf(w);
    assert(ok_utb && ok_uio && w.io_16k_bufs[uio].data.try_set("GET / HTTP/1.1\r\n\r\n"));
    var hs = dataplane::H2StreamSlot {
        in_use:               true,
        upstream_fd:          -1,
        upstream_tx_buf_idx:  uio,
        upstream_tls_buf_idx: utbi,
        has_upstream_tls:     true,
        upstream_tls:         cli2,
        ..
    };
    assert(!dataplane_internal::pump_h2_stream_tx_to_upstream(w, hs));

    assert(dataplane_internal::h2_slab_append(
        w, hs.up_head_head_slab, hs.up_head_tail_slab, hs.up_head_bytes, "GET / HTTP/1.1\r\n\r\n",
    ));
    assert(!dataplane_internal::send_h2_up_head_slabs_tls_direct(w, hs));

    var act = false;
    var tx_ok = true;
    assert(!dataplane_internal::drain_h2_fixed_req_body_tls_once(w, hs, "payload", act, tx_ok));
    assert(!tx_ok);

    var h3s = dataplane::H3StreamSlot {
        in_use:               true,
        upstream_fd:          -1,
        upstream_tls:         cli2,
        upstream_tls_buf_idx: utbi,
        has_upstream_tls:     true,
        upstream_tx_buf_idx:  uio,
        ..
    };
    var h3_done = false;
    assert(!dataplane_internal::step_h3_tls_tx_iter(w, h3s, h3_done));
}

fn test_tls_peer_close_terminates_tx() {
    var cert_pem: u8[>..] = [];
    var key_pem:  u8[>..] = [];
    assert(acme_mgr::build_tls_alpn01_cert_pem("eof.example.test", "eof.thumb", 1704067200, cert_pem, key_pem));
    let cert_path = "tmp_eof_edge_cfg.crt";
    let key_path = "tmp_eof_edge_cfg.key";
    defer {
        let _ = delete_file(cert_path);
        let _ = delete_file(key_path);
    };
    assert(write_file(cert_path, cert_pem[..]) && write_file(key_path, key_pem[..]));

    check_peer_eof_tx_for_backend(
        config::TlsBackendPolicy.Pure, cert_path, key_path, cert_pem[..], key_pem[..],
    );
    if tls::tls_backend_available(tls::TlsBackendKind.SystemOpenSsl) {
        check_peer_eof_tx_for_backend(
            config::TlsBackendPolicy.OpenSsl, cert_path, key_path, cert_pem[..], key_pem[..],
        );
    }
}

fn main() {
    test_proxy_v2_roundtrip_and_errors();
    test_large_http1_limits_spill();
    test_sni_passthrough_matcher();
    test_sni_host_421_policy();
    test_acme_tls_alpn01_cert_gen();
    test_config_40_sni_and_speedup_knobs();
    test_pq_hybrid_config_and_snapshot();
    test_pq_hybrid_dataplane_endpoints();
    test_trusted_proxy_and_client_hello_reasm();
    test_allowed_groups_config_and_handshake();
    test_tls_peer_close_terminates_tx();
    print("SPEEDUP_FEATURES_OK\n");
}
