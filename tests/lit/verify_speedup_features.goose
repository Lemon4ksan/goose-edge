// SPDX-License-Identifier: Apache-2.0
// RUN: goose build --offline -O0 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s
// CHECK: SPEEDUP_FEATURES_OK

import std;
import os;
import crypto from "SorinS/goose-crypto@v0.9.8";
import wing from "github.com/Lemon4ksan/goose-wing@main";
import edge from "../..";

namespace client = wing_client;
namespace core = wing_core;
namespace http = wing_http;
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

fn main() {
    test_proxy_v2_roundtrip_and_errors();
    test_large_http1_limits_spill();
    test_sni_passthrough_matcher();
    test_sni_host_421_policy();
    test_acme_tls_alpn01_cert_gen();
    test_config_40_sni_and_speedup_knobs();
    print("SPEEDUP_FEATURES_OK\n");
}
