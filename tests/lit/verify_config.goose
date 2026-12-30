// SPDX-License-Identifier: Apache-2.0
// RUN: goose build --offline -O0 --cc gcc %s -o %t.exe
// RUN: %t.exe | %FileCheck %s
// CHECK: EDGE_CONFIG_OK

import std;
import os;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import cli from "Lemon4ksan/goose-cli@v0.1.0";
import goose_path from "Lemon4ksan/goose-path@v0.1.0";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import edge from "../..";

namespace proxy = wing_proxy;
namespace tls = wing_tls;

fn append_minimal_valid_json(out: u8[>..]&) {
    out.clear();
    out.append("{\"listeners\":[{\"name\":\"http-in\",\"bind_host\":\"0.0.0.0\",");
    out.append("\"bind_port\":8080,\"protocol\":\"http\"}],");
    out.append("\"control\":{\"bearer_token\":\"0123456789abcdef\"},");
    out.append("\"pools\":[{\"name\":\"app\",\"targets\":[");
    out.append("{\"id\":\"t1\",\"host\":\"127.0.0.1\",\"port\":3000}]}],");
    out.append("\"routes\":[{\"name\":\"root\",\"host\":\"*\",");
    out.append("\"path_prefix\":\"/\",\"pool\":\"app\"}]}");
}

fn make_full_valid_json() -> const u8[:] {
    return "{\"listeners\":[{\"name\":\"http-in\",\"bind_host\":\"::\",\"bind_port\":80,\"protocol\":\"http\",\"redirect_to_https\":true},{\"name\":\"https-in\",\"bind_host\":\"::\",\"bind_port\":443,\"protocol\":\"https\",\"tls\":{\"cert_file\":\"/etc/edge/cert.pem\",\"key_file\":\"/etc/edge/key.pem\"},\"sni_certs\":[{\"domain\":\"api.example.com\",\"cert_file\":\"/etc/edge/api.crt\",\"key_file\":\"/etc/edge/api.key\"}],\"acme_enabled\":false,\"alpn_protocols\":[\"http/1.1\"]}],\"control\":{\"bind_host\":\"127.0.0.1\",\"bind_port\":9090,\"bearer_token\":\"super-secret-control-token-12345\"},\"acme\":{\"enabled\":true,\"directory_url\":\"https://acme-v02.api.letsencrypt.org/directory\",\"contact_email\":\"ops@example.com\",\"storage_dir\":\"/var/lib/goose-edge/acme\",\"domains\":[\"example.com\",\"api.example.com\"],\"renew_before_days\":30,\"accept_tos\":true},\"pools\":[{\"name\":\"rr_pool\",\"policy\":\"round_robin\",\"targets\":[{\"id\":\"a1\",\"host\":\"10.0.0.1\",\"port\":8081,\"weight\":1}]},{\"name\":\"lc_pool\",\"policy\":\"least_conn\",\"targets\":[{\"id\":\"b1\",\"host\":\"10.0.0.2\",\"port\":8082,\"weight\":2}]},{\"name\":\"p2c_pool\",\"policy\":\"p2c\",\"targets\":[{\"id\":\"c1\",\"host\":\"10.0.0.3\",\"port\":8083}]},{\"name\":\"wrr_pool\",\"policy\":\"weighted_rr\",\"targets\":[{\"id\":\"d1\",\"host\":\"10.0.0.4\",\"port\":8084,\"weight\":3}]},{\"name\":\"ch_pool\",\"policy\":\"consistent_hash\",\"hash_key_source\":\"header:X-Tenant-Id\",\"max_fails\":5,\"max_conns_per_target\":128,\"timeouts\":{\"connect_ms\":1500,\"read_ms\":10000,\"write_ms\":10000,\"idle_ms\":30000},\"health_check\":{\"enabled\":true,\"path\":\"/healthz\",\"interval_ms\":3000,\"timeout_ms\":1000,\"healthy_threshold\":2,\"unhealthy_threshold\":3,\"expected_status\":200},\"targets\":[{\"id\":\"e1\",\"host\":\"10.0.0.5\",\"port\":8085,\"weight\":1,\"use_tls\":true,\"sni_host\":\"backend.internal\"}]}],\"routes\":[{\"name\":\"api\",\"host\":\"*.example.com\",\"path_prefix\":\"/api\",\"strip_prefix\":\"/api\",\"pool\":\"ch_pool\",\"preserve_host\":true,\"allow_websocket\":true,\"disable_response_buffering\":true,\"max_body_bytes\":4194304,\"rate_limit\":{\"rps\":200,\"burst\":40},\"retry_idempotent_on_connect_fail\":2},{\"name\":\"web\",\"host\":\"*\",\"path_prefix\":\"/\",\"pool\":\"rr_pool\"}],\"runtime\":{\"workers\":4,\"max_conns_per_worker\":512,\"drain_timeout_sec\":30,\"max_header_bytes\":8192,\"trust_xff\":false,\"via_pseudonym\":\"goose-edge\",\"log_level\":\"info\",\"log_path\":\"/var/log/goose-edge.log\"}}";
}

fn test_valid_configs(cfg: config::EdgeConfig&) {
    var min_json: u8[>..] = [];
    append_minimal_valid_json(min_json);
    assert(config::parse_config_json(min_json[..], cfg));
    assert(config::validate_config(cfg));
    assert(cfg.listeners.len == 1);
    assert(cfg.listeners[0].protocol == config::ListenerProtocol.Http);
    assert(cfg.listeners[0].alpn_protocols.len == 1);
    assert(cfg.listeners[0].alpn_protocols[0][..] == "http/1.1");
    assert(cfg.listeners[0].enable_h2 && cfg.listeners[0].enable_h3);
    assert(cfg.control.bind_host[..] == "127.0.0.1");
    assert(cfg.control.bind_port == 9090);
    assert(cfg.runtime.workers == 4);
    assert(cfg.runtime.max_header_bytes == 32768);
    assert(cfg.routes[0].retry_idempotent_on_connect_fail == 1);

    assert(config::parse_config_json(make_full_valid_json(), cfg));
    assert(config::validate_config(cfg));
    assert(cfg.listeners.len == 2);
    assert(cfg.listeners[1].protocol == config::ListenerProtocol.Https);
    assert(cfg.listeners[1].sni_certs.len == 1);
    assert(cfg.pools.len == 5);
    assert(cfg.pools[0].policy == proxy::LbPolicy.RoundRobin);
    assert(cfg.pools[1].policy == proxy::LbPolicy.LeastConnections);
    assert(cfg.pools[2].policy == proxy::LbPolicy.RandomTwoChoice);
    assert(cfg.pools[3].policy == proxy::LbPolicy.WeightedRoundRobin);
    assert(cfg.pools[4].policy == proxy::LbPolicy.ConsistentHash);
    assert(cfg.pools[4].hash_key.kind == config::HashKeyKind.Header);
    assert(cfg.pools[4].hash_key.param[..] == "X-Tenant-Id");
    assert(cfg.routes.len == 2);
    assert(cfg.routes[0].retry_idempotent_on_connect_fail == 2);
}

fn test_hash_key_sources() {
    let h1, ok1 = config::parse_hash_key_source("client_ip");
    assert(ok1 && h1.kind == config::HashKeyKind.ClientIp && h1.param.len == 0);

    let h2, ok2 = config::parse_hash_key_source("header:X-Forwarded-User");
    assert(ok2 && h2.kind == config::HashKeyKind.Header && h2.param[..] == "X-Forwarded-User");

    let h3, ok3 = config::parse_hash_key_source("query:shard");
    assert(ok3 && h3.kind == config::HashKeyKind.Query && h3.param[..] == "shard");

    let h4, ok4 = config::parse_hash_key_source("path");
    assert(ok4 && h4.kind == config::HashKeyKind.Path && h4.param.len == 0);

    let _, bad1 = config::parse_hash_key_source("header:");
    assert(!bad1);

    let _, bad2 = config::parse_hash_key_source("cookie:sid");
    assert(!bad2);
}

fn test_rejections(cfg: config::EdgeConfig&) {
    var min_json: u8[>..] = [];
    append_minimal_valid_json(min_json);
    // 1. Short bearer token (< 16 chars)
    assert(config::parse_config_json(min_json[..], cfg));
    let _ = cfg.control.bearer_token.try_set("short-token");
    assert(!config::validate_config(cfg));

    // 2. Non-loopback control bind_host without TLS cert/key
    assert(config::parse_config_json(min_json[..], cfg));
    let _ = cfg.control.bind_host.try_set("0.0.0.0");
    assert(!config::validate_config(cfg));
    let _ = cfg.control.tls.cert_file.try_set("/etc/edge/ctrl.crt");
    let _ = cfg.control.tls.key_file.try_set("/etc/edge/ctrl.key");
    assert(config::validate_config(cfg));

    // 3. runtime.max_header_bytes > MAX_HEADER_BYTES_LIMIT (65536)
    assert(config::parse_config_json(min_json[..], cfg));
    cfg.runtime.max_header_bytes = 65536;
    assert(config::validate_config(cfg));
    cfg.runtime.max_header_bytes = 65537;
    assert(!config::validate_config(cfg));

    // 4. runtime.workers outside 1..32
    assert(config::parse_config_json(min_json[..], cfg));
    cfg.runtime.workers = 0;
    assert(!config::validate_config(cfg));
    cfg.runtime.workers = 33;
    assert(!config::validate_config(cfg));

    // 5. route.pool referencing non-existent pool
    assert(config::parse_config_json(min_json[..], cfg));
    let _ = cfg.routes[0].pool.try_set("missing-pool");
    assert(!config::validate_config(cfg));

    // 6. retry_idempotent_on_connect_fail > 2
    assert(config::parse_config_json(min_json[..], cfg));
    cfg.routes[0].retry_idempotent_on_connect_fail = 3;
    assert(!config::validate_config(cfg));

    // 7. HTTPS listener without default cert/key when acme_enabled == false,
    //    and HTTPS listener with acme_enabled == true when acme.enabled == false vs true
    assert(config::parse_config_json(min_json[..], cfg));
    cfg.listeners[0].protocol = config::ListenerProtocol.Https;
    cfg.listeners[0].acme_enabled = false;
    assert(!config::validate_config(cfg));

    cfg.listeners[0].acme_enabled = true;
    assert(!config::validate_config(cfg));

    cfg.acme.enabled = true;
    let _ = cfg.acme.directory_url.try_set("https://acme-v02.api.letsencrypt.org/directory");
    let _ = cfg.acme.contact_email.try_set("ops@example.com");
    let _ = cfg.acme.storage_dir.try_set("/var/lib/goose-edge/acme");
    let acme_dom: u8[..255] = "example.com";
    assert(cfg.acme.domains.try_push(acme_dom));
    cfg.acme.accept_tos = true;
    assert(config::validate_config(cfg));

    // 8. redirect_to_https == true rejected on HTTPS listener
    cfg.listeners[0].redirect_to_https = true;
    assert(!config::validate_config(cfg));

    // 9. Duplicate (bind_host, bind_port) rejected case-insensitively across listeners
    assert(config::parse_config_json(min_json[..], cfg));
    assert(cfg.listeners[0].bind_host.try_set("localhost"));
    var dup_l = cfg.listeners[0];
    let _ = dup_l.name.try_set("http-in-dup");
    assert(dup_l.bind_host.try_set("LOCALHOST"));
    cfg.listeners.push(dup_l);
    assert(!config::validate_config(cfg));
}

fn test_acme_and_via_rejections(cfg: config::EdgeConfig&) {
    var min_json: u8[>..] = [];
    append_minimal_valid_json(min_json);

    // 10. ACME contact_email (>128 / invalid @), wildcard/invalid domains, and via_pseudonym tchar
    assert(config::parse_config_json(min_json[..], cfg));
    cfg.listeners[0].protocol = config::ListenerProtocol.Https;
    cfg.listeners[0].acme_enabled = true;
    cfg.acme.enabled = true;
    assert(cfg.acme.directory_url.try_set("https://acme-v02.api.letsencrypt.org/directory"));
    assert(cfg.acme.contact_email.try_set("ops@example.com"));
    assert(cfg.acme.storage_dir.try_set("/var/lib/goose-edge/acme"));
    let acme_ok_dom: u8[..255] = "example.com";
    assert(cfg.acme.domains.try_push(acme_ok_dom));
    cfg.acme.accept_tos = true;
    assert(config::validate_config(cfg));

    assert(cfg.acme.contact_email.try_set("@example.com"));
    assert(!config::validate_config(cfg));
    cfg.acme.contact_email.clear();
    for _ in 120 { assert(cfg.acme.contact_email.try_push('a')); }
    assert(cfg.acme.contact_email.try_append("@example.com"));
    assert(!config::validate_config(cfg));
    assert(cfg.acme.contact_email.try_set("ops@example.com"));

    let bad_acme_doms: const u8[:][4] = ["*.example.com", "account", "localhost", "../evil.test"];
    for bd in bad_acme_doms {
        cfg.acme.domains.clear();
        var dom_item: u8[..255] = [];
        assert(dom_item.try_set(bd) && cfg.acme.domains.try_push(dom_item));
        assert(!config::validate_config(cfg));
    }

    assert(config::parse_config_json(min_json[..], cfg));
    assert(cfg.runtime.via_pseudonym.try_set("bad space"));
    assert(!config::validate_config(cfg));
}

fn test_access_log_path_validation(cfg: config::EdgeConfig&) {
    var min_json: u8[>..] = [];
    append_minimal_valid_json(min_json);
    assert(config::parse_config_json(min_json[..], cfg));
    cfg.runtime.log_path.clear();
    assert(config::validate_config(cfg));

    assert(cfg.runtime.log_path.try_set("build/access.ndjson"));
    assert(config::validate_config(cfg));

    let nul_path: u8[3] = [97, 0, 98];
    assert(cfg.runtime.log_path.try_set(nul_path[..]));
    assert(!config::validate_config(cfg));

    let lf_path: u8[3] = [97, 10, 98];
    assert(cfg.runtime.log_path.try_set(lf_path[..]));
    assert(!config::validate_config(cfg));

    let cr_path: u8[3] = [97, 13, 98];
    assert(cfg.runtime.log_path.try_set(cr_path[..]));
    assert(!config::validate_config(cfg));

    let del_path: u8[3] = [97, 127, 98];
    assert(cfg.runtime.log_path.try_set(del_path[..]));
    assert(!config::validate_config(cfg));
}

fn test_negative_json_parsing(cfg: config::EdgeConfig&) {
    // Malformed JSON syntax
    assert(!config::parse_config_json("{\"listeners\":[", cfg));
    // Trailing bytes after root object
    assert(!config::parse_config_json("{\"listeners\":[]} trailing", cfg));
    // Wrong JSON field types (string for bind_port, float for bind_port, non-bool enable_h2/enable_h3)
    assert(!config::parse_config_json("{\"listeners\":[{\"name\":\"h\",\"bind_port\":\"8080\"}]}", cfg));
    assert(!config::parse_config_json("{\"listeners\":[{\"name\":\"h\",\"bind_port\":80.5}]}", cfg));
    assert(!config::parse_config_json("{\"listeners\":[{\"name\":\"h\",\"enable_h2\":\"yes\"}]}", cfg));
    assert(!config::parse_config_json("{\"listeners\":[{\"name\":\"h\",\"enable_h3\":1}]}", cfg));
    var h_off_json: u8[>..] = [];
    h_off_json.append("{\"listeners\":[{\"name\":\"h\",\"bind_port\":80,");
    h_off_json.append("\"enable_h2\":false,\"enable_h3\":false}],");
    h_off_json.append("\"control\":{\"bearer_token\":\"0123456789abcdef\"},");
    h_off_json.append("\"pools\":[{\"name\":\"app\",\"targets\":[");
    h_off_json.append("{\"id\":\"t1\",\"host\":\"127.0.0.1\",\"port\":3000}]}],");
    h_off_json.append("\"routes\":[{\"name\":\"root\",\"host\":\"*\",");
    h_off_json.append("\"path_prefix\":\"/\",\"pool\":\"app\"}]}");
    assert(config::parse_config_json(h_off_json[..], cfg));
    assert(!cfg.listeners[0].enable_h2 && !cfg.listeners[0].enable_h3);
    // Out-of-range / negative integer port
    assert(!config::parse_config_json("{\"listeners\":[{\"name\":\"h\",\"bind_port\":-1}]}", cfg));
    assert(!config::parse_config_json("{\"listeners\":[{\"name\":\"h\",\"bind_port\":70000}]}", cfg));
    // Over-capacity string (> 32 bytes for via_pseudonym)
    assert(!config::parse_config_json("{\"runtime\":{\"via_pseudonym\":\"012345678901234567890123456789012\"}}", cfg));
    // Over-capacity array (> 4 ALPN protocols)
    var bad_alpn: u8[>..] = [];
    bad_alpn.append("{\"listeners\":[{\"name\":\"h\",");
    bad_alpn.append("\"alpn_protocols\":[\"a\",\"b\",\"c\",\"d\",\"e\"]}]}");
    assert(!config::parse_config_json(bad_alpn[..], cfg));
    // Mid-parse failure must wipe/clear bearer_token parsed earlier
    var mid_fail: u8[>..] = [];
    mid_fail.append("{\"control\":{\"bearer_token\":\"secret-token-before-fail-1234\"},");
    mid_fail.append("\"listeners\":[{\"name\":\"bad\",\"bind_port\":\"oops\"}]}");
    assert(!config::parse_config_json(mid_fail[..], cfg));
    assert(cfg.control.bearer_token.len == 0);

    // Oversize aligned capacities: health_check.path > 64, target.host > 128, target.sni_host > 128
    var long65: u8[..80] = [];
    assert(long65.try_push('/'));
    for _ in 64 { assert(long65.try_push('p')); }
    var bad_hc_path: u8[>..] = "{\"pools\":[{\"name\":\"p\",\"health_check\":{\"path\":\"";
    bad_hc_path.append(long65[..]);
    bad_hc_path.append("\"}}]}");
    assert(!config::parse_config_json(bad_hc_path[..], cfg));

    var long129: u8[..140] = [];
    for _ in 129 { assert(long129.try_push('h')); }
    var bad_tgt_host: u8[>..] = "{\"pools\":[{\"name\":\"p\",\"targets\":[{\"id\":\"t1\",\"host\":\"";
    bad_tgt_host.append(long129[..]);
    bad_tgt_host.append("\",\"port\":8080}]}]}");
    assert(!config::parse_config_json(bad_tgt_host[..], cfg));

    var bad_tgt_sni: u8[>..] = "{\"pools\":[{\"name\":\"p\",\"targets\":[";
    bad_tgt_sni.append("{\"id\":\"t1\",\"host\":\"127.0.0.1\",\"port\":8080,\"sni_host\":\"");
    bad_tgt_sni.append(long129[..]);
    bad_tgt_sni.append("\"}]}]}");
    assert(!config::parse_config_json(bad_tgt_sni[..], cfg));
}

fn clear_override_env_vars() {
    let _ = config::set_process_env("EDGE_CONTROL_TOKEN", "");
    let _ = config::set_process_env("EDGE_LOG_LEVEL", "");
    let _ = config::set_process_env("EDGE_ACME_EMAIL", "");
    let _ = config::set_process_env("EDGE_ACME_DOMAINS", "");
}

fn assert_acme_env_snapshot(
    cfg:   const config::EdgeConfig&,
    token: const u8[:],
    level: const u8[:],
    email: const u8[:],
    dom0:  const u8[:],
    dom1:  const u8[:],
) {
    assert(cfg.control.bearer_token[..] == token);
    assert(cfg.runtime.log_level[..] == level);
    assert(cfg.acme.contact_email[..] == email);
    assert(cfg.acme.domains.len == 2);
    assert(cfg.acme.domains[0][..] == dom0 && cfg.acme.domains[1][..] == dom1);
}

fn test_parse_acme_domains_csv() {
    var doms: u8[..255][..32] = [];
    assert(config::parse_acme_domains_csv("one.example.com, two.example.com", doms));
    assert(doms.len == 2 && doms[0][..] == "one.example.com" && doms[1][..] == "two.example.com");

    assert(!config::parse_acme_domains_csv("", doms) && doms.len == 0);
    assert(!config::parse_acme_domains_csv("   ", doms) && doms.len == 0);
    assert(!config::parse_acme_domains_csv("a.com,,b.com", doms) && doms.len == 0);
    assert(!config::parse_acme_domains_csv("a.com,   ,b.com", doms) && doms.len == 0);
    assert(!config::parse_acme_domains_csv("a.com,", doms) && doms.len == 0);
    assert(!config::parse_acme_domains_csv("*.bad.com", doms) && doms.len == 0);
    assert(!config::parse_acme_domains_csv("a.com, *.bad.com", doms) && doms.len == 0);

    var over_csv: u8[>..] = [];
    for idx in 33 {
        if idx > 0 { over_csv.push(','); }
        over_csv.push('d');
        (idx as u64).format_u64_dec(over_csv);
        over_csv.append(".example.com");
    }
    assert(!config::parse_acme_domains_csv(over_csv[..], doms) && doms.len == 0);
}

fn test_acme_env_overrides(cfg: config::EdgeConfig&) {
    clear_override_env_vars();
    defer clear_override_env_vars();
    test_parse_acme_domains_csv();

    assert(config::is_valid_acme_email("ops@example.com"));
    assert(!config::is_valid_acme_email("bad-email"));
    assert(!config::is_valid_acme_email("ops @example.com"));
    assert(!config::is_valid_acme_email("ops@example.com\n"));

    assert(config::parse_config_json(make_full_valid_json(), cfg));
    assert(config::validate_config(cfg));

    // 1. Valid multi-domain & email overrides alongside token and log_level
    assert(config::set_process_env("EDGE_CONTROL_TOKEN", "override-control-token-123456") == 0);
    assert(config::set_process_env("EDGE_LOG_LEVEL", "warn") == 0);
    assert(config::set_process_env("EDGE_ACME_EMAIL", "certs@example.org") == 0);
    assert(config::set_process_env("EDGE_ACME_DOMAINS", "one.example.com, two.example.com") == 0);
    assert(config::apply_env_overrides(cfg));
    assert(config::validate_config(cfg));
    assert_acme_env_snapshot(
        cfg,
        "override-control-token-123456",
        "warn",
        "certs@example.org",
        "one.example.com",
        "two.example.com",
    );

    // 2. Transactional rejection on invalid email leaves all fields untouched
    assert(config::set_process_env("EDGE_CONTROL_TOKEN", "unapplied-token-9999999999999") == 0);
    assert(config::set_process_env("EDGE_LOG_LEVEL", "debug") == 0);
    assert(config::set_process_env("EDGE_ACME_DOMAINS", "fresh.example.com") == 0);
    assert(config::set_process_env("EDGE_ACME_EMAIL", "bad-email") == 0);
    assert(!config::apply_env_overrides(cfg));
    assert_acme_env_snapshot(
        cfg,
        "override-control-token-123456",
        "warn",
        "certs@example.org",
        "one.example.com",
        "two.example.com",
    );

    // 3. Transactional rejection on invalid wildcard domain & empty CSV segment leaves cfg untouched
    assert(config::set_process_env("EDGE_ACME_EMAIL", "good@example.net") == 0);
    assert(config::set_process_env("EDGE_ACME_DOMAINS", "*.bad.com") == 0);
    assert(!config::apply_env_overrides(cfg));
    assert_acme_env_snapshot(
        cfg,
        "override-control-token-123456",
        "warn",
        "certs@example.org",
        "one.example.com",
        "two.example.com",
    );

    assert(config::set_process_env("EDGE_ACME_DOMAINS", "a.com,,b.com") == 0);
    assert(!config::apply_env_overrides(cfg));
    assert_acme_env_snapshot(
        cfg,
        "override-control-token-123456",
        "warn",
        "certs@example.org",
        "one.example.com",
        "two.example.com",
    );

    // 4. Whitespace-only ACME overrides fail closed and leave cfg untouched
    assert(config::set_process_env("EDGE_ACME_DOMAINS", "   ") == 0);
    assert(!config::apply_env_overrides(cfg));
    assert_acme_env_snapshot(
        cfg,
        "override-control-token-123456",
        "warn",
        "certs@example.org",
        "one.example.com",
        "two.example.com",
    );
}

fn test_zeroize_and_file_load(cfg: config::EdgeConfig&) {
    clear_override_env_vars();
    defer clear_override_env_vars();

    var min_json: u8[>..] = [];
    append_minimal_valid_json(min_json);
    assert(config::parse_config_json(min_json[..], cfg));
    assert(cfg.control.bearer_token.len == 16);
    config::zeroize_config_secrets(cfg);
    assert(cfg.control.bearer_token.len == 0);

    let tmp_path = "build/test_verify_config_tmp.json";
    let _ = make_dir("build");
    assert(write_file(tmp_path, min_json[..]));
    defer delete_file(tmp_path);

    assert(config::load_config_file(tmp_path, cfg));
    assert(config::validate_config(cfg));
    assert(config::apply_env_overrides(cfg));
    assert(!config::load_config_file("build/nonexistent_config_12345.json", cfg));

    assert(config::load_config_file("config.example.json", cfg));
    assert(config::validate_config(cfg));
}

fn test_dns_discovery_config(cfg: config::EdgeConfig&) {
    // 1. Valid discovery pool with empty targets array
    var disc_empty_arr: u8[>..] = [];
    disc_empty_arr.append("{\"listeners\":[{\"name\":\"http-in\",\"bind_host\":\"127.0.0.1\",");
    disc_empty_arr.append("\"bind_port\":8080,\"protocol\":\"http\"}],");
    disc_empty_arr.append("\"control\":{\"bearer_token\":\"0123456789abcdef\"},");
    disc_empty_arr.append("\"pools\":[{\"name\":\"app\",\"discovery\":{\"enabled\":true,");
    disc_empty_arr.append("\"hostname\":\"backend.internal\",\"port\":8081,\"interval_ms\":1000,");
    disc_empty_arr.append("\"weight\":5,\"use_tls\":true,\"sni_host\":\"svc.internal\"},");
    disc_empty_arr.append("\"targets\":[]}],");
    disc_empty_arr.append("\"routes\":[{\"name\":\"root\",\"host\":\"*\",");
    disc_empty_arr.append("\"path_prefix\":\"/\",\"pool\":\"app\"}]}");
    assert(config::parse_config_json(disc_empty_arr[..], cfg));
    assert(config::validate_config(cfg));
    assert(cfg.pools[0].discovery.enabled);
    assert(cfg.pools[0].discovery.hostname[..] == "backend.internal");
    assert(cfg.pools[0].discovery.port == 8081);
    assert(cfg.pools[0].discovery.interval_ms == 1000);
    assert(cfg.pools[0].discovery.weight == 5);
    assert(cfg.pools[0].discovery.use_tls);
    assert(cfg.pools[0].discovery.sni_host[..] == "svc.internal");
    assert(cfg.pools[0].targets.len == 0);

    // 2. Valid discovery pool with targets field omitted completely
    var disc_no_targets: u8[>..] = [];
    disc_no_targets.append("{\"listeners\":[{\"name\":\"http-in\",\"bind_host\":\"127.0.0.1\",");
    disc_no_targets.append("\"bind_port\":8080,\"protocol\":\"http\"}],");
    disc_no_targets.append("\"control\":{\"bearer_token\":\"0123456789abcdef\"},");
    disc_no_targets.append("\"pools\":[{\"name\":\"app\",\"discovery\":{\"enabled\":true,");
    disc_no_targets.append("\"hostname\":\"svc.local\",\"port\":9000}}],");
    disc_no_targets.append("\"routes\":[{\"name\":\"root\",\"host\":\"*\",");
    disc_no_targets.append("\"path_prefix\":\"/\",\"pool\":\"app\"}]}");
    assert(config::parse_config_json(disc_no_targets[..], cfg));
    assert(config::validate_config(cfg));
    assert(cfg.pools[0].discovery.interval_ms == 5000);
    assert(cfg.pools[0].discovery.weight == 1);

    // 3. Valid mixed static + discovery pool
    var static_tgt = config::TargetConfig { port: 8082, weight: 2, .. };
    assert(static_tgt.id.try_set("static-1"));
    assert(static_tgt.host.try_set("127.0.0.1"));
    assert(cfg.pools[0].targets.try_push(static_tgt));
    assert(config::validate_config(cfg));

    // 4. Rejections: missing hostname, whitespace/CTL hostname, port 0, bad interval, bad weight, bad sni
    assert(config::parse_config_json(disc_no_targets[..], cfg));
    cfg.pools[0].discovery.hostname.clear();
    assert(!config::validate_config(cfg));

    assert(cfg.pools[0].discovery.hostname.try_set("bad host"));
    assert(!config::validate_config(cfg));
    let ctl_host: u8[5] = ['a', '.', 10, 'b', 'c'];
    assert(cfg.pools[0].discovery.hostname.try_set(ctl_host[..]));
    assert(!config::validate_config(cfg));
    assert(cfg.pools[0].discovery.hostname.try_set("svc.local"));

    cfg.pools[0].discovery.port = 0;
    assert(!config::validate_config(cfg));
    cfg.pools[0].discovery.port = 9000;

    cfg.pools[0].discovery.interval_ms = 499;
    assert(!config::validate_config(cfg));
    cfg.pools[0].discovery.interval_ms = 300001;
    assert(!config::validate_config(cfg));
    cfg.pools[0].discovery.interval_ms = 500;
    assert(config::validate_config(cfg));

    cfg.pools[0].discovery.weight = 0;
    assert(!config::validate_config(cfg));
    cfg.pools[0].discovery.weight = 1001;
    assert(!config::validate_config(cfg));
    cfg.pools[0].discovery.weight = 1;

    assert(cfg.pools[0].discovery.sni_host.try_set("bad sni"));
    assert(!config::validate_config(cfg));
    cfg.pools[0].discovery.sni_host.clear();

    // 5. Non-discovery pool with empty targets (omitted or []) must still be rejected
    cfg.pools[0].discovery.enabled = false;
    assert(cfg.pools[0].targets.len == 0);
    assert(!config::validate_config(cfg));

    var no_disc_empty: u8[>..] = [];
    no_disc_empty.append("{\"listeners\":[{\"name\":\"http-in\",\"bind_host\":\"127.0.0.1\",");
    no_disc_empty.append("\"bind_port\":8080,\"protocol\":\"http\"}],");
    no_disc_empty.append("\"control\":{\"bearer_token\":\"0123456789abcdef\"},");
    no_disc_empty.append("\"pools\":[{\"name\":\"app\",\"targets\":[]}],");
    no_disc_empty.append("\"routes\":[{\"name\":\"root\",\"host\":\"*\",");
    no_disc_empty.append("\"path_prefix\":\"/\",\"pool\":\"app\"}]}");
    assert(config::parse_config_json(no_disc_empty[..], cfg));
    assert(!config::validate_config(cfg));
}

fn test_edge_setenv_fail_closed() {
    let _ = config::set_process_env("EDGE_TEST_ENV_SAFE", "");
    defer { let _ = config::set_process_env("EDGE_TEST_ENV_SAFE", ""); };

    // Invalid keys: empty, '=', embedded NUL, and oversize (>= 512 bytes)
    assert(config::set_process_env("", "x") == -1);
    assert(config::set_process_env("BAD=KEY", "x") == -1);
    assert(config::set_process_env("BAD\x00KEY", "x") == -1);
    var big_key: u8[>..] = [];
    for _ in 512 { big_key.push('K'); }
    assert(config::set_process_env(big_key[..], "x") == -1);

    // Invalid values: embedded NUL and oversize (>= 4096 bytes)
    assert(config::set_process_env("EDGE_TEST_ENV_SAFE", "bad\x00val") == -1);
    var big_val: u8[>..] = [];
    for _ in 4096 { big_val.push('V'); }
    assert(config::set_process_env("EDGE_TEST_ENV_SAFE", big_val[..]) == -1);

    // Valid set, read-back, and unset
    assert(config::set_process_env("EDGE_TEST_ENV_SAFE", "ok_val") == 0);
    var got: u8[>..] = [];
    assert(env("EDGE_TEST_ENV_SAFE", got) && got[..] == "ok_val");
    assert(config::set_process_env("EDGE_TEST_ENV_SAFE", "") == 0);
    got.clear();
    assert(!env("EDGE_TEST_ENV_SAFE", got));
}

fn test_mtls_outlier_retry_config(cfg: config::EdgeConfig&) {
    // 1. Valid HTTPS mTLS listener + SNI override + outlier_detection + retry_budget
    var ok_json: u8[>..] = [];
    ok_json.append("{\"listeners\":[{\"name\":\"https-in\",\"bind_host\":\"127.0.0.1\",");
    ok_json.append("\"bind_port\":8443,\"protocol\":\"https\",");
    ok_json.append("\"tls\":{\"cert_file\":\"s.crt\",\"key_file\":\"s.key\"},");
    ok_json.append("\"client_ca_file\":\"ca.pem\",\"client_auth\":\"required\",");
    ok_json.append("\"client_cert_header\":true,");
    ok_json.append("\"sni_certs\":[{\"domain\":\"sub.test\",\"cert_file\":\"a.crt\",");
    ok_json.append("\"key_file\":\"a.key\",\"client_auth\":\"none\",");
    ok_json.append("\"client_cert_header\":false}]}],");
    ok_json.append("\"control\":{\"bearer_token\":\"0123456789abcdef\"},");
    ok_json.append("\"pools\":[{\"name\":\"app\",\"outlier_detection\":{\"enabled\":true,");
    ok_json.append("\"consecutive_5xx\":4,\"base_ejection_ms\":1500,\"max_ejection_percent\":60},");
    ok_json.append("\"retry_budget\":{\"enabled\":true,\"max_retry_percent\":25,");
    ok_json.append("\"min_concurrency\":2,\"window_ms\":5000},");
    ok_json.append("\"targets\":[{\"id\":\"t1\",\"host\":\"127.0.0.1\",\"port\":8080}]}],");
    ok_json.append("\"routes\":[{\"name\":\"root\",\"host\":\"*\",");
    ok_json.append("\"path_prefix\":\"/\",\"pool\":\"app\"}]}");
    assert(config::parse_config_json(ok_json[..], cfg));
    assert(config::validate_config(cfg));
    assert(cfg.listeners[0].client_ca_file[..] == "ca.pem");
    assert(cfg.listeners[0].client_auth == config::ClientAuthMode.Required);
    assert(cfg.listeners[0].client_cert_header);
    assert(cfg.listeners[0].sni_certs[0].has_client_auth_override);
    assert(cfg.listeners[0].sni_certs[0].client_auth == config::ClientAuthMode.None);
    assert(cfg.listeners[0].sni_certs[0].has_client_cert_header_override);
    assert(!cfg.listeners[0].sni_certs[0].client_cert_header);
    assert(cfg.pools[0].outlier_detection.enabled);
    assert(cfg.pools[0].outlier_detection.consecutive_5xx == 4);
    assert(cfg.pools[0].outlier_detection.base_ejection_ms == 1500);
    assert(cfg.pools[0].outlier_detection.max_ejection_percent == 60);
    assert(cfg.pools[0].retry_budget.enabled);
    assert(cfg.pools[0].retry_budget.max_retry_percent == 25);
    assert(cfg.pools[0].retry_budget.min_concurrency == 2);
    assert(cfg.pools[0].retry_budget.window_ms == 5000);

    // 2. Reject unsupported/invalid client_auth modes ("optional", "bogus")
    var opt_json: u8[>..] = [];
    opt_json.append("{\"listeners\":[{\"name\":\"h\",\"bind_host\":\"127.0.0.1\",");
    opt_json.append("\"bind_port\":8443,\"protocol\":\"https\",");
    opt_json.append("\"tls\":{\"cert_file\":\"s.crt\",\"key_file\":\"s.key\"},");
    opt_json.append("\"client_ca_file\":\"ca.pem\",\"client_auth\":\"optional\"}]}");
    assert(!config::parse_config_json(opt_json[..], cfg));

    // 3. Reject missing client_ca_file when required, dangling CA when none, and HTTP/TCP mTLS
    assert(config::parse_config_json(ok_json[..], cfg));
    cfg.listeners[0].client_ca_file.clear();
    assert(!config::validate_config(cfg));
    assert(cfg.listeners[0].client_ca_file.try_set("ca.pem"));
    cfg.listeners[0].client_auth = config::ClientAuthMode.None;
    assert(!config::validate_config(cfg));
    cfg.listeners[0].client_ca_file.clear();
    assert(config::validate_config(cfg));

    // HTTP listener must not allow client_cert_header or client_ca_file or client_auth
    cfg.listeners[0].protocol = config::ListenerProtocol.Http;
    cfg.listeners[0].tls.cert_file.clear();
    cfg.listeners[0].tls.key_file.clear();
    cfg.listeners[0].sni_certs.clear();
    assert(!config::validate_config(cfg));
    cfg.listeners[0].client_cert_header = false;
    assert(config::validate_config(cfg));
    assert(cfg.listeners[0].client_ca_file.try_set("ca.pem"));
    assert(!config::validate_config(cfg));

    // 4. Reject invalid outlier_detection & retry_budget bounds
    assert(config::parse_config_json(ok_json[..], cfg));
    cfg.pools[0].outlier_detection.consecutive_5xx = 0;
    assert(!config::validate_config(cfg));
    cfg.pools[0].outlier_detection.consecutive_5xx = 4;
    cfg.pools[0].outlier_detection.base_ejection_ms = 50;
    assert(!config::validate_config(cfg));
    cfg.pools[0].outlier_detection.base_ejection_ms = 1500;
    cfg.pools[0].outlier_detection.max_ejection_percent = 0;
    assert(!config::validate_config(cfg));
    cfg.pools[0].outlier_detection.max_ejection_percent = 101;
    assert(!config::validate_config(cfg));
    cfg.pools[0].outlier_detection.max_ejection_percent = 50;

    cfg.pools[0].retry_budget.window_ms = 50;
    assert(!config::validate_config(cfg));
    cfg.pools[0].retry_budget.window_ms = 5000;
    cfg.pools[0].retry_budget.max_retry_percent = 101;
    assert(!config::validate_config(cfg));
    cfg.pools[0].retry_budget.max_retry_percent = 20;
    assert(config::validate_config(cfg));
}

fn test_trusted_proxies_and_pure_tls12(cfg: config::EdgeConfig&) {
    var js: u8[>..] = [];
    js.append("{\"listeners\":[{\"name\":\"h\",\"bind_host\":\"127.0.0.1\",\"bind_port\":8443,");
    js.append("\"protocol\":\"https\",\"accept_proxy_protocol_v2\":true,");
    js.append("\"trusted_proxies\":[\"127.0.0.1/32\",\"10.0.0.0/8\",\"::1\"],");
    js.append("\"tls_backend\":\"auto\",\"tls_min_version\":\"1.2\",");
    js.append("\"tls\":{\"cert_file\":\"s.crt\",\"key_file\":\"s.key\"}}],");
    js.append("\"control\":{\"bind_host\":\"127.0.0.1\",\"bind_port\":9090,");
    js.append("\"bearer_token\":\"0123456789abcdef\"},");
    js.append("\"pools\":[{\"name\":\"p\",\"targets\":[{\"id\":\"t1\",\"host\":\"127.0.0.1\",\"port\":8080}]}],");
    js.append("\"routes\":[{\"name\":\"r\",\"host\":\"*\",\"path_prefix\":\"/\",\"pool\":\"p\"}]}");
    assert(config::parse_config_json(js[..], cfg) && config::validate_config(cfg));
    assert(cfg.listeners[0].trusted_proxies.len == 3);

    // Reject invalid CIDR/IP entries in trusted_proxies.
    assert(cfg.listeners[0].trusted_proxies[0].try_set("not-an-ip"));
    assert(!config::validate_config(cfg));
    assert(cfg.listeners[0].trusted_proxies[0].try_set("10.0.0.1/33"));
    assert(!config::validate_config(cfg));
    assert(cfg.listeners[0].trusted_proxies[0].try_set("127.0.0.1/32"));
    assert(config::validate_config(cfg));

    // Reject pure TLS with tls_min_version: "1.2", accept with "1.3".
    cfg.listeners[0].tls_backend = config::TlsBackendPolicy.Pure;
    assert(!config::validate_config(cfg));
    cfg.listeners[0].tls_min_version = tls::TlsMinVersion.Tls13;
    assert(config::validate_config(cfg));

    // Reject GOOSE_EDGE_TLS_BACKEND=pure combined with tls_min_version: "1.2".
    assert(config::parse_config_json(js[..], cfg));
    assert(config::set_process_env("GOOSE_EDGE_TLS_BACKEND", "pure") == 0);
    defer { let _ = config::set_process_env("GOOSE_EDGE_TLS_BACKEND", ""); };
    assert(config::apply_env_overrides(cfg));
    assert(cfg.listeners[0].tls_backend == config::TlsBackendPolicy.Pure);
    assert(!config::validate_config(cfg));
}

fn test_validation_diagnostics(cfg: config::EdgeConfig&) {
    var min_json: u8[>..] = [];
    append_minimal_valid_json(min_json);
    assert(config::parse_config_json(min_json[..], cfg));
    var err = config::ConfigError { .. };
    assert(config::validate_config_detailed(cfg, err));
    assert(err.path.len == 0);

    cfg.runtime.workers = 0;
    assert(!config::validate_config_detailed(cfg, err));
    assert(err.path[..] == "runtime.workers");
    assert(err.code[..] == "config.invalid");
    assert(err.message.len > 0);

    assert(config::parse_config_json(min_json[..], cfg));
    let _ = cfg.routes[0].pool.try_set("missing-pool");
    assert(!config::validate_config_detailed(cfg, err));
    assert(err.path[..] == "routes[0].pool");

    assert(config::parse_config_json(min_json[..], cfg));
    cfg.listeners[0].bind_port = 0;
    assert(!config::validate_config_detailed(cfg, err));
    assert(err.path[..] == "listeners[0].bind_port");

    assert(config::parse_config_json(min_json[..], cfg));
    cfg.pools[0].timeouts.read_ms = 0;
    assert(!config::validate_config_detailed(cfg, err));
    assert(err.path[..] == "pools[0].timeouts");
}

fn main() {
    var cfg = config::EdgeConfig { .. };
    test_valid_configs(cfg);
    test_hash_key_sources();
    test_rejections(cfg);
    test_acme_and_via_rejections(cfg);
    test_negative_json_parsing(cfg);
    test_access_log_path_validation(cfg);
    test_zeroize_and_file_load(cfg);
    test_acme_env_overrides(cfg);
    test_dns_discovery_config(cfg);
    test_edge_setenv_fail_closed();
    test_mtls_outlier_retry_config(cfg);
    test_trusted_proxies_and_pure_tls12(cfg);
    test_validation_diagnostics(cfg);
    print("EDGE_CONFIG_OK\n");
}
