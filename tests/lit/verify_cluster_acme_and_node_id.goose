// SPDX-License-Identifier: Apache-2.0
// RUN: goose build --offline -O0 --cc gcc %s -o %t.exe && %t.exe | %FileCheck %s
// CHECK: EDGE_CLUSTER_ACME_NODE_ID_OK

import std;
import json;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import cli from "Lemon4ksan/goose-cli@v0.1.0";
import goose_path from "Lemon4ksan/goose-path@v0.1.0";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import edge from "../..";

namespace client = wing_client;
namespace core = wing_core;
namespace security = wing_security;

struct TestAcmeBridge {
    publish_count: i32 = 0,
    clear_count:   i32 = 0,
    install_count: i32 = 0,
}

fn wing_client::acme_publish_http01(b: TestAcmeBridge&, token: const u8[:], key_auth: const u8[:]) -> bool {
    let _ = token;
    let _ = key_auth;
    b.publish_count += 1;
    return true;
}

fn wing_client::acme_clear_http01(b: TestAcmeBridge&, token: const u8[:]) {
    let _ = token;
    b.clear_count += 1;
}

fn acme_mgr::acme_install_sni_cert(
    b:        TestAcmeBridge&,
    domain:   const u8[:],
    cert_pem: const u8[:],
    key_pem:  const u8[:],
) -> bool {
    let _ = domain;
    let _ = cert_pem;
    let _ = key_pem;
    b.install_count += 1;
    return true;
}

recursive fn clear_test_dir_recursive(dir: const u8[:]) {
    if !is_dir(dir) {
        if file_exists(dir) {
            let _ = delete_file(dir);
        }
        return;
    }
    var subdirs: u8[..512][..32] = [];
    {
        var names: u8[>..] = [];
        if list_dir(dir, names) {
            var pos: i64 = 0;
            while pos < names.len {
                let rel_nl = names[pos..].index_of_byte('\n');
                let end = if rel_nl >= 0 { pos + rel_nl } else { names.len };
                let entry = names[pos..end];
                if entry.len > 0 {
                    var child: u8[..512] = [];
                    assert(
                        child.try_append(dir) && child.try_push('/') && child.try_append(entry),
                    );
                    if is_dir(child[..]) {
                        assert(subdirs.try_push(child));
                    } else {
                        let _ = delete_file(child[..]);
                    }
                }
                pos = if rel_nl >= 0 { end + 1 } else { names.len };
            }
        }
    }
    for i in subdirs.len {
        clear_test_dir_recursive(subdirs[i][..]);
    }
    let _ = delete_dir(dir);
}

fn append_base_json(out: u8[>..]&, runtime_extra: const u8[:]) {
    out.clear();
    out.append("{\"listeners\":[{\"name\":\"http-in\",\"bind_host\":\"127.0.0.1\",");
    out.append("\"bind_port\":8080,\"protocol\":\"http\"}],");
    out.append("\"control\":{\"bearer_token\":\"0123456789abcdef\"},");
    out.append("\"pools\":[{\"name\":\"app\",\"targets\":[");
    out.append("{\"id\":\"t1\",\"host\":\"127.0.0.1\",\"port\":3000}]}],");
    out.append("\"routes\":[{\"name\":\"root\",\"host\":\"*\",\"path_prefix\":\"/\",\"pool\":\"app\"}]");
    if runtime_extra.len > 0 {
        out.append(",\"runtime\":{");
        out.append(runtime_extra);
        out.push('}');
    }
    out.push('}');
}

fn clear_node_env() {
    let _ = config::set_process_env("EDGE_NODE_ID", "");
}

fn is_valid_auto_edge_id(id: const u8[:]) -> bool {
    let hex_part, ok = id.strip_prefix("edge-");
    guard ok && hex_part.len == 12 else { return false; }
    for b in hex_part {
        guard goose_core::is_ascii_digit(b) || (b >= 'a' && b <= 'f') else { return false; }
    }
    return true;
}

fn test_node_id_config_and_status() {
    clear_node_env();
    defer clear_node_env();

    var cfg = config::EdgeConfig { .. };
    defer config::reset_edge_config(cfg);
    var raw: u8[>..] = [];

    // 1. JSON runtime.node_id parsing and invalid char rejection
    append_base_json(raw, "\"node_id\":\"edge-json-01\"");
    assert(config::parse_config_json(raw[..], cfg));
    assert(config::validate_config(cfg));
    assert(cfg.runtime.node_id[..] == "edge-json-01");

    let bad_ids: const u8[:][4] = ["bad id", "bad\"id", "bad'id", "bad\tid"];
    for bid in bad_ids {
        assert(cfg.runtime.node_id.try_set(bid));
        assert(!config::validate_config(cfg));
    }

    // 2. EDGE_NODE_ID env override (valid & transactional rejection)
    append_base_json(raw, "\"node_id\":\"edge-json-01\"");
    assert(config::parse_config_json(raw[..], cfg));
    assert(config::set_process_env("EDGE_NODE_ID", "edge-env-02") == 0);
    assert(config::apply_env_overrides(cfg));
    assert(config::validate_config(cfg));
    assert(cfg.runtime.node_id[..] == "edge-env-02");

    assert(config::set_process_env("EDGE_NODE_ID", "invalid node id") == 0);
    assert(!config::apply_env_overrides(cfg));
    assert(cfg.runtime.node_id[..] == "edge-env-02");
    clear_node_env();

    // 3. Auto-generated edge-<hex12> node_id, reload preservation, status JSON & Prometheus metrics
    append_base_json(raw, "");
    assert(config::parse_config_json(raw[..], cfg));
    assert(config::validate_config(cfg));

    var st = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(st);
    assert(state::init_coordinator_state(cfg, 1000, st));
    assert(is_valid_auto_edge_id(st.node_id[..]));

    var auto_id: u8[..64] = [];
    assert(auto_id.try_set(st.node_id[..]));

    var status_json: u8[>..] = [];
    state::render_status_json(st, 1010, status_json);
    var jdoc: json::Node[>..] = [];
    var jdec: u8[>..]         = [];
    let jroot, jerr = json::parse(status_json[..], jdoc, jdec);
    assert(jerr.len == 0);
    let got_nid, ok_nid = json::as_string(json::member(jroot, "node_id"));
    assert(ok_nid && got_nid == auto_id[..]);

    var prom: u8[>..] = [];
    state::render_prometheus_metrics(st, 1010, prom);
    assert(goose_core::contains(prom[..], "# HELP edge_node_info"));
    assert(goose_core::contains(prom[..], "# TYPE edge_node_info gauge"));
    var expected_metric: u8[..128] = [];
    assert(expected_metric.try_append("edge_node_info{node_id=\""));
    assert(expected_metric.try_append(auto_id[..]));
    assert(expected_metric.try_append("\"} 1\n"));
    assert(goose_core::contains(prom[..], expected_metric[..]));

    // Reload omitting node_id must preserve existing auto-generated node_id
    var reload_cmd = state::ControlCmd { op: state::ControlOp.ReloadConfig, .. };
    defer state::zeroize_control_cmd(reload_cmd);
    append_base_json(reload_cmd.config_json, "\"workers\":2");
    var reply = state::ControlReply { .. };
    assert(state::apply_control_cmd(st, reload_cmd, 0, 1020, reply));
    assert(reply.status_code == 200);
    assert(st.node_id[..] == auto_id[..]);

    // Reload specifying runtime.node_id updates st.node_id
    append_base_json(reload_cmd.config_json, "\"node_id\":\"edge-reloaded-03\"");
    assert(state::apply_control_cmd(st, reload_cmd, 0, 1030, reply));
    assert(reply.status_code == 200);
    assert(st.node_id[..] == "edge-reloaded-03");
}

fn test_http01_challenge_store_and_snapshot_fallback() {
    let store_dir = "build/tmp_cluster_acme_store";
    clear_test_dir_recursive(store_dir);
    defer clear_test_dir_recursive(store_dir);

    assert(acme_mgr::is_valid_acme_challenge_token("LoqXcYV8q5ONbJQxbmR7SC"));
    assert(acme_mgr::is_valid_acme_challenge_token("a_b-C_123"));
    assert(!acme_mgr::is_valid_acme_challenge_token(""));
    assert(!acme_mgr::is_valid_acme_challenge_token("../evil"));
    assert(!acme_mgr::is_valid_acme_challenge_token("a.b"));
    assert(!acme_mgr::is_valid_acme_challenge_token("a/b"));
    assert(!acme_mgr::is_valid_acme_challenge_token("a\\b"));

    let tok:      const u8[:] = "LoqXcYV8q5ONbJQxbmR7SC";
    let key_auth: const u8[:] = "LoqXcYV8q5ONbJQxbmR7SC.NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";
    assert(acme_mgr::save_http01_challenge_file(store_dir, tok, key_auth));
    assert(file_exists("build/tmp_cluster_acme_store/challenges/LoqXcYV8q5ONbJQxbmR7SC.txt"));

    var loaded: u8[..512] = [];
    assert(acme_mgr::load_http01_challenge_file(store_dir, tok, loaded));
    assert(loaded[..] == key_auth);

    // Path traversal rejection clears output buffer
    assert(!acme_mgr::save_http01_challenge_file(store_dir, "../evil", key_auth));
    assert(!acme_mgr::save_http01_challenge_file(store_dir, "a.b", key_auth));
    assert(!acme_mgr::save_http01_challenge_file(store_dir, "a/b", key_auth));
    assert(!acme_mgr::load_http01_challenge_file(store_dir, "../evil", loaded));
    assert(loaded.len == 0);
    assert(!acme_mgr::delete_http01_challenge_file(store_dir, "../evil"));

    // Snapshot wire roundtrip with acme_storage_dir + dataplane disk fallback
    var cfg = config::EdgeConfig { .. };
    defer config::reset_edge_config(cfg);
    var raw: u8[>..] = [];
    append_base_json(raw, "\"node_id\":\"follower-01\"");
    assert(config::parse_config_json(raw[..], cfg));
    cfg.listeners[0].redirect_to_https = true;
    cfg.acme.enabled = true;
    assert(cfg.acme.directory_url.try_set("https://acme-v02.api.letsencrypt.org/directory"));
    assert(cfg.acme.contact_email.try_set("ops@example.test"));
    assert(cfg.acme.storage_dir.try_set(store_dir));
    let acme_dom: u8[..255] = "example.test";
    assert(cfg.acme.domains.try_push(acme_dom));
    cfg.acme.accept_tos = true;
    assert(config::validate_config(cfg));

    var st = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(st);
    assert(state::init_coordinator_state(cfg, 2000, st));

    var snap_tx = state::RuntimeSnapshot { .. };
    var snap_rx = state::RuntimeSnapshot { .. };
    defer state::zeroize_runtime_snapshot(snap_tx);
    defer state::zeroize_runtime_snapshot(snap_rx);
    assert(state::build_runtime_snapshot(st, snap_tx));
    assert(snap_tx.acme_storage_dir[..] == store_dir);

    var wire: u8[>..] = [];
    assert(state::encode_runtime_snapshot(snap_tx, wire));
    assert(state::decode_runtime_snapshot(wire[..], snap_rx));
    assert(snap_rx.acme_storage_dir[..] == store_dir);
    assert(snap_rx.runtime.node_id[..] == "follower-01");
    assert(snap_rx.acme_challenges.len == 0);

    var limiters: security::EdgeRateLimiter[>..] = [];
    var head = dataplane::ProxyRequestHead { .. };
    var body_off: i64 = 0;
    let req_wire: const u8[:] = "GET /.well-known/acme-challenge/LoqXcYV8q5ONbJQxbmR7SC HTTP/1.1\r\nHost: example.test\r\n\r\n";
    assert(dataplane::parse_http1_request_head(req_wire, 8192, "198.51.100.1", false, head, body_off) == 1);

    var dec = dataplane::CoreDecision { .. };
    defer dataplane::reset_core_decision(dec);
    assert(dataplane::evaluate_request_core(snap_rx, limiters, snap_rx.listeners[0], head, 1000000000, dec));
    assert(dec.action == dataplane::CoreAction.ServeAcme && dec.status_code == 200);
    assert(dec.response_body[..] == key_auth);

    // Traversal URI is rejected at ingress with 400; unknown non-traversal ACME token falls through to 308 HTTPS redirect.
    let bad_req: const u8[:] = "GET /.well-known/acme-challenge/../evil HTTP/1.1\r\nHost: example.test\r\n\r\n";
    assert(dataplane::parse_http1_request_head(bad_req, 8192, "198.51.100.1", false, head, body_off) == -1);
    assert(head.error_status == 400);

    var trav_head = dataplane::ProxyRequestHead { .. };
    assert(trav_head.method.try_set("GET"));
    assert(trav_head.host.try_set("example.test"));
    assert(trav_head.uri.try_set("/.well-known/acme-challenge/../evil"));
    assert(dataplane::evaluate_request_core(snap_rx, limiters, snap_rx.listeners[0], trav_head, 1000000000, dec));
    assert(dec.action == dataplane::CoreAction.RespondError && dec.status_code == 400);

    let miss_req: const u8[:] = "GET /.well-known/acme-challenge/not!valid HTTP/1.1\r\nHost: example.test\r\n\r\n";
    assert(dataplane::parse_http1_request_head(miss_req, 8192, "198.51.100.1", false, head, body_off) == 1);
    assert(dataplane::evaluate_request_core(snap_rx, limiters, snap_rx.listeners[0], head, 1000000000, dec));
    assert(dec.action == dataplane::CoreAction.RedirectHttps && dec.status_code == 308);

    // Idempotent delete removes file and prevents subsequent disk fallback
    assert(acme_mgr::delete_http01_challenge_file(store_dir, tok));
    assert(acme_mgr::delete_http01_challenge_file(store_dir, tok));
    assert(!acme_mgr::load_http01_challenge_file(store_dir, tok, loaded));
}

fn test_acme_leader_lock_and_follower_skip() {
    let lock_dir = "build/tmp_cluster_acme_lock";
    clear_test_dir_recursive(lock_dir);
    defer clear_test_dir_recursive(lock_dir);

    // 1. Acquire, conflict, self-renew, expiry takeover, and release
    assert(acme_mgr::try_acquire_acme_leader_lock(lock_dir, "node-a", 1000, 300));
    assert(file_exists("build/tmp_cluster_acme_lock/acme.leader.lock"));
    assert(!acme_mgr::try_acquire_acme_leader_lock(lock_dir, "node-b", 1100, 300));
    assert(acme_mgr::try_acquire_acme_leader_lock(lock_dir, "node-a", 1200, 300));
    assert(!acme_mgr::try_acquire_acme_leader_lock(lock_dir, "node-b", 1499, 300));
    assert(acme_mgr::try_acquire_acme_leader_lock(lock_dir, "node-b", 1500, 300));
    assert(!acme_mgr::release_acme_leader_lock(lock_dir, "node-a"));
    assert(acme_mgr::release_acme_leader_lock(lock_dir, "node-b"));
    assert(!file_exists("build/tmp_cluster_acme_lock/acme.leader.lock"));
    assert(acme_mgr::release_acme_leader_lock(lock_dir, "node-b"));

    // 2. Follower node skips ACME issuance cleanly while leader holds lock
    assert(acme_mgr::try_acquire_acme_leader_lock(lock_dir, "leader-node", 2000, 300));
    var acme_cfg = config::AcmeConfig {
        enabled:           true,
        contact_email:     "ops@example.test",
        renew_before_days: 30,
        accept_tos:        true,
        ..
    };
    assert(acme_cfg.directory_url.try_set("https://127.0.0.1:1/directory"));
    assert(acme_cfg.storage_dir.try_set(lock_dir));
    let dom: u8[..255] = "edge.example.test";
    assert(acme_cfg.domains.try_push(dom));

    var sess = client::new_session(client::Config { timeout_ms: 500, .. });
    defer sess.close();
    var bridge = TestAcmeBridge { .. };
    assert(acme_mgr::reconcile_acme_domains(acme_cfg, sess, 2050, bridge, "follower-node") == 0);
    assert(bridge.publish_count == 0 && bridge.install_count == 0);
    assert(!file_exists("build/tmp_cluster_acme_lock/account.key.pem"));
    assert(acme_mgr::release_acme_leader_lock(lock_dir, "leader-node"));
}

fn test_control_allow_insecure_http() {
    let _ = config::set_process_env("EDGE_CONTROL_ALLOW_INSECURE_HTTP", "");
    defer {
        let _ = config::set_process_env("EDGE_CONTROL_ALLOW_INSECURE_HTTP", "");
    };

    var cfg = config::EdgeConfig { .. };
    defer config::reset_edge_config(cfg);
    var raw: u8[>..] = [];
    append_base_json(raw, "");
    assert(config::parse_config_json(raw[..], cfg));
    assert(cfg.control.bind_host.try_set("0.0.0.0"));
    assert(!cfg.control.allow_insecure_http);
    assert(!config::validate_config(cfg));
    assert(!control::validate_listener_security(cfg.control));

    // JSON opt-in unlocks non-loopback HTTP control listener validation
    raw.clear();
    raw.append("{\"listeners\":[{\"name\":\"http-in\",\"bind_host\":\"127.0.0.1\",");
    raw.append("\"bind_port\":8080,\"protocol\":\"http\"}],");
    raw.append("\"control\":{\"bind_host\":\"0.0.0.0\",\"allow_insecure_http\":true,");
    raw.append("\"bearer_token\":\"0123456789abcdef\"},");
    raw.append("\"pools\":[{\"name\":\"app\",\"targets\":[");
    raw.append("{\"id\":\"t1\",\"host\":\"127.0.0.1\",\"port\":3000}]}],");
    raw.append("\"routes\":[{\"name\":\"root\",\"host\":\"*\",\"path_prefix\":\"/\",\"pool\":\"app\"}]}");
    assert(config::parse_config_json(raw[..], cfg));
    assert(cfg.control.allow_insecure_http);
    assert(config::validate_config(cfg));
    assert(control::validate_listener_security(cfg.control));

    // Env override (valid toggle + fail-closed invalid boolean)
    assert(config::set_process_env("EDGE_CONTROL_ALLOW_INSECURE_HTTP", "false") == 0);
    assert(config::apply_env_overrides(cfg));
    assert(!cfg.control.allow_insecure_http);
    assert(!config::validate_config(cfg));

    assert(config::set_process_env("EDGE_CONTROL_ALLOW_INSECURE_HTTP", "1") == 0);
    assert(config::apply_env_overrides(cfg));
    assert(cfg.control.allow_insecure_http && config::validate_config(cfg));

    assert(config::set_process_env("EDGE_CONTROL_ALLOW_INSECURE_HTTP", "maybe") == 0);
    assert(!config::apply_env_overrides(cfg));
    assert(cfg.control.allow_insecure_http);
}

struct AcmeCoordThreadArgs {
    ack_ring:  core::SpscRing = core::SpscRing { .. },
    done_ring: core::SpscRing = core::SpscRing { .. },
}

thread_fn run_acme_coord_ack_worker(args: AcmeCoordThreadArgs) {
    var cfg = config::EdgeConfig { .. };
    defer config::reset_edge_config(cfg);
    var raw: u8[>..] = [];
    append_base_json(raw, "");
    assert(config::parse_config_json(raw[..], cfg));

    var st = state::CoordinatorState { .. };
    var snap = state::RuntimeSnapshot { .. };
    defer {
        state::zeroize_runtime_snapshot(snap);
        state::zeroize_coordinator_state(st);
    };
    assert(state::init_coordinator_state(cfg, 1000, st));

    var w_ring, ok_w = core::spsc_init(65536);
    assert(ok_w);
    defer core::spsc_close(w_ring);
    var gw = gateway_internal::GatewayHandles {
        num_workers:   1,
        acme_ack_ring: args.ack_ring,
        ..
    };
    gw.coord_rings[0] = w_ring;

    var need_retry = false;
    var processed_total: i64 = 0;
    let dl = core::deadline_after(core::millis(3000));
    while processed_total < 2 && dl.remaining().nanos > 0 {
        if gateway_internal::process_coordinator_acme_events(st, snap, gw, need_retry) {
            processed_total += 1;
            state::spsc_discard_framed_rx(w_ring);
        }
        core::sleep(core::millis(1));
    }
    let _ = core::spsc_push(args.done_ring, processed_total as u64);
}

fn test_acme_ack_correlation_ids() {
    var ack_ring, ok_a = core::spsc_init(16);
    var done_ring, ok_d = core::spsc_init(4);
    assert(ok_a && ok_d);
    defer {
        core::spsc_close(ack_ring);
        core::spsc_close(done_ring);
    };

    // 1. Stale ACK word (mismatched seq) is skipped until matching correlation ID arrives.
    assert(core::spsc_push(ack_ring, gateway_internal::pack_acme_coord_ack(999, false)));
    assert(core::spsc_push(ack_ring, gateway_internal::pack_acme_coord_ack(7, true)));
    assert(gateway_internal::wait_acme_coord_ack(ack_ring, 7));

    // 2. End-to-end bridge + coordinator skips stale ACK (888) and matches monotonic seq 1 & 2.
    assert(core::spsc_push(ack_ring, gateway_internal::pack_acme_coord_ack(888, false)));
    let tid = thread_spawn(run_acme_coord_ack_worker, AcmeCoordThreadArgs {
        ack_ring:  ack_ring,
        done_ring: done_ring,
    });

    var bridge = gateway_internal::GatewayAcmeBridge {
        ack_ring: ack_ring,
        ..
    };
    assert(bridge.next_req_id == 1);
    assert(wing_client::acme_publish_http01(bridge, "TokCorr0123456789abcd", "TokCorr0123456789abcd.key"));
    assert(bridge.next_req_id == 2);

    // Clearing a non-existent challenge yields ack_ok = false matched on req_id == 2.
    wing_client::acme_clear_http01(bridge, "MissingToken012345678");
    assert(bridge.next_req_id == 3);

    assert(thread_wait(tid));
    var done_val: u64 = 0;
    assert(core::spsc_pop(done_ring, done_val) && done_val == 2);
}

fn main() {
    test_node_id_config_and_status();
    test_http01_challenge_store_and_snapshot_fallback();
    test_acme_leader_lock_and_follower_skip();
    test_control_allow_insecure_http();
    test_acme_ack_correlation_ids();
    print("EDGE_CLUSTER_ACME_NODE_ID_OK\n");
}
