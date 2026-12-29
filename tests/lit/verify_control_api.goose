// SPDX-License-Identifier: Apache-2.0
// RUN: goose build --offline -O0 --cc gcc %s -o %t.exe
// RUN: %t.exe | %FileCheck %s
// CHECK: EDGE_CONTROL_OK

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
namespace http = wing_http;
namespace net = wing_net;
namespace tls = wing_tls;

const TEST_TOKEN: const u8[:] = "control-secret-token-0123456789";

struct RecordingExec {
    calls:          i64               = 0,
    fail_transport: bool              = false,
    last_cmd:       state::ControlCmd = state::ControlCmd { .. },
}

fn reset_recording_exec(ex: RecordingExec&) {
    ex.calls = 0;
    ex.fail_transport = false;
    state::zeroize_control_cmd(ex.last_cmd);
    ex.last_cmd = state::ControlCmd { .. };
}

fn control::exec_control_cmd(
    ex:        RecordingExec&,
    cmd:       const state::ControlCmd&,
    out_reply: state::ControlReply&,
) -> bool {
    ex.calls += 1;
    ex.last_cmd = state::ControlCmd {
        req_id:      cmd.req_id,
        op:          cmd.op,
        pool_name:   cmd.pool_name,
        target_id:   cmd.target_id,
        host:        cmd.host,
        port:        cmd.port,
        weight:      cmd.weight,
        use_tls:     cmd.use_tls,
        sni_host:    cmd.sni_host,
        draining:    cmd.draining,
        force:       cmd.force,
        config_path: cmd.config_path,
        ..
    };
    ex.last_cmd.config_json.append(cmd.config_json[..]);
    if ex.fail_transport {
        return false;
    }
    out_reply.req_id = cmd.req_id;
    out_reply.status_code = 200;
    let _ = out_reply.content_type.try_set("application/json");
    out_reply.body.clear();
    out_reply.body.append("{\"ok\":true}");
    return true;
}

var g_coord_test_st: state::CoordinatorState = state::CoordinatorState { .. };

struct CoordExec {
    calls:      i64 = 0,
    live_conns: i32 = 0,
}

fn control::exec_control_cmd(
    ex:        CoordExec&,
    cmd:       const state::ControlCmd&,
    out_reply: state::ControlReply&,
) -> bool {
    ex.calls += 1;
    let _ = state::apply_control_cmd(g_coord_test_st, cmd, ex.live_conns, 1050, out_reply);
    return true;
}

fn make_http_req(
    method: const u8[:],
    url:    const u8[:],
    auth:   const u8[:] = "",
    body:   const u8[:] = "",
) -> http::Request {
    var req = http::new_request(method, url);
    if auth.len > 0 {
        http::set_header(req, "Authorization", auth);
    }
    if body.len > 0 {
        req.body.append(body);
    }
    return req;
}

fn dispatch_req<Exec>(
    method:   const u8[:],
    url:      const u8[:],
    auth:     const u8[:],
    body:     const u8[:],
    res:      http::Response&,
    tok:      const u8[:],
    draining: bool,
    ex:       Exec&,
) {
    let req = make_http_req(method, url, auth, body);
    control::dispatch_control_http(req, res, tok, draining, ex);
}

fn make_bearer_val(tok: const u8[:], scheme: const u8[:] = "Bearer ") -> u8[..512] {
    var out: u8[..512] = [];
    assert(out.try_append(scheme) && out.try_append(tok));
    return out;
}

fn test_healthz_endpoint() {
    var ex = RecordingExec { .. };
    defer reset_recording_exec(ex);
    var res = http::Response { .. };

    // Active -> 200 without Authorization
    let req_ok = make_http_req("GET", "/healthz");
    control::dispatch_control_http(req_ok, res, TEST_TOKEN, false, ex);
    assert(res.status_code == 200);
    assert(goose_core::contains(res.body[..], "ok"));
    assert(ex.calls == 0);

    // Draining -> 503 without Authorization
    control::dispatch_control_http(req_ok, res, TEST_TOKEN, true, ex);
    assert(res.status_code == 503);
    assert(goose_core::contains(res.body[..], "draining"));
    assert(ex.calls == 0);

    // Wrong method on /healthz -> 405
    let req_post = make_http_req("POST", "/healthz");
    control::dispatch_control_http(req_post, res, TEST_TOKEN, false, ex);
    assert(res.status_code == 405);
    assert(ex.calls == 0);
}

fn assert_auth_endpoint_matrix(
    m:          const u8[:],
    u:          const u8[:],
    b:          const u8[:],
    valid_auth: const u8[:],
    bad_toks:   const u8[..512][5]&,
    res:        http::Response&,
    ex:         RecordingExec&,
) {
    let before = ex.calls;
    dispatch_req(m, u, "", b, res, TEST_TOKEN, false, ex);
    assert(res.status_code == 401 && ex.calls == before);

    dispatch_req(m, u, "Basic YWRtaW46MTIz", b, res, TEST_TOKEN, false, ex);
    assert(res.status_code == 401 && ex.calls == before);
    dispatch_req(m, u, "Bearer ", b, res, TEST_TOKEN, false, ex);
    assert(res.status_code == 401 && ex.calls == before);

    for k in 5 {
        dispatch_req(m, u, bad_toks[k][..], b, res, TEST_TOKEN, false, ex);
        assert(res.status_code == 401 && ex.calls == before);
    }

    dispatch_req(m, u, valid_auth, b, res, TEST_TOKEN, false, ex);
    assert(res.status_code == 200 && ex.calls == before + 1);
}

fn test_bearer_auth_matrix() {
    var ex = RecordingExec { .. };
    defer reset_recording_exec(ex);
    var res = http::Response { .. };

    let valid_auth = make_bearer_val(TEST_TOKEN);
    let lower_auth = make_bearer_val(TEST_TOKEN, "bearer ");

    var tok_first: u8[..64] = [];
    assert(tok_first.try_set(TEST_TOKEN));
    tok_first[0] = tok_first[0] ^ 1;
    var tok_mid: u8[..64] = [];
    assert(tok_mid.try_set(TEST_TOKEN));
    tok_mid[15] = tok_mid[15] ^ 1;
    var tok_last: u8[..64] = [];
    assert(tok_last.try_set(TEST_TOKEN));
    tok_last[tok_last.len - 1] = tok_last[tok_last.len - 1] ^ 1;
    var tok_long: u8[..64] = [];
    assert(tok_long.try_set(TEST_TOKEN) && tok_long.try_push('x'));

    let bad_toks: u8[..512][5] = [
        make_bearer_val(tok_first[..]),
        make_bearer_val(tok_mid[..]),
        make_bearer_val(tok_last[..]),
        make_bearer_val(TEST_TOKEN[..TEST_TOKEN.len - 1]),
        make_bearer_val(tok_long[..]),
    ];

    let endpoints_m: (const u8[:])[7] = [
        "GET", "GET", "POST", "DELETE", "POST", "POST", "POST",
    ];
    let endpoints_u: (const u8[:])[7] = [
        "/_lb/status",
        "/metrics",
        "/_lb/pools/api/targets",
        "/_lb/pools/api/targets/n1",
        "/_lb/pools/api/targets/n1/drain",
        "/_lb/pools/api/targets/n1/weight",
        "/_lb/reload",
    ];
    let endpoints_b: (const u8[:])[7] = [
        "",
        "",
        "{\"id\":\"n1\",\"host\":\"127.0.0.1\",\"port\":8081,\"weight\":10}",
        "",
        "{\"drain\":true}",
        "{\"weight\":50}",
        "",
    ];

    for i in 7 {
        assert_auth_endpoint_matrix(
            endpoints_m[i], endpoints_u[i], endpoints_b[i],
            valid_auth[..], bad_toks, res, ex,
        );
    }

    dispatch_req("GET", "/_lb/status", lower_auth[..], "", res, TEST_TOKEN, false, ex);
    assert(res.status_code == 200);

    let calls_before_empty = ex.calls;
    dispatch_req("GET", "/_lb/status", "Bearer ", "", res, "", false, ex);
    assert(res.status_code == 401 && ex.calls == calls_before_empty);
}

fn test_command_mapping_and_validation_edge_cases() {
    var ex = RecordingExec { .. };
    defer reset_recording_exec(ex);
    var res = http::Response { .. };
    let auth = make_bearer_val(TEST_TOKEN);

    // 1. AddTarget parses all fields cleanly
    var add_json_buf: u8[>..] = [];
    add_json_buf.append("{\"id\":\"t9\",\"host\":\"10.0.0.9\",\"port\":8443,");
    add_json_buf.append("\"weight\":42,\"use_tls\":true,\"sni_host\":\"svc.internal\"}");
    let add_json = add_json_buf[..];
    dispatch_req("POST", "/_lb/pools/api/targets", auth[..], add_json, res, TEST_TOKEN, false, ex);
    assert(res.status_code == 200 && ex.calls == 1);
    assert(ex.last_cmd.op == state::ControlOp.AddTarget);
    assert(ex.last_cmd.pool_name[..] == "api");
    assert(ex.last_cmd.target_id[..] == "t9");
    assert(ex.last_cmd.host[..] == "10.0.0.9");
    assert(ex.last_cmd.port == 8443);
    assert(ex.last_cmd.weight == 42);
    assert(ex.last_cmd.use_tls);
    assert(ex.last_cmd.sni_host[..] == "svc.internal");

    // Malformed AddTarget inputs MUST return 400 without calling exec
    let bad_adds: (const u8[:])[10] = [
        "",
        "{broken",
        "[]",
        "{\"host\":\"127.0.0.1\",\"port\":8080}",
        "{\"id\":\"n1\",\"port\":8080}",
        "{\"id\":\"n1\",\"host\":\"127.0.0.1\"}",
        "{\"id\":\"n1\",\"host\":\"127.0.0.1\",\"port\":0}",
        "{\"id\":\"n1\",\"host\":\"127.0.0.1\",\"port\":65536}",
        "{\"id\":\"n1\",\"host\":\"127.0.0.1\",\"port\":8080,\"weight\":0}",
        "{\"id\":\"n1\",\"host\":\"127.0.0.1\",\"port\":8080,\"weight\":1001}",
    ];
    for body in bad_adds {
        dispatch_req("POST", "/_lb/pools/api/targets", auth[..], body, res, TEST_TOKEN, false, ex);
        assert(res.status_code == 400 && ex.calls == 1);
    }

    // Wrong field types & unknown JSON keys & invalid target_id segment -> 400 without calling exec
    let bad_add_types: (const u8[:])[7] = [
        "{\"id\":123,\"host\":\"127.0.0.1\",\"port\":8080}",
        "{\"id\":\"n1\",\"host\":\"127.0.0.1\",\"port\":\"8080\"}",
        "{\"id\":\"n1\",\"host\":\"127.0.0.1\",\"port\":8080,\"unknown\":true}",
        "{\"id\":\"..\",\"host\":\"127.0.0.1\",\"port\":8080}",
        "{\"id\":\"a/b\",\"host\":\"127.0.0.1\",\"port\":8080}",
        "{\"id\":\"a%2fb\",\"host\":\"127.0.0.1\",\"port\":8080}",
        "{\"id\":\"bad id\",\"host\":\"127.0.0.1\",\"port\":8080}",
    ];
    for bad_t in bad_add_types {
        dispatch_req("POST", "/_lb/pools/api/targets", auth[..], bad_t, res, TEST_TOKEN, false, ex);
        assert(res.status_code == 400 && ex.calls == 1);
    }

    // 2. DeleteTarget with ?force=1, ?force=true, ?force=0, missing force, invalid & oversize ?force=
    dispatch_req("DELETE", "/_lb/pools/api/targets/n1?force=1", auth[..], "", res, TEST_TOKEN, false, ex);
    assert(res.status_code == 200 && ex.calls == 2);
    assert(ex.last_cmd.op == state::ControlOp.DeleteTarget);
    assert(ex.last_cmd.pool_name[..] == "api" && ex.last_cmd.target_id[..] == "n1" && ex.last_cmd.force);

    dispatch_req(
        "DELETE", "/_lb/pools/api/targets/n1?foo=bar&force=true#frag", auth[..], "",
        res, TEST_TOKEN, false, ex,
    );
    assert(res.status_code == 200 && ex.calls == 3 && ex.last_cmd.force);

    dispatch_req("DELETE", "/_lb/pools/api/targets/n1", auth[..], "", res, TEST_TOKEN, false, ex);
    assert(res.status_code == 200 && ex.calls == 4 && !ex.last_cmd.force);

    dispatch_req("DELETE", "/_lb/pools/api/targets/n1?force=0", auth[..], "", res, TEST_TOKEN, false, ex);
    assert(res.status_code == 200 && ex.calls == 5 && !ex.last_cmd.force);

    dispatch_req("DELETE", "/_lb/pools/api/targets/n1?force=bogus", auth[..], "", res, TEST_TOKEN, false, ex);
    assert(res.status_code == 400 && ex.calls == 5);

    dispatch_req("DELETE", "/_lb/pools/api/targets/n1?force", auth[..], "", res, TEST_TOKEN, false, ex);
    assert(res.status_code == 400 && ex.calls == 5);

    dispatch_req(
        "DELETE",
        "/_lb/pools/api/targets/n1?force=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        auth[..], "", res, TEST_TOKEN, false, ex,
    );
    assert(res.status_code == 400 && ex.calls == 5);

    // 3. SetDrain (target & global), including rejecting unknown JSON keys like {"draining": false}
    dispatch_req("POST", "/_lb/pools/api/targets/n1/drain", auth[..], "", res, TEST_TOKEN, false, ex);
    assert(res.status_code == 200 && ex.calls == 6);
    assert(ex.last_cmd.op == state::ControlOp.SetDrain && ex.last_cmd.draining);

    dispatch_req(
        "POST", "/_lb/pools/api/targets/n1/drain", auth[..], "{\"drain\":false}",
        res, TEST_TOKEN, false, ex,
    );
    assert(res.status_code == 200 && ex.calls == 7 && !ex.last_cmd.draining);

    dispatch_req(
        "POST", "/_lb/pools/api/targets/n1/drain", auth[..], "{\"drain\":\"yes\"}",
        res, TEST_TOKEN, false, ex,
    );
    assert(res.status_code == 400 && ex.calls == 7);

    dispatch_req(
        "POST", "/_lb/pools/api/targets/n1/drain", auth[..], "{\"draining\":false}",
        res, TEST_TOKEN, false, ex,
    );
    assert(res.status_code == 400 && ex.calls == 7);

    dispatch_req("POST", "/_lb/drain", auth[..], "{\"drain\":true}", res, TEST_TOKEN, false, ex);
    assert(res.status_code == 200 && ex.calls == 8);
    assert(ex.last_cmd.op == state::ControlOp.SetDrain &&
        ex.last_cmd.pool_name.len == 0 && ex.last_cmd.target_id.len == 0 && ex.last_cmd.draining);

    // 4. SetWeight (1..1000), including rejecting unknown JSON keys
    dispatch_req(
        "POST", "/_lb/pools/api/targets/n1/weight", auth[..], "{\"weight\":777}",
        res, TEST_TOKEN, false, ex,
    );
    assert(res.status_code == 200 && ex.calls == 9);
    assert(ex.last_cmd.op == state::ControlOp.SetWeight && ex.last_cmd.weight == 777);

    let bad_weights: (const u8[:])[7] = [
        "", "{}", "{\"weight\":0}", "{\"weight\":1001}", "{\"weight\":\"50\"}", "{bad",
        "{\"weight\":50,\"extra\":1}",
    ];
    for wb in bad_weights {
        dispatch_req("POST", "/_lb/pools/api/targets/n1/weight", auth[..], wb, res, TEST_TOKEN, false, ex);
        assert(res.status_code == 400 && ex.calls == 9);
    }

    // 5. ReloadConfig: empty body, {"config_path":...}, raw config JSON, and malformed JSON
    dispatch_req("POST", "/_lb/reload", auth[..], "", res, TEST_TOKEN, false, ex);
    assert(res.status_code == 200 && ex.calls == 10);
    assert(ex.last_cmd.op == state::ControlOp.ReloadConfig &&
        ex.last_cmd.config_path.len == 0 && ex.last_cmd.config_json.len == 0);

    dispatch_req(
        "POST", "/_lb/reload", auth[..], "{\"config_path\":\"/etc/edge/next.json\"}",
        res, TEST_TOKEN, false, ex,
    );
    assert(res.status_code == 200 && ex.calls == 11);
    assert(ex.last_cmd.config_path[..] == "/etc/edge/next.json" && ex.last_cmd.config_json.len == 0);

    let raw_reload_json = "{\"listeners\":[],\"pools\":[]}";
    dispatch_req("POST", "/_lb/reload", auth[..], raw_reload_json, res, TEST_TOKEN, false, ex);
    assert(res.status_code == 200 && ex.calls == 12);
    assert(ex.last_cmd.config_path.len == 0 && ex.last_cmd.config_json[..] == raw_reload_json);

    dispatch_req("POST", "/_lb/reload", auth[..], "{bad", res, TEST_TOKEN, false, ex);
    assert(res.status_code == 400 && ex.calls == 12);

    dispatch_req("POST", "/_lb/reload", auth[..], "{}", res, TEST_TOKEN, false, ex);
    assert(res.status_code == 400 && ex.calls == 12);

    // 6. Unknown paths (404), trailing slash (404), wrong methods (405), bad segments (400), 503.
    dispatch_req("GET", "/_lb/nonexistent", auth[..], "", res, TEST_TOKEN, false, ex);
    assert(res.status_code == 404 && ex.calls == 12);

    dispatch_req("DELETE", "/_lb/pools/api/targets/", auth[..], "", res, TEST_TOKEN, false, ex);
    assert(res.status_code == 404 && ex.calls == 12);

    dispatch_req("POST", "/_lb/pools//targets", auth[..], add_json, res, TEST_TOKEN, false, ex);
    assert(res.status_code == 404 && ex.calls == 12);

    dispatch_req("POST", "/_lb/status", auth[..], "", res, TEST_TOKEN, false, ex);
    assert(res.status_code == 405 && ex.calls == 12);

    dispatch_req("POST", "/_lb/pools/../targets", auth[..], add_json, res, TEST_TOKEN, false, ex);
    assert(res.status_code == 400 && ex.calls == 12);

    dispatch_req("POST", "/_lb/pools/%2e%2e/targets", auth[..], add_json, res, TEST_TOKEN, false, ex);
    assert(res.status_code == 400 && ex.calls == 12);

    ex.fail_transport = true;
    dispatch_req("GET", "/_lb/status", auth[..], "", res, TEST_TOKEN, false, ex);
    assert(res.status_code == 503 && ex.calls == 13);
    ex.fail_transport = false;
}

fn targets_node_has_id(tgts_node: json::Node?, tgt_id: const u8[:]) -> bool {
    guard tgts_node else { return false; }
    var tnode = tgts_node.first;
    while tnode {
        let tid, ok_t = json::as_string(json::member(tnode, "id"));
        if ok_t && tid == tgt_id { return true; }
        tnode .= tnode.next;
    }
    return false;
}

fn ctrl_status_has_target(body: const u8[:], pool_name: const u8[:], tgt_id: const u8[:]) -> bool {
    var doc: json::Node[>..] = [];
    var dec: u8[>..]         = [];
    let root, err = json::parse(body, doc, dec);
    guard err.len == 0 else { return false; }
    let pools_node = json::member(root, "pools");
    guard pools_node else { return false; }
    var pnode = pools_node.first;
    while pnode {
        let pname, ok_p = json::as_string(json::member(pnode, "name"));
        if ok_p && pname == pool_name && targets_node_has_id(json::member(pnode, "targets"), tgt_id) {
            return true;
        }
        pnode .= pnode.next;
    }
    return false;
}

fn has_exact_metric_line(body: const u8[:], expected: const u8[:]) -> bool {
    var tok = goose_core::make_byte_tokenizer(body, '\n');
    while true {
        let raw_line, ok_l = goose_core::token_next(tok);
        if !ok_l { break; }
        if raw_line.trim_end_byte('\r') == expected {
            return true;
        }
    }
    return false;
}

fn test_coordinator_integration() {
    var cfg_buf: u8[>..] = [];
    cfg_buf.append("{\"listeners\":[{\"name\":\"http-in\",\"bind_host\":\"127.0.0.1\",");
    cfg_buf.append("\"bind_port\":8080,\"protocol\":\"http\"}],");
    cfg_buf.append("\"control\":{\"bearer_token\":\"control-secret-token-0123456789\"},");
    cfg_buf.append("\"pools\":[{\"name\":\"api\",\"policy\":\"round_robin\",");
    cfg_buf.append("\"targets\":[{\"id\":\"n1\",\"host\":\"127.0.0.1\",\"port\":19101,\"weight\":10}]}],");
    cfg_buf.append("\"routes\":[{\"name\":\"root\",\"host\":\"*\",\"path_prefix\":\"/\",\"pool\":\"api\"}]}");
    var cfg = config::EdgeConfig { .. };
    defer config::reset_edge_config(cfg);
    assert(config::parse_config_json(cfg_buf[..], cfg));
    assert(config::validate_config(cfg));

    var ex = CoordExec { .. };
    defer state::zeroize_coordinator_state(g_coord_test_st);
    assert(state::init_coordinator_state(cfg, 1000, g_coord_test_st));

    var res = http::Response { .. };
    let auth = make_bearer_val(TEST_TOKEN);

    dispatch_req(
        "POST", "/_lb/pools/api/targets", auth[..],
        "{\"id\":\"n2\",\"host\":\"127.0.0.1\",\"port\":19102,\"weight\":25}",
        res, TEST_TOKEN, false, ex,
    );
    assert(res.status_code == 200);
    assert(g_coord_test_st.pools[0].cluster.targets.len == 2);

    dispatch_req("GET", "/_lb/status", auth[..], "", res, TEST_TOKEN, false, ex);
    assert(res.status_code == 200);
    assert(ctrl_status_has_target(res.body[..], "api", "n2"));

    dispatch_req("GET", "/metrics", auth[..], "", res, TEST_TOKEN, false, ex);
    assert(res.status_code == 200);
    assert(has_exact_metric_line(res.body[..], "edge_target_health{pool=\"api\",target=\"n2\"} 1"));

    // Active connection conflict -> 409; ?force=1 -> 200
    ex.live_conns = 2;
    dispatch_req("DELETE", "/_lb/pools/api/targets/n2", auth[..], "", res, TEST_TOKEN, false, ex);
    assert(res.status_code == 409);

    dispatch_req("DELETE", "/_lb/pools/api/targets/n2?force=1", auth[..], "", res, TEST_TOKEN, false, ex);
    assert(res.status_code == 200);
    assert(g_coord_test_st.pools[0].cluster.targets.len == 1);
}

var g_ctrl_stop_calls: i64 = 0;

fn stop_after_one_conn() -> bool {
    g_ctrl_stop_calls += 1;
    return g_ctrl_stop_calls > 1;
}

struct LiveLoopExec {
    calls: i64 = 0,
}

fn control::exec_control_cmd(
    ex:        LiveLoopExec&,
    cmd:       const state::ControlCmd&,
    out_reply: state::ControlReply&,
) -> bool {
    ex.calls += 1;
    out_reply.req_id = cmd.req_id;
    out_reply.status_code = 200;
    let _ = out_reply.content_type.try_set("application/json");
    out_reply.body.clear();
    out_reply.body.append("{\"live\":true}");
    return true;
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

fn roundtrip_loopback_ctrl(
    lfd:     i64,
    port:    u16,
    cfg:     const config::ControlConfig&,
    ex:      LiveLoopExec&,
    raw_req: const u8[:],
    out_rx:  u8[..4096]&,
) {
    out_rx.clear();
    let cfd = net::tcp_connect("127.0.0.1", port, 4000);
    assert(cfd > 0);
    assert(net::tcp_send(cfd, raw_req) == raw_req.len as i32);

    g_ctrl_stop_calls = 0;
    assert(control::serve_control_listener(lfd, cfg, ex, stop_after_one_conn));

    var chunk: u8[1024] = [0; 1024];
    for _ in 8 {
        let n = net::tcp_recv_slice(cfd, chunk[..], 2000);
        if n <= 0 { break; }
        assert(out_rx.try_append(chunk[..n]));
    }
    net::tcp_close(cfd);
}

fn assert_ctrl_json_str(raw_resp: const u8[:], key: const u8[:], expected: const u8[:]) {
    let hdr, body, ok_s = raw_resp.split_once("\r\n\r\n");
    assert(ok_s && goose_core::starts_with(hdr, "HTTP/1.1 200 OK\r\n"));
    var doc: json::Node[>..] = [];
    var dec: u8[>..]         = [];
    let root, err = json::parse(body, doc, dec);
    assert(err.len == 0);
    let val, ok_v = json::as_string(json::member(root, key));
    assert(ok_v && val == expected);
}

fn assert_ctrl_json_bool(raw_resp: const u8[:], key: const u8[:], expected: bool) {
    let hdr, body, ok_s = raw_resp.split_once("\r\n\r\n");
    assert(ok_s && goose_core::starts_with(hdr, "HTTP/1.1 200 OK\r\n"));
    var doc: json::Node[>..] = [];
    var dec: u8[>..]         = [];
    let root, err = json::parse(body, doc, dec);
    assert(err.len == 0);
    let val, ok_v = json::as_bool(json::member(root, key));
    assert(ok_v && val == expected);
}

fn test_control_socket_security() {
    var bad_cfg = config::ControlConfig { bind_port: 0, .. };
    assert(bad_cfg.bind_host.try_set("0.0.0.0"));
    assert(bad_cfg.bearer_token.try_set(TEST_TOKEN));
    assert(control::listen_control_socket(bad_cfg) < 0);

    var bad_ex = LiveLoopExec { .. };
    assert(!control::run_control_listener(bad_cfg, bad_ex, stop_after_one_conn));

    var short_tok_cfg = config::ControlConfig { bind_port: 0, .. };
    assert(short_tok_cfg.bearer_token.try_set("too-short"));
    assert(control::listen_control_socket(short_tok_cfg) < 0);

    var half_tls_cfg = config::ControlConfig { bind_port: 0, .. };
    assert(half_tls_cfg.bearer_token.try_set(TEST_TOKEN));
    assert(half_tls_cfg.tls.cert_file.try_set("build/nonexistent.crt"));
    assert(control::listen_control_socket(half_tls_cfg) < 0);
    assert(half_tls_cfg.tls.key_file.try_set("build/nonexistent.key"));
    assert(control::listen_control_socket(half_tls_cfg) < 0);
}

fn test_live_plain_control_tcp() {
    var plain_cfg = config::ControlConfig { bind_port: 0, .. };
    assert(plain_cfg.bind_host.try_set("127.0.0.1"));
    assert(plain_cfg.bearer_token.try_set(TEST_TOKEN));
    let lfd = control::listen_control_socket(plain_cfg);
    assert(lfd > 0);
    let port = net::tcp_getsockname_port(lfd);
    assert(port > 0);

    var ex = LiveLoopExec { .. };
    var rx: u8[..4096] = [];

    roundtrip_loopback_ctrl(
        lfd, port, plain_cfg, ex,
        "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        rx,
    );
    assert_ctrl_json_str(rx[..], "status", "ok");
    assert(ex.calls == 0);

    roundtrip_loopback_ctrl(
        lfd, port, plain_cfg, ex,
        "GET /_lb/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        rx,
    );
    assert(goose_core::starts_with(rx[..], "HTTP/1.1 401 Unauthorized\r\n"));
    assert(ex.calls == 0);

    var auth_req: u8[..512] = [];
    assert(auth_req.try_append("GET /_lb/status HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer "));
    assert(auth_req.try_append(TEST_TOKEN));
    assert(auth_req.try_append("\r\nConnection: close\r\n\r\n"));
    roundtrip_loopback_ctrl(lfd, port, plain_cfg, ex, auth_req[..], rx);
    assert_ctrl_json_bool(rx[..], "live", true);
    assert(ex.calls == 1);

    var big_hdr_req: u8[>..] = "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: ";
    for _ in 8500 { big_hdr_req.push('a'); }
    big_hdr_req.append("\r\n\r\n");
    roundtrip_loopback_ctrl(lfd, port, plain_cfg, ex, big_hdr_req[..], rx);
    assert(goose_core::starts_with(rx[..], "HTTP/1.1 431 "));
    assert(ex.calls == 1);

    var big_cl_req: u8[>..] = "POST /_lb/reload HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer ";
    big_cl_req.append(TEST_TOKEN);
    big_cl_req.append("\r\nContent-Length: 70000\r\nConnection: close\r\n\r\n");
    roundtrip_loopback_ctrl(lfd, port, plain_cfg, ex, big_cl_req[..], rx);
    assert(goose_core::starts_with(rx[..], "HTTP/1.1 413 "));
    assert(ex.calls == 1);
    net::tcp_close(lfd);
}

fn test_live_tls_socket_bind() {
    let _ = make_dir("build");
    let cert_path = "build/test_ctrl_tls.crt";
    let key_path = "build/test_ctrl_tls.key";
    defer {
        let _ = delete_file(cert_path);
        let _ = delete_file(key_path);
    };

    let seed: u8[32] = [0x5A; 32];
    var cert_der: u8[..2048] = [];
    assert(tls::build_test_ed25519_cert_der(seed, "localhost", "localhost", "127.0.0.1", cert_der));
    var cert_pem: u8[>..] = [];
    append_pem_block("CERTIFICATE", cert_der[..], cert_pem);
    var key_der: u8[>..] = [
        0x30, 0x2E, 0x02, 0x01, 0x00,
        0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70,
        0x04, 0x22, 0x04, 0x20,
    ];
    for i in 32 { key_der.push(seed[i]); }
    var key_pem: u8[>..] = [];
    append_pem_block("PRIVATE KEY", key_der[..], key_pem);
    core::secure_zeroize_slice(key_der[..]);
    assert(write_file(cert_path, cert_pem[..]));
    assert(write_file(key_path, key_pem[..]));
    core::secure_zeroize_slice(key_pem[..]);

    var tls_cfg = config::ControlConfig { bind_port: 0, .. };
    assert(tls_cfg.bind_host.try_set("127.0.0.1"));
    assert(tls_cfg.bearer_token.try_set(TEST_TOKEN));
    assert(tls_cfg.tls.cert_file.try_set(cert_path));
    assert(tls_cfg.tls.key_file.try_set(key_path));

    let tls_lfd = control::listen_control_socket(tls_cfg);
    assert(tls_lfd > 0);
    net::tcp_close(tls_lfd);
}

var g_ctrl_bg_stop_ring:     core::SpscRing = core::SpscRing { .. };
var g_ctrl_never_stop_calls: i64            = 0;

fn ctrl_bg_should_stop() -> bool {
    return core::spsc_count(g_ctrl_bg_stop_ring) > 0;
}

fn ctrl_never_stop() -> bool {
    g_ctrl_never_stop_calls += 1;
    return g_ctrl_never_stop_calls > 100;
}

struct BgCtrlArgs {
    lfd:       i64                   = -1,
    cfg:       config::ControlConfig = config::ControlConfig { .. },
    stop_ring: core::SpscRing        = core::SpscRing { .. },
}

thread_fn bg_ctrl_server_worker(args: BgCtrlArgs) {
    g_ctrl_bg_stop_ring = args.stop_ring;
    var ex = LiveLoopExec { .. };
    assert(control::serve_control_listener(args.lfd, args.cfg, ex, ctrl_bg_should_stop));
}

fn test_slow_unauthenticated_client_and_closed_listener() {
    var cfg = config::ControlConfig { bind_port: 0, .. };
    assert(cfg.bind_host.try_set("127.0.0.1"));
    assert(cfg.bearer_token.try_set(TEST_TOKEN));

    // Alert #17: closed listener_fd (EBADF) must exit cleanly without spinning.
    let dead_lfd = control::listen_control_socket(cfg);
    assert(dead_lfd > 0);
    net::tcp_close(dead_lfd);
    var dead_ex = LiveLoopExec { .. };
    g_ctrl_never_stop_calls = 0;
    let t0 = core::as_nanos(core::monotonic_now());
    assert(!control::serve_control_listener(dead_lfd, cfg, dead_ex, ctrl_never_stop));
    let elapsed_ms = (core::as_nanos(core::monotonic_now()) - t0) / 1000000;
    assert(g_ctrl_never_stop_calls <= 2 && elapsed_ms < 500);

    // Alert #16: slow unauthenticated client must not wedge concurrent authenticated requests
    // and must be closed fail-closed when pre-auth read deadline expires.
    let lfd = control::listen_control_socket(cfg);
    assert(lfd > 0);
    let port = net::tcp_getsockname_port(lfd);
    assert(port > 0);
    let stop_ring, ok_sr = core::spsc_init(4);
    assert(ok_sr);
    defer {
        core::spsc_close(stop_ring);
        net::tcp_close(lfd);
    };

    let tid = thread_spawn(bg_ctrl_server_worker, BgCtrlArgs {
        lfd:       lfd,
        cfg:       cfg,
        stop_ring: stop_ring,
    });

    let slow_fd = net::tcp_connect("127.0.0.1", port, 2000);
    assert(slow_fd > 0);
    defer net::tcp_close(slow_fd);
    let partial_req = "GET /_lb/status HTTP/1.1\r\nHost: 127.0.0.1\r\n";
    assert(net::tcp_send(slow_fd, partial_req) == partial_req.len as i32);

    // Concurrent authenticated client completes immediately while slow client stalls.
    let good_fd = net::tcp_connect("127.0.0.1", port, 2000);
    assert(good_fd > 0);
    defer net::tcp_close(good_fd);
    var auth_req: u8[..512] = [];
    assert(auth_req.try_append("GET /_lb/status HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer "));
    assert(auth_req.try_append(TEST_TOKEN));
    assert(auth_req.try_append("\r\nConnection: close\r\n\r\n"));
    let t_auth = core::as_nanos(core::monotonic_now());
    assert(net::tcp_send(good_fd, auth_req[..]) == auth_req.len as i32);

    var rx:    u8[..4096] = [];
    var chunk: u8[1024]   = [0; 1024];
    for _ in 8 {
        let n = net::tcp_recv_slice(good_fd, chunk[..], 1000);
        if n <= 0 { break; }
        assert(rx.try_append(chunk[..n]));
    }
    let auth_ms = (core::as_nanos(core::monotonic_now()) - t_auth) / 1000000;
    assert(auth_ms < 800);
    assert_ctrl_json_bool(rx[..], "live", true);

    // Slow unauthenticated client is evicted on pre-auth timeout (~1000 ms) without 200 OK.
    let slow_n = net::tcp_recv_slice(slow_fd, chunk[..], 2500);
    assert(slow_n == 0 || (slow_n > 0 && !goose_core::starts_with(chunk[..slow_n], "HTTP/1.1 200")));

    assert(core::spsc_push(stop_ring, 1));
    assert(thread_wait(tid));
}

fn test_listener_security_and_live_tcp_tls() {
    test_control_socket_security();
    test_live_plain_control_tcp();
    test_live_tls_socket_bind();
    test_slow_unauthenticated_client_and_closed_listener();
}

fn main() {
    test_healthz_endpoint();
    test_bearer_auth_matrix();
    test_command_mapping_and_validation_edge_cases();
    test_coordinator_integration();
    test_listener_security_and_live_tcp_tls();
    print("EDGE_CONTROL_OK\n");
}
