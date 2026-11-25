// SPDX-License-Identifier: Apache-2.0

// Control Plane HTTP router, constant-time Bearer auth, and JSON command validation.
namespace control;

import std;
import json;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import config from "../config";
import state from "../state";

const MAX_CONTROL_HEADER_BYTES: i64         = config::MAX_HEADER_BYTES_LIMIT;
const MAX_CONTROL_BODY_BYTES:   i64         = 65536;
const MAX_CONTROL_WIRE_BYTES:   i64         = MAX_CONTROL_HEADER_BYTES + MAX_CONTROL_BODY_BYTES + 1024;
const CONTROL_RECV_TIMEOUT_MS:  u32         = 5000;
const CONTROL_SERVER_NAME:      const u8[:] = "goose-edge-control";

enum ControlRouteKind {
    Healthz,
    Status,
    Metrics,
    GlobalDrain,
    Reload,
    AddTarget,
    DeleteTarget,
    TargetDrain,
    TargetWeight,
    NotFound,
    InvalidSegment,
}

struct ParsedControlRoute {
    kind:      ControlRouteKind = ControlRouteKind.NotFound,
    pool_name: u8[..64]         = [],
    target_id: u8[..64]         = [],
}

inline fn is_valid_control_segment(seg: const u8[:]) -> bool {
    guard seg.len > 0 && seg.len <= 64 else { return false; }
    guard seg != "." && seg != ".." else { return false; }
    for b in seg {
        guard b > 0x20 && b < 0x7F && b != '/' && b != '\\' && b != '?' && b != '#' && b != '%' else {
            return false;
        }
    }
    return true;
}

// Parses the portion of a control URL after `"/_lb/pools/"` into `out_route`.
// Returns `false` (`NotFound` on missing/empty segments or `InvalidSegment` on malformed segments).
//
// Example:
//   rest = "api/targets/n1/drain"
//   returns: true, out_route = { kind: TargetDrain, pool_name: "api", target_id: "n1" }
fn parse_pool_target_route(rest: const u8[:], out_route: ParsedControlRoute&) -> bool {
    let pool_name, after_pool, has_slash = rest.split_once_byte('/');
    guard has_slash && pool_name.len > 0 else { return false; }
    guard is_valid_control_segment(pool_name) && out_route.pool_name.try_set(pool_name) else {
        out_route.kind = ControlRouteKind.InvalidSegment;
        return false;
    }
    if after_pool == "targets" {
        out_route.kind = ControlRouteKind.AddTarget;
        return true;
    }
    let target_rest, is_target_sub = after_pool.strip_prefix("targets/");
    guard is_target_sub && target_rest.len > 0 else { return false; }
    let target_id, action, has_act = target_rest.split_once_byte('/');
    if !has_act {
        guard is_valid_control_segment(target_rest) && out_route.target_id.try_set(target_rest) else {
            out_route.kind = ControlRouteKind.InvalidSegment;
            return false;
        }
        out_route.kind = ControlRouteKind.DeleteTarget;
        return true;
    }
    guard target_id.len > 0 else { return false; }
    guard is_valid_control_segment(target_id) && out_route.target_id.try_set(target_id) else {
        out_route.kind = ControlRouteKind.InvalidSegment;
        return false;
    }
    if action == "drain" {
        out_route.kind = ControlRouteKind.TargetDrain;
        return true;
    }
    if action == "weight" {
        out_route.kind = ControlRouteKind.TargetWeight;
        return true;
    }
    out_route.kind = ControlRouteKind.NotFound;
    return false;
}

// Parses a request target URL into a typed `ParsedControlRoute` and returns the raw query slice.
//
// Example:
//   raw_url = "/_lb/pools/api/targets/n1?force=1"
//   returns: "force=1", out_route = { kind: DeleteTarget, pool_name: "api", target_id: "n1" }
fn parse_control_route(raw_url: const u8[:], out_route: ParsedControlRoute&) -> const u8[:] {
    out_route = ParsedControlRoute { .. };
    let before_frag, _, _ = raw_url.partition_byte('#');
    let path, raw_query, _ = before_frag.split_once_byte('?');
    if path == "/healthz" {
        out_route.kind = ControlRouteKind.Healthz;
    } else if path == "/_lb/status" {
        out_route.kind = ControlRouteKind.Status;
    } else if path == "/metrics" {
        out_route.kind = ControlRouteKind.Metrics;
    } else if path == "/_lb/drain" {
        out_route.kind = ControlRouteKind.GlobalDrain;
    } else if path == "/_lb/reload" {
        out_route.kind = ControlRouteKind.Reload;
    } else {
        let rest, ok_pools = path.strip_prefix("/_lb/pools/");
        if ok_pools {
            let _ = parse_pool_target_route(rest, out_route);
        }
    }
    return raw_query;
}

// Extracts the Bearer credential slice from `Authorization` (RFC 6750 Section 2.1).
//
// Example:
//   req.headers["Authorization"] = "Bearer secret123"
//   returns: "secret123"
fn extract_bearer_token_slice(req: const http::Request&) -> const u8[:] {
    let auth = http::header(req, "Authorization").trim_lws();
    guard auth.len >= 7 && auth[..6].eq_ascii_fold("bearer") && core::is_lws(auth[6]) else {
        return "";
    }
    return auth[7..].trim_lws();
}

fn verify_bearer_token(req: const http::Request&, expected_token: const u8[:]) -> bool {
    guard expected_token.len > 0 else { return false; }
    let presented = extract_bearer_token_slice(req);
    guard presented.len > 0 else { return false; }
    return core::ct_eq_bytes(presented, expected_token);
}

inline fn reset_control_response(res: http::Response&) {
    http::reset_response(res);
    http::set_header(res, "Cache-Control", "no-store");
}

inline fn set_control_json_error(res: http::Response&, status_code: i32, msg: const u8[:]) {
    res.status_code = status_code;
    http::set_header(res, "Content-Type", "application/json");
    http::set_header(res, "Cache-Control", "no-store");
    res.body.clear();
    res.body.push('{');
    core::format_json_key(res.body, "error");
    core::format_json_string(res.body, msg);
    res.body.push('}');
}

inline fn set_control_unauthorized(res: http::Response&) {
    set_control_json_error(res, rfc::STATUS_UNAUTHORIZED, "unauthorized");
    http::set_header(res, "WWW-Authenticate", "Bearer realm=\"goose-edge-control\"");
}

inline fn set_control_method_not_allowed(res: http::Response&, allow_method: const u8[:]) {
    set_control_json_error(res, rfc::STATUS_METHOD_NOT_ALLOWED, "method not allowed");
    http::set_header(res, "Allow", allow_method);
}

inline fn read_ctrl_json_str<B>(r: json::Reader&, dst: B&, had_err: bool&) {
    guard json::peek(r) == '"' else {
        json::skip(r);
        had_err = true;
        return;
    }
    if !core::read_json_string_into(r, dst) {
        had_err = true;
    }
}

inline fn read_ctrl_json_bool(r: json::Reader&, had_err: bool&) -> bool {
    let c = json::peek(r);
    guard c == 't' || c == 'f' else {
        json::skip(r);
        had_err = true;
        return false;
    }
    let v = json::read_bool(r);
    if r.error.len > 0 { had_err = true; }
    return v;
}

inline fn read_ctrl_json_int(r: json::Reader&, min_v: i64, max_v: i64, had_err: bool&) -> i64 {
    let c = json::peek(r);
    guard c == '-' || core::is_ascii_digit(c) else {
        json::skip(r);
        had_err = true;
        return 0;
    }
    let v = json::read_int(r);
    if r.error.len > 0 || v < min_v || v > max_v {
        had_err = true;
        return 0;
    }
    return v;
}

struct AddTargetSeen {
    id:   bool = false,
    host: bool = false,
    port: bool = false,
}

// Parses one JSON object member `key` into `cmd` and marks required fields in `seen`.
//
// Example:
//   key = "port", r = `8081`
//   returns: cmd.port = 8081, seen.port = true
fn parse_add_target_member(
    key:     const u8[:],
    r:       json::Reader&,
    cmd:     state::ControlCmd&,
    seen:    AddTargetSeen&,
    had_err: bool&,
) {
    if key == "id" {
        read_ctrl_json_str(r, cmd.target_id, had_err);
        if !is_valid_control_segment(cmd.target_id[..]) { had_err = true; }
        seen.id = true;
    } else if key == "host" {
        read_ctrl_json_str(r, cmd.host, had_err);
        if cmd.host.len == 0 { had_err = true; }
        seen.host = true;
    } else if key == "port" {
        cmd.port = read_ctrl_json_int(r, 1, 65535, had_err) as! u16;
        seen.port = true;
    } else if key == "weight" {
        cmd.weight = read_ctrl_json_int(
            r, state::MIN_TARGET_WEIGHT, state::MAX_TARGET_WEIGHT, had_err,
        ) as! i32;
    } else if key == "use_tls" {
        cmd.use_tls = read_ctrl_json_bool(r, had_err);
    } else if key == "sni_host" {
        read_ctrl_json_str(r, cmd.sni_host, had_err);
    } else {
        had_err = true;
        json::skip(r);
    }
}

// Parses JSON payload `{id, host, port, weight?, use_tls?, sni_host?}` for `AddTarget`.
//
// Example:
//   body = "{\"id\":\"n1\",\"host\":\"127.0.0.1\",\"port\":8081,\"weight\":10}"
//   returns: true (populates `cmd`)
fn parse_add_target_body(body: const u8[:], cmd: state::ControlCmd&) -> bool {
    let raw = body.trim_ascii_space();
    guard raw.len > 0 && raw.validate_utf8() else { return false; }
    var r = json::reader(raw);
    guard json::peek(r) == '{' else { return false; }

    var had_err = false;
    var seen = AddTargetSeen { .. };
    cmd.weight = 1;
    cmd.use_tls = false;

    json::each_member(r) { key =>
        parse_add_target_member(key, r, cmd, seen, had_err);
    };
    return json::finish(r) && r.error.len == 0 && !had_err && seen.id && seen.host && seen.port;
}

// Parses a boolean flag string ("1", "true", "0", "false") into `out_force`.
//
// Example:
//   val = "true"
//   returns: true, out_force = true
inline fn parse_force_bool_str(val: const u8[:], out_force: bool&) -> bool {
    if val == "1" || val.eq_ascii_fold("true") {
        out_force = true;
        return true;
    }
    if val == "0" || val.eq_ascii_fold("false") {
        out_force = false;
        return true;
    }
    return false;
}

// Parses optional `?force=1|true|0|false` query parameter for `DeleteTarget`.
//
// Example:
//   raw_query = "force=1"
//   returns: true, out_force = true
fn parse_delete_force_flag(
    req:       const http::Request&,
    raw_query: const u8[:],
    out_force: bool&,
) -> bool {
    out_force = false;
    var val: u8[..32] = [];
    if raw_query.len > 0 && core::has_query_param_fast(raw_query, "force") {
        let m = core::get_query_param_fast(raw_query, "force", val);
        guard m == core::QueryParamMatch.Value else { return false; }
        return parse_force_bool_str(val[..], out_force);
    }
    if http::has_query_param(req, "force") {
        guard http::query_param(req, "force", val) && val.len > 0 else { return false; }
        return parse_force_bool_str(val[..], out_force);
    }
    return true;
}

// Parses optional JSON `{ "drain": true|false }` body for `SetDrain` (defaults to `true`).
//
// Example:
//   body = "{\"drain\":false}"
//   returns: true, out_draining = false
fn parse_set_drain_body(body: const u8[:], out_draining: bool&) -> bool {
    out_draining = true;
    let raw = body.trim_ascii_space();
    if raw.len == 0 { return true; }
    guard raw.validate_utf8() else { return false; }
    var r = json::reader(raw);
    guard json::peek(r) == '{' else { return false; }

    var had_err = false;
    json::each_member(r) { key =>
        if key == "drain" {
            out_draining = read_ctrl_json_bool(r, had_err);
        } else {
            had_err = true;
            json::skip(r);
        }
    };
    return json::finish(r) && r.error.len == 0 && !had_err;
}

// Parses required JSON `{ "weight": 1..1000 }` body for `SetWeight`.
//
// Example:
//   body = "{\"weight\":250}"
//   returns: true, out_weight = 250
fn parse_set_weight_body(body: const u8[:], out_weight: i32&) -> bool {
    out_weight = 0;
    let raw = body.trim_ascii_space();
    guard raw.len > 0 && raw.validate_utf8() else { return false; }
    var r = json::reader(raw);
    guard json::peek(r) == '{' else { return false; }

    var had_err = false;
    var has_weight = false;
    json::each_member(r) { key =>
        if key == "weight" {
            out_weight = read_ctrl_json_int(
                r, state::MIN_TARGET_WEIGHT, state::MAX_TARGET_WEIGHT, had_err,
            ) as! i32;
            has_weight = true;
        } else {
            had_err = true;
            json::skip(r);
        }
    };
    return json::finish(r) && r.error.len == 0 && !had_err && has_weight;
}

// Parses optional reload body (`{"config_path": "..."}` or raw JSON `EdgeConfig`).
//
// Example:
//   body = "{\"config_path\":\"/etc/edge/cfg.json\"}"
//   returns: true, cmd.config_path = "/etc/edge/cfg.json"
fn parse_reload_body(body: const u8[:], cmd: state::ControlCmd&) -> bool {
    let raw = body.trim_ascii_space();
    if raw.len == 0 { return true; }
    guard raw.validate_utf8() else { return false; }
    var r = json::reader(raw);
    guard json::peek(r) == '{' else { return false; }

    var had_err = false;
    var has_path = false;
    var has_other = false;
    var count: i64 = 0;

    json::each_member(r) { key =>
        count = core::add_sat_i64(count, 1);
        if key == "config_path" {
            read_ctrl_json_str(r, cmd.config_path, had_err);
            if cmd.config_path.len == 0 { had_err = true; }
            has_path = true;
        } else {
            has_other = true;
            json::skip(r);
        }
    };
    guard json::finish(r) && r.error.len == 0 && !had_err && count > 0 else { return false; }
    if has_path {
        guard !has_other else { return false; }
        return true;
    }
    cmd.config_json.append(raw);
    return true;
}

inline fn expected_method_for_route(kind: ControlRouteKind) -> const u8[:] {
    return match kind {
        Healthz => "GET",
        Status => "GET",
        Metrics => "GET",
        DeleteTarget => "DELETE",
        _ => "POST",
    };
}

fn build_control_cmd_for_route(
    req:       const http::Request&,
    route:     const ParsedControlRoute&,
    raw_query: const u8[:],
    res:       http::Response&,
    out_cmd:   state::ControlCmd&,
) -> bool {
    let want_method = expected_method_for_route(route.kind);
    guard req.method[..] == want_method else {
        set_control_method_not_allowed(res, want_method);
        return false;
    }

    let ts_id = core::monotonic_now().as_nanos();
    out_cmd.req_id = if ts_id > 0 { ts_id } else { 1 };

    match route.kind {
        Status => {
            out_cmd.op = state::ControlOp.GetStatus;
            return true;
        },
        Metrics => {
            out_cmd.op = state::ControlOp.GetMetrics;
            return true;
        },
        AddTarget => {
            out_cmd.op = state::ControlOp.AddTarget;
            guard out_cmd.pool_name.try_set(route.pool_name[..]) &&
                parse_add_target_body(req.body[..], out_cmd) else {
                set_control_json_error(res, rfc::STATUS_BAD_REQUEST, "invalid target payload");
                return false;
            }
            return true;
        },
        DeleteTarget => {
            out_cmd.op = state::ControlOp.DeleteTarget;
            guard out_cmd.pool_name.try_set(route.pool_name[..]) &&
                out_cmd.target_id.try_set(route.target_id[..]) &&
                parse_delete_force_flag(req, raw_query, out_cmd.force) else {
                set_control_json_error(res, rfc::STATUS_BAD_REQUEST, "invalid delete parameters");
                return false;
            }
            return true;
        },
        TargetDrain => {
            out_cmd.op = state::ControlOp.SetDrain;
            guard out_cmd.pool_name.try_set(route.pool_name[..]) &&
                out_cmd.target_id.try_set(route.target_id[..]) &&
                parse_set_drain_body(req.body[..], out_cmd.draining) else {
                set_control_json_error(res, rfc::STATUS_BAD_REQUEST, "invalid drain payload");
                return false;
            }
            return true;
        },
        GlobalDrain => {
            out_cmd.op = state::ControlOp.SetDrain;
            guard parse_set_drain_body(req.body[..], out_cmd.draining) else {
                set_control_json_error(res, rfc::STATUS_BAD_REQUEST, "invalid drain payload");
                return false;
            }
            return true;
        },
        TargetWeight => {
            out_cmd.op = state::ControlOp.SetWeight;
            guard out_cmd.pool_name.try_set(route.pool_name[..]) &&
                out_cmd.target_id.try_set(route.target_id[..]) &&
                parse_set_weight_body(req.body[..], out_cmd.weight) else {
                set_control_json_error(res, rfc::STATUS_BAD_REQUEST, "invalid weight payload");
                return false;
            }
            return true;
        },
        Reload => {
            out_cmd.op = state::ControlOp.ReloadConfig;
            guard parse_reload_body(req.body[..], out_cmd) else {
                set_control_json_error(res, rfc::STATUS_BAD_REQUEST, "invalid reload payload");
                return false;
            }
            return true;
        },
        _ => {
            set_control_json_error(res, rfc::STATUS_NOT_FOUND, "not found");
            return false;
        },
    };
}

// Dispatches a parsed Control Plane HTTP `req` into `res` using constant-time Bearer auth
// and the generic `exec.exec_control_cmd(cmd, out_reply)` executor contract.
fn dispatch_control_http<Exec>(
    req:          const http::Request&,
    res:          http::Response&,
    bearer_token: const u8[:],
    is_draining:  bool,
    exec:         Exec&,
) {
    reset_control_response(res);

    var route = ParsedControlRoute { .. };
    let raw_query = parse_control_route(req.url[..], route);

    if route.kind == ControlRouteKind.Healthz {
        guard req.method[..] == "GET" else {
            set_control_method_not_allowed(res, "GET");
            return;
        }
        if is_draining {
            http::respond_json_str(res, rfc::STATUS_SERVICE_UNAVAILABLE, "{\"status\":\"draining\"}");
        } else {
            http::respond_json_str(res, rfc::STATUS_OK, "{\"status\":\"ok\"}");
        }
        http::set_header(res, "Cache-Control", "no-store");
        return;
    }

    guard verify_bearer_token(req, bearer_token) else {
        set_control_unauthorized(res);
        return;
    }

    if route.kind == ControlRouteKind.InvalidSegment {
        set_control_json_error(res, rfc::STATUS_BAD_REQUEST, "invalid path segment");
        return;
    }
    if route.kind == ControlRouteKind.NotFound {
        set_control_json_error(res, rfc::STATUS_NOT_FOUND, "not found");
        return;
    }

    var cmd = state::ControlCmd { .. };
    defer state::zeroize_control_cmd(cmd);
    guard build_control_cmd_for_route(req, route, raw_query, res, cmd) else {
        return;
    }

    var reply = state::ControlReply { req_id: cmd.req_id, status_code: 0, .. };
    defer {
        core::secure_zeroize_slice(reply.body[..]);
        reply.body.clear();
    };
    let ok_exec = exec.exec_control_cmd(cmd, reply);
    if reply.status_code >= 100 && reply.status_code <= 599 {
        res.status_code = reply.status_code;
        let ct = if reply.content_type.len > 0 { reply.content_type[..] } else { "application/json" };
        http::set_header(res, "Content-Type", ct);
        http::set_header(res, "Cache-Control", "no-store");
        res.body.clear();
        res.body.append(reply.body[..]);
        return;
    }
    if !ok_exec {
        set_control_json_error(res, rfc::STATUS_SERVICE_UNAVAILABLE, "control executor unavailable");
        return;
    }
    set_control_json_error(res, rfc::STATUS_INTERNAL_SERVER_ERROR, "invalid control reply");
}
