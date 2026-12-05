// SPDX-License-Identifier: Apache-2.0

// Public Control Plane HTTP request dispatcher with Bearer auth and generic executor contract.
namespace control;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.3.0";
import state.state;
import .handler_parse_internal;

namespace core = wing_core;
namespace http = wing_http;
namespace rfc = wing_rfc;

// Dispatches a parsed Control Plane HTTP `req` into `res` using constant-time Bearer auth
// and the generic `exec.exec_control_cmd(cmd, out_reply)` executor contract.
fn dispatch_control_http<Exec>(
    req:          const http::Request&,
    res:          http::Response&,
    bearer_token: const u8[:],
    is_draining:  bool,
    exec:         Exec&,
) {
    control_internal::reset_control_response(res);

    var route = control_internal::ParsedControlRoute { .. };
    let raw_query = control_internal::parse_control_route(req.url[..], route);

    if route.kind == control_internal::ControlRouteKind.Healthz {
        guard req.method[..] == "GET" else {
            control_internal::set_control_method_not_allowed(res, "GET");
            return;
        }
        if is_draining {
            http::respond_json_str(
                res, rfc::STATUS_SERVICE_UNAVAILABLE, "{\"status\":\"draining\"}",
            );
        } else {
            http::respond_json_str(res, rfc::STATUS_OK, "{\"status\":\"ok\"}");
        }
        http::set_header(res, "Cache-Control", "no-store");
        return;
    }

    guard control_internal::verify_bearer_token(req, bearer_token) else {
        control_internal::set_control_unauthorized(res);
        return;
    }

    if route.kind == control_internal::ControlRouteKind.InvalidSegment {
        control_internal::set_control_json_error(
            res, rfc::STATUS_BAD_REQUEST, "invalid path segment",
        );
        return;
    }
    if route.kind == control_internal::ControlRouteKind.NotFound {
        control_internal::set_control_json_error(res, rfc::STATUS_NOT_FOUND, "not found");
        return;
    }

    var cmd = state::ControlCmd { .. };
    defer state::zeroize_control_cmd(cmd);
    guard control_internal::build_control_cmd_for_route(req, route, raw_query, res, cmd) else {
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
        let ct = if reply.content_type.len > 0 {
            reply.content_type[..]
        } else {
            "application/json"
        };
        http::set_header(res, "Content-Type", ct);
        http::set_header(res, "Cache-Control", "no-store");
        res.body.clear();
        res.body.append(reply.body[..]);
        return;
    }
    if !ok_exec {
        control_internal::set_control_json_error(
            res, rfc::STATUS_SERVICE_UNAVAILABLE, "control executor unavailable",
        );
        return;
    }
    control_internal::set_control_json_error(
        res, rfc::STATUS_INTERNAL_SERVER_ERROR, "invalid control reply",
    );
}
