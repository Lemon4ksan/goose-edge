// SPDX-License-Identifier: Apache-2.0

// Internal JSON parsers for control and ACME configuration in goose-edge.
namespace config_internal;

import std;
import json;
import wing from "github.com/Lemon4ksan/goose-wing@v0.6.0";
import .types;
import .parse_primitives_internal;
import .parse_listeners_internal;

namespace core = wing_core;

// Parses the `control` JSON configuration object into `ctrl`.
//
// Example:
//   r = `{"bind_port":9090,"bearer_token":"0123456789abcdef"}`
//   returns: had_err = false, ctrl.bind_port = 9090
fn parse_control_obj(r: json::Reader&, ctrl: config::ControlConfig&, had_err: bool&) {
    guard json::peek(r) == '{' else {
        json::skip(r);
        had_err = true;
        return;
    }
    json::each_member(r) { key =>
        if key == "bind_host" {
            read_json_str(r, ctrl.bind_host, had_err);
        } else if key == "bind_port" {
            ctrl.bind_port = read_json_i64_bounded(r, 0, 65535, had_err) as! u16;
        } else if key == "bearer_token" {
            read_json_str(r, ctrl.bearer_token, had_err);
        } else if key == "allow_insecure_http" {
            ctrl.allow_insecure_http = read_json_bool_val(r, had_err);
        } else if key == "tls" {
            parse_tls_obj(r, ctrl.tls, had_err);
        } else if key == "tls_cert" || key == "cert_file" {
            read_json_str(r, ctrl.tls.cert_file, had_err);
        } else if key == "tls_key" || key == "key_file" {
            read_json_str(r, ctrl.tls.key_file, had_err);
        } else {
            json::skip(r);
        }
    };
}

// Parses `acme.domains` string array items into `out.acme.domains` (and overflows beyond 32
// into `out.extra_acme_domains` up to `MAX_ACME_DOMAINS`).
//
// Example:
//   r = `["example.com","api.example.com"]`
//   returns: had_err = false, out.acme.domains.len = 2
inline fn parse_acme_domains_arr(r: json::Reader&, out: config::EdgeConfig&, had_err: bool&) {
    guard json::peek(r) == '[' else {
        json::skip(r);
        had_err = true;
        return;
    }
    out.acme.domains.clear();
    out.extra_acme_domains.clear();
    json::each_element(r) {
        var dom: u8[..255] = [];
        read_json_str(r, dom, had_err);
        if out.acme.domains.len < config::MAX_INLINE_ACME_DOMAINS {
            if !out.acme.domains.try_push(dom) { had_err = true; }
        } else if out.acme.domains.len + out.extra_acme_domains.len < config::MAX_ACME_DOMAINS {
            out.extra_acme_domains.push(dom);
        } else {
            had_err = true;
        }
    };
}

// Parses the `acme` JSON configuration object into `out.acme` and `out.extra_acme_domains`.
//
// Example:
//   r = `{"enabled":true,"accept_tos":true,"domains":["example.com"]}`
//   returns: had_err = false, out.acme.enabled = true
fn parse_acme_obj(r: json::Reader&, out: config::EdgeConfig&, had_err: bool&) {
    guard json::peek(r) == '{' else {
        json::skip(r);
        had_err = true;
        return;
    }
    let acme .= out.acme;
    json::each_member(r) { key =>
        if key == "enabled" {
            acme.enabled = read_json_bool_val(r, had_err);
        } else if key == "challenge_type" {
            var ct_buf: u8[..24] = [];
            read_json_str(r, ct_buf, had_err);
            let ct, ok_ct = parse_acme_challenge_type(ct_buf[..]);
            if ok_ct { acme.challenge_type = ct; } else { had_err = true; }
        } else if key == "directory_url" {
            read_json_str(r, acme.directory_url, had_err);
        } else if key == "contact_email" {
            read_json_str(r, acme.contact_email, had_err);
        } else if key == "storage_dir" {
            read_json_str(r, acme.storage_dir, had_err);
        } else if key == "domains" {
            parse_acme_domains_arr(r, out, had_err);
        } else if key == "renew_before_days" {
            acme.renew_before_days = read_json_i64_bounded(r, 0, 365, had_err) as! u32;
        } else if key == "accept_tos" {
            acme.accept_tos = read_json_bool_val(r, had_err);
        } else {
            json::skip(r);
        }
    };
}
