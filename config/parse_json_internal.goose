// SPDX-License-Identifier: Apache-2.0

// Internal JSON primitive, listener, control, and ACME readers for goose-edge configuration.
namespace config_internal;

import std;
import json;
import wing from "github.com/Lemon4ksan/goose-wing@v0.3.0";
import .types;

namespace core = wing_core;

fn read_json_str<B>(r: json::Reader&, dst: B&, had_err: bool&) {
    guard json::peek(r) == '"' else {
        json::skip(r);
        had_err = true;
        return;
    }
    if !core::read_json_string_into(r, dst) {
        had_err = true;
    }
}

fn read_json_bool_val(r: json::Reader&, had_err: bool&) -> bool {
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

fn read_json_i64_bounded(r: json::Reader&, min_v: i64, max_v: i64, had_err: bool&) -> i64 {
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

// Parses a listener protocol string (`"http"`, `"https"`, or `"tcp"`).
//
// Example:
//   raw = "https"
//   returns: config::ListenerProtocol.Https, true
fn parse_listener_protocol(raw: const u8[:]) -> config::ListenerProtocol, bool {
    if raw.eq_ascii_fold("http") { return config::ListenerProtocol.Http, true; }
    if raw.eq_ascii_fold("https") { return config::ListenerProtocol.Https, true; }
    if raw.eq_ascii_fold("tcp") { return config::ListenerProtocol.Tcp, true; }
    return config::ListenerProtocol.Http, false;
}

// Parses a TLS `{cert_file, key_file}` object into `tls`, setting `had_err` on error.
//
// Example:
//   r = `{"cert_file":"a.crt","key_file":"a.key"}`
//   returns: had_err = false, tls.cert_file = "a.crt"
inline fn parse_tls_obj(r: json::Reader&, tls: config::ListenerTlsConfig&, had_err: bool&) {
    guard json::peek(r) == '{' else {
        json::skip(r);
        had_err = true;
        return;
    }
    json::each_member(r) { key =>
        if key == "cert_file" {
            read_json_str(r, tls.cert_file, had_err);
        } else if key == "key_file" {
            read_json_str(r, tls.key_file, had_err);
        } else {
            json::skip(r);
        }
    };
}

// Parses one `{domain, cert_file, key_file}` entry and appends it to `l.sni_certs`.
//
// Example:
//   r = `{"domain":"a.test","cert_file":"a.crt","key_file":"a.key"}`
//   returns: had_err = false, l.sni_certs.len = 1
inline fn parse_sni_cert_item(r: json::Reader&, l: config::ListenerConfig&, had_err: bool&) {
    guard json::peek(r) == '{' else {
        json::skip(r);
        had_err = true;
        return;
    }
    var item = config::SniCertConfig { .. };
    json::each_member(r) { key =>
        if key == "domain" {
            read_json_str(r, item.domain, had_err);
        } else if key == "cert_file" {
            read_json_str(r, item.cert_file, had_err);
        } else if key == "key_file" {
            read_json_str(r, item.key_file, had_err);
        } else {
            json::skip(r);
        }
    };
    if !l.sni_certs.try_push(item) { had_err = true; }
}

// Parses an `sni_certs` JSON array into `l.sni_certs`, setting `had_err` on error.
//
// Example:
//   r = `[{"domain":"a.test","cert_file":"a.crt","key_file":"a.key"}]`
//   returns: had_err = false, l.sni_certs.len = 1
inline fn parse_sni_certs_arr(r: json::Reader&, l: config::ListenerConfig&, had_err: bool&) {
    guard json::peek(r) == '[' else {
        json::skip(r);
        had_err = true;
        return;
    }
    l.sni_certs.clear();
    json::each_element(r) {
        parse_sni_cert_item(r, l, had_err);
    };
}

// Parses an `alpn_protocols` JSON array of strings into `l.alpn_protocols`.
//
// Example:
//   r = `["h2","http/1.1"]`
//   returns: had_err = false, l.alpn_protocols.len = 2
inline fn parse_alpn_arr(r: json::Reader&, l: config::ListenerConfig&, had_err: bool&) {
    guard json::peek(r) == '[' else {
        json::skip(r);
        had_err = true;
        return;
    }
    l.alpn_protocols.clear();
    json::each_element(r) {
        var proto: u8[..16] = [];
        read_json_str(r, proto, had_err);
        if !l.alpn_protocols.try_push(proto) { had_err = true; }
    };
}

// Parses a single listener JSON object member `key` into `l`.
//
// Example:
//   key = "bind_port", r = `8080`
//   returns: had_err = false, l.bind_port = 8080
inline fn parse_listener_member(
    key:     const u8[:],
    r:       json::Reader&,
    l:       config::ListenerConfig&,
    had_err: bool&,
) {
    if key == "name" {
        read_json_str(r, l.name, had_err);
    } else if key == "bind_host" {
        read_json_str(r, l.bind_host, had_err);
    } else if key == "bind_port" {
        l.bind_port = read_json_i64_bounded(r, 0, 65535, had_err) as! u16;
    } else if key == "protocol" {
        var p_buf: u8[..16] = [];
        read_json_str(r, p_buf, had_err);
        let proto, ok = parse_listener_protocol(p_buf[..]);
        if ok { l.protocol = proto; } else { had_err = true; }
    } else if key == "redirect_to_https" {
        l.redirect_to_https = read_json_bool_val(r, had_err);
    } else if key == "tls" {
        parse_tls_obj(r, l.tls, had_err);
    } else if key == "sni_certs" {
        parse_sni_certs_arr(r, l, had_err);
    } else if key == "acme_enabled" {
        l.acme_enabled = read_json_bool_val(r, had_err);
    } else if key == "enable_h2" {
        l.enable_h2 = read_json_bool_val(r, had_err);
    } else if key == "enable_h3" {
        l.enable_h3 = read_json_bool_val(r, had_err);
    } else if key == "alpn_protocols" {
        parse_alpn_arr(r, l, had_err);
    } else if key == "tcp_pool" {
        read_json_str(r, l.tcp_pool, had_err);
    } else if key == "proxy_protocol_v2" {
        l.proxy_protocol_v2 = read_json_bool_val(r, had_err);
    } else {
        json::skip(r);
    }
}

// Parses one listener JSON object and appends it to `out.listeners`.
//
// Example:
//   r = `{"name":"http","bind_port":8080,"protocol":"http"}`
//   returns: had_err = false, out.listeners.len = 1
inline fn parse_listener_item(r: json::Reader&, out: config::EdgeConfig&, had_err: bool&) {
    guard json::peek(r) == '{' else {
        json::skip(r);
        had_err = true;
        return;
    }
    guard out.listeners.len < config::MAX_LISTENERS else {
        json::skip(r);
        had_err = true;
        return;
    }
    out.listeners.push(config::ListenerConfig { .. });
    let l .= out.listeners[out.listeners.len - 1];
    json::each_member(r) { key =>
        parse_listener_member(key, r, l, had_err);
    };
    if l.alpn_protocols.len == 0 {
        let def_alpn: u8[..16] = "http/1.1";
        let _ = l.alpn_protocols.try_push(def_alpn);
    }
}

// Parses the top-level `listeners` JSON array into `out.listeners`.
//
// Example:
//   r = `[{"name":"http","bind_port":8080,"protocol":"http"}]`
//   returns: had_err = false, out.listeners.len = 1
fn parse_listeners_arr(r: json::Reader&, out: config::EdgeConfig&, had_err: bool&) {
    guard json::peek(r) == '[' else {
        json::skip(r);
        had_err = true;
        return;
    }
    out.listeners.clear();
    json::each_element(r) {
        parse_listener_item(r, out, had_err);
    };
}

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

// Parses `acme.domains` string array items into `acme.domains`.
//
// Example:
//   r = `["example.com","api.example.com"]`
//   returns: had_err = false, acme.domains.len = 2
inline fn parse_acme_domains_arr(r: json::Reader&, acme: config::AcmeConfig&, had_err: bool&) {
    guard json::peek(r) == '[' else {
        json::skip(r);
        had_err = true;
        return;
    }
    acme.domains.clear();
    json::each_element(r) {
        var dom: u8[..255] = [];
        read_json_str(r, dom, had_err);
        if !acme.domains.try_push(dom) { had_err = true; }
    };
}

// Parses the `acme` JSON configuration object into `acme`.
//
// Example:
//   r = `{"enabled":true,"accept_tos":true,"domains":["example.com"]}`
//   returns: had_err = false, acme.enabled = true
fn parse_acme_obj(r: json::Reader&, acme: config::AcmeConfig&, had_err: bool&) {
    guard json::peek(r) == '{' else {
        json::skip(r);
        had_err = true;
        return;
    }
    json::each_member(r) { key =>
        if key == "enabled" {
            acme.enabled = read_json_bool_val(r, had_err);
        } else if key == "directory_url" {
            read_json_str(r, acme.directory_url, had_err);
        } else if key == "contact_email" {
            read_json_str(r, acme.contact_email, had_err);
        } else if key == "storage_dir" {
            read_json_str(r, acme.storage_dir, had_err);
        } else if key == "domains" {
            parse_acme_domains_arr(r, acme, had_err);
        } else if key == "renew_before_days" {
            acme.renew_before_days = read_json_i64_bounded(r, 0, 365, had_err) as! u32;
        } else if key == "accept_tos" {
            acme.accept_tos = read_json_bool_val(r, had_err);
        } else {
            json::skip(r);
        }
    };
}
