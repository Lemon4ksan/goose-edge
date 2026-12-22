// SPDX-License-Identifier: Apache-2.0

// Internal JSON primitive, listener, control, and ACME readers for goose-edge configuration.
namespace config_internal;

import std;
import json;
import wing from "github.com/Lemon4ksan/goose-wing@v0.5.0";
import .types;

namespace core = wing_core;
namespace tls = wing_tls;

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

// Parses a TLS minimum version string (`"1.2"` or `"1.3"`).
//
// Example:
//   raw = "1.2"
//   returns: tls::TlsMinVersion.Tls12, true
fn parse_tls_min_version(raw: const u8[:]) -> tls::TlsMinVersion, bool {
    if raw == "1.3" || raw.eq_ascii_fold("tls1.3") { return tls::TlsMinVersion.Tls13, true; }
    if raw == "1.2" || raw.eq_ascii_fold("tls1.2") { return tls::TlsMinVersion.Tls12, true; }
    return tls::TlsMinVersion.Tls13, false;
}

// Parses an ACME challenge type (`"http-01"` or `"tls-alpn-01"`).
//
// Example:
//   raw = "tls-alpn-01"
//   returns: config::AcmeChallengeType.TlsAlpn01, true
fn parse_acme_challenge_type(raw: const u8[:]) -> config::AcmeChallengeType, bool {
    if raw.eq_ascii_fold("http-01") { return config::AcmeChallengeType.Http01, true; }
    if raw.eq_ascii_fold("tls-alpn-01") { return config::AcmeChallengeType.TlsAlpn01, true; }
    return config::AcmeChallengeType.Http01, false;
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

// Parses one `{domain, cert_file, key_file}` entry and appends it to `l.sni_certs`
// (or overflows beyond 32 entries into `out.extra_sni_certs` up to `MAX_SNI_CERTS`).
//
// Example:
//   r = `{"domain":"a.test","cert_file":"a.crt","key_file":"a.key"}`
//   returns: had_err = false, l.sni_certs.len = 1
inline fn parse_sni_cert_item(
    r:       json::Reader&,
    l_idx:   i32,
    out:     config::EdgeConfig&,
    had_err: bool&,
) {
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
        } else if key == "client_ca_file" {
            read_json_str(r, item.client_ca_file, had_err);
        } else if key == "client_auth" {
            var ca_buf: u8[..16] = [];
            read_json_str(r, ca_buf, had_err);
            let mode, ok_ca = parse_client_auth_mode(ca_buf[..]);
            if ok_ca {
                item.client_auth = mode;
                item.has_client_auth_override = true;
            } else {
                had_err = true;
            }
        } else if key == "client_cert_header" {
            item.client_cert_header = read_json_bool_val(r, had_err);
            item.has_client_cert_header_override = true;
        } else {
            json::skip(r);
        }
    };
    let li = l_idx as i64;
    guard li >= 0 && li < out.listeners.len else {
        had_err = true;
        return;
    }
    let l .= out.listeners[li];
    if l.sni_certs.len < config::MAX_INLINE_SNI_CERTS {
        if !l.sni_certs.try_push(item) { had_err = true; }
        return;
    }
    let total_certs = l.sni_certs.len + out.extra_sni_certs.len;
    guard total_certs < config::MAX_SNI_CERTS else {
        had_err = true;
        return;
    }
    out.extra_sni_certs.push(config::ExtraSniCertConfig {
        listener_idx:                    l_idx,
        domain:                          item.domain,
        cert_file:                       item.cert_file,
        key_file:                        item.key_file,
        client_ca_file:                  item.client_ca_file,
        client_auth:                     item.client_auth,
        has_client_auth_override:        item.has_client_auth_override,
        client_cert_header:              item.client_cert_header,
        has_client_cert_header_override: item.has_client_cert_header_override,
    });
}

// Parses an `sni_certs` JSON array into `out.listeners[l_idx].sni_certs` and `out.extra_sni_certs`.
//
// Example:
//   r = `[{"domain":"a.test","cert_file":"a.crt","key_file":"a.key"}]`
//   returns: had_err = false, l.sni_certs.len = 1
inline fn parse_sni_certs_arr(
    r:       json::Reader&,
    l_idx:   i32,
    out:     config::EdgeConfig&,
    had_err: bool&,
) {
    guard json::peek(r) == '[' else {
        json::skip(r);
        had_err = true;
        return;
    }
    let li = l_idx as i64;
    if li >= 0 && li < out.listeners.len {
        out.listeners[li].sni_certs.clear();
    }
    json::each_element(r) {
        parse_sni_cert_item(r, l_idx, out, had_err);
    };
}

// Parses one `{listener_name?, domain, pool, proxy_protocol_v2?}` SNI passthrough route object.
//
// Example:
//   r = `{"domain":"pass.example.com","pool":"raw-tls","proxy_protocol_v2":true}`
//   returns: had_err = false, out.sni_passthrough.len = 1
inline fn parse_sni_passthrough_item(
    r:             json::Reader&,
    default_lname: const u8[:],
    out:           config::EdgeConfig&,
    had_err:       bool&,
) {
    guard json::peek(r) == '{' else {
        json::skip(r);
        had_err = true;
        return;
    }
    guard out.sni_passthrough.len < config::MAX_SNI_PASSTHROUGH_ROUTES else {
        json::skip(r);
        had_err = true;
        return;
    }
    var item = config::SniPassthroughRoute { .. };
    if default_lname.len > 0 {
        let _ = item.listener_name.try_set(default_lname);
    }
    json::each_member(r) { key =>
        if key == "listener_name" {
            read_json_str(r, item.listener_name, had_err);
        } else if key == "domain" {
            read_json_str(r, item.domain, had_err);
        } else if key == "pool" {
            read_json_str(r, item.pool, had_err);
        } else if key == "proxy_protocol_v2" {
            item.proxy_protocol_v2 = read_json_bool_val(r, had_err);
        } else {
            json::skip(r);
        }
    };
    out.sni_passthrough.push(item);
}

// Parses an `sni_passthrough` JSON array into `out.sni_passthrough`.
//
// Example:
//   r = `[{"domain":"pass.test","pool":"tls-backend"}]`
//   returns: had_err = false, out.sni_passthrough.len = 1
fn parse_sni_passthrough_arr(
    r:             json::Reader&,
    default_lname: const u8[:],
    out:           config::EdgeConfig&,
    had_err:       bool&,
) {
    guard json::peek(r) == '[' else {
        json::skip(r);
        had_err = true;
        return;
    }
    json::each_element(r) {
        parse_sni_passthrough_item(r, default_lname, out, had_err);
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

// Parses a client certificate authentication mode string (`"none"` or `"required"`).
//
// Example:
//   raw = "required"
//   returns: config::ClientAuthMode.Required, true
fn parse_client_auth_mode(raw: const u8[:]) -> config::ClientAuthMode, bool {
    if raw.eq_ascii_fold("none") { return config::ClientAuthMode.None, true; }
    if raw.eq_ascii_fold("required") { return config::ClientAuthMode.Required, true; }
    return config::ClientAuthMode.None, false;
}

// Parses a TLS backend policy string (`"auto"`, `"openssl"`, or `"pure"`).
//
// Example:
//   raw = "pure"
//   returns: config::TlsBackendPolicy.Pure, true
fn parse_tls_backend_policy(raw: const u8[:]) -> config::TlsBackendPolicy, bool {
    if raw.eq_ascii_fold("auto") { return config::TlsBackendPolicy.Auto, true; }
    if raw.eq_ascii_fold("openssl") { return config::TlsBackendPolicy.OpenSsl, true; }
    if raw.eq_ascii_fold("pure") { return config::TlsBackendPolicy.Pure, true; }
    return config::TlsBackendPolicy.Auto, false;
}

// Parses TLS/security member keys of a listener JSON object into `out.listeners[l_idx]`.
//
// Example:
//   key = "tls_min_version", r = `"1.2"` -> returns true, l.tls_min_version = Tls12
inline fn parse_listener_tls_member(
    key:     const u8[:],
    r:       json::Reader&,
    l_idx:   i32,
    out:     config::EdgeConfig&,
    had_err: bool&,
) -> bool {
    let li = l_idx as i64;
    guard li >= 0 && li < out.listeners.len else { return false; }
    let l .= out.listeners[li];
    if key == "tls" {
        parse_tls_obj(r, l.tls, had_err);
        return true;
    }
    if key == "sni_certs" {
        parse_sni_certs_arr(r, l_idx, out, had_err);
        return true;
    }
    if key == "sni_passthrough" {
        parse_sni_passthrough_arr(r, "", out, had_err);
        return true;
    }
    if key == "acme_enabled" {
        l.acme_enabled = read_json_bool_val(r, had_err);
        return true;
    }
    if key == "strict_sni_host" {
        l.strict_sni_host = read_json_bool_val(r, had_err);
        return true;
    }
    if key == "tls_min_version" {
        var v_buf: u8[..16] = [];
        read_json_str(r, v_buf, had_err);
        let ver, ok_v = parse_tls_min_version(v_buf[..]);
        if ok_v { l.tls_min_version = ver; } else { had_err = true; }
        return true;
    }
    if key == "tls_enable_mlkem" {
        l.tls_enable_mlkem = read_json_bool_val(r, had_err);
        return true;
    }
    if key == "tls_backend" {
        var b_buf: u8[..16] = [];
        read_json_str(r, b_buf, had_err);
        let pol, ok_b = parse_tls_backend_policy(b_buf[..]);
        if ok_b { l.tls_backend = pol; } else { had_err = true; }
        return true;
    }
    if key == "tls_require_mlkem" {
        l.tls_require_mlkem = read_json_bool_val(r, had_err);
        return true;
    }
    if key == "client_ca_file" {
        read_json_str(r, l.client_ca_file, had_err);
        return true;
    }
    if key == "client_auth" {
        var ca_buf: u8[..16] = [];
        read_json_str(r, ca_buf, had_err);
        let mode, ok_ca = parse_client_auth_mode(ca_buf[..]);
        if ok_ca { l.client_auth = mode; } else { had_err = true; }
        return true;
    }
    if key == "client_cert_header" {
        l.client_cert_header = read_json_bool_val(r, had_err);
        return true;
    }
    return false;
}

// Parses a `trusted_proxies` JSON array of IP/CIDR strings into `l.trusted_proxies`.
//
// Example:
//   r = `["127.0.0.1/32", "::1"]`
//   returns: had_err = false, l.trusted_proxies.len = 2
inline fn parse_trusted_proxies_arr(
    r:       json::Reader&,
    l:       config::ListenerConfig&,
    had_err: bool&,
) {
    guard json::peek(r) == '[' else {
        json::skip(r);
        had_err = true;
        return;
    }
    l.trusted_proxies.clear();
    json::each_element(r) {
        var entry: u8[..64] = [];
        read_json_str(r, entry, had_err);
        if entry.len == 0 || !l.trusted_proxies.try_push(entry) { had_err = true; }
    };
}

// Parses a single listener JSON object member `key` into `out.listeners[l_idx]`.
//
// Example:
//   key = "bind_port", r = `8080`
//   returns: had_err = false, l.bind_port = 8080
inline fn parse_listener_member(
    key:     const u8[:],
    r:       json::Reader&,
    l_idx:   i32,
    out:     config::EdgeConfig&,
    had_err: bool&,
) {
    if parse_listener_tls_member(key, r, l_idx, out, had_err) { return; }
    let li = l_idx as i64;
    guard li >= 0 && li < out.listeners.len else {
        json::skip(r);
        had_err = true;
        return;
    }
    let l .= out.listeners[li];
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
    } else if key == "accept_proxy_protocol_v2" {
        l.accept_proxy_protocol_v2 = read_json_bool_val(r, had_err);
    } else if key == "trusted_proxies" {
        parse_trusted_proxies_arr(r, l, had_err);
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
    let l_idx = out.listeners.len as i32;
    let pt_start = out.sni_passthrough.len;
    out.listeners.push(config::ListenerConfig { .. });
    json::each_member(r) { key =>
        parse_listener_member(key, r, l_idx, out, had_err);
    };
    let li = l_idx as i64;
    guard li >= 0 && li < out.listeners.len else { return; }
    let l .= out.listeners[li];
    if l.alpn_protocols.len == 0 {
        let def_alpn: u8[..16] = "http/1.1";
        let _ = l.alpn_protocols.try_push(def_alpn);
    }
    for pi in pt_start..out.sni_passthrough.len {
        if out.sni_passthrough[pi].listener_name.len == 0 {
            let _ = out.sni_passthrough[pi].listener_name.try_set(l.name[..]);
        }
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
    out.extra_sni_certs.clear();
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
