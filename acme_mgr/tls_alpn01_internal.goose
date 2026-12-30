// SPDX-License-Identifier: Apache-2.0

// RFC 8737 ACME TLS-ALPN-01 self-signed challenge certificate builder and order flow.
namespace acme_mgr_internal;

import std;
import json;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import config.config;
import .storage_internal;
import .tls_alpn01;

namespace auth = wing_auth;
namespace client = wing_client;
namespace core = wing_core;
namespace http = wing_http;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

const ALPN01_MAX_PEM_CERT_BYTES: i64 = 16384;

struct AcmeTlsAlpn01Challenge {
    authz_status: auth::AcmeAuthzStatus = auth::AcmeAuthzStatus.Unknown,
    status:       auth::AcmeOrderStatus = auth::AcmeOrderStatus.Unknown,
    url:          u8[..256]             = [],
    token:        u8[..128]             = [],
    key_auth:     u8[..256]             = [],
}

// ---- RFC 8737 ACME Authorization JSON Parser & Order Flow ------------------

// Parses an ACME authorization status token (`"pending"`, `"valid"`, etc.).
//
// Example:
//   s = "pending" -> auth::AcmeAuthzStatus.Pending
fn parse_acme_authz_status_str(s: const u8[:]) -> auth::AcmeAuthzStatus {
    if s == "pending" { return auth::AcmeAuthzStatus.Pending; }
    if s == "valid" { return auth::AcmeAuthzStatus.Valid; }
    if s == "invalid" { return auth::AcmeAuthzStatus.Invalid; }
    if s == "deactivated" { return auth::AcmeAuthzStatus.Deactivated; }
    if s == "expired" { return auth::AcmeAuthzStatus.Expired; }
    if s == "revoked" { return auth::AcmeAuthzStatus.Revoked; }
    return auth::AcmeAuthzStatus.Unknown;
}

// Parses an ACME challenge status token (`"pending"`, `"processing"`, `"valid"`, `"invalid"`).
//
// Example:
//   s = "valid" -> auth::AcmeOrderStatus.Valid
fn parse_acme_chall_status_str(s: const u8[:]) -> auth::AcmeOrderStatus {
    if s == "pending" { return auth::AcmeOrderStatus.Pending; }
    if s == "processing" { return auth::AcmeOrderStatus.Processing; }
    if s == "valid" { return auth::AcmeOrderStatus.Valid; }
    if s == "invalid" { return auth::AcmeOrderStatus.Invalid; }
    return auth::AcmeOrderStatus.Unknown;
}

// Parses one challenge object in an ACME authorization `challenges` array for `tls-alpn-01`.
//
// Example:
//   r = `{"type":"tls-alpn-01","url":"https://...","token":"abc","status":"pending"}`
//   returns: sets `found = true` and populates `out_ch`
inline fn parse_single_tls_alpn01_challenge(
    r:          json::Reader&,
    thumbprint: const u8[:],
    out_ch:     AcmeTlsAlpn01Challenge&,
    found:      bool&,
    had_err:    bool&,
) {
    guard json::peek(r) == '{' else {
        json::skip(r);
        had_err = true;
        return;
    }
    var ctype:  u8[..32]  = [];
    var url:    u8[..256] = [];
    var tok:    u8[..128] = [];
    var st_buf: u8[..24]  = [];
    var ok_all = true;
    json::each_member(r) { key =>
        if key == "type" {
            ok_all = ok_all && goose_core::read_json_string_into(r, ctype);
        } else if key == "url" {
            ok_all = ok_all && goose_core::read_json_string_into(r, url);
        } else if key == "token" {
            ok_all = ok_all && goose_core::read_json_string_into(r, tok);
        } else if key == "status" {
            ok_all = ok_all && goose_core::read_json_string_into(r, st_buf);
        } else {
            json::skip(r);
        }
    };
    guard ok_all && ctype[..] == "tls-alpn-01" && !found else { return; }
    guard auth::is_valid_acme_http_url(url[..]) &&
        auth::validate_acme_token(tok[..]) &&
        out_ch.url.try_set(url[..]) &&
        out_ch.token.try_set(tok[..]) &&
        auth::build_acme_key_authorization(tok[..], thumbprint, out_ch.key_auth) else {
        had_err = true;
        return;
    }
    out_ch.status = parse_acme_chall_status_str(st_buf[..]);
    found = true;
}

// Parses an ACME authorization JSON object for a `tls-alpn-01` challenge (RFC 8737 Section 3).
// Resets `out_ch` on error.
//
// Example:
//   raw_json = `{"status":"pending","challenges":[{"type":"tls-alpn-01","url":"...","token":"t","status":"pending"}]}`
//   returns: true with `out_ch.key_auth = "t.<thumbprint>"`
fn parse_acme_authz_tls_alpn01(
    raw_json:   const u8[:],
    thumbprint: const u8[:],
    out_ch:     AcmeTlsAlpn01Challenge&,
) -> bool {
    out_ch = AcmeTlsAlpn01Challenge { .. };
    var committed = false;
    defer if !committed { out_ch = AcmeTlsAlpn01Challenge { .. }; };
    guard raw_json.len > 0 && raw_json.validate_utf8() && thumbprint.len > 0 else { return false; }

    var r = json::reader(raw_json);
    guard json::peek(r) == '{' else { return false; }
    var found = false;
    var had_err = false;
    json::each_member(r) { key =>
        if key == "status" {
            var sb: u8[..24] = [];
            if goose_core::read_json_string_into(r, sb) {
                out_ch.authz_status = parse_acme_authz_status_str(sb[..]);
            } else {
                had_err = true;
            }
        } else if key == "challenges" && json::peek(r) == '[' {
            json::each_element(r) {
                parse_single_tls_alpn01_challenge(r, thumbprint, out_ch, found, had_err);
            };
        } else {
            json::skip(r);
        }
    };
    guard json::finish(r) && !had_err &&
        out_ch.authz_status != auth::AcmeAuthzStatus.Unknown else {
        return false;
    }
    if out_ch.authz_status != auth::AcmeAuthzStatus.Valid {
        guard found && out_ch.status != auth::AcmeOrderStatus.Unknown else { return false; }
    }
    committed = true;
    return true;
}

fn build_single_domain_order_json(dom: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    out.append("{\"identifiers\":[{\"type\":\"dns\",\"value\":");
    goose_core::format_json_string(out, dom);
    out.append("}]}");
    return true;
}

fn poll_alpn01_order(
    sess:         client::Session&,
    acme:         client::AcmeSession&,
    account_priv: const u8[32]&,
    cfg:          const client::AcmeClientConfig&,
    want_valid:   bool,
    order:        auth::AcmeOrder&,
) -> bool {
    let attempts = max(cfg.max_poll_attempts as i64, 1);
    var resp = http::Response { .. };
    for idx in attempts {
        let done = order.status == auth::AcmeOrderStatus.Valid ||
            (!want_valid && order.status == auth::AcmeOrderStatus.Ready);
        if done { return true; }
        let pollable = order.status == auth::AcmeOrderStatus.Pending ||
            order.status == auth::AcmeOrderStatus.Processing ||
            order.status == auth::AcmeOrderStatus.Ready;
        guard pollable else { return false; }
        if idx > 0 && cfg.poll_interval_ms > 0 {
            core::sleep(core::Duration {
                nanos: goose_core::mul_sat_i64(cfg.poll_interval_ms, core::MILLISECOND),
            });
        }
        guard client::acme_post_jws(
            sess, acme, account_priv, order.order_url[..], "",
            client::AcmeAuthMode.Kid, client::AcmeAcceptKind.Json, resp,
        ) && resp.status_code == rfc::STATUS_OK else {
            return false;
        }
        let saved_url = order.order_url;
        var parsed = auth::AcmeOrder { .. };
        guard auth::acme_parse_order(resp.body[..], parsed) else { return false; }
        parsed.order_url = saved_url;
        order = parsed;
    }
    return order.status == auth::AcmeOrderStatus.Valid ||
        (!want_valid && order.status == auth::AcmeOrderStatus.Ready);
}

fn finalize_and_download_alpn01_cert(
    sess:              client::Session&,
    acme:              client::AcmeSession&,
    account_priv:      const u8[32]&,
    cfg:               const client::AcmeClientConfig&,
    csr_der:           const u8[:],
    order:             auth::AcmeOrder&,
    out_fullchain_pem: u8[>..]&,
) -> bool {
    var csr_b64: u8[>..] = [];
    core::base64url_encode(csr_der, csr_b64);
    var fin_payload: u8[>..] = "{\"csr\":";
    goose_core::format_json_string(fin_payload, csr_b64[..]);
    fin_payload.push('}');

    var resp = http::Response { .. };
    guard client::acme_post_jws(
        sess, acme, account_priv, order.finalize_url[..], fin_payload[..],
        client::AcmeAuthMode.Kid, client::AcmeAcceptKind.Json, resp,
    ) && resp.status_code == rfc::STATUS_OK else {
        return false;
    }
    let saved_url = order.order_url;
    var parsed = auth::AcmeOrder { .. };
    guard auth::acme_parse_order(resp.body[..], parsed) else { return false; }
    parsed.order_url = saved_url;
    order = parsed;
    guard poll_alpn01_order(sess, acme, account_priv, cfg, true, order) &&
        order.certificate_url.len > 0 && auth::is_valid_acme_http_url(order.certificate_url[..]) else {
        return false;
    }

    guard client::acme_post_jws(
        sess, acme, account_priv, order.certificate_url[..], "",
        client::AcmeAuthMode.Kid, client::AcmeAcceptKind.PemChain, resp,
    ) && resp.status_code == rfc::STATUS_OK &&
        resp.body.len > 0 && resp.body.len <= ALPN01_MAX_PEM_CERT_BYTES &&
        goose_core::contains(resp.body[..], "BEGIN CERTIFICATE") else {
        return false;
    }
    out_fullchain_pem.append(resp.body[..]);
    return true;
}

fn process_single_alpn01_authz<Bridge>(
    sess:         client::Session&,
    acme:         client::AcmeSession&,
    account_priv: const u8[32]&,
    thumbprint:   const u8[:],
    domain:       const u8[:],
    az_url:       const u8[:],
    now_unix:     i64,
    bridge:       Bridge&,
    chall_cert:   u8[>..]&,
    chall_key:    u8[>..]&,
    published:    bool&,
) -> bool {
    var resp = http::Response { .. };
    guard client::acme_post_jws(
        sess, acme, account_priv, az_url, "",
        client::AcmeAuthMode.Kid, client::AcmeAcceptKind.Json, resp,
    ) && resp.status_code == rfc::STATUS_OK else {
        return false;
    }
    var ch = AcmeTlsAlpn01Challenge { .. };
    guard parse_acme_authz_tls_alpn01(resp.body[..], thumbprint, ch) else { return false; }
    if ch.authz_status == auth::AcmeAuthzStatus.Valid ||
        ch.status == auth::AcmeOrderStatus.Valid {
        return true;
    }
    guard ch.authz_status == auth::AcmeAuthzStatus.Pending &&
        ch.status == auth::AcmeOrderStatus.Pending else {
        return false;
    }
    guard acme_mgr::build_tls_alpn01_cert_pem(domain, ch.key_auth[..], now_unix, chall_cert, chall_key) else {
        return false;
    }
    guard acme_mgr::acme_publish_tls_alpn01(bridge, domain, chall_cert[..], chall_key[..]) else {
        return false;
    }
    published = true;
    guard client::acme_post_jws(
        sess, acme, account_priv, ch.url[..], "{}",
        client::AcmeAuthMode.Kid, client::AcmeAcceptKind.Json, resp,
    ) else {
        return false;
    }
    return resp.status_code == rfc::STATUS_OK;
}

fn create_alpn01_order(
    sess:         client::Session&,
    acme:         client::AcmeSession&,
    account_priv: const u8[32]&,
    cfg:          const client::AcmeClientConfig&,
    domain:       const u8[:],
    out_order:    auth::AcmeOrder&,
) -> bool {
    out_order = auth::AcmeOrder { .. };
    if acme.dir.new_nonce.len == 0 || acme.dir.new_order.len == 0 {
        guard client::acme_fetch_directory(sess, cfg.directory_url[..], acme.dir) else {
            return false;
        }
    }
    if acme.kid.len == 0 {
        guard client::acme_ensure_account(sess, acme, account_priv, cfg) else { return false; }
    }
    var ord_payload: u8[>..] = [];
    let _ = build_single_domain_order_json(domain, ord_payload);
    var resp = http::Response { .. };
    guard client::acme_post_jws(
        sess, acme, account_priv, acme.dir.new_order[..], ord_payload[..],
        client::AcmeAuthMode.Kid, client::AcmeAcceptKind.Json, resp,
    ) && resp.status_code == rfc::STATUS_CREATED else {
        return false;
    }
    guard auth::acme_parse_order(resp.body[..], out_order) && out_order.authz_urls.len > 0 else {
        return false;
    }
    if out_order.order_url.len == 0 {
        let loc = http::header(resp, rfc::HEADER_LOCATION).trim_lws();
        guard auth::is_valid_acme_http_url(loc) && out_order.order_url.try_set(loc) else {
            return false;
        }
    }
    return true;
}

// RFC 8737 Section 3: Full ACME `tls-alpn-01` certificate issuance for `domain`.
// Publishes the self-signed challenge cert via `acme_mgr::acme_publish_tls_alpn01` and always
// clears it via `acme_mgr::acme_clear_tls_alpn01` on exit.
fn acme_obtain_cert_tls_alpn01<Bridge>(
    sess:              client::Session&,
    acme:              client::AcmeSession&,
    account_priv:      const u8[32]&,
    cert_priv:         const u8[32]&,
    cfg:               const client::AcmeClientConfig&,
    domain:            const u8[:],
    now_unix:          i64,
    bridge:            Bridge&,
    out_fullchain_pem: u8[>..]&,
) -> bool {
    out_fullchain_pem.clear();
    var committed = false;
    var published = false;
    var chall_cert: u8[>..] = [];
    var chall_key:  u8[>..] = [];
    defer {
        core::secure_zeroize_slice(chall_key[..]);
        chall_key.clear();
        chall_cert.clear();
        if published { acme_mgr::acme_clear_tls_alpn01(bridge, domain); }
        if !committed { out_fullchain_pem.clear(); }
    };

    var thumbprint: u8[..64] = [];
    guard auth::acme_jwk_thumbprint_p256(account_priv, thumbprint) else { return false; }
    var dom_list: u8[..255][1] = [[]];
    guard dom_list[0].try_set(domain) else { return false; }
    var csr_der: u8[>..] = [];
    guard tls::build_pkcs10_csr_p256_der(cert_priv, dom_list[..], csr_der) else { return false; }

    var order = auth::AcmeOrder { .. };
    guard create_alpn01_order(sess, acme, account_priv, cfg, domain, order) else { return false; }
    for &az_url in order.authz_urls {
        guard process_single_alpn01_authz(
            sess, acme, account_priv, thumbprint[..], domain, az_url[..],
            now_unix, bridge, chall_cert, chall_key, published,
        ) else {
            return false;
        }
    }

    guard poll_alpn01_order(sess, acme, account_priv, cfg, false, order) else { return false; }
    guard finalize_and_download_alpn01_cert(
        sess, acme, account_priv, cfg, csr_der[..], order, out_fullchain_pem,
    ) else {
        return false;
    }
    committed = true;
    return true;
}
