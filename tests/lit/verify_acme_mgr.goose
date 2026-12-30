// SPDX-License-Identifier: Apache-2.0
// RUN: goose build --offline -O0 --cc gcc %s -o %t.exe && %t.exe | %FileCheck %s
// CHECK: EDGE_ACME_MGR_OK

import std;
import json;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import cli from "Lemon4ksan/goose-cli@v0.1.0";
import goose_path from "Lemon4ksan/goose-path@v0.1.0";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import edge from "../..";

namespace client = wing_client;
namespace core = wing_core;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace server = wing_server;
namespace tls = wing_tls;

// ---- Mock Bridge & Coordinator Integration ---------------------------------

struct Http01PublishNotice {
    token:    u8[..64]  = [],
    key_auth: u8[..256] = [],
}

var g_coord = state::CoordinatorState { .. };

struct MockAcmeBridge {
    publish_count:     i32         = 0,
    clear_count:       i32         = 0,
    install_count:     i32         = 0,
    active_challenges: i32         = 0,
    last_token:        u8[..64]    = [],
    last_cleared:      u8[..64]    = [],
    installed_domain:  u8[..255]   = [],
    installed_cert:    u8[..16384] = [],
    installed_key:     u8[..8192]  = [],
}

fn wing_client::acme_publish_http01(b: MockAcmeBridge&, token: const u8[:], key_auth: const u8[:]) -> bool {
    b.publish_count += 1;
    b.active_challenges += 1;
    guard b.last_token.try_set(token) else { return false; }

    var ev = state::AcmeCoordinatorEvent { kind: state::AcmeEventKind.PublishHttp01, .. };
    guard ev.token.try_set(token) && ev.key_auth.try_set(key_auth) else { return false; }
    guard state::apply_acme_event(g_coord, ev) else { return false; }

    var notice = Http01PublishNotice { .. };
    guard notice.token.try_set(token) && notice.key_auth.try_set(key_auth) else { return false; }
    qput(notice);
    return true;
}

fn wing_client::acme_clear_http01(b: MockAcmeBridge&, token: const u8[:]) {
    b.clear_count += 1;
    if b.active_challenges > 0 {
        b.active_challenges -= 1;
    }
    let _ = b.last_cleared.try_set(token);

    var ev = state::AcmeCoordinatorEvent { kind: state::AcmeEventKind.ClearHttp01, .. };
    if ev.token.try_set(token) {
        let _ = state::apply_acme_event(g_coord, ev);
    }
}

fn acme_mgr::acme_install_sni_cert(
    b:        MockAcmeBridge&,
    domain:   const u8[:],
    cert_pem: const u8[:],
    key_pem:  const u8[:],
) -> bool {
    var ev = state::AcmeCoordinatorEvent { kind: state::AcmeEventKind.InstallSniCert, .. };
    defer state::zeroize_acme_event(ev);
    guard ev.domain.try_set(domain) &&
        ev.key_pem.try_set(key_pem) else {
        return false;
    }
    ev.cert_pem.append(cert_pem);
    guard state::apply_acme_event(g_coord, ev) else { return false; }

    b.install_count += 1;
    let _ = b.installed_domain.try_set(domain);
    guard b.installed_cert.try_set(cert_pem) else { return false; }
    core::secure_zeroize_slice(b.installed_key[..]);
    guard b.installed_key.try_set(key_pem) else { return false; }
    return true;
}

fn cleanup_mock_bridge(b: MockAcmeBridge&) {
    core::secure_zeroize_slice(b.installed_key[..]);
    b.installed_key.clear();
    b.installed_cert.clear();
    state::zeroize_coordinator_state(g_coord);
}

// ---- Test Directory & Certificate Fixture Helpers --------------------------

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

fn der_push_len<B>(out: B&, len: i64) {
    if len < 128 {
        assert(out.try_push(len as u8));
    } else if len < 256 {
        assert(out.try_push(0x81) && out.try_push(len as u8));
    } else {
        assert(
            out.try_push(0x82) &&
            out.try_push(((len >> 8) & 0xFF) as u8) &&
            out.try_push((len & 0xFF) as u8),
        );
    }
}

fn der_wrap<B>(tag: u8, body: const u8[:], out: B&) {
    out.clear();
    assert(out.try_push(tag));
    der_push_len(out, body.len);
    assert(out.try_append(body));
}

fn der_append_tlv<B>(out: B&, tag: u8, body: const u8[:]) {
    assert(out.try_push(tag));
    der_push_len(out, body.len);
    assert(out.try_append(body));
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

fn encode_name_cn<B>(cn: const u8[:], out: B&) {
    var atv_body: u8[..128] = [];
    der_append_tlv(atv_body, rfc::ASN1_TAG_OID, rfc::OID_COMMON_NAME[..]);
    der_append_tlv(atv_body, rfc::ASN1_TAG_UTF8_STRING, cn);
    var atv: u8[..140] = [];
    der_wrap(rfc::ASN1_TAG_SEQUENCE, atv_body[..], atv);
    var rdn: u8[..148] = [];
    der_wrap(rfc::ASN1_TAG_SET, atv[..], rdn);
    der_wrap(rfc::ASN1_TAG_SEQUENCE, rdn[..], out);
}

fn encode_ext_entry<B>(out: B&, oid: const u8[:], critical: bool, val: const u8[:]) {
    var body: u8[..1024] = [];
    der_append_tlv(body, rfc::ASN1_TAG_OID, oid);
    if critical {
        let crit_val: u8[1] = [0xFF];
        der_append_tlv(body, rfc::ASN1_TAG_BOOLEAN, crit_val[..]);
    }
    der_append_tlv(body, rfc::ASN1_TAG_OCTET_STRING, val);
    der_append_tlv(out, rfc::ASN1_TAG_SEQUENCE, body[..]);
}

fn build_p256_cert_tbs_der(
    subj_pub65: const u8[65]&,
    issuer_cn:  const u8[:],
    subject_cn: const u8[:],
    serial:     u8,
    not_after:  const u8[:],
    is_ca:      bool,
    dns_san:    const u8[:],
    ecdsa_alg:  u8[..16]&,
    out_tbs:    u8[..4040]&,
) {
    var tbs_body: u8[..4096] = [];
    let ver_v3: u8[3] = [0x02, 0x01, 0x02];
    der_append_tlv(tbs_body, 0xA0, ver_v3[..]);
    let ser: u8[2] = [0x01, serial];
    der_append_tlv(tbs_body, rfc::ASN1_TAG_INTEGER, ser[..]);
    der_append_tlv(ecdsa_alg, rfc::ASN1_TAG_OID, rfc::OID_SIG_ECDSA_SHA256[..]);
    der_append_tlv(tbs_body, rfc::ASN1_TAG_SEQUENCE, ecdsa_alg[..]);

    var iss_dn: u8[..160] = [];
    encode_name_cn(issuer_cn, iss_dn);
    assert(tbs_body.try_append(iss_dn[..]));
    var val_body: u8[..64] = [];
    der_append_tlv(val_body, rfc::ASN1_TAG_UTC_TIME, "240101000000Z");
    der_append_tlv(val_body, rfc::ASN1_TAG_UTC_TIME, not_after);
    der_append_tlv(tbs_body, rfc::ASN1_TAG_SEQUENCE, val_body[..]);
    var sub_dn: u8[..160] = [];
    encode_name_cn(subject_cn, sub_dn);
    assert(tbs_body.try_append(sub_dn[..]));

    var spki_alg: u8[..32] = [];
    der_append_tlv(spki_alg, rfc::ASN1_TAG_OID, rfc::OID_EC_PUBLIC_KEY[..]);
    der_append_tlv(spki_alg, rfc::ASN1_TAG_OID, rfc::OID_SECP256R1[..]);
    var spki_body: u8[..120] = [];
    der_append_tlv(spki_body, rfc::ASN1_TAG_SEQUENCE, spki_alg[..]);
    var pk_bits: u8[66] = [0; 66];
    for i in 65 { pk_bits[i + 1] = subj_pub65[i]; }
    der_append_tlv(spki_body, rfc::ASN1_TAG_BIT_STRING, pk_bits[..]);
    der_append_tlv(tbs_body, rfc::ASN1_TAG_SEQUENCE, spki_body[..]);

    var exts_body: u8[..1024] = [];
    if is_ca {
        let bc_true: u8[5] = [0x30, 0x03, 0x01, 0x01, 0xFF];
        encode_ext_entry(exts_body, rfc::OID_BASIC_CONSTRAINTS[..], true, bc_true[..]);
    } else {
        let ku_dig: u8[4] = [0x03, 0x02, 0x07, 0x80];
        encode_ext_entry(exts_body, rfc::OID_KEY_USAGE[..], false, ku_dig[..]);
    }
    if dns_san.len > 0 {
        var san_inner: u8[..128] = [];
        der_append_tlv(san_inner, 0x82, dns_san);
        var san_seq: u8[..140] = [];
        der_wrap(rfc::ASN1_TAG_SEQUENCE, san_inner[..], san_seq);
        encode_ext_entry(exts_body, rfc::OID_SUBJECT_ALT_NAME[..], false, san_seq[..]);
    }
    var exts_seq: u8[..1080] = [];
    der_wrap(rfc::ASN1_TAG_SEQUENCE, exts_body[..], exts_seq);
    der_append_tlv(tbs_body, 0xA3, exts_seq[..]);
    der_wrap(rfc::ASN1_TAG_SEQUENCE, tbs_body[..], out_tbs);
}

fn build_p256_cert_der_from_pub<B>(
    issuer_priv: const u8[32]&,
    subj_pub65:  const u8[65]&,
    issuer_cn:   const u8[:],
    subject_cn:  const u8[:],
    serial:      u8,
    not_after:   const u8[:],
    is_ca:       bool,
    dns_san:     const u8[:],
    out_der:     B&,
) {
    assert(subj_pub65[0] == 0x04);
    var ecdsa_alg: u8[..16]   = [];
    var tbs_der:   u8[..4040] = [];
    build_p256_cert_tbs_der(
        subj_pub65, issuer_cn, subject_cn, serial, not_after, is_ca, dns_san, ecdsa_alg, tbs_der,
    );
    let raw_sig = core::ecdsa_p256_sign(issuer_priv, tbs_der[..]);
    var der_sig: u8[..72] = [];
    assert(core::ecdsa_p256_encode_der_sig(raw_sig, der_sig));

    var cert_body: u8[..4096] = [];
    assert(cert_body.try_append(tbs_der[..]));
    der_append_tlv(cert_body, rfc::ASN1_TAG_SEQUENCE, ecdsa_alg[..]);
    var sig_bits: u8[..80] = [];
    assert(sig_bits.try_push(0x00) && sig_bits.try_append(der_sig[..]));
    der_append_tlv(cert_body, rfc::ASN1_TAG_BIT_STRING, sig_bits[..]);
    der_wrap(rfc::ASN1_TAG_SEQUENCE, cert_body[..], out_der);
}

fn build_p256_pkcs8_pem_fixture(priv_key: const u8[32]&, out_pem: u8[>..]&) {
    out_pem.clear();
    let pub65 = core::ecdsa_p256_public_key(priv_key);
    var b_ec = core::builder_init();
    b_ec.put_bytes("\x02\x01\x01\x04\x20");
    b_ec.put_bytes(priv_key[..]);
    b_ec.put_bytes("\xA1\x44\x03\x42\x00");
    b_ec.put_bytes(pub65[..]);
    var b_ec_seq: u8[..256] = [];
    der_wrap(rfc::ASN1_TAG_SEQUENCE, b_ec.buf[..], b_ec_seq);

    var b_pki = core::builder_init();
    b_pki.put_bytes("\x02\x01\x00\x30\x13\x06\x07\x2A\x86\x48\xCE\x3D\x02\x01");
    b_pki.put_bytes("\x06\x08\x2A\x86\x48\xCE\x3D\x03\x01\x07\x04");
    der_push_len(b_pki.buf, b_ec_seq.len);
    b_pki.put_bytes(b_ec_seq[..]);

    var pkcs8_der: u8[..512] = [];
    der_wrap(rfc::ASN1_TAG_SEQUENCE, b_pki.buf[..], pkcs8_der);
    append_pem_block("PRIVATE KEY", pkcs8_der[..], out_pem);
}

// ---- Loopback Mock RFC 8555 ACME Server ------------------------------------

struct MockAcmeArgs {
    listen_fd:  i64            = -1,
    port:       u16            = 0,
    phase_ring: core::SpscRing = core::SpscRing { .. },
    stop_ring:  core::SpscRing = core::SpscRing { .. },
    stats_ring: core::SpscRing = core::SpscRing { .. },
}

struct MockHttpReq {
    method:       u8[..16]  = [],
    path:         u8[..256] = [],
    content_type: u8[..128] = [],
    accept:       u8[..128] = [],
    body:         u8[>..]   = [],
}

// Parses one HTTP header line (`Content-Length`, `Content-Type`, or `Accept`) into `out_req`.
//
// Example:
//   line = "Content-Length: 42"
//   returns: cl_val = 42
fn parse_mock_http_header_line(line: const u8[:], out_req: MockHttpReq&, cl_val: i64&) {
    let col = line.index_of_byte(':');
    guard col > 0 else { return; }
    let name = line[..col];
    let val = line[(col + 1)..].trim_lws();
    if name.eq_ascii_fold("content-length") {
        let v, ok = val.parse_u64_dec();
        assert(ok);
        cl_val = v as i64;
    } else if name.eq_ascii_fold("content-type") {
        let _ = out_req.content_type.try_set(val);
    } else if name.eq_ascii_fold("accept") {
        let _ = out_req.accept.try_set(val);
    }
}

fn read_mock_http_request(conn: i64, out_req: MockHttpReq&) -> bool {
    var raw:     u8[>..]  = [];
    var rx:      u8[4096] = [0; 4096];
    var hdr_end: i64      = -1;
    while hdr_end < 0 {
        let n = net::tcp_recv_slice(conn, rx[..], 5000);
        guard n > 0 else { return false; }
        raw.append(rx[..n]);
        hdr_end = goose_core::fast_find_crlfcrlf(raw[..]);
    }
    let body_start = hdr_end + 4;
    let head_block = raw[..hdr_end];
    let req_line, hdrs_part, has_nl = head_block.split_once_byte('\n');
    let clean_req_line = req_line.trim_end_byte('\r');
    let sp1 = clean_req_line.index_of_byte(' ');
    guard sp1 > 0 else { return false; }
    let rest_line = clean_req_line[(sp1 + 1)..];
    let sp2 = rest_line.index_of_byte(' ');
    guard sp2 > 0 else { return false; }
    assert(out_req.method.try_set(clean_req_line[..sp1]));
    assert(out_req.path.try_set(rest_line[..sp2]));

    var cl_val: i64 = 0;
    var rem = if has_nl { hdrs_part } else { "" };
    while rem.len > 0 {
        let line_raw, tail, more = rem.split_once_byte('\n');
        parse_mock_http_header_line(line_raw.trim_end_byte('\r'), out_req, cl_val);
        if !more { break; }
        rem = tail;
    }
    while raw.len < body_start + cl_val {
        let n = net::tcp_recv_slice(conn, rx[..], 5000);
        guard n > 0 else { return false; }
        raw.append(rx[..n]);
    }
    out_req.body.clear();
    out_req.body.append(raw[body_start..(body_start + cl_val)]);
    return true;
}

fn send_mock_http_resp(
    conn:         i64,
    status_line:  const u8[:],
    content_type: const u8[:],
    nonce:        const u8[:],
    location:     const u8[:],
    body:         const u8[:],
    is_head:      bool = false,
) {
    var out: u8[>..] = [];
    out.append(status_line);
    if content_type.len > 0 {
        out.append("Content-Type: ");
        out.append(content_type);
        out.append("\r\n");
    }
    if nonce.len > 0 {
        out.append("Replay-Nonce: ");
        out.append(nonce);
        out.append("\r\n");
    }
    if location.len > 0 {
        out.append("Location: ");
        out.append(location);
        out.append("\r\n");
    }
    out.append("Content-Length: ");
    body.len.format_i64_dec(out);
    out.append("\r\nConnection: close\r\n\r\n");
    if !is_head && body.len > 0 {
        out.append(body);
    }
    var off: i64 = 0;
    while off < out.len {
        let sent = net::tcp_send(conn, out[off..]);
        assert(sent > 0);
        off += sent;
    }
}

fn make_base_url(port: u16, path: const u8[:], out: u8[..256]&) {
    out.clear();
    out.append("http://127.0.0.1:");
    port.format_u64_dec(out);
    out.append(path);
}

// Extracts the uncompressed P-256 public key from a JWK JSON object reader into `out_pub`.
//
// Example:
//   r = `{"kty":"EC","crv":"P-256","x":"...","y":"..."}`
//   returns: out_pub[0] == 0x04 with 64 coordinate bytes
fn extract_jwk_p256_pub(r: json::Reader&, out_pub: u8[65]&) {
    var x_b64: u8[..64] = [];
    var y_b64: u8[..64] = [];
    assert(json::peek(r) == '{');
    json::each_member(r) { k =>
        if k == "x" {
            assert(goose_core::read_json_string_into(r, x_b64));
        } else if k == "y" {
            assert(goose_core::read_json_string_into(r, y_b64));
        } else {
            json::skip(r);
        }
    };
    var x_raw: u8[..48] = [];
    var y_raw: u8[..48] = [];
    assert(core::base64url_decode(x_b64[..], x_raw) && x_raw.len == 32);
    assert(core::base64url_decode(y_b64[..], y_raw) && y_raw.len == 32);
    out_pub[0] = 0x04;
    for i in 32 {
        out_pub[1 + i] = x_raw[i];
        out_pub[33 + i] = y_raw[i];
    }
}

fn verify_jws_and_capture_acct(
    req:            const MockHttpReq&,
    acct_pub:       u8[65]&,
    has_acct_pub:   bool&,
    expected_url:   const u8[:],
    expected_nonce: const u8[:],
    expected_kid:   const u8[:],
    out_payload:    u8[>..]&,
) {
    assert(req.method[..] == "POST");
    assert(req.content_type[..] == "application/jose+json");

    var prot_b64: u8[..2048] = [];
    var pay_b64:  u8[..4096] = [];
    var sig_b64:  u8[..128]  = [];
    var r = json::reader(req.body[..]);
    assert(json::peek(r) == '{');
    json::each_member(r) { k =>
        if k == "protected" {
            assert(goose_core::read_json_string_into(r, prot_b64));
        } else if k == "payload" {
            assert(goose_core::read_json_string_into(r, pay_b64));
        } else if k == "signature" {
            assert(goose_core::read_json_string_into(r, sig_b64));
        } else {
            assert(false);
        }
    };
    assert(json::finish(r));

    var prot_json: u8[..2048] = [];
    assert(core::base64url_decode(prot_b64[..], prot_json));
    var alg_v:   u8[..32]  = [];
    var nonce_v: u8[..128] = [];
    var url_v:   u8[..256] = [];
    var kid_v:   u8[..256] = [];
    var has_jwk = false;
    var has_kid = false;
    var pr = json::reader(prot_json[..]);
    assert(json::peek(pr) == '{');
    json::each_member(pr) { k =>
        if k == "alg" {
            assert(goose_core::read_json_string_into(pr, alg_v));
        } else if k == "nonce" {
            assert(goose_core::read_json_string_into(pr, nonce_v));
        } else if k == "url" {
            assert(goose_core::read_json_string_into(pr, url_v));
        } else if k == "kid" {
            has_kid = true;
            assert(goose_core::read_json_string_into(pr, kid_v));
        } else if k == "jwk" {
            has_jwk = true;
            var jwk_pub: u8[65] = [0; 65];
            extract_jwk_p256_pub(pr, jwk_pub);
            if expected_kid.len == 0 {
                acct_pub = jwk_pub;
                has_acct_pub = true;
            } else {
                assert(has_acct_pub && acct_pub[..] == jwk_pub[..]);
            }
        } else {
            assert(false);
        }
    };
    assert(json::finish(pr));
    assert(has_acct_pub);
    assert(alg_v[..] == "ES256");
    assert(nonce_v[..] == expected_nonce);
    assert(url_v[..] == expected_url);
    if expected_kid.len == 0 {
        assert(has_jwk && !has_kid);
    } else {
        assert(has_kid && !has_jwk && kid_v[..] == expected_kid);
    }

    var sig_raw: u8[..128] = [];
    assert(core::base64url_decode(sig_b64[..], sig_raw) && sig_raw.len == 64);
    var sig_in: u8[>..] = [];
    sig_in.append(prot_b64[..]);
    sig_in.push('.');
    sig_in.append(pay_b64[..]);
    assert(core::ecdsa_p256_verify_p1363(acct_pub[..], sig_in[..], sig_raw[..]));

    out_payload.clear();
    if pay_b64.len > 0 {
        assert(core::base64url_decode(pay_b64[..], out_payload));
    }
}

// Extracts the 65-byte uncompressed P-256 public key from an ACME finalize CSR JSON payload.
//
// Example:
//   payload_json = `{"csr":"<base64url-der>"}`
//   returns: out_pub[0] == 0x04
fn extract_p256_pub_from_csr_payload(payload_json: const u8[:], out_pub: u8[65]&) {
    var csr_b64: u8[..4096] = [];
    var r = json::reader(payload_json);
    assert(json::peek(r) == '{');
    json::each_member(r) { k =>
        if k == "csr" {
            assert(goose_core::read_json_string_into(r, csr_b64));
        } else {
            json::skip(r);
        }
    };
    assert(json::finish(r) && csr_b64.len > 64);

    var csr_der: u8[..4096] = [];
    assert(core::base64url_decode(csr_b64[..], csr_der));
    var outer = core::cursor_from(csr_der[..]);
    var csr_seq = core::cursor_from(csr_der[..0]);
    var cri_inner = core::cursor_from(csr_der[..0]);
    var subj = core::cursor_from(csr_der[..0]);
    var spki = core::cursor_from(csr_der[..0]);
    var spki_alg = core::cursor_from(csr_der[..0]);
    var spk_bits = core::cursor_from(csr_der[..0]);
    var version: i64 = -1;
    var unused:  u8  = 1;
    assert(tls::get_asn1_element(outer, rfc::ASN1_TAG_SEQUENCE, csr_seq));
    assert(tls::get_asn1_element(csr_seq, rfc::ASN1_TAG_SEQUENCE, cri_inner));
    assert(tls::get_asn1_integer(cri_inner, version) && version == 0);
    assert(tls::get_asn1_element(cri_inner, rfc::ASN1_TAG_SEQUENCE, subj));
    assert(tls::get_asn1_element(cri_inner, rfc::ASN1_TAG_SEQUENCE, spki));
    assert(tls::get_asn1_element(spki, rfc::ASN1_TAG_SEQUENCE, spki_alg));
    assert(tls::get_asn1_bit_string(spki, spk_bits, unused) && unused == 0);
    assert(spk_bits.buf.len == 65 && spk_bits.buf[0] == 0x04);
    for i in 65 {
        out_pub[i] = spk_bits.buf[i];
    }
}

// Extracts the `value` field from an ACME order identifier JSON object into `out_dom`.
//
// Example:
//   r = `{"type":"dns","value":"edge.example.test"}`
//   returns: out_dom = "edge.example.test"
fn extract_identifier_value(r: json::Reader&, out_dom: u8[..255]&) {
    guard out_dom.len == 0 && json::peek(r) == '{' else {
        json::skip(r);
        return;
    }
    json::each_member(r) { ik =>
        if ik == "value" {
            let _ = goose_core::read_json_string_into(r, out_dom);
        } else {
            json::skip(r);
        }
    };
}

// Extracts the first identifier domain value from an ACME `newOrder` JSON payload.
//
// Example:
//   payload_json = `{"identifiers":[{"type":"dns","value":"edge.example.test"}]}`
//   returns: out_dom = "edge.example.test"
fn extract_first_order_domain(payload_json: const u8[:], out_dom: u8[..255]&) {
    out_dom.clear();
    var r = json::reader(payload_json);
    guard json::peek(r) == '{' else { return; }
    json::each_member(r) { k =>
        if k == "identifiers" && json::peek(r) == '[' {
            json::each_element(r) {
                extract_identifier_value(r, out_dom);
            };
        } else {
            json::skip(r);
        }
    };
}

fn mock_handle_new_order(
    conn:         i64,
    payload:      const u8[:],
    active_nonce: u8[..128]&,
    nonce_seq:    u64&,
    forced_bad_n: bool&,
    order_hits:   u64&,
    order_dom:    u8[..255]&,
    u_authz1:     const u8[:],
    u_fin1:       const u8[:],
    u_order1:     const u8[:],
    stats_ring:   const core::SpscRing&,
) {
    active_nonce.clear();
    active_nonce.append("nonce-ord-");
    nonce_seq.format_u64_dec(active_nonce);
    nonce_seq += 1;
    if !forced_bad_n {
        forced_bad_n = true;
        let err_body = "{\"type\":\"urn:ietf:params:acme:error:badNonce\",\"detail\":\"retry\"}";
        send_mock_http_resp(
            conn, "HTTP/1.1 400 Bad Request\r\n", "application/problem+json",
            active_nonce[..], "", err_body,
        );
        return;
    }
    extract_first_order_domain(payload, order_dom);
    order_hits += 1;
    let _ = core::spsc_push(stats_ring, order_hits);
    let body = str(
        "{\"status\":\"pending\",\"authorizations\":[\"", u_authz1,
        "\"],\"finalize\":\"", u_fin1, "\"}",
    );
    send_mock_http_resp(
        conn, "HTTP/1.1 201 Created\r\n", "application/json",
        active_nonce[..], u_order1, body[..],
    );
}

thread_fn mock_acme_server_worker(args: MockAcmeArgs) {
    var u_nonce:  u8[..256] = [];
    var u_acct:   u8[..256] = [];
    var u_acct1:  u8[..256] = [];
    var u_order:  u8[..256] = [];
    var u_order1: u8[..256] = [];
    var u_authz1: u8[..256] = [];
    var u_chall1: u8[..256] = [];
    var u_fin1:   u8[..256] = [];
    var u_cert1:  u8[..256] = [];
    make_base_url(args.port, "/new-nonce", u_nonce);
    make_base_url(args.port, "/new-acct", u_acct);
    make_base_url(args.port, "/acct/1", u_acct1);
    make_base_url(args.port, "/new-order", u_order);
    make_base_url(args.port, "/order/1", u_order1);
    make_base_url(args.port, "/authz/1", u_authz1);
    make_base_url(args.port, "/chall/1", u_chall1);
    make_base_url(args.port, "/finalize/1", u_fin1);
    make_base_url(args.port, "/cert/1", u_cert1);

    let ca_priv: u8[32] = [
        0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01,
        0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10,
    ];
    let ca_pub = core::ecdsa_p256_public_key(ca_priv);
    var ca_der: u8[..2048] = [];
    build_p256_cert_der_from_pub(
        ca_priv, ca_pub, "Mock ACME CA", "Mock ACME CA", 0x01, "380101000000Z", true, "", ca_der,
    );

    var acct_pub:      u8[65]    = [0; 65];
    var has_acct_pub:  bool      = false;
    var active_nonce:  u8[..128] = "init-nonce-0";
    var order_dom:     u8[..255] = "edge.example.test";
    var cur_phase:     u64       = 1;
    var nonce_seq:     u64       = 1;
    var order_hits:    u64       = 0;
    var forced_bad_n:  bool      = false;
    var fullchain_pem: u8[>..]   = [];
    var payload:       u8[>..]   = [];
    var stop_val:      u64       = 0;

    while !core::spsc_pop(args.stop_ring, stop_val) {
        var new_phase: u64 = 0;
        while core::spsc_pop(args.phase_ring, new_phase) {
            cur_phase = new_phase;
        }
        let conn = net::tcp_accept(args.listen_fd, 50);
        if conn <= 0 { continue; }
        var req = MockHttpReq { .. };
        if !read_mock_http_request(conn, req) {
            net::tcp_close(conn);
            continue;
        }

        if req.method[..] == "GET" && req.path[..] == "/directory" {
            let body = str(
                "{\"newNonce\":\"", u_nonce[..],
                "\",\"newAccount\":\"", u_acct[..],
                "\",\"newOrder\":\"", u_order[..], "\"}",
            );
            send_mock_http_resp(conn, "HTTP/1.1 200 OK\r\n", "application/json", "", "", body[..]);
        } else if req.method[..] == "HEAD" && req.path[..] == "/new-nonce" {
            active_nonce.clear();
            active_nonce.append("nonce-head-");
            nonce_seq.format_u64_dec(active_nonce);
            nonce_seq += 1;
            send_mock_http_resp(conn, "HTTP/1.1 204 No Content\r\n", "", active_nonce[..], "", "", true);
        } else if req.path[..] == "/new-acct" {
            verify_jws_and_capture_acct(req, acct_pub, has_acct_pub, u_acct[..], active_nonce[..], "", payload);
            active_nonce.clear();
            active_nonce.append("nonce-acct-");
            nonce_seq.format_u64_dec(active_nonce);
            nonce_seq += 1;
            send_mock_http_resp(
                conn, "HTTP/1.1 201 Created\r\n", "application/json",
                active_nonce[..], u_acct1[..], "{\"status\":\"valid\"}",
            );
        } else if req.path[..] == "/new-order" {
            verify_jws_and_capture_acct(
                req, acct_pub, has_acct_pub, u_order[..], active_nonce[..], u_acct1[..], payload,
            );
            mock_handle_new_order(
                conn, payload[..], active_nonce, nonce_seq, forced_bad_n, order_hits, order_dom,
                u_authz1[..], u_fin1[..], u_order1[..], args.stats_ring,
            );
        } else if req.path[..] == "/authz/1" {
            verify_jws_and_capture_acct(
                req, acct_pub, has_acct_pub, u_authz1[..], active_nonce[..], u_acct1[..], payload,
            );
            active_nonce.clear();
            active_nonce.append("nonce-az-");
            nonce_seq.format_u64_dec(active_nonce);
            nonce_seq += 1;
            let tok = if cur_phase == 1 {
                "Phase1Token0123456789AB"
            } else if cur_phase == 2 {
                "Phase2Token0123456789AB"
            } else {
                "Phase3FailTok0123456789"
            };
            let body = str(
                "{\"status\":\"pending\",\"challenges\":[{\"type\":\"http-01\",\"url\":\"",
                u_chall1[..], "\",\"status\":\"pending\",\"token\":\"", tok, "\"}]}",
            );
            send_mock_http_resp(conn, "HTTP/1.1 200 OK\r\n", "application/json", active_nonce[..], "", body[..]);
        } else if req.path[..] == "/chall/1" {
            verify_jws_and_capture_acct(
                req, acct_pub, has_acct_pub, u_chall1[..], active_nonce[..], u_acct1[..], payload,
            );
            let notice, has_notice = qpoll<Http01PublishNotice>();
            assert(has_notice && notice.token.len >= 22);
            active_nonce.clear();
            active_nonce.append("nonce-ch-");
            nonce_seq.format_u64_dec(active_nonce);
            nonce_seq += 1;
            let body = str(
                "{\"type\":\"http-01\",\"url\":\"", u_chall1[..],
                "\",\"status\":\"pending\",\"token\":\"", notice.token[..], "\"}",
            );
            send_mock_http_resp(conn, "HTTP/1.1 200 OK\r\n", "application/json", active_nonce[..], "", body[..]);
        } else if req.path[..] == "/order/1" {
            verify_jws_and_capture_acct(
                req, acct_pub, has_acct_pub, u_order1[..], active_nonce[..], u_acct1[..], payload,
            );
            active_nonce.clear();
            active_nonce.append("nonce-pol-");
            nonce_seq.format_u64_dec(active_nonce);
            nonce_seq += 1;
            let is_fail = cur_phase == 3 || (cur_phase == 4 && order_dom[..] == "fail.example.test");
            let st_str = if is_fail { "invalid" } else { "ready" };
            let body = str(
                "{\"status\":\"", st_str, "\",\"authorizations\":[\"", u_authz1[..],
                "\"],\"finalize\":\"", u_fin1[..], "\"}",
            );
            send_mock_http_resp(conn, "HTTP/1.1 200 OK\r\n", "application/json", active_nonce[..], "", body[..]);
        } else if req.path[..] == "/finalize/1" {
            verify_jws_and_capture_acct(
                req, acct_pub, has_acct_pub, u_fin1[..], active_nonce[..], u_acct1[..], payload,
            );
            var csr_pub: u8[65] = [0; 65];
            extract_p256_pub_from_csr_payload(payload[..], csr_pub);
            let serial: u8 = if cur_phase == 1 { 0x11 } else if cur_phase == 2 { 0x22 } else { 0x33 };
            let not_after = if cur_phase == 1 { "270101000000Z" } else { "350101000000Z" };
            let cert_dom = if order_dom.len > 0 { order_dom[..] } else { "edge.example.test" };
            var leaf_der: u8[..2048] = [];
            build_p256_cert_der_from_pub(
                ca_priv, csr_pub, "Mock ACME CA", cert_dom,
                serial, not_after, false, cert_dom, leaf_der,
            );
            fullchain_pem.clear();
            append_pem_block("CERTIFICATE", leaf_der[..], fullchain_pem);
            append_pem_block("CERTIFICATE", ca_der[..], fullchain_pem);

            active_nonce.clear();
            active_nonce.append("nonce-fin-");
            nonce_seq.format_u64_dec(active_nonce);
            nonce_seq += 1;
            let body = str(
                "{\"status\":\"valid\",\"authorizations\":[\"", u_authz1[..],
                "\"],\"finalize\":\"", u_fin1[..],
                "\",\"certificate\":\"", u_cert1[..], "\"}",
            );
            send_mock_http_resp(conn, "HTTP/1.1 200 OK\r\n", "application/json", active_nonce[..], "", body[..]);
        } else if req.path[..] == "/cert/1" {
            verify_jws_and_capture_acct(
                req, acct_pub, has_acct_pub, u_cert1[..], active_nonce[..], u_acct1[..], payload,
            );
            active_nonce.clear();
            active_nonce.append("nonce-crt-");
            nonce_seq.format_u64_dec(active_nonce);
            nonce_seq += 1;
            send_mock_http_resp(
                conn, "HTTP/1.1 200 OK\r\n", "application/pem-certificate-chain",
                active_nonce[..], "", fullchain_pem[..],
            );
        } else {
            assert(false);
        }
        net::tcp_close(conn);
    }
}

// ---- Test 1: Storage Path Traversal, Wildcard, Key Validation & Atomicity ---

fn assert_reject_bad_p256_key_file(key_path: const u8[:], der_bytes: const u8[:]) {
    var pem: u8[>..] = [];
    append_pem_block("PRIVATE KEY", der_bytes, pem);
    assert(write_file_atomic(key_path, pem[..]));
    var bad_priv: u8[32] = [0xAA; 32];
    assert(!acme_mgr::load_or_create_p256_key(key_path, bad_priv));
    for b in bad_priv { assert(b == 0); }
    var kept: u8[>..] = [];
    assert(read_file(key_path, kept) && kept[..] == pem[..]);
}

fn test_storage_bad_domains(
    base_dir: const u8[:],
    fc_pem:   const u8[:],
    key_pem:  const u8[:],
) {
    var over_253: u8[..260] = [];
    for _ in 254 { over_253.push('a'); }
    let bad_domains: const u8[:][18] = [
        "",
        "../evil",
        "..\\evil",
        "sub/dir.test",
        "sub\\dir.test",
        "*",
        "a..b.test",
        "bad\x00.test",
        "bad\n.test",
        "account",
        "Account",
        "localhost",
        "_wildcard.example.test",
        "a:b.test",
        ":",
        "*.test",
        "foo*.example.test",
        over_253[..],
    ];
    var out_cert: u8[>..] = "sentinel-cert";
    var out_key:  u8[>..] = "sentinel-key";
    for bd in bad_domains {
        assert(!acme_mgr::save_domain_cert_atomic(base_dir, bd, fc_pem, key_pem));
        assert(!acme_mgr::load_cached_domain_cert(base_dir, bd, out_cert, out_key));
        assert(out_cert.len == 0 && out_key.len == 0);
    }
}

fn test_storage_wildcard_and_collision(
    base_dir:    const u8[:],
    ca_priv:     const u8[32]&,
    ca_der:      const u8[:],
    fc_pem:      const u8[:],
    key_pem:     const u8[:],
    bad_key_pem: const u8[:],
) {
    var out_cert: u8[>..] = [];
    var out_key:  u8[>..] = [];
    assert(acme_mgr::save_domain_cert_atomic(base_dir, "*.example.test", fc_pem, key_pem));
    assert(file_exists("build/tmp_acme_storage_test/_wildcard.example.test.fullchain.pem"));
    assert(file_exists("build/tmp_acme_storage_test/_wildcard.example.test.key.pem"));
    assert(acme_mgr::load_cached_domain_cert(base_dir, "*.Example.Test", out_cert, out_key));
    assert(out_cert[..] == fc_pem && out_key[..] == key_pem);

    assert(!acme_mgr::save_domain_cert_atomic(base_dir, "*.example.test", fc_pem, bad_key_pem));
    assert(!acme_mgr::save_domain_cert_atomic(base_dir, "*.example.test", "NOT-A-CERT", key_pem));
    assert(acme_mgr::load_cached_domain_cert(base_dir, "*.example.test", out_cert, out_key));
    assert(out_cert[..] == fc_pem && out_key[..] == key_pem);

    let block_cert_dir = "build/tmp_acme_storage_test/dirblock.example.test.fullchain.pem";
    let block_key_file = "build/tmp_acme_storage_test/dirblock.example.test.key.pem";
    assert(make_dir(block_cert_dir));
    assert(write_file_atomic(block_key_file, key_pem));
    var block_leaf: u8[..2048] = [];
    let other_priv: u8[32] = [0x44; 32];
    let other_pub = core::ecdsa_p256_public_key(other_priv);
    build_p256_cert_der_from_pub(
        ca_priv, other_pub, "Test CA", "dirblock.example.test",
        0x04, "350101000000Z", false, "dirblock.example.test", block_leaf,
    );
    var block_fc: u8[>..] = [];
    append_pem_block("CERTIFICATE", block_leaf[..], block_fc);
    append_pem_block("CERTIFICATE", ca_der, block_fc);
    assert(!acme_mgr::save_domain_cert_atomic(base_dir, "dirblock.example.test", block_fc[..], bad_key_pem));
    var kept_block_key: u8[>..] = [];
    assert(read_file(block_key_file, kept_block_key) && kept_block_key[..] == key_pem);
    assert(!file_exists("build/tmp_acme_storage_test/dirblock.example.test.key.pem.new"));
    assert(!file_exists("build/tmp_acme_storage_test/dirblock.example.test.key.pem.bak"));
    assert(!file_exists("build/tmp_acme_storage_test/dirblock.example.test.fullchain.pem.new"));
    assert(!acme_mgr::load_cached_domain_cert(base_dir, "dirblock.example.test", out_cert, out_key));
    assert(out_cert.len == 0 && out_key.len == 0);
}

fn test_storage_p256_key_validation() {
    let acct_path = "build/tmp_acme_storage_test/nested/account.key.pem";
    var priv_a: u8[32] = [0; 32];
    var priv_b: u8[32] = [0; 32];
    assert(acme_mgr::load_or_create_p256_key(acct_path, priv_a));
    assert(file_exists(acct_path));
    assert(acme_mgr::load_or_create_p256_key(acct_path, priv_b));
    assert(priv_a[..] == priv_b[..]);

    let zero_pkcs8_der: const u8[67] = [
        0x30, 0x41, 0x02, 0x01, 0x00,
        0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
        0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07,
        0x04, 0x27, 0x30, 0x25, 0x02, 0x01, 0x01, 0x04, 0x20,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    assert_reject_bad_p256_key_file("build/tmp_acme_storage_test/zero.key.pem", zero_pkcs8_der[..]);

    let order_pkcs8_der: const u8[67] = [
        0x30, 0x41, 0x02, 0x01, 0x00,
        0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
        0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07,
        0x04, 0x27, 0x30, 0x25, 0x02, 0x01, 0x01, 0x04, 0x20,
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84,
        0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
    ];
    assert_reject_bad_p256_key_file("build/tmp_acme_storage_test/order.key.pem", order_pkcs8_der[..]);

    let ed_pkcs8_der: const u8[48] = [
        0x30, 0x2E, 0x02, 0x01, 0x00,
        0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70,
        0x04, 0x22, 0x04, 0x20,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
        0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0, 0x01,
    ];
    assert_reject_bad_p256_key_file("build/tmp_acme_storage_test/ed25519.key.pem", ed_pkcs8_der[..]);
}

fn test_storage_safety_and_keys() {
    let base_dir = "build/tmp_acme_storage_test";
    clear_test_dir_recursive(base_dir);
    defer clear_test_dir_recursive(base_dir);

    let ca_priv:    u8[32] = [0x21; 32];
    let leaf_priv:  u8[32] = [0x35; 32];
    let other_priv: u8[32] = [0x44; 32];
    let ca_pub = core::ecdsa_p256_public_key(ca_priv);
    let leaf_pub = core::ecdsa_p256_public_key(leaf_priv);
    var leaf_der: u8[..2048] = [];
    var ca_der:   u8[..2048] = [];
    build_p256_cert_der_from_pub(
        ca_priv, leaf_pub, "Test CA", "*.example.test", 0x03, "350101000000Z", false, "*.example.test", leaf_der,
    );
    build_p256_cert_der_from_pub(
        ca_priv, ca_pub, "Test CA", "Test CA", 0x01, "380101000000Z", true, "", ca_der,
    );
    var fc_pem: u8[>..] = [];
    append_pem_block("CERTIFICATE", leaf_der[..], fc_pem);
    append_pem_block("CERTIFICATE", ca_der[..], fc_pem);
    var key_pem:     u8[>..] = [];
    var bad_key_pem: u8[>..] = [];
    build_p256_pkcs8_pem_fixture(leaf_priv, key_pem);
    build_p256_pkcs8_pem_fixture(other_priv, bad_key_pem);

    test_storage_bad_domains(base_dir, fc_pem[..], key_pem[..]);
    test_storage_wildcard_and_collision(
        base_dir, ca_priv, ca_der[..], fc_pem[..], key_pem[..], bad_key_pem[..],
    );
    test_storage_p256_key_validation();
}

// ---- Test 2: Full Live Reconcile Lifecycle & 6-Hour Renewal Worker ---------

fn test_acme_outage_and_multi_domain(
    acme_cfg:   const config::AcmeConfig&,
    dir_url:    const u8[:],
    sess:       client::Session&,
    bridge:     MockAcmeBridge&,
    phase_ring: const core::SpscRing&,
    stats_ring: const core::SpscRing&,
    cert2_disk: const u8[:],
    key2_disk:  const u8[:],
    now_t1:     i64,
    now_t4:     i64,
) {
    // 4. Fourth reconcile within renewal window of cert #2 (2034-12-15 vs 2035-01-01), server fails order.
    var order_cnt: u64 = 0;
    assert(core::spsc_push(phase_ring, 3));
    assert(acme_mgr::reconcile_acme_domains(acme_cfg, sess, now_t4, bridge) < 0);
    assert(core::spsc_pop(stats_ring, order_cnt) && order_cnt == 3);
    assert(bridge.publish_count == 3 && bridge.clear_count == 3 && bridge.active_challenges == 0);
    assert(g_coord.acme_challenges.len == 0);
    var cert2_after: u8[>..] = [];
    var key2_after:  u8[>..] = [];
    assert(acme_mgr::load_cached_domain_cert(acme_cfg.storage_dir[..], "edge.example.test", cert2_after, key2_after));
    assert(cert2_after[..] == cert2_disk && key2_after[..] == key2_disk);

    // 4b. Cold startup inside renew_before_days during ACME outage installs valid cached cert.
    state::zeroize_coordinator_state(g_coord);
    var cold_bridge = MockAcmeBridge { .. };
    defer cleanup_mock_bridge(cold_bridge);
    assert(acme_mgr::reconcile_acme_domains(acme_cfg, sess, now_t4, cold_bridge) < 0);
    assert(core::spsc_pop(stats_ring, order_cnt) && order_cnt == 4);
    assert(cold_bridge.active_challenges == 0 && g_coord.acme_challenges.len == 0);
    assert(cold_bridge.install_count == 1 && cold_bridge.installed_cert[..] == cert2_disk);

    // 4c. Cold startup with EXPIRED cached cert when ACME fails MUST NOT install the expired cert.
    state::zeroize_coordinator_state(g_coord);
    var exp_bridge = MockAcmeBridge { .. };
    defer cleanup_mock_bridge(exp_bridge);
    let now_exp = core::date(2036, 1, 1, 0, 0, 0).unix();
    assert(acme_mgr::reconcile_acme_domains(acme_cfg, sess, now_exp, exp_bridge) < 0);
    assert(core::spsc_pop(stats_ring, order_cnt) && order_cnt == 5);
    assert(exp_bridge.active_challenges == 0 && exp_bridge.install_count == 0);
    let _, ok_exp = server::resolve_sni_registry(g_coord.sni, "edge.example.test");
    assert(!ok_exp);

    // 4d. Multi-domain partial failure: failing domain 0 must not block valid domain 1.
    assert(core::spsc_push(phase_ring, 4));
    let multi_dir = "build/tmp_acme_mgr_multi";
    clear_test_dir_recursive(multi_dir);
    defer clear_test_dir_recursive(multi_dir);
    var multi_cfg = config::AcmeConfig {
        enabled:       true, renew_before_days: 30, accept_tos: true,
        contact_email: "ops@example.test", ..
    };
    assert(multi_cfg.directory_url.try_set(dir_url) && multi_cfg.storage_dir.try_set(multi_dir));
    let dom_fail: u8[..255] = "fail.example.test";
    let dom_ok:   u8[..255] = "ok.example.test";
    assert(multi_cfg.domains.try_push(dom_fail) && multi_cfg.domains.try_push(dom_ok));
    var multi_bridge = MockAcmeBridge { .. };
    defer cleanup_mock_bridge(multi_bridge);
    assert(acme_mgr::reconcile_acme_domains(multi_cfg, sess, now_t1, multi_bridge) < 0);
    assert(core::spsc_pop(stats_ring, order_cnt) && order_cnt == 6);
    assert(core::spsc_pop(stats_ring, order_cnt) && order_cnt == 7);
    assert(multi_bridge.active_challenges == 0 && g_coord.acme_challenges.len == 0);
    assert(!file_exists("build/tmp_acme_mgr_multi/fail.example.test.fullchain.pem"));
    assert(file_exists("build/tmp_acme_mgr_multi/ok.example.test.fullchain.pem"));
    let sni_ok, ok_multi = server::resolve_sni_registry(g_coord.sni, "ok.example.test");
    assert(ok_multi && sni_ok.cert_pem == multi_bridge.installed_cert[..]);
}

fn test_acme_cache_and_oversize_email(
    acme_cfg:   const config::AcmeConfig&,
    dir_url:    const u8[:],
    store_dir:  const u8[:],
    sess:       client::Session&,
    bridge:     MockAcmeBridge&,
    phase_ring: const core::SpscRing&,
    stats_ring: const core::SpscRing&,
    key2_disk:  const u8[:],
    now_t2:     i64,
    now_t4:     i64,
) {
    var order_cnt: u64 = 0;
    net::reset_shutdown_signals();
    net::request_shutdown();
    assert(acme_mgr::run_acme_renewal_loop(acme_cfg, sess, bridge, net::shutdown_requested));
    net::reset_shutdown_signals();
    assert(!core::spsc_pop(stats_ring, order_cnt));

    var cache_bridge = MockAcmeBridge { .. };
    defer cleanup_mock_bridge(cache_bridge);
    var icache = acme_mgr::AcmeInstallCache { .. };
    assert(acme_mgr::reconcile_acme_domains_cached(acme_cfg, sess, now_t2, icache, cache_bridge) == 0);
    assert(cache_bridge.install_count == 1);
    assert(acme_mgr::reconcile_acme_domains_cached(acme_cfg, sess, now_t2, icache, cache_bridge) == 0);
    assert(cache_bridge.install_count == 1);

    assert(core::spsc_push(phase_ring, 2));
    assert(acme_mgr::reconcile_acme_domains_cached(acme_cfg, sess, now_t4, icache, cache_bridge) == 1);
    assert(core::spsc_pop(stats_ring, order_cnt) && order_cnt == 8);
    assert(cache_bridge.install_count == 2 && cache_bridge.installed_key[..] != key2_disk);
    assert(acme_mgr::reconcile_acme_domains_cached(acme_cfg, sess, now_t2, icache, cache_bridge) == 0);
    assert(cache_bridge.install_count == 2);

    var long_email_cfg = config::AcmeConfig {
        enabled: true, renew_before_days: 30, accept_tos: true, ..
    };
    let dom: u8[..255] = "edge.example.test";
    assert(long_email_cfg.directory_url.try_set(dir_url) && long_email_cfg.storage_dir.try_set(store_dir));
    assert(long_email_cfg.domains.try_push(dom));
    for _ in 120 { assert(long_email_cfg.contact_email.try_push('a')); }
    assert(long_email_cfg.contact_email.try_append("@example.test"));
    assert(long_email_cfg.contact_email.len == 133);
    assert(acme_mgr::reconcile_acme_domains(long_email_cfg, sess, now_t2, cache_bridge) < 0);
    assert(!core::spsc_pop(stats_ring, order_cnt));
}

fn test_live_reconcile_and_worker() {
    let store_dir = "build/tmp_acme_mgr_live";
    clear_test_dir_recursive(store_dir);
    defer clear_test_dir_recursive(store_dir);

    let lfd = net::tcp_listen("127.0.0.1", 0, 16);
    assert(lfd > 0);
    let port = net::tcp_getsockname_port(lfd);
    assert(port > 0);

    var phase_ring, ok_pr = core::spsc_init(16);
    var stop_ring, ok_sr = core::spsc_init(16);
    var stats_ring, ok_str = core::spsc_init(16);
    assert(ok_pr && ok_sr && ok_str);
    defer {
        core::spsc_close(phase_ring);
        core::spsc_close(stop_ring);
        core::spsc_close(stats_ring);
        net::tcp_close(lfd);
    };

    let tid = thread_spawn(mock_acme_server_worker, MockAcmeArgs {
        listen_fd:  lfd,
        port:       port,
        phase_ring: phase_ring,
        stop_ring:  stop_ring,
        stats_ring: stats_ring,
    });

    var dir_url: u8[..256] = [];
    make_base_url(port, "/directory", dir_url);
    var acme_cfg = config::AcmeConfig {
        enabled:           true, directory_url: dir_url, contact_email: "ops@example.test",
        renew_before_days: 30, accept_tos: true, ..
    };
    assert(acme_cfg.storage_dir.try_set(store_dir));
    let dom: u8[..255] = "edge.example.test";
    assert(acme_cfg.domains.try_push(dom));

    var sess = client::new_session(client::Config { timeout_ms: 5000, .. });
    defer sess.close();
    sess.ssrf_guard.enabled = false;

    var bridge = MockAcmeBridge { .. };
    defer cleanup_mock_bridge(bridge);

    // 1. Initial reconcile
    let now_t1 = core::date(2026, 1, 1, 0, 0, 0).unix();
    assert(acme_mgr::reconcile_acme_domains(acme_cfg, sess, now_t1, bridge) == 1);
    assert(file_exists("build/tmp_acme_mgr_live/account.key.pem"));
    assert(file_exists("build/tmp_acme_mgr_live/edge.example.test.fullchain.pem"));
    assert(file_exists("build/tmp_acme_mgr_live/edge.example.test.key.pem"));
    assert(bridge.publish_count == 1 && bridge.clear_count == 1 && bridge.active_challenges == 0);
    assert(bridge.install_count == 1 && bridge.installed_domain[..] == "edge.example.test");
    var order_cnt: u64 = 0;
    assert(core::spsc_pop(stats_ring, order_cnt) && order_cnt == 1);
    var cert1_disk: u8[>..] = [];
    var key1_disk:  u8[>..] = [];
    assert(acme_mgr::load_cached_domain_cert(store_dir, "edge.example.test", cert1_disk, key1_disk));

    // 2. Far from expiry -> 0 orders
    let now_t2 = core::date(2026, 6, 1, 0, 0, 0).unix();
    assert(acme_mgr::reconcile_acme_domains(acme_cfg, sess, now_t2, bridge) == 0);
    assert(!core::spsc_pop(stats_ring, order_cnt));

    // 3. Within renew_before_days -> renews & hot-swaps cert #2
    assert(core::spsc_push(phase_ring, 2));
    let now_t3 = core::date(2026, 12, 15, 0, 0, 0).unix();
    assert(acme_mgr::reconcile_acme_domains(acme_cfg, sess, now_t3, bridge) == 1);
    assert(core::spsc_pop(stats_ring, order_cnt) && order_cnt == 2);
    var cert2_disk: u8[>..] = [];
    var key2_disk:  u8[>..] = [];
    assert(acme_mgr::load_cached_domain_cert(store_dir, "edge.example.test", cert2_disk, key2_disk));
    assert(cert2_disk[..] != cert1_disk[..] && key2_disk[..] != key1_disk[..]);

    let now_t4 = core::date(2034, 12, 15, 0, 0, 0).unix();
    test_acme_outage_and_multi_domain(
        acme_cfg, dir_url[..], sess, bridge, phase_ring, stats_ring,
        cert2_disk[..], key2_disk[..], now_t1, now_t4,
    );
    test_acme_cache_and_oversize_email(
        acme_cfg, dir_url[..], store_dir, sess, bridge, phase_ring, stats_ring,
        key2_disk[..], now_t2, now_t4,
    );

    assert(core::spsc_push(stop_ring, 1));
    assert(thread_wait(tid));
}

fn main() {
    test_storage_safety_and_keys();
    test_live_reconcile_and_worker();
    print("EDGE_ACME_MGR_OK\n");
}
