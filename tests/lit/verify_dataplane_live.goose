// SPDX-License-Identifier: Apache-2.0
// RUN: goose build --offline -O0 --cc gcc %s -o %t.exe
// RUN: %t.exe | %FileCheck %s
// CHECK: DATAPLANE_MULTIPLEX_OK
// CHECK: DATAPLANE_SNI_OK
// CHECK: DATAPLANE_RETRY_OK
// CHECK: DATAPLANE_UPSTREAM_TLS_OK
// CHECK: DATAPLANE_STREAM_BOUNDARY_OK

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import cli from "Lemon4ksan/goose-cli@v0.1.0";
import goose_path from "Lemon4ksan/goose-path@v0.1.0";
import wing from "github.com/Lemon4ksan/goose-wing@v0.8.0";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import edge from "../..";

namespace core = wing_core;
namespace net = wing_net;
namespace proxy = wing_proxy;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

const SSE_COUNT:     i32 = 4;
const WS_COUNT:      i32 = 4;
const POST_BODY_LEN: i64 = 65536;

// ---- ASN.1 / DER / X.509 / PEM Test Certificate Helpers --------------------

const TEST_RSA_N: const u8[256] = [
    0xBA, 0x01, 0x1F, 0x1D, 0x6E, 0xF1, 0xA8, 0x09, 0x6F, 0x85, 0x31, 0x54, 0x48, 0x19, 0xE6, 0x51,
    0x75, 0x7C, 0x31, 0x5C, 0xF9, 0x97, 0x75, 0x21, 0x10, 0x25, 0x87, 0xC6, 0x6C, 0x41, 0xFA, 0x7C,
    0x42, 0xC0, 0xBA, 0x03, 0x39, 0xB9, 0xD7, 0x3F, 0xA4, 0xC2, 0x98, 0x07, 0x39, 0xF0, 0x96, 0x27,
    0xB2, 0x40, 0x28, 0x52, 0x7F, 0x50, 0x06, 0x88, 0x01, 0x98, 0x92, 0xC7, 0x3A, 0xC9, 0xC1, 0x5B,
    0xBA, 0x11, 0xBE, 0x38, 0x68, 0x39, 0x43, 0xBA, 0x2D, 0x1A, 0x7D, 0x3F, 0x64, 0x4F, 0xD6, 0x46,
    0x80, 0xF8, 0xBD, 0xBD, 0xE8, 0x9F, 0x7C, 0xDD, 0x9B, 0xA2, 0x23, 0x68, 0x32, 0x52, 0xAA, 0x32,
    0x68, 0x8E, 0xE5, 0x0A, 0xFA, 0x69, 0xE1, 0xE4, 0x82, 0xB1, 0x95, 0xDE, 0x7E, 0x93, 0x65, 0xAC,
    0xA2, 0x10, 0x91, 0x95, 0x1A, 0xD1, 0x71, 0xA5, 0xB7, 0x52, 0x0F, 0x26, 0xE2, 0xCA, 0x55, 0x63,
    0x85, 0x57, 0x96, 0x45, 0x5B, 0x0E, 0xB8, 0x8D, 0xEF, 0x9B, 0xD4, 0x81, 0x2D, 0x9A, 0x26, 0x0D,
    0x0A, 0xAE, 0x4D, 0xEC, 0x27, 0x15, 0x5A, 0xA3, 0x35, 0x0E, 0x80, 0xCC, 0x5D, 0xF8, 0x35, 0x01,
    0x61, 0xA9, 0xAA, 0xBC, 0x03, 0xA7, 0xDE, 0x5E, 0x11, 0xE9, 0x79, 0xF1, 0xFE, 0x92, 0x60, 0x47,
    0xF4, 0xA8, 0x33, 0x13, 0x25, 0x77, 0x65, 0x84, 0x69, 0xAE, 0x8A, 0xF0, 0xDF, 0x4F, 0x44, 0xF7,
    0x88, 0xAA, 0x0B, 0x7E, 0x12, 0xF8, 0xD5, 0x74, 0x4B, 0x31, 0xDC, 0x77, 0xAC, 0xA1, 0xEF, 0x56,
    0xA1, 0xEF, 0xF9, 0x2A, 0x44, 0xEA, 0xB8, 0x49, 0x18, 0xD4, 0x9B, 0x98, 0x32, 0xAB, 0x25, 0x26,
    0x08, 0x23, 0xAF, 0x91, 0xFA, 0x36, 0xEE, 0x77, 0x02, 0x1E, 0xF6, 0x14, 0x92, 0x92, 0x16, 0xC8,
    0x93, 0xCB, 0x8C, 0x2C, 0xEE, 0x88, 0x86, 0x3B, 0xB6, 0x3E, 0x4E, 0x50, 0xC5, 0x4A, 0x5A, 0x0F,
];
const TEST_RSA_E: const u8[3] = [0x01, 0x00, 0x01];
const TEST_RSA_D: const u8[256] = [
    0x1C, 0x0E, 0xDB, 0x40, 0xB7, 0x61, 0xA0, 0xB5, 0x7B, 0xAB, 0x1D, 0xDB, 0xD6, 0xDC, 0x81, 0x4F,
    0xBC, 0x67, 0x35, 0x93, 0x0E, 0xDB, 0x78, 0x01, 0xBA, 0xCB, 0xCE, 0x85, 0x72, 0x03, 0x29, 0xE3,
    0xE0, 0xB5, 0xED, 0xD9, 0x5A, 0xB5, 0xDB, 0xF0, 0x6F, 0xCC, 0x22, 0xDE, 0xC4, 0x30, 0xB4, 0x95,
    0xDC, 0x5F, 0xAD, 0x35, 0x74, 0x9A, 0xFF, 0xC1, 0x38, 0x6C, 0x69, 0x87, 0xC0, 0x28, 0x7B, 0x10,
    0x79, 0x2B, 0x00, 0x04, 0xC6, 0x44, 0x0D, 0x21, 0x62, 0x78, 0x62, 0x78, 0x53, 0x8B, 0x6F, 0x89,
    0x47, 0x1F, 0x3E, 0x90, 0x0D, 0x2D, 0x31, 0xCA, 0xC4, 0x15, 0x5B, 0x3D, 0xF6, 0x89, 0x5D, 0xBF,
    0x28, 0xE2, 0x95, 0x4E, 0x68, 0xA3, 0xDC, 0x3D, 0x7A, 0x31, 0x8B, 0xA7, 0xFA, 0x74, 0x05, 0x9C,
    0x5A, 0xFE, 0x20, 0xD7, 0xDB, 0x29, 0xC8, 0xF8, 0xF4, 0x84, 0x5E, 0x60, 0xC1, 0x49, 0x40, 0x43,
    0xF6, 0xF9, 0x20, 0x2B, 0x12, 0xA5, 0x8E, 0x94, 0x12, 0xBF, 0xB6, 0x76, 0x49, 0x74, 0xAA, 0xDE,
    0xE7, 0x8D, 0x17, 0x1B, 0x3A, 0xCC, 0xE4, 0xDD, 0x1B, 0xF1, 0xD5, 0x98, 0x86, 0x9F, 0xE3, 0xE2,
    0xC7, 0x4B, 0xBB, 0x53, 0xA6, 0x3C, 0xC5, 0xB9, 0x68, 0x40, 0x5F, 0x23, 0x6B, 0xA6, 0x2B, 0x54,
    0xEA, 0x89, 0x9A, 0x61, 0xB1, 0x02, 0x12, 0x48, 0xEB, 0x28, 0x71, 0xF2, 0x31, 0x51, 0x94, 0x4C,
    0x85, 0x1E, 0x5D, 0xEE, 0x19, 0x1A, 0xA1, 0xDC, 0x23, 0xCB, 0xAE, 0x0B, 0x16, 0x0B, 0x7E, 0xB7,
    0x7E, 0xD8, 0xB9, 0x56, 0x15, 0x78, 0xA9, 0xDC, 0xC1, 0x59, 0x78, 0xE3, 0xAB, 0x73, 0x2E, 0x82,
    0x64, 0xCB, 0x21, 0x36, 0xB4, 0x81, 0xC9, 0xDF, 0x94, 0x1D, 0x98, 0x2B, 0xB9, 0xC1, 0xAC, 0x5D,
    0x82, 0x5E, 0x10, 0xB0, 0xE3, 0xC8, 0xA5, 0x08, 0x2F, 0x10, 0x3E, 0x8E, 0x6D, 0xF9, 0x6C, 0x61,
];
const TEST_RSA_P: const u8[128] = [
    0xE9, 0x14, 0xEE, 0x51, 0x12, 0xAF, 0xDF, 0x73, 0x7A, 0x88, 0x61, 0x45, 0x87, 0x09, 0x45, 0xE2,
    0x6F, 0xF4, 0x68, 0x9F, 0x49, 0xB4, 0xA6, 0xB6, 0x5D, 0xB9, 0x65, 0xFC, 0x19, 0x31, 0x0F, 0xBF,
    0xD8, 0xC4, 0xFF, 0xCC, 0xE1, 0xCB, 0x5F, 0x36, 0xBF, 0x58, 0x71, 0x74, 0xCD, 0x13, 0xD5, 0x59,
    0xE2, 0x3E, 0x57, 0x9E, 0xB1, 0xCA, 0x90, 0x37, 0x31, 0x9A, 0x7E, 0x17, 0x4F, 0xD3, 0xC8, 0x03,
    0xED, 0x41, 0x83, 0x5C, 0x08, 0xDE, 0x9A, 0xC1, 0xFF, 0xAC, 0x75, 0xC5, 0xE4, 0x5C, 0xAB, 0xBA,
    0xA5, 0x71, 0x3B, 0x2E, 0xC5, 0x49, 0xFC, 0xD3, 0xEE, 0x38, 0xB0, 0x8A, 0x75, 0x2A, 0xC7, 0x86,
    0x32, 0xBA, 0xC1, 0x37, 0x26, 0xED, 0x88, 0x2D, 0xED, 0x24, 0x9D, 0x5B, 0xC4, 0xD7, 0x3C, 0x5F,
    0x6A, 0x3D, 0xAD, 0x29, 0x09, 0x05, 0xAB, 0xF6, 0x00, 0x07, 0x57, 0x9E, 0xD1, 0x25, 0x91, 0x79,
];
const TEST_RSA_Q: const u8[128] = [
    0xCC, 0x4B, 0x2C, 0x03, 0xBF, 0x36, 0x93, 0x3F, 0x66, 0xBC, 0x4E, 0xAB, 0x42, 0xD8, 0x3C, 0x00,
    0x7C, 0xE5, 0x1F, 0xA8, 0xE6, 0x13, 0x48, 0xED, 0x14, 0x43, 0xEC, 0x16, 0xDA, 0x71, 0x01, 0x3E,
    0x8D, 0x55, 0x80, 0xBD, 0xAF, 0x07, 0xF3, 0x28, 0xD3, 0x38, 0x3A, 0x78, 0xDF, 0xD4, 0xDA, 0x16,
    0xE2, 0xDB, 0x41, 0x23, 0x42, 0xA2, 0xC0, 0x9C, 0x93, 0x8E, 0x81, 0x84, 0x62, 0x60, 0xFB, 0x36,
    0xCB, 0x57, 0xE1, 0x40, 0x91, 0xAB, 0xBC, 0x41, 0x8E, 0x63, 0x1E, 0xBC, 0xDC, 0xF8, 0xBF, 0xFB,
    0xF7, 0x1A, 0x6B, 0x5B, 0x15, 0x2D, 0xE0, 0xDD, 0x8B, 0x66, 0x41, 0xD3, 0x28, 0x10, 0x65, 0x5A,
    0x24, 0x4C, 0x8C, 0xBB, 0xF0, 0x89, 0x17, 0x87, 0x55, 0x94, 0xFC, 0x3D, 0xE8, 0x28, 0x98, 0x09,
    0x62, 0x04, 0x49, 0xD5, 0x88, 0x25, 0x24, 0x84, 0xAF, 0xBA, 0xD4, 0xF6, 0x4D, 0xA4, 0x2D, 0xC7,
];
const TEST_RSA_DP: const u8[128] = [
    0x2C, 0x7B, 0x25, 0x1B, 0xED, 0xC0, 0x08, 0x99, 0xC6, 0x29, 0x9E, 0xBE, 0xA1, 0x0D, 0xA0, 0xFB,
    0x9C, 0xB7, 0xFC, 0xFB, 0x61, 0x1A, 0x8B, 0xB2, 0x43, 0xE2, 0xAC, 0xD6, 0xD6, 0x8B, 0xE9, 0x60,
    0x88, 0x62, 0xD8, 0x1A, 0x66, 0x80, 0xE4, 0x53, 0xD3, 0x62, 0x72, 0x8C, 0x82, 0xD2, 0xA5, 0x25,
    0xB9, 0x2A, 0x82, 0x98, 0x33, 0x7F, 0xDF, 0xD3, 0xD8, 0xB0, 0x8E, 0x1D, 0xAE, 0xCB, 0x50, 0xE1,
    0x86, 0xF6, 0xB8, 0xB5, 0xE8, 0xAF, 0x6A, 0xC3, 0x59, 0x22, 0xB5, 0x7B, 0x25, 0xA0, 0x95, 0xD9,
    0x51, 0xD7, 0x71, 0x1E, 0xF4, 0xE1, 0xB0, 0xD1, 0x55, 0x26, 0x16, 0x72, 0xE5, 0xF7, 0x5B, 0x0A,
    0x7E, 0x45, 0xEB, 0xB7, 0xB5, 0xC3, 0x20, 0xF8, 0xFA, 0xC7, 0xC1, 0x0C, 0x11, 0x5D, 0xAE, 0x14,
    0xDB, 0x76, 0x97, 0xC4, 0x3C, 0x07, 0x8C, 0x10, 0xAF, 0x62, 0xB7, 0x53, 0x04, 0xC0, 0xF1, 0xA9,
];
const TEST_RSA_DQ: const u8[128] = [
    0x2C, 0xF7, 0x4A, 0xCB, 0xD4, 0x55, 0x95, 0xD9, 0x79, 0xAA, 0x6F, 0x02, 0x61, 0x27, 0x29, 0x25,
    0xCE, 0x57, 0xBC, 0x3D, 0x37, 0xCE, 0xFC, 0xD9, 0x3A, 0x01, 0xAD, 0x40, 0x66, 0x7A, 0x43, 0x14,
    0xDA, 0x94, 0xFC, 0x4E, 0x43, 0xED, 0x53, 0x07, 0x24, 0x5E, 0x96, 0xF8, 0x2E, 0x04, 0x32, 0xB0,
    0xA0, 0xE4, 0x33, 0x95, 0x28, 0x40, 0x9C, 0x76, 0x9A, 0x3F, 0xDE, 0xA0, 0x1D, 0xEB, 0x4C, 0xC0,
    0x05, 0xC7, 0xE5, 0x0B, 0x8A, 0x44, 0xAB, 0x9E, 0x1E, 0x52, 0x10, 0xDC, 0xEF, 0x22, 0x4D, 0x57,
    0x8F, 0x4F, 0x20, 0x5C, 0x1E, 0xF0, 0x47, 0x33, 0x5C, 0x50, 0x78, 0xA2, 0x9A, 0x89, 0xE9, 0x55,
    0x0A, 0xF2, 0x52, 0x73, 0xB7, 0x80, 0xE5, 0x4D, 0xE3, 0x77, 0x74, 0x81, 0xC7, 0xCC, 0xCF, 0x92,
    0x19, 0x21, 0xEA, 0x82, 0x76, 0x81, 0xFE, 0x64, 0xBA, 0x2D, 0x3C, 0x5C, 0xAE, 0x40, 0x39, 0xD7,
];
const TEST_RSA_QINV: const u8[128] = [
    0xCA, 0x15, 0xB7, 0x69, 0xA6, 0x2E, 0xB0, 0xB0, 0xBC, 0x02, 0x18, 0x13, 0x99, 0x2F, 0x3C, 0x4B,
    0x79, 0xC8, 0xCC, 0x47, 0xCF, 0x9D, 0x7F, 0xFD, 0x32, 0x0E, 0xB0, 0x09, 0x8A, 0xD3, 0x72, 0x42,
    0x64, 0xC3, 0xDF, 0xC3, 0x7A, 0xA1, 0xBA, 0xD4, 0xF1, 0xA9, 0xD3, 0xED, 0x51, 0x99, 0x03, 0xC9,
    0x85, 0xBE, 0x7C, 0x7D, 0x84, 0x57, 0xFB, 0x86, 0x04, 0x37, 0xBE, 0x94, 0xE5, 0x38, 0xF4, 0x98,
    0xCF, 0x72, 0x9C, 0x36, 0x14, 0xD7, 0xDB, 0x69, 0xCE, 0x6E, 0x53, 0x55, 0xD7, 0x85, 0x9D, 0xF9,
    0x9E, 0x10, 0x03, 0x80, 0x2A, 0xA4, 0x98, 0xE9, 0x9F, 0x88, 0xD1, 0xB7, 0x00, 0x4B, 0x59, 0x36,
    0x2D, 0x32, 0x1B, 0x9E, 0x9C, 0x1C, 0xF7, 0x89, 0x44, 0xF5, 0x1F, 0xEE, 0x25, 0x47, 0x09, 0xF1,
    0xFA, 0x7C, 0xC2, 0x51, 0x2F, 0xAE, 0xE1, 0x50, 0xCA, 0x8A, 0x71, 0x00, 0x53, 0xE1, 0x84, 0xE0,
];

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

fn der_append_pos_int<B>(out: B&, be: const u8[:]) {
    let needs_pad = be.len > 0 && (be[0] & 0x80) != 0;
    let total = if needs_pad { be.len + 1 } else { be.len };
    assert(out.try_push(rfc::ASN1_TAG_INTEGER));
    der_push_len(out, total);
    if needs_pad {
        assert(out.try_push(0x00));
    }
    assert(out.try_append(be));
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
    var body: u8[..4096] = [];
    der_append_tlv(body, rfc::ASN1_TAG_OID, oid);
    if critical {
        let crit_val: u8[1] = [0xFF];
        der_append_tlv(body, rfc::ASN1_TAG_BOOLEAN, crit_val[..]);
    }
    der_append_tlv(body, rfc::ASN1_TAG_OCTET_STRING, val);
    der_append_tlv(out, rfc::ASN1_TAG_SEQUENCE, body[..]);
}

fn append_p256_spki<B>(subj_priv: const u8[32]&, tbs_body: B&) {
    let subj_pub = core::ecdsa_p256_public_key(subj_priv);
    var spki_alg: u8[..32] = [];
    der_append_tlv(spki_alg, rfc::ASN1_TAG_OID, rfc::OID_EC_PUBLIC_KEY[..]);
    der_append_tlv(spki_alg, rfc::ASN1_TAG_OID, rfc::OID_SECP256R1[..]);
    var spki_body: u8[..120] = [];
    der_append_tlv(spki_body, rfc::ASN1_TAG_SEQUENCE, spki_alg[..]);
    var pk_bits: u8[66] = [0; 66];
    for i in 65 { pk_bits[i + 1] = subj_pub[i]; }
    der_append_tlv(spki_body, rfc::ASN1_TAG_BIT_STRING, pk_bits[..]);
    der_append_tlv(tbs_body, rfc::ASN1_TAG_SEQUENCE, spki_body[..]);
}

fn append_cert_extensions<B>(is_ca: bool, dns_san: const u8[:], tbs_body: B&) {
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
}

fn build_p256_cert_der<B>(
    issuer_priv: const u8[32]&,
    subj_priv:   const u8[32]&,
    issuer_cn:   const u8[:],
    subject_cn:  const u8[:],
    is_ca:       bool,
    dns_san:     const u8[:],
    out_der:     B&,
) {
    var tbs_body: u8[..4096] = [];
    let ver_v3: u8[3] = [0x02, 0x01, 0x02];
    der_append_tlv(tbs_body, 0xA0, ver_v3[..]);
    let ser: u8[2] = [0x01, 0x11];
    der_append_tlv(tbs_body, rfc::ASN1_TAG_INTEGER, ser[..]);

    var ecdsa_alg: u8[..16] = [];
    der_append_tlv(ecdsa_alg, rfc::ASN1_TAG_OID, rfc::OID_SIG_ECDSA_SHA256[..]);
    der_append_tlv(tbs_body, rfc::ASN1_TAG_SEQUENCE, ecdsa_alg[..]);

    var iss_dn: u8[..160] = [];
    encode_name_cn(issuer_cn, iss_dn);
    assert(tbs_body.try_append(iss_dn[..]));

    var val_body: u8[..64] = [];
    der_append_tlv(val_body, rfc::ASN1_TAG_UTC_TIME, "240101000000Z");
    der_append_tlv(val_body, rfc::ASN1_TAG_UTC_TIME, "351231235959Z");
    der_append_tlv(tbs_body, rfc::ASN1_TAG_SEQUENCE, val_body[..]);

    var sub_dn: u8[..160] = [];
    encode_name_cn(subject_cn, sub_dn);
    assert(tbs_body.try_append(sub_dn[..]));
    append_p256_spki(subj_priv, tbs_body);
    append_cert_extensions(is_ca, dns_san, tbs_body);

    var tbs_der: u8[..4040] = [];
    der_wrap(rfc::ASN1_TAG_SEQUENCE, tbs_body[..], tbs_der);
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

fn build_p256_pkcs8_pem(priv_key: const u8[32]&, out_pem: u8[>..]&) {
    out_pem.clear();
    let pub65 = core::ecdsa_p256_public_key(priv_key);
    var b_ec = core::builder_init();
    b_ec.put_bytes("\x02\x01\x01\x04\x20");
    b_ec.put_bytes(priv_key[..]);
    b_ec.put_bytes("\xA1\x44\x03\x42\x00");
    b_ec.put_bytes(pub65[..]);
    var b_ec_seq: u8[..256] = [];
    der_wrap(rfc::ASN1_TAG_SEQUENCE, b_ec.buf[..], b_ec_seq);

    var b_pki: u8[..512] = [];
    let zero_v: u8[1] = [0x00];
    der_append_pos_int(b_pki, zero_v[..]);
    var alg_body: u8[..32] = [];
    der_append_tlv(alg_body, rfc::ASN1_TAG_OID, rfc::OID_EC_PUBLIC_KEY[..]);
    der_append_tlv(alg_body, rfc::ASN1_TAG_OID, rfc::OID_SECP256R1[..]);
    der_append_tlv(b_pki, rfc::ASN1_TAG_SEQUENCE, alg_body[..]);
    der_append_tlv(b_pki, rfc::ASN1_TAG_OCTET_STRING, b_ec_seq[..]);

    var pkcs8_der: u8[..512] = [];
    der_wrap(rfc::ASN1_TAG_SEQUENCE, b_pki[..], pkcs8_der);
    append_pem_block("PRIVATE KEY", pkcs8_der[..], out_pem);
}

fn build_rsa_pkcs1_pem(out_pem: u8[>..]&) {
    out_pem.clear();
    var body: u8[..2048] = [];
    let zero_v: u8[1] = [0x00];
    der_append_pos_int(body, zero_v[..]);
    der_append_pos_int(body, TEST_RSA_N[..]);
    der_append_pos_int(body, TEST_RSA_E[..]);
    der_append_pos_int(body, TEST_RSA_D[..]);
    der_append_pos_int(body, TEST_RSA_P[..]);
    der_append_pos_int(body, TEST_RSA_Q[..]);
    der_append_pos_int(body, TEST_RSA_DP[..]);
    der_append_pos_int(body, TEST_RSA_DQ[..]);
    der_append_pos_int(body, TEST_RSA_QINV[..]);
    var p1_der: u8[>..] = [];
    der_wrap(rfc::ASN1_TAG_SEQUENCE, body[..], p1_der);
    append_pem_block("RSA PRIVATE KEY", p1_der[..], out_pem);
}

fn build_rsa_leaf_cert_der(common_name: const u8[:], dns_san: const u8[:], out_der: u8[..4096]&) {
    out_der.clear();
    var tbs_body: u8[..2048] = [];
    let ver_v3: u8[3] = [0x02, 0x01, 0x02];
    der_append_tlv(tbs_body, 0xA0, ver_v3[..]);
    let ser: u8[2] = [0x01, 0x09];
    der_append_tlv(tbs_body, rfc::ASN1_TAG_INTEGER, ser[..]);

    var sig_alg_body: u8[..32] = [];
    der_append_tlv(sig_alg_body, rfc::ASN1_TAG_OID, rfc::OID_SIG_SHA256_RSA[..]);
    der_append_tlv(sig_alg_body, rfc::ASN1_TAG_NULL, "");
    der_append_tlv(tbs_body, rfc::ASN1_TAG_SEQUENCE, sig_alg_body[..]);

    var dn: u8[..160] = [];
    encode_name_cn(common_name, dn);
    assert(tbs_body.try_append(dn[..]));

    var val_body: u8[..64] = [];
    der_append_tlv(val_body, rfc::ASN1_TAG_UTC_TIME, "240101000000Z");
    der_append_tlv(val_body, rfc::ASN1_TAG_UTC_TIME, "351231235959Z");
    der_append_tlv(tbs_body, rfc::ASN1_TAG_SEQUENCE, val_body[..]);
    assert(tbs_body.try_append(dn[..]));

    var rsa_pub_inner: u8[..320] = [];
    der_append_pos_int(rsa_pub_inner, TEST_RSA_N[..]);
    der_append_pos_int(rsa_pub_inner, TEST_RSA_E[..]);
    var rsa_pub_seq: u8[..330] = [];
    der_wrap(rfc::ASN1_TAG_SEQUENCE, rsa_pub_inner[..], rsa_pub_seq);
    var spki_alg_body: u8[..32] = [];
    der_append_tlv(spki_alg_body, rfc::ASN1_TAG_OID, rfc::OID_RSA_ENCRYPTION[..]);
    der_append_tlv(spki_alg_body, rfc::ASN1_TAG_NULL, "");
    var spki_body: u8[..400] = [];
    der_append_tlv(spki_body, rfc::ASN1_TAG_SEQUENCE, spki_alg_body[..]);
    var spki_bits: u8[..400] = [];
    assert(spki_bits.try_push(0x00) && spki_bits.try_append(rsa_pub_seq[..]));
    der_append_tlv(spki_body, rfc::ASN1_TAG_BIT_STRING, spki_bits[..]);
    der_append_tlv(tbs_body, rfc::ASN1_TAG_SEQUENCE, spki_body[..]);

    var exts_body: u8[..256] = [];
    let ku_dig: u8[4] = [0x03, 0x02, 0x07, 0x80];
    encode_ext_entry(exts_body, rfc::OID_KEY_USAGE[..], false, ku_dig[..]);
    var san_inner: u8[..128] = [];
    der_append_tlv(san_inner, 0x82, dns_san);
    var san_seq: u8[..140] = [];
    der_wrap(rfc::ASN1_TAG_SEQUENCE, san_inner[..], san_seq);
    encode_ext_entry(exts_body, rfc::OID_SUBJECT_ALT_NAME[..], false, san_seq[..]);
    var exts_seq: u8[..300] = [];
    der_wrap(rfc::ASN1_TAG_SEQUENCE, exts_body[..], exts_seq);
    der_append_tlv(tbs_body, 0xA3, exts_seq[..]);

    var tbs_der: u8[..2200] = [];
    der_wrap(rfc::ASN1_TAG_SEQUENCE, tbs_body[..], tbs_der);

    var sig: u8[..512] = [];
    assert(core::rsa_pkcs1_sha256_sign_blinded(TEST_RSA_N[..], TEST_RSA_D[..], TEST_RSA_E[..], tbs_der[..], sig));

    var cert_body: u8[..3000] = [];
    assert(cert_body.try_append(tbs_der[..]));
    der_append_tlv(cert_body, rfc::ASN1_TAG_SEQUENCE, sig_alg_body[..]);
    var sig_bits: u8[..520] = [];
    assert(sig_bits.try_push(0x00) && sig_bits.try_append(sig[..]));
    der_append_tlv(cert_body, rfc::ASN1_TAG_BIT_STRING, sig_bits[..]);
    der_wrap(rfc::ASN1_TAG_SEQUENCE, cert_body[..], out_der);
}

// ---- Low-Level Non-Blocking Socket Helpers ---------------------------------

fn bind_ephemeral_listener() -> i64, u16, bool {
    let fd = net::tcp_listen("127.0.0.1", 0, 64);
    if fd < 0 {
        return -1, 0, false;
    }
    let port = net::tcp_getsockname_port(fd);
    if port == 0 {
        net::tcp_close(fd);
        return -1, 0, false;
    }
    if !net::tcp_set_nonblocking(fd, true) {
        net::tcp_close(fd);
        return -1, 0, false;
    }
    return fd, port, true;
}

fn find_refused_port() -> u16, bool {
    let fd, port, ok = bind_ephemeral_listener();
    if !ok {
        return 0, false;
    }
    net::tcp_close(fd);
    return port, true;
}

fn send_all_blocking(fd: i64, data: const u8[:]) -> bool {
    var sent: i64 = 0;
    while sent < data.len {
        let n = net::tcp_send(fd, data[sent..]);
        if n > 0 {
            sent += n;
        } else if n == -2 {
            core::sleep(core::millis(1));
        } else {
            return false;
        }
    }
    return true;
}

fn recv_some_blocking(fd: i64, dst: u8[:]) -> i64 {
    var tries: i32 = 0;
    while tries < 5000 {
        let n = net::tcp_recv_nonblocking_slice(fd, dst);
        if n >= 0 {
            return n;
        }
        if n == -2 {
            core::sleep(core::millis(1));
            tries += 1;
        } else {
            return -1;
        }
    }
    return -1;
}

fn recv_exact_into(fd: i64, out: u8[..131072]&, expected: i64) -> bool {
    var scratch: u8[8192] = [0; 8192];
    while out.len < expected {
        let need = min(expected - out.len, 8192);
        let n = recv_some_blocking(fd, scratch[..need]);
        if n <= 0 {
            return false;
        }
        guard out.try_append(scratch[..n]) else { return false; };
    }
    return true;
}

fn recv_until_pattern(fd: i64, buf: u8[..131072]&, needle: const u8[:]) -> bool {
    var scratch: u8[4096] = [0; 4096];
    while goose_core::find(buf[..], needle) < 0 {
        let n = recv_some_blocking(fd, scratch[..]);
        if n <= 0 {
            return false;
        }
        guard buf.try_append(scratch[..n]) else { return false; };
    }
    return true;
}

fn connect_client_blocking(port: u16) -> i64 {
    var conn_state: i32 = 0;
    let fd = net::tcp_connect_begin("127.0.0.1", port, conn_state);
    if fd < 0 {
        return -1;
    }
    if conn_state == 1 {
        var tries: i32 = 0;
        while tries < 3000 {
            let poll_res = net::tcp_connect_poll(fd);
            if poll_res == 0 {
                break;
            }
            if poll_res < 0 {
                net::tcp_close(fd);
                return -1;
            }
            core::sleep(core::millis(1));
            tries += 1;
        }
    }
    net::tcp_set_nonblocking(fd, true);
    net::tcp_set_nodelay(fd, true);
    return fd;
}

// Extracts a decimal `Content-Length` value from a mock HTTP/1.1 request head slice.
//
// Example:
//   head = "POST /x HTTP/1.1\r\nContent-Length: 16\r\n\r\n" -> returns: 16
fn parse_content_length_simple(head: const u8[:]) -> i64 {
    let idx = head.index_of_fold("content-length:");
    if idx < 0 {
        return 0;
    }
    var pos = idx + 15;
    while pos < head.len && (head[pos] == ' ' || head[pos] == '\t') {
        pos += 1;
    }
    var end = pos;
    while end < head.len && goose_core::is_ascii_digit(head[end]) {
        end += 1;
    }
    let val, ok = head[pos..end].parse_i64_dec();
    if !ok {
        return 0;
    }
    return val;
}

// ---- Multiplexed Mock Upstream Server Thread (SSE + WS + KeepAlive HTTP) ---

enum MockConnMode {
    HttpReadHead,
    HttpReadBody,
    HttpReadChunkedBody,
    SseOpen,
    HintsHold,
    WsEcho,
    Closed,
}

struct MockConn {
    fd:          i64          = -1,
    mode:        MockConnMode = MockConnMode.Closed,
    rx:          u8[..131072] = [],
    need_total:  i64          = 0,
    hdr_end:     i64          = 0,
    sse_flushed: bool         = false,
}

struct MockUpstreamArgs {
    listen_fd:        i64            = -1,
    stop_ring:        core::SpscRing = core::SpscRing { .. },
    sse_release_ring: core::SpscRing = core::SpscRing { .. },
    hits_ring:        core::SpscRing = core::SpscRing { .. },
}

fn close_mock_conn(c: MockConn&) {
    if c.fd >= 0 {
        net::tcp_close(c.fd);
        c.fd = -1;
    }
    c.mode = MockConnMode.Closed;
    c.rx.clear();
    c.need_total = 0;
    c.hdr_end = 0;
    c.sse_flushed = false;
}

fn process_mock_http_request(c: MockConn&, sse_released: bool, hits_ring: const core::SpscRing&) {
    let hend = goose_core::find(c.rx[..], "\r\n\r\n");
    if hend < 0 {
        return;
    }
    c.hdr_end = hend + 4;
    let head = c.rx[..c.hdr_end];
    if goose_core::contains(head, "GET /ws") {
        let resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
        if !send_all_blocking(c.fd, resp) {
            close_mock_conn(c);
            return;
        }
        c.rx.compact_wire_buffer(c.hdr_end);
        c.mode = MockConnMode.WsEcho;
        let _ = core::spsc_push(hits_ring, 1);
        return;
    }
    if goose_core::contains(head, "GET /sse") {
        let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nTransfer-Encoding: chunked\r\n\r\n";
        let chunk1 = "c\r\ndata: open\n\n\r\n";
        if !send_all_blocking(c.fd, hdr) || !send_all_blocking(c.fd, chunk1) {
            close_mock_conn(c);
            return;
        }
        c.rx.compact_wire_buffer(c.hdr_end);
        c.mode = MockConnMode.SseOpen;
        let _ = core::spsc_push(hits_ring, 2);
        if sse_released {
            let chunk2 = "d\r\ndata: close\n\n\r\n0\r\n\r\n";
            let _ = send_all_blocking(c.fd, chunk2);
            c.sse_flushed = true;
            close_mock_conn(c);
        }
        return;
    }
    if goose_core::contains(head, "GET /hints") {
        let h103 = "HTTP/1.1 103 Early Hints\r\nLink: </app.css>; rel=preload\r\n\r\n";
        if !send_all_blocking(c.fd, h103) {
            close_mock_conn(c);
            return;
        }
        c.rx.compact_wire_buffer(c.hdr_end);
        c.mode = MockConnMode.HintsHold;
        let _ = core::spsc_push(hits_ring, 4);
        if sse_released {
            let final_r = "HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nhints-end";
            let _ = send_all_blocking(c.fd, final_r);
            close_mock_conn(c);
        }
        return;
    }
    if goose_core::contains(head, "GET /eof") {
        let _ = core::spsc_push(hits_ring, 5);
        let eof_r = "HTTP/1.1 200 OK\r\nX-Upstream: eof\r\n\r\neof-body";
        let _ = send_all_blocking(c.fd, eof_r);
        close_mock_conn(c);
        return;
    }
    if head.index_of_fold("transfer-encoding: chunked") >= 0 {
        c.mode = MockConnMode.HttpReadChunkedBody;
        return;
    }
    let cl = parse_content_length_simple(head);
    c.need_total = c.hdr_end + cl;
    c.mode = MockConnMode.HttpReadBody;
}

fn finish_mock_chunked_body(c: MockConn&, hits_ring: const core::SpscRing&) {
    let tail = c.rx[c.hdr_end..];
    if tail.starts_with("0\r\n\r\n") || goose_core::find(tail, "\r\n0\r\n\r\n") >= 0 {
        let _ = core::spsc_push(hits_ring, 6);
        let ok_resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        let _ = send_all_blocking(c.fd, ok_resp);
        close_mock_conn(c);
    }
}

fn finish_mock_http_body(c: MockConn&, hits_ring: const core::SpscRing&) {
    if c.rx.len < c.need_total {
        return;
    }
    let head = c.rx[..c.hdr_end];
    let cl = c.need_total - c.hdr_end;
    let _ = core::spsc_push(hits_ring, 3);
    if goose_core::contains(head, "GET /v1/echo-uri") {
        let uri_resp = "HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\n/v1/echo-uri";
        let _ = send_all_blocking(c.fd, uri_resp);
        close_mock_conn(c);
        return;
    }
    if goose_core::contains(head, "POST /echo") {
        var out: u8[..131072] = [];
        let _ = out.try_append("HTTP/1.1 200 OK\r\nContent-Length: ");
        (cl as u64).format_u64_dec(out);
        let _ = out.try_append("\r\nConnection: keep-alive\r\n\r\n");
        let _ = out.try_append(c.rx[c.hdr_end..c.need_total]);
        if !send_all_blocking(c.fd, out[..]) {
            close_mock_conn(c);
            return;
        }
        c.rx.compact_wire_buffer(c.need_total);
        c.need_total = 0;
        c.hdr_end = 0;
        c.mode = MockConnMode.HttpReadHead;
        if c.rx.len > 0 {
            process_mock_http_request(c, false, hits_ring);
        }
        return;
    }
    let ok_resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    let _ = send_all_blocking(c.fd, ok_resp);
    close_mock_conn(c);
}

thread_fn mock_upstream_server_worker(args: MockUpstreamArgs) {
    var conns: MockConn[32] = [MockConn { .. }; 32];
    var sse_released = false;
    var stop_val: u64      = 0;
    var scratch:  u8[8192] = [0; 8192];

    while !core::spsc_pop(args.stop_ring, stop_val) {
        var rel_val: u64 = 0;
        if core::spsc_pop(args.sse_release_ring, rel_val) {
            sse_released = true;
            for i in 32 {
                if conns[i].mode == MockConnMode.SseOpen && !conns[i].sse_flushed {
                    let chunk2 = "d\r\ndata: close\n\n\r\n0\r\n\r\n";
                    let _ = send_all_blocking(conns[i].fd, chunk2);
                    conns[i].sse_flushed = true;
                    close_mock_conn(conns[i]);
                } else if conns[i].mode == MockConnMode.HintsHold {
                    let final_r = "HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nhints-end";
                    let _ = send_all_blocking(conns[i].fd, final_r);
                    close_mock_conn(conns[i]);
                }
            }
        }

        let new_fd = net::tcp_accept_nonblocking(args.listen_fd);
        if new_fd > 0 {
            net::tcp_set_nonblocking(new_fd, true);
            net::tcp_set_nodelay(new_fd, true);
            var placed = false;
            for i in 32 {
                if conns[i].mode == MockConnMode.Closed {
                    conns[i].fd = new_fd;
                    conns[i].mode = MockConnMode.HttpReadHead;
                    placed = true;
                    break;
                }
            }
            if !placed {
                net::tcp_close(new_fd);
            }
        }

        for i in 32 {
            if conns[i].mode == MockConnMode.Closed {
                continue;
            }
            let nr = net::tcp_recv_nonblocking_slice(conns[i].fd, scratch[..]);
            if nr == 0 || (nr < 0 && nr != -2) {
                close_mock_conn(conns[i]);
                continue;
            }
            if nr > 0 {
                if conns[i].mode == MockConnMode.WsEcho {
                    if !send_all_blocking(conns[i].fd, scratch[..nr]) {
                        close_mock_conn(conns[i]);
                    }
                    continue;
                }
                guard conns[i].rx.try_append(scratch[..nr]) else {
                    close_mock_conn(conns[i]);
                    continue;
                };
                if conns[i].mode == MockConnMode.HttpReadHead {
                    process_mock_http_request(conns[i], sse_released, args.hits_ring);
                }
                if conns[i].mode == MockConnMode.HttpReadBody {
                    finish_mock_http_body(conns[i], args.hits_ring);
                }
                if conns[i].mode == MockConnMode.HttpReadChunkedBody {
                    finish_mock_chunked_body(conns[i], args.hits_ring);
                }
            }
        }
        core::sleep(core::millis(1));
    }

    for i in 32 {
        close_mock_conn(conns[i]);
    }
}

// ---- Worker Thread Harness -------------------------------------------------

struct WorkerThreadArgs {
    listen_fd:         i64            = -1,
    snap_ring:         core::SpscRing = core::SpscRing { .. },
    stop_ring:         core::SpscRing = core::SpscRing { .. },
    telem_ring:        core::SpscRing = core::SpscRing { .. },
    upstream_root_der: u8[..2048]     = [],
}

thread_fn dataplane_worker_thread(args: WorkerThreadArgs) {
    var snap = state::RuntimeSnapshot { .. };
    defer state::zeroize_runtime_snapshot(snap);

    var rx_tag:  u32     = 0;
    var rx_wire: u8[>..] = [];
    while !state::spsc_try_recv_framed_msg(args.snap_ring, rx_tag, rx_wire) {
        core::sleep(core::millis(1));
    }
    assert(rx_tag == state::SPSC_MSG_SNAPSHOT);
    assert(state::decode_runtime_snapshot(rx_wire[..], snap));

    var w = dataplane::WorkerRuntime { .. };
    var dec = dataplane::CoreDecision { .. };
    assert(dataplane::worker_init(w, 0));
    defer dataplane::worker_close(w);
    if args.upstream_root_der.len > 0 {
        let ts, ok_ts = tls::trust_store_alloc();
        assert(ok_ts);
        w.upstream_trust_store = ts;
        assert(tls::trust_store_add_cert_der(w.upstream_trust_store, args.upstream_root_der[..]));
    }

    var stop_val:  u64                        = 0;
    var telem_buf: state::TelemetryBatch[>..] = [];
    while !core::spsc_pop(args.stop_ring, stop_val) {
        if state::spsc_try_recv_framed_msg(args.snap_ring, rx_tag, rx_wire) {
            if rx_tag == state::SPSC_MSG_SNAPSHOT {
                assert(state::decode_runtime_snapshot(rx_wire[..], snap));
            }
        }
        let cfd = net::tcp_accept_nonblocking(args.listen_fd);
        if cfd > 0 {
            let now_ns = core::as_nanos(core::monotonic_now());
            if !dataplane::worker_accept_conn(w, snap, cfd, 0, "127.0.0.1", now_ns) {
                net::tcp_close(cfd);
            }
        }
        let step_ns = core::as_nanos(core::monotonic_now());
        let _ = dataplane::worker_step_once(w, snap, dec, 2, step_ns);

        let drained = dataplane::worker_drain_telemetry(w, telem_buf);
        if drained > 0 {
            for tb in telem_buf {
                // Pack: bit 0 = passive_failure, bits 1..8 = status_2xx>0, status_5xx>0, pool_idx(8), target_idx(8)
                var packed: u64 = ((tb.pool_idx as u64) & 0xFF) << 16;
                packed |= ((tb.target_idx as u64) & 0xFF) << 8;
                if tb.passive_failure { packed |= 1; }
                if tb.status_2xx_delta > 0 { packed |= 2; }
                if tb.status_5xx_delta > 0 { packed |= 4; }
                let _ = core::spsc_push(args.telem_ring, packed);
            }
            telem_buf.clear();
        }
    }
    assert(dataplane::worker_live_target_conns(w, 0, 0) == 0);
    assert(dataplane::worker_live_target_conns(w, 0, 1) == 0);
    assert(dataplane::worker_live_target_conns(w, 1, 0) == 0);
    for &p in snap.pools {
        for &t in p.cluster.targets {
            assert(t.active_conns == 0);
        }
    }
}

fn push_snapshot_wire(st: const state::CoordinatorState&, snap_ring: const core::SpscRing&) {
    var snap = state::RuntimeSnapshot { .. };
    defer state::zeroize_runtime_snapshot(snap);
    assert(state::build_runtime_snapshot(st, snap));
    var wire: u8[>..] = [];
    assert(state::encode_runtime_snapshot(snap, wire));
    assert(state::spsc_send_framed_msg(snap_ring, state::SPSC_MSG_SNAPSHOT, wire[..]));
}

fn init_single_pool_config(
    fe_port: u16,
    up_port: u16,
    is_tls:  bool,
    out_cfg: config::EdgeConfig&,
) {
    var cfg_json: u8[>..] = [];
    let proto_str = if is_tls { "https" } else { "http" };
    cfg_json.append("{\"listeners\":[{\"name\":\"front\",\"bind_host\":\"127.0.0.1\",\"bind_port\":");
    goose_core::format_u64_dec(fe_port, cfg_json);
    cfg_json.append(",\"protocol\":\"");
    cfg_json.append(proto_str);
    if is_tls {
        cfg_json.append("\",\"acme_enabled\":true,\"alpn_protocols\":[\"http/1.1\"]}],");
        cfg_json.append("\"acme\":{\"enabled\":true,\"directory_url\":\"https://acme.test/dir\",");
        cfg_json.append("\"contact_email\":\"ops@example.test\",\"storage_dir\":\"build/acme\",");
        cfg_json.append("\"domains\":[\"a.example.test\",\"b.example.test\"],\"accept_tos\":true},");
    } else {
        cfg_json.append("\",\"alpn_protocols\":[\"http/1.1\"]}],");
    }
    cfg_json.append("\"control\":{\"bearer_token\":\"0123456789abcdef\"},");
    cfg_json.append("\"pools\":[{\"name\":\"up\",\"max_fails\":5,\"max_conns_per_target\":64,");
    cfg_json.append("\"timeouts\":{\"connect_ms\":2000,\"read_ms\":5000,\"write_ms\":5000,\"idle_ms\":10000},");
    cfg_json.append("\"targets\":[{\"id\":\"t0\",\"host\":\"127.0.0.1\",\"port\":");
    goose_core::format_u64_dec(up_port, cfg_json);
    cfg_json.append("}]}],\"routes\":[{\"name\":\"root\",\"host\":\"*\",\"path_prefix\":\"/\",\"pool\":\"up\",");
    cfg_json.append("\"allow_websocket\":true,\"disable_response_buffering\":true,\"max_body_bytes\":262144}],");
    cfg_json.append("\"runtime\":{\"workers\":1,\"max_conns_per_worker\":128,\"max_header_bytes\":8192}}");
    assert(config::parse_config_json(cfg_json[..], out_cfg));
    assert(config::validate_config(out_cfg));
}

// ---- Scenario 1: 4 SSE + 4 WS Echo + Concurrent 64 KiB Keep-Alive POSTs ----

fn open_sse_streams_checked(
    fe_port:  u16,
    sse_fds:  i64[4]&,
    sse_bufs: u8[..131072][4]&,
) {
    for i in SSE_COUNT {
        let fd = connect_client_blocking(fe_port);
        assert(fd >= 0);
        sse_fds[i] = fd;
        let req = "GET /sse HTTP/1.1\r\nHost: localhost\r\nAccept: text/event-stream\r\n\r\n";
        assert(send_all_blocking(fd, req));
        sse_bufs[i].clear();
        assert(recv_until_pattern(fd, sse_bufs[i], "data: open\n\n"));
        assert(goose_core::contains(sse_bufs[i][..], "text/event-stream"));
    }
}

fn open_ws_tunnels_checked(
    fe_port: u16,
    ws_fds:  i64[4]&,
    ws_bufs: u8[..131072][4]&,
) {
    for i in WS_COUNT {
        ws_bufs[i].clear();
        let fd = connect_client_blocking(fe_port);
        assert(fd >= 0);
        ws_fds[i] = fd;
        var ws_req: u8[..256] = [];
        assert(ws_req.try_append("GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"));
        assert(ws_req.try_append("Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"));
        assert(ws_req.try_append("Sec-WebSocket-Version: 13\r\n\r\n"));
        assert(send_all_blocking(fd, ws_req[..]));
        assert(recv_until_pattern(fd, ws_bufs[i], "\r\n\r\n"));
        assert(goose_core::contains(ws_bufs[i][..], "101 Switching Protocols"));
        ws_bufs[i].clear();
    }
    for i in WS_COUNT {
        assert(send_all_blocking(ws_fds[i], "ws-ping-1"));
        assert(recv_until_pattern(ws_fds[i], ws_bufs[i], "ws-ping-1"));
        ws_bufs[i].clear();
    }
}

fn run_keepalive_post_rounds(fe_port: u16) {
    let ka_fd = connect_client_blocking(fe_port);
    assert(ka_fd >= 0);
    let big_body: u8[65536] = ['A'; 65536];
    for _ in 2 {
        var req_out: u8[..131072] = [];
        assert(req_out.try_append(
            "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 65536\r\nConnection: keep-alive\r\n\r\n",
        ));
        assert(req_out.try_append(big_body[..]));
        assert(send_all_blocking(ka_fd, req_out[..]));

        var resp_buf: u8[..131072] = [];
        assert(recv_until_pattern(ka_fd, resp_buf, "\r\n\r\n"));
        let hend = goose_core::find(resp_buf[..], "\r\n\r\n") + 4;
        assert(recv_exact_into(ka_fd, resp_buf, hend + POST_BODY_LEN));
        assert(resp_buf[hend] == 'A' && resp_buf[hend + POST_BODY_LEN - 1] == 'A');
    }
    net::tcp_close(ka_fd);
}

fn close_and_drain_ws_sse(
    ws_fds:   i64[4]&,
    ws_bufs:  u8[..131072][4]&,
    sse_rel:  const core::SpscRing&,
    sse_fds:  i64[4]&,
    sse_bufs: u8[..131072][4]&,
) {
    for i in WS_COUNT {
        assert(send_all_blocking(ws_fds[i], "ws-ping-2"));
        assert(recv_until_pattern(ws_fds[i], ws_bufs[i], "ws-ping-2"));
        net::tcp_close(ws_fds[i]);
    }
    assert(core::spsc_push(sse_rel, 1));
    for i in SSE_COUNT {
        assert(recv_until_pattern(sse_fds[i], sse_bufs[i], "0\r\n\r\n"));
        assert(goose_core::contains(sse_bufs[i][..], "data: close\n\n"));
        net::tcp_close(sse_fds[i]);
    }
}

fn test_multiplex_sse_ws_keepalive() {
    let up_listen, up_port, up_ok = bind_ephemeral_listener();
    let fe_listen, fe_port, fe_ok = bind_ephemeral_listener();
    assert(up_ok && fe_ok);

    var up_stop, ok_us = core::spsc_init(4);
    var sse_rel, ok_sr = core::spsc_init(4);
    var up_hits, ok_uh = core::spsc_init(256);
    var snap_ring, ok_sn = core::spsc_init(4096);
    var w_stop, ok_ws = core::spsc_init(4);
    var telem_ring, ok_tl = core::spsc_init(256);
    assert(ok_us && ok_sr && ok_uh && ok_sn && ok_ws && ok_tl);
    defer core::spsc_close(up_stop);
    defer core::spsc_close(sse_rel);
    defer core::spsc_close(up_hits);
    defer {
        state::spsc_discard_framed_rx(snap_ring);
        core::spsc_close(snap_ring);
    };
    defer core::spsc_close(w_stop);
    defer core::spsc_close(telem_ring);

    var cfg = config::EdgeConfig { .. };
    init_single_pool_config(fe_port, up_port, false, cfg);
    var coord = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(coord);
    assert(state::init_coordinator_state(cfg, 1000, coord));
    push_snapshot_wire(coord, snap_ring);

    let up_tid = thread_spawn(mock_upstream_server_worker, MockUpstreamArgs {
        listen_fd:        up_listen,
        stop_ring:        up_stop,
        sse_release_ring: sse_rel,
        hits_ring:        up_hits,
    });
    let w_tid = thread_spawn(dataplane_worker_thread, WorkerThreadArgs {
        listen_fd:  fe_listen,
        snap_ring:  snap_ring,
        stop_ring:  w_stop,
        telem_ring: telem_ring,
        ..
    });

    var sse_fds:  i64[4]          = [-1; 4];
    var sse_bufs: u8[..131072][4] = [[], [], [], []];
    var ws_fds:   i64[4]          = [-1; 4];
    var ws_bufs:  u8[..131072][4] = [[], [], [], []];
    open_sse_streams_checked(fe_port, sse_fds, sse_bufs);
    open_ws_tunnels_checked(fe_port, ws_fds, ws_bufs);
    run_keepalive_post_rounds(fe_port);
    close_and_drain_ws_sse(ws_fds, ws_bufs, sse_rel, sse_fds, sse_bufs);

    core::sleep(core::millis(20));
    assert(core::spsc_push(w_stop, 1));
    assert(thread_wait(w_tid));
    assert(core::spsc_push(up_stop, 1));
    assert(thread_wait(up_tid));
    net::tcp_close(fe_listen);
    net::tcp_close(up_listen);
    print("DATAPLANE_MULTIPLEX_OK\n");
}

// ---- Scenario 2: TLS 1.3 Deferred-SNI Multi-Cert Listener ------------------

fn tls_client_feed_once(fd: i64, ep: tls::TlsEndpoint&, wire_buf: u8[16384]&) -> bool {
    let rn = net::tcp_recv_nonblocking_slice(fd, wire_buf[..]);
    if rn == -2 {
        core::sleep(core::millis(1));
        return true;
    }
    guard rn > 0 else { return false; };
    let _, fst = tls::tls_endpoint_feed_wire(ep, wire_buf[..rn]);
    return fst == tls::TlsBackendStatus.Ok
        || fst == tls::TlsBackendStatus.WantRead
        || fst == tls::TlsBackendStatus.WantWrite;
}

fn tls_client_read_200_ok(fd: i64, ep: tls::TlsEndpoint&, wire_buf: u8[16384]&) -> bool {
    var app_rx: u8[..4096] = [];
    var rsteps: i32        = 0;
    var pt:     u8[4096]   = [0; 4096];
    while !goose_core::contains(app_rx[..], "200 OK") && rsteps < 2000 {
        let rn = net::tcp_recv_nonblocking_slice(fd, wire_buf[..]);
        if rn > 0 {
            let _, _ = tls::tls_endpoint_feed_wire(ep, wire_buf[..rn]);
        } else if rn == -2 {
            core::sleep(core::millis(1));
        } else {
            break;
        }
        let an, _ = tls::tls_endpoint_read_app(ep, pt[..]);
        if an > 0 {
            let _ = app_rx.try_append(pt[..an]);
        }
        rsteps += 1;
    }
    return goose_core::contains(app_rx[..], "200 OK");
}

fn tls_client_verify_and_get(
    port:      u16,
    sni_host:  const u8[:],
    trust_der: const u8[:],
    exp_leaf:  const u8[:],
) -> bool {
    let fd = connect_client_blocking(port);
    guard fd >= 0 else { return false; };
    defer net::tcp_close(fd);

    let trust, ok_trust = tls::trust_store_alloc();
    guard ok_trust else { return false; };
    defer tls::trust_store_release(trust);
    guard tls::trust_store_add_cert_der(trust, trust_der) else { return false; };
    var cfg = tls::TlsBackendConfig {
        kind:                   tls::TlsBackendKind.PureGoose,
        is_server:              false,
        insecure_skip_verify:   false,
        use_system_roots:       false,
        trust_store:            trust,
        enable_session_tickets: false,
        ..
    };
    guard cfg.server_name.try_set(sni_host) && cfg.alpn_wire.try_set("\x08http/1.1") else { return false; };

    var ep, st = tls::tls_endpoint_open(cfg);
    guard st == tls::TlsBackendStatus.Ok else { return false; };
    defer tls::tls_endpoint_close(ep);

    var wire_buf: u8[16384] = [0; 16384];
    var steps:    i32       = 0;
    while !tls::tls_endpoint_is_established(ep) && steps < 4000 {
        let hs = tls::tls_endpoint_step_handshake(ep);
        if hs != tls::TlsBackendStatus.Ok
            && hs != tls::TlsBackendStatus.WantRead
            && hs != tls::TlsBackendStatus.WantWrite {
            return false;
        }
        let dn, _ = tls::tls_endpoint_drain_wire(ep, wire_buf[..]);
        if dn > 0 && !send_all_blocking(fd, wire_buf[..dn]) {
            return false;
        }
        if !tls::tls_endpoint_is_established(ep) && !tls_client_feed_once(fd, ep, wire_buf) {
            return false;
        }
        steps += 1;
    }
    guard tls::tls_endpoint_is_established(ep) else { return false; };
    let peer_der, ok_peer = tls::tls_endpoint_peer_cert_der(ep);
    guard ok_peer && peer_der[..] == exp_leaf else { return false; };

    var req: u8[..512] = [];
    guard req.try_append("GET /who HTTP/1.1\r\nHost: ")
        && req.try_append(sni_host)
        && req.try_append("\r\nConnection: close\r\n\r\n") else { return false; };
    let _, wst = tls::tls_endpoint_write_app(ep, req[..]);
    guard wst == tls::TlsBackendStatus.Ok else { return false; };
    let dn2, _ = tls::tls_endpoint_drain_wire(ep, wire_buf[..]);
    if dn2 > 0 && !send_all_blocking(fd, wire_buf[..dn2]) {
        return false;
    }
    return tls_client_read_200_ok(fd, ep, wire_buf);
}

fn test_tls_sni_multicert() {
    let up_listen, up_port, up_ok = bind_ephemeral_listener();
    let fe_listen, fe_port, fe_ok = bind_ephemeral_listener();
    assert(up_ok && fe_ok);

    var up_stop, ok_us = core::spsc_init(4);
    var sse_rel, ok_sr = core::spsc_init(4);
    var up_hits, ok_uh = core::spsc_init(64);
    var snap_ring, ok_sn = core::spsc_init(4096);
    var w_stop, ok_ws = core::spsc_init(4);
    var telem_ring, ok_tl = core::spsc_init(64);
    assert(ok_us && ok_sr && ok_uh && ok_sn && ok_ws && ok_tl);
    defer core::spsc_close(up_stop);
    defer core::spsc_close(sse_rel);
    defer core::spsc_close(up_hits);
    defer {
        state::spsc_discard_framed_rx(snap_ring);
        core::spsc_close(snap_ring);
    };
    defer core::spsc_close(w_stop);
    defer core::spsc_close(telem_ring);

    // Build ECDSA 2-cert fullchain for "a.example.test" + RSA leaf PEM for "*.b.example.test".
    let root_p:  u8[32] = [0x11; 32];
    let inter_p: u8[32] = [0x22; 32];
    let leaf_p:  u8[32] = [0x33; 32];
    var ec_root_der:  u8[..2048] = [];
    var ec_inter_der: u8[..4096] = [];
    var ec_leaf_der:  u8[..4096] = [];
    build_p256_cert_der(root_p, root_p, "Edge Test Root", "Edge Test Root", true, "", ec_root_der);
    build_p256_cert_der(root_p, inter_p, "Edge Test Root", "Edge Test Inter", true, "", ec_inter_der);
    build_p256_cert_der(inter_p, leaf_p, "Edge Test Inter", "a.example.test", false, "a.example.test", ec_leaf_der);
    var ec_chain_pem: u8[>..] = [];
    append_pem_block("CERTIFICATE", ec_leaf_der[..], ec_chain_pem);
    append_pem_block("CERTIFICATE", ec_inter_der[..], ec_chain_pem);
    var ec_key_pem: u8[>..] = [];
    build_p256_pkcs8_pem(leaf_p, ec_key_pem);

    var rsa_leaf_der: u8[..4096] = [];
    build_rsa_leaf_cert_der("*.b.example.test", "*.b.example.test", rsa_leaf_der);
    var rsa_cert_pem: u8[>..] = [];
    append_pem_block("CERTIFICATE", rsa_leaf_der[..], rsa_cert_pem);
    var rsa_key_pem: u8[>..] = [];
    build_rsa_pkcs1_pem(rsa_key_pem);

    var cfg = config::EdgeConfig { .. };
    init_single_pool_config(fe_port, up_port, true, cfg);
    var coord = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(coord);
    assert(state::init_coordinator_state(cfg, 1000, coord));

    var ev_ec = state::AcmeCoordinatorEvent { kind: state::AcmeEventKind.InstallSniCert, .. };
    assert(ev_ec.domain.try_set("a.example.test"));
    ev_ec.cert_pem.append(ec_chain_pem[..]);
    ev_ec.key_pem.append(ec_key_pem[..]);
    assert(state::apply_acme_event(coord, ev_ec));
    state::zeroize_acme_event(ev_ec);

    var ev_rsa = state::AcmeCoordinatorEvent { kind: state::AcmeEventKind.InstallSniCert, .. };
    assert(ev_rsa.domain.try_set("*.b.example.test"));
    ev_rsa.cert_pem.append(rsa_cert_pem[..]);
    ev_rsa.key_pem.append(rsa_key_pem[..]);
    assert(state::apply_acme_event(coord, ev_rsa));
    state::zeroize_acme_event(ev_rsa);

    push_snapshot_wire(coord, snap_ring);

    let up_tid = thread_spawn(mock_upstream_server_worker, MockUpstreamArgs {
        listen_fd:        up_listen,
        stop_ring:        up_stop,
        sse_release_ring: sse_rel,
        hits_ring:        up_hits,
    });
    let w_tid = thread_spawn(dataplane_worker_thread, WorkerThreadArgs {
        listen_fd:  fe_listen,
        snap_ring:  snap_ring,
        stop_ring:  w_stop,
        telem_ring: telem_ring,
        ..
    });

    assert(tls_client_verify_and_get(fe_port, "a.example.test", ec_root_der[..], ec_leaf_der[..]));
    assert(tls_client_verify_and_get(fe_port, "sub.b.example.test", rsa_leaf_der[..], rsa_leaf_der[..]));
    assert(ec_leaf_der[..] != rsa_leaf_der[..]);

    assert(core::spsc_push(w_stop, 1));
    assert(thread_wait(w_tid));
    assert(core::spsc_push(up_stop, 1));
    assert(thread_wait(up_tid));
    net::tcp_close(fe_listen);
    net::tcp_close(up_listen);
    print("DATAPLANE_SNI_OK\n");
}

// ---- Scenario 3: Idempotent GET Retry vs Non-Idempotent POST 502 -----------

fn append_retry_pool_json(cfg_json: u8[>..]&, name: const u8[:], bad_port: u16, up_port: u16) {
    cfg_json.append("{\"name\":\"");
    cfg_json.append(name);
    cfg_json.append("\",\"max_fails\":2,\"timeouts\":{\"connect_ms\":1500,\"read_ms\":3000,");
    cfg_json.append("\"write_ms\":3000,\"idle_ms\":5000},\"targets\":[{\"id\":\"bad0\",");
    cfg_json.append("\"host\":\"127.0.0.1\",\"port\":");
    goose_core::format_u64_dec(bad_port, cfg_json);
    cfg_json.append("},{\"id\":\"good1\",\"host\":\"127.0.0.1\",\"port\":");
    goose_core::format_u64_dec(up_port, cfg_json);
    cfg_json.append("}]}");
}

fn build_retry_test_config(fe_port: u16, bad_port: u16, up_port: u16, out_cfg: config::EdgeConfig&) {
    var cfg_json: u8[>..] = [];
    cfg_json.append("{\"listeners\":[{\"name\":\"front\",\"bind_host\":\"127.0.0.1\",\"bind_port\":");
    goose_core::format_u64_dec(fe_port, cfg_json);
    cfg_json.append(",\"protocol\":\"http\"}],\"control\":{\"bearer_token\":\"0123456789abcdef\"},");
    cfg_json.append("\"pools\":[");
    append_retry_pool_json(cfg_json, "pool_get", bad_port, up_port);
    cfg_json.append(",");
    append_retry_pool_json(cfg_json, "pool_post", bad_port, up_port);
    cfg_json.append(",");
    append_retry_pool_json(cfg_json, "pool_strip", bad_port, up_port);
    cfg_json.append("],\"routes\":[");
    cfg_json.append("{\"name\":\"rget\",\"host\":\"*\",\"path_prefix\":\"/retry\",");
    cfg_json.append("\"pool\":\"pool_get\",\"retry_idempotent_on_connect_fail\":1},");
    cfg_json.append("{\"name\":\"rpost\",\"host\":\"*\",\"path_prefix\":\"/noretry\",");
    cfg_json.append("\"pool\":\"pool_post\",\"retry_idempotent_on_connect_fail\":1},");
    cfg_json.append("{\"name\":\"rstrip\",\"host\":\"*\",\"path_prefix\":\"/api\",");
    cfg_json.append("\"strip_prefix\":\"/api\",\"pool\":\"pool_strip\",");
    cfg_json.append("\"retry_idempotent_on_connect_fail\":1},");
    cfg_json.append("{\"name\":\"rlimit\",\"host\":\"*\",\"path_prefix\":\"/echo-limit\",");
    cfg_json.append("\"pool\":\"pool_get\",\"max_body_bytes\":512}],");
    cfg_json.append("\"runtime\":{\"workers\":1,\"max_conns_per_worker\":128,");
    cfg_json.append("\"max_header_bytes\":8192}}");
    assert(config::parse_config_json(cfg_json[..], out_cfg));
    assert(config::validate_config(out_cfg));
}

fn run_retry_and_chunk_boundary_requests(fe_port: u16, up_hits: const core::SpscRing&) {
    let c1 = connect_client_blocking(fe_port);
    assert(c1 >= 0);
    assert(send_all_blocking(c1, "GET /retry HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"));
    var b1: u8[..131072] = [];
    assert(recv_until_pattern(c1, b1, "200 OK"));
    net::tcp_close(c1);

    // Second GET /retry MUST hit bad0 again before bad0 reaches max_fails=2 (retry masking must not eject early).
    let c1b = connect_client_blocking(fe_port);
    assert(c1b >= 0);
    assert(send_all_blocking(c1b, "GET /retry HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"));
    var b1b: u8[..131072] = [];
    assert(recv_until_pattern(c1b, b1b, "200 OK"));
    net::tcp_close(c1b);
    let hits_after_get = core::spsc_count(up_hits);
    assert(hits_after_get == 2);

    let c2 = connect_client_blocking(fe_port);
    assert(c2 >= 0);
    let post_req = "POST /noretry HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nConnection: close\r\n\r\nping";
    assert(send_all_blocking(c2, post_req));
    var b2: u8[..131072] = [];
    assert(recv_until_pattern(c2, b2, "502 Bad Gateway"));
    net::tcp_close(c2);
    assert(core::spsc_count(up_hits) == hits_after_get);

    let cs = connect_client_blocking(fe_port);
    assert(cs >= 0);
    assert(send_all_blocking(cs, "GET /api/v1/echo-uri HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"));
    var bs: u8[..131072] = [];
    assert(recv_until_pattern(cs, bs, "/v1/echo-uri"));
    assert(!goose_core::contains(bs[..], "/api/v1/echo-uri"));
    net::tcp_close(cs);

    let c512 = connect_client_blocking(fe_port);
    assert(c512 >= 0);
    var chk_ok: u8[..2048] = [];
    let hdr_ch = "POST /echo-limit HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
    assert(chk_ok.try_append(hdr_ch) && chk_ok.try_append("200\r\n"));
    let pad_512: u8[512] = ['A'; 512];
    assert(chk_ok.try_append(pad_512[..]) && chk_ok.try_append("\r\n0\r\n\r\n"));
    assert(send_all_blocking(c512, chk_ok[..]));
    var b512: u8[..131072] = [];
    assert(recv_until_pattern(c512, b512, "200 OK"));
    net::tcp_close(c512);

    let c3 = connect_client_blocking(fe_port);
    assert(c3 >= 0);
    var chk_req: u8[..2048] = [];
    assert(chk_req.try_append(hdr_ch) && chk_req.try_append("201\r\n"));
    let pad_513: u8[513] = ['X'; 513];
    assert(chk_req.try_append(pad_513[..]) && chk_req.try_append("\r\n0\r\n\r\n"));
    assert(send_all_blocking(c3, chk_req[..]));
    var b3: u8[..131072] = [];
    assert(recv_until_pattern(c3, b3, "413 Content Too Large"));
    net::tcp_close(c3);
}

fn verify_retry_telemetry_counts(telem_ring: const core::SpscRing&) {
    var p0_t0_fail_cnt: i64 = 0;
    var seen_p0_t1_2xx = false;
    var seen_p1_5xx = false;
    var ev: u64 = 0;
    while core::spsc_pop(telem_ring, ev) {
        let pool_idx = (ev >> 16) & 0xFF;
        let target_idx = (ev >> 8) & 0xFF;
        if pool_idx == 0 && target_idx == 0 && (ev & 1) != 0 {
            p0_t0_fail_cnt += 1;
        }
        if pool_idx == 0 && target_idx == 1 && (ev & 2) != 0 {
            seen_p0_t1_2xx = true;
        }
        if pool_idx == 1 && (ev & 4) != 0 {
            seen_p1_5xx = true;
        }
    }
    assert(p0_t0_fail_cnt == 2 && seen_p0_t1_2xx && seen_p1_5xx);
}

fn test_retry_and_telemetry() {
    let bad_port, bad_ok = find_refused_port();
    let up_listen, up_port, up_ok = bind_ephemeral_listener();
    let fe_listen, fe_port, fe_ok = bind_ephemeral_listener();
    assert(bad_ok && up_ok && fe_ok);

    var up_stop, ok_us = core::spsc_init(4);
    var sse_rel, ok_sr = core::spsc_init(4);
    var up_hits, ok_uh = core::spsc_init(64);
    var snap_ring, ok_sn = core::spsc_init(4096);
    var w_stop, ok_ws = core::spsc_init(4);
    var telem_ring, ok_tl = core::spsc_init(64);
    assert(ok_us && ok_sr && ok_uh && ok_sn && ok_ws && ok_tl);
    defer core::spsc_close(up_stop);
    defer core::spsc_close(sse_rel);
    defer core::spsc_close(up_hits);
    defer {
        state::spsc_discard_framed_rx(snap_ring);
        core::spsc_close(snap_ring);
    };
    defer core::spsc_close(w_stop);
    defer core::spsc_close(telem_ring);

    var cfg = config::EdgeConfig { .. };
    build_retry_test_config(fe_port, bad_port, up_port, cfg);
    var coord = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(coord);
    assert(state::init_coordinator_state(cfg, 1000, coord));
    push_snapshot_wire(coord, snap_ring);

    let up_tid = thread_spawn(mock_upstream_server_worker, MockUpstreamArgs {
        listen_fd:        up_listen,
        stop_ring:        up_stop,
        sse_release_ring: sse_rel,
        hits_ring:        up_hits,
    });
    let w_tid = thread_spawn(dataplane_worker_thread, WorkerThreadArgs {
        listen_fd:  fe_listen,
        snap_ring:  snap_ring,
        stop_ring:  w_stop,
        telem_ring: telem_ring,
        ..
    });

    run_retry_and_chunk_boundary_requests(fe_port, up_hits);
    core::sleep(core::millis(20));
    assert(core::spsc_push(w_stop, 1));
    assert(thread_wait(w_tid));
    assert(core::spsc_push(up_stop, 1));
    assert(thread_wait(up_tid));
    verify_retry_telemetry_counts(telem_ring);
    net::tcp_close(fe_listen);
    net::tcp_close(up_listen);
    print("DATAPLANE_RETRY_OK\n");
}

// ---- Scenario 4: Upstream TLS (`target.use_tls`) + >16 KiB TLS Records -----

struct MockTlsUpArgs {
    listen_fd: i64            = -1,
    stop_ring: core::SpscRing = core::SpscRing { .. },
    hits_ring: core::SpscRing = core::SpscRing { .. },
    cert_pem:  u8[..8192]     = [],
    key_pem:   u8[..4096]     = [],
}

fn tls_send_all_app(fd: i64, ep: tls::TlsEndpoint&, data: const u8[:]) -> bool {
    var off:        i64       = 0;
    var wbuf:       u8[16384] = [0; 16384];
    var idle_iters: i32       = 0;
    while off < data.len && idle_iters < 4000 {
        let nw, wst = tls::tls_endpoint_write_app(ep, data[off..]);
        if wst != tls::TlsBackendStatus.Ok && wst != tls::TlsBackendStatus.WantWrite {
            return false;
        }
        if nw > 0 {
            off += nw;
            idle_iters = 0;
        } else {
            idle_iters += 1;
        }
        for _ in 8 {
            let dn, _ = tls::tls_endpoint_drain_wire(ep, wbuf[..]);
            if dn == 0 { break; }
            guard send_all_blocking(fd, wbuf[..dn]) else { return false; };
        }
    }
    return off == data.len;
}

fn tls_pump_handshake_step(
    fd:       i64,
    ep:       tls::TlsEndpoint&,
    set_cert: bool,
    cert:     const u8[:],
    key:      const u8[:],
) -> bool {
    var wbuf:  u8[16384] = [0; 16384];
    var steps: i32       = 0;
    while !tls::tls_endpoint_is_established(ep) && steps < 4000 {
        let hs = tls::tls_endpoint_step_handshake(ep);
        if set_cert && hs == tls::TlsBackendStatus.NeedSniCredentials {
            let set_st = tls::tls_endpoint_set_server_credentials_pem(ep, cert, key);
            guard set_st == tls::TlsBackendStatus.Ok else { return false; };
            continue;
        }
        if hs != tls::TlsBackendStatus.Ok
            && hs != tls::TlsBackendStatus.WantRead
            && hs != tls::TlsBackendStatus.WantWrite {
            return false;
        }
        for _ in 4 {
            let dn, _ = tls::tls_endpoint_drain_wire(ep, wbuf[..]);
            if dn == 0 { break; }
            guard send_all_blocking(fd, wbuf[..dn]) else { return false; };
        }
        if tls::tls_endpoint_is_established(ep) { break; }
        let rn = net::tcp_recv_nonblocking_slice(fd, wbuf[..]);
        if rn > 0 {
            let _, fst = tls::tls_endpoint_feed_wire(ep, wbuf[..rn]);
            guard fst == tls::TlsBackendStatus.Ok
                || fst == tls::TlsBackendStatus.WantRead else { return false; };
        } else if rn == -2 {
            core::sleep(core::millis(1));
        } else {
            return false;
        }
        steps += 1;
    }
    for _ in 4 {
        let dn, _ = tls::tls_endpoint_drain_wire(ep, wbuf[..]);
        if dn == 0 { break; }
        guard send_all_blocking(fd, wbuf[..dn]) else { return false; };
    }
    return tls::tls_endpoint_is_established(ep);
}

fn send_tls_upstream_reply_and_shutdown(
    fd:      i64,
    ep:      tls::TlsEndpoint&,
    rx_app:  const u8[..65536]&,
    hdr_end: i64,
    cl:      i64,
) {
    if goose_core::contains(rx_app[..hdr_end], "GET /tls-") {
        let ok_hdr = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\ntls-up-ok!";
        let _ = tls_send_all_app(fd, ep, ok_hdr);
    } else {
        var resp: u8[..65536] = [];
        assert(resp.try_append("HTTP/1.1 200 OK\r\nContent-Length: "));
        (cl as u64).format_u64_dec(resp);
        assert(resp.try_append("\r\nConnection: close\r\n\r\n"));
        assert(resp.try_append(rx_app[hdr_end..hdr_end + cl]));
        let _ = tls_send_all_app(fd, ep, resp[..]);
    }
    let _ = tls::tls_endpoint_shutdown(ep);
    var dn_buf: u8[4096] = [0; 4096];
    for _ in 4 {
        let dn, _ = tls::tls_endpoint_drain_wire(ep, dn_buf[..]);
        if dn <= 0 { break; }
        let _ = send_all_blocking(fd, dn_buf[..dn]);
    }
}

fn tls_upstream_pump_read(
    fd:     i64,
    ep:     tls::TlsEndpoint&,
    rx_app: u8[..65536]&,
) -> bool {
    var wbuf: u8[8192] = [0; 8192];
    var pbuf: u8[8192] = [0; 8192];
    let rn = net::tcp_recv_nonblocking_slice(fd, wbuf[..]);
    if rn > 0 {
        let _, _ = tls::tls_endpoint_feed_wire(ep, wbuf[..rn]);
    } else if rn != -2 {
        return false;
    }
    for _ in 8 {
        let an, _ = tls::tls_endpoint_read_app(ep, pbuf[..]);
        if an <= 0 { break; }
        guard rx_app.try_append(pbuf[..an]) else { return false; };
    }
    return true;
}

fn serve_one_tls_upstream_conn(
    fd:   i64,
    cert: const u8[:],
    key:  const u8[:],
    hits: const core::SpscRing&,
) {
    defer net::tcp_close(fd);
    net::tcp_set_nonblocking(fd, true);
    net::tcp_set_nodelay(fd, true);
    var cfg = tls::TlsBackendConfig {
        kind:                   tls::TlsBackendKind.PureGoose,
        min_version:            tls::TlsMinVersion.Tls13,
        is_server:              true,
        defer_sni_credentials:  true,
        use_system_roots:       false,
        enable_session_tickets: false,
        ..
    };
    assert(cfg.alpn_wire.try_set("\x08http/1.1"));
    var ep, st = tls::tls_endpoint_open(cfg);
    guard st == tls::TlsBackendStatus.Ok else { return; };
    defer tls::tls_endpoint_close(ep);
    guard tls_pump_handshake_step(fd, ep, true, cert, key) else { return; };

    var rx_app: u8[..65536] = [];
    var tries:  i32         = 0;
    var hend:   i64         = -1;
    while tries < 4000 {
        guard tls_upstream_pump_read(fd, ep, rx_app) else { return; };
        if hend < 0 {
            hend = goose_core::find(rx_app[..], "\r\n\r\n");
        }
        if hend >= 0 {
            let hdr_end = hend + 4;
            let cl = parse_content_length_simple(rx_app[..hdr_end]);
            if rx_app.len >= hdr_end + cl {
                let _ = core::spsc_push(hits, 1);
                send_tls_upstream_reply_and_shutdown(fd, ep, rx_app, hdr_end, cl);
                return;
            }
        }
        core::sleep(core::millis(1));
        tries += 1;
    }
}

thread_fn mock_tls_upstream_worker(args: MockTlsUpArgs) {
    var stop_val: u64 = 0;
    while !core::spsc_pop(args.stop_ring, stop_val) {
        let fd = net::tcp_accept_nonblocking(args.listen_fd);
        if fd > 0 {
            serve_one_tls_upstream_conn(fd, args.cert_pem[..], args.key_pem[..], args.hits_ring);
        } else {
            core::sleep(core::millis(1));
        }
    }
}

struct EofCloseArgs {
    listen_fd: i64            = -1,
    stop_ring: core::SpscRing = core::SpscRing { .. },
}

thread_fn mock_eof_accept_close_worker(args: EofCloseArgs) {
    var stop_val: u64 = 0;
    while !core::spsc_pop(args.stop_ring, stop_val) {
        let fd = net::tcp_accept_nonblocking(args.listen_fd);
        if fd > 0 {
            net::tcp_close(fd);
        } else {
            core::sleep(core::millis(1));
        }
    }
}

fn tls_client_post_and_recv(
    port:      u16,
    sni_host:  const u8[:],
    trust_der: const u8[:],
    req_bytes: const u8[:],
    out_app:   u8[..65536]&,
) -> bool {
    let fd = connect_client_blocking(port);
    guard fd >= 0 else { return false; };
    defer net::tcp_close(fd);

    let trust, ok_trust = tls::trust_store_alloc();
    guard ok_trust else { return false; };
    defer tls::trust_store_release(trust);
    guard tls::trust_store_add_cert_der(trust, trust_der) else { return false; };
    var cfg = tls::TlsBackendConfig {
        kind:                   tls::TlsBackendKind.PureGoose,
        is_server:              false,
        insecure_skip_verify:   false,
        use_system_roots:       false,
        trust_store:            trust,
        enable_session_tickets: false,
        ..
    };
    guard cfg.server_name.try_set(sni_host) && cfg.alpn_wire.try_set("\x08http/1.1") else { return false; };
    var ep, st = tls::tls_endpoint_open(cfg);
    guard st == tls::TlsBackendStatus.Ok else { return false; };
    defer tls::tls_endpoint_close(ep);
    guard tls_pump_handshake_step(fd, ep, false, "", "") else { return false; };
    guard tls_send_all_app(fd, ep, req_bytes) else { return false; };

    out_app.clear();
    var wbuf:  u8[8192] = [0; 8192];
    var pbuf:  u8[8192] = [0; 8192];
    var tries: i32      = 0;
    while tries < 4000 {
        let rn = net::tcp_recv_nonblocking_slice(fd, wbuf[..]);
        if rn > 0 {
            let _, _ = tls::tls_endpoint_feed_wire(ep, wbuf[..rn]);
        }
        var got_eof = (rn == 0);
        for _ in 8 {
            let an, ast = tls::tls_endpoint_read_app(ep, pbuf[..]);
            if an > 0 {
                guard out_app.try_append(pbuf[..an]) else { return false; };
            } else {
                if ast == tls::TlsBackendStatus.Closed { got_eof = true; }
                break;
            }
        }
        if got_eof {
            return out_app.len > 0;
        }
        if rn == -2 {
            core::sleep(core::millis(1));
        } else if rn < 0 {
            break;
        }
        tries += 1;
    }
    return out_app.len > 0;
}

fn build_upstream_tls_test_config(
    fe_port:  u16,
    bad_port: u16,
    fin_port: u16,
    up_port:  u16,
    out_cfg:  config::EdgeConfig&,
) {
    var cfg_json: u8[>..] = [];
    cfg_json.append("{\"listeners\":[{\"name\":\"https\",\"bind_host\":\"127.0.0.1\",\"bind_port\":");
    goose_core::format_u64_dec(fe_port, cfg_json);
    cfg_json.append(",\"protocol\":\"https\",\"acme_enabled\":true,\"alpn_protocols\":[\"http/1.1\"]}],");
    cfg_json.append("\"acme\":{\"enabled\":true,\"directory_url\":\"https://acme.test/dir\",");
    cfg_json.append("\"contact_email\":\"ops@example.test\",\"storage_dir\":\"build/acme\",");
    cfg_json.append("\"domains\":[\"edge.local\"],\"accept_tos\":true},");
    cfg_json.append("\"control\":{\"bearer_token\":\"0123456789abcdef\"},\"pools\":[");
    cfg_json.append("{\"name\":\"ptls\",\"max_fails\":5,\"timeouts\":{\"connect_ms\":1500,");
    cfg_json.append("\"read_ms\":5000,\"write_ms\":5000,\"idle_ms\":5000},\"targets\":[");
    cfg_json.append("{\"id\":\"tls_bad0\",\"host\":\"127.0.0.1\",\"port\":");
    goose_core::format_u64_dec(bad_port, cfg_json);
    cfg_json.append(",\"use_tls\":true,\"sni_host\":\"tls.upstream.test\"},");
    cfg_json.append("{\"id\":\"tls_good1\",\"host\":\"127.0.0.1\",\"port\":");
    goose_core::format_u64_dec(up_port, cfg_json);
    cfg_json.append(",\"use_tls\":true,\"sni_host\":\"tls.upstream.test\"}]},");
    cfg_json.append("{\"name\":\"ptls_fin\",\"max_fails\":5,\"timeouts\":{\"connect_ms\":2500,");
    cfg_json.append("\"read_ms\":5000,\"write_ms\":2500,\"idle_ms\":5000},\"targets\":[");
    cfg_json.append("{\"id\":\"tls_fin0\",\"host\":\"127.0.0.1\",\"port\":");
    goose_core::format_u64_dec(fin_port, cfg_json);
    cfg_json.append(",\"use_tls\":true,\"sni_host\":\"tls.upstream.test\"},");
    cfg_json.append("{\"id\":\"tls_good1\",\"host\":\"127.0.0.1\",\"port\":");
    goose_core::format_u64_dec(up_port, cfg_json);
    cfg_json.append(",\"use_tls\":true,\"sni_host\":\"tls.upstream.test\"}]},");
    cfg_json.append("{\"name\":\"ptls_echo\",\"max_fails\":5,\"timeouts\":{\"connect_ms\":1500,");
    cfg_json.append("\"read_ms\":5000,\"write_ms\":5000,\"idle_ms\":5000},\"targets\":[");
    cfg_json.append("{\"id\":\"tls_echo1\",\"host\":\"127.0.0.1\",\"port\":");
    goose_core::format_u64_dec(up_port, cfg_json);
    cfg_json.append(",\"use_tls\":true,\"sni_host\":\"tls.upstream.test\"}]}],\"routes\":[");
    cfg_json.append("{\"name\":\"rtls_fin\",\"host\":\"*\",\"path_prefix\":\"/tls-fin-retry\",");
    cfg_json.append("\"pool\":\"ptls_fin\",\"retry_idempotent_on_connect_fail\":1},");
    cfg_json.append("{\"name\":\"rtls_echo\",\"host\":\"*\",\"path_prefix\":\"/tls-echo\",");
    cfg_json.append("\"pool\":\"ptls_echo\",\"max_body_bytes\":65536},");
    cfg_json.append("{\"name\":\"rtls\",\"host\":\"*\",\"path_prefix\":\"/\",\"pool\":\"ptls\",");
    cfg_json.append("\"retry_idempotent_on_connect_fail\":1,\"max_body_bytes\":65536}],");
    cfg_json.append("\"runtime\":{\"workers\":1,\"max_conns_per_worker\":64,\"max_header_bytes\":8192}}");
    assert(config::parse_config_json(cfg_json[..], out_cfg));
    assert(config::validate_config(out_cfg));
}

fn test_upstream_tls_and_large_record() {
    let bad_port, bad_ok = find_refused_port();
    let fin_listen, fin_port, fin_ok = bind_ephemeral_listener();
    let up_listen, up_port, up_ok = bind_ephemeral_listener();
    let fe_listen, fe_port, fe_ok = bind_ephemeral_listener();
    assert(bad_ok && fin_ok && up_ok && fe_ok);

    var fin_stop, ok_fs = core::spsc_init(4);
    var up_stop, ok_us = core::spsc_init(4);
    var up_hits, ok_uh = core::spsc_init(64);
    var snap_ring, ok_sn = core::spsc_init(4096);
    var w_stop, ok_ws = core::spsc_init(4);
    var telem_ring, ok_tl = core::spsc_init(64);
    assert(ok_fs && ok_us && ok_uh && ok_sn && ok_ws && ok_tl);
    defer core::spsc_close(fin_stop);
    defer core::spsc_close(up_stop);
    defer core::spsc_close(up_hits);
    defer {
        state::spsc_discard_framed_rx(snap_ring);
        core::spsc_close(snap_ring);
    };
    defer core::spsc_close(w_stop);
    defer core::spsc_close(telem_ring);

    let root_p: u8[32] = [0x41; 32];
    let fe_p:   u8[32] = [0x42; 32];
    let up_p:   u8[32] = [0x43; 32];
    var ca_der: u8[..2048] = [];
    var fe_der: u8[..4096] = [];
    var up_der: u8[..4096] = [];
    build_p256_cert_der(root_p, root_p, "Edge Test CA", "Edge Test CA", true, "", ca_der);
    build_p256_cert_der(root_p, fe_p, "Edge Test CA", "edge.local", false, "edge.local", fe_der);
    build_p256_cert_der(root_p, up_p, "Edge Test CA", "tls.upstream.test", false, "tls.upstream.test", up_der);

    var fe_cert_pem: u8[>..] = [];
    append_pem_block("CERTIFICATE", fe_der[..], fe_cert_pem);
    var fe_key_pem: u8[>..] = [];
    build_p256_pkcs8_pem(fe_p, fe_key_pem);

    var up_cert_pem: u8[>..] = [];
    append_pem_block("CERTIFICATE", up_der[..], up_cert_pem);
    var up_key_pem: u8[>..] = [];
    build_p256_pkcs8_pem(up_p, up_key_pem);

    var cfg = config::EdgeConfig { .. };
    build_upstream_tls_test_config(fe_port, bad_port, fin_port, up_port, cfg);

    var coord = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(coord);
    assert(state::init_coordinator_state(cfg, 1000, coord));
    var ev_fe = state::AcmeCoordinatorEvent { kind: state::AcmeEventKind.InstallSniCert, .. };
    assert(ev_fe.domain.try_set("edge.local"));
    ev_fe.cert_pem.append(fe_cert_pem[..]);
    ev_fe.key_pem.append(fe_key_pem[..]);
    assert(state::apply_acme_event(coord, ev_fe));
    state::zeroize_acme_event(ev_fe);
    push_snapshot_wire(coord, snap_ring);

    let fin_tid = thread_spawn(mock_eof_accept_close_worker, EofCloseArgs {
        listen_fd: fin_listen,
        stop_ring: fin_stop,
    });
    var tls_up_args = MockTlsUpArgs {
        listen_fd: up_listen,
        stop_ring: up_stop,
        hits_ring: up_hits,
        ..
    };
    assert(tls_up_args.cert_pem.try_set(up_cert_pem[..]));
    assert(tls_up_args.key_pem.try_set(up_key_pem[..]));
    let up_tid = thread_spawn(mock_tls_upstream_worker, tls_up_args);

    var w_args = WorkerThreadArgs {
        listen_fd:  fe_listen,
        snap_ring:  snap_ring,
        stop_ring:  w_stop,
        telem_ring: telem_ring,
        ..
    };
    assert(w_args.upstream_root_der.try_set(ca_der[..]));
    let w_tid = thread_spawn(dataplane_worker_thread, w_args);

    // 1. HTTPS -> TLS upstream retry from closed tls_bad0 -> live tls_good1
    var resp1: u8[..65536] = [];
    let get_req = "GET /tls-up HTTP/1.1\r\nHost: edge.local\r\nConnection: close\r\n\r\n";
    assert(tls_client_post_and_recv(fe_port, "edge.local", ca_der[..], get_req, resp1));
    assert(goose_core::contains(resp1[..], "200 OK") && goose_core::contains(resp1[..], "tls-up-ok!"));

    // 2. Mid-TLS-handshake clean TCP FIN on tls_fin0 retries immediately onto tls_good1
    let t_fin0 = core::monotonic_now();
    var resp_fin: u8[..65536] = [];
    let fin_req = "GET /tls-fin-retry HTTP/1.1\r\nHost: edge.local\r\nConnection: close\r\n\r\n";
    assert(tls_client_post_and_recv(fe_port, "edge.local", ca_der[..], fin_req, resp_fin));
    let fin_ms = core::as_millis(core::duration_since(core::monotonic_now(), t_fin0));
    assert(goose_core::contains(resp_fin[..], "200 OK") && goose_core::contains(resp_fin[..], "tls-up-ok!"));
    assert(fin_ms < 1500);

    // 3. >16 KiB (24576-byte) HTTPS client + TLS upstream round-trip
    var big_req: u8[..65536] = [];
    let p24_hdr = "POST /tls-echo HTTP/1.1\r\nHost: edge.local\r\nContent-Length: 24576\r\nConnection: close\r\n\r\n";
    assert(big_req.try_append(p24_hdr));
    let body_24k: u8[24576] = ['Z'; 24576];
    assert(big_req.try_append(body_24k[..]));
    var resp2: u8[..65536] = [];
    assert(tls_client_post_and_recv(fe_port, "edge.local", ca_der[..], big_req[..], resp2));
    let hend2 = goose_core::find(resp2[..], "\r\n\r\n");
    assert(hend2 >= 0);
    let body_off2 = hend2 + 4;
    assert(resp2.len - body_off2 == 24576);
    assert(resp2[body_off2] == 'Z' && resp2[resp2.len - 1] == 'Z');

    assert(core::spsc_push(w_stop, 1));
    assert(thread_wait(w_tid));
    assert(core::spsc_push(up_stop, 1));
    assert(thread_wait(up_tid));
    assert(core::spsc_push(fin_stop, 1));
    assert(thread_wait(fin_tid));
    net::tcp_close(fe_listen);
    net::tcp_close(up_listen);
    net::tcp_close(fin_listen);
    print("DATAPLANE_UPSTREAM_TLS_OK\n");
}

// ---- Scenario 5: Streamed 103 Early Hints, UntilEof Via, Zero-Spin & Reload

fn accept_blocking_one(listen_fd: i64) -> i64 {
    for _ in 500 {
        let fd = net::tcp_accept_nonblocking(listen_fd);
        if fd > 0 { return fd; }
        core::sleep(core::millis(1));
    }
    return -1;
}

fn test_worker_idle_and_deadline_clamp() {
    let fe_listen, fe_port, fe_ok = bind_ephemeral_listener();
    assert(fe_ok);
    defer net::tcp_close(fe_listen);

    var cfg = config::EdgeConfig { .. };
    init_single_pool_config(fe_port, 9001, false, cfg);
    var coord = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(coord);
    assert(state::init_coordinator_state(cfg, 1000, coord));
    var snap = state::RuntimeSnapshot { .. };
    defer state::zeroize_runtime_snapshot(snap);
    assert(state::build_runtime_snapshot(coord, snap));

    var w = dataplane::WorkerRuntime { .. };
    var dec = dataplane::CoreDecision { .. };
    assert(dataplane::worker_init(w, 0));
    defer dataplane::worker_close(w);

    let cfd = connect_client_blocking(fe_port);
    assert(cfd >= 0);
    defer net::tcp_close(cfd);
    assert(send_all_blocking(cfd, "GET /partial HTTP/1.1\r\nHost: localhost\r\n"));

    let sfd = accept_blocking_one(fe_listen);
    assert(sfd > 0);
    let t_accept = core::as_nanos(core::monotonic_now());
    assert(dataplane::worker_accept_conn(w, snap, sfd, 0, "127.0.0.1", t_accept));

    for _ in 5 {
        let _ = dataplane::worker_step_once(w, snap, dec, 2, core::as_nanos(core::monotonic_now()));
    }
    let t_idle0 = core::monotonic_now();
    let stepped_idle = dataplane::worker_step_once(w, snap, dec, 150, core::as_nanos(t_idle0));
    let idle_ms = core::as_millis(core::duration_since(core::monotonic_now(), t_idle0));
    assert(stepped_idle == 0 && idle_ms >= 100);

    w.conns[0].deadline_ns = core::as_nanos(core::monotonic_now()) + 40000000;
    w.earliest_deadline_ns = w.conns[0].deadline_ns;
    let t_clamp0 = core::monotonic_now();
    let _ = dataplane::worker_step_once(w, snap, dec, 5000, core::as_nanos(t_clamp0));
    let clamp_ms = core::as_millis(core::duration_since(core::monotonic_now(), t_clamp0));
    assert(clamp_ms < 500);
    let _ = dataplane::worker_step_once(w, snap, dec, 10, core::as_nanos(core::monotonic_now()));
    assert(w.active_conn_count == 0);
}

fn test_worker_reload_orphan_and_drain() {
    var cfg = config::EdgeConfig { .. };
    init_single_pool_config(8080, 9001, false, cfg);
    var coord = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(coord);
    assert(state::init_coordinator_state(cfg, 1000, coord));
    var snap2 = state::RuntimeSnapshot { .. };
    defer state::zeroize_runtime_snapshot(snap2);
    assert(state::build_runtime_snapshot(coord, snap2));
    snap2.config_version = 2;
    assert(snap2.pools[0].target_ids[0].try_set("t1"));

    var w = dataplane::WorkerRuntime { .. };
    var dec = dataplane::CoreDecision { .. };
    assert(dataplane::worker_init(w, 0));
    defer dataplane::worker_close(w);

    // 1. Target shift 1 -> 0 preserves live count; missing target orphans slot safely.
    w.conns.push(dataplane::ConnSlot {
        in_use:                true,
        stage:                 dataplane::ConnStage.RelayBody,
        pool_idx:              0,
        target_idx:            1,
        route_idx:             0,
        counted_target_active: true,
        ..
    });
    assert(w.conns[0].pool_name.try_set("up"));
    assert(w.conns[0].target_id.try_set("t1"));
    assert(w.conns[0].route_name.try_set("root"));
    w.target_active_conns[0][1] = 1;
    dataplane::worker_reconcile_snapshot(w, snap2);
    assert(w.conns[0].target_idx == 0 && !w.conns[0].indices_orphaned);
    assert(dataplane::worker_live_target_conns(w, 0, 0) == 1);
    assert(dataplane::worker_live_target_conns(w, 0, 1) == 0);

    // 2. Deleting target while slots sit in SendUpstreamHead & UpstreamTlsHandshake must never OOB.
    let sink_l, sink_p, sink_ok = bind_ephemeral_listener();
    let cl_l, cl_p, cl_ok = bind_ephemeral_listener();
    assert(sink_ok && cl_ok);
    defer net::tcp_close(sink_l);
    defer net::tcp_close(cl_l);

    let c_app = connect_client_blocking(cl_p);
    let c_srv = accept_blocking_one(cl_l);
    let u_cli = connect_client_blocking(sink_p);
    let u_srv = accept_blocking_one(sink_l);
    assert(c_app >= 0 && c_srv > 0 && u_cli >= 0 && u_srv > 0);
    defer net::tcp_close(c_app);
    defer net::tcp_close(u_srv);
    let _ = net::tcp_set_nonblocking(c_srv, true);
    let _ = net::tcp_set_nonblocking(u_cli, true);

    w.conns.clear();
    w.free_slots.clear();
    let bi_orphan = w.h1_bufs.len as i32;
    w.h1_bufs.push(dataplane::H1ConnBufs { .. });
    w.conns.push(dataplane::ConnSlot {
        in_use:                true,
        in_ready_queue:        true,
        stage:                 dataplane::ConnStage.SendUpstreamHead,
        client_fd:             c_srv,
        upstream_fd:           u_cli,
        h1_buf_idx:            bi_orphan,
        upstream_writable:     true,
        pool_idx:              0,
        target_idx:            0,
        route_idx:             0,
        counted_target_active: true,
        deadline_ns:           9999999999999999,
        ..
    });
    w.ready_conns.push(0);
    assert(w.h1_bufs[bi_orphan as i64].upstream_tx.try_append("GET /orphaned HTTP/1.1\r\n\r\n"));
    assert(w.conns[0].pool_name.try_set("up") && w.conns[0].target_id.try_set("deleted_t0"));
    w.active_conn_count = 1;
    snap2.config_version = 3;
    dataplane::worker_reconcile_snapshot(w, snap2);
    assert(w.conns[0].indices_orphaned && w.conns[0].pool_idx == -1);
    let _ = dataplane::worker_step_once(w, snap2, dec, 2, core::as_nanos(core::monotonic_now()));
    assert(w.conns[0].stage == dataplane::ConnStage.RelayBody);
    assert(!w.conns[0].in_use || dataplane::worker_live_target_conns(w, 0, 0) == 0);
}

fn step_worker_n_ticks(
    w:     dataplane::WorkerRuntime&,
    snap:  state::RuntimeSnapshot&,
    dec:   dataplane::CoreDecision&,
    ticks: i32,
) {
    for _ in ticks {
        let _ = dataplane::worker_step_once(w, snap, dec, 2, core::as_nanos(core::monotonic_now()));
    }
}

fn step_worker_until_stage(
    w:     dataplane::WorkerRuntime&,
    snap:  state::RuntimeSnapshot&,
    dec:   dataplane::CoreDecision&,
    stage: dataplane::ConnStage,
) {
    for _ in 400 {
        let _ = dataplane::worker_step_once(w, snap, dec, 2, core::as_nanos(core::monotonic_now()));
        if w.conns[0].stage == stage {
            return;
        }
    }
}

fn step_worker_past_client_head(
    w:    dataplane::WorkerRuntime&,
    snap: state::RuntimeSnapshot&,
    dec:  dataplane::CoreDecision&,
) {
    for _ in 400 {
        let _ = dataplane::worker_step_once(w, snap, dec, 2, core::as_nanos(core::monotonic_now()));
        let st = w.conns[0].stage;
        if st == dataplane::ConnStage.ConnectUpstream || st == dataplane::ConnStage.RelayBody {
            return;
        }
    }
}

fn test_orphaned_tls_handshake_no_oob() {
    let up_l, up_p, up_ok = bind_ephemeral_listener();
    let cl_l, cl_p, cl_ok = bind_ephemeral_listener();
    assert(up_ok && cl_ok);
    defer net::tcp_close(up_l);
    defer net::tcp_close(cl_l);

    let root_p:   u8[32] = [0x71; 32];
    let up_key_b: u8[32] = [0x72; 32];
    var ca_der: u8[..2048] = [];
    var up_der: u8[..4096] = [];
    build_p256_cert_der(root_p, root_p, "Orphan CA", "Orphan CA", true, "", ca_der);
    build_p256_cert_der(root_p, up_key_b, "Orphan CA", "orphan.test", false, "orphan.test", up_der);
    var up_cert_pem: u8[>..] = [];
    append_pem_block("CERTIFICATE", up_der[..], up_cert_pem);
    var up_key_pem: u8[>..] = [];
    build_p256_pkcs8_pem(up_key_b, up_key_pem);

    var up_stop, ok_us = core::spsc_init(4);
    var up_hits, ok_uh = core::spsc_init(8);
    assert(ok_us && ok_uh);
    defer core::spsc_close(up_stop);
    defer core::spsc_close(up_hits);
    var up_args = MockTlsUpArgs { listen_fd: up_l, stop_ring: up_stop, hits_ring: up_hits, .. };
    assert(up_args.cert_pem.try_set(up_cert_pem[..]) && up_args.key_pem.try_set(up_key_pem[..]));
    let up_tid = thread_spawn(mock_tls_upstream_worker, up_args);

    var cfg = config::EdgeConfig { .. };
    init_single_pool_config(cl_p, up_p, false, cfg);
    var coord = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(coord);
    assert(state::init_coordinator_state(cfg, 1000, coord));
    var snap = state::RuntimeSnapshot { .. };
    defer state::zeroize_runtime_snapshot(snap);
    assert(state::build_runtime_snapshot(coord, snap));

    let c_app = connect_client_blocking(cl_p);
    let c_srv = accept_blocking_one(cl_l);
    let u_cli = connect_client_blocking(up_p);
    assert(c_app >= 0 && c_srv > 0 && u_cli >= 0);
    defer net::tcp_close(c_app);
    let _ = net::tcp_set_nonblocking(c_srv, true);
    let _ = net::tcp_set_nonblocking(u_cli, true);

    var w = dataplane::WorkerRuntime { .. };
    var dec = dataplane::CoreDecision { .. };
    assert(dataplane::worker_init(w, 0));
    defer dataplane::worker_close(w);
    let ts, ok_ts = tls::trust_store_alloc();
    assert(ok_ts);
    w.upstream_trust_store = ts;
    assert(tls::trust_store_add_cert_der(w.upstream_trust_store, ca_der[..]));

    var ucfg = tls::TlsBackendConfig {
        kind:                   tls::TlsBackendKind.PureGoose, min_version: tls::TlsMinVersion.Tls13,
        is_server:              false, use_system_roots: false, trust_store: w.upstream_trust_store,
        enable_session_tickets: false, ..
    };
    assert(ucfg.server_name.try_set("orphan.test") && ucfg.alpn_wire.try_set("\x08http/1.1"));
    let uep, ust = tls::tls_endpoint_open(ucfg);
    assert(ust == tls::TlsBackendStatus.Ok);

    let bi_otls = w.h1_bufs.len as i32;
    w.h1_bufs.push(dataplane::H1ConnBufs { .. });
    let ti_otls = w.tls_bufs.len as i32;
    w.tls_bufs.push(dataplane::TlsSideBufs { .. });
    w.conns.push(dataplane::ConnSlot {
        in_use:               true,
        in_ready_queue:       true,
        stage:                dataplane::ConnStage.UpstreamTlsHandshake,
        client_fd:            c_srv,
        upstream_fd:          u_cli,
        h1_buf_idx:           bi_otls,
        upstream_tls_buf_idx: ti_otls,
        has_upstream_tls:     true,
        upstream_tls:         uep,
        upstream_use_tls:     true,
        upstream_writable:    true,
        pool_idx:             0,
        target_idx:           0,
        route_idx:            0,
        deadline_ns:          core::as_nanos(core::monotonic_now()) + 3000000000,
        ..
    });
    w.ready_conns.push(0);
    assert(w.conns[0].pool_name.try_set("up") && w.conns[0].target_id.try_set("deleted_t0"));
    w.active_conn_count = 1;
    snap.config_version = 2;
    dataplane::worker_reconcile_snapshot(w, snap);
    assert(w.conns[0].indices_orphaned && w.conns[0].pool_idx == -1);
    step_worker_until_stage(w, snap, dec, dataplane::ConnStage.RelayBody);
    assert(w.conns[0].stage == dataplane::ConnStage.RelayBody);
    dataplane::worker_close(w);
    assert(core::spsc_push(up_stop, 1));
    assert(thread_wait(up_tid));
}

struct Client24kPostArgs {
    port:      u16        = 0,
    trust_der: u8[..2048] = [],
}

thread_fn https_24k_post_sender_thread(args: Client24kPostArgs) {
    var big_req: u8[..65536] = [];
    let hdr = "POST /big24 HTTP/1.1\r\nHost: a.example.test\r\nContent-Length: 24576\r\nConnection: close\r\n\r\n";
    assert(big_req.try_append(hdr));
    let body_24k: u8[24576] = ['B'; 24576];
    assert(big_req.try_append(body_24k[..]));
    var dummy_resp: u8[..65536] = [];
    let _ = tls_client_post_and_recv(
        args.port, "a.example.test", args.trust_der[..], big_req[..], dummy_resp,
    );
}

fn verify_streaming_deadline_advances_once() {
    let cl_l, cl_p, cl_ok = bind_ephemeral_listener();
    let up_l, up_p, up_ok = bind_ephemeral_listener();
    assert(cl_ok && up_ok);
    defer net::tcp_close(cl_l);
    defer net::tcp_close(up_l);

    var cfg = config::EdgeConfig { .. };
    init_single_pool_config(cl_p, up_p, false, cfg);
    var coord = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(coord);
    assert(state::init_coordinator_state(cfg, 1000, coord));
    var snap = state::RuntimeSnapshot { .. };
    defer state::zeroize_runtime_snapshot(snap);
    assert(state::build_runtime_snapshot(coord, snap));

    let c_app = connect_client_blocking(cl_p);
    let c_srv = accept_blocking_one(cl_l);
    let u_cli = connect_client_blocking(up_p);
    let u_srv = accept_blocking_one(up_l);
    assert(c_app >= 0 && c_srv > 0 && u_cli >= 0 && u_srv > 0);
    defer net::tcp_close(c_app);
    defer net::tcp_close(u_srv);
    let _ = net::tcp_set_nonblocking(c_app, true);
    let _ = net::tcp_set_nonblocking(u_cli, true);

    var w = dataplane::WorkerRuntime { .. };
    var dec = dataplane::CoreDecision { .. };
    assert(dataplane::worker_init(w, 0));
    defer dataplane::worker_close(w);
    assert(dataplane::worker_accept_conn(
        w, snap, c_srv, 0, "127.0.0.1", core::as_nanos(core::monotonic_now()),
    ));
    w.conns[0].stage = dataplane::ConnStage.RelayBody;
    w.conns[0].upstream_fd = u_cli;
    w.conns[0].pool_idx = 0;
    w.conns[0].target_idx = 0;
    w.conns[0].route_idx = 0;
    w.conns[0].resp_head_parsed = true;
    w.conns[0].resp_head_sent = true;
    if w.conns[0].h1_buf_idx < 0 {
        w.conns[0].h1_buf_idx = w.h1_bufs.len as i32;
        w.h1_bufs.push(dataplane::H1ConnBufs { .. });
    }
    let ri_dl = w.relay_bufs.len as i32;
    w.relay_bufs.push(proxy::relay_init(
        proxy::StreamBodyMode.FixedLength, 0, proxy::StreamBodyMode.Chunked, 0,
    ));
    w.conns[0].relay_buf_idx = ri_dl;
    w.conns[0].req_mode = proxy::StreamBodyMode.FixedLength;
    w.conns[0].req_done = true;
    w.conns[0].resp_mode = proxy::StreamBodyMode.Chunked;
    let old_dl: u64 = 1000000000;
    w.conns[0].deadline_ns = old_dl;
    w.conns[0].upstream_writable = true;

    let _ = dataplane::worker_step_once(w, snap, dec, 1, 1000);
    assert(send_all_blocking(u_srv, "5\r\nhello\r\n"));
    core::sleep(core::millis(5));
    let _ = dataplane::worker_step_once(w, snap, dec, 10, 500000000);
    let bi_dl = w.conns[0].h1_buf_idx as i64;
    assert(bi_dl >= 0 && w.h1_bufs[bi_dl].client_tx.len == 0 && w.h1_bufs[bi_dl].upstream_rx.len == 0);
    assert(w.conns[0].deadline_ns > old_dl);
    var app_rx: u8[..131072] = [];
    assert(recv_until_pattern(c_app, app_rx, "hello"));
}

fn test_https_24k_no_spin_and_streaming_deadline() {
    verify_streaming_deadline_advances_once();

    let fe_l, fe_p, fe_ok = bind_ephemeral_listener();
    let up_l, up_p, up_ok = bind_ephemeral_listener();
    assert(fe_ok && up_ok);
    defer net::tcp_close(fe_l);
    defer net::tcp_close(up_l);

    let root_p:   u8[32] = [0x61; 32];
    let fe_p_key: u8[32] = [0x62; 32];
    var ca_der: u8[..2048] = [];
    var fe_der: u8[..4096] = [];
    build_p256_cert_der(root_p, root_p, "Edge Spin CA", "Edge Spin CA", true, "", ca_der);
    build_p256_cert_der(
        root_p, fe_p_key, "Edge Spin CA", "a.example.test", false, "a.example.test", fe_der,
    );
    var fe_cert_pem: u8[>..] = [];
    append_pem_block("CERTIFICATE", fe_der[..], fe_cert_pem);
    var fe_key_pem: u8[>..] = [];
    build_p256_pkcs8_pem(fe_p_key, fe_key_pem);

    var cfg = config::EdgeConfig { .. };
    init_single_pool_config(fe_p, up_p, true, cfg);
    var coord = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(coord);
    assert(state::init_coordinator_state(cfg, 1000, coord));
    var ev_fe = state::AcmeCoordinatorEvent { kind: state::AcmeEventKind.InstallSniCert, .. };
    assert(ev_fe.domain.try_set("a.example.test"));
    ev_fe.cert_pem.append(fe_cert_pem[..]);
    ev_fe.key_pem.append(fe_key_pem[..]);
    assert(state::apply_acme_event(coord, ev_fe));
    state::zeroize_acme_event(ev_fe);

    var snap = state::RuntimeSnapshot { .. };
    defer state::zeroize_runtime_snapshot(snap);
    assert(state::build_runtime_snapshot(coord, snap));

    var w = dataplane::WorkerRuntime { .. };
    var dec = dataplane::CoreDecision { .. };
    assert(dataplane::worker_init(w, 0));
    defer dataplane::worker_close(w);

    var cargs = Client24kPostArgs { port: fe_p, .. };
    assert(cargs.trust_der.try_set(ca_der[..]));
    let ctid = thread_spawn(https_24k_post_sender_thread, cargs);

    let sfd = accept_blocking_one(fe_l);
    assert(sfd > 0);
    assert(dataplane::worker_accept_conn(w, snap, sfd, 0, "127.0.0.1", core::as_nanos(core::monotonic_now())));
    step_worker_past_client_head(w, snap, dec);
    let up_srv = accept_blocking_one(up_l);
    assert(up_srv > 0);
    defer net::tcp_close(up_srv);

    step_worker_n_ticks(w, snap, dec, 20);
    assert(!dataplane::conn_slot_has_pending_local_work(w, w.conns[0]));
    var pw = dataplane::WorkerRuntime { .. };
    pw.h1_bufs.push(dataplane::H1ConnBufs { .. });
    assert(pw.h1_bufs[0].upstream_tx.try_append("POST /x HTTP/1.1\r\n\r\n"));
    var probe_slot = dataplane::ConnSlot {
        in_use:             true,
        stage:              dataplane::ConnStage.SendUpstreamHead,
        upstream_fd:        1,
        h1_buf_idx:         0,
        has_client_tls:     true,
        client_tls_more_in: true,
        ..
    };
    assert(!dataplane::conn_slot_has_pending_local_work(pw, probe_slot));

    let t_idle0 = core::monotonic_now();
    let stepped = dataplane::worker_step_once(w, snap, dec, 150, core::as_nanos(t_idle0));
    let idle_ms = core::as_millis(core::duration_since(core::monotonic_now(), t_idle0));
    assert(stepped == 0 && idle_ms >= 100);

    let _ = dataplane::worker_step_once(w, snap, dec, 1, w.conns[0].deadline_ns + 1000);
    assert(thread_wait(ctid));
}

fn verify_saturated_48k_relay_drain() {
    let cl_l, cl_p, cl_ok = bind_ephemeral_listener();
    let up_l, up_p, up_ok = bind_ephemeral_listener();
    assert(cl_ok && up_ok);
    defer net::tcp_close(cl_l);
    defer net::tcp_close(up_l);

    var cfg = config::EdgeConfig { .. };
    init_single_pool_config(cl_p, up_p, false, cfg);
    var coord = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(coord);
    assert(state::init_coordinator_state(cfg, 1000, coord));
    var snap = state::RuntimeSnapshot { .. };
    defer state::zeroize_runtime_snapshot(snap);
    assert(state::build_runtime_snapshot(coord, snap));

    let c_app = connect_client_blocking(cl_p);
    let c_srv = accept_blocking_one(cl_l);
    let u_cli = connect_client_blocking(up_p);
    let u_srv = accept_blocking_one(up_l);
    assert(c_app >= 0 && c_srv > 0 && u_cli >= 0 && u_srv > 0);
    defer net::tcp_close(c_app);
    defer net::tcp_close(u_srv);
    let _ = net::tcp_set_nonblocking(u_cli, true);

    var w = dataplane::WorkerRuntime { .. };
    var dec = dataplane::CoreDecision { .. };
    assert(dataplane::worker_init(w, 0));
    defer dataplane::worker_close(w);
    assert(dataplane::worker_accept_conn(
        w, snap, c_srv, 0, "127.0.0.1", core::as_nanos(core::monotonic_now()),
    ));

    let blk16: u8[16384] = ['Q'; 16384];
    if w.conns[0].h1_buf_idx < 0 {
        w.conns[0].h1_buf_idx = w.h1_bufs.len as i32;
        w.h1_bufs.push(dataplane::H1ConnBufs { .. });
    }
    let bi_sat = w.conns[0].h1_buf_idx as i64;
    let ri_sat = w.relay_bufs.len;
    w.relay_bufs.push(proxy::relay_init(
        proxy::StreamBodyMode.FixedLength, 32768, proxy::StreamBodyMode.UntilEof, 0,
    ));
    w.conns[0].stage = dataplane::ConnStage.RelayBody;
    w.conns[0].upstream_fd = u_cli;
    w.conns[0].upstream_writable = true;
    w.conns[0].pool_idx = 0;
    w.conns[0].target_idx = 0;
    w.conns[0].route_idx = 0;
    w.conns[0].relay_buf_idx = ri_sat as i32;
    w.conns[0].req_mode = proxy::StreamBodyMode.FixedLength;
    w.conns[0].req_remaining = 32768;
    w.conns[0].resp_mode = proxy::StreamBodyMode.UntilEof;
    assert(w.h1_bufs[bi_sat].upstream_tx.try_append(blk16[..]));
    let acc16, ok_f16 = proxy::relay_feed_client(w.relay_bufs[ri_sat], blk16[..]);
    assert(ok_f16 && acc16 == 16384);
    assert(w.h1_bufs[bi_sat].client_rx.try_append(blk16[..]));

    step_worker_n_ticks(w, snap, dec, 10);
    assert(w.relay_bufs[ri_sat].req_done && w.h1_bufs[bi_sat].upstream_tx.len == 0 && w.h1_bufs[bi_sat].client_rx.len == 0);
    assert(proxy::relay_drain_to_upstream(w.relay_bufs[ri_sat]).len == 0);
    var up_got: u8[..131072] = [];
    assert(recv_exact_into(u_srv, up_got, 49152));
}

fn test_poll_interest_and_backpressure_wakeup() {
    var pw = dataplane::WorkerRuntime { .. };
    var probe = dataplane::ConnSlot {
        in_use:             true,
        stage:              dataplane::ConnStage.ConnectUpstream,
        upstream_fd:        1,
        has_client_tls:     true,
        client_tls_more_in: true,
        ..
    };
    assert(dataplane::desired_client_poll_interest(pw, probe) == core::PollInterest.None);
    probe.stage = dataplane::ConnStage.UpstreamTlsHandshake;
    assert(dataplane::desired_client_poll_interest(pw, probe) == core::PollInterest.None);
    probe.stage = dataplane::ConnStage.SendUpstreamHead;
    assert(dataplane::desired_client_poll_interest(pw, probe) == core::PollInterest.None);
    assert(!dataplane::conn_slot_has_pending_local_work(pw, probe));
    probe.stage = dataplane::ConnStage.KeepAliveIdle;
    assert(dataplane::desired_client_poll_interest(pw, probe) == core::PollInterest.Read);
    assert(dataplane::conn_slot_has_pending_local_work(pw, probe));

    pw.relay_bufs.push(proxy::relay_init(
        proxy::StreamBodyMode.FixedLength, 64, proxy::StreamBodyMode.FixedLength, 64,
    ));
    var s_bp = dataplane::ConnSlot {
        in_use:        true,
        stage:         dataplane::ConnStage.RelayBody,
        relay_buf_idx: 0,
        req_mode:      proxy::StreamBodyMode.FixedLength,
        resp_mode:     proxy::StreamBodyMode.FixedLength,
        ..
    };
    let p64: u8[64] = ['R'; 64];
    let ac, ok_c = proxy::relay_feed_client(pw.relay_bufs[0], p64[..]);
    assert(ok_c && ac == 64 && dataplane::conn_slot_has_pending_local_work(pw, s_bp));
    let _ = proxy::relay_advance_upstream(pw.relay_bufs[0], 64);
    assert(!dataplane::conn_slot_has_pending_local_work(pw, s_bp));

    let au, ok_u = proxy::relay_feed_upstream(pw.relay_bufs[0], p64[..]);
    assert(ok_u && au == 64 && dataplane::conn_slot_has_pending_local_work(pw, s_bp));
    s_bp.stage = dataplane::ConnStage.WsTunnel;
    assert(dataplane::conn_slot_has_pending_local_work(pw, s_bp));

    verify_saturated_48k_relay_drain();
}

fn test_stream_1xx_eof_via_and_idle_timeout() {
    test_worker_idle_and_deadline_clamp();
    test_worker_reload_orphan_and_drain();
    test_orphaned_tls_handshake_no_oob();
    test_https_24k_no_spin_and_streaming_deadline();
    test_poll_interest_and_backpressure_wakeup();

    let up_listen, up_port, up_ok = bind_ephemeral_listener();
    let fe_listen, fe_port, fe_ok = bind_ephemeral_listener();
    assert(up_ok && fe_ok);

    var up_stop, ok_us = core::spsc_init(4);
    var hints_rel, ok_hr = core::spsc_init(4);
    var up_hits, ok_uh = core::spsc_init(64);
    var snap_ring, ok_sn = core::spsc_init(4096);
    var w_stop, ok_ws = core::spsc_init(4);
    var telem_ring, ok_tl = core::spsc_init(64);
    assert(ok_us && ok_hr && ok_uh && ok_sn && ok_ws && ok_tl);
    defer core::spsc_close(up_stop);
    defer core::spsc_close(hints_rel);
    defer core::spsc_close(up_hits);
    defer {
        state::spsc_discard_framed_rx(snap_ring);
        core::spsc_close(snap_ring);
    };
    defer core::spsc_close(w_stop);
    defer core::spsc_close(telem_ring);

    var cfg = config::EdgeConfig { .. };
    init_single_pool_config(fe_port, up_port, false, cfg);
    assert(cfg.runtime.via_pseudonym.try_set("custom-via"));
    var coord = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(coord);
    assert(state::init_coordinator_state(cfg, 1000, coord));
    push_snapshot_wire(coord, snap_ring);

    let up_tid = thread_spawn(mock_upstream_server_worker, MockUpstreamArgs {
        listen_fd:        up_listen,
        stop_ring:        up_stop,
        sse_release_ring: hints_rel,
        hits_ring:        up_hits,
    });
    let w_tid = thread_spawn(dataplane_worker_thread, WorkerThreadArgs {
        listen_fd:  fe_listen,
        snap_ring:  snap_ring,
        stop_ring:  w_stop,
        telem_ring: telem_ring,
        ..
    });

    // 1. Live streamed 103 Early Hints arrives BEFORE upstream releases final 200 OK!
    let c1 = connect_client_blocking(fe_port);
    assert(c1 >= 0);
    assert(send_all_blocking(c1, "GET /hints HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"));
    var b1: u8[..131072] = [];
    assert(recv_until_pattern(c1, b1, "Link: </app.css>; rel=preload"));
    assert(goose_core::contains(b1[..], "103 Early Hints"));
    assert(!goose_core::contains(b1[..], "hints-end"));
    assert(core::spsc_push(hints_rel, 1));
    assert(recv_until_pattern(c1, b1, "hints-end"));
    assert(goose_core::contains(b1[..], "Via: 1.1 custom-via"));
    net::tcp_close(c1);

    // 2. UntilEof upstream response emits configured Via header consistently.
    let c2 = connect_client_blocking(fe_port);
    assert(c2 >= 0);
    assert(send_all_blocking(c2, "GET /eof HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n"));
    var b2: u8[..131072] = [];
    assert(recv_until_pattern(c2, b2, "eof-body"));
    assert(goose_core::contains(b2[..], "Via: 1.1 custom-via"));
    net::tcp_close(c2);

    // 3. Draining snapshot returns 503 Service Unavailable without leaking active_conns.
    coord.is_draining = true;
    coord.config_version += 1;
    push_snapshot_wire(coord, snap_ring);
    core::sleep(core::millis(20));
    let c3 = connect_client_blocking(fe_port);
    assert(c3 >= 0);
    assert(send_all_blocking(c3, "GET /after-drain HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"));
    var b3: u8[..131072] = [];
    assert(recv_until_pattern(c3, b3, "503 Service Unavailable"));
    net::tcp_close(c3);

    assert(core::spsc_push(w_stop, 1));
    assert(thread_wait(w_tid));
    assert(core::spsc_push(up_stop, 1));
    assert(thread_wait(up_tid));
    net::tcp_close(fe_listen);
    net::tcp_close(up_listen);
    print("DATAPLANE_STREAM_BOUNDARY_OK\n");
}

fn main() {
    test_multiplex_sse_ws_keepalive();
    test_tls_sni_multicert();
    test_retry_and_telemetry();
    test_upstream_tls_and_large_record();
    test_stream_1xx_eof_via_and_idle_timeout();
}
