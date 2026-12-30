// SPDX-License-Identifier: Apache-2.0
// RUN: goose build --offline -O0 --cc gcc %s -o %t.exe
// RUN: %t.exe | %FileCheck %s
// CHECK: DATAPLANE_H3_MULTIPLEX_OK

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import cli from "Lemon4ksan/goose-cli@v0.1.0";
import goose_path from "Lemon4ksan/goose-path@v0.1.0";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import edge from "../..";

namespace core = wing_core;
namespace fingerprint = wing_fingerprint;
namespace http = wing_http;
namespace http3 = wing_http3;
namespace net = wing_net;
namespace quic = wing_quic;
namespace quic_internal = wing_quic_internal;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

const H3_TEST_POST_LEN:     i64 = 66560;
const H3_TEST_BIG_RESP_LEN: i64 = 327680;
const H3_BIG_HDR_LEN:       i64 = 8500;
const H3_TAG_SSE_OPEN:      u32 = 1;
const H3_TAG_SSE_FREE:      u32 = 2;
const H3_TAG_STOP:          u32 = 3;
const H3_TAG_QUERY:         u32 = 4;
const H3_TAG_IDLE_CHK:      u32 = 5;
const H3_TAG_FINAL:         u32 = 6;
const H3_TAG_TELEM:         u32 = 7;
const H3_TAG_RETRY_CHK:     u32 = 8;
const H3_TAG_INFLIGHT:      u32 = 9;
const H3_TAG_RST_KILL:      u32 = 10;
const H3_TAG_RST_ACK:       u32 = 11;
const H3_TAG_RST_CHK:       u32 = 12;
const H3_TAG_P0_TOTAL:      u32 = 13;
const H3_TAG_ALOG_CHK:      u32 = 14;
const H3_TAG_H3_COUNT:      u32 = 15;
const H3_TAG_IP_COUNT:      u32 = 16;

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
    if needs_pad { assert(out.try_push(0x00)); }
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

inline fn pattern_byte_at(idx: i64) -> u8 {
    return ((idx * 131 + 17) & 0xFF) as u8;
}

fn wait_deadline_ns(ms: u64 = 5000) -> u64 {
    return core::as_nanos(core::monotonic_now()) + (ms * 1000000);
}

fn send_all_tcp_nb(fd: i64, data: const u8[:]) -> bool {
    var off: i64 = 0;
    let dl = wait_deadline_ns(3000);
    while off < data.len && core::as_nanos(core::monotonic_now()) < dl {
        let n = net::tcp_send(fd, data[off..]);
        if n > 0 { off += n; continue; }
        if n == -2 { core::sleep(core::millis(1)); continue; }
        return false;
    }
    return off == data.len;
}

// ---- Mock HTTP/1.1 Upstream Server ----------------------------------------

enum MockConnMode {
    ReadHead,
    ReadClBody,
    ReadChunkedBody,
    WriteReply,
    WriteKeepAlive,
    ChunkedDrip2,
    Early103Then200,
    StreamBigResp,
    SseHold,
    SseWaitDone,
    Closing,
}

struct MockUpstreamConn {
    in_use:        bool         = false,
    fd:            i64          = -1,
    mode:          MockConnMode = MockConnMode.ReadHead,
    rx:            u8[..81920]  = [],
    tx_off:        i64          = 0,
    body_start:    i64          = 0,
    chunk_cursor:  i64          = 0,
    cl_need:       i64          = 0,
    body_seen:     i64          = 0,
    body_verified: bool         = true,
    big_hdr_len:   i64          = 0,
    delay_ns:      u64          = 0,
    big_sent:      i64          = 0,
    ka_reqs:       i64          = 0,
    ka_chunked:    bool         = false,
    chunk_need:    i64          = H3_TEST_POST_LEN,
    is_rst_prime:  bool         = false,
    tx:            u8[..16384]  = [],
}

struct MockServerArgs {
    listen_fd:   i64            = -1,
    rst_fd:      i64            = -1,
    sse_open_tx: core::SpscRing = core::SpscRing {},
    sse_free_rx: core::SpscRing = core::SpscRing {},
    rst_kill_rx: core::SpscRing = core::SpscRing {},
    rst_ack_tx:  core::SpscRing = core::SpscRing {},
    stop_rx:     core::SpscRing = core::SpscRing {},
}

struct MockUpstreamServer {
    listen_fd:    i64                   = -1,
    rst_fd:       i64                   = -1,
    sse_open_tx:  core::SpscRing        = core::SpscRing {},
    sse_free_rx:  core::SpscRing        = core::SpscRing {},
    rst_kill_rx:  core::SpscRing        = core::SpscRing {},
    rst_ack_tx:   core::SpscRing        = core::SpscRing {},
    stop_rx:      core::SpscRing        = core::SpscRing {},
    sse_released: bool                  = false,
    conns:        MockUpstreamConn[>..] = [],
}

fn reset_mock_conn(c: MockUpstreamConn&) {
    if c.fd >= 0 { net::tcp_close(c.fd); }
    c.in_use = false;
    c.fd = -1;
    c.mode = MockConnMode.ReadHead;
    c.rx.clear();
    c.tx.clear();
    c.tx_off = 0;
    c.body_start = 0;
    c.chunk_cursor = 0;
    c.cl_need = 0;
    c.body_seen = 0;
    c.body_verified = true;
    c.big_hdr_len = 0;
    c.delay_ns = 0;
    c.big_sent = 0;
    c.ka_reqs = 0;
    c.ka_chunked = false;
    c.chunk_need = H3_TEST_POST_LEN;
    c.is_rst_prime = false;
}

fn inspect_req_headers_meta(
    head:        const u8[:],
    out_cl:      i64&,
    out_chunked: bool&,
    out_big_len: i64&,
) {
    out_cl = -1;
    out_chunked = false;
    out_big_len = 0;
    var off: i64 = 0;
    let first_line = goose_core::find(head, "\r\n");
    guard first_line >= 0 else { return; }
    off = first_line + 2;
    while off < head.len {
        let rel = goose_core::find(head[off..], "\r\n");
        let end = if rel >= 0 { off + rel } else { head.len };
        let line = head[off..end];
        let name, val, ok = line.split_once_byte(':');
        if ok {
            let nm = name.trim_lws();
            let vl = val.trim_lws();
            if nm.eq_ascii_fold("content-length") {
                let n_u, ok_n = vl.parse_u64_dec();
                if ok_n { out_cl = n_u as i64; }
            } else if nm.eq_ascii_fold("transfer-encoding") && vl.contains_fold("chunked") {
                out_chunked = true;
            } else if nm.eq_ascii_fold("x-big-req") {
                out_big_len = vl.len;
            }
        }
        if rel < 0 { break; }
        off = end + 2;
    }
}

fn queue_mock_big_resp_headers(c: MockUpstreamConn&) {
    c.tx.clear();
    c.tx_off = 0;
    assert(c.tx.try_append("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"));
    assert(c.tx.try_append("Connection: X-Secret-Hop\r\n"));
    assert(c.tx.try_append("Location:   https://edge.local/big-redirect  \r\n"));
    assert(c.tx.try_append("X-Secret-Hop: scrub-me\r\nX-Big-Req-Len: "));
    c.big_hdr_len.format_i64_dec(c.tx);
    assert(c.tx.try_append("\r\nX-Big-Resp: "));
    for _ in H3_BIG_HDR_LEN {
        assert(c.tx.try_push('q'));
    }
    assert(c.tx.try_append("\r\nContent-Length: 7\r\n\r\nbighead"));
    c.mode = MockConnMode.WriteReply;
}

fn step_mock_read_head(srv: MockUpstreamServer&, c: MockUpstreamConn&) {
    let hdr_end = goose_core::fast_find_crlfcrlf(c.rx[..]);
    guard hdr_end >= 0 else { return; }
    let body_off = hdr_end + 4;
    let head = c.rx[..hdr_end];
    let sp1 = head.index_of_byte(' ');
    guard sp1 > 0 else { c.mode = MockConnMode.Closing; return; }
    let after_m = head[(sp1 + 1)..];
    let sp2 = after_m.index_of_byte(' ');
    guard sp2 > 0 else { c.mode = MockConnMode.Closing; return; }
    let path = after_m[..sp2];

    if path == "/eof-early" {
        c.mode = MockConnMode.Closing;
        return;
    }
    if path == "/trunc-cl" {
        assert(c.tx.try_set("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 1000\r\nConnection: close\r\n\r\npartial-10"));
        c.tx_off = 0;
        c.mode = MockConnMode.WriteReply;
        return;
    }
    if path == "/sse" {
        srv.sse_released = false;
        assert(c.tx.try_set("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nTransfer-Encoding: chunked\r\n\r\ne\r\ndata: tick-1\n\n\r\n"));
        c.tx_off = 0;
        c.mode = MockConnMode.SseHold;
        let _ = state::spsc_send_framed_msg(srv.sse_open_tx, H3_TAG_SSE_OPEN, "1");
        return;
    }

    var cl: i64 = -1;
    var chunked = false;
    var big_len: i64 = 0;
    inspect_req_headers_meta(head, cl, chunked, big_len);
    c.big_hdr_len = big_len;
    if path == "/big-resp-hdrs" {
        queue_mock_big_resp_headers(c);
        return;
    }
    if path == "/ka-chunked" || path == "/ka-empty" {
        assert(chunked);
        c.body_start = body_off;
        c.chunk_cursor = body_off;
        c.body_seen = 0;
        c.body_verified = true;
        c.ka_chunked = true;
        c.chunk_need = if path == "/ka-empty" { 0 } else { 2048 };
        c.mode = MockConnMode.ReadChunkedBody;
        return;
    }
    if path == "/post-64k" {
        c.body_start = body_off;
        c.chunk_cursor = body_off;
        c.body_seen = 0;
        c.body_verified = true;
        c.ka_chunked = false;
        c.chunk_need = H3_TEST_POST_LEN;
        if chunked {
            c.mode = MockConnMode.ReadChunkedBody;
        } else {
            c.cl_need = if cl >= 0 { cl } else { H3_TEST_POST_LEN };
            c.mode = MockConnMode.ReadClBody;
        }
        return;
    }
    c.tx.clear();
    c.tx_off = 0;
    if path == "/ka-reuse" {
        if c.ka_reqs >= 2 {
            assert(c.tx.try_set("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: close\r\n\r\nka-reused-2"));
        } else {
            assert(c.tx.try_set("HTTP/1.1 500 Internal Server Error\r\nContent-Length: 8\r\nConnection: close\r\n\r\nno-reuse"));
        }
        c.mode = MockConnMode.WriteReply;
        return;
    }
    if path == "/rst-prime" {
        assert(c.tx.try_set("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 6\r\n\r\nprimed"));
        c.mode = MockConnMode.WriteKeepAlive;
        return;
    }
    if path == "/rst-failover" {
        assert(c.tx.try_set("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\nConnection: close\r\n\r\nfailover-1"));
        c.mode = MockConnMode.WriteReply;
        return;
    }
    if path == "/chunked-up" {
        assert(c.tx.try_set("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"));
        assert(c.tx.try_append("Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n"));
        c.tx_off = 0;
        c.delay_ns = core::as_nanos(core::monotonic_now()) + 15000000;
        c.mode = MockConnMode.ChunkedDrip2;
        return;
    }
    if path == "/early-103" {
        assert(c.tx.try_set("HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n"));
        c.tx_off = 0;
        c.delay_ns = core::as_nanos(core::monotonic_now()) + 15000000;
        c.mode = MockConnMode.Early103Then200;
        return;
    }
    if path == "/big-resp-320k" {
        assert(c.tx.try_set("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"));
        assert(c.tx.try_append("Content-Length: 327680\r\nConnection: close\r\n\r\n"));
        c.tx_off = 0;
        c.big_sent = 0;
        c.mode = MockConnMode.StreamBigResp;
        return;
    }
    if path == "/get-a" {
        assert(c.tx.try_set("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nConnection: close\r\n\r\nalpha"));
    } else {
        assert(c.tx.try_set("HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnope"));
    }
    c.mode = MockConnMode.WriteReply;
}

fn finish_mock_64k_reply(c: MockUpstreamConn&) {
    c.tx.clear();
    c.tx_off = 0;
    if c.ka_chunked {
        if c.body_verified && c.body_seen == c.chunk_need {
            assert(c.tx.try_set("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nka-ok"));
        } else {
            assert(c.tx.try_set("HTTP/1.1 400 Bad Request\r\nContent-Length: 7\r\n\r\nbadbody"));
        }
        c.mode = MockConnMode.WriteKeepAlive;
        return;
    }
    if c.body_verified && c.body_seen == H3_TEST_POST_LEN {
        assert(c.tx.try_set("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 8\r\nConnection: close\r\n\r\nok:66560"));
    } else {
        assert(c.tx.try_set("HTTP/1.1 400 Bad Request\r\nContent-Length: 7\r\nConnection: close\r\n\r\nbadbody"));
    }
    c.mode = MockConnMode.WriteReply;
}

fn step_mock_cl_body(c: MockUpstreamConn&) {
    let avail = c.rx.len - c.body_start;
    guard avail >= c.cl_need else { return; }
    for i in c.cl_need {
        if c.rx[c.body_start + i] != pattern_byte_at(i) {
            c.body_verified = false;
        }
    }
    c.body_seen = c.cl_need;
    finish_mock_64k_reply(c);
}

fn step_mock_chunked_body(c: MockUpstreamConn&) {
    while c.chunk_cursor < c.rx.len {
        let crlf = goose_core::find(c.rx[c.chunk_cursor..], "\r\n");
        guard crlf >= 0 else { return; }
        let hex_slice = c.rx[c.chunk_cursor..(c.chunk_cursor + crlf)];
        let chunk_len_u64, ok_hex = hex_slice.parse_u64_hex();
        guard ok_hex else { c.mode = MockConnMode.Closing; return; }
        let chunk_len = chunk_len_u64 as i64;
        let data_off = c.chunk_cursor + crlf + 2;
        if chunk_len == 0 {
            guard c.rx.len >= data_off + 2 else { return; }
            finish_mock_64k_reply(c);
            return;
        }
        guard c.rx.len >= data_off + chunk_len + 2 else { return; }
        for i in chunk_len {
            if c.rx[data_off + i] != pattern_byte_at(c.body_seen + i) {
                c.body_verified = false;
            }
        }
        c.body_seen += chunk_len;
        c.chunk_cursor = data_off + chunk_len + 2;
    }
}

fn step_mock_write(c: MockUpstreamConn&) {
    while c.tx_off < c.tx.len {
        let n = net::tcp_send(c.fd, c.tx[c.tx_off..]);
        if n > 0 { c.tx_off += n; continue; }
        if n == -2 { return; }
        c.mode = MockConnMode.Closing;
        return;
    }
    if c.mode == MockConnMode.WriteKeepAlive {
        c.tx.clear();
        c.tx_off = 0;
        c.rx.clear();
        c.ka_reqs += 1;
        c.ka_chunked = false;
        c.chunk_need = H3_TEST_POST_LEN;
        c.mode = MockConnMode.ReadHead;
        return;
    }
    if c.mode == MockConnMode.WriteReply || c.mode == MockConnMode.SseWaitDone {
        c.mode = MockConnMode.Closing;
    }
}

fn step_mock_delayed_or_big(c: MockUpstreamConn&) {
    if c.mode == MockConnMode.ChunkedDrip2 && c.tx_off >= c.tx.len &&
       core::as_nanos(core::monotonic_now()) >= c.delay_ns {
        assert(c.tx.try_set("6\r\n-world\r\n0\r\n\r\n"));
        c.tx_off = 0;
        c.mode = MockConnMode.WriteReply;
        return;
    }
    if c.mode == MockConnMode.Early103Then200 && c.tx_off >= c.tx.len &&
       core::as_nanos(core::monotonic_now()) >= c.delay_ns {
        assert(c.tx.try_set("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"));
        assert(c.tx.try_append("Content-Length: 9\r\nConnection: close\r\n\r\nhinted-ok"));
        c.tx_off = 0;
        c.mode = MockConnMode.WriteReply;
        return;
    }
    if c.mode == MockConnMode.StreamBigResp && c.tx_off >= c.tx.len {
        c.tx.clear();
        c.tx_off = 0;
        let take = min(8192, H3_TEST_BIG_RESP_LEN - c.big_sent);
        for i in take {
            assert(c.tx.try_push(pattern_byte_at(c.big_sent + i)));
        }
        c.big_sent += take;
        if c.big_sent >= H3_TEST_BIG_RESP_LEN {
            c.mode = MockConnMode.WriteReply;
        }
    }
}

fn step_mock_conn(srv: MockUpstreamServer&, c: MockUpstreamConn&) {
    if c.mode == MockConnMode.SseHold && srv.sse_released && c.tx_off >= c.tx.len {
        c.tx.clear();
        c.tx_off = 0;
        assert(c.tx.try_append("e\r\ndata: tick-2\n\n\r\n0\r\n\r\n"));
        c.mode = MockConnMode.SseWaitDone;
    }
    step_mock_delayed_or_big(c);
    if c.tx_off < c.tx.len {
        step_mock_write(c);
        if c.mode == MockConnMode.Closing { return; }
    }
    var tmp: u8[8192] = [0; 8192];
    let n = net::tcp_recv_nonblocking_slice(c.fd, tmp[..]);
    if n > 0 {
        if !c.rx.try_append(tmp[..n]) {
            c.mode = MockConnMode.Closing;
            return;
        }
    } else if n == 0 || (n < 0 && n != -2) {
        if c.mode == MockConnMode.SseHold {
            c.mode = MockConnMode.Closing;
            return;
        }
        if c.tx_off >= c.tx.len && c.mode != MockConnMode.ReadClBody && c.mode != MockConnMode.ReadChunkedBody {
            c.mode = MockConnMode.Closing;
            return;
        }
    }
    if c.mode == MockConnMode.ReadHead { step_mock_read_head(srv, c); }
    if c.mode == MockConnMode.ReadClBody { step_mock_cl_body(c); }
    if c.mode == MockConnMode.ReadChunkedBody { step_mock_chunked_body(c); }
    if c.tx_off < c.tx.len { step_mock_write(c); }
}

fn accept_mock_conns(srv: MockUpstreamServer&, lfd: i64, is_rst: bool) {
    guard lfd >= 0 else { return; }
    for _ in 8 {
        let cfd = net::tcp_accept(lfd);
        guard cfd >= 0 else { break; }
        assert(net::tcp_set_nonblocking(cfd, true));
        var placed = false;
        for &slot in srv.conns {
            if !slot.in_use {
                reset_mock_conn(slot);
                slot.in_use = true;
                slot.fd = cfd;
                slot.is_rst_prime = is_rst;
                placed = true;
                break;
            }
        }
        if !placed { net::tcp_close(cfd); }
    }
}

fn kill_mock_rst_conns(srv: MockUpstreamServer&) {
    for &c in srv.conns {
        if c.in_use && c.is_rst_prime && c.fd >= 0 {
            let _ = net::tcp_abort(c.fd);
            c.fd = -1;
            reset_mock_conn(c);
        }
    }
    let _ = state::spsc_send_framed_msg(srv.rst_ack_tx, H3_TAG_RST_ACK, "1");
}

thread_fn run_mock_upstream_loop(args: MockServerArgs) {
    var srv = MockUpstreamServer {
        listen_fd:   args.listen_fd,
        rst_fd:      args.rst_fd,
        sse_open_tx: args.sse_open_tx,
        sse_free_rx: args.sse_free_rx,
        rst_kill_rx: args.rst_kill_rx,
        rst_ack_tx:  args.rst_ack_tx,
        stop_rx:     args.stop_rx,
        ..
    };
    for _ in 32 { srv.conns.push(MockUpstreamConn { .. }); }
    var tag: u32     = 0;
    var msg: u8[>..] = [];
    while true {
        if state::spsc_try_recv_framed_msg(srv.stop_rx, tag, msg) && tag == H3_TAG_STOP {
            break;
        }
        if state::spsc_try_recv_framed_msg(srv.sse_free_rx, tag, msg) && tag == H3_TAG_SSE_FREE {
            srv.sse_released = true;
        }
        if state::spsc_try_recv_framed_msg(srv.rst_kill_rx, tag, msg) && tag == H3_TAG_RST_KILL {
            kill_mock_rst_conns(srv);
        }
        accept_mock_conns(srv, srv.listen_fd, false);
        accept_mock_conns(srv, srv.rst_fd, true);
        for &c in srv.conns {
            guard c.in_use else { continue; }
            step_mock_conn(srv, c);
            if c.mode == MockConnMode.Closing { reset_mock_conn(c); }
        }
        core::sleep(core::millis(1));
    }
    for &c in srv.conns {
        if c.in_use { reset_mock_conn(c); }
    }
}

// ---- Mock TLS HTTP/1.1 Upstream Server ------------------------------------

struct MockTlsServerArgs {
    listen_fd: i64            = -1,
    stop_rx:   core::SpscRing = core::SpscRing {},
    cert_pem:  u8[..8192]     = [],
    key_pem:   u8[..4096]     = [],
}

fn mock_tls_drain_send(fd: i64, ep: tls::TlsEndpoint&) -> bool {
    var wbuf: u8[16384] = [0; 16384];
    for _ in 8 {
        let dn, _ = tls::tls_endpoint_drain_wire(ep, wbuf[..]);
        if dn == 0 { return true; }
        guard send_all_tcp_nb(fd, wbuf[..dn]) else { return false; };
    }
    return true;
}

fn mock_tls_handshake(
    fd:   i64,
    ep:   tls::TlsEndpoint&,
    cert: const u8[:],
    key:  const u8[:],
) -> bool {
    var rbuf: u8[16384] = [0; 16384];
    let dl = wait_deadline_ns(4000);
    while !tls::tls_endpoint_is_established(ep) && core::as_nanos(core::monotonic_now()) < dl {
        let hs = tls::tls_endpoint_step_handshake(ep);
        if hs == tls::TlsBackendStatus.NeedSniCredentials {
            let ss = tls::tls_endpoint_set_server_credentials_pem(ep, cert, key);
            guard ss == tls::TlsBackendStatus.Ok else { return false; };
            continue;
        }
        guard hs == tls::TlsBackendStatus.Ok || hs == tls::TlsBackendStatus.WantRead ||
              hs == tls::TlsBackendStatus.WantWrite else {
            return false;
        }
        guard mock_tls_drain_send(fd, ep) else { return false; };
        if tls::tls_endpoint_is_established(ep) { break; }
        let rn = net::tcp_recv_nonblocking_slice(fd, rbuf[..]);
        if rn > 0 {
            let _, fst = tls::tls_endpoint_feed_wire(ep, rbuf[..rn]);
            guard fst == tls::TlsBackendStatus.Ok ||
                  fst == tls::TlsBackendStatus.WantRead else { return false; };
        } else if rn == -2 {
            core::sleep(core::millis(1));
        } else {
            return false;
        }
    }
    guard mock_tls_drain_send(fd, ep) else { return false; };
    return tls::tls_endpoint_is_established(ep);
}

fn mock_tls_read_head(fd: i64, ep: tls::TlsEndpoint&, rx_app: u8[..16384]&) -> bool {
    var rbuf: u8[8192] = [0; 8192];
    var pbuf: u8[8192] = [0; 8192];
    let dl = wait_deadline_ns(4000);
    while core::as_nanos(core::monotonic_now()) < dl {
        let rn = net::tcp_recv_nonblocking_slice(fd, rbuf[..]);
        if rn > 0 {
            let _, fst = tls::tls_endpoint_feed_wire(ep, rbuf[..rn]);
            guard fst == tls::TlsBackendStatus.Ok ||
                  fst == tls::TlsBackendStatus.WantRead else { return false; };
        } else if rn == 0 || (rn < 0 && rn != -2) {
            return false;
        }
        let an, _ = tls::tls_endpoint_read_app(ep, pbuf[..]);
        if an > 0 {
            assert(rx_app.try_append(pbuf[..an]));
            if goose_core::fast_find_crlfcrlf(rx_app[..]) >= 0 { return true; }
        } else if rn <= 0 {
            core::sleep(core::millis(1));
        }
    }
    return false;
}

fn handle_one_mock_tls_conn(cfd: i64, cert: const u8[:], key: const u8[:]) {
    let _ = net::tcp_set_nodelay(cfd, true);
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
    guard mock_tls_handshake(cfd, ep, cert, key) else { return; };
    var rx_app: u8[..16384] = [];
    guard mock_tls_read_head(cfd, ep, rx_app) else { return; };
    let rep = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\ntls-up-ok";
    var off: i64 = 0;
    while off < rep.len {
        let wn, _ = tls::tls_endpoint_write_app(ep, rep[off..]);
        if wn > 0 { off += wn; }
        guard mock_tls_drain_send(cfd, ep) else { return; };
        if wn == 0 { core::sleep(core::millis(1)); }
    }
    let _ = tls::tls_endpoint_shutdown(ep);
    let _ = mock_tls_drain_send(cfd, ep);
}

thread_fn run_mock_tls_up_loop(args: MockTlsServerArgs) {
    var tag: u32     = 0;
    var msg: u8[>..] = [];
    while true {
        if state::spsc_try_recv_framed_msg(args.stop_rx, tag, msg) && tag == H3_TAG_STOP {
            break;
        }
        let cfd = net::tcp_accept(args.listen_fd);
        if cfd >= 0 {
            assert(net::tcp_set_nonblocking(cfd, true));
            handle_one_mock_tls_conn(cfd, args.cert_pem[..], args.key_pem[..]);
            net::tcp_close(cfd);
        } else {
            core::sleep(core::millis(1));
        }
    }
}

// ---- Worker Thread Harness ------------------------------------------------

struct WorkerRunnerArgs {
    tcp_fd:             i64            = -1,
    udp_fd:             i64            = -1,
    up_ca_der:          u8[..2048]     = [],
    snap_rx:            core::SpscRing = core::SpscRing {},
    stop_rx:            core::SpscRing = core::SpscRing {},
    live_tx:            core::SpscRing = core::SpscRing {},
    enable_rst_hook:    bool           = false,
    rst_kill_tx:        core::SpscRing = core::SpscRing {},
    rst_ack_rx:         core::SpscRing = core::SpscRing {},
    close_before_final: bool           = false,
}

struct WorkerTestStats {
    max_telem_active: i32  = -1,
    telem_cnt:        i64  = 0,
    p1_t0_fail:       i64  = 0,
    p1_t1_2xx:        i64  = 0,
    p3_t0_fail:       i64  = 0,
    p3_t1_2xx:        i64  = 0,
    rst_fired:        bool = false,
    alog_seen_200:    bool = false,
    alog_seen_hook:   bool = false,
    alog_seen_err:    bool = false,
}

fn reply_worker_i64(live_tx: const core::SpscRing&, req_tag: u32, val: i64) {
    var msg: u8[..32] = [];
    val.format_i64_dec(msg);
    let _ = state::spsc_send_framed_msg(live_tx, req_tag, msg[..]);
}

fn wait_spsc_i64(rx: core::SpscRing&, want_tag: u32) -> i64 {
    var tag: u32     = 0;
    var msg: u8[>..] = [];
    let dl = wait_deadline_ns(3000);
    while core::as_nanos(core::monotonic_now()) < dl {
        if state::spsc_try_recv_framed_msg(rx, tag, msg) && tag == want_tag {
            let v, ok = msg[..].parse_i64_dec();
            assert(ok);
            return v;
        }
        core::sleep(core::millis(1));
    }
    assert(false);
    return -1;
}

fn handle_worker_query(
    w:       const dataplane::WorkerRuntime&,
    stats:   const WorkerTestStats&,
    live_tx: const core::SpscRing&,
    tag:     u32,
) {
    if tag == H3_TAG_QUERY {
        reply_worker_i64(live_tx, tag, dataplane::worker_live_target_conns(w, 0, 0));
    } else if tag == H3_TAG_P0_TOTAL {
        let p0 = dataplane::worker_live_target_conns(w, 0, 0) +
            dataplane::worker_live_target_conns(w, 0, 1);
        reply_worker_i64(live_tx, tag, p0);
    } else if tag == H3_TAG_IDLE_CHK {
        let now_ns = core::as_nanos(core::monotonic_now());
        reply_worker_i64(live_tx, tag, dataplane::calc_effective_poll_timeout_ms(w, 250, now_ns));
    } else if tag == H3_TAG_TELEM {
        let v: i64 = if stats.telem_cnt > 0 { stats.max_telem_active } else { -1 };
        reply_worker_i64(live_tx, tag, v);
    } else if tag == H3_TAG_RETRY_CHK {
        let ok_r: i64 = if stats.p1_t0_fail > 0 && stats.p1_t1_2xx > 0 { 1 } else { 0 };
        reply_worker_i64(live_tx, tag, ok_r);
    } else if tag == H3_TAG_RST_CHK {
        let ok_k: i64 = if stats.rst_fired && stats.p3_t0_fail > 0 && stats.p3_t1_2xx > 0 {
            1
        } else {
            0
        };
        reply_worker_i64(live_tx, tag, ok_k);
    } else if tag == H3_TAG_INFLIGHT {
        let live_all = dataplane::count_inflight_h3_conns(w) +
            dataplane::worker_live_target_conns(w, 1, 0) +
            dataplane::worker_live_target_conns(w, 1, 1);
        reply_worker_i64(live_tx, tag, live_all);
    } else if tag == H3_TAG_ALOG_CHK {
        let ok_a: i64 = if stats.alog_seen_200 && stats.alog_seen_hook && stats.alog_seen_err {
            1
        } else {
            0
        };
        reply_worker_i64(live_tx, tag, ok_a);
    } else if tag == H3_TAG_H3_COUNT {
        reply_worker_i64(live_tx, tag, w.h3_active_conn_count);
    } else if tag == H3_TAG_IP_COUNT {
        var ip_cnt: i64 = 0;
        for &ent in w.ip_counts {
            if ent.state == 1 && ent.ip[..] == "127.0.0.1" {
                ip_cnt = ent.count;
            }
        }
        reply_worker_i64(live_tx, tag, ip_cnt);
    }
}

fn drain_worker_h3_telem(
    w:         dataplane::WorkerRuntime&,
    telem_buf: state::TelemetryBatch[>..]&,
    stats:     WorkerTestStats&,
) {
    guard dataplane::worker_drain_telemetry(w, telem_buf) > 0 else { return; }
    for &tb in telem_buf {
        stats.telem_cnt += 1;
        if tb.active_conns_snapshot > stats.max_telem_active {
            stats.max_telem_active = tb.active_conns_snapshot;
        }
        if tb.pool_idx == 1 && tb.target_idx == 0 && tb.passive_failure { stats.p1_t0_fail += 1; }
        if tb.pool_idx == 1 && tb.target_idx == 1 && tb.status_2xx_delta > 0 {
            stats.p1_t1_2xx += 1;
        }
        if tb.pool_idx == 3 && tb.target_idx == 0 && tb.passive_failure { stats.p3_t0_fail += 1; }
        if tb.pool_idx == 3 && tb.target_idx == 1 && tb.status_2xx_delta > 0 {
            stats.p3_t1_2xx += 1;
        }
    }
    telem_buf.clear();
}

fn drain_worker_h3_access_logs(
    w:        dataplane::WorkerRuntime&,
    alog_buf: state::AccessLogEntry[>..]&,
    stats:    WorkerTestStats&,
) {
    guard dataplane::worker_drain_access_logs(w, alog_buf) > 0 else { return; }
    for &e in alog_buf {
        if e.proto != state::AccessLogProto.Http3 { continue; }
        if e.status_code == 200 && e.path[..] == "/get-a" && e.route.len > 0 &&
           e.target.len > 0 && e.bytes_sent > 0 {
            stats.alog_seen_200 = true;
        }
        if e.status_code == 404 && e.path[..] == "/hook/endpoint" && e.route.len > 0 &&
           e.pool[..] == "up-pool" && e.target.len > 0 && e.bytes_sent > 0 {
            stats.alog_seen_hook = true;
        }
        if e.status_code >= 500 || e.err_code.len > 0 {
            stats.alog_seen_err = true;
        }
    }
    alog_buf.clear();
}

fn maybe_trigger_worker_rst_hook(
    w:           const dataplane::WorkerRuntime&,
    rst_kill_tx: const core::SpscRing&,
    rst_ack_rx:  core::SpscRing&,
    stats:       WorkerTestStats&,
) {
    guard !stats.rst_fired else { return; }
    for &st in w.h3_streams {
        if st.in_use && st.pool_idx == 3 && st.target_idx == 0 &&
           st.stage == dataplane::H2StreamStage.SendUpstreamHead && !st.upstream_wrote_any {
            assert(state::spsc_send_framed_msg(rst_kill_tx, H3_TAG_RST_KILL, "rst"));
            let _ = wait_spsc_i64(rst_ack_rx, H3_TAG_RST_ACK);
            core::sleep(core::millis(5));
            stats.rst_fired = true;
            return;
        }
    }
}

fn accept_worker_tcp_conns(
    w:      dataplane::WorkerRuntime&,
    snap:   state::RuntimeSnapshot&,
    tcp_fd: i64,
) {
    for _ in 8 {
        let cfd = net::tcp_accept(tcp_fd);
        guard cfd >= 0 else { break; }
        assert(net::tcp_set_nonblocking(cfd, true));
        let now_ns = core::as_nanos(core::monotonic_now());
        let ok_acc = dataplane::worker_accept_conn(w, snap, cfd, 0, "127.0.0.1", now_ns);
        if !ok_acc { net::tcp_close(cfd); }
    }
}

thread_fn run_h3_worker_loop(args: WorkerRunnerArgs) {
    var w = dataplane::WorkerRuntime { .. };
    assert(dataplane::worker_init(w, 0));
    defer dataplane::worker_close(w);
    if args.up_ca_der.len > 0 {
        let ts, ok_ts = tls::trust_store_alloc();
        assert(ok_ts);
        w.upstream_trust_store = ts;
        assert(tls::trust_store_add_cert_der(w.upstream_trust_store, args.up_ca_der[..]));
    }

    var snap = state::RuntimeSnapshot { .. };
    var dec = dataplane::CoreDecision { .. };
    var tag:  u32     = 0;
    var wire: u8[>..] = [];
    while !state::spsc_try_recv_framed_msg(args.snap_rx, tag, wire) {
        if state::spsc_try_recv_framed_msg(args.stop_rx, tag, wire) { return; }
        core::sleep(core::millis(1));
    }
    assert(state::decode_runtime_snapshot(wire[..], snap));
    dataplane::worker_reconcile_snapshot(w, snap);
    assert(dataplane::worker_attach_h3_listener(w, snap, args.udp_fd, 0));

    var dec_buf:   u8[>..]                    = [];
    var telem_buf: state::TelemetryBatch[>..] = [];
    var alog_buf:  state::AccessLogEntry[>..] = [];
    var stats = WorkerTestStats { .. };
    var ack_rx = args.rst_ack_rx;
    while true {
        if state::spsc_try_recv_framed_msg(args.stop_rx, tag, dec_buf) {
            if tag == H3_TAG_STOP { break; }
            handle_worker_query(w, stats, args.live_tx, tag);
        }
        if state::spsc_try_recv_framed_msg(args.snap_rx, tag, wire) && tag == state::SPSC_MSG_SNAPSHOT {
            if state::decode_runtime_snapshot(wire[..], snap) {
                dataplane::worker_reconcile_snapshot(w, snap);
            }
        }
        accept_worker_tcp_conns(w, snap, args.tcp_fd);
        let _ = dataplane::worker_step_once(w, snap, dec, 10, core::as_nanos(core::monotonic_now()));
        if args.enable_rst_hook {
            maybe_trigger_worker_rst_hook(w, args.rst_kill_tx, ack_rx, stats);
        }
        drain_worker_h3_telem(w, telem_buf, stats);
        drain_worker_h3_access_logs(w, alog_buf, stats);
    }

    if args.close_before_final {
        dataplane::worker_close(w);
    }
    var h3_streams_live: i64 = 0;
    for &st in w.h3_streams {
        if st.in_use { h3_streams_live += 1; }
    }
    let total_live = dataplane::worker_live_target_conns(w, 0, 0) +
        dataplane::worker_live_target_conns(w, 0, 1) +
        dataplane::worker_live_target_conns(w, 1, 0) +
        dataplane::worker_live_target_conns(w, 1, 1) +
        dataplane::worker_live_target_conns(w, 2, 0) +
        dataplane::worker_live_target_conns(w, 3, 0) +
        dataplane::worker_live_target_conns(w, 3, 1) +
        w.active_conn_count + w.h3_active_conn_count +
        dataplane::count_inflight_h3_conns(w) + h3_streams_live;
    reply_worker_i64(args.live_tx, H3_TAG_FINAL, total_live);
}

// ---- QUIC + HTTP/3 Loopback Client ---------------------------------------

struct TestH3CliStream {
    stream_id:      u64                    = 0,
    rx_buf:         quic::ReassemblyBuffer = quic::ReassemblyBuffer { .. },
    rx_fin:         bool                   = false,
    h3_rx:          u8[..65536]            = [],
    status:         i32                    = 0,
    interim_status: i32                    = 0,
    interim_link:   u8[..128]              = [],
    head_done:      bool                   = false,
    fin_seen:       bool                   = false,
    reset_err:      bool                   = false,
    alt_svc:        u8[..128]              = [],
    x_secret_seen:  bool                   = false,
    x_big_resp_len: i64                    = 0,
    tx_off:         u64                    = 0,
    fc_limit:       u64                    = 262144,
    consumed:       u64                    = 0,
    body_len:       i64                    = 0,
    body_match:     bool                   = true,
    body:           u8[..16384]            = [],
}

struct TestH3Client {
    fd:              i64                  = -1,
    dst_ip:          u8[..64]             = [],
    srv_port:        u16                  = 0,
    adopted_scid:    bool                 = false,
    handshake_done:  bool                 = false,
    saw_conn_close:  bool                 = false,
    close_code:      u64                  = 0,
    peer_settings:   bool                 = false,
    goaway_seen:     bool                 = false,
    goaway_id:       u64                  = 0,
    tls_cli:         tls::QuicTlsClient   = tls::QuicTlsClient { .. },
    conn:            quic::QuicConnection = quic::QuicConnection { .. },
    qpack:           http3::QpackTable    = http3::new_qpack_table(0, 0, 0),
    tx_init_pn:      u64                  = 0,
    tx_hs_pn:        u64                  = 0,
    tx_app_pn:       u64                  = 0,
    hs_crypto_sent:  u64                  = 0,
    hs_installed_rx: bool                 = false,
    hs_installed_tx: bool                 = false,
    app_installed:   bool                 = false,
    preambles_sent:  bool                 = false,
    need_hs_ack:     bool                 = false,
    need_app_ack:    bool                 = false,
    max_data_limit:  u64                  = 524288,
    total_stream_rx: u64                  = 0,
    streams:         TestH3CliStream[>..] = [],
}

fn find_or_add_cli_stream(c: TestH3Client&, stream_id: u64) -> i64 {
    for &s, i in c.streams {
        if s.stream_id == stream_id { return i; }
    }
    c.streams.push(TestH3CliStream {
        stream_id: stream_id,
        rx_buf:    quic::new_reassembly_buffer(1048576),
        ..
    });
    return c.streams.len - 1;
}

fn close_test_h3_client(c: TestH3Client&) {
    tls::quic_tls_client_close(c.tls_cli);
    if c.fd >= 0 {
        net::tcp_close(c.fd);
        c.fd = -1;
    }
}

fn cli_install_level_secrets(
    c:     TestH3Client&,
    sec:   const tls::QuicTlsSecrets&,
    is_hs: bool,
) {
    if sec.has_read {
        let rx_s = sec.read_secret[..sec.hash_len];
        assert(quic::install_tls_secret(c.conn, sec.level, true, rx_s, sec.cipher_suite));
        if is_hs { c.hs_installed_rx = true; }
    }
    if sec.has_write {
        let tx_s = sec.write_secret[..sec.hash_len];
        assert(quic::install_tls_secret(c.conn, sec.level, false, tx_s, sec.cipher_suite));
        if is_hs { c.hs_installed_tx = true; }
    }
    if !is_hs { c.app_installed = true; }
}

fn cli_pull_tls_secrets(c: TestH3Client&) {
    var sec = tls::QuicTlsSecrets { .. };
    while tls::quic_tls_client_take_secrets(c.tls_cli, sec) {
        if sec.level == tls::QuicTlsLevel.Handshake {
            cli_install_level_secrets(c, sec, true);
        } else if sec.level == tls::QuicTlsLevel.Application {
            cli_install_level_secrets(c, sec, false);
        }
    }
}

fn cli_send_sealed_packet(
    c:     TestH3Client&,
    htype: quic::QuicHeaderType,
    plain: const u8[:],
) {
    var hdr = quic::QuicHeader {
        header_type: htype,
        version:     rfc::QUIC_VERSION_1,
        ..
    };
    assert(hdr.dcid.try_set(c.conn.dcid[..]));
    if htype != quic::QuicHeaderType.OneRtt {
        assert(hdr.scid.try_set(c.conn.scid[..]));
    }
    var pkt: u8[..2048] = [];
    let now_us = core::as_nanos(core::monotonic_now()) / 1000;
    if htype == quic::QuicHeaderType.Initial {
        let pn = c.tx_init_pn;
        hdr.packet_number = pn;
        c.tx_init_pn += 1;
        assert(quic::seal_packet_tracked(c.conn.tx_initial_space, hdr, 2, plain, pkt));
        quic::record_sent(c.conn, quic::PnSpaceId.Initial, pn, pkt.len as u64, true, now_us);
    } else if htype == quic::QuicHeaderType.Handshake {
        let pn = c.tx_hs_pn;
        hdr.packet_number = pn;
        c.tx_hs_pn += 1;
        assert(quic::seal_packet_tracked(c.conn.tx_handshake_space, hdr, 2, plain, pkt));
        quic::record_sent(c.conn, quic::PnSpaceId.Handshake, pn, pkt.len as u64, true, now_us);
    } else {
        let pn = c.tx_app_pn;
        hdr.packet_number = pn;
        c.tx_app_pn += 1;
        assert(quic::seal_packet_tracked(c.conn.tx_app_space, hdr, 2, plain, pkt));
        quic::record_sent(c.conn, quic::PnSpaceId.ApplicationData, pn, pkt.len as u64, true, now_us);
    }
    assert(net::udp_sendto_dual(c.fd, pkt[..], c.dst_ip[..], c.srv_port) == (pkt.len as i32));
}

fn cli_process_h3_uni_stream(c: TestH3Client&, s_idx: i64) {
    let s .= c.streams[s_idx];
    if s.stream_id == 3 {
        while s.h3_rx.len > 0 {
            if !c.peer_settings {
                let stype, off1, ok_t = rfc::decode_varint(s.h3_rx[..], 0);
                guard ok_t else { return; }
                assert(stype == rfc::H3_STREAM_CONTROL);
                s.h3_rx.compact_wire_buffer(off1 as i64);
                c.peer_settings = true;
            }
            if s.h3_rx.len == 0 { break; }
            let fhdr, ok_fh = http3::parse_frame_header(s.h3_rx[..], 0);
            if !ok_fh { break; }
            let total = (fhdr.header_len as i64) + (fhdr.payload_len as i64);
            if s.h3_rx.len < total { break; }
            let pay = s.h3_rx[(fhdr.header_len as i64)..total];
            if fhdr.frame_type == rfc::H3_FRAME_SETTINGS {
                let _, serr = http3::parse_settings_frame(pay);
                assert(serr == rfc::H3_ERR_NO_ERROR);
            } else if fhdr.frame_type == rfc::H3_FRAME_GOAWAY {
                let gid, ok_g = http3::parse_goaway_frame(pay);
                assert(ok_g);
                c.goaway_seen = true;
                c.goaway_id = gid;
            }
            s.h3_rx.compact_wire_buffer(total);
        }
    } else {
        // Drain peer QPACK uni streams cleanly without backing up buffer.
        s.h3_rx.clear();
    }
}

fn cli_handle_h3_headers_frame(c: TestH3Client&, s: TestH3CliStream&, pay: const u8[:]) {
    var pseudo = http3::PseudoHeaders { .. };
    var hdrs = http::HeaderMap { .. };
    var arena = http::OverflowArena { .. };
    defer http::reset_overflow_arena(arena);
    let qerr = http3::decode_or_track_blocked_qpack_to_map_spill(
        c.qpack, s.stream_id, pay, pseudo, hdrs, arena, 65535,
    );
    assert(qerr == http3::QpackError.None);
    s.status = pseudo.status;
    if pseudo.status >= 100 && pseudo.status < 200 {
        s.interim_status = pseudo.status;
        let lk = http::get_header_spill(hdrs, arena, "link");
        if lk.len > 0 { let _ = s.interim_link.try_set(lk); }
    } else if pseudo.status >= 200 {
        s.head_done = true;
        let av = http::get_header_spill(hdrs, arena, "alt-svc");
        if av.len > 0 { let _ = s.alt_svc.try_set(av); }
        if http::get_header_spill(hdrs, arena, "x-secret-hop").len > 0 {
            s.x_secret_seen = true;
        }
        s.x_big_resp_len = http::get_header_spill(hdrs, arena, "x-big-resp").len;
    }
}

fn cli_handle_h3_data_frame(s: TestH3CliStream&, pay: const u8[:]) {
    for bi in pay.len {
        if pay[bi] != pattern_byte_at(s.body_len + bi) {
            s.body_match = false;
        }
    }
    s.body_len += pay.len;
    let avail = goose_core::sub_sat_i64(s.body.cap, s.body.len);
    let take = min(pay.len, avail);
    if take > 0 {
        assert(s.body.try_append(pay[..take]));
    }
}

fn cli_process_h3_bidi_stream(c: TestH3Client&, s_idx: i64) {
    let s .= c.streams[s_idx];
    while s.h3_rx.len > 0 {
        let fhdr, ok_fh = http3::parse_frame_header(s.h3_rx[..], 0);
        if !ok_fh { break; }
        let total = (fhdr.header_len as i64) + (fhdr.payload_len as i64);
        if s.h3_rx.len < total { break; }
        let pay = s.h3_rx[(fhdr.header_len as i64)..total];
        if fhdr.frame_type == rfc::H3_FRAME_HEADERS {
            cli_handle_h3_headers_frame(c, s, pay);
        } else if fhdr.frame_type == rfc::H3_FRAME_DATA {
            cli_handle_h3_data_frame(s, pay);
        }
        s.h3_rx.compact_wire_buffer(total);
    }
    if s.rx_fin && s.h3_rx.len == 0 {
        s.fin_seen = true;
    }
}

fn cli_inspect_plain(c: TestH3Client&, plain: const u8[:]) {
    var idx: i64 = 0;
    while idx < plain.len {
        let f, ok = quic::decode_frame_cursor(plain, idx);
        guard ok else { break; }
        if f.frame_type == quic::QuicFrameType.HandshakeDone {
            c.handshake_done = true;
        } else if f.frame_type == quic::QuicFrameType.ConnectionClose ||
            f.frame_type == quic::QuicFrameType.ConnectionCloseApp {
            c.saw_conn_close = true;
            c.close_code = f.error_code;
        } else if f.frame_type == quic::QuicFrameType.ResetStream {
            let si = find_or_add_cli_stream(c, f.stream_id);
            c.streams[si].reset_err = true;
        } else if f.frame_type == quic::QuicFrameType.Stream {
            let si = find_or_add_cli_stream(c, f.stream_id);
            assert(quic::insert_fragment(c.streams[si].rx_buf, f.offset, f.payload, f.fin));
            var tmp: u8[..16384] = [];
            let moved = quic::read_contiguous(c.streams[si].rx_buf, tmp);
            if moved > 0 {
                assert(c.streams[si].h3_rx.try_append(tmp[..]));
                c.streams[si].consumed += moved;
                c.total_stream_rx += moved;
            }
            if f.fin { c.streams[si].rx_fin = true; }
            if (f.stream_id & rfc::QUIC_STREAM_TYPE_MASK) == 3 {
                cli_process_h3_uni_stream(c, si);
            } else {
                cli_process_h3_bidi_stream(c, si);
            }
        }
    }
}

fn cli_pump_app_acks(c: TestH3Client&) {
    guard c.need_app_ack && c.app_installed else { return; }
    c.need_app_ack = false;
    var plain: u8[..512] = [];
    if c.conn.app_space.recv_ranges.len > 0 {
        let ack, ok_a = quic::build_ack_frame(c.conn.app_space.recv_ranges, 0);
        if ok_a { assert(quic::encode_ack_frame(ack, plain)); }
    }
    if c.total_stream_rx + 131072 > c.max_data_limit {
        c.max_data_limit = c.total_stream_rx + 262144;
        if c.max_data_limit > c.conn.flow_ctrl.max_data_local {
            c.conn.flow_ctrl.max_data_local = c.max_data_limit;
        }
        assert(quic::encode_max_data_frame(c.max_data_limit, plain));
    }
    for &s in c.streams {
        guard s.consumed + 65536 > s.fc_limit else { continue; }
        s.fc_limit = s.consumed + 131072;
        let st_i, ok_st = quic::find_stream(c.conn.stream_table, s.stream_id);
        if ok_st && s.fc_limit > c.conn.stream_table.streams[st_i].recv_max_data {
            c.conn.stream_table.streams[st_i].recv_max_data = s.fc_limit;
        }
        let _ = quic::encode_max_stream_data_frame(s.stream_id, s.fc_limit, plain);
    }
    if plain.len > 0 {
        cli_send_sealed_packet(c, quic::QuicHeaderType.OneRtt, plain[..]);
    }
}

fn cli_pump_crypto_and_acks(c: TestH3Client&) {
    if c.conn.initial_crypto.buf.len > 0 {
        let st = tls::quic_tls_client_provide_crypto(
            c.tls_cli, tls::QuicTlsLevel.Initial, c.conn.initial_crypto.buf[..],
        );
        assert(st == tls::QuicTlsStatus.Ok || st == tls::QuicTlsStatus.WantMore);
        c.conn.initial_crypto.buf.clear();
        cli_pull_tls_secrets(c);
    }
    if c.conn.handshake_crypto.buf.len > 0 {
        let st = tls::quic_tls_client_provide_crypto(
            c.tls_cli, tls::QuicTlsLevel.Handshake, c.conn.handshake_crypto.buf[..],
        );
        assert(
            st == tls::QuicTlsStatus.Ok || st == tls::QuicTlsStatus.WantMore ||
            st == tls::QuicTlsStatus.Established,
        );
        c.conn.handshake_crypto.buf.clear();
        cli_pull_tls_secrets(c);
    }
    if c.hs_installed_tx {
        var hs_fin: u8[>..] = [];
        let n_hs = tls::quic_tls_client_drain_crypto(c.tls_cli, tls::QuicTlsLevel.Handshake, hs_fin);
        if n_hs > 0 || c.need_hs_ack {
            var plain: u8[..1200] = [];
            if c.need_hs_ack && c.conn.handshake_space.recv_ranges.len > 0 {
                let ack, ok_a = quic::build_ack_frame(c.conn.handshake_space.recv_ranges, 0);
                if ok_a { assert(quic::encode_ack_frame(ack, plain)); }
                c.need_hs_ack = false;
            }
            if n_hs > 0 {
                assert(quic::encode_crypto_frame(c.hs_crypto_sent, hs_fin[..], plain));
                c.hs_crypto_sent += n_hs as u64;
            }
            while plain.len < 4 { assert(quic::encode_padding_frame(plain, 1)); }
            cli_send_sealed_packet(c, quic::QuicHeaderType.Handshake, plain[..]);
        }
    }
    cli_pump_app_acks(c);
}

fn cli_maybe_adopt_scid(c: TestH3Client&, htype: quic::QuicHeaderType, rem: const u8[:]) {
    guard !c.adopted_scid else { return; }
    guard htype == quic::QuicHeaderType.Initial || htype == quic::QuicHeaderType.Handshake else { return; }
    let ph, ok_ph = quic_internal::parse_quic_long_header(
        rem, rem[0], quic_internal::QuicHeaderOptions { is_masked: true, .. },
    );
    if ok_ph && ph.scid.len > 0 {
        assert(c.conn.dcid.try_set(ph.scid[..]));
        c.adopted_scid = true;
    }
}

fn h3_cli_pump(c: TestH3Client&) {
    var rx:   u8[2048] = [0; 2048];
    var rip:  u8[64]   = [0; 64];
    var ripl: i32      = 0;
    var rp:   u16      = 0;
    while true {
        let nr = net::udp_recvfrom_dual(c.fd, rx[..], rip[..], ripl, rp);
        if nr <= 0 { break; }
        var off: i64 = 0;
        let now_us = core::as_nanos(core::monotonic_now()) / 1000;
        while off < nr {
            let rem = rx[off..nr];
            var ack = quic::AckFrame { .. };
            var plain: u8[..16384] = [];
            var htype = quic::QuicHeaderType.OneRtt;
            let cons, res = quic::process_coalesced_packet(c.conn, rem, nr, now_us, ack, plain, htype);
            if !res.handled || cons <= 0 { break; }
            cli_maybe_adopt_scid(c, htype, rem);
            if htype == quic::QuicHeaderType.Handshake && res.needs_ack { c.need_hs_ack = true; }
            if htype == quic::QuicHeaderType.OneRtt && res.needs_ack { c.need_app_ack = true; }
            if plain.len > 0 { cli_inspect_plain(c, plain[..]); }
            if !c.app_installed { cli_pump_crypto_and_acks(c); }
            off += cons;
        }
        if !c.app_installed { cli_pump_crypto_and_acks(c); }
    }
    if c.app_installed { cli_pump_crypto_and_acks(c); }
}

fn ensure_cli_local_stream(c: TestH3Client&, stream_id: u64) {
    let stype = stream_id & rfc::QUIC_STREAM_TYPE_MASK;
    guard stype == 0 || stype == 2 else { return; }
    let is_bidi = stype == 0;
    while true {
        let _, found = quic::find_stream(c.conn.stream_table, stream_id);
        if found { return; }
        let sid, _, ok_o = quic::open_local_stream(c.conn.stream_table, is_bidi, 262144);
        assert(ok_o && sid <= stream_id);
    }
}

fn h3_cli_send_stream_chunked(
    c:         TestH3Client&,
    stream_id: u64,
    data:      const u8[:],
    fin:       bool,
) {
    let si = find_or_add_cli_stream(c, stream_id);
    ensure_cli_local_stream(c, stream_id);
    var off: i64 = 0;
    if data.len == 0 && fin {
        var sf: u8[..1200] = [];
        let fl = quic::QuicStreamFlags { fin: true, with_len: true, .. };
        assert(quic::encode_stream_frame(stream_id, c.streams[si].tx_off, "", sf, fl));
        cli_send_sealed_packet(c, quic::QuicHeaderType.OneRtt, sf[..]);
        return;
    }
    while off < data.len {
        let take = min(1050, data.len - off);
        let next_off = off + take;
        let send_fin = fin && (next_off == data.len);
        var sf: u8[..1200] = [];
        let fl = quic::QuicStreamFlags { fin: send_fin, with_len: true, .. };
        assert(quic::encode_stream_frame(stream_id, c.streams[si].tx_off, data[off..next_off], sf, fl));
        c.streams[si].tx_off += take as u64;
        cli_send_sealed_packet(c, quic::QuicHeaderType.OneRtt, sf[..]);
        off = next_off;
    }
}

fn h3_cli_send_preambles(c: TestH3Client&) {
    guard !c.preambles_sent else { return; }
    c.preambles_sent = true;
    var s_ctrl: u8[..64] = [];
    let h3_set = rfc::H3Settings { .. };
    assert(rfc::encode_varint(rfc::H3_STREAM_CONTROL, s_ctrl));
    assert(http3::encode_settings_frame(s_ctrl, h3_set));
    h3_cli_send_stream_chunked(c, 2, s_ctrl[..], false);

    var s_enc: u8[..8] = [];
    assert(rfc::encode_varint(rfc::H3_STREAM_QPACK_ENCODER, s_enc));
    h3_cli_send_stream_chunked(c, 6, s_enc[..], false);

    var s_dec: u8[..8] = [];
    assert(rfc::encode_varint(rfc::H3_STREAM_QPACK_DECODER, s_dec));
    h3_cli_send_stream_chunked(c, 10, s_dec[..], false);
}

fn h3_cli_try_connect(
    bind_ip:   const u8[:],
    dst_ip:    const u8[:],
    srv_port:  u16,
    sni:       const u8[:],
    trust_pem: const u8[:],
    odcid:     const u8[:],
    scid:      const u8[:],
    wait_ms:   u64,
    out_c:     TestH3Client&,
) -> bool {
    out_c = TestH3Client { srv_port: srv_port, .. };
    assert(out_c.dst_ip.try_set(dst_ip));
    out_c.fd = net::udp_open_dual(bind_ip, 0, 0);
    assert(out_c.fd > 0);
    assert(net::tcp_set_nonblocking(out_c.fd, true));

    var tp = quic::QuicTransportParams {
        max_idle_timeout:                    30000,
        initial_max_data:                    524288,
        initial_max_stream_data_bidi_local:  262144,
        initial_max_stream_data_bidi_remote: 262144,
        initial_max_stream_data_uni:         65536,
        initial_max_streams_bidi:            64,
        initial_max_streams_uni:             16,
        ..
    };
    assert(tp.initial_source_connection_id.try_set(scid));
    var tp_wire: u8[..128] = [];
    assert(quic::encode_transport_params(tp, false, tp_wire));

    out_c.tls_cli = tls::quic_tls_client_open(sni, "\x02h3", tp_wire[..], trust_pem);
    assert(out_c.tls_cli.slot_idx >= 0);
    out_c.conn = quic::new_client_connection(odcid, scid);
    out_c.conn.flow_ctrl.max_data_local = 524288;
    out_c.conn.flow_ctrl.local_window_size = 524288;
    assert(quic::install_initial_keys(out_c.conn, odcid, rfc::QUIC_VERSION_1));

    assert(tls::quic_tls_client_start(out_c.tls_cli) == tls::QuicTlsStatus.Ok);
    var init_ch: u8[>..] = [];
    assert(tls::quic_tls_client_drain_crypto(out_c.tls_cli, tls::QuicTlsLevel.Initial, init_ch) > 40);
    var init_plain: u8[..1400] = [];
    assert(quic::encode_crypto_frame(0, init_ch[..], init_plain));
    while init_plain.len < 1200 {
        assert(init_plain.try_push(0x00));
    }
    cli_send_sealed_packet(out_c, quic::QuicHeaderType.Initial, init_plain[..]);

    let dl = wait_deadline_ns(wait_ms);
    while !(out_c.handshake_done && out_c.peer_settings) &&
          !out_c.saw_conn_close &&
          core::as_nanos(core::monotonic_now()) < dl {
        h3_cli_pump(out_c);
        if out_c.app_installed && !out_c.preambles_sent {
            let raw_peer_tp = tls::quic_tls_client_peer_tp(out_c.tls_cli);
            let peer_tp, ok_peer_tp = quic::decode_transport_params(raw_peer_tp[..], true);
            assert(ok_peer_tp);
            out_c.conn.stream_table.remote_max_streams_bidi = peer_tp.initial_max_streams_bidi;
            out_c.conn.stream_table.has_remote_max_streams_bidi = true;
            out_c.conn.stream_table.remote_max_streams_uni = peer_tp.initial_max_streams_uni;
            out_c.conn.stream_table.has_remote_max_streams_uni = true;
            h3_cli_send_preambles(out_c);
        }
        core::sleep(core::millis(1));
    }
    return out_c.handshake_done && out_c.peer_settings && !out_c.saw_conn_close;
}

fn h3_cli_connect(
    bind_ip:   const u8[:],
    dst_ip:    const u8[:],
    srv_port:  u16,
    sni:       const u8[:],
    trust_pem: const u8[:],
    odcid:     const u8[:],
    scid:      const u8[:],
    out_c:     TestH3Client&,
) {
    assert(h3_cli_try_connect(
        bind_ip, dst_ip, srv_port, sni, trust_pem, odcid, scid, 4000, out_c,
    ));
}

fn h3_cli_send_request(
    c:          TestH3Client&,
    stream_id:  u64,
    method:     const u8[:],
    authority:  const u8[:],
    path:       const u8[:],
    extra_name: const u8[:],
    extra_val:  const u8[:],
    fin:        bool,
) {
    var sec: u8[>..] = [0x00, 0x00];
    assert(http3::encode_qpack_field(sec, ":method", method, true, http3::QpackIndexingPolicy.Default));
    assert(http3::encode_qpack_field(sec, ":scheme", "https", true, http3::QpackIndexingPolicy.Default));
    assert(http3::encode_qpack_field(sec, ":authority", authority, true, http3::QpackIndexingPolicy.Default));
    assert(http3::encode_qpack_field(sec, ":path", path, true, http3::QpackIndexingPolicy.Default));
    if extra_name.len > 0 {
        assert(http3::encode_qpack_field(sec, extra_name, extra_val, false, http3::QpackIndexingPolicy.NeverIndex));
    }
    var frame_wire: u8[>..] = [];
    assert(http3::encode_headers_frame(frame_wire, sec[..]));
    h3_cli_send_stream_chunked(c, stream_id, frame_wire[..], fin);
}

fn h3_cli_send_data_paced(c: TestH3Client&, stream_id: u64, payload: const u8[:], fin: bool) {
    var frame_wire: u8[>..] = [];
    assert(http3::encode_data_frame(frame_wire, payload));
    var off: i64 = 0;
    while off < frame_wire.len {
        let take = min(8192, frame_wire.len - off);
        let next_off = off + take;
        h3_cli_send_stream_chunked(
            c, stream_id, frame_wire[off..next_off], fin && (next_off == frame_wire.len),
        );
        h3_cli_pump(c);
        core::sleep(core::millis(3));
        off = next_off;
    }
}

fn h3_cli_send_reset(c: TestH3Client&, stream_id: u64, err_code: u64) {
    let si = find_or_add_cli_stream(c, stream_id);
    var plain: u8[..64] = [];
    assert(quic::encode_reset_stream_frame(stream_id, err_code, c.streams[si].tx_off, plain));
    assert(quic::encode_stop_sending_frame(stream_id, err_code, plain));
    cli_send_sealed_packet(c, quic::QuicHeaderType.OneRtt, plain[..]);
}

// ---- Concurrent TCP TLS H1.1 Check ---------------------------------------

fn verify_concurrent_tcp_tls_get(port: u16, ca_der: const u8[:]) {
    let fd = net::tcp_connect("127.0.0.1", port, 3000);
    assert(fd > 0);
    defer net::tcp_close(fd);
    let trust, ok_trust = tls::trust_store_alloc();
    assert(ok_trust);
    defer tls::trust_store_release(trust);
    assert(tls::trust_store_add_cert_der(trust, ca_der));
    var cfg = tls::TlsBackendConfig {
        kind:             tls::TlsBackendKind.PureGoose,
        use_system_roots: false,
        trust_store:      trust,
        ..
    };
    assert(cfg.server_name.try_set("a.example.test"));
    let alpn_h1: u8[9] = [8, 'h', 't', 't', 'p', '/', '1', '.', '1'];
    assert(cfg.alpn_wire.try_set(alpn_h1[..]));
    let slot, _, st = tls::endpoint_client_handshake_fd(fd, cfg, 3000);
    assert(st == tls::TlsBackendStatus.Ok && slot >= 0);
    var tr: net::Transport = net::Transport.TlsBackend { fd: fd, endpoint_slot: slot };
    defer tr.close();
    let req = "GET /get-a HTTP/1.1\r\nHost: a.example.test\r\nConnection: close\r\n\r\n";
    assert(tr.send(req) == req.len as i32);
    var rx:    u8[..2048] = [];
    var chunk: u8[512]    = [0; 512];
    for _ in 16 {
        let n = tr.recv_slice(chunk[..], 2000);
        if n <= 0 { break; }
        assert(rx.try_append(chunk[..n]));
    }
    assert(goose_core::starts_with(rx[..], "HTTP/1.1 200 OK\r\n") && goose_core::contains(rx[..], "alpha"));
}

// ---- Snapshot & SPSC Helpers ---------------------------------------------

fn init_h3_coordinator(
    fe_port:     u16,
    up_port:     u16,
    bad_port:    u16,
    tls_up_port: u16,
    rst_port:    u16,
    dummy_port:  u16,
    cert_path:   const u8[:],
    key_path:    const u8[:],
    a_cert:      const u8[:],
    a_key:       const u8[:],
    b_cert:      const u8[:],
    b_key:       const u8[:],
    route_name:  const u8[:],
    enable_h3:   bool,
    out_coord:   state::CoordinatorState&,
) {
    var cfg_json: u8[>..] = [];
    cfg_json.append("{\"listeners\":[");
    if dummy_port > 0 {
        cfg_json.append("{\"name\":\"dummy-http\",\"bind_host\":\"127.0.0.1\",\"bind_port\":");
        goose_core::format_u64_dec(dummy_port, cfg_json);
        cfg_json.append(",\"protocol\":\"http\",\"enable_h3\":false},");
    }
    cfg_json.append("{\"name\":\"https-h3-public\",\"bind_host\":\"::\",\"bind_port\":");
    goose_core::format_u64_dec(fe_port, cfg_json);
    cfg_json.append(",\"protocol\":\"https\",\"enable_h2\":true,\"enable_h3\":");
    cfg_json.append(if enable_h3 { "true" } else { "false" });
    cfg_json.append(",\"tls\":{\"cert_file\":\"");
    cfg_json.append(cert_path);
    cfg_json.append("\",\"key_file\":\"");
    cfg_json.append(key_path);
    cfg_json.append("\"},\"alpn_protocols\":[\"h2\",\"http/1.1\"]}],");
    cfg_json.append("\"control\":{\"bearer_token\":\"0123456789abcdef\"},");
    cfg_json.append("\"pools\":[{\"name\":\"up-pool\",\"max_fails\":3,\"max_conns_per_target\":64,");
    cfg_json.append("\"timeouts\":{\"connect_ms\":2000,\"read_ms\":5000,\"write_ms\":5000,\"idle_ms\":15000},");
    cfg_json.append("\"targets\":[{\"id\":\"up-1\",\"host\":\"127.0.0.1\",\"port\":");
    goose_core::format_u64_dec(up_port, cfg_json);
    cfg_json.append(",\"weight\":1},{\"id\":\"up-backup\",\"host\":\"127.0.0.1\",\"port\":");
    goose_core::format_u64_dec(up_port, cfg_json);
    cfg_json.append(",\"weight\":0}]},");
    cfg_json.append("{\"name\":\"tls-retry-pool\",\"max_fails\":5,\"max_conns_per_target\":64,");
    cfg_json.append("\"timeouts\":{\"connect_ms\":1500,\"read_ms\":5000,\"write_ms\":5000,\"idle_ms\":15000},");
    cfg_json.append("\"targets\":[{\"id\":\"bad-0\",\"host\":\"127.0.0.1\",\"port\":");
    goose_core::format_u64_dec(bad_port, cfg_json);
    cfg_json.append(",\"use_tls\":true,\"sni_host\":\"a.example.test\"},");
    cfg_json.append("{\"id\":\"tls-1\",\"host\":\"127.0.0.1\",\"port\":");
    goose_core::format_u64_dec(tls_up_port, cfg_json);
    cfg_json.append(",\"use_tls\":true,\"sni_host\":\"a.example.test\"}]},");
    cfg_json.append("{\"name\":\"rst-prime-pool\",\"max_fails\":3,\"max_conns_per_target\":64,");
    cfg_json.append("\"timeouts\":{\"connect_ms\":2000,\"read_ms\":5000,\"write_ms\":5000,\"idle_ms\":15000},");
    cfg_json.append("\"targets\":[{\"id\":\"rst-p0\",\"host\":\"127.0.0.1\",\"port\":");
    goose_core::format_u64_dec(rst_port, cfg_json);
    cfg_json.append(",\"weight\":1}]},");
    cfg_json.append("{\"name\":\"rst-failover-pool\",\"max_fails\":5,\"max_conns_per_target\":64,");
    cfg_json.append("\"timeouts\":{\"connect_ms\":2000,\"read_ms\":5000,\"write_ms\":5000,\"idle_ms\":15000},");
    cfg_json.append("\"targets\":[{\"id\":\"rst-0\",\"host\":\"127.0.0.1\",\"port\":");
    goose_core::format_u64_dec(rst_port, cfg_json);
    cfg_json.append(",\"weight\":1},{\"id\":\"rst-1\",\"host\":\"127.0.0.1\",\"port\":");
    goose_core::format_u64_dec(up_port, cfg_json);
    cfg_json.append(",\"weight\":1}]}],");
    cfg_json.append("\"routes\":[{\"name\":\"tls-r\",\"path_prefix\":\"/tls-retry\",\"pool\":\"tls-retry-pool\",");
    cfg_json.append("\"retry_idempotent_on_connect_fail\":1},");
    cfg_json.append("{\"name\":\"rst-p\",\"path_prefix\":\"/rst-prime\",\"pool\":\"rst-prime-pool\"},");
    cfg_json.append("{\"name\":\"rst-f\",\"path_prefix\":\"/rst-failover\",\"pool\":\"rst-failover-pool\",");
    cfg_json.append("\"retry_idempotent_on_connect_fail\":1},{\"name\":\"");
    cfg_json.append(route_name);
    cfg_json.append("\",\"path_prefix\":\"/\",\"pool\":\"up-pool\"}]}");

    var cfg = config::EdgeConfig { .. };
    assert(config::parse_config_json(cfg_json[..], cfg));
    assert(state::init_coordinator_state(cfg, 1000, out_coord));

    var ev_a = state::AcmeCoordinatorEvent { kind: state::AcmeEventKind.InstallSniCert, .. };
    assert(ev_a.domain.try_set("a.example.test"));
    ev_a.cert_pem.append(a_cert);
    ev_a.key_pem.append(a_key);
    assert(state::apply_acme_event(out_coord, ev_a));
    state::zeroize_acme_event(ev_a);

    var ev_b = state::AcmeCoordinatorEvent { kind: state::AcmeEventKind.InstallSniCert, .. };
    assert(ev_b.domain.try_set("b.example.test"));
    ev_b.cert_pem.append(b_cert);
    ev_b.key_pem.append(b_key);
    assert(state::apply_acme_event(out_coord, ev_b));
    state::zeroize_acme_event(ev_b);
}

fn push_h3_snapshot(coord: const state::CoordinatorState&, snap_tx: const core::SpscRing&) {
    var snap = state::RuntimeSnapshot { .. };
    defer state::zeroize_runtime_snapshot(snap);
    assert(state::build_runtime_snapshot(coord, snap));
    var wire: u8[>..] = [];
    assert(state::encode_runtime_snapshot(snap, wire));
    assert(state::spsc_send_framed_msg(snap_tx, state::SPSC_MSG_SNAPSHOT, wire[..]));
}

fn query_worker_i64(stop_tx: core::SpscRing&, live_rx: core::SpscRing&, req_tag: u32) -> i64 {
    assert(state::spsc_send_framed_msg(stop_tx, req_tag, "q"));
    return wait_spsc_i64(live_rx, req_tag);
}

fn wait_spsc_tag(rx: core::SpscRing&, want_tag: u32) {
    var tag: u32     = 0;
    var msg: u8[>..] = [];
    let dl = wait_deadline_ns(4000);
    while core::as_nanos(core::monotonic_now()) < dl {
        if state::spsc_try_recv_framed_msg(rx, tag, msg) && tag == want_tag { return; }
        core::sleep(core::millis(1));
    }
    assert(false);
}

fn pump_clients_until(
    ca:   TestH3Client&,
    cb:   TestH3Client&,
    sidx: i64,
    mode: i32,
) {
    let dl = wait_deadline_ns(5000);
    while core::as_nanos(core::monotonic_now()) < dl {
        h3_cli_pump(ca);
        h3_cli_pump(cb);
        if mode == 0 && ca.streams[sidx].fin_seen { return; }
        if mode == 1 && ca.streams[sidx].body.len > 0 { return; }
        if mode == 2 && cb.streams[sidx].fin_seen { return; }
        if mode == 3 && cb.goaway_seen { return; }
        core::sleep(core::millis(1));
    }
    assert(false);
}

fn pump_client_stream_fin(c: TestH3Client&, stream_id: u64, wait_ms: u64 = 5000) -> i64 {
    let s_idx = find_or_add_cli_stream(c, stream_id);
    let dl = wait_deadline_ns(wait_ms);
    while !c.streams[s_idx].fin_seen && core::as_nanos(core::monotonic_now()) < dl {
        h3_cli_pump(c);
        core::sleep(core::millis(1));
    }
    assert(c.streams[s_idx].fin_seen);
    return s_idx;
}

fn pump_client_trunc_abort(
    stop_tx: core::SpscRing&,
    live_rx: core::SpscRing&,
    cli:     TestH3Client&,
    s_idx:   i64,
) {
    let dl = wait_deadline_ns(3000);
    while core::as_nanos(core::monotonic_now()) < dl {
        h3_cli_pump(cli);
        if cli.streams[s_idx].body.len >= 10 &&
           query_worker_i64(stop_tx, live_rx, H3_TAG_QUERY) == 0 {
            return;
        }
        core::sleep(core::millis(5));
    }
    assert(false);
}

fn verify_h3_resilience_scenarios(
    ca:      TestH3Client&,
    cc:      TestH3Client&,
    stop_tx: core::SpscRing&,
    live_rx: core::SpscRing&,
) {
    // 8. Stream-scoped post-head abort on /trunc-cl keeps sibling stream on Client C alive.
    h3_cli_send_request(cc, 0, "GET", "edge.local", "/trunc-cl", "", "", true);
    let cc0 = find_or_add_cli_stream(cc, 0);
    pump_client_trunc_abort(stop_tx, live_rx, cc, cc0);
    assert(cc.streams[cc0].status == 200 && cc.streams[cc0].body[..] == "partial-10");
    assert(!cc.streams[cc0].fin_seen && !cc.saw_conn_close);

    h3_cli_send_request(cc, 4, "GET", "edge.local", "/get-a", "", "", true);
    let cc4 = pump_client_stream_fin(cc, 4);
    assert(cc.streams[cc4].status == 200 && cc.streams[cc4].body[..] == "alpha");

    h3_cli_send_request(cc, 8, "GET", "edge.local", "/hook/endpoint?token=secret", "", "", true);
    let cc8 = pump_client_stream_fin(cc, 8);
    assert(cc.streams[cc8].status == 404 && cc.streams[cc8].body[..] == "nope");

    // 9. Chunked drip, 103 Early Hints, >256 KiB TX stall/resume, and dead->TLS retry.
    h3_cli_send_request(ca, 24, "GET", "a.example.test", "/chunked-up", "", "", true);
    let s24 = pump_client_stream_fin(ca, 24);
    assert(ca.streams[s24].status == 200 && ca.streams[s24].body[..] == "hello-world");

    h3_cli_send_request(ca, 28, "GET", "a.example.test", "/early-103", "", "", true);
    let s28 = pump_client_stream_fin(ca, 28);
    assert(ca.streams[s28].interim_status == 103);
    assert(ca.streams[s28].interim_link[..] == "</style.css>; rel=preload");
    assert(ca.streams[s28].status == 200 && ca.streams[s28].body[..] == "hinted-ok");

    h3_cli_send_request(ca, 32, "GET", "a.example.test", "/big-resp-320k", "", "", true);
    let s32 = pump_client_stream_fin(ca, 32, 8000);
    assert(ca.streams[s32].status == 200 && ca.streams[s32].body_len == H3_TEST_BIG_RESP_LEN);
    assert(ca.streams[s32].body_match);

    h3_cli_send_request(ca, 36, "GET", "a.example.test", "/tls-retry", "", "", true);
    let s36 = pump_client_stream_fin(ca, 36);
    assert(ca.streams[s36].status == 200 && ca.streams[s36].body[..] == "tls-up-ok");
    assert(query_worker_i64(stop_tx, live_rx, H3_TAG_RETRY_CHK) == 1);
    var idle_ok = false;
    for _ in 5 {
        h3_cli_pump(ca);
        h3_cli_pump(cc);
        if query_worker_i64(stop_tx, live_rx, H3_TAG_IDLE_CHK) > 0 {
            idle_ok = true;
            break;
        }
        core::sleep(core::millis(5));
    }
    assert(idle_ok);
}

fn verify_h3_keepalive_and_rst_failover(
    ca:      TestH3Client&,
    stop_tx: core::SpscRing&,
    live_rx: core::SpscRing&,
) {
    // 9b. Chunked and empty-bodyless H3 upload keep-alive pooling reuse.
    var ka_body: u8[>..] = [];
    for i in 2048 { ka_body.push(pattern_byte_at(i)); }
    h3_cli_send_request(ca, 40, "POST", "a.example.test", "/ka-chunked", "", "", false);
    h3_cli_send_data_paced(ca, 40, ka_body[..], true);
    let s40 = pump_client_stream_fin(ca, 40);
    assert(ca.streams[s40].status == 200 && ca.streams[s40].body[..] == "ka-ok");
    assert(query_worker_i64(stop_tx, live_rx, H3_TAG_QUERY) == 0);

    h3_cli_send_request(ca, 44, "POST", "a.example.test", "/ka-empty", "", "", false);
    h3_cli_send_stream_chunked(ca, 44, "", true);
    let s44 = pump_client_stream_fin(ca, 44);
    assert(ca.streams[s44].status == 200 && ca.streams[s44].body[..] == "ka-ok");
    assert(query_worker_i64(stop_tx, live_rx, H3_TAG_QUERY) == 0);

    h3_cli_send_request(ca, 48, "GET", "a.example.test", "/ka-reuse", "", "", true);
    let s48 = pump_client_stream_fin(ca, 48);
    assert(ca.streams[s48].status == 200 && ca.streams[s48].body[..] == "ka-reused-2");
    assert(query_worker_i64(stop_tx, live_rx, H3_TAG_QUERY) == 0);

    // 9c. SendUpstreamHead !upstream_wrote_any failover retry on RST (keeps up_head slabs).
    h3_cli_send_request(ca, 52, "GET", "a.example.test", "/rst-prime", "", "", true);
    let s52 = pump_client_stream_fin(ca, 52);
    assert(ca.streams[s52].status == 200 && ca.streams[s52].body[..] == "primed");
    assert(query_worker_i64(stop_tx, live_rx, H3_TAG_QUERY) == 0);

    h3_cli_send_request(ca, 56, "GET", "a.example.test", "/rst-failover", "", "", true);
    let s56 = pump_client_stream_fin(ca, 56);
    assert(ca.streams[s56].status == 200 && ca.streams[s56].body[..] == "failover-1");
    assert(query_worker_i64(stop_tx, live_rx, H3_TAG_RST_CHK) == 1);
}

fn wait_worker_live_count(
    stop_tx: core::SpscRing&,
    live_rx: core::SpscRing&,
    cli:     TestH3Client&,
    want:    i64,
) {
    let dl = wait_deadline_ns(3000);
    while core::as_nanos(core::monotonic_now()) < dl {
        h3_cli_pump(cli);
        if query_worker_i64(stop_tx, live_rx, H3_TAG_P0_TOTAL) == want { return; }
        core::sleep(core::millis(5));
    }
    assert(false);
}

fn verify_h3_multistream_teardown(
    up_port:     u16,
    bad_port:    u16,
    tls_up_port: u16,
    cert_path:   const u8[:],
    key_path:    const u8[:],
    a_cert:      const u8[:],
    a_key:       const u8[:],
    b_cert:      const u8[:],
    b_key:       const u8[:],
    trust_a_pem: const u8[:],
    sse_open_tx: core::SpscRing&,
) {
    let t_tcp = net::tcp_listen("127.0.0.1", 0, 16);
    let t_udp = net::udp_open_dual("::", 0, 0);
    assert(t_tcp > 0 && net::tcp_set_nonblocking(t_tcp, true) && t_udp > 0);
    defer net::tcp_close(t_tcp);
    let t_port = net::tcp_getsockname_port(t_udp);

    let s_snap, ok1 = core::spsc_init(2048);
    let s_stop, ok2 = core::spsc_init(16);
    let s_live, ok3 = core::spsc_init(32);
    assert(ok1 && ok2 && ok3);
    defer {
        state::spsc_discard_framed_rx(s_snap);
        core::spsc_close(s_snap);
        core::spsc_close(s_stop);
        core::spsc_close(s_live);
    };

    var coord_td = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(coord_td);
    init_h3_coordinator(
        t_port, up_port, bad_port, tls_up_port, up_port, 0, cert_path, key_path,
        a_cert, a_key, b_cert, b_key, "route-td", true, coord_td,
    );
    push_h3_snapshot(coord_td, s_snap);

    let td_tid = thread_spawn(run_h3_worker_loop, WorkerRunnerArgs {
        tcp_fd:             t_tcp,
        udp_fd:             t_udp,
        snap_rx:            s_snap,
        stop_rx:            s_stop,
        live_tx:            s_live,
        close_before_final: true,
        ..
    });

    var cm = TestH3Client { .. };
    let od_m: u8[8] = [0xA9, 1, 2, 3, 4, 5, 6, 7];
    let sc_m: u8[4] = [0xB9, 1, 2, 3];
    h3_cli_connect("127.0.0.1", "127.0.0.1", t_port, "a.example.test", trust_a_pem, od_m[..], sc_m[..], cm);
    defer close_test_h3_client(cm);

    h3_cli_send_request(cm, 0, "GET", "a.example.test", "/sse", "", "", true);
    wait_spsc_tag(sse_open_tx, H3_TAG_SSE_OPEN);
    assert(query_worker_i64(s_stop, s_live, H3_TAG_P0_TOTAL) == 1);

    h3_cli_send_request(cm, 4, "GET", "a.example.test", "/sse", "", "", true);
    wait_spsc_tag(sse_open_tx, H3_TAG_SSE_OPEN);
    assert(query_worker_i64(s_stop, s_live, H3_TAG_P0_TOTAL) == 2);

    h3_cli_send_reset(cm, 0, rfc::H3_ERR_REQUEST_CANCELLED);
    wait_worker_live_count(s_stop, s_live, cm, 1);

    assert(state::spsc_send_framed_msg(s_stop, H3_TAG_STOP, "stop"));
    assert(wait_spsc_i64(s_live, H3_TAG_FINAL) == 0);
    assert(thread_wait(td_tid));
}

struct H3MwGwArgs {
    config_path: u8[..256]      = [],
    ready_ring:  core::SpscRing = core::SpscRing { .. },
}

thread_fn run_h3_mw_gw(args: H3MwGwArgs) {
    assert(gateway::run_gateway_from_file(args.config_path[..], args.ready_ring));
}

fn write_h3_mw_config(
    cfg_path:  const u8[:],
    mw_port:   u16,
    ctrl_port: u16,
    up_port:   u16,
    cert_path: const u8[:],
    key_path:  const u8[:],
) {
    var cfg_json: u8[>..] = [];
    cfg_json.append("{\"listeners\":[{\"name\":\"h3-mw\",\"bind_host\":\"127.0.0.1\",\"bind_port\":");
    goose_core::format_u64_dec(mw_port, cfg_json);
    cfg_json.append(",\"protocol\":\"https\",\"enable_h2\":true,\"enable_h3\":true,\"tls\":{");
    cfg_json.append("\"cert_file\":\"");
    cfg_json.append(cert_path);
    cfg_json.append("\",\"key_file\":\"");
    cfg_json.append(key_path);
    cfg_json.append("\"}}],\"control\":{\"bind_host\":\"127.0.0.1\",\"bind_port\":");
    goose_core::format_u64_dec(ctrl_port, cfg_json);
    cfg_json.append(",\"bearer_token\":\"0123456789abcdef\"},\"pools\":[{\"name\":\"up-pool\",");
    cfg_json.append("\"health_check\":{\"enabled\":false},\"targets\":[{\"id\":\"up-1\",");
    cfg_json.append("\"host\":\"127.0.0.1\",\"port\":");
    goose_core::format_u64_dec(up_port, cfg_json);
    cfg_json.append(",\"weight\":1}]}],\"routes\":[{\"name\":\"mw\",\"host\":\"*\",");
    cfg_json.append("\"path_prefix\":\"/\",\"pool\":\"up-pool\"}],");
    cfg_json.append("\"runtime\":{\"workers\":2,\"max_conns_per_worker\":64,\"drain_timeout_sec\":2}}");
    assert(write_file(cfg_path, cfg_json[..]));
}

fn verify_h3_ip_limit_eviction_and_body_timeout(
    up_port:     u16,
    bad_port:    u16,
    tls_up_port: u16,
    cert_path:   const u8[:],
    key_path:    const u8[:],
    a_cert:      const u8[:],
    a_key:       const u8[:],
    b_cert:      const u8[:],
    b_key:       const u8[:],
    trust_a_pem: const u8[:],
    sse_open_tx: core::SpscRing&,
    sse_free_tx: core::SpscRing&,
) {
    let t_tcp = net::tcp_listen("127.0.0.1", 0, 16);
    let t_udp = net::udp_open_dual("::", 0, 0);
    assert(t_tcp > 0 && net::tcp_set_nonblocking(t_tcp, true) && t_udp > 0);
    defer net::tcp_close(t_tcp);
    let t_port = net::tcp_getsockname_port(t_udp);

    let s_snap, ok1 = core::spsc_init(2048);
    let s_stop, ok2 = core::spsc_init(16);
    let s_live, ok3 = core::spsc_init(32);
    assert(ok1 && ok2 && ok3);
    defer {
        state::spsc_discard_framed_rx(s_snap);
        core::spsc_close(s_snap);
        core::spsc_close(s_stop);
        core::spsc_close(s_live);
    };

    var coord_sec = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(coord_sec);
    init_h3_coordinator(
        t_port, up_port, bad_port, tls_up_port, up_port, 0, cert_path, key_path,
        a_cert, a_key, b_cert, b_key, "route-sec", true, coord_sec,
    );
    coord_sec.runtime.workers = 1;
    coord_sec.runtime.max_conns_per_ip = 2;
    coord_sec.runtime.min_body_rate_bps = 4096;
    coord_sec.runtime.body_rate_window_ms = 150;
    coord_sec.runtime.max_body_timeout_ms = 400;
    push_h3_snapshot(coord_sec, s_snap);

    let sec_tid = thread_spawn(run_h3_worker_loop, WorkerRunnerArgs {
        tcp_fd:             t_tcp,
        udp_fd:             t_udp,
        snap_rx:            s_snap,
        stop_rx:            s_stop,
        live_tx:            s_live,
        close_before_final: true,
        ..
    });

    // Alert #19: H3 enforces max_conns_per_ip, ip_counts tracking, and idle eviction.
    var c1 = TestH3Client { .. };
    let od1: u8[8] = [0xC1, 1, 2, 3, 4, 5, 6, 7];
    let sc1: u8[4] = [0xD1, 1, 2, 3];
    h3_cli_connect("127.0.0.1", "127.0.0.1", t_port, "a.example.test", trust_a_pem, od1[..], sc1[..], c1);
    defer close_test_h3_client(c1);
    assert(query_worker_i64(s_stop, s_live, H3_TAG_H3_COUNT) == 1);
    assert(query_worker_i64(s_stop, s_live, H3_TAG_IP_COUNT) == 1);

    var c2 = TestH3Client { .. };
    let od2: u8[8] = [0xC2, 1, 2, 3, 4, 5, 6, 7];
    let sc2: u8[4] = [0xD2, 1, 2, 3];
    h3_cli_connect("127.0.0.1", "127.0.0.1", t_port, "a.example.test", trust_a_pem, od2[..], sc2[..], c2);
    defer close_test_h3_client(c2);
    assert(query_worker_i64(s_stop, s_live, H3_TAG_H3_COUNT) == 2);
    assert(query_worker_i64(s_stop, s_live, H3_TAG_IP_COUNT) == 2);

    var c3 = TestH3Client { .. };
    let od3: u8[8] = [0xC3, 1, 2, 3, 4, 5, 6, 7];
    let sc3: u8[4] = [0xD3, 1, 2, 3];
    h3_cli_connect("127.0.0.1", "127.0.0.1", t_port, "a.example.test", trust_a_pem, od3[..], sc3[..], c3);
    defer close_test_h3_client(c3);

    let dl_ev = wait_deadline_ns(2000);
    while !c1.saw_conn_close && core::as_nanos(core::monotonic_now()) < dl_ev {
        h3_cli_pump(c1);
        core::sleep(core::millis(1));
    }
    assert(c1.saw_conn_close);
    assert(query_worker_i64(s_stop, s_live, H3_TAG_H3_COUNT) == 2);
    assert(query_worker_i64(s_stop, s_live, H3_TAG_IP_COUNT) == 2);

    // Alert #20 (min_body_rate_bps): stalled POST body returns 408 Request Timeout.
    h3_cli_send_request(c3, 0, "POST", "a.example.test", "/post-64k", "content-length", "4096", false);
    h3_cli_send_data_paced(c3, 0, "slow", false);
    let st_rate = pump_client_stream_fin(c3, 0, 2500);
    assert(c3.streams[st_rate].status == 408);

    // Alert #20 (max_body_timeout_ms): trickling above min_body_rate_bps hits 408 at 400ms.
    h3_cli_send_request(c3, 4, "POST", "a.example.test", "/post-64k", "content-length", "16384", false);
    var trickle_ok = false;
    var trickle_buf: u8[700] = [0x41; 700];
    let st_abs = find_or_add_cli_stream(c3, 4);
    let dl_abs = wait_deadline_ns(2500);
    while !c3.streams[st_abs].fin_seen && core::as_nanos(core::monotonic_now()) < dl_abs {
        h3_cli_send_data_paced(c3, 4, trickle_buf[..], false);
        h3_cli_pump(c3);
        core::sleep(core::millis(60));
        if c3.streams[st_abs].fin_seen {
            trickle_ok = true;
            break;
        }
    }
    assert(trickle_ok && c3.streams[st_abs].status == 408);

    // Alert #19 (non-idle saturation): 2 active streams block a 3rd conn from the same IP.
    h3_cli_send_request(c2, 0, "GET", "a.example.test", "/sse", "", "", true);
    wait_spsc_tag(sse_open_tx, H3_TAG_SSE_OPEN);
    h3_cli_send_request(c3, 8, "GET", "a.example.test", "/sse", "", "", true);
    wait_spsc_tag(sse_open_tx, H3_TAG_SSE_OPEN);

    var c4 = TestH3Client { .. };
    let od4: u8[8] = [0xC4, 1, 2, 3, 4, 5, 6, 7];
    let sc4: u8[4] = [0xD4, 1, 2, 3];
    let ok_c4 = h3_cli_try_connect(
        "127.0.0.1", "127.0.0.1", t_port, "a.example.test", trust_a_pem, od4[..], sc4[..], 600, c4,
    );
    close_test_h3_client(c4);
    assert(!ok_c4);

    assert(state::spsc_send_framed_msg(sse_free_tx, H3_TAG_SSE_FREE, "go"));
    assert(state::spsc_send_framed_msg(sse_free_tx, H3_TAG_SSE_FREE, "go"));
    let _ = pump_client_stream_fin(c2, 0, 2500);
    let _ = pump_client_stream_fin(c3, 8, 2500);

    // Client-initiated QUIC CONNECTION_CLOSE decrements both h3_active_conn_count and ip_counts.
    var close_plain: u8[..32] = [];
    assert(quic::encode_connection_close_frame(0, 0, "bye", close_plain));
    cli_send_sealed_packet(c2, quic::QuicHeaderType.OneRtt, close_plain[..]);
    var dec_ok = false;
    let dl_dec = wait_deadline_ns(2000);
    while core::as_nanos(core::monotonic_now()) < dl_dec {
        if query_worker_i64(s_stop, s_live, H3_TAG_H3_COUNT) == 1 &&
           query_worker_i64(s_stop, s_live, H3_TAG_IP_COUNT) == 1 {
            dec_ok = true;
            break;
        }
        core::sleep(core::millis(5));
    }
    assert(dec_ok);

    assert(state::spsc_send_framed_msg(s_stop, H3_TAG_STOP, "stop"));
    assert(wait_spsc_i64(s_live, H3_TAG_FINAL) == 0);
    assert(thread_wait(sec_tid));
}

fn verify_multiworker_h3_gateway(
    up_port:   u16,
    cert_path: const u8[:],
    key_path:  const u8[:],
    cert_pem:  const u8[:],
) {
    net::reset_shutdown_signals();
    defer net::reset_shutdown_signals();

    var mw_port: u16 = 0;
    for _ in 16 {
        let tmp_t = net::tcp_listen("127.0.0.1", 0, 1);
        guard tmp_t > 0 else { continue; }
        let p = net::tcp_getsockname_port(tmp_t);
        let tmp_u = net::udp_open_dual("127.0.0.1", p, 0);
        net::tcp_close(tmp_t);
        if tmp_u > 0 {
            net::tcp_close(tmp_u);
            mw_port = p;
            break;
        }
    }
    let tmp_c = net::tcp_listen("127.0.0.1", 0, 1);
    assert(mw_port > 0 && tmp_c > 0);
    let ctrl_port = net::tcp_getsockname_port(tmp_c);
    net::tcp_close(tmp_c);

    let cfg_path = "build/tmp_h3_mw.json";
    write_h3_mw_config(cfg_path, mw_port, ctrl_port, up_port, cert_path, key_path);
    defer { let _ = delete_file(cfg_path); };

    var gw_ready, ok_r = core::spsc_init(4);
    assert(ok_r);
    defer core::spsc_close(gw_ready);

    var gw_args = H3MwGwArgs { ready_ring: gw_ready, .. };
    assert(gw_args.config_path.try_set(cfg_path));
    let gw_tid = thread_spawn(run_h3_mw_gw, gw_args);
    var ready_val: u64 = 0;
    var ready = false;
    let dl_r = wait_deadline_ns(5000);
    while core::as_nanos(core::monotonic_now()) < dl_r {
        if core::spsc_pop(gw_ready, ready_val) && ready_val == 1 {
            ready = true;
            break;
        }
        core::sleep(core::millis(1));
    }
    assert(ready);

    var cmw = TestH3Client { .. };
    let od_m: u8[8] = [0xA4, 1, 2, 3, 4, 5, 6, 7];
    let sc_m: u8[4] = [0xB4, 1, 2, 3];
    h3_cli_connect("127.0.0.1", "127.0.0.1", mw_port, "edge.local", cert_pem, od_m[..], sc_m[..], cmw);
    defer close_test_h3_client(cmw);

    h3_cli_send_request(cmw, 0, "GET", "edge.local", "/get-a", "", "", true);
    let m0 = find_or_add_cli_stream(cmw, 0);
    let dl_g = wait_deadline_ns(4000);
    while !cmw.streams[m0].fin_seen && core::as_nanos(core::monotonic_now()) < dl_g {
        h3_cli_pump(cmw);
        core::sleep(core::millis(1));
    }
    assert(cmw.streams[m0].fin_seen && cmw.streams[m0].status == 200 &&
           cmw.streams[m0].body[..] == "alpha");

    net::request_shutdown();
    let dl_ga = wait_deadline_ns(2000);
    while !cmw.goaway_seen && core::as_nanos(core::monotonic_now()) < dl_ga {
        h3_cli_pump(cmw);
        core::sleep(core::millis(1));
    }
    assert(cmw.goaway_seen);
    assert(thread_wait(gw_tid));
}

fn run_h3_big_hdrs_eof_and_reset_phase(
    ca:          TestH3Client&,
    cb:          TestH3Client&,
    sse_open_tx: const core::SpscRing&,
    w_stop_tx:   const core::SpscRing&,
    w_live_tx:   const core::SpscRing&,
    coord_v2:    state::CoordinatorState&,
    del_cmd:     const state::ControlCmd&,
    del_rep:     state::ControlReply&,
) {
    var big_req_val: u8[>..] = [];
    for _ in H3_BIG_HDR_LEN { big_req_val.push('p'); }
    h3_cli_send_request(ca, 12, "GET", "a.example.test", "/big-resp-hdrs", "x-big-req", big_req_val[..], true);
    let s12_idx = find_or_add_cli_stream(ca, 12);
    pump_clients_until(ca, cb, s12_idx, 0);
    assert(ca.streams[s12_idx].status == 200 && ca.streams[s12_idx].body[..] == "bighead");
    assert(!ca.streams[s12_idx].x_secret_seen && ca.streams[s12_idx].x_big_resp_len == H3_BIG_HDR_LEN);

    h3_cli_send_request(ca, 16, "GET", "a.example.test", "/eof-early", "", "", true);
    let s16_idx = find_or_add_cli_stream(ca, 16);
    pump_clients_until(ca, cb, s16_idx, 0);
    assert(ca.streams[s16_idx].status == 502);

    h3_cli_send_request(ca, 20, "GET", "a.example.test", "/sse", "", "", true);
    wait_spsc_tag(sse_open_tx, H3_TAG_SSE_OPEN);
    assert(query_worker_i64(w_stop_tx, w_live_tx, H3_TAG_QUERY) == 1);
    h3_cli_send_reset(ca, 20, rfc::H3_ERR_REQUEST_CANCELLED);
    let dl_rst = wait_deadline_ns(3000);
    var zeroed = false;
    while core::as_nanos(core::monotonic_now()) < dl_rst {
        h3_cli_pump(ca);
        if query_worker_i64(w_stop_tx, w_live_tx, H3_TAG_QUERY) == 0 {
            zeroed = true;
            break;
        }
        core::sleep(core::millis(5));
    }
    assert(zeroed);
    assert(state::apply_control_cmd(coord_v2, del_cmd, 0, 1002, del_rep));
    assert(del_rep.status_code == 200);
}

fn finish_h3_multiplex_streams(
    ca:          TestH3Client&,
    cb:          TestH3Client&,
    s8_idx:      i64,
    post_body:   const u8[:],
    sse_free_tx: const core::SpscRing&,
    w_stop_tx:   const core::SpscRing&,
    w_live_tx:   const core::SpscRing&,
) {
    h3_cli_send_data_paced(ca, 4, post_body[16384..], true);
    assert(state::spsc_send_framed_msg(sse_free_tx, H3_TAG_SSE_FREE, "go"));
    let s0_idx = find_or_add_cli_stream(ca, 0);
    let s4_idx = find_or_add_cli_stream(ca, 4);
    pump_clients_until(ca, cb, s0_idx, 0);
    pump_clients_until(ca, cb, s4_idx, 0);
    pump_clients_until(ca, cb, s8_idx, 0);
    assert(ca.streams[s0_idx].status == 200 && ca.streams[s0_idx].body[..] == "alpha");
    assert(goose_core::contains(ca.streams[s0_idx].alt_svc[..], "h3=\":"));
    assert(ca.streams[s4_idx].status == 200 && ca.streams[s4_idx].body[..] == "ok:66560");
    assert(ca.streams[s8_idx].body[..] == "data: tick-1\n\ndata: tick-2\n\n");
    let telem_max_act = query_worker_i64(w_stop_tx, w_live_tx, H3_TAG_TELEM);
    assert(telem_max_act >= 0 && telem_max_act <= 4);
}

fn build_h3_pattern_body(n_bytes: i64) -> u8[>..] {
    var out: u8[>..] = [];
    for i in n_bytes { out.push(pattern_byte_at(i)); }
    return out;
}

fn run_h3_multiplex_and_reload_phase(
    ca:          TestH3Client&,
    cb:          TestH3Client&,
    tcp_port:    u16,
    udp_port:    u16,
    up_port:     u16,
    bad_port:    u16,
    tls_up_port: u16,
    rst_port:    u16,
    ca_a_der:    const u8[:],
    def_cert_p:  const u8[:],
    def_key_p:   const u8[:],
    cert_a_pem:  const u8[:],
    key_a_pem:   const u8[:],
    cert_b_pem:  const u8[:],
    key_b_pem:   const u8[:],
    sse_open_tx: const core::SpscRing&,
    sse_free_tx: const core::SpscRing&,
    w_stop_tx:   const core::SpscRing&,
    w_live_tx:   const core::SpscRing&,
    snap_tx:     const core::SpscRing&,
    coord:       state::CoordinatorState&,
) {
    h3_cli_send_request(ca, 0, "GET", "a.example.test", "/get-a", "", "", true);
    h3_cli_send_request(ca, 4, "POST", "a.example.test", "/post-64k", "", "", false);
    let post_body = build_h3_pattern_body(H3_TEST_POST_LEN);
    h3_cli_send_data_paced(ca, 4, post_body[..16384], false);
    h3_cli_send_request(ca, 8, "GET", "a.example.test", "/sse", "", "", true);

    wait_spsc_tag(sse_open_tx, H3_TAG_SSE_OPEN);
    let s8_idx = find_or_add_cli_stream(ca, 8);
    pump_clients_until(ca, cb, s8_idx, 1);
    assert(ca.streams[s8_idx].status == 200 && ca.streams[s8_idx].body[..] == "data: tick-1\n\n");

    let live_during_sse = query_worker_i64(w_stop_tx, w_live_tx, H3_TAG_QUERY);
    assert(live_during_sse >= 1);
    var del_cmd = state::ControlCmd { req_id: 1, op: state::ControlOp.DeleteTarget, .. };
    assert(del_cmd.pool_name.try_set("up-pool") && del_cmd.target_id.try_set("up-1"));
    var del_rep = state::ControlReply { .. };
    assert(!state::apply_control_cmd(coord, del_cmd, live_during_sse as i32, 1001, del_rep));
    assert(del_rep.status_code == 409);

    h3_cli_send_request(cb, 0, "GET", "b.example.test", "/get-a", "", "", true);
    let cb0 = find_or_add_cli_stream(cb, 0);
    pump_clients_until(ca, cb, cb0, 2);
    assert(cb.streams[cb0].status == 200 && cb.streams[cb0].body[..] == "alpha");
    verify_concurrent_tcp_tls_get(tcp_port, ca_a_der);

    var coord_v2 = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(coord_v2);
    init_h3_coordinator(
        udp_port, up_port, bad_port, tls_up_port, rst_port, 0, def_cert_p, def_key_p,
        cert_a_pem, key_a_pem, cert_b_pem, key_b_pem, "route-renamed", true, coord_v2,
    );
    coord_v2.config_version = 2;
    push_h3_snapshot(coord_v2, snap_tx);
    core::sleep(core::millis(20));
    assert(query_worker_i64(w_stop_tx, w_live_tx, H3_TAG_QUERY) >= 1);

    finish_h3_multiplex_streams(
        ca, cb, s8_idx, post_body[..], sse_free_tx, w_stop_tx, w_live_tx,
    );
    run_h3_big_hdrs_eof_and_reset_phase(
        ca, cb, sse_open_tx, w_stop_tx, w_live_tx, coord_v2, del_cmd, del_rep,
    );
}

fn run_h3_drain_and_disable_checks(
    ca:          TestH3Client&,
    cb:          TestH3Client&,
    udp_port:    u16,
    up_port:     u16,
    bad_port:    u16,
    tls_up_port: u16,
    rst_port:    u16,
    def_cert_p:  const u8[:],
    def_key_p:   const u8[:],
    cert_a_pem:  const u8[:],
    key_a_pem:   const u8[:],
    cert_b_pem:  const u8[:],
    key_b_pem:   const u8[:],
    w_stop_tx:   const core::SpscRing&,
    w_live_tx:   const core::SpscRing&,
    snap_tx:     const core::SpscRing&,
) {
    var coord_v3 = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(coord_v3);
    init_h3_coordinator(
        udp_port, up_port, bad_port, tls_up_port, rst_port, bad_port, def_cert_p, def_key_p,
        cert_a_pem, key_a_pem, cert_b_pem, key_b_pem, "route-reindexed", true, coord_v3,
    );
    coord_v3.config_version = 3;
    push_h3_snapshot(coord_v3, snap_tx);
    core::sleep(core::millis(20));
    h3_cli_send_request(ca, 60, "GET", "a.example.test", "/get-a", "", "", true);
    let s60 = pump_client_stream_fin(ca, 60);
    assert(ca.streams[s60].status == 200 && ca.streams[s60].body[..] == "alpha");

    // Alert #18: strict_sni_host rejects H3 authority mismatch with 421 Misdirected Request.
    h3_cli_send_request(ca, 64, "GET", "b.example.test", "/get-a", "", "", true);
    let s64 = pump_client_stream_fin(ca, 64);
    assert(ca.streams[s64].status == 421);

    coord_v3.is_draining = true;
    coord_v3.config_version = 4;
    push_h3_snapshot(coord_v3, snap_tx);
    pump_clients_until(ca, cb, 0, 3);
    assert(cb.goaway_seen);

    core::sleep(core::millis(80));
    h3_cli_pump(ca);
    h3_cli_pump(cb);
    assert(query_worker_i64(w_stop_tx, w_live_tx, H3_TAG_QUERY) == 0);
    assert(query_worker_i64(w_stop_tx, w_live_tx, H3_TAG_INFLIGHT) == 0);

    var coord_v5 = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(coord_v5);
    init_h3_coordinator(
        udp_port, up_port, bad_port, tls_up_port, rst_port, 0, def_cert_p, def_key_p,
        cert_a_pem, key_a_pem, cert_b_pem, key_b_pem, "route-noh3", false, coord_v5,
    );
    coord_v5.config_version = 5;
    push_h3_snapshot(coord_v5, snap_tx);
    core::sleep(core::millis(20));
    assert(query_worker_i64(w_stop_tx, w_live_tx, H3_TAG_INFLIGHT) == 0);
    assert(query_worker_i64(w_stop_tx, w_live_tx, H3_TAG_IDLE_CHK) > 0);
}

fn main() {
    let _ = make_dir("build");
    let def_cert_path = "build/test_h3_default.crt";
    let def_key_path = "build/test_h3_default.key";
    defer {
        let _ = delete_file(def_cert_path);
        let _ = delete_file(def_key_path);
    };

    // 1. Build certificates: default (edge.local), a.example.test (ECDSA fullchain), b.example.test (RSA).
    var ca_a_priv: u8[32] = [0x31; 32];
    ca_a_priv[31] = 0x05;
    var leaf_a_priv: u8[32] = [0x32; 32];
    leaf_a_priv[31] = 0x09;
    var ca_a_der:   u8[..4096] = [];
    var leaf_a_der: u8[..4096] = [];
    build_p256_cert_der(ca_a_priv, ca_a_priv, "Edge Root A", "Edge Root A", true, "", ca_a_der);
    build_p256_cert_der(ca_a_priv, leaf_a_priv, "Edge Root A", "a.example.test", false, "a.example.test", leaf_a_der);
    var trust_a_pem: u8[>..] = [];
    append_pem_block("CERTIFICATE", ca_a_der[..], trust_a_pem);
    var cert_a_pem: u8[>..] = [];
    append_pem_block("CERTIFICATE", leaf_a_der[..], cert_a_pem);
    append_pem_block("CERTIFICATE", ca_a_der[..], cert_a_pem);
    var key_a_pem: u8[>..] = [];
    build_p256_pkcs8_pem(leaf_a_priv, key_a_pem);

    var cert_b_der: u8[..4096] = [];
    build_rsa_leaf_cert_der("b.example.test", "b.example.test", cert_b_der);
    var cert_b_pem: u8[>..] = [];
    append_pem_block("CERTIFICATE", cert_b_der[..], cert_b_pem);
    var key_b_pem: u8[>..] = [];
    build_rsa_pkcs1_pem(key_b_pem);

    var def_priv: u8[32] = [0x41; 32];
    def_priv[31] = 0x03;
    var def_der: u8[..4096] = [];
    build_p256_cert_der(def_priv, def_priv, "edge.local", "edge.local", false, "edge.local", def_der);
    var def_cert_pem: u8[>..] = [];
    append_pem_block("CERTIFICATE", def_der[..], def_cert_pem);
    var def_key_pem: u8[>..] = [];
    build_p256_pkcs8_pem(def_priv, def_key_pem);
    assert(write_file(def_cert_path, def_cert_pem[..]));
    assert(write_file(def_key_path, def_key_pem[..]));

    // 2. Bind mock HTTP/1.1 upstream, TCP TLS listener, and dual-stack "::" UDP socket.
    let up_fd = net::tcp_listen("127.0.0.1", 0, 32);
    assert(up_fd > 0 && net::tcp_set_nonblocking(up_fd, true));
    let up_port = net::tcp_getsockname_port(up_fd);

    let tls_up_fd = net::tcp_listen("127.0.0.1", 0, 16);
    assert(tls_up_fd > 0 && net::tcp_set_nonblocking(tls_up_fd, true));
    let tls_up_port = net::tcp_getsockname_port(tls_up_fd);

    let rst_up_fd = net::tcp_listen("127.0.0.1", 0, 16);
    assert(rst_up_fd > 0 && net::tcp_set_nonblocking(rst_up_fd, true));
    let rst_port = net::tcp_getsockname_port(rst_up_fd);

    let dead_probe_fd = net::tcp_listen("127.0.0.1", 0, 1);
    assert(dead_probe_fd > 0);
    let bad_port = net::tcp_getsockname_port(dead_probe_fd);
    net::tcp_close(dead_probe_fd);

    let tcp_fd = net::tcp_listen("127.0.0.1", 0, 32);
    assert(tcp_fd > 0 && net::tcp_set_nonblocking(tcp_fd, true));
    let tcp_port = net::tcp_getsockname_port(tcp_fd);

    let udp_fd = net::udp_open_dual("::", 0, 0);
    assert(udp_fd > 0);
    let udp_port = net::tcp_getsockname_port(udp_fd);
    assert(udp_port > 0);

    let sse_open_tx, ok_so = core::spsc_init(16);
    let sse_free_tx, ok_sf = core::spsc_init(16);
    let rst_kill_tx, ok_rk = core::spsc_init(16);
    let rst_ack_tx, ok_ra = core::spsc_init(16);
    let up_stop_tx, ok_us = core::spsc_init(16);
    let tls_stop_tx, ok_ts = core::spsc_init(16);
    let snap_tx, ok_sn = core::spsc_init(4096);
    let w_stop_tx, ok_ws = core::spsc_init(16);
    let w_live_tx, ok_wl = core::spsc_init(64);
    assert(ok_so && ok_sf && ok_rk && ok_ra && ok_us && ok_ts && ok_sn && ok_ws && ok_wl);
    defer {
        state::spsc_discard_framed_rx(snap_tx);
        core::spsc_close(sse_open_tx);
        core::spsc_close(sse_free_tx);
        core::spsc_close(rst_kill_tx);
        core::spsc_close(rst_ack_tx);
        core::spsc_close(up_stop_tx);
        core::spsc_close(tls_stop_tx);
        core::spsc_close(snap_tx);
        core::spsc_close(w_stop_tx);
        core::spsc_close(w_live_tx);
    };

    let up_tid = thread_spawn(run_mock_upstream_loop, MockServerArgs {
        listen_fd:   up_fd, rst_fd: rst_up_fd, sse_open_tx: sse_open_tx,
        sse_free_rx: sse_free_tx, rst_kill_rx: rst_kill_tx, rst_ack_tx: rst_ack_tx, stop_rx: up_stop_tx,
    });
    var tls_args = MockTlsServerArgs { listen_fd: tls_up_fd, stop_rx: tls_stop_tx, .. };
    assert(tls_args.cert_pem.try_set(cert_a_pem[..]) && tls_args.key_pem.try_set(key_a_pem[..]));
    let tls_up_tid = thread_spawn(run_mock_tls_up_loop, tls_args);

    var w_args = WorkerRunnerArgs {
        tcp_fd:  tcp_fd, udp_fd: udp_fd, snap_rx: snap_tx, stop_rx: w_stop_tx,
        live_tx: w_live_tx, enable_rst_hook: true, rst_kill_tx: rst_kill_tx, rst_ack_rx: rst_ack_tx, ..
    };
    assert(w_args.up_ca_der.try_set(ca_a_der[..]));
    let w_tid = thread_spawn(run_h3_worker_loop, w_args);

    var coord = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(coord);
    init_h3_coordinator(
        udp_port, up_port, bad_port, tls_up_port, rst_port, 0, def_cert_path, def_key_path,
        cert_a_pem[..], key_a_pem[..], cert_b_pem[..], key_b_pem[..], "route-main", true, coord,
    );
    push_h3_snapshot(coord, snap_tx);

    var ca = TestH3Client { .. };
    let od_a: u8[8] = [0xA1, 1, 2, 3, 4, 5, 6, 7];
    let sc_a: u8[4] = [0xB1, 1, 2, 3];
    h3_cli_connect("127.0.0.1", "127.0.0.1", udp_port, "a.example.test", trust_a_pem[..], od_a[..], sc_a[..], ca);
    defer close_test_h3_client(ca);

    var cb = TestH3Client { .. };
    let od_b: u8[8] = [0xA2, 1, 2, 3, 4, 5, 6, 7];
    let sc_b: u8[4] = [0xB2, 1, 2, 3];
    h3_cli_connect("::", "::1", udp_port, "b.example.test", cert_b_pem[..], od_b[..], sc_b[..], cb);
    defer close_test_h3_client(cb);

    var cc = TestH3Client { .. };
    let od_c: u8[8] = [0xA3, 1, 2, 3, 4, 5, 6, 7];
    let sc_c: u8[4] = [0xB3, 1, 2, 3];
    h3_cli_connect("127.0.0.1", "127.0.0.1", udp_port, "edge.local", def_cert_pem[..], od_c[..], sc_c[..], cc);
    defer close_test_h3_client(cc);
    assert(query_worker_i64(w_stop_tx, w_live_tx, H3_TAG_IDLE_CHK) > 0);

    run_h3_multiplex_and_reload_phase(
        ca, cb, tcp_port, udp_port, up_port, bad_port, tls_up_port, rst_port,
        ca_a_der[..], def_cert_path, def_key_path, cert_a_pem[..], key_a_pem[..],
        cert_b_pem[..], key_b_pem[..], sse_open_tx, sse_free_tx, w_stop_tx, w_live_tx, snap_tx, coord,
    );
    verify_h3_resilience_scenarios(ca, cc, w_stop_tx, w_live_tx);
    verify_h3_keepalive_and_rst_failover(ca, w_stop_tx, w_live_tx);
    run_h3_drain_and_disable_checks(
        ca, cb, udp_port, up_port, bad_port, tls_up_port, rst_port, def_cert_path, def_key_path,
        cert_a_pem[..], key_a_pem[..], cert_b_pem[..], key_b_pem[..], w_stop_tx, w_live_tx, snap_tx,
    );

    assert(query_worker_i64(w_stop_tx, w_live_tx, H3_TAG_ALOG_CHK) == 1);
    assert(state::spsc_send_framed_msg(w_stop_tx, H3_TAG_STOP, "stop"));
    wait_spsc_tag(w_live_tx, H3_TAG_FINAL);
    assert(thread_wait(w_tid));
    verify_h3_multistream_teardown(
        up_port, bad_port, tls_up_port, def_cert_path, def_key_path,
        cert_a_pem[..], key_a_pem[..], cert_b_pem[..], key_b_pem[..], trust_a_pem[..], sse_open_tx,
    );
    verify_h3_ip_limit_eviction_and_body_timeout(
        up_port, bad_port, tls_up_port, def_cert_path, def_key_path,
        cert_a_pem[..], key_a_pem[..], cert_b_pem[..], key_b_pem[..], trust_a_pem[..],
        sse_open_tx, sse_free_tx,
    );
    verify_multiworker_h3_gateway(up_port, def_cert_path, def_key_path, def_cert_pem[..]);

    assert(state::spsc_send_framed_msg(up_stop_tx, H3_TAG_STOP, "stop"));
    assert(thread_wait(up_tid));
    assert(state::spsc_send_framed_msg(tls_stop_tx, H3_TAG_STOP, "stop"));
    assert(thread_wait(tls_up_tid));
    net::tcp_close(rst_up_fd);
    net::tcp_close(tls_up_fd);
    net::tcp_close(tcp_fd);
    net::tcp_close(up_fd);
    print("DATAPLANE_H3_MULTIPLEX_OK\n");
}
