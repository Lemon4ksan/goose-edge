// SPDX-License-Identifier: Apache-2.0

// Public RFC 8737 ACME TLS-ALPN-01 self-signed challenge certificate builder.
namespace acme_mgr;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import .storage_internal;

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

// RFC 8737 Section 3: id-pe-acmeIdentifier OID 1.3.6.1.5.5.7.1.31.
const OID_PE_ACME_IDENTIFIER: const u8[8] = [
    0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x1F,
];

// X.520 commonName OID 2.5.4.3.
const OID_COMMON_NAME: const u8[3] = [0x55, 0x04, 0x03];

const ASN1_TAG_BOOLEAN:          u8  = 0x01;
const ASN1_TAG_UTF8_STRING:      u8  = 0x0C;
const ASN1_TAG_UTC_TIME:         u8  = 0x17;
const ASN1_TAG_GENERALIZED_TIME: u8  = 0x18;
const ASN1_TAG_CTX3_CONSTRUCTED: u8  = 0xA3;
const ALPN01_VALID_BACKDATE_SEC: i64 = 3600;
const ALPN01_VALID_DURATION_SEC: i64 = 86400;

inline fn append_2digit_dec(out: u8[..16]&, v: i64) -> bool {
    let clamped = min(max(v, 0), 99);
    let hi = '0' + (clamped / 10);
    let lo = '0' + (clamped % 10);
    return out.try_push(hi as u8) && out.try_push(lo as u8);
}

// Encodes a Unix timestamp as ASN.1 DER UTCTime (1950..2049) or GeneralizedTime (>= 2050)
// per RFC 5280 Section 4.1.2.5.
//
// Example:
//   unix_sec = 1704067200 -> appends UTCTime TLV "240101000000Z"
checkfree fn append_x509_time_tlv(out: u8[>..]&, unix_sec: i64) -> bool {
    let y, m, d, hh, mm, ss = core::civil_parts(core::unix(unix_sec, 0));
    guard y >= 1950 && y <= 9999 else { return false; }
    var ts: u8[..16] = [];
    var tag = ASN1_TAG_UTC_TIME;
    if y < 2050 {
        guard append_2digit_dec(ts, y % 100) else { return false; }
    } else {
        tag = ASN1_TAG_GENERALIZED_TIME;
        guard append_2digit_dec(ts, y / 100) && append_2digit_dec(ts, y % 100) else {
            return false;
        }
    }
    guard append_2digit_dec(ts, m) && append_2digit_dec(ts, d) &&
        append_2digit_dec(ts, hh) && append_2digit_dec(ts, mm) &&
        append_2digit_dec(ts, ss) && ts.try_push('Z') else {
        return false;
    }
    return tls::csr_append_tlv(out, tag, ts[..]);
}

abortfree fn encode_x509_cn_name(cn: const u8[:], out: u8[>..]&) -> bool {
    var atv_body: u8[>..] = [];
    guard tls::csr_append_tlv(atv_body, rfc::ASN1_TAG_OID, OID_COMMON_NAME[..]) &&
        tls::csr_append_tlv(atv_body, ASN1_TAG_UTF8_STRING, cn) else {
        return false;
    }
    var atv_seq: u8[>..] = [];
    guard tls::csr_append_tlv(atv_seq, rfc::ASN1_TAG_SEQUENCE, atv_body[..]) else { return false; }
    var rdn_set: u8[>..] = [];
    guard tls::csr_append_tlv(rdn_set, rfc::ASN1_TAG_SET, atv_seq[..]) else { return false; }
    return tls::csr_append_tlv(out, rfc::ASN1_TAG_SEQUENCE, rdn_set[..]);
}

// Encodes X.509v3 extensions `[3] EXPLICIT SEQUENCE` containing SubjectAltName (`dNSName`)
// and critical `id-pe-acmeIdentifier` (`OCTET STRING` of `SHA-256(key_auth)`) per RFC 8737 §3.
fn encode_alpn01_extensions(
    domain:   const u8[:],
    key_auth: const u8[:],
    out:      u8[>..]&,
) -> bool {
    var gname: u8[>..] = [];
    guard tls::csr_append_tlv(gname, rfc::ASN1_TAG_GENERAL_NAME_DNS, domain) else { return false; }
    var san_val: u8[>..] = [];
    guard tls::csr_append_tlv(san_val, rfc::ASN1_TAG_SEQUENCE, gname[..]) else { return false; }
    var san_ext_body: u8[>..] = [];
    guard tls::csr_append_tlv(san_ext_body, rfc::ASN1_TAG_OID, rfc::OID_SUBJECT_ALT_NAME[..]) &&
        tls::csr_append_tlv(san_ext_body, rfc::ASN1_TAG_OCTET_STRING, san_val[..]) else {
        return false;
    }

    let digest = core::sha256(key_auth);
    var inner_oct: u8[>..] = [];
    guard tls::csr_append_tlv(inner_oct, rfc::ASN1_TAG_OCTET_STRING, digest[..]) else {
        return false;
    }
    let der_true: const u8[1] = [0xFF];
    var acme_ext_body: u8[>..] = [];
    guard tls::csr_append_tlv(acme_ext_body, rfc::ASN1_TAG_OID, OID_PE_ACME_IDENTIFIER[..]) &&
        tls::csr_append_tlv(acme_ext_body, ASN1_TAG_BOOLEAN, der_true[..]) &&
        tls::csr_append_tlv(acme_ext_body, rfc::ASN1_TAG_OCTET_STRING, inner_oct[..]) else {
        return false;
    }

    var exts_body: u8[>..] = [];
    guard tls::csr_append_tlv(exts_body, rfc::ASN1_TAG_SEQUENCE, san_ext_body[..]) &&
        tls::csr_append_tlv(exts_body, rfc::ASN1_TAG_SEQUENCE, acme_ext_body[..]) else {
        return false;
    }
    var exts_seq: u8[>..] = [];
    guard tls::csr_append_tlv(exts_seq, rfc::ASN1_TAG_SEQUENCE, exts_body[..]) else {
        return false;
    }
    return tls::csr_append_tlv(out, ASN1_TAG_CTX3_CONSTRUCTED, exts_seq[..]);
}

checkfree fn encode_der_cert_to_pem(der: const u8[:], out_pem: u8[>..]&) -> bool {
    var b64: u8[>..] = [];
    core::base64_encode(der, b64);
    guard b64.len > 0 else { return false; }
    out_pem.append("-----BEGIN CERTIFICATE-----\n");
    var off: i64 = 0;
    while off < b64.len {
        let end = min(off + 64, b64.len);
        guard off >= 0 && end >= off && end <= b64.len else { return false; }
        out_pem.append(b64[off..end]);
        out_pem.push('\n');
        off = end;
    }
    out_pem.append("-----END CERTIFICATE-----\n");
    return true;
}

fn assemble_alpn01_tbs_der(
    domain:      const u8[:],
    key_auth:    const u8[:],
    now_unix:    i64,
    pub_key:     const u8[65]&,
    sig_alg_tlv: const u8[:],
    out_tbs_tlv: u8[>..]&,
) -> bool {
    var serial: u8[16] = [0; 16];
    guard core::csprng_fill(serial[..]) else { return false; }
    serial[0] = (serial[0] & 0x7F) | 0x40;

    let eff_now = if now_unix > 0 { now_unix } else { core::now().unix() };
    var validity_body: u8[>..] = [];
    guard append_x509_time_tlv(validity_body, goose_core::sub_sat_i64(eff_now, ALPN01_VALID_BACKDATE_SEC)) &&
        append_x509_time_tlv(validity_body, goose_core::add_sat_i64(eff_now, ALPN01_VALID_DURATION_SEC)) else {
        return false;
    }
    var name_tlv: u8[>..] = [];
    guard encode_x509_cn_name(domain, name_tlv) else { return false; }

    // RFC 5280 Section 4.1: TBSCertificate (v3, serial, sigAlg, issuer, validity, subject, SPKI, exts).
    let v3_hdr: const u8[5] = [0xA0, 0x03, 0x02, 0x01, 0x02];
    var tbs_body: u8[>..] = [];
    tbs_body.append(v3_hdr[..]);
    guard tls::csr_append_tlv(tbs_body, rfc::ASN1_TAG_INTEGER, serial[..]) else { return false; }
    tbs_body.append(sig_alg_tlv);
    tbs_body.append(name_tlv[..]);
    guard tls::csr_append_tlv(tbs_body, rfc::ASN1_TAG_SEQUENCE, validity_body[..]) else {
        return false;
    }
    tbs_body.append(name_tlv[..]);
    guard tls::csr_encode_p256_spki(pub_key, tbs_body) &&
        encode_alpn01_extensions(domain, key_auth, tbs_body) else {
        return false;
    }
    return tls::csr_append_tlv(out_tbs_tlv, rfc::ASN1_TAG_SEQUENCE, tbs_body[..]);
}

// Builds a self-signed ECDSA P-256 X.509v3 challenge certificate and PKCS#8 key PEM for
// ACME `tls-alpn-01` validation (RFC 8737 Section 3). Clears and zeroizes outputs on error.
//
// Example:
//   build_tls_alpn01_cert_pem("example.com", "tok.thumb", 1704067200, cert_pem, key_pem) -> true
fn build_tls_alpn01_cert_pem(
    domain:       const u8[:],
    key_auth:     const u8[:],
    now_unix:     i64,
    out_cert_pem: u8[>..]&,
    out_key_pem:  u8[>..]&,
) -> bool {
    out_cert_pem.clear();
    core::secure_zeroize_slice(out_key_pem[..]);
    out_key_pem.clear();
    var committed = false;
    defer if !committed {
        out_cert_pem.clear();
        core::secure_zeroize_slice(out_key_pem[..]);
        out_key_pem.clear();
    };

    guard domain.len >= 1 && domain.len <= acme_mgr_internal::MAX_DOMAIN_NAME_LEN &&
        !domain.contains_byte('*') && tls::validate_san_dns_name(domain) &&
        acme_mgr_internal::is_valid_http01_key_auth(key_auth) else {
        return false;
    }

    var priv_key: u8[32] = [0; 32];
    defer core::secure_zeroize_32(priv_key);
    guard acme_mgr_internal::generate_p256_private_key(priv_key) else { return false; }
    let pub_key = core::ecdsa_p256_public_key(priv_key);
    guard pub_key[0] == 0x04 else { return false; }
    var key_pem_buf, ok_kp = acme_mgr_internal::encode_p256_pkcs8_pem(priv_key);
    defer core::secure_zeroize_slice(key_pem_buf[..]);
    guard ok_kp else { return false; }

    var sig_alg_body: u8[>..] = [];
    guard tls::csr_append_tlv(sig_alg_body, rfc::ASN1_TAG_OID, rfc::OID_SIG_ECDSA_SHA256[..]) else {
        return false;
    }
    var sig_alg_tlv: u8[>..] = [];
    guard tls::csr_append_tlv(sig_alg_tlv, rfc::ASN1_TAG_SEQUENCE, sig_alg_body[..]) else {
        return false;
    }
    var tbs_tlv: u8[>..] = [];
    guard assemble_alpn01_tbs_der(
        domain, key_auth, now_unix, pub_key, sig_alg_tlv[..], tbs_tlv,
    ) else {
        return false;
    }

    let raw_sig = core::ecdsa_p256_sign(priv_key, tbs_tlv[..]);
    var der_sig: u8[..72] = [];
    guard core::ecdsa_p256_encode_der_sig(raw_sig, der_sig) else { return false; }
    var sig_bits: u8[>..] = [];
    sig_bits.push(0x00);
    sig_bits.append(der_sig[..]);

    var cert_body: u8[>..] = [];
    cert_body.append(tbs_tlv[..]);
    cert_body.append(sig_alg_tlv[..]);
    guard tls::csr_append_tlv(cert_body, rfc::ASN1_TAG_BIT_STRING, sig_bits[..]) else {
        return false;
    }
    var cert_der: u8[>..] = [];
    guard tls::csr_append_tlv(cert_der, rfc::ASN1_TAG_SEQUENCE, cert_body[..]) &&
        encode_der_cert_to_pem(cert_der[..], out_cert_pem) else {
        return false;
    }
    out_key_pem.append(key_pem_buf[..]);
    committed = true;
    return true;
}
