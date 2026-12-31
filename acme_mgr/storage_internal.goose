// SPDX-License-Identifier: Apache-2.0

// Internal P-256 key encoding/validation, path hygiene, and cert promotion helpers for ACME storage.
namespace acme_mgr_internal;

import std;
import os;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import goose_path from "Lemon4ksan/goose-path@v0.1.0";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";

namespace core = wing_core;
namespace tls = wing_tls;

const MAX_STORAGE_DIR_LEN:        i64 = 256;
const MAX_DOMAIN_NAME_LEN:        i64 = 253;
const MAX_STORAGE_PATH_LEN:       i64 = 600;
const MAX_KEY_PEM_DISK_LEN:       i64 = 8192;
const MAX_CERT_PEM_DISK_LEN:      i64 = 16384;
const MAX_CHALLENGE_TOKEN_LEN:    i64 = 128;
const MAX_CHALLENGE_KEY_AUTH_LEN: i64 = 512;
const MAX_LEADER_NODE_ID_LEN:     i64 = 64;

const P256_PKCS8_PREFIX: const u8[36] = [
    0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86,
    0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D,
    0x03, 0x01, 0x07, 0x04, 0x6D, 0x30, 0x6B, 0x02, 0x01, 0x01, 0x04, 0x20,
];

const P256_PKCS8_PUB_PREFIX: const u8[5] = [0xA1, 0x44, 0x03, 0x42, 0x00];

// FIPS 186-4 Section D.1.2.3: NIST P-256 curve order n (big-endian 32 bytes).
const P256_ORDER_BYTES: const u8[32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84,
    0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

struct StagedCertPaths {
    cert_path: u8[..600] = [],
    key_path:  u8[..600] = [],
    cert_new:  u8[..600] = [],
    key_new:   u8[..600] = [],
    key_bak:   u8[..600] = [],
}

// Constant-time validation checking 0 < priv_key < P256_ORDER_BYTES (SEC 2 Section 2.4.2).
abortfree fn is_valid_p256_scalar(priv_key: const u8[32]&) -> bool {
    var nonzero: i32 = 0;
    var borrow:  i32 = 0;
    for rev in 32 {
        let idx = 31 - rev;
        let ki = priv_key[idx] as i32;
        let ni = P256_ORDER_BYTES[idx] as i32;
        nonzero = nonzero | ki;
        let diff = ki - ni - borrow;
        borrow = (diff >> 8) & 1;
    }
    return nonzero != 0 && borrow == 1;
}

abortfree fn generate_p256_private_key(out_priv: u8[32]&) -> bool {
    core::secure_zeroize_32(out_priv);
    var committed = false;
    defer if !committed { core::secure_zeroize_32(out_priv); };
    for _ in 16 {
        guard core::csprng_fill(out_priv[..]) else { return false; }
        if is_valid_p256_scalar(out_priv) {
            committed = true;
            return true;
        }
    }
    return false;
}

// Encodes a validated ECDSA P-256 private scalar as PKCS#8 PEM (RFC 5958 / RFC 5915).
//
// Example:
//   priv_key = [32 valid P-256 scalar bytes]
//   returns: ("-----BEGIN PRIVATE KEY-----\n...", true)
fn encode_p256_pkcs8_pem(priv_key: const u8[32]&) -> u8[..512], bool {
    var out_pem: u8[..512] = [];
    guard is_valid_p256_scalar(priv_key) else { return out_pem, false; }
    let pub65 = core::ecdsa_p256_public_key(priv_key);
    guard pub65[0] == 0x04 else { return out_pem, false; }

    var der: u8[138]   = [0; 138];
    var b64: u8[..256] = [];
    defer {
        core::secure_zeroize_slice(der[..]);
        core::secure_zeroize_slice(b64[..]);
    };

    for i in 36 { der[i] = P256_PKCS8_PREFIX[i]; }
    for i in 32 { der[36 + i] = priv_key[i]; }
    for i in 5 { der[68 + i] = P256_PKCS8_PUB_PREFIX[i]; }
    for i in 65 { der[73 + i] = pub65[i]; }

    core::base64_encode(der[..], b64);
    let b64_s = b64[..];
    guard b64_s.len == 184 else { return out_pem, false; }

    var committed = false;
    defer if !committed { core::secure_zeroize_slice(out_pem[..]); out_pem.clear(); };
    guard out_pem.try_append("-----BEGIN PRIVATE KEY-----\n") &&
        out_pem.try_append(b64_s[0..64]) && out_pem.try_push('\n') &&
        out_pem.try_append(b64_s[64..128]) && out_pem.try_push('\n') &&
        out_pem.try_append(b64_s[128..184]) && out_pem.try_push('\n') &&
        out_pem.try_append("-----END PRIVATE KEY-----\n") else {
        return out_pem, false;
    }
    committed = true;
    return out_pem, true;
}

// Parses a PKCS#8 or SEC1 PEM block strictly into a valid ECDSA P-256 private scalar (RFC 5958).
// Clears and zeroizes `out_priv` on any error.
//
// Example:
//   pem = "-----BEGIN PRIVATE KEY-----\n..."
//   returns: true with 32-byte scalar in `out_priv`
fn parse_p256_key_pem_strict(pem: const u8[:], out_priv: u8[32]&) -> bool {
    core::secure_zeroize_32(out_priv);
    var committed = false;
    defer if !committed { core::secure_zeroize_32(out_priv); };
    guard pem.len > 0 && pem.len <= MAX_KEY_PEM_DISK_LEN else { return false; }

    let kind, ok = tls::parse_private_key_pem(pem, out_priv);
    guard ok && kind == tls::PrivateKeyKind.EcdsaP256 else { return false; }
    guard is_valid_p256_scalar(out_priv) else { return false; }
    committed = true;
    return true;
}

fn is_valid_storage_path_chars(path: const u8[:], max_len: i64) -> bool {
    return path.len >= 1 && path.len <= max_len && !goose_path::has_control_byte(path);
}

abortfree fn trim_dir_tail(path: const u8[:]) -> const u8[:] {
    var end = path.len;
    while end > 1 && end <= path.len {
        let tail = path[end - 1];
        if (tail != '/' && tail != '\\') || (end == 3 && path[1] == ':') { break; }
        end -= 1;
    }
    guard end >= 0 && end <= path.len else { return path; }
    return path[..end];
}

inline fn ensure_single_dir(dir: const u8[:]) -> bool {
    if is_dir(dir) { return true; }
    if make_dir(dir) { return true; }
    return is_dir(dir);
}

abortfree inline fn should_create_dir_prefix(target: const u8[:], idx: i64) -> bool {
    guard idx > 0 && idx < target.len else { return false; }
    let b = target[idx];
    if b != '/' && b != '\\' { return false; }
    if idx == 2 && target[1] == ':' { return false; }
    let prev = target[idx - 1];
    return prev != '/' && prev != '\\';
}

abortfree fn ensure_dir_recursive(dir_path: const u8[:]) -> bool {
    guard is_valid_storage_path_chars(dir_path, MAX_STORAGE_PATH_LEN) else { return false; }
    let target = trim_dir_tail(dir_path);
    if is_dir(target) { return true; }

    for i in target.len {
        if should_create_dir_prefix(target, i) {
            guard ensure_single_dir(target[..i]) else { return false; }
        }
    }
    return ensure_single_dir(target);
}

abortfree fn ensure_parent_dir(file_path: const u8[:]) -> bool {
    let last_fwd = file_path.last_index_of_byte('/');
    let last_bak = file_path.last_index_of_byte('\\');
    let sep_idx = max(last_fwd, last_bak);
    guard sep_idx > 0 && sep_idx < file_path.len else { return true; }
    if sep_idx == 2 && file_path[1] == ':' { return true; }
    return ensure_dir_recursive(file_path[..sep_idx]);
}

// Validates a domain name against path-traversal hazards and maps it to a safe lowercase stem.
//
// Example:
//   domain = "*.Example.Test" -> returns: ("_wildcard.example.test", true)
//   domain = "../evil"        -> returns: ("", false)
checkfree fn validate_and_normalize_domain_stem(domain: const u8[:]) -> u8[..264], bool {
    var stem: u8[..264] = [];
    guard domain.len >= 1 && domain.len <= MAX_DOMAIN_NAME_LEN else { return stem, false; }
    guard domain.contains_byte('.') && !domain.eq_ascii_fold("account") else { return stem, false; }
    guard !domain.contains_byte('_') else { return stem, false; }

    var label_src = domain;
    if domain.starts_with("*.") {
        guard domain.len >= 5 else { return stem, false; }
        label_src = domain[2..];
        guard label_src.contains_byte('.') else { return stem, false; }
        guard stem.try_append("_wildcard.") else { return stem, false; }
    }
    guard !label_src.contains_byte('*') && tls::validate_san_dns_name(label_src) else {
        stem.clear();
        return stem, false;
    }
    guard stem.try_append(label_src) else {
        stem.clear();
        return stem, false;
    }
    goose_core::make_ascii_lowercase(stem[..]);
    guard goose_path::validate_out_vfs_segment(stem[..], 264) == goose_path::Error.Ok else {
        stem.clear();
        return stem, false;
    }
    return stem, true;
}

// Builds `<storage_dir>/<stem><suffix>` after validating path safety.
//
// Example:
//   storage_dir = "/var/acme", stem = "example.com", suffix = ".key.pem"
//   returns: ("/var/acme/example.com.key.pem", true)
checkfree fn build_domain_pem_path(
    storage_dir: const u8[:],
    stem:        const u8[:],
    suffix:      const u8[:],
) -> u8[..600], bool {
    var path: u8[..600] = [];
    guard is_valid_storage_path_chars(storage_dir, MAX_STORAGE_DIR_LEN) &&
        storage_dir.len > 0 else {
        return path, false;
    }
    guard stem.len > 0 && suffix.len > 0 else { return path, false; }

    var committed = false;
    defer if !committed { path.clear(); };
    guard path.try_append(storage_dir) else { return path, false; }
    let tail = storage_dir[storage_dir.len - 1];
    if tail != '/' && tail != '\\' {
        guard path.try_push('/') else { return path, false; }
    }
    guard path.try_append(stem) && path.try_append(suffix) else { return path, false; }
    committed = true;
    return path, true;
}

// Builds all temporary and promoted file paths for atomic certificate persistence.
//
// Example:
//   storage_dir = "/var/acme", stem = "example.com" -> ok = true
fn build_staged_cert_paths(storage_dir: const u8[:], stem: const u8[:]) -> StagedCertPaths, bool {
    var p = StagedCertPaths { .. };
    var ok = false;
    p.cert_path, ok = build_domain_pem_path(storage_dir, stem, ".fullchain.pem");
    guard ok else { return p, false; }
    p.key_path, ok = build_domain_pem_path(storage_dir, stem, ".key.pem");
    guard ok else { return p, false; }
    p.cert_new, ok = build_domain_pem_path(storage_dir, stem, ".fullchain.pem.new");
    guard ok else { return p, false; }
    p.key_new, ok = build_domain_pem_path(storage_dir, stem, ".key.pem.new");
    guard ok else { return p, false; }
    p.key_bak, ok = build_domain_pem_path(storage_dir, stem, ".key.pem.bak");
    return p, ok;
}

abortfree fn has_staged_dir_collision(p: const StagedCertPaths&) -> bool {
    return is_dir(p.cert_path[..]) || is_dir(p.key_path[..]) ||
        is_dir(p.cert_new[..]) || is_dir(p.key_new[..]) || is_dir(p.key_bak[..]);
}

abortfree fn promote_staged_cert_pair(p: const StagedCertPaths&) -> bool {
    let had_prev_key = file_exists(p.key_path[..]);
    if had_prev_key {
        guard rename_file(p.key_path[..], p.key_bak[..]) else { return false; }
    }
    if !rename_file(p.key_new[..], p.key_path[..]) {
        if had_prev_key {
            let _ = rename_file(p.key_bak[..], p.key_path[..]);
        }
        return false;
    }
    if !rename_file(p.cert_new[..], p.cert_path[..]) {
        if had_prev_key {
            let _ = rename_file(p.key_bak[..], p.key_path[..]);
        } else {
            let _ = delete_file(p.key_path[..]);
        }
        return false;
    }
    if had_prev_key {
        let _ = delete_file(p.key_bak[..]);
    }
    return true;
}

fn validate_cert_and_key_pair(cert_pem: const u8[:], key_pem: const u8[:]) -> bool {
    guard cert_pem.len > 0 && cert_pem.len <= MAX_CERT_PEM_DISK_LEN else { return false; }
    guard key_pem.len > 0 && key_pem.len <= MAX_KEY_PEM_DISK_LEN else { return false; }

    var sc = tls::ServerHandshakeConfig { .. };
    defer tls::release_server_credentials(sc);
    guard tls::load_server_credentials_pem(cert_pem, key_pem, sc) else { return false; }
    guard !tls::cert_expires_within_sec(cert_pem, 1, 0) else { return false; }
    if sc.key_kind == tls::PrivateKeyKind.EcdsaP256 {
        guard is_valid_p256_scalar(sc.priv_seed) else { return false; }
    }
    return true;
}

inline fn is_valid_http01_key_auth(key_auth: const u8[:]) -> bool {
    guard key_auth.len >= 1 && key_auth.len <= MAX_CHALLENGE_KEY_AUTH_LEN else { return false; }
    for b in key_auth {
        guard goose_core::is_ascii_printable(b) else { return false; }
    }
    return true;
}

inline fn is_valid_acme_leader_node_id(node_id: const u8[:]) -> bool {
    guard node_id.len >= 1 && node_id.len <= MAX_LEADER_NODE_ID_LEN else { return false; }
    for b in node_id {
        guard goose_core::is_ascii_vchar(b) else { return false; }
    }
    return true;
}

// Parses `<node_id>\n<expires_unix>\n` from an ACME leader lockfile payload.
//
// Example:
//   raw = "edge-1\n1700000300\n" -> returns ("edge-1", 1700000300, true)
abortfree fn parse_acme_leader_lock_payload(raw: const u8[:]) -> const u8[:], i64, bool {
    let line1, rest, has_nl = raw.split_once_byte('\n');
    guard has_nl else { return raw[..0], 0, false; }
    let holder = line1.trim_end_byte('\r');
    let line2, _, _ = rest.partition_byte('\n');
    let exp_str = line2.trim_end_byte('\r');
    let exp_unix, ok_exp = exp_str.parse_i64_dec();
    guard is_valid_acme_leader_node_id(holder) && ok_exp else { return raw[..0], 0, false; }
    return holder, exp_unix, true;
}
