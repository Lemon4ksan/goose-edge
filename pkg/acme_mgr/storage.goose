// SPDX-License-Identifier: Apache-2.0

// Atomic disk storage and strict cryptographic validation for ACME P-256 keys and certificate chains.
namespace acme_mgr;

import std;
import os;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";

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

// Constant-time validation checking 0 < priv_key < P256_ORDER_BYTES (SEC 2 Section 2.4.2).
fn is_valid_p256_scalar(priv_key: const u8[32]&) -> bool {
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

fn generate_p256_private_key(out_priv: u8[32]&) -> bool {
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
    guard b64.len == 184 else { return out_pem, false; }

    var committed = false;
    defer if !committed { core::secure_zeroize_slice(out_pem[..]); out_pem.clear(); };
    guard out_pem.try_append("-----BEGIN PRIVATE KEY-----\n") else { return out_pem, false; }
    var pos: i64 = 0;
    while pos < b64.len {
        let end = min(core::add_sat_i64(pos, 64), b64.len);
        guard out_pem.try_append(b64[pos..end]) && out_pem.try_push('\n') else {
            return out_pem, false;
        }
        pos = end;
    }
    guard out_pem.try_append("-----END PRIVATE KEY-----\n") else { return out_pem, false; }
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
    guard path.len >= 1 && path.len <= max_len else { return false; }
    for b in path {
        guard b >= 0x20 && b != 0x7F else { return false; }
    }
    return true;
}

fn trim_dir_tail(path: const u8[:]) -> const u8[:] {
    var end = path.len;
    while end > 1 {
        let tail = path[core::sub_sat_i64(end, 1)];
        if (tail != '/' && tail != '\\') || (end == 3 && path[1] == ':') { break; }
        end = core::sub_sat_i64(end, 1);
    }
    return path[..end];
}

inline fn ensure_single_dir(dir: const u8[:]) -> bool {
    if is_dir(dir) { return true; }
    if make_dir(dir) { return true; }
    return is_dir(dir);
}

inline fn should_create_dir_prefix(target: const u8[:], idx: i64) -> bool {
    let b = target[idx];
    if b != '/' && b != '\\' { return false; }
    if idx == 0 || (idx == 2 && target[1] == ':') { return false; }
    let prev = target[core::sub_sat_i64(idx, 1)];
    return prev != '/' && prev != '\\';
}

fn ensure_dir_recursive(dir_path: const u8[:]) -> bool {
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

fn ensure_parent_dir(file_path: const u8[:]) -> bool {
    let last_fwd = file_path.last_index_of_byte('/');
    let last_bak = file_path.last_index_of_byte('\\');
    let sep_idx = max(last_fwd, last_bak);
    if sep_idx <= 0 || (sep_idx == 2 && file_path[1] == ':') {
        return true;
    }
    return ensure_dir_recursive(file_path[..sep_idx]);
}

// Validates a domain name against path-traversal hazards and maps it to a safe lowercase file stem.
// Wildcard prefix "*." maps deterministically to "_wildcard." without colliding with DNS hostnames.
//
// Example:
//   domain = "*.Example.Test" -> returns: ("_wildcard.example.test", true)
//   domain = "../evil"        -> returns: ("", false)
fn validate_and_normalize_domain_stem(domain: const u8[:]) -> u8[..264], bool {
    var stem: u8[..264] = [];
    guard domain.len >= 1 && domain.len <= MAX_DOMAIN_NAME_LEN else { return stem, false; }
    guard domain.contains_byte('.') && !domain.eq_ascii_fold("account") else { return stem, false; }
    guard !domain.contains_byte('/') && !domain.contains_byte('\\') &&
        !domain.contains_byte('_') && !domain.contains_byte(':') else {
        return stem, false;
    }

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
    core::make_ascii_lowercase(stem[..]);
    return stem, true;
}

struct StagedCertPaths {
    cert_path: u8[..600] = [],
    key_path:  u8[..600] = [],
    cert_new:  u8[..600] = [],
    key_new:   u8[..600] = [],
    key_bak:   u8[..600] = [],
}

fn build_domain_pem_path(
    storage_dir: const u8[:],
    stem:        const u8[:],
    suffix:      const u8[:],
) -> u8[..600], bool {
    var path: u8[..600] = [];
    guard is_valid_storage_path_chars(storage_dir, MAX_STORAGE_DIR_LEN) else { return path, false; }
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

fn has_staged_dir_collision(p: const StagedCertPaths&) -> bool {
    return is_dir(p.cert_path[..]) || is_dir(p.key_path[..]) ||
        is_dir(p.cert_new[..]) || is_dir(p.key_new[..]) || is_dir(p.key_bak[..]);
}

fn promote_staged_cert_pair(p: const StagedCertPaths&) -> bool {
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

// Loads an existing PKCS#8 P-256 private key from disk or generates and persists a new key atomically.
// Never overwrites an existing corrupt or invalid key file.
fn load_or_create_p256_key(path: const u8[:], out_priv: u8[32]&) -> bool {
    core::secure_zeroize_32(out_priv);
    var committed = false;
    defer if !committed { core::secure_zeroize_32(out_priv); };

    guard is_valid_storage_path_chars(path, MAX_STORAGE_PATH_LEN) else { return false; }
    guard !is_dir(path) else { return false; }

    if file_exists(path) {
        var existing_pem: u8[>..] = [];
        defer core::secure_zeroize_slice(existing_pem[..]);
        guard read_file(path, existing_pem) else { return false; }
        guard parse_p256_key_pem_strict(existing_pem[..], out_priv) else { return false; }
        committed = true;
        return true;
    }

    guard ensure_parent_dir(path) else { return false; }
    guard generate_p256_private_key(out_priv) else { return false; }
    var pem, ok_pem = encode_p256_pkcs8_pem(out_priv);
    defer core::secure_zeroize_slice(pem[..]);
    guard ok_pem else { return false; }
    guard write_file_atomic(path, pem[..]) else { return false; }
    committed = true;
    return true;
}

// Validates, stages `.new` files, and atomically promotes `<stem>.key.pem` and `<stem>.fullchain.pem`.
// Restores previous `<stem>.key.pem` via rename_file backup if promoting `.fullchain.pem` fails.
fn save_domain_cert_atomic(
    storage_dir:   const u8[:],
    domain:        const u8[:],
    fullchain_pem: const u8[:],
    key_pem:       const u8[:],
) -> bool {
    let stem, ok_stem = validate_and_normalize_domain_stem(domain);
    guard ok_stem else { return false; }
    guard validate_cert_and_key_pair(fullchain_pem, key_pem) else { return false; }

    let paths, ok_paths = build_staged_cert_paths(storage_dir, stem[..]);
    guard ok_paths else { return false; }
    guard ensure_dir_recursive(storage_dir) else { return false; }
    guard !has_staged_dir_collision(paths) else { return false; }

    defer {
        let _ = delete_file(paths.key_new[..]);
        let _ = delete_file(paths.cert_new[..]);
    };
    guard write_file_atomic(paths.key_new[..], key_pem) else { return false; }
    guard write_file_atomic(paths.cert_new[..], fullchain_pem) else { return false; }
    return promote_staged_cert_pair(paths);
}

// Loads and cryptographically validates a cached fullchain PEM and private key PEM for `domain`.
// Clears and zeroizes outputs on any validation or I/O failure.
fn load_cached_domain_cert(
    storage_dir: const u8[:],
    domain:      const u8[:],
    out_cert:    u8[>..]&,
    out_key:     u8[>..]&,
) -> bool {
    out_cert.clear();
    core::secure_zeroize_slice(out_key[..]);
    out_key.clear();
    var committed = false;
    defer if !committed {
        out_cert.clear();
        core::secure_zeroize_slice(out_key[..]);
        out_key.clear();
    };

    let stem, ok_stem = validate_and_normalize_domain_stem(domain);
    guard ok_stem else { return false; }
    let cert_path, ok_cp = build_domain_pem_path(storage_dir, stem[..], ".fullchain.pem");
    let key_path, ok_kp = build_domain_pem_path(storage_dir, stem[..], ".key.pem");
    guard ok_cp && ok_kp else { return false; }
    guard file_exists(cert_path[..]) && file_exists(key_path[..]) else { return false; }
    guard !is_dir(cert_path[..]) && !is_dir(key_path[..]) else { return false; }

    guard read_file(cert_path[..], out_cert) else { return false; }
    guard read_file(key_path[..], out_key) else { return false; }
    guard validate_cert_and_key_pair(out_cert[..], out_key[..]) else { return false; }
    committed = true;
    return true;
}

// Validates an ACME HTTP-01 challenge token against path traversal (`[A-Za-z0-9_-]`, 1..128 bytes).
//
// Example:
//   tok = "LoqXcYV8q5ONbJQxbmR7SC" -> returns true
//   tok = "../evil"                -> returns false
fn is_valid_acme_challenge_token(tok: const u8[:]) -> bool {
    guard tok.len >= 1 && tok.len <= MAX_CHALLENGE_TOKEN_LEN else { return false; }
    for b in tok {
        guard core::is_ascii_alphanumeric(b) || b == '_' || b == '-' else { return false; }
    }
    return true;
}

inline fn is_valid_http01_key_auth(key_auth: const u8[:]) -> bool {
    guard key_auth.len >= 1 && key_auth.len <= MAX_CHALLENGE_KEY_AUTH_LEN else { return false; }
    for b in key_auth {
        guard core::is_ascii_printable(b) else { return false; }
    }
    return true;
}

inline fn is_valid_acme_leader_node_id(node_id: const u8[:]) -> bool {
    guard node_id.len >= 1 && node_id.len <= MAX_LEADER_NODE_ID_LEN else { return false; }
    for b in node_id {
        guard core::is_ascii_vchar(b) else { return false; }
    }
    return true;
}

fn build_http01_challenge_paths(
    storage_dir: const u8[:],
    token:       const u8[:],
    out_dir:     u8[..600]&,
    out_file:    u8[..600]&,
) -> bool {
    out_dir.clear();
    out_file.clear();
    guard is_valid_storage_path_chars(storage_dir, MAX_STORAGE_DIR_LEN) &&
        is_valid_acme_challenge_token(token) else {
        return false;
    }
    var committed = false;
    defer if !committed {
        out_dir.clear();
        out_file.clear();
    };
    guard out_dir.try_append(storage_dir) else { return false; }
    let tail = storage_dir[storage_dir.len - 1];
    if tail != '/' && tail != '\\' {
        guard out_dir.try_push('/') else { return false; }
    }
    guard out_dir.try_append("challenges") else { return false; }
    guard out_file.try_set(out_dir[..]) &&
        out_file.try_push('/') &&
        out_file.try_append(token) &&
        out_file.try_append(".txt") else {
        return false;
    }
    committed = true;
    return true;
}

// Persists an ACME HTTP-01 challenge key authorization to `<storage_dir>/challenges/<token>.txt`
// atomically after validating `token` and `key_auth`.
//
// Example:
//   save_http01_challenge_file("/var/lib/acme", "tok123", "tok123.thumb") -> true
fn save_http01_challenge_file(
    storage_dir: const u8[:],
    token:       const u8[:],
    key_auth:    const u8[:],
) -> bool {
    guard is_valid_http01_key_auth(key_auth) else { return false; }
    var chall_dir:  u8[..600] = [];
    var chall_file: u8[..600] = [];
    guard build_http01_challenge_paths(storage_dir, token, chall_dir, chall_file) else {
        return false;
    }
    guard ensure_dir_recursive(chall_dir[..]) else { return false; }
    guard !is_dir(chall_file[..]) else { return false; }
    return write_file_atomic(chall_file[..], key_auth);
}

// Loads an ACME HTTP-01 challenge key authorization from `<storage_dir>/challenges/<token>.txt`.
// Clears `out_key_auth` on entry and on any validation or I/O error.
//
// Example:
//   load_http01_challenge_file("/var/lib/acme", "tok123", buf) -> true, buf = "tok123.thumb"
fn load_http01_challenge_file(
    storage_dir:  const u8[:],
    token:        const u8[:],
    out_key_auth: u8[..512]&,
) -> bool {
    out_key_auth.clear();
    var committed = false;
    defer if !committed { out_key_auth.clear(); };

    var chall_dir:  u8[..600] = [];
    var chall_file: u8[..600] = [];
    guard build_http01_challenge_paths(storage_dir, token, chall_dir, chall_file) else {
        return false;
    }
    guard file_exists(chall_file[..]) && !is_dir(chall_file[..]) else { return false; }

    var raw: u8[>..] = [];
    defer raw.clear();
    guard read_file(chall_file[..], raw) else { return false; }
    guard is_valid_http01_key_auth(raw[..]) && out_key_auth.try_set(raw[..]) else { return false; }
    committed = true;
    return true;
}

// Idempotently removes `<storage_dir>/challenges/<token>.txt` after validating `token`.
//
// Example:
//   delete_http01_challenge_file("/var/lib/acme", "tok123") -> true
fn delete_http01_challenge_file(storage_dir: const u8[:], token: const u8[:]) -> bool {
    var chall_dir:  u8[..600] = [];
    var chall_file: u8[..600] = [];
    guard build_http01_challenge_paths(storage_dir, token, chall_dir, chall_file) else {
        return false;
    }
    if !file_exists(chall_file[..]) { return true; }
    guard !is_dir(chall_file[..]) else { return false; }
    return delete_file(chall_file[..]);
}

// Parses `<node_id>\n<expires_unix>\n` from an ACME leader lockfile payload.
//
// Example:
//   raw = "edge-1\n1700000300\n" -> returns ("edge-1", 1700000300, true)
fn parse_acme_leader_lock_payload(raw: const u8[:]) -> const u8[:], i64, bool {
    let line1, rest, has_nl = raw.split_once_byte('\n');
    guard has_nl else { return raw[..0], 0, false; }
    let holder = line1.trim_end_byte('\r');
    let line2, _, _ = rest.partition_byte('\n');
    let exp_str = line2.trim_end_byte('\r');
    let exp_unix, ok_exp = exp_str.parse_i64_dec();
    guard is_valid_acme_leader_node_id(holder) && ok_exp else { return raw[..0], 0, false; }
    return holder, exp_unix, true;
}

// Attempts to acquire or renew `<storage_dir>/acme.leader.lock` for `node_id` until `now_unix + ttl_sec`.
// Returns `false` if another node currently holds an unexpired lock.
//
// Example:
//   try_acquire_acme_leader_lock("/var/lib/acme", "node-a", 1000, 300) -> true
fn try_acquire_acme_leader_lock(
    storage_dir: const u8[:],
    node_id:     const u8[:],
    now_unix:    i64,
    ttl_sec:     i64,
) -> bool {
    guard is_valid_storage_path_chars(storage_dir, MAX_STORAGE_DIR_LEN) &&
        is_valid_acme_leader_node_id(node_id) &&
        ttl_sec > 0 else {
        return false;
    }
    let lock_path, ok_lp = build_domain_pem_path(storage_dir, "acme.leader", ".lock");
    guard ok_lp && !is_dir(lock_path[..]) else { return false; }

    if file_exists(lock_path[..]) {
        var existing: u8[>..] = [];
        defer existing.clear();
        if read_file(lock_path[..], existing) {
            let holder, exp_unix, ok_lock = parse_acme_leader_lock_payload(existing[..]);
            if ok_lock && exp_unix > now_unix && holder != node_id {
                return false;
            }
        }
    }

    guard ensure_dir_recursive(storage_dir) else { return false; }
    var payload: u8[..128] = [];
    let expires_unix = core::add_sat_i64(now_unix, ttl_sec);
    guard payload.try_append(node_id) && payload.try_push('\n') else { return false; }
    expires_unix.format_i64_dec(payload);
    guard payload.try_push('\n') else { return false; }
    return write_file_atomic(lock_path[..], payload[..]);
}

// Releases `<storage_dir>/acme.leader.lock` if owned by `node_id` or already absent.
//
// Example:
//   release_acme_leader_lock("/var/lib/acme", "node-a") -> true
fn release_acme_leader_lock(storage_dir: const u8[:], node_id: const u8[:]) -> bool {
    guard is_valid_storage_path_chars(storage_dir, MAX_STORAGE_DIR_LEN) &&
        is_valid_acme_leader_node_id(node_id) else {
        return false;
    }
    let lock_path, ok_lp = build_domain_pem_path(storage_dir, "acme.leader", ".lock");
    guard ok_lp else { return false; }
    if !file_exists(lock_path[..]) { return true; }
    guard !is_dir(lock_path[..]) else { return false; }

    var existing: u8[>..] = [];
    defer existing.clear();
    if !read_file(lock_path[..], existing) {
        return !file_exists(lock_path[..]);
    }
    let holder, _, ok_lock = parse_acme_leader_lock_payload(existing[..]);
    guard ok_lock && holder == node_id else { return false; }
    return delete_file(lock_path[..]);
}
