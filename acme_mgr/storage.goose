// SPDX-License-Identifier: Apache-2.0

// Public atomic disk storage API for ACME P-256 keys, certificates, challenges, and leader locks.
namespace acme_mgr;

import std;
import os;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import .storage_internal;

namespace core = wing_core;

// Loads an existing PKCS#8 P-256 private key from disk or generates and persists a new key atomically.
// Never overwrites an existing corrupt or invalid key file.
fn load_or_create_p256_key(path: const u8[:], out_priv: u8[32]&) -> bool {
    core::secure_zeroize_32(out_priv);
    var committed = false;
    defer if !committed { core::secure_zeroize_32(out_priv); };

    guard acme_mgr_internal::is_valid_storage_path_chars(
        path, acme_mgr_internal::MAX_STORAGE_PATH_LEN,
    ) else {
        return false;
    }
    guard !is_dir(path) else { return false; }

    if file_exists(path) {
        var existing_pem: u8[>..] = [];
        defer core::secure_zeroize_slice(existing_pem[..]);
        guard read_file(path, existing_pem) else { return false; }
        guard acme_mgr_internal::parse_p256_key_pem_strict(existing_pem[..], out_priv) else {
            return false;
        }
        committed = true;
        return true;
    }

    guard acme_mgr_internal::ensure_parent_dir(path) else { return false; }
    guard acme_mgr_internal::generate_p256_private_key(out_priv) else { return false; }
    var pem, ok_pem = acme_mgr_internal::encode_p256_pkcs8_pem(out_priv);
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
    let stem, ok_stem = acme_mgr_internal::validate_and_normalize_domain_stem(domain);
    guard ok_stem else { return false; }
    guard acme_mgr_internal::validate_cert_and_key_pair(fullchain_pem, key_pem) else {
        return false;
    }

    let paths, ok_paths = acme_mgr_internal::build_staged_cert_paths(storage_dir, stem[..]);
    guard ok_paths else { return false; }
    guard acme_mgr_internal::ensure_dir_recursive(storage_dir) else { return false; }
    guard !acme_mgr_internal::has_staged_dir_collision(paths) else { return false; }

    defer {
        let _ = delete_file(paths.key_new[..]);
        let _ = delete_file(paths.cert_new[..]);
    };
    guard write_file_atomic(paths.key_new[..], key_pem) else { return false; }
    guard write_file_atomic(paths.cert_new[..], fullchain_pem) else { return false; }
    return acme_mgr_internal::promote_staged_cert_pair(paths);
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

    let stem, ok_stem = acme_mgr_internal::validate_and_normalize_domain_stem(domain);
    guard ok_stem else { return false; }
    let cert_path, ok_cp = acme_mgr_internal::build_domain_pem_path(
        storage_dir, stem[..], ".fullchain.pem",
    );
    let key_path, ok_kp = acme_mgr_internal::build_domain_pem_path(
        storage_dir, stem[..], ".key.pem",
    );
    guard ok_cp && ok_kp else { return false; }
    guard file_exists(cert_path[..]) && file_exists(key_path[..]) else { return false; }
    guard !is_dir(cert_path[..]) && !is_dir(key_path[..]) else { return false; }

    guard read_file(cert_path[..], out_cert) else { return false; }
    guard read_file(key_path[..], out_key) else { return false; }
    guard acme_mgr_internal::validate_cert_and_key_pair(out_cert[..], out_key[..]) else {
        return false;
    }
    committed = true;
    return true;
}

// Validates an ACME HTTP-01 challenge token against path traversal (`[A-Za-z0-9_-]`, 1..128 bytes).
//
// Example:
//   tok = "LoqXcYV8q5ONbJQxbmR7SC" -> returns true
//   tok = "../evil"                -> returns false
fn is_valid_acme_challenge_token(tok: const u8[:]) -> bool {
    guard tok.len >= 1 && tok.len <= acme_mgr_internal::MAX_CHALLENGE_TOKEN_LEN else {
        return false;
    }
    for b in tok {
        guard goose_core::is_ascii_alphanumeric(b) || b == '_' || b == '-' else { return false; }
    }
    return true;
}

checkfree fn build_http01_challenge_paths(
    storage_dir: const u8[:],
    token:       const u8[:],
    out_dir:     u8[..600]&,
    out_file:    u8[..600]&,
) -> bool {
    out_dir.clear();
    out_file.clear();
    guard acme_mgr_internal::is_valid_storage_path_chars(
        storage_dir, acme_mgr_internal::MAX_STORAGE_DIR_LEN,
    ) && storage_dir.len > 0 && is_valid_acme_challenge_token(token) else {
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
checkfree fn save_http01_challenge_file(
    storage_dir: const u8[:],
    token:       const u8[:],
    key_auth:    const u8[:],
) -> bool {
    guard acme_mgr_internal::is_valid_http01_key_auth(key_auth) else { return false; }
    var chall_dir:  u8[..600] = [];
    var chall_file: u8[..600] = [];
    guard build_http01_challenge_paths(storage_dir, token, chall_dir, chall_file) else {
        return false;
    }
    guard acme_mgr_internal::ensure_dir_recursive(chall_dir[..]) else { return false; }
    guard !is_dir(chall_file[..]) else { return false; }
    return write_file_atomic(chall_file[..], key_auth);
}

// Loads an ACME HTTP-01 challenge key authorization from `<storage_dir>/challenges/<token>.txt`.
// Clears `out_key_auth` on entry and on any validation or I/O error.
//
// Example:
//   load_http01_challenge_file("/var/lib/acme", "tok123", buf) -> true, buf = "tok123.thumb"
checkfree fn load_http01_challenge_file(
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
    guard acme_mgr_internal::is_valid_http01_key_auth(raw[..]) &&
        out_key_auth.try_set(raw[..]) else {
        return false;
    }
    committed = true;
    return true;
}

// Idempotently removes `<storage_dir>/challenges/<token>.txt` after validating `token`.
//
// Example:
//   delete_http01_challenge_file("/var/lib/acme", "tok123") -> true
checkfree fn delete_http01_challenge_file(storage_dir: const u8[:], token: const u8[:]) -> bool {
    var chall_dir:  u8[..600] = [];
    var chall_file: u8[..600] = [];
    guard build_http01_challenge_paths(storage_dir, token, chall_dir, chall_file) else {
        return false;
    }
    if !file_exists(chall_file[..]) { return true; }
    guard !is_dir(chall_file[..]) else { return false; }
    return delete_file(chall_file[..]);
}

// Attempts to acquire or renew `<storage_dir>/acme.leader.lock` for `node_id` until `now_unix + ttl_sec`.
// Returns `false` if another node currently holds an unexpired lock.
//
// Example:
//   try_acquire_acme_leader_lock("/var/lib/acme", "node-a", 1000, 300) -> true
checkfree fn try_acquire_acme_leader_lock(
    storage_dir: const u8[:],
    node_id:     const u8[:],
    now_unix:    i64,
    ttl_sec:     i64,
) -> bool {
    guard acme_mgr_internal::is_valid_storage_path_chars(
        storage_dir, acme_mgr_internal::MAX_STORAGE_DIR_LEN,
    ) && acme_mgr_internal::is_valid_acme_leader_node_id(node_id) && ttl_sec > 0 else {
        return false;
    }
    let lock_path, ok_lp = acme_mgr_internal::build_domain_pem_path(
        storage_dir, "acme.leader", ".lock",
    );
    guard ok_lp && !is_dir(lock_path[..]) else { return false; }

    if file_exists(lock_path[..]) {
        var existing: u8[>..] = [];
        defer existing.clear();
        if read_file(lock_path[..], existing) {
            let holder, exp_unix, ok_lock = acme_mgr_internal::parse_acme_leader_lock_payload(
                existing[..],
            );
            if ok_lock && exp_unix > now_unix && holder != node_id {
                return false;
            }
        }
    }

    guard acme_mgr_internal::ensure_dir_recursive(storage_dir) else { return false; }
    var payload: u8[..128] = [];
    let expires_unix = goose_core::add_sat_i64(now_unix, ttl_sec);
    guard payload.try_append(node_id) && payload.try_push('\n') else { return false; }
    expires_unix.format_i64_dec(payload);
    guard payload.try_push('\n') else { return false; }
    return write_file_atomic(lock_path[..], payload[..]);
}

// Releases `<storage_dir>/acme.leader.lock` if owned by `node_id` or already absent.
//
// Example:
//   release_acme_leader_lock("/var/lib/acme", "node-a") -> true
checkfree fn release_acme_leader_lock(storage_dir: const u8[:], node_id: const u8[:]) -> bool {
    guard acme_mgr_internal::is_valid_storage_path_chars(
        storage_dir, acme_mgr_internal::MAX_STORAGE_DIR_LEN,
    ) && acme_mgr_internal::is_valid_acme_leader_node_id(node_id) else {
        return false;
    }
    let lock_path, ok_lp = acme_mgr_internal::build_domain_pem_path(
        storage_dir, "acme.leader", ".lock",
    );
    guard ok_lp else { return false; }
    if !file_exists(lock_path[..]) { return true; }
    guard !is_dir(lock_path[..]) else { return false; }

    var existing: u8[>..] = [];
    defer existing.clear();
    if !read_file(lock_path[..], existing) {
        return !file_exists(lock_path[..]);
    }
    let holder, _, ok_lock = acme_mgr_internal::parse_acme_leader_lock_payload(existing[..]);
    guard ok_lock && holder == node_id else { return false; }
    return delete_file(lock_path[..]);
}
