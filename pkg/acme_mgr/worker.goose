// SPDX-License-Identifier: Apache-2.0

// RFC 8555 ACME domain reconciliation and 6-hour background certificate renewal loop.
namespace acme_mgr;

import std;
import os;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import pkg.config.config;
import .storage;

const ACME_RENEWAL_INTERVAL_SEC: i64 = 21600;
const ACME_STANDBY_POLL_SEC:     i64 = 30;
const ACME_LEADER_LOCK_TTL_SEC:  i64 = 300;
const ACME_LOOP_POLL_MS:         i64 = 250;
const SECONDS_PER_DAY:           i64 = 86400;
const MAX_ACME_CONTACT_LEN:      i64 = 128;
const MAX_ACME_CACHE_DOMAINS:    i64 = 32;

root struct AcmeScratchBuffers {
    cert_pem:     u8[>..] = [],
    key_pem:      u8[>..] = [],
    new_cert_pem: u8[>..] = [],
    new_key_pem:  u8[>..] = [],
}

struct AcmeInstallCache {
    hashes: u8[32][32] = [[0; 32]; 32],
    valid:  bool[32]   = [false; 32],
}

fn zeroize_acme_scratch(s: AcmeScratchBuffers&) {
    s.cert_pem.clear();
    core::secure_zeroize_slice(s.key_pem[..]);
    s.key_pem.clear();
    s.new_cert_pem.clear();
    core::secure_zeroize_slice(s.new_key_pem[..]);
    s.new_key_pem.clear();
}

fn build_acme_client_config(cfg: const config::AcmeConfig&) -> client::AcmeClientConfig, bool {
    var ac = client::AcmeClientConfig { accept_tos: cfg.accept_tos, .. };
    guard cfg.directory_url.len > 0 && cfg.accept_tos else { return ac, false; }
    guard cfg.contact_email.len <= MAX_ACME_CONTACT_LEN else { return ac, false; }
    guard ac.directory_url.try_set(cfg.directory_url[..]) else { return ac, false; }
    guard ac.contact_email.try_set(cfg.contact_email[..]) else { return ac, false; }
    return ac, true;
}

fn compute_cert_key_fingerprint(
    dom:      const u8[:],
    cert_pem: const u8[:],
    key_pem:  const u8[:],
) -> u8[32] {
    var ctx = core::Sha256Ctx { .. };
    defer core::zeroize_sha256_ctx(ctx);
    let sep: u8[1] = [0x00];
    core::sha256_update(ctx, dom);
    core::sha256_update(ctx, sep[..]);
    core::sha256_update(ctx, cert_pem);
    core::sha256_update(ctx, sep[..]);
    core::sha256_update(ctx, key_pem);
    return core::sha256_final(ctx);
}

fn install_sni_if_changed<Bridge>(
    cache:    AcmeInstallCache&,
    slot:     i64,
    dom:      const u8[:],
    cert_pem: const u8[:],
    key_pem:  const u8[:],
    bridge:   Bridge&,
) -> bool {
    let fp = compute_cert_key_fingerprint(dom, cert_pem, key_pem);
    if slot >= 0 && slot < MAX_ACME_CACHE_DOMAINS && cache.valid[slot] {
        if core::ct_eq_bytes(cache.hashes[slot][..], fp[..]) {
            return true;
        }
    }
    guard acme_install_sni_cert(bridge, dom, cert_pem, key_pem) else { return false; }
    if slot >= 0 && slot < MAX_ACME_CACHE_DOMAINS {
        cache.hashes[slot] = fp;
        cache.valid[slot] = true;
    }
    return true;
}

fn obtain_and_save_domain_cert<Bridge>(
    cfg:       const config::AcmeConfig&,
    sess:      client::Session&,
    acme:      client::AcmeSession&,
    acct_priv: const u8[32]&,
    acme_cfg:  const client::AcmeClientConfig&,
    dom:       const u8[:],
    scratch:   AcmeScratchBuffers&,
    bridge:    Bridge&,
) -> bool {
    var dom_priv: u8[32] = [0; 32];
    defer core::secure_zeroize_32(dom_priv);
    guard generate_p256_private_key(dom_priv) else { return false; }
    var key_pem_buf, ok_pem = encode_p256_pkcs8_pem(dom_priv);
    defer core::secure_zeroize_slice(key_pem_buf[..]);
    guard ok_pem else { return false; }
    scratch.new_key_pem.append(key_pem_buf[..]);

    var dom_list: u8[..255][1] = [[]];
    guard dom_list[0].try_set(dom) else { return false; }
    guard client::acme_obtain_cert_http01(
        sess,
        acme,
        acct_priv,
        dom_priv,
        acme_cfg,
        dom_list[..],
        bridge,
        scratch.new_cert_pem,
    ) else {
        return false;
    }
    return save_domain_cert_atomic(
        cfg.storage_dir[..], dom, scratch.new_cert_pem[..], scratch.new_key_pem[..],
    );
}

fn install_valid_cached_fallback<Bridge>(
    install_cache: AcmeInstallCache&,
    slot:          i64,
    dom:           const u8[:],
    now_unix:      i64,
    has_cached:    bool,
    scratch:       const AcmeScratchBuffers&,
    bridge:        Bridge&,
) {
    if has_cached && !tls::cert_expires_within_sec(scratch.cert_pem[..], now_unix, 0) {
        let _ = install_sni_if_changed(
            install_cache, slot, dom, scratch.cert_pem[..], scratch.key_pem[..], bridge,
        );
    }
}

fn ensure_acme_leader_and_account(
    cfg:               const config::AcmeConfig&,
    node_id:           const u8[:],
    now_unix:          i64,
    lock_held:         bool&,
    has_acct_key:      bool&,
    acct_priv:         u8[32]&,
    did_follower_skip: bool&,
) -> bool {
    if node_id.len > 0 && !lock_held {
        if !try_acquire_acme_leader_lock(
            cfg.storage_dir[..], node_id, now_unix, ACME_LEADER_LOCK_TTL_SEC,
        ) {
            did_follower_skip = true;
            return false;
        }
        lock_held = true;
    }
    if !has_acct_key {
        let acct_path, ok_ap = build_domain_pem_path(cfg.storage_dir[..], "account", ".key.pem");
        guard ok_ap && load_or_create_p256_key(acct_path[..], acct_priv) else { return false; }
        has_acct_key = true;
    }
    return true;
}

fn reconcile_single_domain<Bridge>(
    cfg:               const config::AcmeConfig&,
    sess:              client::Session&,
    acme:              client::AcmeSession&,
    acct_priv:         u8[32]&,
    has_acct_key:      bool&,
    acme_cfg:          const client::AcmeClientConfig&,
    slot:              i64,
    dom:               const u8[:],
    now_unix:          i64,
    renew_before_sec:  i64,
    node_id:           const u8[:],
    lock_held:         bool&,
    did_follower_skip: bool&,
    scratch:           AcmeScratchBuffers&,
    install_cache:     AcmeInstallCache&,
    bridge:            Bridge&,
) -> i32 {
    defer zeroize_acme_scratch(scratch);
    zeroize_acme_scratch(scratch);
    guard dom.len >= 1 && dom.len <= MAX_DOMAIN_NAME_LEN && dom.contains_byte('.') &&
        !dom.contains_byte('*') && tls::validate_san_dns_name(dom) else {
        return -1;
    }

    var has_cached = load_cached_domain_cert(
        cfg.storage_dir[..], dom, scratch.cert_pem, scratch.key_pem,
    );
    if has_cached && !tls::cert_expires_within_sec(scratch.cert_pem[..], now_unix, renew_before_sec) {
        guard install_sni_if_changed(
            install_cache, slot, dom, scratch.cert_pem[..], scratch.key_pem[..], bridge,
        ) else {
            return -1;
        }
        return 0;
    }

    let was_holding_lock = lock_held;
    guard ensure_acme_leader_and_account(
        cfg, node_id, now_unix, lock_held, has_acct_key, acct_priv, did_follower_skip,
    ) else {
        install_valid_cached_fallback(install_cache, slot, dom, now_unix, has_cached, scratch, bridge);
        return if did_follower_skip && !lock_held { 0 } else { -1 };
    }

    if node_id.len > 0 && !was_holding_lock {
        has_cached = load_cached_domain_cert(
            cfg.storage_dir[..], dom, scratch.cert_pem, scratch.key_pem,
        );
        if has_cached &&
           !tls::cert_expires_within_sec(scratch.cert_pem[..], now_unix, renew_before_sec) {
            guard install_sni_if_changed(
                install_cache, slot, dom, scratch.cert_pem[..], scratch.key_pem[..], bridge,
            ) else {
                return -1;
            }
            return 0;
        }
    }

    if !obtain_and_save_domain_cert(cfg, sess, acme, acct_priv, acme_cfg, dom, scratch, bridge) {
        install_valid_cached_fallback(install_cache, slot, dom, now_unix, has_cached, scratch, bridge);
        return -1;
    }
    guard install_sni_if_changed(
        install_cache, slot, dom, scratch.new_cert_pem[..], scratch.new_key_pem[..], bridge,
    ) else {
        return -1;
    }
    return 1;
}

fn reconcile_acme_domains_internal<Bridge>(
    cfg:                   const config::AcmeConfig&,
    sess:                  client::Session&,
    now_unix:              i64,
    install_cache:         AcmeInstallCache&,
    bridge:                Bridge&,
    node_id:               const u8[:],
    out_did_follower_skip: bool&,
) -> i32 {
    out_did_follower_skip = false;
    guard cfg.enabled else { return 0; }
    guard cfg.domains.len > 0 && cfg.storage_dir.len > 0 else { return -1; }
    let acme_cfg, ok_cfg = build_acme_client_config(cfg);
    guard ok_cfg else { return -1; }

    var acct_priv:    u8[32] = [0; 32];
    var has_acct_key: bool   = false;
    var lock_held:    bool   = false;
    defer {
        core::secure_zeroize_32(acct_priv);
        if lock_held && node_id.len > 0 {
            let _ = release_acme_leader_lock(cfg.storage_dir[..], node_id);
        }
    };

    var acme_sess = client::AcmeSession { .. };
    var scratch = AcmeScratchBuffers { .. };
    defer zeroize_acme_scratch(scratch);
    let renew_days = min(cfg.renew_before_days as i64, config::MAX_ACME_RENEW_DAYS as i64);
    let renew_before_sec = core::mul_sat_i64(max(renew_days, 0), SECONDS_PER_DAY);
    var renewed_count: i32 = 0;
    var had_failure = false;

    for i in cfg.domains.len {
        var step_skip = false;
        let res = reconcile_single_domain(
            cfg,
            sess,
            acme_sess,
            acct_priv,
            has_acct_key,
            acme_cfg,
            i,
            cfg.domains[i][..],
            now_unix,
            renew_before_sec,
            node_id,
            lock_held,
            step_skip,
            scratch,
            install_cache,
            bridge,
        );
        if step_skip {
            out_did_follower_skip = true;
        }
        if res < 0 {
            had_failure = true;
        } else if res > 0 {
            renewed_count += 1;
        }
    }
    if had_failure { return -1; }
    return renewed_count;
}

fn reconcile_acme_domains_cached<Bridge>(
    cfg:           const config::AcmeConfig&,
    sess:          client::Session&,
    now_unix:      i64,
    install_cache: AcmeInstallCache&,
    bridge:        Bridge&,
    node_id:       const u8[:] = "",
) -> i32 {
    var did_skip = false;
    return reconcile_acme_domains_internal(
        cfg, sess, now_unix, install_cache, bridge, node_id, did_skip,
    );
}

// Reconciles all configured ACME domains against cached certificates and `now_unix`.
// Requires `Bridge` to implement `client::acme_publish_http01`, `client::acme_clear_http01`,
// and `acme_mgr::acme_install_sni_cert`.
// Returns count of issued/renewed domains (`>= 0`), or `-1` if any domain fails.
fn reconcile_acme_domains<Bridge>(
    cfg:      const config::AcmeConfig&,
    sess:     client::Session&,
    now_unix: i64,
    bridge:   Bridge&,
    node_id:  const u8[:] = "",
) -> i32 {
    var install_cache = AcmeInstallCache { .. };
    return reconcile_acme_domains_cached(cfg, sess, now_unix, install_cache, bridge, node_id);
}

// Runs initial ACME certificate reconciliation and repeats every 6 hours (or 30 seconds when
// awaiting leader issuance) until `StopFn()` returns true.
fn run_acme_renewal_loop<Bridge, StopFn: fn() -> bool>(
    cfg:     const config::AcmeConfig&,
    sess:    client::Session&,
    bridge:  Bridge&,
    node_id: const u8[:] = "",
) -> bool {
    guard cfg.enabled else { return true; }
    var install_cache = AcmeInstallCache { .. };
    var did_skip = false;
    let init_res = reconcile_acme_domains_internal(
        cfg, sess, core::now().unix(), install_cache, bridge, node_id, did_skip,
    );

    let full_ns = core::mul_sat_i64(ACME_RENEWAL_INTERVAL_SEC, 1000000000);
    let standby_ns = core::mul_sat_i64(ACME_STANDBY_POLL_SEC, 1000000000);
    var interval_ns = if did_skip || init_res < 0 { standby_ns } else { full_ns };
    var sw = core::stopwatch();
    while !StopFn() {
        sleep_ms(ACME_LOOP_POLL_MS);
        if StopFn() { break; }
        if sw.elapsed().nanos >= interval_ns {
            sw.restart();
            var step_skip = false;
            let step_res = reconcile_acme_domains_internal(
                cfg, sess, core::now().unix(), install_cache, bridge, node_id, step_skip,
            );
            interval_ns = if step_skip || step_res < 0 { standby_ns } else { full_ns };
        }
    }
    return true;
}
