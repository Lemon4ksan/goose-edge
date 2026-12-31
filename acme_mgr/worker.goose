// SPDX-License-Identifier: Apache-2.0

// RFC 8555 ACME domain reconciliation and 6-hour background certificate renewal loop.
namespace acme_mgr;

import std;
import os;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import config.config;
import .storage_internal;
import .storage;
import .worker_internal;

namespace client = wing_client;
namespace core = wing_core;
namespace tls = wing_tls;

struct AcmeInstallCacheEntry {
    hash:  u8[32] = [0; 32],
    valid: bool   = false,
}

struct AcmeInstallCache {
    entries: AcmeInstallCacheEntry[>..] = [],
}

fn ensure_install_cache_slot(cache: AcmeInstallCache&, slot: i64) -> bool {
    guard slot >= 0 && slot < acme_mgr_internal::MAX_ACME_CACHE_DOMAINS else { return false; }
    while cache.entries.len <= slot {
        cache.entries.push(AcmeInstallCacheEntry { .. });
    }
    return slot < cache.entries.len;
}

fn install_sni_if_changed<Bridge>(
    cache:    AcmeInstallCache&,
    slot:     i64,
    dom:      const u8[:],
    cert_pem: const u8[:],
    key_pem:  const u8[:],
    bridge:   Bridge&,
) -> bool {
    let fp = acme_mgr_internal::compute_cert_key_fingerprint(dom, cert_pem, key_pem);
    let has_slot = ensure_install_cache_slot(cache, slot);
    if has_slot && slot >= 0 && slot < cache.entries.len && cache.entries[slot].valid &&
        core::ct_eq_bytes(cache.entries[slot].hash[..], fp[..]) {
        return true;
    }
    guard acme_install_sni_cert(bridge, dom, cert_pem, key_pem) else { return false; }
    if has_slot && slot >= 0 && slot < cache.entries.len {
        cache.entries[slot].hash = fp;
        cache.entries[slot].valid = true;
    }
    return true;
}

fn install_valid_cached_fallback<Bridge>(
    install_cache: AcmeInstallCache&,
    slot:          i64,
    dom:           const u8[:],
    now_unix:      i64,
    has_cached:    bool,
    scratch:       const acme_mgr_internal::AcmeScratchBuffers&,
    bridge:        Bridge&,
) {
    if has_cached && !tls::cert_expires_within_sec(scratch.cert_pem[..], now_unix, 0) {
        let _ = install_sni_if_changed(
            install_cache, slot, dom, scratch.cert_pem[..], scratch.key_pem[..], bridge,
        );
    }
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
    scratch:           acme_mgr_internal::AcmeScratchBuffers&,
    install_cache:     AcmeInstallCache&,
    bridge:            Bridge&,
) -> i32 {
    defer acme_mgr_internal::zeroize_acme_scratch(scratch);
    acme_mgr_internal::zeroize_acme_scratch(scratch);
    guard dom.len >= 1 && dom.len <= acme_mgr_internal::MAX_DOMAIN_NAME_LEN &&
        dom.contains_byte('.') && !dom.contains_byte('*') && tls::validate_san_dns_name(dom) else {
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
    guard acme_mgr_internal::ensure_acme_leader_and_account(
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

    if !acme_mgr_internal::obtain_and_save_domain_cert(
        cfg, sess, acme, acct_priv, acme_cfg, dom, scratch, bridge,
    ) {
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
    let acme_cfg, ok_cfg = acme_mgr_internal::build_acme_client_config(cfg);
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
    var scratch = acme_mgr_internal::AcmeScratchBuffers { .. };
    defer acme_mgr_internal::zeroize_acme_scratch(scratch);
    let renew_days = min(cfg.renew_before_days as i64, config::MAX_ACME_RENEW_DAYS as i64);
    let renew_before_sec = goose_core::mul_sat_i64(max(renew_days, 0), acme_mgr_internal::SECONDS_PER_DAY);
    var renewed_count: i32 = 0;
    var had_failure = false;

    for &dom_buf, i in cfg.domains {
        var step_skip = false;
        let res = reconcile_single_domain(
            cfg,
            sess,
            acme_sess,
            acct_priv,
            has_acct_key,
            acme_cfg,
            i,
            dom_buf[..],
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

    let full_ns = goose_core::mul_sat_i64(acme_mgr_internal::ACME_RENEWAL_INTERVAL_SEC, 1000000000);
    let standby_ns = goose_core::mul_sat_i64(acme_mgr_internal::ACME_STANDBY_POLL_SEC, 1000000000);
    var interval_ns = if did_skip || init_res < 0 { standby_ns } else { full_ns };
    var sw = core::stopwatch();
    while !StopFn() {
        sleep_ms(acme_mgr_internal::ACME_LOOP_POLL_MS);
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

fn reconcile_single_domain_alpn<Bridge>(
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
    scratch:           acme_mgr_internal::AcmeScratchBuffers&,
    install_cache:     AcmeInstallCache&,
    bridge:            Bridge&,
) -> i32 {
    defer acme_mgr_internal::zeroize_acme_scratch(scratch);
    acme_mgr_internal::zeroize_acme_scratch(scratch);
    guard dom.len >= 1 && dom.len <= acme_mgr_internal::MAX_DOMAIN_NAME_LEN &&
        dom.contains_byte('.') && !dom.contains_byte('*') && tls::validate_san_dns_name(dom) else {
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
    guard acme_mgr_internal::ensure_acme_leader_and_account(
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

    if !acme_mgr_internal::obtain_and_save_domain_cert_alpn(
        cfg, sess, acme, acct_priv, acme_cfg, dom, now_unix, scratch, bridge,
    ) {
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

fn reconcile_acme_domains_alpn_internal<Bridge>(
    cfg:                   const config::AcmeConfig&,
    extra_domains:         const u8[..255][:],
    sess:                  client::Session&,
    now_unix:              i64,
    install_cache:         AcmeInstallCache&,
    bridge:                Bridge&,
    node_id:               const u8[:],
    out_did_follower_skip: bool&,
) -> i32 {
    out_did_follower_skip = false;
    guard cfg.enabled else { return 0; }
    let total_doms = cfg.domains.len + extra_domains.len;
    guard total_doms > 0 && cfg.storage_dir.len > 0 else { return -1; }
    let acme_cfg, ok_cfg = acme_mgr_internal::build_acme_client_config(cfg);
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
    var scratch = acme_mgr_internal::AcmeScratchBuffers { .. };
    defer acme_mgr_internal::zeroize_acme_scratch(scratch);
    let renew_days = min(cfg.renew_before_days as i64, config::MAX_ACME_RENEW_DAYS as i64);
    let renew_before_sec = goose_core::mul_sat_i64(max(renew_days, 0), acme_mgr_internal::SECONDS_PER_DAY);
    var renewed_count: i32 = 0;
    var had_failure = false;

    for idx in total_doms {
        let ex_i = idx - cfg.domains.len;
        if idx >= cfg.domains.len {
            guard ex_i >= 0 && ex_i < extra_domains.len else { return -1; }
        }
        let dom = if idx < cfg.domains.len {
            cfg.domains[idx][..]
        } else {
            extra_domains[ex_i][..]
        };
        var step_skip = false;
        let res = reconcile_single_domain_alpn(
            cfg, sess, acme_sess, acct_priv, has_acct_key, acme_cfg, idx, dom, now_unix,
            renew_before_sec, node_id, lock_held, step_skip, scratch, install_cache, bridge,
        );
        if step_skip { out_did_follower_skip = true; }
        if res < 0 { had_failure = true; } else if res > 0 { renewed_count += 1; }
    }
    return if had_failure { -1 } else { renewed_count };
}

// Reconciles all configured ACME domains (supporting both `http-01` and RFC 8737 `tls-alpn-01`
// challenges and >32 domains via `extra_domains`).
fn reconcile_acme_domains_alpn<Bridge>(
    cfg:           const config::AcmeConfig&,
    extra_domains: const u8[..255][:],
    sess:          client::Session&,
    now_unix:      i64,
    bridge:        Bridge&,
    node_id:       const u8[:] = "",
) -> i32 {
    var install_cache = AcmeInstallCache { .. };
    var did_skip = false;
    return reconcile_acme_domains_alpn_internal(
        cfg, extra_domains, sess, now_unix, install_cache, bridge, node_id, did_skip,
    );
}

// Runs the ACME renewal loop with both `http-01` and `tls-alpn-01` support plus `extra_domains`.
fn run_acme_renewal_loop_alpn<Bridge, StopFn: fn() -> bool>(
    cfg:           const config::AcmeConfig&,
    extra_domains: const u8[..255][:],
    sess:          client::Session&,
    bridge:        Bridge&,
    node_id:       const u8[:] = "",
) -> bool {
    guard cfg.enabled else { return true; }
    var install_cache = AcmeInstallCache { .. };
    var did_skip = false;
    let init_res = reconcile_acme_domains_alpn_internal(
        cfg, extra_domains, sess, core::now().unix(), install_cache, bridge, node_id, did_skip,
    );

    let full_ns = goose_core::mul_sat_i64(acme_mgr_internal::ACME_RENEWAL_INTERVAL_SEC, 1000000000);
    let standby_ns = goose_core::mul_sat_i64(acme_mgr_internal::ACME_STANDBY_POLL_SEC, 1000000000);
    var interval_ns = if did_skip || init_res < 0 { standby_ns } else { full_ns };
    var sw = core::stopwatch();
    while !StopFn() {
        sleep_ms(acme_mgr_internal::ACME_LOOP_POLL_MS);
        if StopFn() { break; }
        if sw.elapsed().nanos >= interval_ns {
            sw.restart();
            var step_skip = false;
            let step_res = reconcile_acme_domains_alpn_internal(
                cfg, extra_domains, sess, core::now().unix(), install_cache, bridge, node_id, step_skip,
            );
            interval_ns = if step_skip || step_res < 0 { standby_ns } else { full_ns };
        }
    }
    return true;
}
