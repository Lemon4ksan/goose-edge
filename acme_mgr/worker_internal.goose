// SPDX-License-Identifier: Apache-2.0

// Internal ACME reconciliation buffers, client configuration, and domain issuance helpers.
namespace acme_mgr_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import config.config;
import .storage_internal;
import .storage;
import .tls_alpn01_internal;

namespace client = wing_client;
namespace core = wing_core;

const ACME_RENEWAL_INTERVAL_SEC: i64 = 21600;
const ACME_STANDBY_POLL_SEC:     i64 = 30;
const ACME_LEADER_LOCK_TTL_SEC:  i64 = 300;
const ACME_LOOP_POLL_MS:         i64 = 250;
const SECONDS_PER_DAY:           i64 = 86400;
const MAX_ACME_CONTACT_LEN:      i64 = 128;
const MAX_ACME_CACHE_DOMAINS:    i64 = 2048;

root struct AcmeScratchBuffers {
    cert_pem:     u8[>..] = [],
    key_pem:      u8[>..] = [],
    new_cert_pem: u8[>..] = [],
    new_key_pem:  u8[>..] = [],
}

abortfree fn zeroize_acme_scratch(s: AcmeScratchBuffers&) {
    s.cert_pem.clear();
    core::secure_zeroize_slice(s.key_pem[..]);
    s.key_pem.clear();
    s.new_cert_pem.clear();
    core::secure_zeroize_slice(s.new_key_pem[..]);
    s.new_key_pem.clear();
}

// Builds a bounded `client::AcmeClientConfig` from repository ACME settings.
//
// Example:
//   cfg.directory_url = "https://acme.example/dir", cfg.accept_tos = true -> ok = true
abortfree fn build_acme_client_config(cfg: const config::AcmeConfig&) -> client::AcmeClientConfig, bool {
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
    return acme_mgr::save_domain_cert_atomic(
        cfg.storage_dir[..], dom, scratch.new_cert_pem[..], scratch.new_key_pem[..],
    );
}

fn obtain_and_save_domain_cert_alpn<Bridge>(
    cfg:       const config::AcmeConfig&,
    sess:      client::Session&,
    acme:      client::AcmeSession&,
    acct_priv: const u8[32]&,
    acme_cfg:  const client::AcmeClientConfig&,
    dom:       const u8[:],
    now_unix:  i64,
    scratch:   AcmeScratchBuffers&,
    bridge:    Bridge&,
) -> bool {
    if cfg.challenge_type != config::AcmeChallengeType.TlsAlpn01 {
        return obtain_and_save_domain_cert(
            cfg, sess, acme, acct_priv, acme_cfg, dom, scratch, bridge,
        );
    }
    var dom_priv: u8[32] = [0; 32];
    defer core::secure_zeroize_32(dom_priv);
    guard generate_p256_private_key(dom_priv) else { return false; }
    var key_pem_buf, ok_pem = encode_p256_pkcs8_pem(dom_priv);
    defer core::secure_zeroize_slice(key_pem_buf[..]);
    guard ok_pem else { return false; }
    scratch.new_key_pem.append(key_pem_buf[..]);

    guard acme_obtain_cert_tls_alpn01(
        sess,
        acme,
        acct_priv,
        dom_priv,
        acme_cfg,
        dom,
        now_unix,
        bridge,
        scratch.new_cert_pem,
    ) else {
        return false;
    }
    return acme_mgr::save_domain_cert_atomic(
        cfg.storage_dir[..], dom, scratch.new_cert_pem[..], scratch.new_key_pem[..],
    );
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
        if !acme_mgr::try_acquire_acme_leader_lock(
            cfg.storage_dir[..], node_id, now_unix, ACME_LEADER_LOCK_TTL_SEC,
        ) {
            did_follower_skip = true;
            return false;
        }
        lock_held = true;
    }
    if !has_acct_key {
        let acct_path, ok_ap = build_domain_pem_path(cfg.storage_dir[..], "account", ".key.pem");
        guard ok_ap && acme_mgr::load_or_create_p256_key(acct_path[..], acct_priv) else {
            return false;
        }
        has_acct_key = true;
    }
    return true;
}
