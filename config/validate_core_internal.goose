// SPDX-License-Identifier: Apache-2.0

// Shared semantic helpers for goose-edge configuration validation.
namespace config_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import .types;

namespace core = wing_core;
namespace proxy = wing_proxy;
namespace tls = wing_tls;

inline fn is_valid_alpn_protocol(proto: const u8[:]) -> bool {
    return proto == "http/1.1" || proto == "h2" || proto == "h3";
}

fn is_valid_log_level(level: const u8[:]) -> bool {
    return level.eq_ascii_fold("debug") || level.eq_ascii_fold("info") ||
        level.eq_ascii_fold("warn") || level.eq_ascii_fold("error");
}

fn is_valid_node_id(id: const u8[:]) -> bool {
    guard id.len >= 1 && id.len <= 64 else { return false; }
    for b in id {
        guard goose_core::is_ascii_vchar(b) && b != '"' && b != '\'' && b != '\\' else { return false; }
    }
    return true;
}

// Copies bounded domain bytes into a fixed buffer so `make_byte_tokenizer` never holds a grow-shrink slice.
abortfree fn validate_san_dns_name_from_bounded(dom: const u8[:]) -> bool {
    guard dom.len >= 1 && dom.len <= 253 else { return false; }
    var buf: u8[256] = [0; 256];
    buf[..dom.len].copy_from(dom);
    return tls::validate_san_dns_name(buf[..dom.len]);
}

fn is_valid_acme_domain(dom: const u8[:]) -> bool {
    guard dom.len > 0 && dom.len <= config::MAX_DOMAIN_NAME_LEN else { return false; }
    guard dom.contains_byte('.') && !dom.contains_byte('*') else { return false; }
    guard !dom.eq_ascii_fold("account") else { return false; }
    return validate_san_dns_name_from_bounded(dom);
}

abortfree fn is_valid_sni_passthrough_domain(dom: const u8[:]) -> bool {
    guard dom.len > 0 && dom.len <= config::MAX_DOMAIN_NAME_LEN else { return false; }
    if dom.len >= 2 && dom.starts_with("*.") {
        let rest = dom[2..];
        return rest.len > 0 && rest.contains_byte('.') && !rest.contains_byte('*') &&
            validate_san_dns_name_from_bounded(rest);
    }
    return !dom.contains_byte('*') && validate_san_dns_name_from_bounded(dom);
}

abortfree fn listener_has_sni_passthrough(
    lname:  const u8[:],
    routes: const config::SniPassthroughRoute[:],
) -> bool {
    for &pt in routes {
        if pt.listener_name.len == 0 || pt.listener_name[..] == lname {
            return true;
        }
    }
    return false;
}

fn listener_has_extra_sni_cert(l_idx: i32, extras: const config::ExtraSniCertConfig[:]) -> bool {
    for &ex in extras {
        if ex.listener_idx == l_idx { return true; }
    }
    return false;
}

inline fn validate_listener_https_creds(
    l:      const config::ListenerConfig&,
    cfg:    const config::EdgeConfig&,
    has_pt: bool,
) -> bool {
    guard !(l.tls_require_mlkem && !l.tls_enable_mlkem) else { return false; }
    let has_cert = l.tls.cert_file.len > 0;
    guard l.protocol == config::ListenerProtocol.Https && !has_cert && !has_pt else {
        return true;
    }
    let has_acme_doms = cfg.acme.domains.len > 0 || cfg.extra_acme_domains.len > 0;
    return l.acme_enabled && cfg.acme.enabled && has_acme_doms;
}

inline fn validate_sni_mtls_fields(
    listener_ca:              const u8[:],
    ca_file:                  const u8[:],
    client_auth:              config::ClientAuthMode,
    has_client_auth_override: bool,
) -> bool {
    if ca_file.len > 0 {
        guard has_client_auth_override && client_auth == config::ClientAuthMode.Required else {
            return false;
        }
    }
    if has_client_auth_override && client_auth == config::ClientAuthMode.Required {
        guard ca_file.len > 0 || listener_ca.len > 0 else { return false; }
    }
    return true;
}

abortfree fn validate_extra_sni_certs(cfg: const config::EdgeConfig&, total_sni: i64) -> bool {
    guard total_sni <= config::MAX_SNI_CERTS else { return false; }
    for &ex in cfg.extra_sni_certs {
        let li = ex.listener_idx as i64;
        guard li >= 0 && li < cfg.listeners.len else { return false; }
        guard ex.domain.len > 0 && ex.cert_file.len > 0 && ex.key_file.len > 0 else {
            return false;
        }
        let listener_ca = cfg.listeners[li].client_ca_file;
        guard validate_sni_mtls_fields(
            listener_ca[..],
            ex.client_ca_file[..],
            ex.client_auth,
            ex.has_client_auth_override,
        ) else {
            return false;
        }
    }
    return true;
}
