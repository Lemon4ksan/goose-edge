// SPDX-License-Identifier: Apache-2.0

// Listener validation for goose-edge configuration.
namespace config_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import .types;
import .validate_core_internal;

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

checkfree fn validate_listener_allowed_groups(l: const config::ListenerConfig&) -> bool {
    guard l.allowed_groups.len > 0 else { return true; }
    guard l.protocol == config::ListenerProtocol.Https else { return false; }
    var wire: u8[..128] = [];
    guard tls::format_ossl_groups_list(l.allowed_groups[..], wire) else { return false; }
    let has_mlkem = l.allowed_groups[..].contains(rfc::GROUP_X25519_MLKEM768);
    guard !(l.tls_require_mlkem && !has_mlkem) else { return false; }
    return !(!l.tls_enable_mlkem && has_mlkem);
}

fn validate_listener_mtls(l: const config::ListenerConfig&) -> bool {
    if l.protocol != config::ListenerProtocol.Https {
        return l.client_ca_file.len == 0 &&
            l.client_auth == config::ClientAuthMode.None &&
            !l.client_cert_header;
    }
    if l.client_auth == config::ClientAuthMode.Required {
        guard l.client_ca_file.len > 0 else { return false; }
    } else {
        guard l.client_ca_file.len == 0 else { return false; }
    }
    return true;
}

checkfree fn validate_listener(
    l:     const config::ListenerConfig&,
    l_idx: i32,
    cfg:   const config::EdgeConfig&,
) -> bool {
    guard l.name.len > 0 && config::is_valid_bind_host(l.bind_host[..]) && l.bind_port > 0 else {
        return false;
    }
    guard validate_listener_mtls(l) else { return false; }
    guard validate_listener_allowed_groups(l) else { return false; }
    let has_cert = l.tls.cert_file.len > 0;
    let has_key = l.tls.key_file.len > 0;
    guard has_cert == has_key else { return false; }
    let has_pt = listener_has_sni_passthrough(l.name[..], cfg.sni_passthrough[..]);
    if l.protocol == config::ListenerProtocol.Tcp {
        let has_ex = listener_has_extra_sni_cert(l_idx, cfg.extra_sni_certs[..]);
        guard l.tcp_pool.len > 0 && !l.redirect_to_https && !l.acme_enabled else {
            return false;
        }
        for &tp in l.trusted_proxies {
            let _, ok_cidr = url::parse_cidr(tp[..]);
            let _, ok_ip = url::parse_ip_addr(tp[..]);
            guard ok_cidr || ok_ip else { return false; }
        }
        return !has_cert && l.sni_certs.len == 0 && !has_ex;
    }
    guard l.tcp_pool.len == 0 && !l.proxy_protocol_v2 else { return false; }
    if l.protocol == config::ListenerProtocol.Https && l.redirect_to_https {
        return false;
    }
    if l.protocol == config::ListenerProtocol.Https &&
        l.tls_backend == config::TlsBackendPolicy.Pure &&
        l.tls_min_version == tls::TlsMinVersion.Tls12 {
        return false;
    }
    for &tp in l.trusted_proxies {
        let _, ok_cidr = url::parse_cidr(tp[..]);
        let _, ok_ip = url::parse_ip_addr(tp[..]);
        guard ok_cidr || ok_ip else { return false; }
    }
    guard validate_listener_https_creds(l, cfg, has_pt) else { return false; }
    for &sni in l.sni_certs {
        guard sni.domain.len > 0 && sni.cert_file.len > 0 && sni.key_file.len > 0 else {
            return false;
        }
        guard validate_sni_mtls_fields(
            l.client_ca_file[..],
            sni.client_ca_file[..],
            sni.client_auth,
            sni.has_client_auth_override,
        ) else {
            return false;
        }
    }
    for &alpn in l.alpn_protocols {
        guard is_valid_alpn_protocol(alpn[..]) else { return false; }
    }
    return true;
}

checkfree fn validate_listeners(cfg: const config::EdgeConfig&) -> bool {
    let listeners = cfg.listeners[..];
    guard listeners.len > 0 && listeners.len <= config::MAX_LISTENERS else { return false; }
    var total_sni = cfg.extra_sni_certs.len;
    for i in listeners.len {
        let l .= listeners[i];
        total_sni = goose_core::add_sat_i64(total_sni, l.sni_certs.len);
        guard validate_listener(l, i as i32, cfg) else { return false; }
        for j in i {
            let prev .= listeners[j];
            if prev.name[..] == l.name[..] { return false; }
            if prev.bind_port == l.bind_port &&
               prev.bind_host[..].eq_ascii_fold(l.bind_host[..]) {
                return false;
            }
        }
    }
    return validate_extra_sni_certs(cfg, total_sni);
}
