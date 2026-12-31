// SPDX-License-Identifier: Apache-2.0

// Control and ACME validation for goose-edge configuration.
namespace config_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import .types;
import .validate_core_internal;

namespace core = wing_core;
namespace proxy = wing_proxy;
namespace tls = wing_tls;

abortfree fn validate_control(ctrl: const config::ControlConfig&) -> bool {
    guard config::is_valid_bind_host(ctrl.bind_host[..]) && ctrl.bind_port > 0 else {
        return false;
    }
    guard ctrl.bearer_token.len >= config::MIN_CONTROL_TOKEN_LEN else { return false; }
    let has_cert = ctrl.tls.cert_file.len > 0;
    let has_key = ctrl.tls.key_file.len > 0;
    guard has_cert == has_key else { return false; }
    if !config::is_loopback_bind_host(ctrl.bind_host[..]) && !ctrl.allow_insecure_http {
        guard has_cert && has_key else { return false; }
    }
    return true;
}

abortfree fn validate_acme_domain_slice(domains: const u8[..255][:]) -> bool {
    for &dom in domains {
        guard is_valid_acme_domain(dom[..]) else { return false; }
    }
    return true;
}

abortfree fn validate_acme(acme: const config::AcmeConfig&, extra_domains: const u8[..255][:]) -> bool {
    if !acme.enabled { return true; }
    let dir_url = acme.directory_url[..];
    let has_http_scheme = dir_url.starts_with("https://") || dir_url.starts_with("http://");
    guard has_http_scheme && dir_url.len > 8 else { return false; }
    guard config::is_valid_acme_email(acme.contact_email[..]) else { return false; }
    let total_doms = goose_core::add_sat_i64(acme.domains.len, extra_domains.len);
    guard acme.storage_dir.len > 0 && total_doms > 0 &&
        total_doms <= config::MAX_ACME_DOMAINS else {
        return false;
    }
    guard validate_acme_domain_slice(acme.domains[..]) &&
        validate_acme_domain_slice(extra_domains) else {
        return false;
    }
    guard acme.accept_tos else { return false; }
    return acme.renew_before_days >= config::MIN_ACME_RENEW_DAYS &&
        acme.renew_before_days <= config::MAX_ACME_RENEW_DAYS;
}
