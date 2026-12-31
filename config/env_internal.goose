// SPDX-License-Identifier: Apache-2.0

// Internal environment override parsing and ACME override validation for goose-edge.
namespace config_internal;

import std;
import os;
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import .types;
import .validate_core_internal;
import .validate_control_acme_internal;
import .validate;

struct CheckedAcmeEnv {
    has_email:     bool            = false,
    email:         u8[..256]       = [],
    has_domains:   bool            = false,
    domains:       u8[..255][..32] = [],
    extra_domains: u8[..255][>..<] = [],
}

abortfree fn read_checked_acme_env(
    email_cap: i64,
    scratch:   u8[>..]&,
    out:       CheckedAcmeEnv&,
) -> bool {
    out.has_email = false;
    out.email.clear();
    out.has_domains = false;
    out.domains.clear();
    out.extra_domains.clear();
    scratch.clear();
    if env("EDGE_ACME_EMAIL", scratch) && scratch.len > 0 {
        guard scratch.len <= email_cap &&
            config::is_valid_acme_email(scratch[..]) &&
            out.email.try_set(scratch[..]) else {
            return false;
        }
        out.has_email = true;
    }

    scratch.clear();
    if env("EDGE_ACME_DOMAINS", scratch) && scratch.len > 0 {
        guard config::parse_acme_domains_csv_all(
            scratch[..], out.domains, out.extra_domains,
        ) else {
            return false;
        }
        out.has_domains = true;
    }
    return true;
}

abortfree fn commit_acme_env_overrides(cfg: config::EdgeConfig&, acme_env: const CheckedAcmeEnv&) -> bool {
    if acme_env.has_email {
        guard cfg.acme.contact_email.try_set(acme_env.email[..]) else { return false; }
    }
    if acme_env.has_domains {
        cfg.acme.domains = acme_env.domains;
        cfg.extra_acme_domains.clear();
        for &d in acme_env.extra_domains {
            cfg.extra_acme_domains.push(d);
        }
    }
    return true;
}

// Parses a strict boolean override token (`"1"`, `"0"`, `"true"`, `"false"`).
//
// Example:
//   raw = " true "
//   returns: true, out_val = true
fn parse_strict_env_bool(raw: const u8[:], out_val: bool&) -> bool {
    let trimmed = raw.trim_lws();
    if trimmed == "1" || trimmed.eq_ascii_fold("true") {
        out_val = true;
        return true;
    }
    if trimmed == "0" || trimmed.eq_ascii_fold("false") {
        out_val = false;
        return true;
    }
    return false;
}

fn apply_force_pure_tls_override(cfg: config::EdgeConfig&) {
    for &l in cfg.listeners {
        if l.protocol == config::ListenerProtocol.Https {
            l.tls_backend = config::TlsBackendPolicy.Pure;
        }
    }
}
