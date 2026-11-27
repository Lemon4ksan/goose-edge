// SPDX-License-Identifier: Apache-2.0

// Internal environment override parsing and ACME override validation for goose-edge.
namespace config_internal;

import std;
import os;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import .types;
import .validate_internal;
import .validate;

struct CheckedAcmeEnv {
    has_email:   bool            = false,
    email:       u8[..256]       = [],
    has_domains: bool            = false,
    domains:     u8[..255][..32] = [],
}

fn read_checked_acme_env(email_cap: i64) -> CheckedAcmeEnv, bool {
    var parsed = CheckedAcmeEnv { .. };
    var env_email: u8[>..] = [];
    defer env_email.clear();
    if env("EDGE_ACME_EMAIL", env_email) && env_email.len > 0 {
        guard env_email.len <= email_cap &&
            config::is_valid_acme_email(env_email[..]) &&
            parsed.email.try_set(env_email[..]) else {
            return CheckedAcmeEnv { .. }, false;
        }
        parsed.has_email = true;
    }

    var env_domains: u8[>..] = [];
    defer env_domains.clear();
    if env("EDGE_ACME_DOMAINS", env_domains) && env_domains.len > 0 {
        guard config::parse_acme_domains_csv(env_domains[..], parsed.domains) else {
            return CheckedAcmeEnv { .. }, false;
        }
        parsed.has_domains = true;
    }
    return parsed, true;
}

fn commit_acme_env_overrides(cfg: config::EdgeConfig&, acme_env: const CheckedAcmeEnv&) -> bool {
    if acme_env.has_email {
        guard cfg.acme.contact_email.try_set(acme_env.email[..]) else { return false; }
    }
    if acme_env.has_domains {
        cfg.acme.domains = acme_env.domains;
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
