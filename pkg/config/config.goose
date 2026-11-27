// SPDX-License-Identifier: Apache-2.0

// Configuration loader, environment overrides, and public package facade for goose-edge.
namespace config;

import std;
import os;
import json;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";

import .types;
import .parse;
import .validate;

// Loads and parses a JSON configuration file from `path` into `out`.
//
// Example:
//   path = "config.example.json"
//   returns: true (populates `out`)
fn load_config_file(path: const u8[:], out: EdgeConfig&) -> bool {
    reset_edge_config(out);
    guard path.len > 0 else { return false; }
    var raw: u8[>..] = [];
    defer core::secure_zeroize_slice(raw[..]);
    guard read_file(path, raw) else { return false; }
    return parse_config_json(raw[..], out);
}

struct CheckedAcmeEnv {
    has_email:   bool            = false,
    email:       u8[..256]       = [],
    has_domains: bool            = false,
    domains:     u8[..255][..32] = [],
}

// Parses a comma-separated list of ACME domains into `out_domains`.
// Trims HTTP LWS around segments, rejects empty or invalid domains and > `MAX_ACME_DOMAINS`,
// and clears `out_domains` on entry and failure.
//
// Example:
//   raw = "one.example.com, two.example.com"
//   returns: true, out_domains = ["one.example.com", "two.example.com"]
fn parse_acme_domains_csv(raw: const u8[:], out_domains: u8[..255][..32]&) -> bool {
    out_domains.clear();
    var committed = false;
    defer if !committed { out_domains.clear(); };

    var tok = core::make_byte_tokenizer(raw, ',');
    while true {
        let part, has_next = core::token_next(tok);
        if !has_next { break; }
        let dom = part.trim_lws();
        guard dom.len > 0 && is_valid_acme_domain(dom) else { return false; }
        var item: u8[..255] = [];
        guard item.try_set(dom) else { return false; }
        guard out_domains.len < MAX_ACME_DOMAINS && out_domains.try_push(item) else {
            return false;
        }
    }
    guard out_domains.len > 0 else { return false; }
    committed = true;
    return true;
}

fn read_checked_acme_env(email_cap: i64) -> CheckedAcmeEnv, bool {
    var parsed = CheckedAcmeEnv { .. };
    var env_email: u8[>..] = [];
    defer env_email.clear();
    if env("EDGE_ACME_EMAIL", env_email) && env_email.len > 0 {
        guard env_email.len <= email_cap &&
            is_valid_acme_email(env_email[..]) &&
            parsed.email.try_set(env_email[..]) else {
            return CheckedAcmeEnv { .. }, false;
        }
        parsed.has_email = true;
    }

    var env_domains: u8[>..] = [];
    defer env_domains.clear();
    if env("EDGE_ACME_DOMAINS", env_domains) && env_domains.len > 0 {
        guard parse_acme_domains_csv(env_domains[..], parsed.domains) else {
            return CheckedAcmeEnv { .. }, false;
        }
        parsed.has_domains = true;
    }
    return parsed, true;
}

fn commit_acme_env_overrides(cfg: EdgeConfig&, acme_env: const CheckedAcmeEnv&) -> bool {
    if acme_env.has_email {
        guard cfg.acme.contact_email.try_set(acme_env.email[..]) else { return false; }
    }
    if acme_env.has_domains {
        cfg.acme.domains = acme_env.domains;
    }
    return true;
}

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

// Applies `EDGE_CONTROL_TOKEN`, `EDGE_CONTROL_ALLOW_INSECURE_HTTP`, `EDGE_LOG_LEVEL`,
// `EDGE_NODE_ID`, `EDGE_ACME_EMAIL`, and `EDGE_ACME_DOMAINS` environment overrides onto `cfg`.
// Validates all present environment overrides before mutating `cfg` (transactional).
fn apply_env_overrides(cfg: EdgeConfig&) -> bool {
    var env_token: u8[>..] = [];
    defer {
        core::secure_zeroize_slice(env_token[..]);
        env_token.clear();
    };
    let has_token = env("EDGE_CONTROL_TOKEN", env_token) && env_token.len > 0;
    guard !has_token || env_token.len <= cfg.control.bearer_token.cap else { return false; }

    var env_insecure: u8[>..] = [];
    defer env_insecure.clear();
    var insecure_val = false;
    let has_insecure = env("EDGE_CONTROL_ALLOW_INSECURE_HTTP", env_insecure) && env_insecure.len > 0;
    guard !has_insecure || parse_strict_env_bool(env_insecure[..], insecure_val) else {
        return false;
    }

    var env_level: u8[>..] = [];
    defer env_level.clear();
    let has_level = env("EDGE_LOG_LEVEL", env_level) && env_level.len > 0;
    guard !has_level ||
        (is_valid_log_level(env_level[..]) && env_level.len <= cfg.runtime.log_level.cap) else {
        return false;
    }

    var env_node_id: u8[>..] = [];
    defer env_node_id.clear();
    let has_node_id = env("EDGE_NODE_ID", env_node_id) && env_node_id.len > 0;
    guard !has_node_id ||
        (is_valid_node_id(env_node_id[..]) && env_node_id.len <= cfg.runtime.node_id.cap) else {
        return false;
    }

    let acme_env, ok_acme = read_checked_acme_env(cfg.acme.contact_email.cap);
    guard ok_acme else { return false; }

    if has_token {
        core::secure_zeroize_slice(cfg.control.bearer_token[..]);
        guard cfg.control.bearer_token.try_set(env_token[..]) else { return false; }
    }
    if has_insecure {
        cfg.control.allow_insecure_http = insecure_val;
    }
    if has_level {
        guard cfg.runtime.log_level.try_set(env_level[..]) else { return false; }
    }
    if has_node_id {
        guard cfg.runtime.node_id.try_set(env_node_id[..]) else { return false; }
    }
    return commit_acme_env_overrides(cfg, acme_env);
}
