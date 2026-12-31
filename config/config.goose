// SPDX-License-Identifier: Apache-2.0

// Configuration loader, environment overrides, and public package facade for goose-edge.
namespace config;

import std;
import os;
import json;
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";

import .types;
import .parse_primitives_internal;
import .parse_listeners_internal;
import .parse_control_acme_internal;
import .parse_pools_internal;
import .parse_routes_runtime_internal;
import .parse;
import .validate_core_internal;
import .validate_listeners_internal;
import .validate_control_acme_internal;
import .validate_pools_internal;
import .validate_routes_runtime_internal;
import .validate;
import .diagnostic;
import .diagnostic_internal;
import .env_internal;

namespace core = wing_core;

// Updates or clears a process environment variable (`val == ""` unsets it); returns 0 on success.
extern fn set_process_env(key: const u8[:], val: const u8[:]) -> i32 = "edge_setenv";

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

// Applies `EDGE_CONTROL_TOKEN`, `EDGE_CONTROL_ALLOW_INSECURE_HTTP`, `EDGE_LOG_LEVEL`,
// `EDGE_NODE_ID`, `EDGE_ACME_EMAIL`, `EDGE_ACME_DOMAINS`, and `GOOSE_EDGE_TLS_BACKEND`
// environment overrides onto `cfg`. Validates overrides before mutating `cfg` (transactional).
abortfree fn apply_env_overrides(cfg: EdgeConfig&) -> bool {
    var scratch: u8[>..]   = [];
    var tok_buf: u8[..256] = [];
    var lvl_buf: u8[..16]  = [];
    var nid_buf: u8[..64]  = [];
    defer {
        core::secure_zeroize_slice(scratch[..]);
        core::secure_zeroize_slice(tok_buf[..]);
        scratch.clear();
    };

    let has_token = env("EDGE_CONTROL_TOKEN", scratch) && scratch.len > 0;
    guard !has_token || (scratch.len <= cfg.control.bearer_token.cap && tok_buf.try_set(scratch[..])) else {
        return false;
    }

    core::secure_zeroize_slice(scratch[..]);
    scratch.clear();
    var insecure_val = false;
    let has_insecure = env("EDGE_CONTROL_ALLOW_INSECURE_HTTP", scratch) && scratch.len > 0;
    guard !has_insecure || config_internal::parse_strict_env_bool(scratch[..], insecure_val) else {
        return false;
    }

    scratch.clear();
    let has_level = env("EDGE_LOG_LEVEL", scratch) && scratch.len > 0;
    guard !has_level ||
        (config_internal::is_valid_log_level(scratch[..]) &&
         scratch.len <= cfg.runtime.log_level.cap &&
         lvl_buf.try_set(scratch[..])) else {
            return false;
        }

    scratch.clear();
    let has_node_id = env("EDGE_NODE_ID", scratch) && scratch.len > 0;
    guard !has_node_id ||
        (config_internal::is_valid_node_id(scratch[..]) &&
         scratch.len <= cfg.runtime.node_id.cap &&
         nid_buf.try_set(scratch[..])) else {
            return false;
        }

    scratch.clear();
    let force_pure_tls = env("GOOSE_EDGE_TLS_BACKEND", scratch) &&
        scratch[..].eq_ascii_fold("pure");

    var acme_env = config_internal::CheckedAcmeEnv { .. };
    guard config_internal::read_checked_acme_env(
        cfg.acme.contact_email.cap, scratch, acme_env,
    ) else { return false; }

    if has_token {
        core::secure_zeroize_slice(cfg.control.bearer_token[..]);
        guard cfg.control.bearer_token.try_set(tok_buf[..]) else { return false; }
    }
    if has_insecure {
        cfg.control.allow_insecure_http = insecure_val;
    }
    if has_level {
        guard cfg.runtime.log_level.try_set(lvl_buf[..]) else { return false; }
    }
    if has_node_id {
        guard cfg.runtime.node_id.try_set(nid_buf[..]) else { return false; }
    }
    guard config_internal::commit_acme_env_overrides(cfg, acme_env) else { return false; }
    if force_pure_tls {
        config_internal::apply_force_pure_tls_override(cfg);
    }
    return true;
}
