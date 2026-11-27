// SPDX-License-Identifier: Apache-2.0

// Configuration loader, environment overrides, and public package facade for goose-edge.
namespace config;

import std;
import os;
import json;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";

import .types;
import .parse_json_internal;
import .parse_pools_internal;
import .parse;
import .validate_internal;
import .validate;
import .env_internal;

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
    guard !has_insecure || config_internal::parse_strict_env_bool(env_insecure[..], insecure_val) else {
        return false;
    }

    var env_level: u8[>..] = [];
    defer env_level.clear();
    let has_level = env("EDGE_LOG_LEVEL", env_level) && env_level.len > 0;
    guard !has_level ||
        (config_internal::is_valid_log_level(env_level[..]) && env_level.len <= cfg.runtime.log_level.cap) else {
        return false;
    }

    var env_node_id: u8[>..] = [];
    defer env_node_id.clear();
    let has_node_id = env("EDGE_NODE_ID", env_node_id) && env_node_id.len > 0;
    guard !has_node_id ||
        (config_internal::is_valid_node_id(env_node_id[..]) && env_node_id.len <= cfg.runtime.node_id.cap) else {
        return false;
    }

    let acme_env, ok_acme = config_internal::read_checked_acme_env(cfg.acme.contact_email.cap);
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
    return config_internal::commit_acme_env_overrides(cfg, acme_env);
}
