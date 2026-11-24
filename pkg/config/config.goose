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

// Applies `EDGE_CONTROL_TOKEN` and `EDGE_LOG_LEVEL` environment variable overrides onto `cfg`.
// Validates all present environment overrides before mutating `cfg` (transactional).
fn apply_env_overrides(cfg: EdgeConfig&) -> bool {
    var env_token: u8[>..] = [];
    defer {
        core::secure_zeroize_slice(env_token[..]);
        env_token.clear();
    };
    let has_token = env("EDGE_CONTROL_TOKEN", env_token) && env_token.len > 0;
    if has_token {
        guard env_token.len <= cfg.control.bearer_token.cap else { return false; }
    }

    var env_level: u8[>..] = [];
    let has_level = env("EDGE_LOG_LEVEL", env_level) && env_level.len > 0;
    if has_level {
        guard is_valid_log_level(env_level[..]) && env_level.len <= cfg.runtime.log_level.cap else {
            return false;
        }
    }

    if has_token {
        core::secure_zeroize_slice(cfg.control.bearer_token[..]);
        guard cfg.control.bearer_token.try_set(env_token[..]) else { return false; }
    }
    if has_level {
        guard cfg.runtime.log_level.try_set(env_level[..]) else { return false; }
    }
    return true;
}
