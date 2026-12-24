// SPDX-License-Identifier: Apache-2.0

// Structured configuration validation diagnostics for goose-edge.
namespace config;

import std;
import .types;
import .validate;
import .diagnostic_internal;

// Human- and machine-readable validation failure with a field path.
struct ConfigError {
    code:    u8[..64]  = [],
    path:    u8[..160] = [],
    message: u8[..160] = [],
}

fn clear_config_error(err: ConfigError&) {
    err.code.clear();
    err.path.clear();
    err.message.clear();
}

// Validates `cfg` and fills `err` with code, field path, and message when invalid.
//
// Example:
//   cfg.runtime.workers = 0
//   returns: false, err.path = "runtime.workers", err.code = "config.invalid"
fn validate_config_detailed(cfg: const EdgeConfig&, err: ConfigError&) -> bool {
    clear_config_error(err);
    if validate_config(cfg) {
        return true;
    }
    config_internal::describe_config_error(cfg, err);
    if err.path.len == 0 {
        let _ = err.code.try_set("config.invalid");
        let _ = err.path.try_set("config");
        let _ = err.message.try_set("configuration validation failed");
    }
    return false;
}
