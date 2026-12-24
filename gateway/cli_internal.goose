// SPDX-License-Identifier: Apache-2.0

// Internal CLI usage printer, flag step helper, config path resolution, and validated config loader.
namespace gateway_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.5.0";
import config.config;
import .types;

// ---- CLI Parsing & Config Loading ------------------------------------------

fn print_gateway_usage() {
    write_stdout(
        "usage: goose-edge [--config <path>] [--check-config] [--help]\n\n",
    );
    write_stdout("Options:\n");
    write_stdout(
        "  --config <path>   Path to JSON configuration file (fallback: EDGE_CONFIG_PATH)\n",
    );
    write_stdout(
        "  --check-config    Validate configuration and environment overrides, then exit\n",
    );
    write_stdout("  --help, -h        Show this help message\n");
}

inline fn step_cli_arg(
    argv:      const u8[:][:],
    idx:       i64,
    skip_next: bool&,
    out:       gateway::CliArgs&,
) -> bool {
    guard idx >= 0 && idx < argv.len else { return false; }
    let arg_s = argv[idx];
    if arg_s == "--help" || arg_s == "-h" {
        out.show_help = true;
        return true;
    }
    if arg_s == "--check-config" {
        out.check_config = true;
        return true;
    }
    if arg_s == "--config" {
        guard idx < argv.len - 1 else { return false; }
        let val = argv[idx + 1];
        guard val.len > 0 else { return false; }
        skip_next = true;
        return out.config_path.try_set(val);
    }
    let cfg_eq, is_eq = arg_s.strip_prefix("--config=");
    if is_eq {
        guard cfg_eq.len > 0 else { return false; }
        return out.config_path.try_set(cfg_eq);
    }
    return false;
}

fn resolve_config_path(cli: const gateway::CliArgs&, out_path: u8[..256]&) -> bool {
    out_path.clear();
    if cli.config_path.len > 0 {
        return out_path.try_set(cli.config_path[..]);
    }
    var env_val: u8[>..] = [];
    defer env_val.clear();
    guard env("EDGE_CONFIG_PATH", env_val) && env_val.len > 0 else { return false; }
    return out_path.try_set(env_val[..]);
}

fn load_validated_config(path: const u8[:], out_cfg: config::EdgeConfig&) -> bool {
    guard config::load_config_file(path, out_cfg) else {
        write_stderr("error: failed to load configuration file\n");
        return false;
    }
    guard config::apply_env_overrides(out_cfg) else {
        write_stderr("error: invalid environment override\n");
        return false;
    }
    var verr = config::ConfigError { .. };
    guard config::validate_config_detailed(out_cfg, verr) else {
        write_stderr("error: configuration validation failed: ");
        write_stderr(verr.path[..]);
        write_stderr(": ");
        write_stderr(verr.message[..]);
        write_stderr("\n");
        return false;
    }
    return true;
}
