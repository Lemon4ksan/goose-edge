// SPDX-License-Identifier: Apache-2.0

// Multi-threaded gateway runtime public API and DAG package facade.
namespace gateway;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.3.0";
import config.config;
import state.state;
import control.control;
import dataplane.dataplane;
import acme_mgr.acme_mgr;

import .types;
import .types_internal;
import .dns;
import .cli_internal;
import .cli;
import .bridges_internal;
import .workers_internal;
import .coordinator_internal;
import .lifecycle_internal;

namespace core = wing_core;
namespace net = wing_net;

fn boot_gateway_from_file(
    config_path: const u8[:],
    st:          state::CoordinatorState&,
    snap:        state::RuntimeSnapshot&,
    gw:          gateway_internal::GatewayHandles&,
) -> bool {
    var cfg = config::EdgeConfig { .. };
    defer config::reset_edge_config(cfg);
    guard gateway_internal::load_validated_config(config_path, cfg) else { return false; }
    if !gateway_internal::boot_gateway(cfg, config_path, st, snap, gw) {
        gateway_internal::shutdown_gateway_immediate(st, snap, gw);
        return false;
    }
    return true;
}

// Runs the full gateway server from `config_path` until shutdown.
// Boots the gateway from `config_path`, pushes `1` (or `0` on failure) to `ready_ring` if open,
// runs until `net::shutdown_requested()`, drains in-flight connections, and zeroizes secrets.
fn run_gateway_from_file(config_path: const u8[:], ready_ring: core::SpscRing) -> bool {
    var st = state::CoordinatorState { .. };
    var snap = state::RuntimeSnapshot { .. };
    var gw = gateway_internal::GatewayHandles { .. };
    var drain_seq:       u64  = 0;
    var need_snap_retry: bool = false;
    var log_sink = gateway_internal::CoordinatorLogSink { .. };
    defer log_sink.buf.clear();

    if !boot_gateway_from_file(config_path, st, snap, gw) {
        if ready_ring.is_open { let _ = core::spsc_push(ready_ring, 0); }
        return false;
    }
    if ready_ring.is_open {
        let _ = core::spsc_push(ready_ring, 1);
    }

    while !net::shutdown_requested() {
        let active = gateway_internal::step_gateway_coordinator_tick(
            st, snap, gw, drain_seq, need_snap_retry, log_sink,
        );
        if !active && !net::shutdown_requested() {
            sleep_ms(gateway_internal::COORD_IDLE_SLEEP_MS);
        }
    }
    gateway_internal::graceful_drain_gateway(st, snap, gw, drain_seq, need_snap_retry, log_sink);
    return true;
}

// Process entrypoint parsing CLI flags, checking config or running the gateway.
fn run_cli() -> i64 {
    var cli = CliArgs { .. };
    guard gateway_internal::parse_process_cli(cli) else {
        write_stderr("error: invalid command-line arguments\n");
        gateway_internal::print_gateway_usage();
        return 2;
    }
    if cli.show_help {
        gateway_internal::print_gateway_usage();
        return 0;
    }
    var cfg_path: u8[..256] = [];
    guard gateway_internal::resolve_config_path(cli, cfg_path) else {
        write_stderr("error: missing --config <path> or EDGE_CONFIG_PATH\n");
        gateway_internal::print_gateway_usage();
        return 2;
    }
    if cli.check_config {
        var cfg = config::EdgeConfig { .. };
        defer config::reset_edge_config(cfg);
        guard gateway_internal::load_validated_config(cfg_path[..], cfg) else { return 1; }
        write_stdout("config OK\n");
        return 0;
    }
    return if run_gateway_from_file(cfg_path[..], core::SpscRing { .. }) { 0 } else { 1 };
}
