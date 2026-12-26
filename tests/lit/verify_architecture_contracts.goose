// SPDX-License-Identifier: Apache-2.0
// RUN: goose build --offline -O0 --cc gcc %s -o %t.exe
// RUN: %t.exe | %FileCheck %s
// CHECK: ARCHITECTURE_CONTRACTS_OK

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import wing from "github.com/Lemon4ksan/goose-wing@v0.7.0";
import edge from "../..";

namespace core = wing_core;
namespace proxy = wing_proxy;

fn test_config_diagnostics() {
    var cfg = config::EdgeConfig { .. };
    defer config::reset_edge_config(cfg);
    var js: u8[>..] = [];
    js.append("{\"listeners\":[{\"name\":\"http-in\",\"bind_host\":\"0.0.0.0\",");
    js.append("\"bind_port\":8080,\"protocol\":\"http\"}],");
    js.append("\"control\":{\"bearer_token\":\"0123456789abcdef\"},");
    js.append("\"pools\":[{\"name\":\"app\",\"targets\":[");
    js.append("{\"id\":\"t1\",\"host\":\"127.0.0.1\",\"port\":3000}]}],");
    js.append("\"routes\":[{\"name\":\"root\",\"host\":\"*\",");
    js.append("\"path_prefix\":\"/\",\"pool\":\"app\"}]}");
    assert(config::parse_config_json(js[..], cfg));
    var err = config::ConfigError { .. };
    assert(config::validate_config_detailed(cfg, err));
    assert(err.path.len == 0);

    cfg.runtime.workers = 0;
    assert(!config::validate_config_detailed(cfg, err));
    assert(err.path[..] == "runtime.workers");
    assert(err.code[..] == "config.invalid");

    assert(config::parse_config_json(js[..], cfg));
    let _ = cfg.routes[0].pool.try_set("missing-pool");
    assert(!config::validate_config_detailed(cfg, err));
    assert(err.path[..] == "routes[0].pool");
}

fn test_exchange_and_readiness_contracts() {
    assert(!dataplane_internal::exchange_failure_is_upstream(
        dataplane_internal::ExchangeFailureKind.ClientWrite,
    ));
    assert(dataplane_internal::exchange_failure_is_upstream(
        dataplane_internal::ExchangeFailureKind.UpstreamTimeout,
    ));
    assert(dataplane_internal::exchange_failure_status(
        dataplane_internal::ExchangeFailureKind.UpstreamTimeout,
    ) == 504);
    assert(dataplane_internal::exchange_failure_code(
        dataplane_internal::ExchangeFailureKind.ClientWrite,
    ) == "client_write_err");

    let plan = dataplane_internal::PollPlan {
        want_read: true, want_write: true, local_work: false, deadline_ns: 42,
    };
    assert(dataplane_internal::poll_interest_from_plan(plan) == core::PollInterest.ReadWrite);
    assert(dataplane_internal::exchange_retry_connect_allowed(
        dataplane_internal::ExchangeRetryState { allow_retry: true, max_retries: 2, .. },
    ));
    assert(!dataplane_internal::exchange_retry_connect_allowed(
        dataplane_internal::ExchangeRetryState { allow_retry: true, max_retries: 2, orphaned: true, .. },
    ));
    assert(!dataplane_internal::exchange_retry_connect_allowed(
        dataplane_internal::ExchangeRetryState { allow_retry: true, max_retries: 2, wrote_any: true, .. },
    ));
}

fn test_tunnel_buffers() {
    var tw = dataplane::WorkerRuntime { .. };
    var tslot = dataplane::ConnSlot { in_use: true, .. };
    assert(dataplane_internal::ensure_conn_tunnel_buf(tw, tslot));
    let tb_idx = tslot.tunnel_buf_idx as i64;
    assert(tb_idx >= 0 && tb_idx < tw.tunnel_bufs.len);
    assert(tw.tunnel_bufs[tb_idx].client_rx.cap == 16384);
    assert(tw.tunnel_bufs[tb_idx].upstream_tx.cap == 16384);
    dataplane_internal::free_tunnel_buf(tw, tslot.tunnel_buf_idx);
    assert(tslot.tunnel_buf_idx < 0 && tw.free_tunnel_bufs.len == 1);
}

fn test_last_live_target_guard() {
    var osnap = state::RuntimeSnapshot { .. };
    defer state::zeroize_runtime_snapshot(osnap);
    var opool = state::SnapshotPool { .. };
    assert(proxy::add_upstream_target_tls(opool.cluster, "127.0.0.1", 9001, 1, false, ""));
    osnap.pools.push(opool);
    var ow = dataplane::WorkerRuntime { .. };
    dataplane_internal::record_upstream_passive_failure(ow, osnap, 0, 0, 1000000000);
    assert(osnap.pools[0].cluster.targets[0].is_healthy);
    assert(osnap.pools[0].cluster.targets[0].fails == 0);

    assert(proxy::add_upstream_target_tls(osnap.pools[0].cluster, "127.0.0.1", 9002, 1, false, ""));
    osnap.pools[0].cluster.max_fails = 1;
    dataplane_internal::record_upstream_passive_failure(ow, osnap, 0, 0, 2000000000);
    assert(!osnap.pools[0].cluster.targets[0].is_healthy);
    assert(osnap.pools[0].cluster.targets[1].is_healthy);
}

fn main() {
    test_config_diagnostics();
    test_exchange_and_readiness_contracts();
    test_tunnel_buffers();
    test_last_live_target_guard();
    print("ARCHITECTURE_CONTRACTS_OK\n");
}
