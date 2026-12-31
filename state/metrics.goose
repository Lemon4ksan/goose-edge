// SPDX-License-Identifier: Apache-2.0

// Public JSON status encoder and Prometheus exposition formatter for CoordinatorState.
namespace state;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import .types;
import .metrics_internal;

namespace core = wing_core;

// Serializes the live coordinator state (`/_lb/status`) as RFC 8259 JSON into `out`.
checkfree fn render_status_json(st: const CoordinatorState&, now_sec: i64, out: u8[>..]&) {
    out.clear();
    let uptime_sec = max(0, goose_core::sub_sat_i64(now_sec, st.started_at_sec));
    state_internal::append_json_kv_str(out, "{\"node_id\":", st.node_id[..]);
    state_internal::append_json_kv_u64(out, ",\"config_version\":", st.config_version);
    state_internal::append_json_kv_i64(out, ",\"uptime_sec\":", uptime_sec);
    state_internal::append_json_kv_bool(out, ",\"draining\":", st.is_draining);
    state_internal::append_status_listeners_json(st, out);
    state_internal::append_status_certs_json(st, out);
    state_internal::append_status_pools_json(st, out);
    out.push('}');
}

// Formats live gateway, pool, target, and certificate metrics in Prometheus text exposition 0.0.4 format.
checkfree fn render_prometheus_metrics(st: const CoordinatorState&, now_sec: i64, out: u8[>..]&) {
    out.clear();
    let uptime_sec = max(0, goose_core::sub_sat_i64(now_sec, st.started_at_sec));

    out.append(
        "# HELP edge_node_info Static node identity label for this goose-edge instance.\n# TYPE edge_node_info gauge\nedge_node_info{node_id=\"",
    );
    state_internal::append_prom_label_val(st.node_id[..], out);
    out.append(
        "\"} 1\n# HELP edge_config_version Monotonic coordinator configuration version.\n# TYPE edge_config_version gauge\nedge_config_version ",
    );
    st.config_version.format_u64_dec(out);
    out.append(
        "\n# HELP edge_uptime_seconds Seconds since coordinator state initialized.\n# TYPE edge_uptime_seconds gauge\nedge_uptime_seconds ",
    );
    uptime_sec.format_i64_dec(out);
    out.append(
        "\n# HELP edge_gateway_draining Gateway global draining flag (1 = draining).\n# TYPE edge_gateway_draining gauge\nedge_gateway_draining ",
    );
    out.push(if st.is_draining { '1' } else { '0' });
    out.push('\n');

    state_internal::append_prom_pool_metrics(st, out);
    state_internal::append_prom_target_counter_metrics(st, out);
    state_internal::append_prom_target_health_and_drain(st, out);
    state_internal::append_prom_target_conn_and_rtt(st, out);

    out.append(
        "# HELP edge_cert_expiry_timestamp_seconds Unix timestamp when each loaded TLS certificate expires.\n# TYPE edge_cert_expiry_timestamp_seconds gauge\n",
    );
    for &meta in st.sni_certs {
        out.append("edge_cert_expiry_timestamp_seconds{domain=\"");
        state_internal::append_prom_label_val(state_internal::cert_display_domain(st, meta), out);
        out.append("\"} ");
        meta.not_after_unix.format_i64_dec(out);
        out.push('\n');
    }
}
