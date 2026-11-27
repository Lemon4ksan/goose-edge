// SPDX-License-Identifier: Apache-2.0

// Public JSON status encoder and Prometheus exposition formatter for CoordinatorState.
namespace state;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import .types;
import .metrics_internal;

// Serializes the live coordinator state (`/_lb/status`) as RFC 8259 JSON into `out`.
fn render_status_json(st: const CoordinatorState&, now_sec: i64, out: u8[>..]&) {
    out.clear();
    let uptime_sec = max(0, core::sub_sat_i64(now_sec, st.started_at_sec));
    out.push('{');
    state_internal::append_json_kv_str(out, "node_id", st.node_id[..], false);
    state_internal::append_json_kv_u64(out, "config_version", st.config_version, true);
    state_internal::append_json_kv_i64(out, "uptime_sec", uptime_sec, true);
    state_internal::append_json_kv_bool(
        out, "draining", st.is_draining, state_internal::JsonFieldSep.Next,
    );
    out.push(',');
    state_internal::append_status_listeners_json(st, out);
    out.push(',');
    state_internal::append_status_certs_json(st, out);
    out.push(',');
    state_internal::append_status_pools_json(st, out);
    out.push('}');
}

// Formats live gateway, pool, target, and certificate metrics in Prometheus text exposition 0.0.4 format.
fn render_prometheus_metrics(st: const CoordinatorState&, now_sec: i64, out: u8[>..]&) {
    out.clear();
    let uptime_sec = max(0, core::sub_sat_i64(now_sec, st.started_at_sec));

    state_internal::append_prom_header(
        out, "edge_node_info", "gauge", "Static node identity label for this goose-edge instance.",
    );
    out.append("edge_node_info{node_id=\"");
    state_internal::append_prom_label_val(st.node_id[..], out);
    out.append("\"} 1\n");

    state_internal::append_prom_header(
        out, "edge_config_version", "gauge", "Monotonic coordinator configuration version.",
    );
    out.append("edge_config_version ");
    st.config_version.format_u64_dec(out);
    out.push('\n');

    state_internal::append_prom_header(
        out, "edge_uptime_seconds", "gauge", "Seconds since coordinator state initialized.",
    );
    out.append("edge_uptime_seconds ");
    uptime_sec.format_i64_dec(out);
    out.push('\n');

    state_internal::append_prom_header(
        out, "edge_gateway_draining", "gauge", "Gateway global draining flag (1 = draining).",
    );
    out.append("edge_gateway_draining ");
    out.push(if st.is_draining { '1' } else { '0' });
    out.push('\n');

    state_internal::append_prom_pool_metrics(st, out);
    state_internal::append_prom_target_counter_metrics(st, out);
    state_internal::append_prom_target_health_and_drain(st, out);
    state_internal::append_prom_target_conn_and_rtt(st, out);

    state_internal::append_prom_header(
        out,
        "edge_cert_expiry_timestamp_seconds",
        "gauge",
        "Unix timestamp when each loaded TLS certificate expires.",
    );
    for &meta in st.sni_certs {
        out.append("edge_cert_expiry_timestamp_seconds{domain=\"");
        state_internal::append_prom_label_val(state_internal::cert_display_domain(st, meta), out);
        out.append("\"} ");
        meta.not_after_unix.format_i64_dec(out);
        out.push('\n');
    }
}
