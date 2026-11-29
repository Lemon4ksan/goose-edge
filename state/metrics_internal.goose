// SPDX-License-Identifier: Apache-2.0

// Internal JSON status and Prometheus exposition formatters for CoordinatorState.
namespace state_internal;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import .types;

inline fn policy_to_name(p: proxy::LbPolicy) -> const u8[:] {
    return match p {
        RoundRobin => "round_robin",
        RandomTwoChoice => "p2c",
        LeastConnections => "least_conn",
        ConsistentHash => "consistent_hash",
        WeightedRoundRobin => "weighted_rr",
    };
}

inline fn health_state_to_name(s: proxy::UpstreamHealthState) -> const u8[:] {
    return match s {
        Up => "up",
        Down => "down",
        Probing => "probing",
    };
}

inline fn cert_display_domain(
    st:   const state::CoordinatorState&,
    meta: const state::SniCertMeta&,
) -> const u8[:] {
    if meta.domain.len > 0 { return meta.domain[..]; }
    let li = meta.listener_idx as i64;
    if li >= 0 && li < st.listeners.len {
        let l .= st.listeners[li];
        if l.name.len > 0 { return l.name[..]; }
    }
    return "default";
}

inline fn append_json_bool(out: u8[>..]&, val: bool) {
    out.append(if val { "true" } else { "false" });
}

inline fn append_json_kv_str(out: u8[>..]&, key: const u8[:], val: const u8[:], comma: bool) {
    if comma { out.push(','); }
    core::format_json_key(out, key);
    core::format_json_string(out, val);
}

inline fn append_json_kv_u64(out: u8[>..]&, key: const u8[:], val: u64, comma: bool) {
    if comma { out.push(','); }
    core::format_json_key(out, key);
    val.format_u64_dec(out);
}

inline fn append_json_kv_i64(out: u8[>..]&, key: const u8[:], val: i64, comma: bool) {
    if comma { out.push(','); }
    core::format_json_key(out, key);
    val.format_i64_dec(out);
}

enum JsonFieldSep {
    First,
    Next,
}

inline fn append_json_kv_bool(
    out: u8[>..]&,
    key: const u8[:],
    val: bool,
    sep: JsonFieldSep,
) {
    if sep == JsonFieldSep.Next { out.push(','); }
    core::format_json_key(out, key);
    append_json_bool(out, val);
}

fn append_status_listeners_json(st: const state::CoordinatorState&, out: u8[>..]&) {
    core::format_json_key(out, "listeners");
    out.push('[');
    for &l, i in st.listeners {
        if i > 0 { out.push(','); }
        let proto: const u8[:] = match l.protocol {
            Http => "http",
            Https => "https",
            Tcp => "tcp",
        };
        out.push('{');
        append_json_kv_str(out, "name", l.name[..], false);
        append_json_kv_str(out, "bind_host", l.bind_host[..], true);
        append_json_kv_u64(out, "bind_port", l.bind_port, true);
        append_json_kv_str(out, "protocol", proto, true);
        out.push('}');
    }
    out.push(']');
}

fn append_status_certs_json(st: const state::CoordinatorState&, out: u8[>..]&) {
    core::format_json_key(out, "certificates");
    out.push('[');
    for &meta, i in st.sni_certs {
        if i > 0 { out.push(','); }
        let dom = cert_display_domain(st, meta);
        out.push('{');
        append_json_kv_str(out, "domain", dom, false);
        append_json_kv_i64(out, "not_after_unix", meta.not_after_unix, true);
        append_json_kv_bool(out, "is_default", meta.is_default, JsonFieldSep.Next);
        append_json_kv_bool(out, "from_acme", meta.from_acme, JsonFieldSep.Next);
        out.push('}');
    }
    out.push(']');
}

fn append_status_target_json(
    tid:   const u8[:],
    tgt:   const proxy::UpstreamTarget&,
    stats: const state::TargetStats&,
    out:   u8[>..]&,
) {
    out.push('{');
    append_json_kv_str(out, "id", tid, false);
    append_json_kv_str(out, "host", tgt.host[..], true);
    append_json_kv_u64(out, "port", tgt.port, true);
    append_json_kv_u64(out, "weight", tgt.weight, true);
    append_json_kv_bool(out, "use_tls", tgt.use_tls, JsonFieldSep.Next);
    append_json_kv_str(out, "health", health_state_to_name(tgt.health_state), true);
    append_json_kv_bool(out, "healthy", tgt.is_healthy, JsonFieldSep.Next);
    append_json_kv_bool(out, "draining", tgt.draining, JsonFieldSep.Next);
    append_json_kv_i64(out, "active_conns", stats.active_conns, true);
    append_json_kv_u64(out, "last_rtt_us", stats.last_rtt_us, true);
    append_json_kv_u64(out, "requests_total", stats.requests_total, true);
    append_json_kv_u64(out, "status_2xx", stats.status_2xx_total, true);
    append_json_kv_u64(out, "status_4xx", stats.status_4xx_total, true);
    append_json_kv_u64(out, "status_5xx", stats.status_5xx_total, true);
    append_json_kv_u64(out, "rate_limited", stats.rate_limited_total, true);
    out.push('}');
}

fn append_status_pools_json(st: const state::CoordinatorState&, out: u8[>..]&) {
    core::format_json_key(out, "pools");
    out.push('[');
    for &p, i in st.pools {
        if i > 0 { out.push(','); }
        out.push('{');
        append_json_kv_str(out, "name", p.name[..], false);
        append_json_kv_str(out, "policy", policy_to_name(p.cluster.policy), true);
        append_json_kv_bool(out, "circuit_open", p.cluster.circuit_open, JsonFieldSep.Next);
        append_json_kv_u64(out, "requests_total", p.stats.requests_total, true);
        append_json_kv_u64(out, "status_2xx", p.stats.status_2xx_total, true);
        append_json_kv_u64(out, "status_4xx", p.stats.status_4xx_total, true);
        append_json_kv_u64(out, "status_5xx", p.stats.status_5xx_total, true);
        append_json_kv_u64(out, "rate_limited", p.stats.rate_limited_total, true);
        append_json_kv_i64(out, "active_conns", p.stats.active_conns, true);
        out.push(',');
        core::format_json_key(out, "targets");
        out.push('[');
        let t_cnt = min(p.cluster.targets.len, min(p.target_ids.len, p.target_stats.len));
        for j in t_cnt {
            guard j < p.target_ids.len && j < p.cluster.targets.len &&
                j < p.target_stats.len else {
                break;
            }
            if j > 0 { out.push(','); }
            let tid .= p.target_ids[j];
            append_status_target_json(
                tid[..], p.cluster.targets[j], p.target_stats[j], out,
            );
        }
        out.push(']');
        out.push('}');
    }
    out.push(']');
}

fn append_prom_label_val(val: const u8[:], out: u8[>..]&) {
    if core::find_byteset(val, "\\\"\n") < 0 {
        out.append(val);
        return;
    }
    for b in val {
        if b == '\\' {
            out.append("\\\\");
        } else if b == '"' {
            out.append("\\\"");
        } else if b == '\n' {
            out.append("\\n");
        } else {
            out.push(b);
        }
    }
}

inline fn append_prom_header(
    out:         u8[>..]&,
    metric_name: const u8[:],
    metric_type: const u8[:],
    help_text:   const u8[:],
) {
    out.append("# HELP ");
    out.append(metric_name);
    out.push(' ');
    out.append(help_text);
    out.push('\n');
    out.append("# TYPE ");
    out.append(metric_name);
    out.push(' ');
    out.append(metric_type);
    out.push('\n');
}

inline fn append_prom_pool_u64(
    out:         u8[>..]&,
    metric_name: const u8[:],
    pool_name:   const u8[:],
    val:         u64,
) {
    out.append(metric_name);
    out.append("{pool=\"");
    append_prom_label_val(pool_name, out);
    out.append("\"} ");
    val.format_u64_dec(out);
    out.push('\n');
}

inline fn append_prom_pool_class_u64(
    out:          u8[>..]&,
    metric_name:  const u8[:],
    pool_name:    const u8[:],
    status_class: const u8[:],
    val:          u64,
) {
    out.append(metric_name);
    out.append("{pool=\"");
    append_prom_label_val(pool_name, out);
    out.append("\",status_class=\"");
    out.append(status_class);
    out.append("\"} ");
    val.format_u64_dec(out);
    out.push('\n');
}

inline fn append_prom_target_prefix(
    out:         u8[>..]&,
    metric_name: const u8[:],
    pool_name:   const u8[:],
    target_id:   const u8[:],
) {
    out.append(metric_name);
    out.append("{pool=\"");
    append_prom_label_val(pool_name, out);
    out.append("\",target=\"");
    append_prom_label_val(target_id, out);
}

inline fn append_prom_target_i64(
    out:         u8[>..]&,
    metric_name: const u8[:],
    pool_name:   const u8[:],
    target_id:   const u8[:],
    val:         i64,
) {
    append_prom_target_prefix(out, metric_name, pool_name, target_id);
    out.append("\"} ");
    val.format_i64_dec(out);
    out.push('\n');
}

inline fn append_prom_target_u64(
    out:         u8[>..]&,
    metric_name: const u8[:],
    pool_name:   const u8[:],
    target_id:   const u8[:],
    val:         u64,
) {
    append_prom_target_prefix(out, metric_name, pool_name, target_id);
    out.append("\"} ");
    val.format_u64_dec(out);
    out.push('\n');
}

inline fn append_prom_target_class_u64(
    out:          u8[>..]&,
    metric_name:  const u8[:],
    pool_name:    const u8[:],
    target_id:    const u8[:],
    status_class: const u8[:],
    val:          u64,
) {
    append_prom_target_prefix(out, metric_name, pool_name, target_id);
    out.append("\",status_class=\"");
    out.append(status_class);
    out.append("\"} ");
    val.format_u64_dec(out);
    out.push('\n');
}

fn append_prom_pool_metrics(st: const state::CoordinatorState&, out: u8[>..]&) {
    append_prom_header(
        out, "edge_pool_requests_total", "counter", "Total requests routed to each upstream pool.",
    );
    for &p in st.pools {
        append_prom_pool_u64(out, "edge_pool_requests_total", p.name[..], p.stats.requests_total);
    }

    append_prom_header(
        out, "edge_pool_responses_total", "counter", "Total responses per upstream pool by status class.",
    );
    for &p in st.pools {
        append_prom_pool_class_u64(out, "edge_pool_responses_total", p.name[..], "2xx", p.stats.status_2xx_total);
        append_prom_pool_class_u64(out, "edge_pool_responses_total", p.name[..], "4xx", p.stats.status_4xx_total);
        append_prom_pool_class_u64(out, "edge_pool_responses_total", p.name[..], "5xx", p.stats.status_5xx_total);
    }

    append_prom_header(
        out, "edge_pool_rate_limited_total", "counter", "Total rate-limited requests per upstream pool.",
    );
    for &p in st.pools {
        append_prom_pool_u64(
            out, "edge_pool_rate_limited_total", p.name[..], p.stats.rate_limited_total,
        );
    }
}

fn append_prom_target_counter_metrics(st: const state::CoordinatorState&, out: u8[>..]&) {
    append_prom_header(
        out, "edge_target_requests_total", "counter", "Total requests dispatched to each target.",
    );
    for &p in st.pools {
        let cnt = min(p.target_ids.len, p.target_stats.len);
        for j in cnt {
            guard j < p.target_ids.len && j < p.target_stats.len else { break; }
            let tid .= p.target_ids[j];
            append_prom_target_u64(
                out,
                "edge_target_requests_total",
                p.name[..],
                tid[..],
                p.target_stats[j].requests_total,
            );
        }
    }

    append_prom_header(
        out, "edge_target_responses_total", "counter", "Total responses per target by status class.",
    );
    for &p in st.pools {
        let cnt = min(p.target_ids.len, p.target_stats.len);
        for j in cnt {
            guard j < p.target_ids.len && j < p.target_stats.len else { break; }
            let tid .= p.target_ids[j];
            let ts .= p.target_stats[j];
            append_prom_target_class_u64(
                out, "edge_target_responses_total", p.name[..], tid[..], "2xx", ts.status_2xx_total,
            );
            append_prom_target_class_u64(
                out, "edge_target_responses_total", p.name[..], tid[..], "4xx", ts.status_4xx_total,
            );
            append_prom_target_class_u64(
                out, "edge_target_responses_total", p.name[..], tid[..], "5xx", ts.status_5xx_total,
            );
        }
    }
}

fn append_prom_target_health_and_drain(st: const state::CoordinatorState&, out: u8[>..]&) {
    append_prom_header(
        out, "edge_target_health", "gauge", "Target health state (1 = healthy, 0 = unhealthy).",
    );
    for &p in st.pools {
        let cnt = min(p.cluster.targets.len, p.target_ids.len);
        for j in cnt {
            guard j < p.cluster.targets.len && j < p.target_ids.len else { break; }
            let tid .= p.target_ids[j];
            let h_val: i64 = if p.cluster.targets[j].is_healthy { 1 } else { 0 };
            append_prom_target_i64(out, "edge_target_health", p.name[..], tid[..], h_val);
        }
    }

    append_prom_header(
        out, "edge_target_draining", "gauge", "Target drain state (1 = draining, 0 = active).",
    );
    for &p in st.pools {
        let cnt = min(p.cluster.targets.len, p.target_ids.len);
        for j in cnt {
            guard j < p.cluster.targets.len && j < p.target_ids.len else { break; }
            let tid .= p.target_ids[j];
            let d_val: i64 = if p.cluster.targets[j].draining { 1 } else { 0 };
            append_prom_target_i64(out, "edge_target_draining", p.name[..], tid[..], d_val);
        }
    }
}

fn append_prom_target_conn_and_rtt(st: const state::CoordinatorState&, out: u8[>..]&) {
    append_prom_header(
        out, "edge_target_active_conns", "gauge", "Current active connections to each upstream target.",
    );
    for &p in st.pools {
        let cnt = min(p.target_ids.len, p.target_stats.len);
        for j in cnt {
            guard j < p.target_ids.len && j < p.target_stats.len else { break; }
            let tid .= p.target_ids[j];
            append_prom_target_i64(
                out, "edge_target_active_conns", p.name[..], tid[..],
                p.target_stats[j].active_conns,
            );
        }
    }

    append_prom_header(
        out, "edge_target_rtt_us", "gauge", "Latest measured round-trip time in microseconds.",
    );
    for &p in st.pools {
        let cnt = min(p.target_ids.len, p.target_stats.len);
        for j in cnt {
            guard j < p.target_ids.len && j < p.target_stats.len else { break; }
            let tid .= p.target_ids[j];
            append_prom_target_u64(
                out, "edge_target_rtt_us", p.name[..], tid[..],
                p.target_stats[j].last_rtt_us,
            );
        }
    }
}
