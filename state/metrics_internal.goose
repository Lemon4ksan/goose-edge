// SPDX-License-Identifier: Apache-2.0

// Internal JSON status and Prometheus exposition formatters for CoordinatorState.
namespace state_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import .types;

namespace core = wing_core;
namespace proxy = wing_proxy;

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

abortfree inline fn cert_display_domain(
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

inline fn append_json_kv_str(out: u8[>..]&, pre_key: const u8[:], val: const u8[:]) {
    out.append(pre_key);
    goose_core::format_json_string(out, val);
}

inline fn append_json_kv_u64(out: u8[>..]&, pre_key: const u8[:], val: u64) {
    out.append(pre_key);
    val.format_u64_dec(out);
}

inline fn append_json_kv_i64(out: u8[>..]&, pre_key: const u8[:], val: i64) {
    out.append(pre_key);
    val.format_i64_dec(out);
}

inline fn append_json_kv_bool(out: u8[>..]&, pre_key: const u8[:], val: bool) {
    out.append(pre_key);
    out.append(if val { "true" } else { "false" });
}

checkfree fn append_status_listeners_json(st: const state::CoordinatorState&, out: u8[>..]&) {
    out.append(",\"listeners\":[");
    for &l, i in st.listeners {
        if i > 0 { out.push(','); }
        let proto: const u8[:] = match l.protocol {
            Http => ",\"protocol\":\"http\"}",
            Https => ",\"protocol\":\"https\"}",
            Tcp => ",\"protocol\":\"tcp\"}",
        };
        append_json_kv_str(out, "{\"name\":", l.name[..]);
        append_json_kv_str(out, ",\"bind_host\":", l.bind_host[..]);
        append_json_kv_u64(out, ",\"bind_port\":", l.bind_port);
        out.append(proto);
    }
    out.push(']');
}

fn append_status_certs_json(st: const state::CoordinatorState&, out: u8[>..]&) {
    out.append(",\"certificates\":[");
    for &meta, i in st.sni_certs {
        if i > 0 { out.push(','); }
        append_json_kv_str(out, "{\"domain\":", cert_display_domain(st, meta));
        append_json_kv_i64(out, ",\"not_after_unix\":", meta.not_after_unix);
        append_json_kv_bool(out, ",\"is_default\":", meta.is_default);
        append_json_kv_bool(out, ",\"from_acme\":", meta.from_acme);
        out.push('}');
    }
    out.push(']');
}

checkfree fn append_status_target_json(
    tid:   const u8[:],
    tgt:   const proxy::UpstreamTarget&,
    stats: const state::TargetStats&,
    out:   u8[>..]&,
) {
    append_json_kv_str(out, "{\"id\":", tid);
    append_json_kv_str(out, ",\"host\":", tgt.host[..]);
    append_json_kv_u64(out, ",\"port\":", tgt.port);
    append_json_kv_u64(out, ",\"weight\":", tgt.weight);
    append_json_kv_bool(out, ",\"use_tls\":", tgt.use_tls);
    out.append(",\"health\":\"");
    out.append(health_state_to_name(tgt.health_state));
    out.push('"');
    append_json_kv_bool(out, ",\"healthy\":", tgt.is_healthy);
    append_json_kv_bool(out, ",\"draining\":", tgt.draining);
    append_json_kv_i64(out, ",\"active_conns\":", stats.active_conns);
    append_json_kv_u64(out, ",\"last_rtt_us\":", stats.last_rtt_us);
    append_json_kv_u64(out, ",\"requests_total\":", stats.requests_total);
    append_json_kv_u64(out, ",\"status_2xx\":", stats.status_2xx_total);
    append_json_kv_u64(out, ",\"status_4xx\":", stats.status_4xx_total);
    append_json_kv_u64(out, ",\"status_5xx\":", stats.status_5xx_total);
    append_json_kv_u64(out, ",\"rate_limited\":", stats.rate_limited_total);
    out.push('}');
}

checkfree fn append_status_pools_json(st: const state::CoordinatorState&, out: u8[>..]&) {
    out.append(",\"pools\":[");
    for &p, i in st.pools {
        if i > 0 { out.push(','); }
        append_json_kv_str(out, "{\"name\":", p.name[..]);
        out.append(",\"policy\":\"");
        out.append(policy_to_name(p.cluster.policy));
        out.push('"');
        append_json_kv_bool(out, ",\"circuit_open\":", p.cluster.circuit_open);
        append_json_kv_u64(out, ",\"requests_total\":", p.stats.requests_total);
        append_json_kv_u64(out, ",\"status_2xx\":", p.stats.status_2xx_total);
        append_json_kv_u64(out, ",\"status_4xx\":", p.stats.status_4xx_total);
        append_json_kv_u64(out, ",\"status_5xx\":", p.stats.status_5xx_total);
        append_json_kv_u64(out, ",\"rate_limited\":", p.stats.rate_limited_total);
        append_json_kv_i64(out, ",\"active_conns\":", p.stats.active_conns);
        out.append(",\"targets\":[");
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
        out.append("]}");
    }
    out.push(']');
}

fn append_prom_label_val_escaped(val: const u8[:], out: u8[>..]&) {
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

inline fn append_prom_label_val(val: const u8[:], out: u8[>..]&) {
    for b in val {
        if b == '\\' || b == '"' || b == '\n' {
            append_prom_label_val_escaped(val, out);
            return;
        }
    }
    out.append(val);
}

inline fn append_prom_pool_u64(
    out:           u8[>..]&,
    metric_prefix: const u8[:],
    pool_name:     const u8[:],
    val:           u64,
) {
    out.append(metric_prefix);
    append_prom_label_val(pool_name, out);
    out.append("\"} ");
    val.format_u64_dec(out);
    out.push('\n');
}

inline fn append_prom_pool_class_u64(
    out:           u8[>..]&,
    metric_prefix: const u8[:],
    pool_name:     const u8[:],
    class_suffix:  const u8[:],
    val:           u64,
) {
    out.append(metric_prefix);
    append_prom_label_val(pool_name, out);
    out.append(class_suffix);
    val.format_u64_dec(out);
    out.push('\n');
}

inline fn append_prom_target_prefix(
    out:           u8[>..]&,
    metric_prefix: const u8[:],
    pool_name:     const u8[:],
    target_id:     const u8[:],
) {
    out.append(metric_prefix);
    append_prom_label_val(pool_name, out);
    out.append("\",target=\"");
    append_prom_label_val(target_id, out);
}

inline fn append_prom_target_bool(
    out:           u8[>..]&,
    metric_prefix: const u8[:],
    pool_name:     const u8[:],
    target_id:     const u8[:],
    val:           bool,
) {
    append_prom_target_prefix(out, metric_prefix, pool_name, target_id);
    out.append(if val { "\"} 1\n" } else { "\"} 0\n" });
}

inline fn append_prom_target_i64(
    out:           u8[>..]&,
    metric_prefix: const u8[:],
    pool_name:     const u8[:],
    target_id:     const u8[:],
    val:           i64,
) {
    append_prom_target_prefix(out, metric_prefix, pool_name, target_id);
    out.append("\"} ");
    val.format_i64_dec(out);
    out.push('\n');
}

inline fn append_prom_target_u64(
    out:           u8[>..]&,
    metric_prefix: const u8[:],
    pool_name:     const u8[:],
    target_id:     const u8[:],
    val:           u64,
) {
    append_prom_target_prefix(out, metric_prefix, pool_name, target_id);
    out.append("\"} ");
    val.format_u64_dec(out);
    out.push('\n');
}

inline fn append_prom_target_class_u64(
    out:           u8[>..]&,
    metric_prefix: const u8[:],
    pool_name:     const u8[:],
    target_id:     const u8[:],
    class_suffix:  const u8[:],
    val:           u64,
) {
    append_prom_target_prefix(out, metric_prefix, pool_name, target_id);
    out.append(class_suffix);
    val.format_u64_dec(out);
    out.push('\n');
}

checkfree inline fn each_pool_target_stat<F>(st: const state::CoordinatorState&) {
    for &p in st.pools {
        let cnt = min(p.target_ids.len, p.target_stats.len);
        for j in cnt {
            guard j < p.target_ids.len && j < p.target_stats.len else { break; }
            let tid .= p.target_ids[j];
            F(p.name[..], tid[..], &p.target_stats[j]);
        }
    }
}

abortfree inline fn each_pool_cluster_target<F>(st: const state::CoordinatorState&) {
    for &p in st.pools {
        let cnt = min(p.cluster.targets.len, p.target_ids.len);
        for j in cnt {
            guard j < p.cluster.targets.len && j < p.target_ids.len else { break; }
            let tid .= p.target_ids[j];
            F(p.name[..], tid[..], &p.cluster.targets[j]);
        }
    }
}

checkfree fn append_prom_pool_metrics(st: const state::CoordinatorState&, out: u8[>..]&) {
    out.append(
        "# HELP edge_pool_requests_total Total requests routed to each upstream pool.\n# TYPE edge_pool_requests_total counter\n",
    );
    for &p in st.pools {
        append_prom_pool_u64(
            out, "edge_pool_requests_total{pool=\"", p.name[..], p.stats.requests_total,
        );
    }

    out.append(
        "# HELP edge_pool_responses_total Total responses per upstream pool by status class.\n# TYPE edge_pool_responses_total counter\n",
    );
    for &p in st.pools {
        let pfx = "edge_pool_responses_total{pool=\"";
        append_prom_pool_class_u64(out, pfx, p.name[..], "\",status_class=\"2xx\"} ", p.stats.status_2xx_total);
        append_prom_pool_class_u64(out, pfx, p.name[..], "\",status_class=\"4xx\"} ", p.stats.status_4xx_total);
        append_prom_pool_class_u64(out, pfx, p.name[..], "\",status_class=\"5xx\"} ", p.stats.status_5xx_total);
    }

    out.append(
        "# HELP edge_pool_rate_limited_total Total rate-limited requests per upstream pool.\n# TYPE edge_pool_rate_limited_total counter\n",
    );
    for &p in st.pools {
        append_prom_pool_u64(
            out, "edge_pool_rate_limited_total{pool=\"", p.name[..], p.stats.rate_limited_total,
        );
    }
}

fn append_prom_target_counter_metrics(st: const state::CoordinatorState&, out: u8[>..]&) {
    out.append(
        "# HELP edge_target_requests_total Total requests dispatched to each target.\n# TYPE edge_target_requests_total counter\n",
    );
    each_pool_target_stat(st) { pname, tid, ts =>
        append_prom_target_u64(
            out, "edge_target_requests_total{pool=\"", pname, tid, ts.requests_total,
        );
    };
    out.append(
        "# HELP edge_target_responses_total Total responses per target by status class.\n# TYPE edge_target_responses_total counter\n",
    );
    each_pool_target_stat(st) { pname, tid, ts =>
        let pfx = "edge_target_responses_total{pool=\"";
        append_prom_target_class_u64(out, pfx, pname, tid, "\",status_class=\"2xx\"} ", ts.status_2xx_total);
        append_prom_target_class_u64(out, pfx, pname, tid, "\",status_class=\"4xx\"} ", ts.status_4xx_total);
        append_prom_target_class_u64(out, pfx, pname, tid, "\",status_class=\"5xx\"} ", ts.status_5xx_total);
    };
}

fn append_prom_target_health_and_drain(st: const state::CoordinatorState&, out: u8[>..]&) {
    out.append(
        "# HELP edge_target_health Target health state (1 = healthy, 0 = unhealthy).\n# TYPE edge_target_health gauge\n",
    );
    each_pool_cluster_target(st) { pname, tid, tgt =>
        append_prom_target_bool(out, "edge_target_health{pool=\"", pname, tid, tgt.is_healthy);
    };
    out.append(
        "# HELP edge_target_draining Target drain state (1 = draining, 0 = active).\n# TYPE edge_target_draining gauge\n",
    );
    each_pool_cluster_target(st) { pname, tid, tgt =>
        append_prom_target_bool(out, "edge_target_draining{pool=\"", pname, tid, tgt.draining);
    };
}

fn append_prom_target_conn_and_rtt(st: const state::CoordinatorState&, out: u8[>..]&) {
    out.append(
        "# HELP edge_target_active_conns Current active connections to each upstream target.\n# TYPE edge_target_active_conns gauge\n",
    );
    each_pool_target_stat(st) { pname, tid, ts =>
        append_prom_target_i64(
            out, "edge_target_active_conns{pool=\"", pname, tid, ts.active_conns,
        );
    };
    out.append(
        "# HELP edge_target_rtt_us Latest measured round-trip time in microseconds.\n# TYPE edge_target_rtt_us gauge\n",
    );
    each_pool_target_stat(st) { pname, tid, ts =>
        append_prom_target_u64(
            out, "edge_target_rtt_us{pool=\"", pname, tid, ts.last_rtt_us,
        );
    };
}
