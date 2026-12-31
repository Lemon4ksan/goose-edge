// SPDX-License-Identifier: Apache-2.0

// Internal coordinator broadcast, live-drain barrier, rollback, and control/ACME/SIGHUP handlers.
namespace gateway_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import config.config;
import state.state;
import .types_internal;
import .dns;
import .bridges_internal;

namespace core = wing_core;
namespace net = wing_net;
namespace proxy = wing_proxy;

// ---- Coordinator Broadcast, Drain Barrier & Queue Processing ---------------

fn send_framed_with_retry(
    ring:    const core::SpscRing&,
    tag:     u32,
    payload: const u8[:],
) -> bool {
    let data_words = ((payload.len as u64) + 7) >> 3;
    let total_words = goose_core::add_sat_u64(1, data_words);
    guard total_words <= ring.capacity else { return false; }

    for _ in SNAPSHOT_SEND_RETRIES {
        if state::spsc_send_framed_msg(ring, tag, payload) {
            return true;
        }
        sleep_ms(1);
    }
    return false;
}

abortfree fn all_workers_have_space(gw: const GatewayHandles&, total_words: u64) -> bool {
    for wi in (config::MAX_WORKERS as i64) {
        if wi >= gw.num_workers { break; }
        let ring .= gw.coord_rings[wi];
        guard ring.is_open && ring.handle != 0 else { return false; }
        guard total_words <= ring.capacity else { return false; }
        if core::spsc_available(ring) < total_words {
            return false;
        }
    }
    return true;
}

fn wait_for_all_workers_space(gw: const GatewayHandles&, total_words: u64) -> bool {
    guard total_words <= COORD_TO_WORKER_RING_CAP else { return false; }
    for _ in SNAPSHOT_SEND_RETRIES {
        if all_workers_have_space(gw, total_words) {
            return true;
        }
        sleep_ms(1);
    }
    return false;
}

fn broadcast_snapshot_to_workers(
    st:   const state::CoordinatorState&,
    snap: state::RuntimeSnapshot&,
    gw:   const GatewayHandles&,
) -> bool {
    defer state::zeroize_runtime_snapshot(snap);
    guard state::build_runtime_snapshot(st, snap) else { return false; }

    var wire: u8[>..] = [];
    defer {
        core::secure_zeroize_slice(wire[..]);
        wire.clear();
    };
    guard state::encode_runtime_snapshot(snap, wire) else { return false; }

    let data_words = ((wire.len as u64) + 7) >> 3;
    let total_words = goose_core::add_sat_u64(1, data_words);
    guard wait_for_all_workers_space(gw, total_words) else { return false; }

    for wi in (config::MAX_WORKERS as i64) {
        if wi >= gw.num_workers { break; }
        guard state::spsc_send_framed_msg(
            gw.coord_rings[wi], state::SPSC_MSG_SNAPSHOT, wire[..],
        ) else {
            return false;
        }
    }
    return true;
}

fn drain_coordinator_telemetry(st: state::CoordinatorState&, now_sec: i64) -> bool {
    var version_bumped = false;
    for _ in 256 {
        let tb, has_tb = qpoll<state::TelemetryBatch>();
        if !has_tb { break; }
        let prev_ver = st.config_version;
        state::apply_telemetry_batch(st, tb, now_sec);
        if st.config_version != prev_ver {
            version_bumped = true;
        }
    }
    return version_bumped;
}

abortfree fn sync_coordinator_log_path(log_path: const u8[:], sink: CoordinatorLogSink&) {
    if log_path != sink.last_path[..] {
        sink.err_reported = false;
        let _ = sink.last_path.try_set(log_path);
    }
}

abortfree fn emit_coordinator_log_buffer(
    log_path: const u8[:],
    sink:     CoordinatorLogSink&,
) {
    sync_coordinator_log_path(log_path, sink);
    guard sink.buf.len > 0 else { return; }
    if log_path.len > 0 {
        if append_file(log_path, sink.buf[..]) {
            sink.err_reported = false;
        } else if !sink.err_reported {
            sink.err_reported = true;
            write_stderr("error: failed to append access log\n");
        }
    } else {
        write_stdout(sink.buf[..]);
    }
    sink.buf.clear();
}

checkfree fn drain_coordinator_access_logs(
    st:   const state::CoordinatorState&,
    sink: CoordinatorLogSink&,
) -> bool {
    sync_coordinator_log_path(st.runtime.log_path[..], sink);
    sink.buf.clear();
    var count: i64 = 0;
    for _ in ACCESS_LOG_POLL_BATCH {
        let entry, ok = qpoll<state::AccessLogEntry>();
        if !ok { break; }
        state::format_access_log_json_line(entry, sink.buf);
        count += 1;
    }
    guard count > 0 else { return false; }
    emit_coordinator_log_buffer(st.runtime.log_path[..], sink);
    return true;
}

fn drain_all_coordinator_access_logs(
    st:   const state::CoordinatorState&,
    sink: CoordinatorLogSink&,
) {
    for _ in 1024 {
        if !drain_coordinator_access_logs(st, sink) { break; }
    }
}

checkfree fn query_workers_live_conns(
    st:         state::CoordinatorState&,
    gw:         const GatewayHandles&,
    drain_seq:  u64&,
    pool_idx:   i32,
    target_idx: i32,
) -> i32, bool {
    drain_seq = goose_core::add_sat_u64(drain_seq, 1);
    let req_id = DRAIN_SEQ_TAG_BIT | (drain_seq & 0x0FFFFFFFFFFFFFFF);
    let payload = pack_drain_check_req(state::DrainCheckReq {
        req_id:     req_id,
        pool_idx:   pool_idx,
        target_idx: target_idx,
    });
    for wi in (config::MAX_WORKERS as i64) {
        if wi >= gw.num_workers { break; }
        guard send_framed_with_retry(
            gw.coord_rings[wi], state::SPSC_MSG_DRAIN_CHECK_REQ, payload[..],
        ) else {
            return 1, false;
        }
    }

    var acked:     bool[32] = [false; 32];
    var ack_count: i32      = 0;
    var live_sum:  i64      = 0;
    let dl = core::deadline_after(core::millis(DRAIN_CHECK_TIMEOUT_MS));
    while ack_count < gw.num_workers && dl.remaining().nanos > 0 {
        let _ = drain_coordinator_telemetry(st, core::now().unix());
        let ack, has_ack = qpoll<state::DrainCheckAck>();
        if !has_ack {
            sleep_ms(1);
            continue;
        }
        let wid = ack.worker_id;
        if ack.req_id == req_id &&
           wid >= 0 &&
           wid < gw.num_workers &&
           wid < (config::MAX_WORKERS as i64) &&
           !acked[wid] {
            acked[wid] = true;
            ack_count += 1;
            live_sum += max(ack.active_conns, 0);
        }
    }
    let clamped = min(live_sum, 0x7FFFFFFF) as! i32;
    if ack_count < gw.num_workers {
        return max(clamped, 1), false;
    }
    return clamped, true;
}

checkfree fn resolve_delete_live_conns(
    st:        state::CoordinatorState&,
    cmd:       const state::ControlCmd&,
    gw:        const GatewayHandles&,
    drain_seq: u64&,
) -> i32 {
    guard cmd.op == state::ControlOp.DeleteTarget && !cmd.force else { return 0; }
    let p_idx = state::find_pool_index(st, cmd.pool_name[..]);
    guard p_idx >= 0 && p_idx < st.pools.len else { return 0; }
    let t_idx = state::find_target_index(st.pools[p_idx], cmd.target_id[..]);
    guard t_idx >= 0 else { return 0; }
    let live, _ = query_workers_live_conns(st, gw, drain_seq, p_idx, t_idx);
    return live;
}

fn set_gateway_error_reply(
    reply:  state::ControlReply&,
    req_id: u64,
    status: i32,
    msg:    const u8[:],
) {
    reply.req_id = req_id;
    reply.status_code = status;
    let _ = reply.content_type.try_set("application/json");
    reply.body.clear();
    reply.body.push('{');
    goose_core::format_json_key(reply.body, "error");
    goose_core::format_json_string(reply.body, msg);
    reply.body.push('}');
}

fn preflight_reload_snapshot_fits(
    st:   const state::CoordinatorState&,
    cmd:  const state::ControlCmd&,
    gw:   const GatewayHandles&,
    snap: state::RuntimeSnapshot&,
) -> bool {
    guard cmd.op == state::ControlOp.ReloadConfig else { return true; }
    var cfg = config::EdgeConfig { .. };
    defer config::reset_edge_config(cfg);
    guard state::load_reload_target_config(st, cmd, cfg) &&
        config::validate_config(cfg) &&
        state::is_reload_topology_compatible(st, cfg) else {
        return true;
    }

    var staged = state::CoordinatorState { .. };
    defer state::zeroize_coordinator_state(staged);
    guard state::init_coordinator_state(cfg, st.started_at_sec, staged) &&
        state::preserve_acme_state_on_reload(st, staged) else {
        return true;
    }

    defer state::zeroize_runtime_snapshot(snap);
    guard state::build_runtime_snapshot(staged, snap) else { return false; }

    var wire: u8[>..] = [];
    defer {
        core::secure_zeroize_slice(wire[..]);
        wire.clear();
    };
    guard state::encode_runtime_snapshot(snap, wire) else { return false; }

    let data_words = ((wire.len as u64) + 7) >> 3;
    let total_words = goose_core::add_sat_u64(1, data_words);
    return wait_for_all_workers_space(gw, total_words);
}

abortfree fn capture_cmd_rollback(
    st:  const state::CoordinatorState&,
    cmd: const state::ControlCmd&,
) -> CmdRollbackMark {
    var mark = CmdRollbackMark {
        prev_draining: st.is_draining,
        prev_cfg_ver:  st.config_version,
        ..
    };
    let is_tgt_op = cmd.op == state::ControlOp.SetDrain || cmd.op == state::ControlOp.SetWeight;
    guard is_tgt_op && cmd.pool_name.len > 0 && cmd.target_id.len > 0 else { return mark; }

    let p_idx: i64 = state::find_pool_index(st, cmd.pool_name[..]);
    guard p_idx >= 0 && p_idx < st.pools.len else { return mark; }
    let pool .= st.pools[p_idx];
    let t_idx: i64 = state::find_target_index(pool, cmd.target_id[..]);
    guard t_idx >= 0 && t_idx < pool.cluster.targets.len else { return mark; }
    let tgt .= pool.cluster.targets[t_idx];

    mark.pool_idx = p_idx;
    mark.target_idx = t_idx;
    mark.prev_tgt_draining = tgt.draining;
    mark.prev_tgt_weight = tgt.weight;
    return mark;
}

checkfree fn revert_scalar_cmd_mutation(
    st:   state::CoordinatorState&,
    cmd:  const state::ControlCmd&,
    mark: const CmdRollbackMark&,
) -> bool {
    if cmd.op == state::ControlOp.SetDrain && cmd.pool_name.len == 0 && cmd.target_id.len == 0 {
        st.is_draining = mark.prev_draining;
        st.config_version = mark.prev_cfg_ver;
        return true;
    }
    guard cmd.op == state::ControlOp.SetDrain || cmd.op == state::ControlOp.SetWeight else {
        return false;
    }
    let pi = mark.pool_idx;
    let ti = mark.target_idx;
    guard pi >= 0 && pi < st.pools.len else { return false; }
    let pool .= st.pools[pi];
    guard ti >= 0 && ti < pool.cluster.targets.len else { return false; }
    if cmd.op == state::ControlOp.SetDrain {
        guard proxy::set_target_draining(pool.cluster, ti as! i32, mark.prev_tgt_draining) else {
            return false;
        }
        st.config_version = mark.prev_cfg_ver;
        return true;
    }
    guard proxy::set_target_weight(pool.cluster, ti as! i32, mark.prev_tgt_weight) else {
        return false;
    }
    st.config_version = mark.prev_cfg_ver;
    return true;
}

fn process_single_control_cmd(
    st:              state::CoordinatorState&,
    snap:            state::RuntimeSnapshot&,
    gw:              const GatewayHandles&,
    drain_seq:       u64&,
    need_snap_retry: bool&,
    cmd:             state::ControlCmd&,
    now_sec:         i64,
) -> bool {
    defer state::zeroize_control_cmd(cmd);
    var reply = state::ControlReply { .. };
    defer zeroize_control_reply(reply);

    guard preflight_reload_snapshot_fits(st, cmd, gw, snap) else {
        set_gateway_error_reply(reply, cmd.req_id, 500, "reloaded snapshot cannot fit worker ring");
        let _ = qput(reply);
        return true;
    }

    let live_conns = resolve_delete_live_conns(st, cmd, gw, drain_seq);
    let mark = capture_cmd_rollback(st, cmd);
    let snap_dirty = state::apply_control_cmd(st, cmd, live_conns, now_sec, reply);
    if snap_dirty {
        if cmd.op == state::ControlOp.ReloadConfig {
            gateway::drain_stale_dns_updates();
            let _ = qput(build_dns_discovery_sync(st));
        }
        if !broadcast_snapshot_to_workers(st, snap, gw) {
            write_stderr("error: failed to broadcast runtime snapshot to workers\n");
            if !revert_scalar_cmd_mutation(st, cmd, mark) {
                need_snap_retry = true;
            }
            set_gateway_error_reply(reply, cmd.req_id, 500, "failed to broadcast runtime snapshot");
        } else {
            need_snap_retry = false;
            let _, _ = query_workers_live_conns(st, gw, drain_seq, -1, -1);
        }
    }
    let _ = qput(reply);
    return true;
}

fn process_coordinator_control_cmds(
    st:              state::CoordinatorState&,
    snap:            state::RuntimeSnapshot&,
    gw:              const GatewayHandles&,
    drain_seq:       u64&,
    need_snap_retry: bool&,
    now_sec:         i64,
) -> bool {
    var processed = false;
    for _ in 16 {
        var cmd, has_cmd = qpoll<state::ControlCmd>();
        if !has_cmd { break; }
        processed = true;
        let _ = process_single_control_cmd(
            st, snap, gw, drain_seq, need_snap_retry, cmd, now_sec,
        );
    }
    return processed;
}

fn process_coordinator_acme_events(
    st:              state::CoordinatorState&,
    snap:            state::RuntimeSnapshot&,
    gw:              const GatewayHandles&,
    need_snap_retry: bool&,
) -> bool {
    var processed = false;
    for _ in 16 {
        var ev, has_ev = qpoll<state::AcmeCoordinatorEvent>();
        if !has_ev { break; }
        processed = true;
        let ev_req_id = ev.req_id;
        let changed = state::apply_acme_event(st, ev);
        state::zeroize_acme_event(ev);
        var ack_ok = changed;
        if changed {
            if broadcast_snapshot_to_workers(st, snap, gw) {
                need_snap_retry = false;
                ack_ok = true;
            } else {
                write_stderr("error: failed to broadcast ACME runtime snapshot to workers\n");
                need_snap_retry = true;
                ack_ok = false;
            }
        }
        let _ = core::spsc_push(gw.acme_ack_ring, pack_acme_coord_ack(ev_req_id, ack_ok));
    }
    return processed;
}

fn process_sighup_reload(
    st:              state::CoordinatorState&,
    snap:            state::RuntimeSnapshot&,
    gw:              const GatewayHandles&,
    drain_seq:       u64&,
    need_snap_retry: bool&,
    now_sec:         i64,
) -> bool {
    guard net::consume_reload_signal() else { return false; }
    var reload_cmd = state::ControlCmd { op: state::ControlOp.ReloadConfig, .. };
    var reply = state::ControlReply { .. };
    defer zeroize_control_reply(reply);

    guard preflight_reload_snapshot_fits(st, reload_cmd, gw, snap) else {
        write_stderr("error: SIGHUP reload snapshot cannot fit worker ring\n");
        return true;
    }
    guard state::apply_control_cmd(st, reload_cmd, 0, now_sec, reply) else {
        write_stderr("error: failed to reload configuration on SIGHUP\n");
        return true;
    }
    gateway::drain_stale_dns_updates();
    let _ = qput(build_dns_discovery_sync(st));
    if !broadcast_snapshot_to_workers(st, snap, gw) {
        write_stderr("error: failed to broadcast runtime snapshot after SIGHUP reload\n");
        need_snap_retry = true;
        return true;
    }
    need_snap_retry = false;
    let _, _ = query_workers_live_conns(st, gw, drain_seq, -1, -1);
    return true;
}
