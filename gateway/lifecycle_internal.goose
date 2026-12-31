// SPDX-License-Identifier: Apache-2.0

// Internal gateway socket binding, ring/thread lifecycle, tick loop, drain, and CLI args collection.
namespace gateway_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import config.config;
import state.state;
import control.control;
import .types;
import .types_internal;
import .cli;
import .dns;
import .bridges_internal;
import .workers_internal;
import .coordinator_internal;

namespace core = wing_core;
namespace net = wing_net;

// ---- Gateway Boot, Coordinator Run Loop & Graceful Drain -------------------

checkfree fn stop_and_close_acceptors(gw: GatewayHandles&) {
    for li in (config::MAX_LISTENERS as i64) {
        if li >= gw.num_listeners { break; }
        if gw.acceptor_stop_rings[li].is_open {
            let _ = core::spsc_push(gw.acceptor_stop_rings[li], 1);
        }
    }
    for li in (config::MAX_LISTENERS as i64) {
        if li >= gw.num_listeners { break; }
        if gw.acceptor_spawned[li] {
            let _ = thread_wait(gw.acceptor_tids[li]);
            gw.acceptor_spawned[li] = false;
        }
        if gw.listener_fds[li] > 0 {
            net::tcp_close(gw.listener_fds[li]);
            gw.listener_fds[li] = -1;
        }
    }
}

abortfree fn signal_workers_and_services_stop(gw: GatewayHandles&) {
    for wi in (config::MAX_WORKERS as i64) {
        if wi >= gw.num_workers { break; }
        if gw.worker_spawned[wi] && gw.worker_stop_rings[wi].is_open {
            let _ = core::spsc_push(gw.worker_stop_rings[wi], 1);
        }
    }
    if gw.ctrl_spawned && gw.ctrl_exit_ring.is_open {
        let _ = core::spsc_push(gw.ctrl_exit_ring, 1);
    }
    if gw.acme_spawned && gw.acme_stop_ring.is_open {
        let _ = core::spsc_push(gw.acme_stop_ring, 1);
    }
    if gw.dns_spawned && gw.dns_stop_ring.is_open {
        let _ = core::spsc_push(gw.dns_stop_ring, 1);
    }
}

checkfree fn join_workers_and_services(gw: GatewayHandles&) {
    for wi in (config::MAX_WORKERS as i64) {
        if wi >= gw.num_workers { break; }
        if gw.worker_spawned[wi] {
            let _ = thread_wait(gw.worker_tids[wi]);
            gw.worker_spawned[wi] = false;
        }
    }
    if gw.ctrl_spawned {
        let _ = thread_wait(gw.ctrl_tid);
        gw.ctrl_spawned = false;
    }
    if gw.acme_spawned {
        let _ = thread_wait(gw.acme_tid);
        gw.acme_spawned = false;
    }
    if gw.dns_spawned {
        let _ = thread_wait(gw.dns_tid);
        gw.dns_spawned = false;
    }
}

fn stop_and_join_workers_and_services(gw: GatewayHandles&) {
    signal_workers_and_services_stop(gw);
    join_workers_and_services(gw);
}

fn drain_leftover_telemetry_and_acks() {
    for _ in 4096 {
        let _, ok_t = qpoll<state::TelemetryBatch>();
        if !ok_t { break; }
    }
    for _ in 4096 {
        let _, ok_a = qpoll<state::AccessLogEntry>();
        if !ok_a { break; }
    }
    for _ in 1024 {
        let _, ok_d = qpoll<state::DrainCheckAck>();
        if !ok_d { break; }
    }
}

fn drain_leftover_control_and_acme() {
    for _ in 256 {
        var cmd, ok_c = qpoll<state::ControlCmd>();
        if !ok_c { break; }
        state::zeroize_control_cmd(cmd);
    }
    for _ in 256 {
        var rep, ok_r = qpoll<state::ControlReply>();
        if !ok_r { break; }
        zeroize_control_reply(rep);
    }
    for _ in 256 {
        var ev, ok_a = qpoll<state::AcmeCoordinatorEvent>();
        if !ok_a { break; }
        state::zeroize_acme_event(ev);
    }
}

fn drain_leftover_dns_queues() {
    for _ in 64 {
        let _, ok_s = qpoll<DnsDiscoverySync>();
        if !ok_s { break; }
    }
    for _ in 256 {
        let _, ok_u = qpoll<state::DnsDiscoveryUpdate>();
        if !ok_u { break; }
    }
}

fn drain_leftover_process_queues() {
    drain_leftover_telemetry_and_acks();
    drain_leftover_control_and_acme();
    drain_leftover_dns_queues();
}

abortfree fn close_gateway_rings_and_sockets(gw: GatewayHandles&) {
    if gw.ctrl_fd > 0 {
        net::tcp_close(gw.ctrl_fd);
        gw.ctrl_fd = -1;
    }
    for li in config::MAX_LISTENERS {
        if gw.h3_udp_fds[li] > 0 {
            net::tcp_close(gw.h3_udp_fds[li]);
            gw.h3_udp_fds[li] = -1;
        }
        for wi in config::MAX_WORKERS {
            core::spsc_close(gw.accept_rings[li][wi]);
        }
        core::spsc_close(gw.acceptor_stop_rings[li]);
    }
    for wi in config::MAX_WORKERS {
        core::spsc_close(gw.coord_rings[wi]);
        core::spsc_close(gw.worker_stop_rings[wi]);
    }
    core::spsc_close(gw.ctrl_exit_ring);
    core::spsc_close(gw.acme_stop_ring);
    core::spsc_close(gw.acme_ack_ring);
    core::spsc_close(gw.dns_stop_ring);
}

fn shutdown_gateway_immediate(
    st:   state::CoordinatorState&,
    snap: state::RuntimeSnapshot&,
    gw:   GatewayHandles&,
) {
    stop_and_close_acceptors(gw);
    stop_and_join_workers_and_services(gw);
    close_gateway_rings_and_sockets(gw);
    drain_leftover_process_queues();
    state::zeroize_runtime_snapshot(snap);
    state::zeroize_coordinator_state(st);
}

abortfree fn init_accept_rings(gw: GatewayHandles&) -> bool {
    for li in (config::MAX_LISTENERS as i64) {
        if li >= gw.num_listeners { break; }
        var s_ring, ok_s = core::spsc_init(STOP_RING_CAP);
        guard ok_s else { return false; }
        gw.acceptor_stop_rings[li] = s_ring;
        for wi in (config::MAX_WORKERS as i64) {
            if wi >= gw.num_workers { break; }
            var a_ring, ok_a = core::spsc_init(ACCEPTOR_RING_CAP);
            guard ok_a else { return false; }
            gw.accept_rings[li][wi] = a_ring;
        }
    }
    return true;
}

abortfree fn init_worker_and_service_rings(gw: GatewayHandles&) -> bool {
    for wi in (config::MAX_WORKERS as i64) {
        if wi >= gw.num_workers { break; }
        var c_ring, ok_c = core::spsc_init(COORD_TO_WORKER_RING_CAP);
        var w_stop, ok_ws = core::spsc_init(STOP_RING_CAP);
        guard ok_c && ok_ws else { return false; }
        gw.coord_rings[wi] = c_ring;
        gw.worker_stop_rings[wi] = w_stop;
    }
    var ctrl_ex, ok_ce = core::spsc_init(STOP_RING_CAP);
    var ac_stop, ok_as = core::spsc_init(STOP_RING_CAP);
    var ac_ack, ok_aa = core::spsc_init(16);
    var dns_stop, ok_ds = core::spsc_init(STOP_RING_CAP);
    guard ok_ce && ok_as && ok_aa && ok_ds else { return false; }
    gw.ctrl_exit_ring = ctrl_ex;
    gw.acme_stop_ring = ac_stop;
    gw.acme_ack_ring = ac_ack;
    gw.dns_stop_ring = dns_stop;
    return true;
}

fn init_gateway_rings(gw: GatewayHandles&) -> bool {
    guard init_accept_rings(gw) else { return false; }
    return init_worker_and_service_rings(gw);
}

fn bind_gateway_sockets(cfg: const config::EdgeConfig&, gw: GatewayHandles&) -> bool {
    for &l, li in cfg.listeners {
        guard li >= 0 && li < config::MAX_LISTENERS else { return false; }
        let fd = net::tcp_listen(l.bind_host[..], l.bind_port, 4096);
        guard fd > 0 else {
            write_stderr("error: failed to bind dataplane listener socket\n");
            return false;
        }
        gw.listener_fds[li] = fd;
        if config::listener_allows_h3(l) {
            let ufd = net::udp_open_dual(l.bind_host[..], l.bind_port, 0);
            guard ufd > 0 else {
                write_stderr("error: failed to bind dataplane HTTP/3 UDP listener socket\n");
                return false;
            }
            let _ = net::tcp_set_nonblocking(ufd, true);
            gw.h3_udp_fds[li] = ufd;
        }
    }
    gw.ctrl_fd = control::listen_control_socket(cfg.control);
    guard gw.ctrl_fd > 0 else {
        write_stderr("error: failed to bind control plane listener socket\n");
        return false;
    }
    return true;
}

abortfree fn spawn_dataplane_workers(gw: GatewayHandles&) {
    for wi in (config::MAX_WORKERS as i64) {
        if wi >= gw.num_workers { break; }
        var w_args = WorkerArgs {
            worker_id:     wi as! i32,
            num_listeners: gw.num_listeners,
            coord_ring:    gw.coord_rings[wi],
            stop_ring:     gw.worker_stop_rings[wi],
            ..
        };
        for li in (config::MAX_LISTENERS as i64) {
            if li >= gw.num_listeners { break; }
            w_args.accept_rings[li] = gw.accept_rings[li][wi];
            if wi == 0 && gw.h3_udp_fds[li] > 0 {
                w_args.h3_udp_fds[li] = gw.h3_udp_fds[li];
                gw.h3_udp_fds[li] = -1;
            }
        }
        gw.worker_tids[wi] = thread_spawn(dataplane_worker_thread, w_args);
        gw.worker_spawned[wi] = true;
    }
}

abortfree fn spawn_acceptor_threads(gw: GatewayHandles&) {
    for li in (config::MAX_LISTENERS as i64) {
        if li >= gw.num_listeners { break; }
        var a_args = AcceptorArgs {
            listener_idx: li as! i32,
            listener_fd:  gw.listener_fds[li],
            num_workers:  gw.num_workers,
            stop_ring:    gw.acceptor_stop_rings[li],
            ..
        };
        for wi in (config::MAX_WORKERS as i64) {
            if wi >= gw.num_workers { break; }
            a_args.worker_rings[wi] = gw.accept_rings[li][wi];
        }
        gw.acceptor_tids[li] = thread_spawn(acceptor_thread, a_args);
        gw.acceptor_spawned[li] = true;
    }
}

fn spawn_gateway_workers_and_acceptors(
    cfg:     const config::EdgeConfig&,
    node_id: u8[..64],
    gw:      GatewayHandles&,
) {
    spawn_dataplane_workers(gw);
    spawn_acceptor_threads(gw);

    gw.ctrl_tid = thread_spawn(control_plane_thread, ControlThreadArgs {
        listener_fd: gw.ctrl_fd,
        control_cfg: cfg.control,
        exit_ring:   gw.ctrl_exit_ring,
    });
    gw.ctrl_spawned = true;

    if cfg.acme.enabled {
        var extra_sent: i32 = 0;
        for &ed in cfg.extra_acme_domains {
            if qput(AcmeExtraDomainMsg { domain: ed }) {
                extra_sent += 1;
            }
        }
        gw.acme_tid = thread_spawn(acme_manager_thread, AcmeThreadArgs {
            acme_cfg:           cfg.acme,
            extra_domain_count: extra_sent,
            node_id:            node_id,
            stop_ring:          gw.acme_stop_ring,
            ack_ring:           gw.acme_ack_ring,
        });
        gw.acme_spawned = true;
    }

    gw.dns_tid = thread_spawn(dns_discovery_thread, DnsThreadArgs {
        stop_ring: gw.dns_stop_ring,
    });
    gw.dns_spawned = true;
}

fn boot_gateway(
    cfg:         const config::EdgeConfig&,
    config_path: const u8[:],
    st:          state::CoordinatorState&,
    snap:        state::RuntimeSnapshot&,
    gw:          GatewayHandles&,
) -> bool {
    let _ = net::install_shutdown_signals();
    guard cfg.listeners.len > 0 && cfg.listeners.len <= config::MAX_LISTENERS else { return false; }
    guard cfg.runtime.workers >= config::MIN_WORKERS &&
        cfg.runtime.workers <= config::MAX_WORKERS else {
        return false;
    }

    let now_sec = core::now().unix();
    guard state::init_coordinator_state(cfg, now_sec, st) else {
        write_stderr("error: failed to initialize coordinator state\n");
        return false;
    }
    guard st.config_path.try_set(config_path) else { return false; }

    gw.num_listeners = cfg.listeners.len as i32;
    gw.num_workers = cfg.runtime.workers;

    guard bind_gateway_sockets(cfg, gw) else { return false; }
    guard init_gateway_rings(gw) else { return false; }
    guard broadcast_snapshot_to_workers(st, snap, gw) else { return false; }
    drain_leftover_dns_queues();
    let _ = qput(build_dns_discovery_sync(st));
    spawn_gateway_workers_and_acceptors(cfg, st.node_id, gw);
    return true;
}

fn step_gateway_coordinator_tick(
    st:              state::CoordinatorState&,
    snap:            state::RuntimeSnapshot&,
    gw:              const GatewayHandles&,
    drain_seq:       u64&,
    need_snap_retry: bool&,
    log_sink:        CoordinatorLogSink&,
) -> bool {
    let now_sec = core::now().unix();
    let now_ms = core::as_nanos(core::monotonic_now()) / 1000000;
    var did_work = false;
    var need_snap = drain_coordinator_telemetry(st, now_sec);

    if drain_coordinator_access_logs(st, log_sink) {
        did_work = true;
    }
    if process_coordinator_acme_events(st, snap, gw, need_snap_retry) {
        did_work = true;
    }
    if process_sighup_reload(st, snap, gw, drain_seq, need_snap_retry, now_sec) {
        did_work = true;
    }
    if process_coordinator_control_cmds(st, snap, gw, drain_seq, need_snap_retry, now_sec) {
        did_work = true;
    }
    if gateway::drain_coordinator_dns_updates(st) {
        need_snap = true;
    }
    if state::step_coordinator_health(st, now_ms) {
        need_snap = true;
    }
    if need_snap || need_snap_retry {
        if broadcast_snapshot_to_workers(st, snap, gw) {
            need_snap_retry = false;
            did_work = true;
        } else {
            need_snap_retry = true;
            write_stderr("error: failed to broadcast runtime snapshot to workers\n");
        }
    }
    return did_work;
}

fn graceful_drain_gateway(
    st:              state::CoordinatorState&,
    snap:            state::RuntimeSnapshot&,
    gw:              GatewayHandles&,
    drain_seq:       u64&,
    need_snap_retry: bool&,
    log_sink:        CoordinatorLogSink&,
) {
    stop_and_close_acceptors(gw);
    st.is_draining = true;
    st.config_version = goose_core::add_sat_u64(st.config_version, 1);
    st.health_version = goose_core::add_sat_u64(st.health_version, 1);
    if broadcast_snapshot_to_workers(st, snap, gw) {
        need_snap_retry = false;
    } else {
        need_snap_retry = true;
        write_stderr("error: failed to broadcast drain snapshot to workers\n");
    }

    let timeout_sec = max(st.runtime.drain_timeout_sec, 1) as i64;
    let dl = core::deadline_after(core::secs(timeout_sec));
    while dl.remaining().nanos > 0 {
        let now_sec = core::now().unix();
        let _ = drain_coordinator_telemetry(st, now_sec);
        let _ = drain_coordinator_access_logs(st, log_sink);
        let _ = process_coordinator_control_cmds(
            st, snap, gw, drain_seq, need_snap_retry, now_sec,
        );
        if need_snap_retry && broadcast_snapshot_to_workers(st, snap, gw) {
            need_snap_retry = false;
        }
        let inflight, ok_q = query_workers_live_conns(st, gw, drain_seq, -1, -1);
        if ok_q && inflight == 0 && !need_snap_retry { break; }
        sleep_ms(10);
    }
    stop_and_join_workers_and_services(gw);
    let _ = drain_coordinator_telemetry(st, core::now().unix());
    drain_all_coordinator_access_logs(st, log_sink);
    shutdown_gateway_immediate(st, snap, gw);
}

// Collects process CLI arguments and parses them into `cli` via `parse_cli_flags`.
// Returns `false` if argument count or total byte length exceeds limits or a flag is invalid.
//
// Example:
//   process invoked with `--config /etc/edge.json --check-config`
//   returns: true, cli = { check_config: true, config_path: "/etc/edge.json", .. }
checkfree fn parse_process_cli(cli: gateway::CliArgs&) -> bool {
    let raw_argc = arg_count();
    guard raw_argc >= 0 && raw_argc <= 64 else { return false; }
    var text:   u8[..4096] = [];
    var starts: i64[64]    = [0; 64];
    var ends:   i64[64]    = [0; 64];
    var tmp:    u8[>..]    = [];
    defer tmp.clear();
    for i in 64 {
        if i >= raw_argc { break; }
        tmp.clear();
        arg(i, tmp);
        starts[i] = text.len;
        guard text.try_append(tmp[..]) else { return false; }
        ends[i] = text.len;
    }
    var argv: const u8[:][64] = [""; 64];
    for i in 64 {
        if i >= raw_argc { break; }
        let s_i = starts[i];
        let e_i = ends[i];
        guard s_i >= 0 && e_i >= s_i && e_i <= text.len else { return false; }
        argv[i] = text[s_i..e_i];
    }
    return gateway::parse_cli_flags(argv[..raw_argc], cli);
}
