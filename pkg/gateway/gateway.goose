// SPDX-License-Identifier: Apache-2.0

namespace gateway;

// Multi-threaded gateway runtime, IP-hashed acceptors, coordinator, control, and ACME wiring.
import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import pkg.config.config;
import pkg.state.state;
import pkg.control.control;
import pkg.dataplane.dataplane;
import pkg.acme_mgr.acme_mgr;

const ACCEPTOR_RING_CAP:        u32 = 1024;
const COORD_TO_WORKER_RING_CAP: u32 = 32768;
const STOP_RING_CAP:            u32 = 4;
const WORKER_POLL_TIMEOUT_MS:   u32 = 5;
const ACCEPTOR_POLL_TIMEOUT_MS: u32 = 50;
const COORD_IDLE_SLEEP_MS:      i64 = 5;
const DRAIN_CHECK_TIMEOUT_MS:   i64 = 500;
const CONTROL_EXEC_TIMEOUT_MS:  i64 = 5000;
const ACME_BRIDGE_TIMEOUT_MS:   i64 = 2000;
const DEFAULT_ACME_TIMEOUT_MS:  u32 = 10000;
const FD_PACK_MASK:             u64 = 0x0000FFFFFFFFFFFF;
const DRAIN_SEQ_TAG_BIT:        u64 = 0x1000000000000000;
const SNAPSHOT_SEND_RETRIES:    i32 = 200;
const ACCESS_LOG_POLL_BATCH:    i64 = 64;
const DNS_POLL_CHUNK_MS:        i64 = 25;
const DNS_UPDATE_DRAIN_BATCH:   i64 = 64;
const DNS_QPUT_MAX_RETRIES:     i64 = 20;

struct CliArgs {
    show_help:    bool      = false,
    check_config: bool      = false,
    config_path:  u8[..256] = [],
}

struct CoordinatorLogSink {
    err_reported: bool      = false,
    last_path:    u8[..256] = [],
    buf:          u8[>..]   = [],
}

struct AcceptorArgs {
    listener_idx: i32                = 0,
    listener_fd:  i64                = -1,
    num_workers:  i32                = 1,
    worker_rings: core::SpscRing[32] = [core::SpscRing { .. }; 32],
    stop_ring:    core::SpscRing     = core::SpscRing { .. },
}

struct WorkerArgs {
    worker_id:         i32                = 0,
    num_listeners:     i32                = 1,
    accept_rings:      core::SpscRing[16] = [core::SpscRing { .. }; 16],
    h3_udp_fds:        i64[16]            = [-1; 16],
    coord_ring:        core::SpscRing     = core::SpscRing { .. },
    stop_ring:         core::SpscRing     = core::SpscRing { .. },
    upstream_insecure: bool               = false,
}

struct ControlThreadArgs {
    listener_fd: i64                   = -1,
    control_cfg: config::ControlConfig = config::ControlConfig { .. },
    exit_ring:   core::SpscRing        = core::SpscRing { .. },
}

struct AcmeThreadArgs {
    acme_cfg:  config::AcmeConfig = config::AcmeConfig { .. },
    node_id:   u8[..64]           = [],
    stop_ring: core::SpscRing     = core::SpscRing { .. },
    ack_ring:  core::SpscRing     = core::SpscRing { .. },
}

struct DnsPoolSpec {
    pool_name:   u8[..64]  = [],
    hostname:    u8[..128] = [],
    port:        u16       = 0,
    interval_ms: u64       = 5000,
    weight:      u16       = 1,
    use_tls:     bool      = false,
    sni_host:    u8[..128] = [],
}

struct DnsDiscoverySync {
    specs: DnsPoolSpec[..16] = [],
}

struct DnsThreadArgs {
    stop_ring: core::SpscRing = core::SpscRing { .. },
}

struct GatewayControlExec {
    draining:    bool = false,
    next_req_id: u64  = 1,
}

struct GatewayAcmeBridge {
    ack_ring:         core::SpscRing = core::SpscRing { .. },
    acme_storage_dir: u8[..256]      = [],
}

struct GatewayHandles {
    num_listeners:       i32                    = 0,
    num_workers:         i32                    = 0,
    listener_fds:        i64[16]                = [-1; 16],
    h3_udp_fds:          i64[16]                = [-1; 16],
    ctrl_fd:             i64                    = -1,
    accept_rings:        core::SpscRing[32][16] = [[core::SpscRing { .. }; 32]; 16],
    coord_rings:         core::SpscRing[32]     = [core::SpscRing { .. }; 32],
    acceptor_stop_rings: core::SpscRing[16]     = [core::SpscRing { .. }; 16],
    worker_stop_rings:   core::SpscRing[32]     = [core::SpscRing { .. }; 32],
    ctrl_exit_ring:      core::SpscRing         = core::SpscRing { .. },
    acme_stop_ring:      core::SpscRing         = core::SpscRing { .. },
    acme_ack_ring:       core::SpscRing         = core::SpscRing { .. },
    dns_stop_ring:       core::SpscRing         = core::SpscRing { .. },
    acceptor_tids:       i64[16]                = [0; 16],
    acceptor_spawned:    bool[16]               = [false; 16],
    worker_tids:         i64[32]                = [0; 32],
    worker_spawned:      bool[32]               = [false; 32],
    ctrl_tid:            i64                    = 0,
    ctrl_spawned:        bool                   = false,
    acme_tid:            i64                    = 0,
    acme_spawned:        bool                   = false,
    dns_tid:             i64                    = 0,
    dns_spawned:         bool                   = false,
}

var g_ctrl_exit_ring: core::SpscRing = core::SpscRing { .. };
var g_acme_stop_ring: core::SpscRing = core::SpscRing { .. };

fn gateway_ctrl_should_stop() -> bool {
    return core::spsc_count(g_ctrl_exit_ring) > 0;
}

fn gateway_acme_should_stop() -> bool {
    return core::spsc_count(g_acme_stop_ring) > 0 || net::shutdown_requested();
}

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
    out:       CliArgs&,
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

// Parses CLI flags (`--help`, `--check-config`, `--config <path>`) from `argv`.
// Clears `out` on entry and on parse failure.
//
// Example:
//   argv = ["goose-edge", "--config", "edge.json", "--check-config"]
//   returns: true, out = { check_config: true, config_path: "edge.json", .. }
fn parse_cli_flags(argv: const u8[:][:], out: CliArgs&) -> bool {
    out = CliArgs { .. };
    var skip_next = false;
    for i in argv.len {
        if i == 0 { continue; }
        if skip_next {
            skip_next = false;
            continue;
        }
        guard step_cli_arg(argv, i, skip_next, out) else {
            out = CliArgs { .. };
            return false;
        }
    }
    return true;
}

fn resolve_config_path(cli: const CliArgs&, out_path: u8[..256]&) -> bool {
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
    guard config::validate_config(out_cfg) else {
        write_stderr("error: configuration validation failed\n");
        return false;
    }
    return true;
}

// ---- DrainCheckReq Framing Codec -------------------------------------------

// Encodes `req` into a fixed 16-byte big-endian payload for `SPSC_MSG_DRAIN_CHECK_REQ`.
//
// Example:
//   req = { req_id: 7, pool_idx: 0, target_idx: 1 }
//   returns: 16-byte big-endian frame payload
fn pack_drain_check_req(req: state::DrainCheckReq) -> u8[16] {
    var out: u8[16] = [0; 16];
    core::write_be_u64_at(out[..], 0, req.req_id);
    core::write_be_u32_at(out[..], 8, req.pool_idx as! u32);
    core::write_be_u32_at(out[..], 12, req.target_idx as! u32);
    return out;
}

// Decodes a 16-byte `SPSC_MSG_DRAIN_CHECK_REQ` payload into `state::DrainCheckReq`.
//
// Example:
//   raw = 16-byte big-endian DrainCheckReq payload
//   returns: DrainCheckReq, true
fn decode_drain_check_req(raw: const u8[:]) -> state::DrainCheckReq, bool {
    guard raw.len == 16 else { return state::DrainCheckReq { .. }, false; }
    var c = core::cursor_from(raw);
    let hi, ok_hi = c.read_u32();
    let lo, ok_lo = c.read_u32();
    let pi_u, ok_pi = c.read_u32();
    let ti_u, ok_ti = c.read_u32();
    guard ok_hi && ok_lo && ok_pi && ok_ti else {
        return state::DrainCheckReq { .. }, false;
    }
    return state::DrainCheckReq {
        req_id:     ((hi as u64) << 32) | lo,
        pool_idx:   pi_u as! i32,
        target_idx: ti_u as! i32,
    }, true;
}

// ---- Control Plane & ACME Thread Actors ------------------------------------

inline fn control::is_control_draining(exec: const gateway::GatewayControlExec&) -> bool {
    return exec.draining || net::shutdown_requested();
}

inline fn zeroize_control_reply(rep: state::ControlReply&) {
    core::secure_zeroize_slice(rep.body[..]);
    rep.body.clear();
}

inline fn copy_control_cmd_for_queue(cmd: const state::ControlCmd&, q_req_id: u64) -> state::ControlCmd {
    var out = state::ControlCmd {
        req_id:      q_req_id,
        op:          cmd.op,
        pool_name:   cmd.pool_name,
        target_id:   cmd.target_id,
        host:        cmd.host,
        port:        cmd.port,
        weight:      cmd.weight,
        use_tls:     cmd.use_tls,
        sni_host:    cmd.sni_host,
        draining:    cmd.draining,
        force:       cmd.force,
        config_path: cmd.config_path,
        ..
    };
    if cmd.config_json.len > 0 {
        out.config_json.append(cmd.config_json[..]);
    }
    return out;
}

inline fn apply_matched_control_reply(
    exec:      GatewayControlExec&,
    cmd:       const state::ControlCmd&,
    rep:       const state::ControlReply&,
    out_reply: state::ControlReply&,
) -> bool {
    guard out_reply.content_type.try_set(rep.content_type[..]) else {
        out_reply.req_id = cmd.req_id;
        out_reply.status_code = 0;
        out_reply.body.clear();
        return false;
    }
    out_reply.req_id = cmd.req_id;
    out_reply.status_code = rep.status_code;
    out_reply.body.clear();
    out_reply.body.append(rep.body[..]);
    let is_global_drain = cmd.op == state::ControlOp.SetDrain &&
        cmd.pool_name.len == 0 && cmd.target_id.len == 0;
    if is_global_drain && rep.status_code == 200 {
        exec.draining = cmd.draining;
    }
    return true;
}

fn control::exec_control_cmd(
    exec:      gateway::GatewayControlExec&,
    cmd:       const state::ControlCmd&,
    out_reply: state::ControlReply&,
) -> bool {
    exec.next_req_id = core::add_sat_u64(exec.next_req_id, 1);
    let q_id = exec.next_req_id;
    var qcmd = gateway::copy_control_cmd_for_queue(cmd, q_id);
    defer state::zeroize_control_cmd(qcmd);
    guard qput(qcmd) else { return false; }

    let dl = core::deadline_after(core::millis(gateway::CONTROL_EXEC_TIMEOUT_MS));
    while dl.remaining().nanos > 0 && !gateway::gateway_ctrl_should_stop() {
        var rep, has_rep = qpoll<state::ControlReply>();
        if !has_rep {
            sleep_ms(1);
            continue;
        }
        if rep.req_id == q_id {
            let ok_apply = gateway::apply_matched_control_reply(exec, cmd, rep, out_reply);
            gateway::zeroize_control_reply(rep);
            return ok_apply;
        }
        gateway::zeroize_control_reply(rep);
    }
    return false;
}

thread_fn control_plane_thread(args: ControlThreadArgs) {
    g_ctrl_exit_ring = args.exit_ring;
    var ctrl_cfg = args.control_cfg;
    defer {
        core::secure_zeroize_slice(ctrl_cfg.bearer_token[..]);
        ctrl_cfg.bearer_token.clear();
        ctrl_cfg.tls.cert_file.clear();
        ctrl_cfg.tls.key_file.clear();
    };
    var exec = GatewayControlExec { .. };
    let _ = control::serve_control_listener(
        args.listener_fd, ctrl_cfg, exec, gateway_ctrl_should_stop,
    );
}

fn wait_acme_coord_ack(ack_ring: const core::SpscRing&) -> bool {
    let dl = core::deadline_after(core::millis(ACME_BRIDGE_TIMEOUT_MS));
    var ack_val: u64 = 0;
    while dl.remaining().nanos > 0 && !gateway_acme_should_stop() {
        if core::spsc_pop(ack_ring, ack_val) {
            return ack_val == 1;
        }
        sleep_ms(1);
    }
    return false;
}

fn client::acme_publish_http01(
    b:        gateway::GatewayAcmeBridge&,
    token:    const u8[:],
    key_auth: const u8[:],
) -> bool {
    var saved_file = false;
    var committed = false;
    defer if !committed && saved_file {
        let _ = acme_mgr::delete_http01_challenge_file(b.acme_storage_dir[..], token);
    };
    if b.acme_storage_dir.len > 0 {
        guard acme_mgr::save_http01_challenge_file(b.acme_storage_dir[..], token, key_auth) else {
            return false;
        }
        saved_file = true;
    }
    var ev = state::AcmeCoordinatorEvent { kind: state::AcmeEventKind.PublishHttp01, .. };
    defer state::zeroize_acme_event(ev);
    guard ev.token.try_set(token) && ev.key_auth.try_set(key_auth) else { return false; }
    guard qput(ev) else { return false; }
    guard gateway::wait_acme_coord_ack(b.ack_ring) else { return false; }
    committed = true;
    return true;
}

fn client::acme_clear_http01(b: gateway::GatewayAcmeBridge&, token: const u8[:]) {
    if b.acme_storage_dir.len > 0 {
        let _ = acme_mgr::delete_http01_challenge_file(b.acme_storage_dir[..], token);
    }
    var ev = state::AcmeCoordinatorEvent { kind: state::AcmeEventKind.ClearHttp01, .. };
    defer state::zeroize_acme_event(ev);
    guard ev.token.try_set(token) else { return; }
    if qput(ev) {
        let _ = gateway::wait_acme_coord_ack(b.ack_ring);
    }
}

fn acme_mgr::acme_install_sni_cert(
    b:        gateway::GatewayAcmeBridge&,
    domain:   const u8[:],
    cert_pem: const u8[:],
    key_pem:  const u8[:],
) -> bool {
    var ev = state::AcmeCoordinatorEvent { kind: state::AcmeEventKind.InstallSniCert, .. };
    defer state::zeroize_acme_event(ev);
    guard ev.domain.try_set(domain) && ev.key_pem.try_set(key_pem) else { return false; }
    ev.cert_pem.append(cert_pem);
    guard qput(ev) else { return false; }
    return gateway::wait_acme_coord_ack(b.ack_ring);
}

thread_fn acme_manager_thread(args: AcmeThreadArgs) {
    g_acme_stop_ring = args.stop_ring;
    var sess = client::new_session(client::Config { timeout_ms: DEFAULT_ACME_TIMEOUT_MS, .. });
    defer sess.close();
    var bridge = GatewayAcmeBridge {
        ack_ring:         args.ack_ring,
        acme_storage_dir: args.acme_cfg.storage_dir,
    };
    let _ = acme_mgr::run_acme_renewal_loop(
        args.acme_cfg, sess, bridge, args.node_id[..], gateway_acme_should_stop,
    );
}

// ---- Background DNS A/AAAA Target Discovery Thread -------------------------

inline fn dns_should_stop(stop_ring: const core::SpscRing&) -> bool {
    return core::spsc_count(stop_ring) > 0 || net::shutdown_requested();
}

fn build_dns_discovery_sync(st: const state::CoordinatorState&) -> DnsDiscoverySync {
    var sync = DnsDiscoverySync { .. };
    for &p in st.pools {
        guard p.discovery.enabled else { continue; }
        let spec = DnsPoolSpec {
            pool_name:   p.name,
            hostname:    p.discovery.hostname,
            port:        p.discovery.port,
            interval_ms: p.discovery.interval_ms,
            weight:      p.discovery.weight,
            use_tls:     p.discovery.use_tls,
            sni_host:    p.discovery.sni_host,
        };
        if !sync.specs.try_push(spec) { break; }
    }
    return sync;
}

fn poll_latest_dns_sync(
    active_sync:     DnsDiscoverySync&,
    needs_immediate: bool[16]&,
) {
    var got_any = false;
    for _ in 16 {
        let next_sync, ok = qpoll<DnsDiscoverySync>();
        if !ok { break; }
        active_sync = next_sync;
        got_any = true;
    }
    guard got_any else { return; }
    for i in 16 {
        needs_immediate[i] = true;
    }
}

fn push_dns_update_bounded(
    stop_ring: const core::SpscRing&,
    upd:       const state::DnsDiscoveryUpdate&,
) -> bool {
    for _ in DNS_QPUT_MAX_RETRIES {
        if qput(upd) {
            return true;
        }
        if dns_should_stop(stop_ring) {
            return false;
        }
        sleep_ms(5);
    }
    return false;
}

fn resolve_and_push_dns_spec(
    stop_ring: const core::SpscRing&,
    spec:      const DnsPoolSpec&,
) {
    var ips: u8[..64][..16] = [];
    guard net::resolve_host_ips(spec.hostname[..], ips, net::IpFamily.Auto) else { return; }
    var upd = state::DnsDiscoveryUpdate {
        pool_name: spec.pool_name,
        ips:       ips,
        port:      spec.port,
        weight:    spec.weight,
        use_tls:   spec.use_tls,
        sni_host:  spec.sni_host,
        ..
    };
    guard upd.hostname.try_set(spec.hostname[..]) else { return; }
    let _ = push_dns_update_bounded(stop_ring, upd);
}

fn step_dns_discovery_specs(
    stop_ring:       const core::SpscRing&,
    active_sync:     const DnsDiscoverySync&,
    needs_immediate: bool[16]&,
    next_due_ms:     u64[16]&,
) {
    for i in active_sync.specs.len {
        if dns_should_stop(stop_ring) { return; }
        let now_ms = core::as_nanos(core::monotonic_now()) / 1000000;
        guard needs_immediate[i] || now_ms >= next_due_ms[i] else { continue; }
        needs_immediate[i] = false;
        resolve_and_push_dns_spec(stop_ring, active_sync.specs[i]);
        let done_ms = core::as_nanos(core::monotonic_now()) / 1000000;
        next_due_ms[i] = core::add_sat_u64(done_ms, active_sync.specs[i].interval_ms);
    }
}

thread_fn dns_discovery_thread(args: DnsThreadArgs) {
    var active_sync = DnsDiscoverySync { .. };
    var needs_immediate: bool[16] = [true; 16];
    var next_due_ms:     u64[16]  = [0; 16];
    while !dns_should_stop(args.stop_ring) {
        poll_latest_dns_sync(active_sync, needs_immediate);
        step_dns_discovery_specs(args.stop_ring, active_sync, needs_immediate, next_due_ms);
        if dns_should_stop(args.stop_ring) { break; }
        sleep_ms(DNS_POLL_CHUNK_MS);
    }
}

// ---- Acceptor & Multiplexed Dataplane Worker Threads -----------------------

fn dispatch_accepted_conn(
    args:    const AcceptorArgs&,
    peer_ip: u8[..64]&,
    cfd:     i64,
) {
    guard (cfd as u64) <= FD_PACK_MASK else {
        net::tcp_close(cfd);
        return;
    }
    net::tcp_get_peer_ip(cfd, peer_ip);
    let h = core::fnv1a_64(peer_ip[..]);
    let w_idx = (h % (args.num_workers as u64)) as i64;
    guard w_idx >= 0 && w_idx < config::MAX_WORKERS else {
        net::tcp_close(cfd);
        return;
    }
    let packed = ((args.listener_idx as u64) << 48) | ((cfd as u64) & FD_PACK_MASK);
    if !core::spsc_push(args.worker_rings[w_idx], packed) {
        net::tcp_close(cfd);
    }
}

thread_fn acceptor_thread(args: AcceptorArgs) {
    guard args.listener_fd > 0 &&
        args.listener_idx >= 0 &&
        args.listener_idx < config::MAX_LISTENERS &&
        args.num_workers > 0 &&
        args.num_workers <= config::MAX_WORKERS else {
        return;
    }
    var stop_val: u64      = 0;
    var peer_ip:  u8[..64] = [];
    while !core::spsc_pop(args.stop_ring, stop_val) && !net::shutdown_requested() {
        let cfd = net::tcp_accept(args.listener_fd, ACCEPTOR_POLL_TIMEOUT_MS);
        if cfd < 0 {
            sleep_ms(10);
            continue;
        }
        if cfd == 0 { continue; }
        if core::spsc_count(args.stop_ring) > 0 || net::shutdown_requested() {
            net::tcp_close(cfd);
            break;
        }
        dispatch_accepted_conn(args, peer_ip, cfd);
    }
}

fn count_pending_accept_fds(args: const WorkerArgs&) -> i32 {
    let l_cnt = min(args.num_listeners, config::MAX_LISTENERS as i32);
    var pending: i64 = 0;
    for li in (config::MAX_LISTENERS as i64) {
        if li >= l_cnt { break; }
        pending = core::add_sat_i64(pending, core::spsc_count(args.accept_rings[li]));
    }
    return min(pending, 0x7FFFFFFF) as! i32;
}

fn count_worker_inflight_conns(w: const dataplane::WorkerRuntime&) -> i32 {
    var total: i32 = 0;
    for &slot, i in w.conns {
        if !slot.in_use { continue; }
        if slot.stage == dataplane::ConnStage.KeepAliveIdle &&
           slot.client_rx.len == 0 &&
           slot.client_tx.len == 0 &&
           slot.upstream_fd < 0 &&
           (!slot.has_client_tls ||
            (slot.client_tls_rx.len == 0 &&
             slot.client_tls_tx.len == 0 &&
             !slot.client_tls_more_in &&
             tls::tls_endpoint_pending_wire(slot.client_tls) == 0)) {
               continue;
           }
        if slot.stage == dataplane::ConnStage.H2Multiplex &&
           !dataplane::h2_conn_has_active_streams(w, i as i32) &&
           slot.h2_tx_bytes == 0 &&
           slot.client_rx.len == 0 &&
           slot.client_tls_rx.len == 0 &&
           !slot.client_tls_more_in &&
           slot.client_tls_tx.len == 0 &&
           tls::tls_endpoint_pending_wire(slot.client_tls) == 0 {
            continue;
        }
        total = core::add_sat_i64(total, 1) as i32;
    }
    total = core::add_sat_i64(total, dataplane::count_inflight_h3_conns(w)) as i32;
    return total;
}

inline fn accept_from_ring(
    w:       dataplane::WorkerRuntime&,
    snap:    const state::RuntimeSnapshot&,
    ring:    const core::SpscRing&,
    max_pop: i64,
    now_ns:  u64,
) {
    var packed: u64 = 0;
    for _ in max_pop {
        if !core::spsc_pop(ring, packed) { break; }
        unpack_and_accept_conn(w, snap, packed, now_ns);
    }
}

fn accept_worker_connections(
    w:            dataplane::WorkerRuntime&,
    snap:         const state::RuntimeSnapshot&,
    args:         const WorkerArgs&,
    max_per_ring: i64,
) {
    guard w.has_snapshot else { return; }
    let l_cnt = min(args.num_listeners, config::MAX_LISTENERS as i32);
    let now_ns = core::as_nanos(core::monotonic_now());
    for li in (config::MAX_LISTENERS as i64) {
        if li >= l_cnt { break; }
        accept_from_ring(w, snap, args.accept_rings[li], max_per_ring, now_ns);
    }
}

inline fn handle_worker_drain_check(
    w:       dataplane::WorkerRuntime&,
    snap:    const state::RuntimeSnapshot&,
    args:    const WorkerArgs&,
    rx_wire: const u8[:],
) {
    let dreq, ok_dr = decode_drain_check_req(rx_wire);
    guard ok_dr else { return; }
    var live: i32 = 0;
    if dreq.pool_idx >= 0 && dreq.target_idx >= 0 {
        live = dataplane::worker_live_target_conns(w, dreq.pool_idx, dreq.target_idx);
    } else {
        accept_worker_connections(w, snap, args, ACCEPTOR_RING_CAP);
        let inflight = count_worker_inflight_conns(w) as i64;
        let pending = count_pending_accept_fds(args) as i64;
        live = min(core::add_sat_i64(inflight, pending), 0x7FFFFFFF) as! i32;
    }
    let _ = qput(state::DrainCheckAck {
        req_id:       dreq.req_id,
        worker_id:    w.worker_id,
        active_conns: live,
    });
}

fn attach_pending_worker_h3_listeners(
    w:    dataplane::WorkerRuntime&,
    snap: const state::RuntimeSnapshot&,
    args: WorkerArgs&,
) {
    for li in (config::MAX_LISTENERS as i64) {
        if li >= snap.listeners.len { break; }
        let ufd = args.h3_udp_fds[li];
        if ufd <= 0 { continue; }
        args.h3_udp_fds[li] = -1;
        if !dataplane::worker_attach_h3_listener(w, snap, ufd, li as i32) {
            net::tcp_close(ufd);
        }
    }
}

fn process_worker_coord_messages(
    w:       dataplane::WorkerRuntime&,
    snap:    state::RuntimeSnapshot&,
    args:    WorkerArgs&,
    rx_tag:  u32&,
    rx_wire: u8[>..]&,
) {
    for _ in 32 {
        if !state::spsc_try_recv_framed_msg(args.coord_ring, rx_tag, rx_wire) {
            break;
        }
        if rx_tag == state::SPSC_MSG_SNAPSHOT {
            if state::decode_runtime_snapshot(rx_wire[..], snap) {
                dataplane::worker_reconcile_snapshot(w, snap);
                attach_pending_worker_h3_listeners(w, snap, args);
            } else {
                w.has_snapshot = false;
            }
        } else if rx_tag == state::SPSC_MSG_DRAIN_CHECK_REQ {
            handle_worker_drain_check(w, snap, args, rx_wire[..]);
        }
    }
}

inline fn unpack_and_accept_conn(
    w:      dataplane::WorkerRuntime&,
    snap:   const state::RuntimeSnapshot&,
    packed: u64,
    now_ns: u64,
) {
    let l_idx = ((packed >> 48) & 0xFFFF) as i32;
    let cfd = (packed & FD_PACK_MASK) as i64;
    guard cfd > 0 else { return; }
    var peer_ip: u8[..64] = [];
    net::tcp_get_peer_ip(cfd, peer_ip);
    if !dataplane::worker_accept_conn(w, snap, cfd, l_idx, peer_ip[..], now_ns) {
        net::tcp_close(cfd);
    }
}

fn drain_unused_accept_rings(args: const WorkerArgs&) {
    let l_cnt = min(args.num_listeners, config::MAX_LISTENERS as i32);
    var packed: u64 = 0;
    for li in (config::MAX_LISTENERS as i64) {
        if li >= l_cnt { break; }
        while core::spsc_pop(args.accept_rings[li], packed) {
            let cfd = (packed & FD_PACK_MASK) as i64;
            if cfd > 0 { net::tcp_close(cfd); }
        }
    }
}

fn flush_worker_telemetry(
    w:         dataplane::WorkerRuntime&,
    telem_buf: state::TelemetryBatch[>..]&,
) {
    let n = dataplane::worker_drain_telemetry(w, telem_buf);
    guard n > 0 else { return; }
    for &tb in telem_buf {
        let _ = qput(tb);
    }
    telem_buf.clear();
}

fn flush_worker_access_logs(
    w:       dataplane::WorkerRuntime&,
    log_buf: state::AccessLogEntry[>..]&,
) {
    let n = dataplane::worker_drain_access_logs(w, log_buf);
    guard n > 0 else { return; }
    for &entry in log_buf {
        let _ = qput(entry);
    }
    log_buf.clear();
}

fn drain_unused_h3_udp_fds(args: WorkerArgs&) {
    for li in (config::MAX_LISTENERS as i64) {
        if args.h3_udp_fds[li] > 0 {
            net::tcp_close(args.h3_udp_fds[li]);
            args.h3_udp_fds[li] = -1;
        }
    }
}

thread_fn dataplane_worker_thread(args: WorkerArgs) {
    var local_args = args;
    var snap = state::RuntimeSnapshot { .. };
    defer state::zeroize_runtime_snapshot(snap);

    var w = dataplane::WorkerRuntime { .. };
    var dec = dataplane::CoreDecision { .. };
    defer dataplane::reset_core_decision(dec);
    guard dataplane::worker_init(w, local_args.worker_id) else {
        drain_unused_accept_rings(local_args);
        drain_unused_h3_udp_fds(local_args);
        state::spsc_discard_framed_rx(local_args.coord_ring);
        return;
    }
    defer {
        drain_unused_accept_rings(local_args);
        drain_unused_h3_udp_fds(local_args);
        state::spsc_discard_framed_rx(local_args.coord_ring);
        dataplane::worker_close(w);
    };
    w.upstream_insecure_skip_verify = local_args.upstream_insecure;

    var rx_tag:    u32                        = 0;
    var rx_wire:   u8[>..]                    = [];
    var telem_buf: state::TelemetryBatch[>..] = [];
    var log_buf:   state::AccessLogEntry[>..] = [];
    var stop_val:  u64                        = 0;
    defer core::secure_zeroize_slice(rx_wire[..]);

    while !core::spsc_pop(local_args.stop_ring, stop_val) {
        accept_worker_connections(w, snap, local_args, 64);
        process_worker_coord_messages(w, snap, local_args, rx_tag, rx_wire);
        let step_ns = core::as_nanos(core::monotonic_now());
        let _ = dataplane::worker_step_once(w, snap, dec, WORKER_POLL_TIMEOUT_MS, step_ns);
        flush_worker_telemetry(w, telem_buf);
        flush_worker_access_logs(w, log_buf);
    }
    flush_worker_telemetry(w, telem_buf);
    flush_worker_access_logs(w, log_buf);
}

// ---- Coordinator Broadcast, Drain Barrier & Queue Processing ---------------

fn send_framed_with_retry(
    ring:    const core::SpscRing&,
    tag:     u32,
    payload: const u8[:],
) -> bool {
    let data_words = ((payload.len as u64) + 7) >> 3;
    let total_words = core::add_sat_u64(1, data_words);
    guard total_words <= ring.capacity else { return false; }

    for _ in SNAPSHOT_SEND_RETRIES {
        if state::spsc_send_framed_msg(ring, tag, payload) {
            return true;
        }
        sleep_ms(1);
    }
    return false;
}

fn all_workers_have_space(gw: const GatewayHandles&, total_words: u64) -> bool {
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
    let total_words = core::add_sat_u64(1, data_words);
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

fn sync_coordinator_log_path(log_path: const u8[:], sink: CoordinatorLogSink&) {
    if log_path != sink.last_path[..] {
        sink.err_reported = false;
        let _ = sink.last_path.try_set(log_path);
    }
}

fn emit_coordinator_log_buffer(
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

fn drain_coordinator_access_logs(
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

fn query_workers_live_conns(
    st:         state::CoordinatorState&,
    gw:         const GatewayHandles&,
    drain_seq:  u64&,
    pool_idx:   i32,
    target_idx: i32,
) -> i32, bool {
    drain_seq = core::add_sat_u64(drain_seq, 1);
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
            live_sum = core::add_sat_i64(live_sum, max(ack.active_conns, 0));
        }
    }
    let clamped = min(live_sum, 0x7FFFFFFF) as! i32;
    if ack_count < gw.num_workers {
        return max(clamped, 1), false;
    }
    return clamped, true;
}

fn resolve_delete_live_conns(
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

struct CmdRollbackMark {
    prev_draining:     bool = false,
    prev_cfg_ver:      u64  = 0,
    pool_idx:          i64  = -1,
    target_idx:        i64  = -1,
    prev_tgt_draining: bool = false,
    prev_tgt_weight:   u16  = 1,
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
    core::format_json_key(reply.body, "error");
    core::format_json_string(reply.body, msg);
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
    let total_words = core::add_sat_u64(1, data_words);
    return wait_for_all_workers_space(gw, total_words);
}

fn capture_cmd_rollback(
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

fn revert_scalar_cmd_mutation(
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

fn is_dns_update_matching_pool(
    st:  const state::CoordinatorState&,
    upd: const state::DnsDiscoveryUpdate&,
) -> bool {
    let p_idx = state::find_pool_index(st, upd.pool_name[..]);
    guard p_idx >= 0 && p_idx < st.pools.len else { return false; }
    let d .= st.pools[p_idx].discovery;
    return d.enabled &&
        d.hostname[..].eq_ascii_fold(upd.hostname[..]) &&
        d.port == upd.port &&
        d.weight == upd.weight &&
        d.use_tls == upd.use_tls &&
        d.sni_host[..] == upd.sni_host[..];
}

fn drain_stale_dns_updates() {
    for _ in DNS_UPDATE_DRAIN_BATCH {
        let _, ok = qpoll<state::DnsDiscoveryUpdate>();
        if !ok { break; }
    }
}

fn drain_coordinator_dns_updates(st: state::CoordinatorState&) -> bool {
    var any_changed = false;
    for _ in DNS_UPDATE_DRAIN_BATCH {
        let upd, has_upd = qpoll<state::DnsDiscoveryUpdate>();
        if !has_upd { break; }
        guard is_dns_update_matching_pool(st, upd) else { continue; }
        if state::sync_discovered_pool_targets(st, upd) {
            any_changed = true;
        }
    }
    return any_changed;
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
            drain_stale_dns_updates();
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
        let _ = core::spsc_push(gw.acme_ack_ring, if ack_ok { 1 } else { 0 });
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
    drain_stale_dns_updates();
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

// ---- Gateway Boot, Coordinator Run Loop & Graceful Drain -------------------

fn stop_and_close_acceptors(gw: GatewayHandles&) {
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

fn signal_workers_and_services_stop(gw: GatewayHandles&) {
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

fn join_workers_and_services(gw: GatewayHandles&) {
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

fn close_gateway_rings_and_sockets(gw: GatewayHandles&) {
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

fn init_accept_rings(gw: GatewayHandles&) -> bool {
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

fn init_worker_and_service_rings(gw: GatewayHandles&) -> bool {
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
        let fd = net::tcp_listen(l.bind_host[..], l.bind_port, 512);
        guard fd > 0 else {
            write_stderr("error: failed to bind dataplane listener socket\n");
            return false;
        }
        gw.listener_fds[li] = fd;
        if l.protocol == config::ListenerProtocol.Https && l.enable_h3 {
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

fn spawn_dataplane_workers(gw: GatewayHandles&) {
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

fn spawn_acceptor_threads(gw: GatewayHandles&) {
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
        gw.acme_tid = thread_spawn(acme_manager_thread, AcmeThreadArgs {
            acme_cfg:  cfg.acme,
            node_id:   node_id,
            stop_ring: gw.acme_stop_ring,
            ack_ring:  gw.acme_ack_ring,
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
    if drain_coordinator_dns_updates(st) {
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
    st.config_version = core::add_sat_u64(st.config_version, 1);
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

// Boots the gateway from `config_path`, pushes `1` (or `0` on failure) to `ready_ring` if open,
// runs until `net::shutdown_requested()`, drains in-flight connections, and zeroizes secrets.
fn run_gateway_from_file(config_path: const u8[:], ready_ring: core::SpscRing) -> bool {
    var cfg = config::EdgeConfig { .. };
    defer config::reset_edge_config(cfg);
    guard load_validated_config(config_path, cfg) else {
        if ready_ring.is_open { let _ = core::spsc_push(ready_ring, 0); }
        return false;
    }

    var st = state::CoordinatorState { .. };
    var snap = state::RuntimeSnapshot { .. };
    var gw = GatewayHandles { .. };
    var drain_seq:       u64  = 0;
    var need_snap_retry: bool = false;
    var log_sink = CoordinatorLogSink { .. };
    defer log_sink.buf.clear();

    if !boot_gateway(cfg, config_path, st, snap, gw) {
        shutdown_gateway_immediate(st, snap, gw);
        if ready_ring.is_open { let _ = core::spsc_push(ready_ring, 0); }
        return false;
    }
    if ready_ring.is_open {
        let _ = core::spsc_push(ready_ring, 1);
    }

    while !net::shutdown_requested() {
        let active = step_gateway_coordinator_tick(
            st, snap, gw, drain_seq, need_snap_retry, log_sink,
        );
        if !active && !net::shutdown_requested() {
            sleep_ms(COORD_IDLE_SLEEP_MS);
        }
    }
    graceful_drain_gateway(st, snap, gw, drain_seq, need_snap_retry, log_sink);
    return true;
}

// Collects process CLI arguments and parses them into `cli` via `parse_cli_flags`.
// Returns `false` if argument count or total byte length exceeds limits or a flag is invalid.
//
// Example:
//   process invoked with `--config /etc/edge.json --check-config`
//   returns: true, cli = { check_config: true, config_path: "/etc/edge.json", .. }
fn parse_process_cli(cli: CliArgs&) -> bool {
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
    return parse_cli_flags(argv[..raw_argc], cli);
}

fn run_cli() -> i64 {
    var cli = CliArgs { .. };
    guard parse_process_cli(cli) else {
        write_stderr("error: invalid command-line arguments\n");
        print_gateway_usage();
        return 2;
    }
    if cli.show_help {
        print_gateway_usage();
        return 0;
    }
    var cfg_path: u8[..256] = [];
    guard resolve_config_path(cli, cfg_path) else {
        write_stderr("error: missing --config <path> or EDGE_CONFIG_PATH\n");
        print_gateway_usage();
        return 2;
    }
    if cli.check_config {
        var cfg = config::EdgeConfig { .. };
        defer config::reset_edge_config(cfg);
        guard load_validated_config(cfg_path[..], cfg) else { return 1; }
        write_stdout("config OK\n");
        return 0;
    }
    return if run_gateway_from_file(cfg_path[..], core::SpscRing { .. }) { 0 } else { 1 };
}
