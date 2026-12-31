// SPDX-License-Identifier: Apache-2.0

// Internal control plane, ACME renewal, and DNS discovery thread actors and bridge hooks.
namespace gateway_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import state.state;
import control.control;
import acme_mgr.acme_mgr;
import .types_internal;

namespace client = wing_client;
namespace core = wing_core;
namespace net = wing_net;

var g_ctrl_exit_ring: core::SpscRing = core::SpscRing { .. };
var g_acme_stop_ring: core::SpscRing = core::SpscRing { .. };

fn gateway_ctrl_should_stop() -> bool {
    return core::spsc_count(g_ctrl_exit_ring) > 0;
}

fn gateway_acme_should_stop() -> bool {
    return core::spsc_count(g_acme_stop_ring) > 0 || net::shutdown_requested();
}

// ---- Control Plane & ACME Thread Actors ------------------------------------

inline fn control::is_control_draining(exec: const gateway_internal::GatewayControlExec&) -> bool {
    return exec.draining || net::shutdown_requested();
}

abortfree inline fn zeroize_control_reply(rep: state::ControlReply&) {
    core::secure_zeroize_slice(rep.body[..]);
    rep.body.clear();
}

abortfree inline fn copy_control_cmd_for_queue(cmd: const state::ControlCmd&, q_req_id: u64) -> state::ControlCmd {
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

abortfree inline fn apply_matched_control_reply(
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
    exec:      gateway_internal::GatewayControlExec&,
    cmd:       const state::ControlCmd&,
    out_reply: state::ControlReply&,
) -> bool {
    exec.next_req_id = goose_core::add_sat_u64(exec.next_req_id, 1);
    let q_id = exec.next_req_id;
    var qcmd = gateway_internal::copy_control_cmd_for_queue(cmd, q_id);
    defer state::zeroize_control_cmd(qcmd);
    guard qput(qcmd) else { return false; }

    let dl = core::deadline_after(core::millis(gateway_internal::CONTROL_EXEC_TIMEOUT_MS));
    while dl.remaining().nanos > 0 && !gateway_internal::gateway_ctrl_should_stop() {
        var rep, has_rep = qpoll<state::ControlReply>();
        if !has_rep {
            sleep_ms(1);
            continue;
        }
        if rep.req_id == q_id {
            let ok_apply = gateway_internal::apply_matched_control_reply(exec, cmd, rep, out_reply);
            gateway_internal::zeroize_control_reply(rep);
            return ok_apply;
        }
        gateway_internal::zeroize_control_reply(rep);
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

fn wait_acme_coord_ack(ack_ring: const core::SpscRing&, expected_req_id: u64) -> bool {
    let want_id = expected_req_id & ACME_ACK_ID_MASK;
    guard want_id != 0 else { return false; }
    let dl = core::deadline_after(core::millis(ACME_BRIDGE_TIMEOUT_MS));
    while dl.remaining().nanos > 0 && !gateway_acme_should_stop() {
        var ack_val = 0 as u64;
        if core::spsc_pop(ack_ring, ack_val) {
            if (ack_val & ACME_ACK_ID_MASK) == want_id {
                return (ack_val & ACME_ACK_OK_BIT) != 0;
            }
            continue;
        }
        sleep_ms(1);
    }
    return false;
}

fn submit_acme_coord_event(
    b:  GatewayAcmeBridge&,
    ev: state::AcmeCoordinatorEvent&,
) -> bool {
    let masked = b.next_req_id & ACME_ACK_ID_MASK;
    let req_id = if masked == 0 { 1 } else { masked };
    b.next_req_id = if req_id >= ACME_ACK_ID_MASK { 1 } else { req_id + 1 };
    ev.req_id = req_id;
    guard qput(ev) else { return false; }
    return wait_acme_coord_ack(b.ack_ring, req_id);
}

checkfree fn wing_client::acme_publish_http01(
    b:        gateway_internal::GatewayAcmeBridge&,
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
    guard gateway_internal::submit_acme_coord_event(b, ev) else { return false; }
    committed = true;
    return true;
}

checkfree fn wing_client::acme_clear_http01(b: gateway_internal::GatewayAcmeBridge&, token: const u8[:]) {
    if b.acme_storage_dir.len > 0 {
        let _ = acme_mgr::delete_http01_challenge_file(b.acme_storage_dir[..], token);
    }
    var ev = state::AcmeCoordinatorEvent { kind: state::AcmeEventKind.ClearHttp01, .. };
    defer state::zeroize_acme_event(ev);
    guard ev.token.try_set(token) else { return; }
    let _ = gateway_internal::submit_acme_coord_event(b, ev);
}

fn acme_mgr::acme_publish_tls_alpn01(
    b:        gateway_internal::GatewayAcmeBridge&,
    domain:   const u8[:],
    cert_pem: const u8[:],
    key_pem:  const u8[:],
) -> bool {
    var ev = state::AcmeCoordinatorEvent { kind: state::AcmeEventKind.PublishTlsAlpn01, .. };
    defer state::zeroize_acme_event(ev);
    guard ev.domain.try_set(domain) && ev.key_pem.try_set(key_pem) else { return false; }
    ev.cert_pem.append(cert_pem);
    return gateway_internal::submit_acme_coord_event(b, ev);
}

fn acme_mgr::acme_clear_tls_alpn01(
    b:      gateway_internal::GatewayAcmeBridge&,
    domain: const u8[:],
) {
    var ev = state::AcmeCoordinatorEvent { kind: state::AcmeEventKind.ClearTlsAlpn01, .. };
    defer state::zeroize_acme_event(ev);
    guard ev.domain.try_set(domain) else { return; }
    let _ = gateway_internal::submit_acme_coord_event(b, ev);
}

fn acme_mgr::acme_install_sni_cert(
    b:        gateway_internal::GatewayAcmeBridge&,
    domain:   const u8[:],
    cert_pem: const u8[:],
    key_pem:  const u8[:],
) -> bool {
    var ev = state::AcmeCoordinatorEvent { kind: state::AcmeEventKind.InstallSniCert, .. };
    defer state::zeroize_acme_event(ev);
    guard ev.domain.try_set(domain) && ev.key_pem.try_set(key_pem) else { return false; }
    ev.cert_pem.append(cert_pem);
    return gateway_internal::submit_acme_coord_event(b, ev);
}

thread_fn acme_manager_thread(args: AcmeThreadArgs) {
    g_acme_stop_ring = args.stop_ring;
    var extra_domains: u8[..255][>..] = [];
    for _ in (args.extra_domain_count as i64) {
        let msg = qget<AcmeExtraDomainMsg>();
        extra_domains.push(msg.domain);
    }
    var sess = client::new_session(client::Config { timeout_ms: DEFAULT_ACME_TIMEOUT_MS, .. });
    defer sess.close();
    var bridge = GatewayAcmeBridge {
        ack_ring:         args.ack_ring,
        acme_storage_dir: args.acme_cfg.storage_dir,
    };
    let _ = acme_mgr::run_acme_renewal_loop_alpn(
        args.acme_cfg, extra_domains[..], sess, bridge, args.node_id[..], gateway_acme_should_stop,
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

abortfree fn poll_latest_dns_sync(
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

abortfree fn resolve_and_push_dns_spec(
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

abortfree fn step_dns_discovery_specs(
    stop_ring:       const core::SpscRing&,
    active_sync:     const DnsDiscoverySync&,
    needs_immediate: bool[16]&,
    next_due_ms:     u64[16]&,
) {
    let spec_n = min(active_sync.specs.len, 16);
    guard spec_n >= 0 && spec_n <= active_sync.specs.len else { return; }
    for i in spec_n {
        if dns_should_stop(stop_ring) { return; }
        guard i < active_sync.specs.len else { break; }
        let spec .= active_sync.specs[i];
        let now_ms = core::as_nanos(core::monotonic_now()) / 1000000;
        guard needs_immediate[i] || now_ms >= next_due_ms[i] else { continue; }
        needs_immediate[i] = false;
        resolve_and_push_dns_spec(stop_ring, spec);
        let done_ms = core::as_nanos(core::monotonic_now()) / 1000000;
        next_due_ms[i] = done_ms + spec.interval_ms;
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
