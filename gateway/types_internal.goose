// SPDX-License-Identifier: Apache-2.0

// Internal gateway thread arguments, coordinator handles, rollback markers, and ring codecs.
namespace gateway_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import config.config;
import state.state;

namespace core = wing_core;

const ACCEPTOR_RING_CAP:        u32 = 4096;
const COORD_TO_WORKER_RING_CAP: u32 = 262144;
const STOP_RING_CAP:            u32 = 4;
const WORKER_POLL_TIMEOUT_MS:   u32 = 1;
const WORKER_TELEM_FLUSH_NS:    u64 = 5000000;
const ACCEPTOR_POLL_TIMEOUT_MS: u32 = 50;
const COORD_IDLE_SLEEP_MS:      i64 = 5;
const DRAIN_CHECK_TIMEOUT_MS:   i64 = 500;
const CONTROL_EXEC_TIMEOUT_MS:  i64 = 5000;
const ACME_BRIDGE_TIMEOUT_MS:   i64 = 2000;
const DEFAULT_ACME_TIMEOUT_MS:  u32 = 10000;
const FD_PACK_MASK:             u64 = 0x0000FFFFFFFFFFFF;
const DRAIN_SEQ_TAG_BIT:        u64 = 0x1000000000000000;
const ACME_ACK_OK_BIT:          u64 = 0x8000000000000000;
const ACME_ACK_ID_MASK:         u64 = 0x7FFFFFFFFFFFFFFF;
const SNAPSHOT_SEND_RETRIES:    i32 = 200;
const ACCESS_LOG_POLL_BATCH:    i64 = 64;
const DNS_POLL_CHUNK_MS:        i64 = 25;
const DNS_UPDATE_DRAIN_BATCH:   i64 = 64;
const DNS_QPUT_MAX_RETRIES:     i64 = 20;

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

struct AcmeExtraDomainMsg {
    domain: u8[..255] = [],
}

struct AcmeThreadArgs {
    acme_cfg:           config::AcmeConfig = config::AcmeConfig { .. },
    extra_domain_count: i32                = 0,
    node_id:            u8[..64]           = [],
    stop_ring:          core::SpscRing     = core::SpscRing { .. },
    ack_ring:           core::SpscRing     = core::SpscRing { .. },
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
    next_req_id:      u64            = 1,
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

struct CmdRollbackMark {
    prev_draining:     bool = false,
    prev_cfg_ver:      u64  = 0,
    pool_idx:          i64  = -1,
    target_idx:        i64  = -1,
    prev_tgt_draining: bool = false,
    prev_tgt_weight:   u16  = 1,
}

// Packs ACME coordinator `req_id` and `ok` status into a 64-bit SPSC ACK word.
//
// Example:
//   req_id = 42, ok = true -> returns 0x800000000000002A
inline fn pack_acme_coord_ack(req_id: u64, ok: bool) -> u64 {
    let masked = req_id & ACME_ACK_ID_MASK;
    return if ok { masked | ACME_ACK_OK_BIT } else { masked };
}

// ---- DrainCheckReq Framing Codec -------------------------------------------

// Encodes `req` into a fixed 16-byte big-endian payload for `SPSC_MSG_DRAIN_CHECK_REQ`.
//
// Example:
//   req = { req_id: 7, pool_idx: 0, target_idx: 1 }
//   returns: 16-byte big-endian frame payload
abortfree fn pack_drain_check_req(req: state::DrainCheckReq) -> u8[16] {
    var out: u8[16] = [0; 16];
    goose_core::write_be_u64_at(out[..], 0, req.req_id);
    goose_core::write_be_u32_at(out[..], 8, req.pool_idx as! u32);
    goose_core::write_be_u32_at(out[..], 12, req.target_idx as! u32);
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
