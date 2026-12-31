// SPDX-License-Identifier: Apache-2.0

// Zero-allocation structured NDJSON access-log entry types, path redaction, and formatter.
namespace state;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";

namespace core = wing_core;

const MAX_ACCESS_LOG_PATH_LEN: i64 = 256;

enum AccessLogProto {
    Http1,
    Http2,
    Http3,
    Tcp,
}

// Fixed-size access-log record safe for cross-thread MPSC queue transport (`qput`/`qpoll`).
struct AccessLogEntry {
    ts_sec:      i64            = 0,
    worker_id:   i32            = 0,
    proto:       AccessLogProto = AccessLogProto.Http1,
    status_code: i32            = 0,
    latency_us:  u32            = 0,
    bytes_sent:  u64            = 0,
    client_ip:   u8[..64]       = [],
    listener:    u8[..64]       = [],
    method:      u8[..16]       = [],
    path:        u8[..256]      = [],
    route:       u8[..64]       = [],
    pool:        u8[..64]       = [],
    target:      u8[..64]       = [],
    err_code:    u8[..32]       = [],
}

// Evaluates whether a request with `status_code` and `has_err` should be logged under `log_level`.
fn should_emit_access_log(log_level: const u8[:], status_code: i32, has_err: bool) -> bool {
    if log_level.eq_ascii_fold("error") {
        return status_code >= 500 || has_err;
    }
    if log_level.eq_ascii_fold("warn") {
        return status_code >= 400 || has_err;
    }
    return log_level.len == 0 ||
        log_level.eq_ascii_fold("debug") ||
        log_level.eq_ascii_fold("info");
}

// Strips query and fragment suffixes from `raw_uri` to prevent token leakage in access logs
// and clamps the resulting slice to at most 256 bytes.
//
// Example:
//   raw_uri = "/hook/endpoint?token=secret#frag"
//   returns: "/hook/endpoint"
abortfree fn strip_query_for_access_log(raw_uri: const u8[:]) -> const u8[:] {
    let q_idx = raw_uri.index_of_byte('?');
    var end = raw_uri.len;
    if q_idx >= 0 && q_idx <= raw_uri.len {
        end = q_idx;
    }
    guard end >= 0 && end <= raw_uri.len else { return raw_uri[..0]; }
    let h_idx = raw_uri[..end].index_of_byte('#');
    if h_idx >= 0 && h_idx <= end {
        end = h_idx;
    }
    let clamped = min(end, MAX_ACCESS_LOG_PATH_LEN);
    guard clamped >= 0 && clamped <= raw_uri.len else { return raw_uri[..0]; }
    return raw_uri[..clamped];
}

inline fn access_log_proto_to_ip_prefix(p: AccessLogProto) -> const u8[:] {
    return match p {
        Http1 => "\",\"proto\":\"h1\",\"client_ip\":\"",
        Http2 => "\",\"proto\":\"h2\",\"client_ip\":\"",
        Http3 => "\",\"proto\":\"h3\",\"client_ip\":\"",
        Tcp => "\",\"proto\":\"tcp\",\"client_ip\":\"",
    };
}

inline fn push_log_kv_str(out: u8[>..]&, pre_key: const u8[:], val: const u8[:]) {
    out.append(pre_key);
    if goose_core::is_json_plain_string(val) {
        out.append(val);
    } else {
        goose_core::escape_json_string(val, out);
    }
}

// Appends one RFC 8259 JSON line terminated by `\n` for `entry` into `out`.
checkfree fn format_access_log_json_line(entry: const AccessLogEntry&, out: u8[>..]&) {
    out.append("{\"ts\":");
    entry.ts_sec.format_i64_dec(out);
    out.append(",\"worker\":");
    entry.worker_id.format_i64_dec(out);
    push_log_kv_str(out, ",\"listener\":\"", entry.listener[..]);
    push_log_kv_str(out, access_log_proto_to_ip_prefix(entry.proto), entry.client_ip[..]);
    push_log_kv_str(out, "\",\"method\":\"", entry.method[..]);
    push_log_kv_str(out, "\",\"path\":\"", entry.path[..]);
    out.append("\",\"status\":");
    entry.status_code.format_i64_dec(out);
    push_log_kv_str(out, ",\"route\":\"", entry.route[..]);
    push_log_kv_str(out, "\",\"pool\":\"", entry.pool[..]);
    push_log_kv_str(out, "\",\"target\":\"", entry.target[..]);
    out.append("\",\"latency_us\":");
    entry.latency_us.format_u64_dec(out);
    out.append(",\"bytes\":");
    entry.bytes_sent.format_u64_dec(out);
    push_log_kv_str(out, ",\"err\":\"", entry.err_code[..]);
    out.append("\"}\n");
}
