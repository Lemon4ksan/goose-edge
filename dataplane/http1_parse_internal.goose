// SPDX-License-Identifier: Apache-2.0

// Internal HTTP/1.x framing validation, header extraction, and request-head helpers.
namespace dataplane_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import config.config;
import router.router;
import .types;

namespace core = wing_core;
namespace http = wing_http;
namespace proxy = wing_proxy;
namespace rfc = wing_rfc;
namespace server = wing_server;

const CONN_FLAG_PROTECTED:  u8 = 1;
const CONN_FLAG_CLOSE:      u8 = 2;
const CONN_FLAG_KEEP_ALIVE: u8 = 4;
const CONN_FLAG_UPGRADE:    u8 = 8;

abortfree fn has_bare_lf_or_cr(s: const u8[:]) -> bool {
    var rem = s;
    while rem.len > 0 {
        let cr = rem.index_of_byte('\r');
        if cr < 0 { return rem.contains_byte('\n'); }
        guard cr < rem.len else { return true; }
        if rem[..cr].contains_byte('\n') { return true; }
        let nxt = cr + 1;
        if nxt == rem.len { return false; }
        guard nxt < rem.len else { return true; }
        if rem[nxt] != '\n' { return true; }
        rem = rem[(nxt + 1)..];
    }
    return false;
}

abortfree fn skip_leading_h1_crlf(raw: const u8[:]) -> i64, i32, i32 {
    guard raw.len > 0 else { return 0, dataplane::H1_PARSE_INCOMPLETE, 0; }
    guard raw[0] != ' ' && raw[0] != '\t' && raw[0] != '\n' else {
        return 0, dataplane::H1_PARSE_ERROR, rfc::STATUS_BAD_REQUEST;
    }
    guard raw[0] == '\r' else { return 0, dataplane::H1_PARSE_OK, 0; }
    guard raw.len > 1 else { return 0, dataplane::H1_PARSE_INCOMPLETE, 0; }
    guard raw[1] == '\n' else { return 0, dataplane::H1_PARSE_ERROR, rfc::STATUS_BAD_REQUEST; }
    guard raw.len > 2 else { return 0, dataplane::H1_PARSE_INCOMPLETE, 0; }
    let b2 = raw[2];
    guard b2 != '\r' && b2 != '\n' && b2 != ' ' && b2 != '\t' else {
        return 0, dataplane::H1_PARSE_ERROR, rfc::STATUS_BAD_REQUEST;
    }
    return 2, dataplane::H1_PARSE_OK, 0;
}

abortfree fn locate_h1_request_head(raw: const u8[:], max_hdr: i64) -> i64, i64, i32, i32 {
    let start_off, pre_st, pre_err = skip_leading_h1_crlf(raw);
    guard pre_st == dataplane::H1_PARSE_OK else { return 0, -1, pre_st, pre_err; }
    guard start_off >= 0 && start_off <= raw.len else {
        return 0, -1, dataplane::H1_PARSE_ERROR, rfc::STATUS_BAD_REQUEST;
    }

    let active = raw[start_off..];
    let hdr_rel = goose_core::fast_find_crlfcrlf(active);
    let measured = if hdr_rel >= 0 { hdr_rel + dataplane::H1_CRLF_TERM_LEN } else { active.len };
    guard measured <= max_hdr else {
        return 0, -1, dataplane::H1_PARSE_ERROR, rfc::STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE;
    }
    let scan_slice = if hdr_rel >= 0 && measured >= 0 && measured <= active.len {
        active[..measured]
    } else {
        active
    };
    guard !has_bare_lf_or_cr(scan_slice) else {
        return 0, -1, dataplane::H1_PARSE_ERROR, rfc::STATUS_BAD_REQUEST;
    }
    guard hdr_rel >= 0 else { return 0, -1, dataplane::H1_PARSE_INCOMPLETE, 0; }
    return start_off, hdr_rel, dataplane::H1_PARSE_OK, 0;
}

// Extracts and validates the single `Host` header value from `headers` (RFC 9112 Section 3.2).
//
// Example:
//   headers = [Host: Example.COM:8080], tracker.host_idx = 0, is_http10 = false
//   returns: true, out_host = "Example.COM:8080"
checkfree fn extract_validated_h1_host(
    headers:       const http::HeaderMap&,
    tracker:       const http::HeaderPresenceTracker&,
    is_http10:     bool,
    out_host:      u8[..264]&,
    out_norm_host: u8[..255]&,
) -> bool {
    out_host.clear();
    out_norm_host.clear();
    if (tracker.mask & http::HDR_PRESENCE_HOST) == 0 {
        return is_http10;
    }
    let hi = tracker.host_idx as i64;
    guard hi >= 0 && hi < headers.entries.len else { return false; }
    let raw_host = http::entry_value(headers, headers.entries[hi]).trim_lws();
    guard raw_host.len > 0 && raw_host.len <= out_host.cap &&
        router::normalize_host_header(raw_host, out_norm_host) &&
        out_host.try_set(raw_host) else {
        out_norm_host.clear();
        return false;
    }
    return true;
}

// Extracts and validates `Host` across stack and spill arena entries (RFC 9112 Section 3.2).
//
// Example:
//   headers + arena = [Host: Example.COM], tracker.host_idx = 0, is_http10 = false
//   returns: true, out_host = "Example.COM", out_norm_host = "example.com"
fn extract_validated_h1_host_spill(
    headers:       const http::HeaderMap&,
    arena:         const http::OverflowArena&,
    tracker:       const http::HeaderPresenceTracker&,
    is_http10:     bool,
    out_host:      u8[..264]&,
    out_norm_host: u8[..255]&,
) -> bool {
    if arena.spill_raw.len == 0 && arena.spill_entries.len == 0 {
        return extract_validated_h1_host(headers, tracker, is_http10, out_host, out_norm_host);
    }
    out_host.clear();
    out_norm_host.clear();
    if (tracker.mask & http::HDR_PRESENCE_HOST) == 0 {
        return is_http10;
    }
    let hi = tracker.host_idx as i64;
    let ent, ok_e = http::header_entry_at_spill(headers, arena, hi);
    guard ok_e else { return false; }
    let raw_host = http::entry_value_spill(headers, arena, ent).trim_lws();
    guard raw_host.len > 0 && raw_host.len <= out_host.cap &&
        router::normalize_host_header(raw_host, out_norm_host) &&
        out_host.try_set(raw_host) else {
        out_norm_host.clear();
        return false;
    }
    return true;
}

inline fn classify_h1_conn_token(tok: const u8[:]) -> u8 {
    if tok.len == 5 && tok.eq_ascii_fold("close") { return CONN_FLAG_CLOSE; }
    if tok.len == 10 && tok.eq_ascii_fold("keep-alive") { return CONN_FLAG_KEEP_ALIVE; }
    if tok.len == 7 && tok.eq_ascii_fold("upgrade") { return CONN_FLAG_UPGRADE; }
    if (tok.len == 4 && tok.eq_ascii_fold("host")) ||
        (tok.len == 12 && tok.eq_ascii_fold("max-forwards")) ||
        (tok.len == 14 && tok.eq_ascii_fold("content-length")) ||
        (tok.len == 17 && tok.eq_ascii_fold("transfer-encoding")) {
        return CONN_FLAG_PROTECTED;
    }
    return 0;
}

// Scans all `Connection` headers in one pass and returns `CONN_FLAG_*` bitmask.
//
// Example:
//   headers = [Connection: keep-alive], mask = HDR_PRESENCE_CONNECTION -> CONN_FLAG_KEEP_ALIVE
fn scan_h1_connection_flags(headers: const http::HeaderMap&, mask: u32) -> u8 {
    var flags: u8 = 0;
    guard (mask & http::HDR_PRESENCE_CONNECTION) != 0 else { return 0; }
    for &entry in headers.entries {
        let name = http::entry_name(headers, entry);
        if name.len != 10 || !name.eq_ascii_fold("connection") { continue; }
        var tok = goose_core::make_byte_tokenizer(http::entry_value(headers, entry), ',');
        while true {
            let item, more = goose_core::token_next(tok);
            if !more { break; }
            flags |= classify_h1_conn_token(item.trim_lws());
        }
    }
    return flags;
}

// Scans all `Connection` headers across stack and spill arena entries.
//
// Example:
//   headers + arena = [Connection: close], mask = HDR_PRESENCE_CONNECTION -> CONN_FLAG_CLOSE
fn scan_h1_connection_flags_spill(
    headers: const http::HeaderMap&,
    arena:   const http::OverflowArena&,
    mask:    u32,
) -> u8 {
    if arena.spill_raw.len == 0 && arena.spill_entries.len == 0 {
        return scan_h1_connection_flags(headers, mask);
    }
    var flags: u8 = 0;
    guard (mask & http::HDR_PRESENCE_CONNECTION) != 0 else { return 0; }
    let total = http::header_count_spill(headers, arena);
    for idx in total {
        let entry, ok_e = http::header_entry_at_spill(headers, arena, idx);
        if !ok_e { continue; }
        let name = http::entry_name_spill(headers, arena, entry);
        if name.len != 10 || !name.eq_ascii_fold("connection") { continue; }
        var tok = goose_core::make_byte_tokenizer(http::entry_value_spill(headers, arena, entry), ',');
        while true {
            let item, more = goose_core::token_next(tok);
            if !more { break; }
            flags |= classify_h1_conn_token(item.trim_lws());
        }
    }
    return flags;
}

fn validate_h1_expect_headers(
    headers:   const http::HeaderMap&,
    mask:      u32,
    is_http10: bool,
) -> bool, bool {
    guard (mask & http::HDR_PRESENCE_EXPECT) != 0 else { return true, false; }
    for &entry in headers.entries {
        if !http::entry_name(headers, entry).eq_ascii_fold("expect") { continue; }
        guard http::entry_value(headers, entry).trim_lws().eq_ascii_fold("100-continue") else {
            return false, false;
        }
    }
    return true, !is_http10;
}

fn validate_h1_expect_headers_spill(
    headers:   const http::HeaderMap&,
    arena:     const http::OverflowArena&,
    mask:      u32,
    is_http10: bool,
) -> bool, bool {
    if arena.spill_raw.len == 0 && arena.spill_entries.len == 0 {
        return validate_h1_expect_headers(headers, mask, is_http10);
    }
    guard (mask & http::HDR_PRESENCE_EXPECT) != 0 else { return true, false; }
    let total = http::header_count_spill(headers, arena);
    for idx in total {
        let entry, ok_e = http::header_entry_at_spill(headers, arena, idx);
        if !ok_e || !http::entry_name_spill(headers, arena, entry).eq_ascii_fold("expect") {
            continue;
        }
        let val = http::entry_value_spill(headers, arena, entry).trim_lws();
        guard val.eq_ascii_fold("100-continue") else { return false, false; }
    }
    return true, !is_http10;
}

abortfree fn validate_h1_framing_headers(
    headers:    const http::HeaderMap&,
    tracker:    const http::HeaderPresenceTracker&,
    conn_flags: u8,
    is_http10:  bool,
) -> bool, proxy::StreamBodyMode, i64 {
    let has_te = (tracker.mask & http::HDR_PRESENCE_TRANSFER_ENCODING) != 0;
    let has_cl = (tracker.mask & http::HDR_PRESENCE_CONTENT_LENGTH) != 0;
    guard (conn_flags & CONN_FLAG_PROTECTED) == 0 && !(has_te && has_cl) && !(has_te && is_http10) else {
        return false, proxy::StreamBodyMode.FixedLength, 0;
    }
    if has_te {
        let ti = tracker.te_idx as i64;
        guard !tracker.has_duplicate_te && ti >= 0 && ti < headers.entries.len &&
            http::entry_value(headers, headers.entries[ti]).trim_lws().eq_ascii_fold("chunked") else {
            return false, proxy::StreamBodyMode.FixedLength, 0;
        }
        return true, proxy::StreamBodyMode.Chunked, 0;
    }
    if has_cl {
        guard tracker.parsed_cl >= 0 else { return false, proxy::StreamBodyMode.FixedLength, 0; }
        return true, proxy::StreamBodyMode.FixedLength, tracker.parsed_cl;
    }
    return true, proxy::StreamBodyMode.FixedLength, 0;
}

fn validate_h1_framing_headers_spill(
    headers:    const http::HeaderMap&,
    arena:      const http::OverflowArena&,
    tracker:    const http::HeaderPresenceTracker&,
    conn_flags: u8,
    is_http10:  bool,
) -> bool, proxy::StreamBodyMode, i64 {
    if arena.spill_raw.len == 0 && arena.spill_entries.len == 0 {
        return validate_h1_framing_headers(headers, tracker, conn_flags, is_http10);
    }
    let has_te = (tracker.mask & http::HDR_PRESENCE_TRANSFER_ENCODING) != 0;
    let has_cl = (tracker.mask & http::HDR_PRESENCE_CONTENT_LENGTH) != 0;
    guard (conn_flags & CONN_FLAG_PROTECTED) == 0 && !(has_te && has_cl) && !(has_te && is_http10) else {
        return false, proxy::StreamBodyMode.FixedLength, 0;
    }
    if has_te {
        let ti = tracker.te_idx as i64;
        let ent, ok_e = http::header_entry_at_spill(headers, arena, ti);
        guard !tracker.has_duplicate_te && ok_e &&
            http::entry_value_spill(headers, arena, ent).trim_lws().eq_ascii_fold("chunked") else {
            return false, proxy::StreamBodyMode.FixedLength, 0;
        }
        return true, proxy::StreamBodyMode.Chunked, 0;
    }
    if has_cl {
        guard tracker.parsed_cl >= 0 else { return false, proxy::StreamBodyMode.FixedLength, 0; }
        return true, proxy::StreamBodyMode.FixedLength, tracker.parsed_cl;
    }
    return true, proxy::StreamBodyMode.FixedLength, 0;
}

inline fn header_val_has_ws_token(val: const u8[:]) -> bool {
    var tok = goose_core::make_byte_tokenizer(val, ',');
    while true {
        let item, more = goose_core::token_next(tok);
        if !more { break; }
        if item.trim_lws().eq_ascii_fold("websocket") { return true; }
    }
    return false;
}

fn is_h1_websocket_upgrade(
    headers:        const http::HeaderMap&,
    mask:           u32,
    conn_flags:     u8,
    method:         const u8[:],
    is_http10:      bool,
    body_mode:      proxy::StreamBodyMode,
    content_length: i64,
) -> bool {
    guard !is_http10 && (conn_flags & CONN_FLAG_UPGRADE) != 0 &&
        (mask & http::HDR_PRESENCE_UPGRADE) != 0 &&
        (mask & http::HDR_PRESENCE_SEC_WEBSOCKET_KEY) != 0 &&
        body_mode == proxy::StreamBodyMode.FixedLength &&
        content_length == 0 &&
        method.eq_ascii_fold("GET") else {
        return false;
    }

    var has_ws = false;
    var key_cnt = 0;
    var ver_cnt = 0;
    var key_ok = false;
    var ver_ok = false;
    for &entry in headers.entries {
        let name = http::entry_name(headers, entry);
        if name.eq_ascii_fold("upgrade") {
            if header_val_has_ws_token(http::entry_value(headers, entry)) { has_ws = true; }
        } else if name.eq_ascii_fold("sec-websocket-key") {
            key_cnt += 1;
            let k = http::entry_value(headers, entry).trim_lws();
            var decoded: u8[..24] = [];
            key_ok = k.len == dataplane::H1_WS_KEY_B64_LEN &&
                core::base64_decode(k, decoded) &&
                decoded.len == dataplane::H1_WS_KEY_RAW_LEN;
        } else if name.eq_ascii_fold("sec-websocket-version") {
            ver_cnt += 1;
            ver_ok = http::entry_value(headers, entry).trim_lws() == "13";
        }
    }
    return has_ws && key_cnt == 1 && ver_cnt == 1 && key_ok && ver_ok;
}

fn is_h1_websocket_upgrade_spill(
    headers:        const http::HeaderMap&,
    arena:          const http::OverflowArena&,
    mask:           u32,
    conn_flags:     u8,
    method:         const u8[:],
    is_http10:      bool,
    body_mode:      proxy::StreamBodyMode,
    content_length: i64,
) -> bool {
    if arena.spill_raw.len == 0 && arena.spill_entries.len == 0 {
        return is_h1_websocket_upgrade(
            headers, mask, conn_flags, method, is_http10, body_mode, content_length,
        );
    }
    guard !is_http10 && (conn_flags & CONN_FLAG_UPGRADE) != 0 &&
        (mask & http::HDR_PRESENCE_UPGRADE) != 0 &&
        (mask & http::HDR_PRESENCE_SEC_WEBSOCKET_KEY) != 0 &&
        body_mode == proxy::StreamBodyMode.FixedLength &&
        content_length == 0 &&
        method.eq_ascii_fold("GET") else {
        return false;
    }

    var has_ws = false;
    var key_cnt = 0;
    var ver_cnt = 0;
    var key_ok = false;
    var ver_ok = false;
    let total = http::header_count_spill(headers, arena);
    for idx in total {
        let entry, ok_e = http::header_entry_at_spill(headers, arena, idx);
        if !ok_e { continue; }
        let name = http::entry_name_spill(headers, arena, entry);
        let val = http::entry_value_spill(headers, arena, entry);
        if name.eq_ascii_fold("upgrade") {
            if header_val_has_ws_token(val) { has_ws = true; }
        } else if name.eq_ascii_fold("sec-websocket-key") {
            key_cnt += 1;
            let k = val.trim_lws();
            var decoded: u8[..24] = [];
            key_ok = k.len == dataplane::H1_WS_KEY_B64_LEN &&
                core::base64_decode(k, decoded) &&
                decoded.len == dataplane::H1_WS_KEY_RAW_LEN;
        } else if name.eq_ascii_fold("sec-websocket-version") {
            ver_cnt += 1;
            ver_ok = val.trim_lws() == "13";
        }
    }
    return has_ws && key_cnt == 1 && ver_cnt == 1 && key_ok && ver_ok;
}

inline fn is_valid_h1_method_token(m: const u8[:]) -> bool {
    if m == "GET" || m == "POST" || m == "HEAD" || m == "PUT" ||
        m == "DELETE" || m == "PATCH" || m == "OPTIONS" {
        return true;
    }
    return !m.eq_ascii_fold("CONNECT") && http::is_valid_header_name(m);
}

// Parses an HTTP/1.x request-line into `out_head` (RFC 9112 Section 3).
// Returns `0` on success, `414` when URI exceeds `max_uri_bytes`, or `400` on syntax error.
//
// Example:
//   req_line = "GET /api/v1?x=1 HTTP/1.1", max_uri_bytes = 8192
//   returns: 0, out_head.method = "GET", out_head.uri = "/api/v1?x=1", out_head.is_http10 = false
abortfree fn parse_h1_request_line_limited(
    req_line:      const u8[:],
    max_uri_bytes: i64,
    out_head:      dataplane::ProxyRequestHead&,
) -> i32 {
    guard req_line.len >= 14 else { return rfc::STATUS_BAD_REQUEST; }
    var sp1: i64 = -1;
    if req_line[0] == 'G' && req_line[1] == 'E' && req_line[2] == 'T' && req_line[3] == ' ' {
        sp1 = 3;
    } else if req_line[0] == 'P' && req_line[1] == 'O' && req_line[2] == 'S' &&
        req_line[3] == 'T' && req_line[4] == ' ' {
        sp1 = 4;
    } else {
        sp1 = req_line.index_of_byte(' ');
        guard sp1 > 0 && sp1 < req_line.len && sp1 <= out_head.method.cap else {
            return rfc::STATUS_BAD_REQUEST;
        }
        guard is_valid_h1_method_token(req_line[..sp1]) else { return rfc::STATUS_BAD_REQUEST; }
    }
    guard sp1 > 0 && sp1 < req_line.len else { return rfc::STATUS_BAD_REQUEST; }
    let m = req_line[..sp1];

    let rest = req_line[(sp1 + 1)..];
    let sp2_rel = rest.index_of_byte(' ');
    guard sp2_rel > 0 && sp2_rel < rest.len else { return rfc::STATUS_BAD_REQUEST; }
    let eff_uri_cap = if max_uri_bytes > 0 {
        min(max_uri_bytes, out_head.uri.cap)
    } else {
        out_head.uri.cap
    };
    guard sp2_rel <= eff_uri_cap else { return rfc::STATUS_URI_TOO_LONG; }
    let path_slice = rest[..sp2_rel];
    guard path_slice[0] == '/' && router::is_valid_match_uri(path_slice) else {
        return rfc::STATUS_BAD_REQUEST;
    }

    let ver_off = sp1 + 1 + sp2_rel + 1;
    guard req_line.len - ver_off == 8 else { return rfc::STATUS_BAD_REQUEST; }
    let proto_u64 = goose_core::read_le_u64(req_line, ver_off);
    guard proto_u64 == rfc::HTTP_VERSION_1_1_U64 || proto_u64 == rfc::HTTP_VERSION_1_0_U64 else {
        return rfc::STATUS_BAD_REQUEST;
    }
    guard out_head.method.try_set(m) && out_head.uri.try_set(path_slice) else {
        return rfc::STATUS_BAD_REQUEST;
    }
    out_head.is_http10 = (proto_u64 == rfc::HTTP_VERSION_1_0_U64);
    return 0;
}

// Parses an HTTP/1.x request-line into `out_head` (RFC 9112 Section 3).
//
// Example:
//   req_line = "GET /api/v1?x=1 HTTP/1.1"
//   returns: true, out_head.method = "GET", out_head.uri = "/api/v1?x=1", out_head.is_http10 = false
fn parse_h1_request_line_into(
    req_line: const u8[:],
    out_head: dataplane::ProxyRequestHead&,
) -> bool {
    return parse_h1_request_line_limited(req_line, out_head.uri.cap, out_head) == 0;
}

// Parses wire HTTP/1.x headers into `out_head.headers` + `out_arena` for large headers (> 4 KiB
// value or > 8 KiB total). Returns `0` on success, `431` on limit overflow, or `400` on syntax error.
//
// Example:
//   rest_headers = "Host: a\r\nCookie: <16 KiB>\r\n\r\n", max_val_bytes = 32768
//   returns: 0, headers stored in `out_head.headers` + `out_arena`
checkfree fn parse_h1_headers_spill_into(
    rest_headers:  const u8[:],
    max_val_bytes: i64,
    out_head:      dataplane::ProxyRequestHead&,
    out_arena:     http::OverflowArena&,
    tracker:       http::HeaderPresenceTracker&,
) -> i32 {
    http::reset_for_keep_alive(out_head.headers);
    http::reset_overflow_arena(out_arena);
    out_head.presence_mask = 0;
    tracker = http::HeaderPresenceTracker { .. };
    var cursor: i64 = 0;
    while cursor < rest_headers.len {
        if rest_headers[cursor] == '\r' &&
            cursor + 1 < rest_headers.len &&
            rest_headers[cursor + 1] == '\n' {
            break;
        }
        let name_len, ok_name = http::scan_header_field_name_swar(rest_headers[cursor..]);
        guard ok_name && name_len > 0 else { return rfc::STATUS_BAD_REQUEST; }
        guard name_len <= 256 else { return rfc::STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE; }
        let name_end = cursor + name_len;
        let val_start = name_end + 1;
        guard name_end >= cursor && val_start <= rest_headers.len else {
            return rfc::STATUS_BAD_REQUEST;
        }
        let hname = rest_headers[cursor..name_end];
        let val_slice = rest_headers[val_start..];
        let val_len, crlf_len, ok_val = http::scan_header_field_value_swar(val_slice);
        guard ok_val && crlf_len == 2 && val_len >= 0 && val_len <= val_slice.len else {
            return rfc::STATUS_BAD_REQUEST;
        }
        let hval = val_slice[..val_len].trim_lws();
        guard hval.len <= max_val_bytes else { return rfc::STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE; }

        let cur_idx = http::header_count_spill(out_head.headers, out_arena) as i16;
        let known_id = http::identify_known_header(hname);
        guard http::track_known_header_presence(tracker, known_id, hval, cur_idx) else {
            return rfc::STATUS_BAD_REQUEST;
        }
        out_head.presence_mask |= http::header_id_to_bit(known_id);
        guard http::append_header_spill(out_head.headers, out_arena, hname, hval) else {
            return rfc::STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE;
        }
        cursor += name_len + 1 + val_len + crlf_len;
    }
    guard cursor + 2 == rest_headers.len else { return rfc::STATUS_BAD_REQUEST; }
    out_head.headers.valid = true;
    return 0;
}

// Parses the request line and headers directly into `out_head` without intermediate copies.
//
// Example:
//   head_block = "GET /ok HTTP/1.1\r\nHost: a\r\n\r\n", start_off = 0
//   returns: ok = true, out_head.method = "GET", out_head.uri = "/ok", out_head.headers populated
fn parse_h1_head_into(
    head_block: const u8[:],
    start_off:  i64,
    out_head:   dataplane::ProxyRequestHead&,
    tracker:    http::HeaderPresenceTracker&,
) -> bool {
    let line_end = goose_core::find_crlf(head_block);
    guard line_end > 0 && line_end <= head_block.len - 2 else { return false; }
    guard parse_h1_request_line_into(head_block[..line_end], out_head) else { return false; }
    let hdr_off = line_end + 2;
    return server::parse_http1_headers_stream(
        head_block[hdr_off..], out_head, tracker, start_off + hdr_off,
    );
}

// Parses the request line and headers with fast-path SWAR and overflow spill fallback.
// Returns `0` on success, `414`, `431`, or `400` on error.
//
// Example:
//   head_block = "GET /long-uri HTTP/1.1\r\nHost: a\r\nCookie: <16 KiB>\r\n\r\n"
//   returns: 0, headers populated across `out_head.headers` and `out_arena`
checkfree fn parse_h1_head_spill_into(
    head_block:    const u8[:],
    start_off:     i64,
    max_uri_bytes: i64,
    max_val_bytes: i64,
    out_head:      dataplane::ProxyRequestHead&,
    out_arena:     http::OverflowArena&,
    tracker:       http::HeaderPresenceTracker&,
) -> i32 {
    let line_end = goose_core::find_crlf(head_block);
    guard line_end > 0 && line_end <= head_block.len - 2 else { return rfc::STATUS_BAD_REQUEST; }
    let line_rc = parse_h1_request_line_limited(head_block[..line_end], max_uri_bytes, out_head);
    guard line_rc == 0 else { return line_rc; }
    let hdr_off = line_end + 2;
    let rest_hdrs = head_block[hdr_off..];
    if rest_hdrs.len <= 8192 {
        if server::parse_http1_headers_stream(rest_hdrs, out_head, tracker, start_off + hdr_off) {
            return 0;
        }
        guard tracker.has_capacity_overflow else { return rfc::STATUS_BAD_REQUEST; }
    }
    return parse_h1_headers_spill_into(rest_hdrs, max_val_bytes, out_head, out_arena, tracker);
}

struct H1HeadCommitMeta {
    conn_flags:     u8                    = 0,
    body_mode:      proxy::StreamBodyMode = proxy::StreamBodyMode.FixedLength,
    content_length: i64                   = 0,
    continue_100:   bool                  = false,
    is_ws:          bool                  = false,
    is_tls:         bool                  = false,
    head_end:       i64                   = 0,
}

fn commit_parsed_h1_head_meta(
    meta:            const H1HeadCommitMeta&,
    client_ip:       const u8[:],
    out_head:        dataplane::ProxyRequestHead&,
    out_body_offset: i64&,
) -> i32 {
    let scheme_str: const u8[:] = if meta.is_tls { "https" } else { "http" };
    guard out_head.scheme.try_set(scheme_str) &&
        out_head.client_ip.try_set(client_ip) else {
        dataplane::reset_proxy_request_head(out_head);
        out_head.error_status = rfc::STATUS_BAD_REQUEST;
        return dataplane::H1_PARSE_ERROR;
    }

    let has_close = (meta.conn_flags & CONN_FLAG_CLOSE) != 0;
    let has_ka = (meta.conn_flags & CONN_FLAG_KEEP_ALIVE) != 0;
    out_head.body_mode = meta.body_mode;
    out_head.content_length = meta.content_length;
    out_head.keep_alive = if out_head.is_http10 { !has_close && has_ka } else { !has_close };
    out_head.expect_continue = meta.continue_100;
    out_head.is_ws_upgrade = meta.is_ws;
    out_body_offset = meta.head_end;
    return dataplane::H1_PARSE_OK;
}

fn commit_parsed_h1_head(
    mask:            u32,
    conn_flags:      u8,
    body_mode:       proxy::StreamBodyMode,
    content_length:  i64,
    continue_100:    bool,
    client_ip:       const u8[:],
    is_tls:          bool,
    head_end:        i64,
    out_head:        dataplane::ProxyRequestHead&,
    out_body_offset: i64&,
) -> i32 {
    let is_ws = is_h1_websocket_upgrade(
        out_head.headers, mask, conn_flags, out_head.method[..],
        out_head.is_http10, body_mode, content_length,
    );
    let meta = H1HeadCommitMeta {
        conn_flags:     conn_flags,
        body_mode:      body_mode,
        content_length: content_length,
        continue_100:   continue_100,
        is_ws:          is_ws,
        is_tls:         is_tls,
        head_end:       head_end,
    };
    return commit_parsed_h1_head_meta(meta, client_ip, out_head, out_body_offset);
}
