// SPDX-License-Identifier: Apache-2.0

// Public HTTP/1.x request-head framing parser for goose-edge.
namespace dataplane;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import config.config;
import .types;
import .http1_parse_internal;

namespace http = wing_http;
namespace rfc = wing_rfc;

// Parses and validates an HTTP/1.x request head from `raw` without consuming message body bytes.
// Returns `1` on complete head, `0` when more bytes are needed, or `-1` on framing/RFC violations
// (`out_head.error_status` holds `431`, `417`, or `400`). Transactional: resets outputs on non-1 return.
//
// Example:
//   raw = "GET /app HTTP/1.1\r\nHost: example.com\r\n\r\n", max_header_bytes = 8192
//   returns: 1, out_body_offset = 40, out_head.method = "GET", out_head.keep_alive = true
fn parse_http1_request_head(
    raw:              const u8[:],
    max_header_bytes: i64,
    client_ip:        const u8[:],
    is_tls:           bool,
    out_head:         ProxyRequestHead&,
    out_body_offset:  i64&,
) -> i32 {
    reset_proxy_request_head(out_head);
    out_body_offset = 0;

    let eff_max = if max_header_bytes > 0 {
        min(max_header_bytes, config::MAX_HEADER_BYTES_LIMIT)
    } else {
        config::MAX_HEADER_BYTES_LIMIT
    };
    let start_off, hdr_rel, loc_st, loc_err = dataplane_internal::locate_h1_request_head(
        raw, eff_max,
    );
    guard loc_st == H1_PARSE_OK else {
        if loc_st == H1_PARSE_ERROR {
            out_head.error_status = loc_err;
        }
        return loc_st;
    }

    let head_end = start_off + hdr_rel + H1_CRLF_TERM_LEN;
    guard start_off >= 0 && head_end >= start_off && head_end <= raw.len else {
        out_head.error_status = rfc::STATUS_BAD_REQUEST;
        return H1_PARSE_ERROR;
    }
    var committed = false;
    var err_status = rfc::STATUS_BAD_REQUEST;
    defer if !committed {
        reset_proxy_request_head(out_head);
        out_head.error_status = err_status;
    };
    var tracker = http::HeaderPresenceTracker { .. };
    guard dataplane_internal::parse_h1_head_into(
        raw[start_off..head_end], start_off, out_head, tracker,
    ) else { return H1_PARSE_ERROR; }
    let conn_flags = dataplane_internal::scan_h1_connection_flags(out_head.headers, tracker.mask);
    let ok_frame, body_mode, content_length = dataplane_internal::validate_h1_framing_headers(
        out_head.headers, tracker, conn_flags, out_head.is_http10,
    );
    guard ok_frame &&
        dataplane_internal::extract_validated_h1_host(
            out_head.headers, tracker, out_head.is_http10, out_head.host, out_head.norm_host,
        ) else { return H1_PARSE_ERROR; }
    let ok_exp, continue_100 = dataplane_internal::validate_h1_expect_headers(
        out_head.headers, tracker.mask, out_head.is_http10,
    );
    guard ok_exp else {
        err_status = rfc::STATUS_EXPECTATION_FAILED;
        return H1_PARSE_ERROR;
    }
    committed = true;
    return dataplane_internal::commit_parsed_h1_head(
        tracker.mask, conn_flags, body_mode, content_length, continue_100,
        client_ip, is_tls, head_end, out_head, out_body_offset,
    );
}

// Parses and validates an HTTP/1.x request head from `raw`, spilling oversized headers (> 4 KiB
// single value or > 8 KiB total, up to 64 KiB) into `out_arena`.
// Returns `1` on complete head, `0` when more bytes are needed, or `-1` on framing/limit errors
// (`out_head.error_status` holds `414`, `431`, `417`, or `400`). Transactional on non-1 return.
//
// Example:
//   raw = "GET /app HTTP/1.1\r\nHost: example.com\r\nCookie: <16 KiB>\r\n\r\n", max_header_bytes = 32768
//   returns: 1, out_head populated, large headers spilled to `out_arena`
checkfree fn parse_http1_request_head_spill(
    raw:                  const u8[:],
    max_header_bytes:     i64,
    client_ip:            const u8[:],
    is_tls:               bool,
    out_head:             ProxyRequestHead&,
    out_arena:            http::OverflowArena&,
    out_body_offset:      i64&,
    max_uri_bytes:        i64 = 8192,
    max_header_val_bytes: i64 = 32768,
) -> i32 {
    reset_proxy_request_head(out_head);
    http::reset_overflow_arena(out_arena);
    out_body_offset = 0;

    let eff_max = if max_header_bytes > 0 {
        min(max_header_bytes, config::MAX_HEADER_BYTES_LIMIT)
    } else {
        config::MAX_HEADER_BYTES_LIMIT
    };
    let start_off, hdr_rel, loc_st, loc_err = dataplane_internal::locate_h1_request_head(
        raw, eff_max,
    );
    guard loc_st == H1_PARSE_OK else {
        if loc_st == H1_PARSE_ERROR {
            out_head.error_status = loc_err;
        }
        return loc_st;
    }

    let head_end = start_off + hdr_rel + H1_CRLF_TERM_LEN;
    guard start_off >= 0 && head_end >= start_off && head_end <= raw.len else {
        out_head.error_status = rfc::STATUS_BAD_REQUEST;
        return H1_PARSE_ERROR;
    }
    var committed = false;
    var err_status = rfc::STATUS_BAD_REQUEST;
    defer if !committed {
        reset_proxy_request_head(out_head);
        http::reset_overflow_arena(out_arena);
        out_head.error_status = err_status;
    };
    let eff_val_max = if max_header_val_bytes > 0 { max_header_val_bytes } else { 32768 };
    var tracker = http::HeaderPresenceTracker { .. };
    let head_rc = dataplane_internal::parse_h1_head_spill_into(
        raw[start_off..head_end], start_off, max_uri_bytes, eff_val_max,
        out_head, out_arena, tracker,
    );
    guard head_rc == 0 else {
        err_status = head_rc;
        return H1_PARSE_ERROR;
    }
    let conn_flags = dataplane_internal::scan_h1_connection_flags_spill(
        out_head.headers, out_arena, tracker.mask,
    );
    let ok_frame, body_mode, content_length = dataplane_internal::validate_h1_framing_headers_spill(
        out_head.headers, out_arena, tracker, conn_flags, out_head.is_http10,
    );
    guard ok_frame &&
        dataplane_internal::extract_validated_h1_host_spill(
            out_head.headers, out_arena, tracker, out_head.is_http10,
            out_head.host, out_head.norm_host,
        ) else {
            return H1_PARSE_ERROR;
        }
    let ok_exp, continue_100 = dataplane_internal::validate_h1_expect_headers_spill(
        out_head.headers, out_arena, tracker.mask, out_head.is_http10,
    );
    guard ok_exp else {
        err_status = rfc::STATUS_EXPECTATION_FAILED;
        return H1_PARSE_ERROR;
    }
    let is_ws = dataplane_internal::is_h1_websocket_upgrade_spill(
        out_head.headers, out_arena, tracker.mask, conn_flags, out_head.method[..],
        out_head.is_http10, body_mode, content_length,
    );
    let meta = dataplane_internal::H1HeadCommitMeta {
        conn_flags:     conn_flags,
        body_mode:      body_mode,
        content_length: content_length,
        continue_100:   continue_100,
        is_ws:          is_ws,
        is_tls:         is_tls,
        head_end:       head_end,
    };
    committed = true;
    return dataplane_internal::commit_parsed_h1_head_meta(
        meta, client_ip, out_head, out_body_offset,
    );
}
