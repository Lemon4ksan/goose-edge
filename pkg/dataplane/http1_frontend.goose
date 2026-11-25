// SPDX-License-Identifier: Apache-2.0

// HTTP/1.x request-head framing parser and RFC 9112 / 9110 / 6455 smuggling validator.
namespace dataplane;

struct H1RequestParseTmp {
    method:        u8[..16]        = [],
    url:           u8[..2048]      = [],
    is_http10:     bool            = false,
    headers:       http::HeaderMap = http::HeaderMap { .. },
    presence_mask: u32             = 0,
}

struct H1ExpectPolicy {
    ok:           bool = true,
    continue_100: bool = false,
}

fn has_bare_lf_or_cr(s: const u8[:]) -> bool {
    var prev_cr = false;
    for b in s {
        if b == '\n' {
            if !prev_cr { return true; }
            prev_cr = false;
            continue;
        }
        if prev_cr { return true; }
        prev_cr = (b == '\r');
    }
    return false;
}

fn skip_leading_h1_crlf(raw: const u8[:]) -> i64, i32, i32 {
    guard raw.len > 0 else { return 0, H1_PARSE_INCOMPLETE, 0; }
    guard raw[0] != ' ' && raw[0] != '\t' && raw[0] != '\n' else {
        return 0, H1_PARSE_ERROR, rfc::STATUS_BAD_REQUEST;
    }
    guard raw[0] == '\r' else { return 0, H1_PARSE_OK, 0; }
    guard raw.len > 1 else { return 0, H1_PARSE_INCOMPLETE, 0; }
    guard raw[1] == '\n' else { return 0, H1_PARSE_ERROR, rfc::STATUS_BAD_REQUEST; }
    guard raw.len > 2 else { return 0, H1_PARSE_INCOMPLETE, 0; }
    let b2 = raw[2];
    guard b2 != '\r' && b2 != '\n' && b2 != ' ' && b2 != '\t' else {
        return 0, H1_PARSE_ERROR, rfc::STATUS_BAD_REQUEST;
    }
    return 2, H1_PARSE_OK, 0;
}

fn locate_h1_request_head(raw: const u8[:], max_hdr: i64) -> i64, i64, i32, i32 {
    let start_off, pre_st, pre_err = skip_leading_h1_crlf(raw);
    guard pre_st == H1_PARSE_OK else { return 0, -1, pre_st, pre_err; }

    let active = raw[start_off..];
    let hdr_rel = core::fast_find_crlfcrlf(active);
    let measured = if hdr_rel >= 0 { core::add_sat_i64(hdr_rel, H1_CRLF_TERM_LEN) } else { active.len };
    if measured > max_hdr {
        return 0, -1, H1_PARSE_ERROR, rfc::STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE;
    }
    let scan_slice = if hdr_rel >= 0 { active[..measured] } else { active };
    if has_bare_lf_or_cr(scan_slice) {
        return 0, -1, H1_PARSE_ERROR, rfc::STATUS_BAD_REQUEST;
    }
    guard hdr_rel >= 0 else { return 0, -1, H1_PARSE_INCOMPLETE, 0; }
    return start_off, hdr_rel, H1_PARSE_OK, 0;
}

// Extracts and validates the single `Host` header value from `headers` (RFC 9112 Section 3.2).
//
// Example:
//   headers = [Host: Example.COM:8080], mask = HDR_PRESENCE_HOST, is_http10 = false
//   returns: true, out_host = "Example.COM:8080"
fn extract_validated_h1_host(
    headers:   const http::HeaderMap&,
    mask:      u32,
    is_http10: bool,
    out_host:  u8[..264]&,
) -> bool {
    var committed = false;
    defer if !committed { out_host.clear(); };
    out_host.clear();

    if (mask & http::HDR_PRESENCE_HOST) == 0 {
        committed = is_http10;
        return is_http10;
    }
    for &entry in headers.entries {
        if !http::entry_name(headers, entry).eq_ascii_fold("host") {
            continue;
        }
        let raw_host = http::entry_value(headers, entry).trim_lws();
        guard raw_host.len > 0 && raw_host.len <= out_host.cap else { return false; }
        guard server::validate_host_header_structure(raw_host) else { return false; }
        var norm_chk: u8[..255] = [];
        guard router::normalize_host_header(raw_host, norm_chk) else { return false; }
        guard out_host.try_set(raw_host) else { return false; }
        committed = true;
        return true;
    }
    return false;
}

fn validate_h1_expect_headers(
    headers:   const http::HeaderMap&,
    mask:      u32,
    is_http10: bool,
) -> H1ExpectPolicy {
    if (mask & http::HDR_PRESENCE_EXPECT) == 0 {
        return H1ExpectPolicy { ok: true, continue_100: false };
    }
    for &entry in headers.entries {
        if !http::entry_name(headers, entry).eq_ascii_fold("expect") {
            continue;
        }
        let val = http::entry_value(headers, entry).trim_lws();
        guard val.eq_ascii_fold("100-continue") else {
            return H1ExpectPolicy { ok: false, continue_100: false };
        }
    }
    return H1ExpectPolicy { ok: true, continue_100: !is_http10 };
}

const PROTECTED_CONN_HEADERS: const u8[:][4] = [
    "content-length",
    "transfer-encoding",
    "host",
    "max-forwards",
];

fn has_valid_chunked_te_header(headers: const http::HeaderMap&) -> bool {
    var te_cnt: i64 = 0;
    for &entry in headers.entries {
        if !http::entry_name(headers, entry).eq_ascii_fold("transfer-encoding") {
            continue;
        }
        te_cnt = core::add_sat_i64(te_cnt, 1);
        let te_val = http::entry_value(headers, entry).trim_lws();
        guard te_cnt == 1 && te_val.eq_ascii_fold("chunked") else { return false; }
    }
    return te_cnt == 1;
}

fn validate_h1_framing_headers(
    headers:   const http::HeaderMap&,
    mask:      u32,
    is_http10: bool,
    parsed_cl: i64,
) -> bool, proxy::StreamBodyMode, i64 {
    let has_te = (mask & http::HDR_PRESENCE_TRANSFER_ENCODING) != 0;
    let has_cl = (mask & http::HDR_PRESENCE_CONTENT_LENGTH) != 0;
    guard !(has_te && has_cl) && !(has_te && is_http10) else {
        return false, proxy::StreamBodyMode.FixedLength, 0;
    }
    for hdr_name in PROTECTED_CONN_HEADERS {
        guard !http::is_token_in_connection_header_map(headers, hdr_name) else {
            return false, proxy::StreamBodyMode.FixedLength, 0;
        }
    }
    if has_te {
        guard has_valid_chunked_te_header(headers) else {
            return false, proxy::StreamBodyMode.FixedLength, 0;
        }
        return true, proxy::StreamBodyMode.Chunked, 0;
    }
    if has_cl {
        guard parsed_cl >= 0 else { return false, proxy::StreamBodyMode.FixedLength, 0; }
        return true, proxy::StreamBodyMode.FixedLength, parsed_cl;
    }
    return true, proxy::StreamBodyMode.FixedLength, 0;
}

fn has_ws_upgrade_token(headers: const http::HeaderMap&) -> bool {
    for &entry in headers.entries {
        if !http::entry_name(headers, entry).eq_ascii_fold("upgrade") {
            continue;
        }
        var tok = core::make_byte_tokenizer(http::entry_value(headers, entry), ',');
        while true {
            let item, more = core::token_next(tok);
            if !more { break; }
            if item.trim_lws().eq_ascii_fold("websocket") {
                return true;
            }
        }
    }
    return false;
}

fn is_h1_websocket_upgrade(
    headers:        const http::HeaderMap&,
    method:         const u8[:],
    is_http10:      bool,
    body_mode:      proxy::StreamBodyMode,
    content_length: i64,
) -> bool {
    guard !is_http10 && method.eq_ascii_fold("GET") else { return false; }
    guard body_mode == proxy::StreamBodyMode.FixedLength && content_length == 0 else { return false; }
    guard http::is_token_in_connection_header_map(headers, "upgrade") else { return false; }
    guard has_ws_upgrade_token(headers) else { return false; }

    var key_cnt: i64 = 0;
    var ver_cnt: i64 = 0;
    var key_ok = false;
    var ver_ok = false;
    for &entry in headers.entries {
        let name = http::entry_name(headers, entry);
        if name.eq_ascii_fold("sec-websocket-key") {
            key_cnt = core::add_sat_i64(key_cnt, 1);
            let k = http::entry_value(headers, entry).trim_lws();
            var decoded: u8[..24] = [];
            key_ok = k.len == H1_WS_KEY_B64_LEN &&
                core::base64_decode(k, decoded) &&
                decoded.len == H1_WS_KEY_RAW_LEN;
        } else if name.eq_ascii_fold("sec-websocket-version") {
            ver_cnt = core::add_sat_i64(ver_cnt, 1);
            ver_ok = http::entry_value(headers, entry).trim_lws() == "13";
        }
    }
    return key_cnt == 1 && ver_cnt == 1 && key_ok && ver_ok;
}

// Parses the request line and headers of a raw HTTP/1.x header block into `tmp` and `tracker`.
//
// Example:
//   head_block = "GET /ok HTTP/1.1\r\nHost: a\r\n\r\n", start_off = 0
//   returns: ok = true, tmp.method = "GET", tmp.url = "/ok"
fn parse_h1_tmp_block(
    head_block: const u8[:],
    start_off:  i64,
    tmp:        H1RequestParseTmp&,
    tracker:    http::HeaderPresenceTracker&,
) -> bool {
    let line_end = core::find_crlf(head_block);
    guard line_end > 0 else { return false; }
    let req_line = head_block[..line_end];
    guard !req_line.contains_byte('\n') && !req_line.contains_byte('\r') else { return false; }
    guard server::parse_http1_request_line(req_line, tmp, server::RequestTargetMode.OriginOnly) else {
        return false;
    }
    guard !tmp.method[..].eq_ascii_fold("CONNECT") &&
          tmp.url.len > 0 &&
          tmp.url[0] == '/' else {
        return false;
    }
    let hdr_off = core::add_sat_i64(line_end, 2);
    let abs_off = core::add_sat_i64(start_off, hdr_off);
    return server::parse_http1_headers_stream(head_block[hdr_off..], tmp, tracker, abs_off);
}

fn commit_parsed_h1_head(
    tmp:             const H1RequestParseTmp&,
    body_mode:       proxy::StreamBodyMode,
    content_length:  i64,
    continue_100:    bool,
    client_ip:       const u8[:],
    is_tls:          bool,
    head_end:        i64,
    out_head:        ProxyRequestHead&,
    out_body_offset: i64&,
) -> i32 {
    let scheme_str: const u8[:] = if is_tls { "https" } else { "http" };
    guard out_head.method.try_set(tmp.method[..]) &&
          out_head.uri.try_set(tmp.url[..]) &&
          out_head.scheme.try_set(scheme_str) &&
          out_head.client_ip.try_set(client_ip) else {
        reset_proxy_request_head(out_head);
        out_head.error_status = rfc::STATUS_BAD_REQUEST;
        return H1_PARSE_ERROR;
    }

    let has_close = http::is_token_in_connection_header_map(tmp.headers, "close");
    let has_ka = http::is_token_in_connection_header_map(tmp.headers, "keep-alive");
    out_head.headers = tmp.headers;
    out_head.body_mode = body_mode;
    out_head.content_length = content_length;
    out_head.is_http10 = tmp.is_http10;
    out_head.keep_alive = if tmp.is_http10 { !has_close && has_ka } else { !has_close };
    out_head.expect_continue = continue_100;
    out_head.is_ws_upgrade = is_h1_websocket_upgrade(
        tmp.headers, out_head.method[..], tmp.is_http10, body_mode, content_length,
    );
    out_body_offset = head_end;
    return H1_PARSE_OK;
}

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
    let start_off, hdr_rel, loc_st, loc_err = locate_h1_request_head(raw, eff_max);
    guard loc_st == H1_PARSE_OK else {
        if loc_st == H1_PARSE_ERROR {
            out_head.error_status = loc_err;
        }
        return loc_st;
    }

    let head_end = core::add_sat_i64(start_off, core::add_sat_i64(hdr_rel, H1_CRLF_TERM_LEN));
    var tmp = H1RequestParseTmp { .. };
    var tracker = http::HeaderPresenceTracker { .. };
    guard parse_h1_tmp_block(raw[start_off..head_end], start_off, tmp, tracker) else {
        out_head.error_status = rfc::STATUS_BAD_REQUEST;
        return H1_PARSE_ERROR;
    }
    let ok_frame, body_mode, content_length = validate_h1_framing_headers(
        tmp.headers, tracker.mask, tmp.is_http10, tracker.parsed_cl,
    );
    guard ok_frame && extract_validated_h1_host(tmp.headers, tracker.mask, tmp.is_http10, out_head.host) else {
        out_head.error_status = rfc::STATUS_BAD_REQUEST;
        return H1_PARSE_ERROR;
    }
    let exp = validate_h1_expect_headers(tmp.headers, tracker.mask, tmp.is_http10);
    guard exp.ok else {
        reset_proxy_request_head(out_head);
        out_head.error_status = rfc::STATUS_EXPECTATION_FAILED;
        return H1_PARSE_ERROR;
    }
    return commit_parsed_h1_head(
        tmp, body_mode, content_length, exp.continue_100, client_ip, is_tls, head_end, out_head, out_body_offset,
    );
}
