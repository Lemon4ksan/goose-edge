// SPDX-License-Identifier: Apache-2.0

// Protocol-neutral request head, core action enum, decision container, and state resetters.
namespace dataplane;

namespace http = wing_http;
namespace proxy = wing_proxy;

const H1_PARSE_OK:         i32 = 1;
const H1_PARSE_INCOMPLETE: i32 = 0;
const H1_PARSE_ERROR:      i32 = -1;

const H1_CRLF_TERM_LEN:  i64 = 4;
const H1_WS_KEY_B64_LEN: i64 = 24;
const H1_WS_KEY_RAW_LEN: i64 = 16;

const DEFAULT_RETRY_AFTER_SEC:   u64 = 1;
const NS_PER_SECOND:             u64 = 1000000000;
const MAX_PROXY_V2_HEADER_BYTES: i64 = 4096;

enum ResponseEncoding {
    Identity,
    Gzip,
    Brotli,
    Zstd,
}

enum ProxyV2ParseStatus {
    Ok,
    NeedMore,
    Invalid,
}

enum ProxyV2Command {
    Local,
    Proxy,
}

struct ProxyV2Header {
    command:  ProxyV2Command = ProxyV2Command.Local,
    has_addr: bool           = false,
    src_ip:   u8[..64]       = [],
    dst_ip:   u8[..64]       = [],
    src_port: u16            = 0,
    dst_port: u16            = 0,
    consumed: i64            = 0,
}

struct ProxyRequestHead {
    method:          u8[..16]              = [],
    uri:             u8[..8192]            = [],
    host:            u8[..264]             = [],
    norm_host:       u8[..255]             = [],
    tls_sni:         u8[..255]             = [],
    scheme:          u8[..16]              = "http",
    client_ip:       u8[..64]              = [],
    headers:         http::HeaderMap       = http::HeaderMap { .. },
    presence_mask:   u32                   = 0,
    body_mode:       proxy::StreamBodyMode = proxy::StreamBodyMode.FixedLength,
    content_length:  i64                   = 0,
    keep_alive:      bool                  = true,
    is_ws_upgrade:   bool                  = false,
    is_http10:       bool                  = false,
    expect_continue: bool                  = false,
    error_status:    i32                   = 0,
}

enum CoreAction {
    ServeAcme,
    RedirectHttps,
    RespondError,
    ForwardUpstream,
}

root struct CoreDecision {
    action:              CoreAction       = CoreAction.RespondError,
    status_code:         i32              = 500,
    pool_idx:            i32              = -1,
    target_idx:          i32              = -1,
    route_idx:           i32              = -1,
    response_headers:    http::HeaderMap  = http::HeaderMap { .. },
    response_body:       u8[>..]          = [],
    response_wire:       u8[>..]          = [],
    upstream_head:       u8[>..]          = [],
    allow_retry_connect: bool             = false,
    disable_buffering:   bool             = false,
    is_ws_upgrade:       bool             = false,
    preferred_encoding:  ResponseEncoding = ResponseEncoding.Identity,
}

// Clears `head` to protocol-neutral defaults for keep-alive reuse.
fn reset_proxy_request_head(head: ProxyRequestHead&) {
    head.method.clear();
    head.uri.clear();
    head.host.clear();
    head.norm_host.clear();
    head.tls_sni.clear();
    let _ = head.scheme.try_set("http");
    head.client_ip.clear();
    http::reset_for_keep_alive(head.headers);
    head.presence_mask = 0;
    head.body_mode = proxy::StreamBodyMode.FixedLength;
    head.content_length = 0;
    head.keep_alive = true;
    head.is_ws_upgrade = false;
    head.is_http10 = false;
    head.expect_continue = false;
    head.error_status = 0;
}

// Clears `dec` to initial state for reuse.
fn reset_core_decision(dec: CoreDecision&) {
    dec.action = CoreAction.RespondError;
    dec.status_code = 500;
    dec.pool_idx = -1;
    dec.target_idx = -1;
    dec.route_idx = -1;
    if dec.response_headers.entries.len > 0 {
        http::reset_for_keep_alive(dec.response_headers);
    }
    dec.response_body.clear();
    dec.response_wire.clear();
    dec.upstream_head.clear();
    dec.allow_retry_connect = false;
    dec.disable_buffering = false;
    dec.is_ws_upgrade = false;
    dec.preferred_encoding = ResponseEncoding.Identity;
}
