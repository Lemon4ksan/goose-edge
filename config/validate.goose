// SPDX-License-Identifier: Apache-2.0

// Strict semantic and security validation facade for goose-edge configuration.
namespace config;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import .types;
import .validate_listeners_internal;
import .validate_control_acme_internal;
import .validate_pools_internal;
import .validate_routes_runtime_internal;

namespace core = wing_core;

// Validates semantic invariants, cross-references, and security bounds on `cfg`.
checkfree fn validate_config(cfg: const EdgeConfig&) -> bool {
    guard config_internal::validate_listeners(cfg) else { return false; }
    guard config_internal::validate_control(cfg.control) else { return false; }
    guard config_internal::validate_acme(cfg.acme, cfg.extra_acme_domains[..]) else {
        return false;
    }
    guard config_internal::validate_pools(cfg.pools[..]) else { return false; }
    guard config_internal::validate_tcp_listeners_and_routes(cfg) else { return false; }
    guard config_internal::validate_runtime(cfg.runtime) else { return false; }
    return true;
}

// Parses a comma-separated list of ACME domains into `out_domains`.
// Trims HTTP LWS around segments, rejects empty or invalid domains and > 32 inline entries,
// and clears `out_domains` on entry and failure.
//
// Example:
//   raw = "one.example.com, two.example.com"
//   returns: true, out_domains = ["one.example.com", "two.example.com"]
fn parse_acme_domains_csv(raw: const u8[:], out_domains: u8[..255][..32]&) -> bool {
    out_domains.clear();
    var committed = false;
    defer if !committed { out_domains.clear(); };

    var tok = goose_core::make_byte_tokenizer(raw, ',');
    while true {
        let part, has_next = goose_core::token_next(tok);
        if !has_next { break; }
        let dom = part.trim_lws();
        guard dom.len > 0 && config_internal::is_valid_acme_domain(dom) else { return false; }
        var item: u8[..255] = [];
        guard item.try_set(dom) else { return false; }
        guard out_domains.len < MAX_INLINE_ACME_DOMAINS && out_domains.try_push(item) else {
            return false;
        }
    }
    guard out_domains.len > 0 else { return false; }
    committed = true;
    return true;
}

// Parses up to `MAX_ACME_DOMAINS` comma-separated ACME domains into `out_inline` (first 32)
// and `out_extra` (overflow). Clears both outputs on entry and on any validation error.
//
// Example:
//   raw = "one.example.com, two.example.com"
//   returns: true, out_inline = ["one.example.com", "two.example.com"], out_extra = []
fn parse_acme_domains_csv_all(
    raw:        const u8[:],
    out_inline: u8[..255][..32]&,
    out_extra:  u8[..255][>..<]&,
) -> bool {
    out_inline.clear();
    out_extra.clear();
    var committed = false;
    defer if !committed {
        out_inline.clear();
        out_extra.clear();
    };

    var tok = goose_core::make_byte_tokenizer(raw, ',');
    while true {
        let part, has_next = goose_core::token_next(tok);
        if !has_next { break; }
        let dom = part.trim_lws();
        guard dom.len > 0 && config_internal::is_valid_acme_domain(dom) else { return false; }
        var item: u8[..255] = [];
        guard item.try_set(dom) else { return false; }
        if out_inline.len < MAX_INLINE_ACME_DOMAINS {
            guard out_inline.try_push(item) else { return false; }
        } else {
            guard out_inline.len + out_extra.len < MAX_ACME_DOMAINS else { return false; }
            out_extra.push(item);
        }
    }
    guard out_inline.len > 0 else { return false; }
    committed = true;
    return true;
}
