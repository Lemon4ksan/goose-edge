// SPDX-License-Identifier: Apache-2.0

// Strict semantic and security validation facade for goose-edge configuration.
namespace config;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.3.0";
import .types;
import .validate_internal;

namespace core = wing_core;

// Validates semantic invariants, cross-references, and security bounds on `cfg`.
fn validate_config(cfg: const EdgeConfig&) -> bool {
    guard config_internal::validate_listeners(cfg.listeners[..], cfg.acme) else { return false; }
    guard config_internal::validate_control(cfg.control) else { return false; }
    guard config_internal::validate_acme(cfg.acme) else { return false; }
    guard config_internal::validate_pools(cfg.pools[..]) else { return false; }
    guard config_internal::validate_tcp_listeners_and_routes(cfg) else { return false; }
    guard config_internal::validate_runtime(cfg.runtime) else { return false; }
    return true;
}

// Parses a comma-separated list of ACME domains into `out_domains`.
// Trims HTTP LWS around segments, rejects empty or invalid domains and > `MAX_ACME_DOMAINS`,
// and clears `out_domains` on entry and failure.
//
// Example:
//   raw = "one.example.com, two.example.com"
//   returns: true, out_domains = ["one.example.com", "two.example.com"]
fn parse_acme_domains_csv(raw: const u8[:], out_domains: u8[..255][..32]&) -> bool {
    out_domains.clear();
    var committed = false;
    defer if !committed { out_domains.clear(); };

    var tok = core::make_byte_tokenizer(raw, ',');
    while true {
        let part, has_next = core::token_next(tok);
        if !has_next { break; }
        let dom = part.trim_lws();
        guard dom.len > 0 && config_internal::is_valid_acme_domain(dom) else { return false; }
        var item: u8[..255] = [];
        guard item.try_set(dom) else { return false; }
        guard out_domains.len < MAX_ACME_DOMAINS && out_domains.try_push(item) else {
            return false;
        }
    }
    guard out_domains.len > 0 else { return false; }
    committed = true;
    return true;
}
