// SPDX-License-Identifier: Apache-2.0

// Bounded zero-allocation JSON parser facade for goose-edge configuration.
namespace config;

import std;
import json;
import wing from "github.com/Lemon4ksan/goose-wing@v0.5.0";
import .types;
import .parse_listeners_internal;
import .parse_control_acme_internal;
import .parse_pools_internal;
import .parse_routes_runtime_internal;

// Parses a top-level JSON member inside the root configuration object.
//
// Example:
//   key = "runtime"
//   returns: mutates `out.runtime` via `parse_runtime_obj`
inline fn parse_root_member(
    key:     const u8[:],
    r:       json::Reader&,
    out:     EdgeConfig&,
    had_err: bool&,
) {
    if key == "listeners" {
        config_internal::parse_listeners_arr(r, out, had_err);
    } else if key == "sni_passthrough" {
        config_internal::parse_sni_passthrough_arr(r, "", out, had_err);
    } else if key == "control" {
        config_internal::parse_control_obj(r, out.control, had_err);
    } else if key == "acme" {
        config_internal::parse_acme_obj(r, out, had_err);
    } else if key == "pools" {
        config_internal::parse_pools_arr(r, out, had_err);
    } else if key == "routes" {
        config_internal::parse_routes_arr(r, out, had_err);
    } else if key == "runtime" {
        config_internal::parse_runtime_obj(r, out.runtime, had_err);
    } else {
        json::skip(r);
    }
}

// Parses a JSON gateway configuration document into `out`.
// Resets `out` on entry and zeroizes/resets `out` on any parse error.
//
// Example:
//   raw = "{\"listeners\":[...],\"control\":{...},\"pools\":[...],\"routes\":[...]}"
//   returns: true (populates `out`)
fn parse_config_json(raw: const u8[:], out: EdgeConfig&) -> bool {
    reset_edge_config(out);
    guard raw.len > 0 && raw.validate_utf8() else { return false; }
    var reader = json::reader(raw);
    guard json::peek(reader) == '{' else { return false; }

    var committed = false;
    defer if !committed { reset_edge_config(out); };

    var had_err = false;
    json::each_member(reader) { key =>
        parse_root_member(key, reader, out, had_err);
    };
    guard json::finish(reader) && !had_err else { return false; }
    committed = true;
    return true;
}
