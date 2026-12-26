// SPDX-License-Identifier: Apache-2.0

// Internal JSON primitive readers for goose-edge configuration.
namespace config_internal;

import std;
import json;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import wing from "github.com/Lemon4ksan/goose-wing@v0.7.0";
import .types;

namespace core = wing_core;

fn read_json_str<B>(r: json::Reader&, dst: B&, had_err: bool&) {
    guard json::peek(r) == '"' else {
        json::skip(r);
        had_err = true;
        return;
    }
    if !goose_core::read_json_string_into(r, dst) {
        had_err = true;
    }
}

fn read_json_bool_val(r: json::Reader&, had_err: bool&) -> bool {
    let c = json::peek(r);
    guard c == 't' || c == 'f' else {
        json::skip(r);
        had_err = true;
        return false;
    }
    let v = json::read_bool(r);
    if r.error.len > 0 { had_err = true; }
    return v;
}

fn read_json_i64_bounded(r: json::Reader&, min_v: i64, max_v: i64, had_err: bool&) -> i64 {
    let c = json::peek(r);
    guard c == '-' || goose_core::is_ascii_digit(c) else {
        json::skip(r);
        had_err = true;
        return 0;
    }
    let v = json::read_int(r);
    if r.error.len > 0 || v < min_v || v > max_v {
        had_err = true;
        return 0;
    }
    return v;
}
