// SPDX-License-Identifier: Apache-2.0

// Public router package facade and consistent-hash key extraction for goose-edge.
namespace router;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import config from "../config";
import .matcher;

fn copy_hash_key(val: const u8[:], out_key: u8[..256]&) -> bool {
    guard val.len > 0 else { return false; }
    guard out_key.try_set(val) else {
        out_key.clear();
        return false;
    }
    return true;
}

// Extracts query parameter `param` from `uri` into `out_key`. Clears `out_key` on miss.
//
// Example:
//   param = "shard", uri = "/items?shard=s3"
//   returns: true, out_key = "s3"
fn extract_query_hash_key(param: const u8[:], uri: const u8[:], out_key: u8[..256]&) -> bool {
    guard param.len > 0 else { return false; }
    let _, raw_query, has_query = uri.split_once_byte('?');
    guard has_query && raw_query.len > 0 else { return false; }
    let m = core::get_query_param_fast(raw_query, param, out_key);
    guard m == core::QueryParamMatch.Value && out_key.len > 0 else {
        out_key.clear();
        return false;
    }
    return true;
}

// Extracts the normalized path (before `?` or `#`) from `uri` into `out_key`.
//
// Example:
//   uri = "/v1/users?page=2"
//   returns: true, out_key = "/v1/users"
fn extract_path_hash_key(uri: const u8[:], out_key: u8[..256]&) -> bool {
    let path_only, _, _ = uri.split_once_byte('?');
    let clean_path, _, _ = path_only.split_once_byte('#');
    return copy_hash_key(clean_path, out_key);
}

// Extracts a consistent-hash routing key from `client_ip`, `uri`, or `headers`
// according to `spec`. Clears `out_key` and returns `false` when missing or empty.
//
// Example:
//   spec = { kind: Query, param: "shard" }, uri = "/items?shard=s3"
//   returns: true, out_key = "s3"
fn extract_hash_key(
    spec:      const config::HashKeySpec&,
    client_ip: const u8[:],
    uri:       const u8[:],
    headers:   const http::HeaderMap&,
    out_key:   u8[..256]&,
) -> bool {
    out_key.clear();
    return match spec.kind {
        None => false,
        ClientIp => copy_hash_key(client_ip, out_key),
        Header => spec.param.len > 0 && copy_hash_key(http::get_header(headers, spec.param[..]), out_key),
        Query => extract_query_hash_key(spec.param[..], uri, out_key),
        Path => extract_path_hash_key(uri, out_key),
    };
}
