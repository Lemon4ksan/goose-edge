// SPDX-License-Identifier: Apache-2.0

// Public router package facade and consistent-hash key extraction for goose-edge.
namespace router;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.9.0";
import config.config;
import .matcher_internal;
import .matcher;

namespace http = wing_http;

// Extracts a consistent-hash routing key from `client_ip`, `uri`, or `headers`
// according to `spec`. Clears `out_key` and returns `false` when missing or empty.
//
// Example:
//   spec = { kind: Query, param: "shard" }, uri = "/items?shard=s3"
//   returns: true, out_key = "s3"
abortfree fn extract_hash_key(
    spec:      const config::HashKeySpec&,
    client_ip: const u8[:],
    uri:       const u8[:],
    headers:   const http::HeaderMap&,
    out_key:   u8[..256]&,
) -> bool {
    out_key.clear();
    return match spec.kind {
        None => false,
        ClientIp => router_internal::copy_hash_key(client_ip, out_key),
        Header => spec.param.len > 0 &&
            router_internal::copy_hash_key(http::get_header(headers, spec.param[..]), out_key),
        Query => router_internal::extract_query_hash_key(spec.param[..], uri, out_key),
        Path => router_internal::extract_path_hash_key(uri, out_key),
    };
}
