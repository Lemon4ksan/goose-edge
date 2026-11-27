// SPDX-License-Identifier: Apache-2.0

// Bounded zero-allocation JSON parser for goose-edge configuration.
namespace config;

import std;
import json;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import .types;

// Parses a listener protocol string (`"http"`, `"https"`, or `"tcp"`).
//
// Example:
//   raw = "https"
//   returns: ListenerProtocol.Https, true
fn parse_listener_protocol(raw: const u8[:]) -> ListenerProtocol, bool {
    if raw.eq_ascii_fold("http") { return ListenerProtocol.Http, true; }
    if raw.eq_ascii_fold("https") { return ListenerProtocol.Https, true; }
    if raw.eq_ascii_fold("tcp") { return ListenerProtocol.Tcp, true; }
    return ListenerProtocol.Http, false;
}

// Parses a health-check probe mode (`"http"` or `"tcp"`).
//
// Example:
//   raw = "tcp"
//   returns: HealthCheckMode.Tcp, true
fn parse_health_check_mode(raw: const u8[:]) -> HealthCheckMode, bool {
    if raw.eq_ascii_fold("http") { return HealthCheckMode.Http, true; }
    if raw.eq_ascii_fold("tcp") { return HealthCheckMode.Tcp, true; }
    return HealthCheckMode.Http, false;
}

// Parses a load-balancing policy name into `proxy::LbPolicy`.
//
// Example:
//   raw = "p2c"
//   returns: proxy::LbPolicy.RandomTwoChoice, true
fn parse_lb_policy(raw: const u8[:]) -> proxy::LbPolicy, bool {
    if raw.eq_ascii_fold("round_robin") { return proxy::LbPolicy.RoundRobin, true; }
    if raw.eq_ascii_fold("least_conn") { return proxy::LbPolicy.LeastConnections, true; }
    if raw.eq_ascii_fold("p2c") { return proxy::LbPolicy.RandomTwoChoice, true; }
    if raw.eq_ascii_fold("weighted_rr") { return proxy::LbPolicy.WeightedRoundRobin, true; }
    if raw.eq_ascii_fold("consistent_hash") { return proxy::LbPolicy.ConsistentHash, true; }
    return proxy::LbPolicy.RoundRobin, false;
}

// Parses a consistent-hash key source (`"client_ip"`, `"header:<Name>"`, `"query:<Param>"`, `"path"`).
//
// Example:
//   raw = "header:X-Tenant-Id"
//   returns: HashKeySpec { kind: HashKeyKind.Header, param: "X-Tenant-Id" }, true
fn parse_hash_key_source(raw: const u8[:]) -> HashKeySpec, bool {
    var spec = HashKeySpec { .. };
    if raw.len == 0 || raw.eq_ascii_fold("none") {
        return spec, true;
    }
    if raw.eq_ascii_fold("client_ip") {
        spec.kind = HashKeyKind.ClientIp;
        return spec, true;
    }
    if raw.eq_ascii_fold("path") {
        spec.kind = HashKeyKind.Path;
        return spec, true;
    }
    let hdr_name, is_hdr = raw.strip_prefix_fold("header:");
    if is_hdr {
        guard hdr_name.len > 0 && is_valid_http_field_name(hdr_name) else { return spec, false; }
        guard spec.param.try_set(hdr_name) else { return spec, false; }
        spec.kind = HashKeyKind.Header;
        return spec, true;
    }
    let q_name, is_q = raw.strip_prefix_fold("query:");
    if is_q {
        guard q_name.len > 0 && is_valid_query_param_name(q_name) else { return spec, false; }
        guard spec.param.try_set(q_name) else { return spec, false; }
        spec.kind = HashKeyKind.Query;
        return spec, true;
    }
    return spec, false;
}

inline fn is_valid_http_field_name(name: const u8[:]) -> bool {
    guard name.len > 0 else { return false; }
    for b in name {
        if !core::is_tchar(b) { return false; }
    }
    return true;
}

inline fn is_valid_query_param_name(name: const u8[:]) -> bool {
    guard name.len > 0 else { return false; }
    for b in name {
        if b <= 0x20 || b >= 0x7F || b == '&' || b == '=' || b == '#' { return false; }
    }
    return true;
}

inline fn read_json_str<B>(r: json::Reader&, dst: B&, had_err: bool&) {
    guard json::peek(r) == '"' else {
        json::skip(r);
        had_err = true;
        return;
    }
    if !core::read_json_string_into(r, dst) {
        had_err = true;
    }
}

inline fn read_json_bool_val(r: json::Reader&, had_err: bool&) -> bool {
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

inline fn read_json_i64_bounded(r: json::Reader&, min_v: i64, max_v: i64, had_err: bool&) -> i64 {
    let c = json::peek(r);
    guard c == '-' || core::is_ascii_digit(c) else {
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

// Parses a TLS `{cert_file, key_file}` object into `tls`, setting `had_err` on error.
//
// Example:
//   r = `{"cert_file":"a.crt","key_file":"a.key"}`
//   returns: had_err = false, tls.cert_file = "a.crt"
inline fn parse_tls_obj(r: json::Reader&, tls: ListenerTlsConfig&, had_err: bool&) {
    guard json::peek(r) == '{' else {
        json::skip(r);
        had_err = true;
        return;
    }
    json::each_member(r) { key =>
        if key == "cert_file" {
            read_json_str(r, tls.cert_file, had_err);
        } else if key == "key_file" {
            read_json_str(r, tls.key_file, had_err);
        } else {
            json::skip(r);
        }
    };
}

// Parses one `{domain, cert_file, key_file}` entry and appends it to `l.sni_certs`.
//
// Example:
//   r = `{"domain":"a.test","cert_file":"a.crt","key_file":"a.key"}`
//   returns: had_err = false, l.sni_certs.len = 1
inline fn parse_sni_cert_item(r: json::Reader&, l: ListenerConfig&, had_err: bool&) {
    guard json::peek(r) == '{' else {
        json::skip(r);
        had_err = true;
        return;
    }
    var item = SniCertConfig { .. };
    json::each_member(r) { key =>
        if key == "domain" {
            read_json_str(r, item.domain, had_err);
        } else if key == "cert_file" {
            read_json_str(r, item.cert_file, had_err);
        } else if key == "key_file" {
            read_json_str(r, item.key_file, had_err);
        } else {
            json::skip(r);
        }
    };
    if !l.sni_certs.try_push(item) { had_err = true; }
}

// Parses an `sni_certs` JSON array into `l.sni_certs`, setting `had_err` on error.
//
// Example:
//   r = `[{"domain":"a.test","cert_file":"a.crt","key_file":"a.key"}]`
//   returns: had_err = false, l.sni_certs.len = 1
inline fn parse_sni_certs_arr(r: json::Reader&, l: ListenerConfig&, had_err: bool&) {
    guard json::peek(r) == '[' else {
        json::skip(r);
        had_err = true;
        return;
    }
    l.sni_certs.clear();
    json::each_element(r) {
        parse_sni_cert_item(r, l, had_err);
    };
}

// Parses an `alpn_protocols` JSON array of strings into `l.alpn_protocols`.
//
// Example:
//   r = `["h2","http/1.1"]`
//   returns: had_err = false, l.alpn_protocols.len = 2
inline fn parse_alpn_arr(r: json::Reader&, l: ListenerConfig&, had_err: bool&) {
    guard json::peek(r) == '[' else {
        json::skip(r);
        had_err = true;
        return;
    }
    l.alpn_protocols.clear();
    json::each_element(r) {
        var proto: u8[..16] = [];
        read_json_str(r, proto, had_err);
        if !l.alpn_protocols.try_push(proto) { had_err = true; }
    };
}

// Parses a single listener JSON object member `key` into `l`.
//
// Example:
//   key = "bind_port", r = `8080`
//   returns: had_err = false, l.bind_port = 8080
inline fn parse_listener_member(
    key:     const u8[:],
    r:       json::Reader&,
    l:       ListenerConfig&,
    had_err: bool&,
) {
    if key == "name" {
        read_json_str(r, l.name, had_err);
    } else if key == "bind_host" {
        read_json_str(r, l.bind_host, had_err);
    } else if key == "bind_port" {
        l.bind_port = read_json_i64_bounded(r, 0, 65535, had_err) as! u16;
    } else if key == "protocol" {
        var p_buf: u8[..16] = [];
        read_json_str(r, p_buf, had_err);
        let proto, ok = parse_listener_protocol(p_buf[..]);
        if ok { l.protocol = proto; } else { had_err = true; }
    } else if key == "redirect_to_https" {
        l.redirect_to_https = read_json_bool_val(r, had_err);
    } else if key == "tls" {
        parse_tls_obj(r, l.tls, had_err);
    } else if key == "sni_certs" {
        parse_sni_certs_arr(r, l, had_err);
    } else if key == "acme_enabled" {
        l.acme_enabled = read_json_bool_val(r, had_err);
    } else if key == "enable_h2" {
        l.enable_h2 = read_json_bool_val(r, had_err);
    } else if key == "enable_h3" {
        l.enable_h3 = read_json_bool_val(r, had_err);
    } else if key == "alpn_protocols" {
        parse_alpn_arr(r, l, had_err);
    } else if key == "tcp_pool" {
        read_json_str(r, l.tcp_pool, had_err);
    } else if key == "proxy_protocol_v2" {
        l.proxy_protocol_v2 = read_json_bool_val(r, had_err);
    } else {
        json::skip(r);
    }
}

// Parses one listener JSON object and appends it to `out.listeners`.
//
// Example:
//   r = `{"name":"http","bind_port":8080,"protocol":"http"}`
//   returns: had_err = false, out.listeners.len = 1
inline fn parse_listener_item(r: json::Reader&, out: EdgeConfig&, had_err: bool&) {
    guard json::peek(r) == '{' else {
        json::skip(r);
        had_err = true;
        return;
    }
    guard out.listeners.len < MAX_LISTENERS else {
        json::skip(r);
        had_err = true;
        return;
    }
    out.listeners.push(ListenerConfig { .. });
    let l .= out.listeners[out.listeners.len - 1];
    json::each_member(r) { key =>
        parse_listener_member(key, r, l, had_err);
    };
    if l.alpn_protocols.len == 0 {
        let def_alpn: u8[..16] = "http/1.1";
        let _ = l.alpn_protocols.try_push(def_alpn);
    }
}

// Parses the top-level `listeners` JSON array into `out.listeners`.
//
// Example:
//   r = `[{"name":"http","bind_port":8080,"protocol":"http"}]`
//   returns: had_err = false, out.listeners.len = 1
inline fn parse_listeners_arr(r: json::Reader&, out: EdgeConfig&, had_err: bool&) {
    guard json::peek(r) == '[' else {
        json::skip(r);
        had_err = true;
        return;
    }
    out.listeners.clear();
    json::each_element(r) {
        parse_listener_item(r, out, had_err);
    };
}

// Parses the `control` JSON configuration object into `ctrl`.
//
// Example:
//   r = `{"bind_port":9090,"bearer_token":"0123456789abcdef"}`
//   returns: had_err = false, ctrl.bind_port = 9090
inline fn parse_control_obj(r: json::Reader&, ctrl: ControlConfig&, had_err: bool&) {
    guard json::peek(r) == '{' else {
        json::skip(r);
        had_err = true;
        return;
    }
    json::each_member(r) { key =>
        if key == "bind_host" {
            read_json_str(r, ctrl.bind_host, had_err);
        } else if key == "bind_port" {
            ctrl.bind_port = read_json_i64_bounded(r, 0, 65535, had_err) as! u16;
        } else if key == "bearer_token" {
            read_json_str(r, ctrl.bearer_token, had_err);
        } else if key == "allow_insecure_http" {
            ctrl.allow_insecure_http = read_json_bool_val(r, had_err);
        } else if key == "tls" {
            parse_tls_obj(r, ctrl.tls, had_err);
        } else if key == "tls_cert" || key == "cert_file" {
            read_json_str(r, ctrl.tls.cert_file, had_err);
        } else if key == "tls_key" || key == "key_file" {
            read_json_str(r, ctrl.tls.key_file, had_err);
        } else {
            json::skip(r);
        }
    };
}

// Parses `acme.domains` string array items into `acme.domains`.
//
// Example:
//   r = `["example.com","api.example.com"]`
//   returns: had_err = false, acme.domains.len = 2
inline fn parse_acme_domains_arr(r: json::Reader&, acme: AcmeConfig&, had_err: bool&) {
    guard json::peek(r) == '[' else {
        json::skip(r);
        had_err = true;
        return;
    }
    acme.domains.clear();
    json::each_element(r) {
        var dom: u8[..255] = [];
        read_json_str(r, dom, had_err);
        if !acme.domains.try_push(dom) { had_err = true; }
    };
}

// Parses the `acme` JSON configuration object into `acme`.
//
// Example:
//   r = `{"enabled":true,"accept_tos":true,"domains":["example.com"]}`
//   returns: had_err = false, acme.enabled = true
inline fn parse_acme_obj(r: json::Reader&, acme: AcmeConfig&, had_err: bool&) {
    guard json::peek(r) == '{' else {
        json::skip(r);
        had_err = true;
        return;
    }
    json::each_member(r) { key =>
        if key == "enabled" {
            acme.enabled = read_json_bool_val(r, had_err);
        } else if key == "directory_url" {
            read_json_str(r, acme.directory_url, had_err);
        } else if key == "contact_email" {
            read_json_str(r, acme.contact_email, had_err);
        } else if key == "storage_dir" {
            read_json_str(r, acme.storage_dir, had_err);
        } else if key == "domains" {
            parse_acme_domains_arr(r, acme, had_err);
        } else if key == "renew_before_days" {
            acme.renew_before_days = read_json_i64_bounded(r, 0, 365, had_err) as! u32;
        } else if key == "accept_tos" {
            acme.accept_tos = read_json_bool_val(r, had_err);
        } else {
            json::skip(r);
        }
    };
}

// Parses pool `timeouts` JSON object fields into `to`.
//
// Example:
//   r = `{"connect_ms":1000,"read_ms":5000}`
//   returns: had_err = false, to.connect_ms = 1000
inline fn parse_pool_timeouts(r: json::Reader&, to: PoolTimeouts&, had_err: bool&) {
    guard json::peek(r) == '{' else {
        json::skip(r);
        had_err = true;
        return;
    }
    json::each_member(r) { key =>
        if key == "connect_ms" {
            to.connect_ms = read_json_i64_bounded(r, 0, 3600000, had_err) as! u64;
        } else if key == "read_ms" {
            to.read_ms = read_json_i64_bounded(r, 0, 86400000, had_err) as! u64;
        } else if key == "write_ms" {
            to.write_ms = read_json_i64_bounded(r, 0, 86400000, had_err) as! u64;
        } else if key == "idle_ms" {
            to.idle_ms = read_json_i64_bounded(r, 0, 86400000, had_err) as! u64;
        } else {
            json::skip(r);
        }
    };
}

// Parses `health_check` JSON configuration fields into `hc`.
//
// Example:
//   r = `{"enabled":true,"path":"/healthz","interval_ms":3000}`
//   returns: had_err = false, hc.path = "/healthz"
inline fn parse_health_check(r: json::Reader&, hc: HealthCheckConfig&, had_err: bool&) {
    guard json::peek(r) == '{' else {
        json::skip(r);
        had_err = true;
        return;
    }
    json::each_member(r) { key =>
        if key == "enabled" {
            hc.enabled = read_json_bool_val(r, had_err);
        } else if key == "mode" {
            var m_buf: u8[..16] = [];
            read_json_str(r, m_buf, had_err);
            let m, ok_m = parse_health_check_mode(m_buf[..]);
            if ok_m { hc.mode = m; } else { had_err = true; }
        } else if key == "path" {
            read_json_str(r, hc.path, had_err);
        } else if key == "interval_ms" {
            hc.interval_ms = read_json_i64_bounded(r, 0, 3600000, had_err) as! u64;
        } else if key == "timeout_ms" {
            hc.timeout_ms = read_json_i64_bounded(r, 0, 3600000, had_err) as! u64;
        } else if key == "healthy_threshold" {
            hc.healthy_threshold = read_json_i64_bounded(r, 0, 1000, had_err) as! u32;
        } else if key == "unhealthy_threshold" {
            hc.unhealthy_threshold = read_json_i64_bounded(r, 0, 1000, had_err) as! u32;
        } else if key == "expected_status" {
            hc.expected_status = read_json_i64_bounded(r, 0, 599, had_err) as! u16;
        } else {
            json::skip(r);
        }
    };
}

// Parses one upstream target JSON object and appends it to `pool.targets`.
//
// Example:
//   r = `{"id":"n1","host":"127.0.0.1","port":8081}`
//   returns: had_err = false, pool.targets.len = 1
inline fn parse_target_item(r: json::Reader&, pool: PoolConfig&, had_err: bool&) {
    guard json::peek(r) == '{' else {
        json::skip(r);
        had_err = true;
        return;
    }
    var t = TargetConfig { .. };
    json::each_member(r) { key =>
        if key == "id" {
            read_json_str(r, t.id, had_err);
        } else if key == "host" {
            read_json_str(r, t.host, had_err);
        } else if key == "port" {
            t.port = read_json_i64_bounded(r, 0, 65535, had_err) as! u16;
        } else if key == "weight" {
            t.weight = read_json_i64_bounded(r, 0, 65535, had_err) as! u16;
        } else if key == "use_tls" {
            t.use_tls = read_json_bool_val(r, had_err);
        } else if key == "sni_host" {
            read_json_str(r, t.sni_host, had_err);
        } else {
            json::skip(r);
        }
    };
    if !pool.targets.try_push(t) { had_err = true; }
}

// Parses a `targets` JSON array into `pool.targets`.
//
// Example:
//   r = `[{"id":"n1","host":"127.0.0.1","port":8081}]`
//   returns: had_err = false, pool.targets.len = 1
inline fn parse_targets_arr(r: json::Reader&, pool: PoolConfig&, had_err: bool&) {
    guard json::peek(r) == '[' else {
        json::skip(r);
        had_err = true;
        return;
    }
    pool.targets.clear();
    json::each_element(r) {
        parse_target_item(r, pool, had_err);
    };
}

// Parses a pool `discovery` JSON configuration object into `disc`.
//
// Example:
//   r = `{"enabled":true,"hostname":"api.internal","port":8080}`
//   returns: had_err = false, disc.enabled = true, disc.port = 8080
inline fn parse_dns_discovery(r: json::Reader&, disc: DnsDiscoveryConfig&, had_err: bool&) {
    guard json::peek(r) == '{' else {
        json::skip(r);
        had_err = true;
        return;
    }
    json::each_member(r) { key =>
        if key == "enabled" {
            disc.enabled = read_json_bool_val(r, had_err);
        } else if key == "hostname" {
            read_json_str(r, disc.hostname, had_err);
        } else if key == "port" {
            disc.port = read_json_i64_bounded(r, 0, 65535, had_err) as! u16;
        } else if key == "interval_ms" {
            disc.interval_ms = read_json_i64_bounded(r, 0, 86400000, had_err) as! u64;
        } else if key == "weight" {
            disc.weight = read_json_i64_bounded(r, 0, 65535, had_err) as! u16;
        } else if key == "use_tls" {
            disc.use_tls = read_json_bool_val(r, had_err);
        } else if key == "sni_host" {
            read_json_str(r, disc.sni_host, had_err);
        } else {
            json::skip(r);
        }
    };
}

// Parses a pool `policy` JSON string value into `pool.policy`.
//
// Example:
//   r = `"round_robin"`
//   returns: had_err = false, pool.policy = RoundRobin
inline fn parse_pool_policy(r: json::Reader&, pool: PoolConfig&, had_err: bool&) {
    var p_buf: u8[..32] = [];
    read_json_str(r, p_buf, had_err);
    let pol, ok = parse_lb_policy(p_buf[..]);
    if ok { pool.policy = pol; } else { had_err = true; }
}

// Parses a pool `hash_key_source` JSON string value into `pool.hash_key`.
//
// Example:
//   r = `"header:X-Tenant-Id"`
//   returns: had_err = false, pool.hash_key.kind = Header
inline fn parse_pool_hash_key(r: json::Reader&, pool: PoolConfig&, had_err: bool&) {
    var hk_buf: u8[..160] = [];
    read_json_str(r, hk_buf, had_err);
    let spec, ok = parse_hash_key_source(hk_buf[..]);
    if ok { pool.hash_key = spec; } else { had_err = true; }
}

// Parses a single upstream pool JSON object member `key` into `pool`.
//
// Example:
//   key = "policy", r = `"round_robin"`
//   returns: had_err = false, pool.policy = RoundRobin
inline fn parse_pool_member(
    key:     const u8[:],
    r:       json::Reader&,
    pool:    PoolConfig&,
    had_err: bool&,
) {
    if key == "name" {
        read_json_str(r, pool.name, had_err);
    } else if key == "policy" {
        parse_pool_policy(r, pool, had_err);
    } else if key == "hash_key_source" {
        parse_pool_hash_key(r, pool, had_err);
    } else if key == "max_fails" {
        pool.max_fails = read_json_i64_bounded(r, 0, 10000, had_err) as! i32;
    } else if key == "max_conns_per_target" {
        pool.max_conns_per_target = read_json_i64_bounded(r, 0, 1000000, had_err) as! i32;
    } else if key == "timeouts" {
        parse_pool_timeouts(r, pool.timeouts, had_err);
    } else if key == "health_check" {
        parse_health_check(r, pool.health_check, had_err);
    } else if key == "discovery" {
        parse_dns_discovery(r, pool.discovery, had_err);
    } else if key == "dynamic_targets" {
        pool.dynamic_targets = read_json_bool_val(r, had_err);
    } else if key == "targets" {
        parse_targets_arr(r, pool, had_err);
    } else {
        json::skip(r);
    }
}

// Parses one pool JSON object and appends it to `out.pools`.
//
// Example:
//   r = `{"name":"app","policy":"round_robin","targets":[]}`
//   returns: had_err = false, out.pools.len = 1
inline fn parse_pool_item(r: json::Reader&, out: EdgeConfig&, had_err: bool&) {
    guard json::peek(r) == '{' else {
        json::skip(r);
        had_err = true;
        return;
    }
    guard out.pools.len < MAX_POOLS else {
        json::skip(r);
        had_err = true;
        return;
    }
    out.pools.push(PoolConfig { .. });
    let pool .= out.pools[out.pools.len - 1];
    json::each_member(r) { key =>
        parse_pool_member(key, r, pool, had_err);
    };
}

// Parses the top-level `pools` JSON array into `out.pools`.
//
// Example:
//   r = `[{"name":"app","targets":[{"id":"a1","host":"127.0.0.1","port":8081}]}]`
//   returns: had_err = false, out.pools.len = 1
inline fn parse_pools_arr(r: json::Reader&, out: EdgeConfig&, had_err: bool&) {
    guard json::peek(r) == '[' else {
        json::skip(r);
        had_err = true;
        return;
    }
    out.pools.clear();
    json::each_element(r) {
        parse_pool_item(r, out, had_err);
    };
}

// Parses a route `rate_limit` JSON object (`enabled`, `rps`, `burst`) into `rl`.
//
// Example:
//   r = `{"rps":100,"burst":20}`
//   returns: had_err = false, rl.enabled = true, rl.rps = 100
inline fn parse_rate_limit(r: json::Reader&, rl: RateLimitConfig&, had_err: bool&) {
    guard json::peek(r) == '{' else {
        json::skip(r);
        had_err = true;
        return;
    }
    var has_explicit_enabled = false;
    json::each_member(r) { key =>
        if key == "enabled" {
            has_explicit_enabled = true;
            rl.enabled = read_json_bool_val(r, had_err);
        } else if key == "rps" {
            rl.rps = read_json_i64_bounded(r, 0, 10000000, had_err) as! u64;
        } else if key == "burst" {
            rl.burst = read_json_i64_bounded(r, 0, 10000000, had_err) as! u64;
        } else {
            json::skip(r);
        }
    };
    if !has_explicit_enabled && (rl.rps > 0 || rl.burst > 0) {
        rl.enabled = true;
    }
}

// Parses a single route JSON object member `key` into `rt`.
//
// Example:
//   key = "pool", r = `"app"`
//   returns: had_err = false, rt.pool = "app"
inline fn parse_route_member(
    key:     const u8[:],
    r:       json::Reader&,
    rt:      RouteConfig&,
    had_err: bool&,
) {
    if key == "name" {
        read_json_str(r, rt.name, had_err);
    } else if key == "host" {
        read_json_str(r, rt.host, had_err);
    } else if key == "path_prefix" {
        read_json_str(r, rt.path_prefix, had_err);
    } else if key == "strip_prefix" {
        read_json_str(r, rt.strip_prefix, had_err);
    } else if key == "pool" {
        read_json_str(r, rt.pool, had_err);
    } else if key == "preserve_host" {
        rt.preserve_host = read_json_bool_val(r, had_err);
    } else if key == "allow_websocket" {
        rt.allow_websocket = read_json_bool_val(r, had_err);
    } else if key == "disable_response_buffering" {
        rt.disable_response_buffering = read_json_bool_val(r, had_err);
    } else if key == "max_body_bytes" {
        rt.max_body_bytes = read_json_i64_bounded(r, 0, 1073741824, had_err);
    } else if key == "rate_limit" {
        parse_rate_limit(r, rt.rate_limit, had_err);
    } else if key == "retry_idempotent_on_connect_fail" {
        rt.retry_idempotent_on_connect_fail = read_json_i64_bounded(r, 0, 255, had_err) as! u8;
    } else {
        json::skip(r);
    }
}

// Parses one route JSON object and appends it to `out.routes`.
//
// Example:
//   r = `{"name":"web","host":"*","path_prefix":"/","pool":"app"}`
//   returns: had_err = false, out.routes.len = 1
inline fn parse_route_item(r: json::Reader&, out: EdgeConfig&, had_err: bool&) {
    guard json::peek(r) == '{' else {
        json::skip(r);
        had_err = true;
        return;
    }
    guard out.routes.len < MAX_ROUTES else {
        json::skip(r);
        had_err = true;
        return;
    }
    out.routes.push(RouteConfig { .. });
    let rt .= out.routes[out.routes.len - 1];
    json::each_member(r) { key =>
        parse_route_member(key, r, rt, had_err);
    };
}

// Parses the top-level `routes` JSON array into `out.routes`.
//
// Example:
//   r = `[{"name":"web","host":"*","path_prefix":"/","pool":"app"}]`
//   returns: had_err = false, out.routes.len = 1
inline fn parse_routes_arr(r: json::Reader&, out: EdgeConfig&, had_err: bool&) {
    guard json::peek(r) == '[' else {
        json::skip(r);
        had_err = true;
        return;
    }
    out.routes.clear();
    json::each_element(r) {
        parse_route_item(r, out, had_err);
    };
}

// Parses the `runtime` JSON configuration object into `rt`.
//
// Example:
//   r = `{"workers":2,"via_pseudonym":"goose-edge"}`
//   returns: had_err = false, rt.workers = 2
inline fn parse_runtime_obj(r: json::Reader&, rt: RuntimeConfig&, had_err: bool&) {
    guard json::peek(r) == '{' else {
        json::skip(r);
        had_err = true;
        return;
    }
    json::each_member(r) { key =>
        if key == "node_id" {
            read_json_str(r, rt.node_id, had_err);
        } else if key == "workers" {
            rt.workers = read_json_i64_bounded(r, 0, 1024, had_err) as! i32;
        } else if key == "max_conns_per_worker" {
            rt.max_conns_per_worker = read_json_i64_bounded(r, 0, 1000000, had_err) as! i32;
        } else if key == "drain_timeout_sec" {
            rt.drain_timeout_sec = read_json_i64_bounded(r, 0, 86400, had_err) as! i32;
        } else if key == "max_header_bytes" {
            rt.max_header_bytes = read_json_i64_bounded(r, 0, 1048576, had_err);
        } else if key == "trust_xff" {
            rt.trust_xff = read_json_bool_val(r, had_err);
        } else if key == "via_pseudonym" {
            read_json_str(r, rt.via_pseudonym, had_err);
        } else if key == "log_level" {
            read_json_str(r, rt.log_level, had_err);
        } else if key == "log_path" {
            read_json_str(r, rt.log_path, had_err);
        } else if key == "maintenance_html_file" {
            read_json_str(r, rt.maintenance_html_file, had_err);
        } else {
            json::skip(r);
        }
    };
}

// Parses a single top-level configuration JSON member `key` into `out`.
//
// Example:
//   key = "runtime", r = `{"workers":2}`
//   returns: had_err = false, out.runtime.workers = 2
inline fn parse_root_member(
    key:     const u8[:],
    r:       json::Reader&,
    out:     EdgeConfig&,
    had_err: bool&,
) {
    if key == "listeners" {
        parse_listeners_arr(r, out, had_err);
    } else if key == "control" {
        parse_control_obj(r, out.control, had_err);
    } else if key == "acme" {
        parse_acme_obj(r, out.acme, had_err);
    } else if key == "pools" {
        parse_pools_arr(r, out, had_err);
    } else if key == "routes" {
        parse_routes_arr(r, out, had_err);
    } else if key == "runtime" {
        parse_runtime_obj(r, out.runtime, had_err);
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
