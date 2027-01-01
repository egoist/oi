//! HTTP & SSE transport layer built on Grace's native `std.http`, `std.sse`, `std.tls`, and `std.net`.
//!
//! Supports `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `NO_PROXY`, `SSL_CERT_FILE` / `SSL_CERT_DIR`,
//! gzip auto-decompression, binary bodies, and cancellable SSE streaming with idle timeouts.

use std.str
use std.fs
use std.net
use std.net.{TcpStream}
use std.tls
use std.tls.{TlsConfig}
use std.http
use std.http.{HttpClient, HttpResp}
use std.sse
use std.sse.{SseStream, SseEvent}
use std.collections.{Dict}
use util
use version
use scope

pub const DEFAULT_FETCH_TIMEOUT_MS: i64 = 30000
pub const DEFAULT_CONNECT_TIMEOUT_MS: i64 = 30000
pub const DEFAULT_STREAM_IDLE_TIMEOUT_MS: i64 = 120000

pub struct Fetched {
    pub ok: bool,
    pub status: i64,
    pub body: Bytes,
    pub body_str: str,
    pub content_type: str,
    pub location: str,
    pub retry_after: str,
    pub www_authenticate: str,
    pub mcp_session_id: str,
    pub cache_control: str,
    pub truncated: bool,
    pub err: str,
}

pub fn empty_fetched(err: str) -> Fetched {
    Fetched {
        ok: false, status: 0, body: Bytes.new(), body_str: "", content_type: "",
        location: "", retry_after: "", www_authenticate: "", mcp_session_id: "",
        cache_control: "", truncated: false, err: util.str_clone(err),
    }
}

pub fn user_agent() -> str {
    "oi/" + version.VERSION
}

/// Builds a combined CA PEM bundle when `SSL_CERT_FILE` or `SSL_CERT_DIR` is set.
pub fn custom_ca_pem(env: Dict) -> str with fs.Read {
    let cert_file = util.trim_space(util.env_get(env, "SSL_CERT_FILE"))
    let cert_dir = util.trim_space(util.env_get(env, "SSL_CERT_DIR"))
    if str.len(cert_file) == 0 && str.len(cert_dir) == 0 { return "" }
    var sb = StringBuilder.with_capacity(65536)
    let sys_ca = net.system_ca_pem()
    if str.len(sys_ca) > 0 {
        sb.push_str(sys_ca)
        sb.push_byte(10)
    }
    if str.len(cert_file) > 0 && fs.exists(cert_file) {
        sb.push_str(fs.read_text(cert_file))
        sb.push_byte(10)
    }
    if str.len(cert_dir) > 0 {
        let dirs = str.split(cert_dir, ":")
        var i: i64 = 0
        while i < dirs.len() {
            let d = util.trim_space(dirs.get(i))
            if str.len(d) > 0 && fs.is_dir(d) {
                let ents = fs.read_dir_entries(d)
                var j: i64 = 0
                while j < ents.len() {
                    if ents.kind(j) == fs.ENTRY_FILE || ents.kind(j) == fs.ENTRY_LINK {
                        let p = util.path_join(d, ents.name(j))
                        let txt = fs.read_text(p)
                        if str.find(txt, "BEGIN CERTIFICATE") >= 0 {
                            sb.push_str(txt)
                            sb.push_byte(10)
                        }
                    }
                    j += 1
                }
            }
            i += 1
        }
    }
    sb.finish()
}

pub fn tls_config_for(env: Dict) -> TlsConfig with fs.Read {
    let ca = custom_ca_pem(env)
    if str.len(ca) > 0 {
        return TlsConfig.with_ca(ca, "http/1.1")
    }
    TlsConfig.default()
}

fn first_env(env: Dict, a: str, b: str, c: str, d: str) -> str {
    let v1 = util.trim_space(util.env_get(env, a))
    if str.len(v1) > 0 { return v1 }
    let v2 = util.trim_space(util.env_get(env, b))
    if str.len(v2) > 0 { return v2 }
    let v3 = util.trim_space(util.env_get(env, c))
    if str.len(v3) > 0 { return v3 }
    util.trim_space(util.env_get(env, d))
}

fn strip_brackets(h: str) -> str {
    let n = str.len(h)
    if n >= 2 && str.byte_at(h, 0) == 91 && str.byte_at(h, n - 1) == 93 {
        return str.slice(h, 1, n - 1)
    }
    util.str_clone(h)
}

pub fn matches_no_proxy(no_proxy: str, host_in: str, port: i64) -> bool {
    let host = str.to_lower(util.trim_end_chars(strip_brackets(util.trim_space(host_in)), "."))
    if str.len(host) == 0 { return false }
    let parts = str.split(no_proxy, ",")
    var i: i64 = 0
    while i < parts.len() {
        var entry = util.trim_space(parts.get(i))
        i += 1
        if str.len(entry) == 0 { continue }
        if str.eq(entry, "*") { return true }
        // Optional :port suffix
        var entry_host = entry
        var entry_port: i64 = -1
        if str.starts_with(entry, "[") {
            let rb = str.find(entry, "]")
            if rb < 0 { continue }
            entry_host = str.slice(entry, 1, rb)
            if rb + 1 < str.len(entry) {
                if str.byte_at(entry, rb + 1) != 58 { continue }
                entry_port = str.parse_i64_or(str.slice(entry, rb + 2, str.len(entry)), -1)
            }
        } else {
            let c1 = str.find(entry, ":")
            if c1 >= 0 && str.find(str.slice(entry, c1 + 1, str.len(entry)), ":") < 0 {
                entry_host = str.slice(entry, 0, c1)
                entry_port = str.parse_i64_or(str.slice(entry, c1 + 1, str.len(entry)), -1)
            }
        }
        if entry_port > 0 && entry_port != port { continue }
        if str.starts_with(entry_host, "*.") { entry_host = str.slice(entry_host, 2, str.len(entry_host)) }
        if str.starts_with(entry_host, ".") { entry_host = str.slice(entry_host, 1, str.len(entry_host)) }
        let eh = str.to_lower(util.trim_end_chars(entry_host, "."))
        if str.len(eh) == 0 { continue }
        if str.eq(host, eh) { return true }
        let dot_eh = "." + eh
        if str.len(host) > str.len(dot_eh) && str.ends_with(host, dot_eh) { return true }
    }
    false
}

/// Parses `http://host:port/...` into (scheme, host, port, path).
pub struct ParsedUrl {
    pub valid: bool,
    pub is_https: bool,
    pub host: str,
    pub port: i64,
    pub path: str,
}

pub fn parse_url(u: str) -> ParsedUrl {
    let sep = str.find(u, "://")
    if sep < 0 { return ParsedUrl { valid: false, is_https: false, host: "", port: 0, path: "" } }
    let scheme = str.to_lower(str.slice(u, 0, sep))
    if !str.eq(scheme, "http") && !str.eq(scheme, "https") {
        return ParsedUrl { valid: false, is_https: false, host: "", port: 0, path: "" }
    }
    let is_https = str.eq(scheme, "https")
    let rest = str.slice(u, sep + 3, str.len(u))
    let slash = str.find(rest, "/")
    let q = str.find(rest, "?")
    var auth_end = str.len(rest)
    if slash >= 0 && slash < auth_end { auth_end = slash }
    if q >= 0 && q < auth_end { auth_end = q }
    var authority = str.slice(rest, 0, auth_end)
    let path = if auth_end < str.len(rest) {
        let tail = str.slice(rest, auth_end, str.len(rest))
        if str.starts_with(tail, "/") { tail } else { "/" + tail }
    } else { "/" }
    let at = str.rfind(authority, "@")
    if at >= 0 { authority = str.slice(authority, at + 1, str.len(authority)) }
    var host = authority
    var port = if is_https { 443 } else { 80 }
    if str.starts_with(authority, "[") {
        let rb = str.find(authority, "]")
        if rb < 0 { return ParsedUrl { valid: false, is_https: false, host: "", port: 0, path: "" } }
        host = str.slice(authority, 1, rb)
        if rb + 1 < str.len(authority) && str.byte_at(authority, rb + 1) == 58 {
            let p = str.parse_i64_or(str.slice(authority, rb + 2, str.len(authority)), 0)
            if p > 0 { port = p }
        }
    } else {
        let col = str.rfind(authority, ":")
        if col >= 0 {
            let p = str.parse_i64_or(str.slice(authority, col + 1, str.len(authority)), 0)
            if p > 0 {
                host = str.slice(authority, 0, col)
                port = p
            }
        }
    }
    if str.len(host) == 0 { return ParsedUrl { valid: false, is_https: false, host: "", port: 0, path: "" } }
    ParsedUrl { valid: true, is_https: is_https, host: host, port: port, path: path }
}

fn proxy_url_for(env: Dict, pu: ParsedUrl) -> str {
    let no_p = first_env(env, "no_proxy", "NO_PROXY", "", "")
    if str.len(no_p) > 0 && matches_no_proxy(no_p, pu.host, pu.port) { return "" }
    if pu.is_https {
        return first_env(env, "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY")
    }
    first_env(env, "http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY")
}

/// Plain HTTP proxy request (`GET http://host/path HTTP/1.1` sent to proxy host:port).
fn fetch_via_http_proxy(proxy_raw: str, method: str, url: str, body: str, content_type: str, headers_raw: str, timeout_ms: i64, max_bytes: i64) -> Fetched {
    let p_in = if str.find(proxy_raw, "://") >= 0 { proxy_raw } else { "http://" + proxy_raw }
    let pp = parse_url(p_in)
    if !pp.valid { return empty_fetched("invalid proxy URL") }
    let pu = parse_url(url)
    if !pu.valid { return empty_fetched("invalid URL") }
    var sock = TcpStream.connect_timeout(pp.host, pp.port, timeout_ms)
    if !sock.is_valid() { return empty_fetched("proxy connect failed") }
    defer { sock.close() }
    sock.set_timeout_ms(timeout_ms)

    var req = StringBuilder.with_capacity(512 + str.len(body))
    req.push_str(method + " " + url + " HTTP/1.1\r\n")
    req.push_str("Host: " + pu.host + "\r\n")
    req.push_str("Connection: close\r\n")
    if str.len(content_type) > 0 { req.push_str("Content-Type: " + content_type + "\r\n") }
    if str.len(body) > 0 { req.push_str("Content-Length: " + str.from_i64(str.len(body)) + "\r\n") }
    if str.len(headers_raw) > 0 {
        let hs = str.split(headers_raw, "\n")
        var i: i64 = 0
        while i < hs.len() {
            let h = util.trim_space(hs.get(i))
            if str.len(h) > 0 { req.push_str(h + "\r\n") }
            i += 1
        }
    }
    req.push_str("\r\n")
    req.push_str(body)
    if !sock.write_all(Bytes.from_str(req.finish())) { return empty_fetched("proxy write failed") }

    var raw = Bytes.with_capacity(4096)
    var cap = max_bytes + 65536
    if cap < 65536 { cap = 65536 }
    while raw.len() < cap {
        let n = sock.read_into(mut raw, 8192)
        if n <= 0 { break }
    }
    let full = raw.to_str()
    let sep = str.find(full, "\r\n\r\n")
    if sep < 0 { return empty_fetched("malformed HTTP response") }
    let head = str.slice(full, 0, sep)
    let body_off = sep + 4
    let lines = str.split(head, "\r\n")
    if lines.len() == 0 { return empty_fetched("empty HTTP response") }
    let status_line = lines.get(0)
    let sp1 = str.find(status_line, " ")
    if sp1 < 0 { return empty_fetched("bad status line") }
    let rest_st = util.trim_space(str.slice(status_line, sp1 + 1, str.len(status_line)))
    let sp2 = str.find(rest_st, " ")
    let code_s = if sp2 >= 0 { str.slice(rest_st, 0, sp2) } else { rest_st }
    let status = str.parse_i64_or(code_s, 0)

    var ct = ""
    var loc = ""
    var ra = ""
    var wa = ""
    var msid = ""
    var cc = ""
    var i: i64 = 1
    while i < lines.len() {
        let line = lines.get(i)
        let col = str.find(line, ":")
        if col > 0 {
            let k = str.to_lower(util.trim_space(str.slice(line, 0, col)))
            let v = util.trim_space(str.slice(line, col + 1, str.len(line)))
            if str.eq(k, "content-type") { ct = v }
            else if str.eq(k, "location") { loc = v }
            else if str.eq(k, "retry-after") { ra = v }
            else if str.eq(k, "www-authenticate") { wa = v }
            else if str.eq(k, "mcp-session-id") { msid = v }
            else if str.eq(k, "cache-control") { cc = v }
        }
        i += 1
    }
    var out_body = Bytes.with_capacity(raw.len() - body_off)
    var bi = body_off
    var truncated = false
    while bi < raw.len() {
        if max_bytes > 0 && out_body.len() >= max_bytes { truncated = true; break }
        out_body.push(raw[bi])
        bi += 1
    }
    let bs = out_body.to_str()
    Fetched {
        ok: true, status: status, body: out_body, body_str: bs,
        content_type: ct, location: loc, retry_after: ra,
        www_authenticate: wa, mcp_session_id: msid, cache_control: cc,
        truncated: truncated, err: "",
    }
}

fn normalize_headers_crlf(raw: str) -> str {
    if str.len(raw) == 0 { return "" }
    let lines = str.split(raw, "\n")
    var sb = StringBuilder.with_capacity(str.len(raw) + lines.len() * 2)
    var i: i64 = 0
    while i < lines.len() {
        let ln = util.trim_space(lines.get(i))
        if str.len(ln) > 0 {
            sb.push_str(ln)
            sb.push_str("\r\n")
        }
        i += 1
    }
    sb.finish()
}

/// Performs an HTTP/HTTPS request without following redirects (caller checks SSRF on each hop).
pub fn fetch(
    env: Dict,
    method: str,
    url: str,
    body: str,
    content_type: str,
    extra_headers: str,
    timeout_ms_in: i64,
    max_bytes: i64,
    cancel: scope.CancelToken,
) -> Fetched with fs.Read {
    if cancel.requested() { return empty_fetched("Canceled") }
    let timeout_ms = if timeout_ms_in > 0 { timeout_ms_in } else { DEFAULT_FETCH_TIMEOUT_MS }
    let pu = parse_url(url)
    if !pu.valid { return empty_fetched("InvalidUrl") }

    let norm_hdrs = normalize_headers_crlf(extra_headers)

    // Honor HTTP_PROXY for plain HTTP requests
    let proxy = proxy_url_for(env, pu)
    if str.len(proxy) > 0 && !pu.is_https {
        return fetch_via_http_proxy(proxy, method, url, body, content_type, norm_hdrs, timeout_ms, max_bytes)
    }

    var client = HttpClient.new()
        .with_timeout(timeout_ms)
        .with_redirects(0)
        .with_decompress(true)
        .with_header("User-Agent", user_agent())
    let ca = custom_ca_pem(env)
    if str.len(ca) > 0 {
        client = client.with_ca_pem(ca)
    }
    let resp = client.request(method, url, body, content_type, norm_hdrs)
    if cancel.requested() { return empty_fetched("Canceled") }
    let status = resp.status()
    if status <= 0 {
        return empty_fetched("ConnectionFailed")
    }
    let raw_bytes = resp.body_bytes()
    var truncated = false
    var final_bytes = raw_bytes
    if max_bytes > 0 && raw_bytes.len() > max_bytes {
        truncated = true
        var cut = Bytes.with_capacity(max_bytes)
        var i: i64 = 0
        while i < max_bytes { cut.push(raw_bytes[i]); i += 1 }
        final_bytes = cut
    }
    let ct_raw = resp.header("content-type")
    let ct = essence_ct(ct_raw)
    let bs = final_bytes.to_str()
    Fetched {
        ok: true,
        status: status,
        body: final_bytes,
        body_str: bs,
        content_type: ct,
        location: resp.header("location"),
        retry_after: resp.header("retry-after"),
        www_authenticate: resp.header("www-authenticate"),
        mcp_session_id: resp.header("mcp-session-id"),
        cache_control: resp.header("cache-control"),
        truncated: truncated,
        err: "",
    }
}

pub fn essence_ct(ct: str) -> str {
    let semi = str.find(ct, ";")
    let base = if semi >= 0 { str.slice(ct, 0, semi) } else { ct }
    str.to_lower(util.trim_space(base))
}

/// Opens a streaming HTTP/SSE request using `std.sse.request` with custom CA support.
pub fn open_sse_stream(
    env: Dict,
    method: str,
    url: str,
    body: str,
    headers_raw: str,
) -> SseStream with fs.Read {
    let cfg = tls_config_for(env)
    var hdrs = "User-Agent: " + user_agent() + "\r\n"
    let norm = normalize_headers_crlf(headers_raw)
    if str.len(norm) > 0 { hdrs = hdrs + norm }
    sse.request(method, url, body, hdrs, cfg)
}

test "transport parse_url and matches_no_proxy" {
    let u = parse_url("https://api.example.com:8443/v1/chat?x=1")
    assert(u.valid && u.is_https && str.eq(u.host, "api.example.com") && u.port == 8443 && str.eq(u.path, "/v1/chat?x=1"))
    let u6 = parse_url("http://[::1]:8080/ok")
    assert(u6.valid && !u6.is_https && str.eq(u6.host, "::1") && u6.port == 8080)
    assert(matches_no_proxy("localhost,.example.com,127.0.0.1:8080", "api.example.com", 443))
    assert(matches_no_proxy("localhost,.example.com,127.0.0.1:8080", "127.0.0.1", 8080))
    assert(!matches_no_proxy("localhost,.example.com,127.0.0.1:8080", "127.0.0.1", 9090))
    assert(matches_no_proxy("*", "anything.org", 80))
}
