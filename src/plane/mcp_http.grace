//! HTTP exchange with deadline + dual JSON/SSE streaming for remote MCP servers,
//! OAuth endpoints, and plugin `oi.fetch`.

use std.str
use std.fs
use std.sse
use std.compress
use std.collections.{Dict}
use util
use version
use transport

pub struct Header {
    pub name: str,
    pub value: str,
}

pub struct Request {
    pub method: str,       // "GET", "POST", "DELETE", ...
    pub url: str,
    pub headers: Vec[Header],
    pub has_body: bool,
    pub body: str,
    pub content_type: str,
    pub accept: str,
    pub timeout_ms: i64,
    pub max_body: i64,
    pub keep_headers: bool,
}

pub fn default_request(url: str) -> Request {
    Request {
        method: "POST",
        url: util.str_clone(url),
        headers: Vec.new(),
        has_body: false,
        body: "",
        content_type: "application/json",
        accept: "application/json",
        timeout_ms: 30000,
        max_body: 16 * 1024 * 1024,
        keep_headers: false,
    }
}

pub struct Reply {
    pub status: i64,
    pub content_type: str,
    pub session_id: str,
    pub www_authenticate: str,
    pub location: str,
    pub headers: Vec[Header],
    pub body: str,
    pub body_bytes: Bytes,
    pub stream: bool,
    pub net_err: str,
}

pub fn empty_reply() -> Reply {
    Reply {
        status: 0,
        content_type: "",
        session_id: "",
        www_authenticate: "",
        location: "",
        headers: Vec.new(),
        body: "",
        body_bytes: Bytes.new(),
        stream: false,
        net_err: "",
    }
}

impl Reply {
    pub fn ok(self) -> bool {
        str.len(self.net_err) == 0 && self.status >= 200 && self.status < 300
    }

    pub fn is_json(self) -> bool {
        util.starts_with_ignore_ascii_case(self.content_type, "application/json") ||
        (util.starts_with_ignore_ascii_case(self.content_type, "application/") &&
         str.find(str.to_lower(self.content_type), "+json") >= 0)
    }

    pub fn describe(self) -> str {
        if str.len(self.net_err) > 0 { return util.str_clone(self.net_err) }
        let body = util.trim_space(self.body)
        let line = util.first_line(body, 300)
        if str.len(line) > 0 {
            return "HTTP " + str.from_i64(self.status) + ": " + line
        }
        "HTTP " + str.from_i64(self.status)
    }
}

fn parse_headers_blob(blob: str) -> Vec[Header] {
    var out: Vec[Header] = Vec.new()
    if str.len(blob) == 0 { return out }
    let lines = str.split(blob, "\n")
    var i: i64 = 0
    while i < lines.len() {
        let line = util.trim_end_chars(lines.get(i), "\r")
        i += 1
        let col = str.find(line, ":")
        if col <= 0 { continue }
        let k = util.trim_space(str.slice(line, 0, col))
        let v = util.trim_space(str.slice(line, col + 1, str.len(line)))
        out.push(Header { name: k, value: v })
    }
    out
}

fn build_headers_raw(req: Request) -> str {
    var hdrs = StringBuilder.new()
    if str.len(req.accept) > 0 { hdrs.push_str("Accept: " + req.accept + "\n") }
    if req.has_body && str.len(req.content_type) > 0 {
        hdrs.push_str("Content-Type: " + req.content_type + "\n")
    }
    var i: i64 = 0
    while i < req.headers.len() {
        hdrs.push_str(req.headers[i].name + ": " + req.headers[i].value + "\n")
        i += 1
    }
    hdrs.finish()
}

fn maybe_decompress(ce: str, take raw: Bytes) -> Bytes {
    let enc = str.to_lower(util.trim_space(ce))
    if str.eq(enc, "gzip") || str.eq(enc, "x-gzip") {
        let dec = compress.gzip_decompress(raw)
        if dec.len() > 0 || raw.len() == 0 { return dec }
    }
    raw
}

fn noop_event(data: str) -> bool {
    let _ = data
    false
}

pub fn decompress_body(ce: str, take raw: Bytes) -> Bytes {
    maybe_decompress(ce, take raw)
}

/// Opens a raw HTTP/SSE response stream using `req`'s method, URL, headers, and body.
pub fn open_stream_raw(env: Dict, req: Request) -> sse.SseStream with fs.Read {
    let hdrs_raw = build_headers_raw(req)
    let body_s = if req.has_body { req.body } else { "" }
    transport.open_sse_stream(env, req.method, req.url, body_s, hdrs_raw)
}

/// Runs a non-streaming HTTP request (all methods, custom headers, gzip auto-decompression,
/// proxy/TLS env vars, full response headers when `keep_headers == true`, and body cap).
pub fn fetch(env: Dict, req: Request) -> Reply with fs.Read {
    fetch_inner(env, req, false, noop_event)
}

/// Runs an HTTP request expecting either JSON or a `text/event-stream` SSE response.
/// On 2xx `text/event-stream`, calls `on_event(data) -> bool` per event (true stops reading).
pub fn fetch_stream(env: Dict, req: Request, on_event: fn(str) -> bool) -> Reply with fs.Read {
    fetch_inner(env, req, true, on_event)
}

fn fetch_inner(env: Dict, req: Request, want_sse: bool, on_event: fn(str) -> bool) -> Reply with fs.Read {
    var out = empty_reply()
    let pu = transport.parse_url(req.url)
    if !pu.valid {
        out.net_err = "invalid URL " + req.url
        return out
    }
    let hdrs_raw = build_headers_raw(req)
    let body_s = if req.has_body { req.body } else { "" }
    var stream = transport.open_sse_stream(env, req.method, req.url, body_s, hdrs_raw)
    if !stream.ok && stream.status_code == 0 {
        out.net_err = if str.len(stream.err) > 0 { stream.err } else { "network error: connection failed" }
        return out
    }
    defer { stream.close() }
    out.status = stream.status_code
    out.content_type = stream.header("content-type")
    out.session_id = util.trim_space(stream.header("mcp-session-id"))
    out.www_authenticate = stream.header("www-authenticate")
    out.location = stream.header("location")
    if req.keep_headers {
        out.headers = parse_headers_blob(stream.resp_headers)
    }

    if str.eq(req.method, "HEAD") || out.status == 204 || out.status == 304 {
        return out
    }
    let success = out.status >= 200 && out.status < 300
    let is_sse = want_sse && success && util.starts_with_ignore_ascii_case(out.content_type, "text/event-stream")
    if is_sse {
        out.stream = true
        let deadline = if req.timeout_ms > 0 { util.mono_ms() + req.timeout_ms } else { 0 }
        while true {
            if deadline > 0 {
                let left = deadline - util.mono_ms()
                if left <= 0 {
                    out.net_err = "timed out after " + str.from_i64((req.timeout_ms + 999) / 1000) + "s"
                    return out
                }
                let wait_ms = if left < 250 { left } else { 250 }
                if !stream.poll_readable(wait_ms) { continue }
            }
            let ev = stream.next()
            if !ev.ok { break }
            if on_event(ev.data) { break }
        }
        return out
    }
    let cap = if req.max_body > 0 { req.max_body + 1 } else { 16 * 1024 * 1024 + 1 }
    let raw = stream.read_body(cap)
    if req.max_body > 0 && raw.len() > req.max_body {
        out.net_err = "response body too large"
        return out
    }
    let dec = maybe_decompress(stream.header("content-encoding"), raw)
    if req.max_body > 0 && dec.len() > req.max_body {
        out.net_err = "response body too large"
        return out
    }
    out.body = dec.to_str()
    out.body_bytes = dec
    out
}

// ---- Form & URL helpers --------------------------------------------------------

pub fn form_escape(s: str) -> str {
    let hex = "0123456789ABCDEF"
    let n = str.len(s)
    var sb = StringBuilder.with_capacity(n + 16)
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(s, i)
        if util.is_ascii_alnum(c) || c == 45 || c == 46 || c == 95 || c == 126 {
            sb.push_byte(c)
        } else {
            sb.push_byte(37)
            sb.push_byte(str.byte_at(hex, (c >> 4) & 15))
            sb.push_byte(str.byte_at(hex, c & 15))
        }
        i += 1
    }
    sb.finish()
}

pub fn form_encode(keys: StrVec, vals: StrVec) -> str {
    var sb = StringBuilder.new()
    var any = false
    var i: i64 = 0
    while i < keys.len() && i < vals.len() {
        let v = vals.get(i)
        if str.len(v) > 0 {
            if any { sb.push_byte(38) }
            any = true
            sb.push_str(form_escape(keys.get(i)))
            sb.push_byte(61)
            sb.push_str(form_escape(v))
        }
        i += 1
    }
    sb.finish()
}

fn hex_val(c: i64) -> i64 {
    if c >= 48 && c <= 57 { return c - 48 }
    if c >= 65 && c <= 70 { return c - 55 }
    if c >= 97 && c <= 102 { return c - 87 }
    -1
}

pub fn form_unescape(s: str) -> str {
    let n = str.len(s)
    var out = Bytes.with_capacity(n)
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(s, i)
        if c == 43 {
            out.push(32)
            i += 1
        } else if c == 37 && i + 2 < n {
            let h1 = hex_val(str.byte_at(s, i + 1))
            let h2 = hex_val(str.byte_at(s, i + 2))
            if h1 >= 0 && h2 >= 0 {
                out.push((h1 << 4) | h2)
                i += 3
            } else {
                out.push(c)
                i += 1
            }
        } else {
            out.push(c)
            i += 1
        }
    }
    out.to_str()
}

pub fn query_value(query: str, key: str) -> str {
    let parts = str.split(query, "&")
    var i: i64 = 0
    while i < parts.len() {
        let kv = parts.get(i)
        i += 1
        let eq = str.find(kv, "=")
        if eq <= 0 { continue }
        if str.eq(str.slice(kv, 0, eq), key) {
            return form_unescape(str.slice(kv, eq + 1, str.len(kv)))
        }
    }
    ""
}

test "mcp_http form encoding and query parsing" {
    var ks = StrVec.new(); ks.push("a"); ks.push("skip"); ks.push("b")
    var vs = StrVec.new(); vs.push("x y/z"); vs.push(""); vs.push("\u{00FC}&=")
    let f = form_encode(ks, vs)
    assert(str.eq(f, "a=x%20y%2Fz&b=%C3%BC%26%3D"))
    assert(str.eq(query_value(f, "a"), "x y/z"))
    assert(str.eq(query_value(f, "b"), "\u{00FC}&="))
    assert(str.eq(query_value("q=a+b", "q"), "a b"))
    assert(str.eq(query_value("q=1", "x"), ""))
}
