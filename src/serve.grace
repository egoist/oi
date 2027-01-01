//! `oi serve`: local HTTP daemon (OpenAPI 3.1 at `/openapi.json`, SSE at `/events`).
//!
//! Security:
//! - Binds `127.0.0.1` unless `--host` says otherwise.
//! - DNS-rebinding defense via `Host` validation; CSRF defense via `Origin` validation.
//! - Bearer token auth (`--token`, `OI_SERVE_TOKEN`, or non-loopback `--host`) written
//!   to `<data_dir>/serve.json` with `0600` permissions.
//! - Optional embedded `--web` single-page UI with clickjacking headers (`X-Frame-Options: DENY`,
//!   `Content-Security-Policy: frame-ancestors 'none'`).

use std.str
use std.fs
use std.sys
use std.crypto
use std.compress
use std.net.{TcpListener, TcpStream, is_ipv4_literal, is_ipv6_literal}
use std.thread
use std.json
use std.json.{JsonDoc}
use std.sync.{Mutex, Semaphore, Shared}
use std.collections.{Dict}
use util
use json_util
use version
use config
use catalog
use store
use media
use checkpoint
use rewind
use expand
use engine_types
use kernel

pub const MAX_BODY: i64 = 32 * 1024 * 1024
const MAX_SSE_QUEUED: i64 = 1024

pub struct Options {
    pub port: i64,
    pub host: str,
    pub allow_hosts: StrVec,
    pub require_token: bool,
    pub web: bool,
    pub has_models_fn: bool,
    pub models_fn: fn(mut kernel.Kernel) -> str with fs.Read,
}

fn default_models_fn(mut k: kernel.Kernel) -> str with fs.Read {
    let _ = k
    ""
}

pub fn default_options() -> Options {
    Options {
        port: 4096,
        host: "",
        allow_hosts: StrVec.new(),
        require_token: false,
        web: false,
        has_models_fn: false,
        models_fn: default_models_fn,
    }
}

// ---- Security & URL Helpers ----------------------------------------------------

/// Returns `Host` header without its port (IPv6 literals keep their brackets).
pub fn host_name(host: str) -> str {
    let n = str.len(host)
    if n == 0 { return "" }
    if str.byte_at(host, 0) == 91 { // '['
        let rb = str.find(host, "]")
        if rb >= 0 { return str.slice(host, 0, rb + 1) }
        return util.str_clone(host)
    }
    let col = str.rfind(host, ":")
    if col >= 0 { return str.slice(host, 0, col) }
    util.str_clone(host)
}

pub fn is_loopback_host(host: str) -> bool {
    if str.len(host) == 0 { return true }
    let name = host_name(host)
    str.eq(name, "127.0.0.1") || str.eq(name, "localhost") || str.eq(name, "[::1]")
}

pub fn host_allowed(exposed: bool, allow_hosts: StrVec, host: str) -> bool {
    if is_loopback_host(host) { return true }
    if !exposed { return false }
    let name = host_name(host)
    let bare = util.trim_chars(name, "[]")
    if is_ipv4_literal(bare) || is_ipv6_literal(bare) { return true }
    var i: i64 = 0
    while i < allow_hosts.len() {
        if util.eq_ignore_ascii_case(allow_hosts.get(i), name) { return true }
        i += 1
    }
    false
}

pub fn origin_allowed(origin: str, host: str) -> bool {
    if str.len(origin) == 0 { return true }
    let sep = str.find(origin, "://")
    if sep < 0 { return false }
    let o = str.slice(origin, sep + 3, str.len(origin))
    if util.eq_ignore_ascii_case(o, host) { return true }
    let hn = host_name(o)
    util.eq_ignore_ascii_case(hn, "localhost") || str.eq(hn, "127.0.0.1") || str.eq(hn, "[::1]")
}

pub fn is_web_route(path: str) -> bool {
    str.eq(path, "/") || str.eq(path, "/index.html") || str.starts_with(path, "/s/")
}

pub fn query_param(query: str, key: str) -> str {
    if str.len(query) == 0 || str.len(key) == 0 { return "" }
    let parts = str.split(query, "&")
    var i: i64 = 0
    while i < parts.len() {
        let kv = parts.get(i)
        let eq = str.find(kv, "=")
        if eq > 0 && str.eq(str.slice(kv, 0, eq), key) {
            return str.slice(kv, eq + 1, str.len(kv))
        }
        i += 1
    }
    ""
}

fn hex_val(c: i64) -> i64 {
    if c >= 48 && c <= 57 { return c - 48 }
    if c >= 65 && c <= 70 { return c - 55 }
    if c >= 97 && c <= 102 { return c - 87 }
    -1
}

pub fn url_decode(s: str) -> str {
    if str.find(s, "%") < 0 && str.find(s, "+") < 0 { return util.str_clone(s) }
    let n = str.len(s)
    var out = Bytes.with_capacity(n)
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(s, i) & 255
        if c == 43 { // '+'
            out.push(32)
        } else if c == 37 && i + 2 < n { // '%'
            let h1 = hex_val(str.byte_at(s, i + 1) & 255)
            let h2 = hex_val(str.byte_at(s, i + 2) & 255)
            if h1 >= 0 && h2 >= 0 {
                out.push((h1 << 4) | h2)
                i += 2
            } else {
                out.push(c)
            }
        } else {
            out.push(c)
        }
        i += 1
    }
    out.to_str()
}

pub fn model_caps(mut sb: StringBuilder, m: catalog.Model) {
    if !m.reasoning {
        sb.push_str("\"efforts\":[]")
    } else if str.len(m.efforts) == 0 {
        sb.push_str("\"efforts\":null")
    } else {
        let effs = str.split(m.efforts, ",")
        sb.push_str("\"efforts\":[")
        var i: i64 = 0
        while i < effs.len() {
            if i > 0 { sb.push_byte(44) }
            json_util.push_quoted(mut sb, effs.get(i))
            i += 1
        }
        sb.push_byte(93)
    }
    sb.push_str(",\"fast\":")
    sb.push_str(if m.fast_mode() != catalog.FAST_NONE { "true" } else { "false" })
}

// ---- Command Queue & SSE Hub ---------------------------------------------------

const CMD_NEW_SESSION: i64     = 1
const CMD_PROMPT: i64          = 2
const CMD_REWIND: i64          = 3
const CMD_EXPORT: i64          = 4
const CMD_IMPORT: i64          = 5
const CMD_CANCEL: i64          = 6
const CMD_CHILDREN: i64        = 7
const CMD_COMMANDS: i64        = 8
const CMD_MODELS: i64          = 9
const CMD_ADD_PROJECT: i64     = 10
const CMD_REMOVE_PROJECT: i64  = 11
const CMD_LIST_SESSIONS: i64   = 12
const CMD_SHOW_SESSION: i64    = 13
const CMD_SHOW_TREE: i64       = 14
const CMD_LIST_PROJECTS: i64   = 15
const CMD_LIST_PERMS: i64      = 16
const CMD_ANSWER_PERM: i64     = 17

struct CmdResp {
    done: bool,
    status: i64,
    ctype: str,
    body: str,
}

struct PendingCmd {
    kind: i64,
    sid: str,
    arg: str,
    ok_status: i64,
    resp: Shared[Mutex[CmdResp]],
    sig: Shared[Semaphore],
}

struct SseSubState {
    closed: bool,
    frames: StrVec,
}

struct SseSubEntry {
    id: i64,
    filter: str,
    state: Shared[Mutex[SseSubState]],
    sig: Shared[Semaphore],
}

struct PendingPerm {
    perm_id: str,
    ask_id: i64,
    update_json: str,
}

struct WaitingPrompt {
    active: bool,
    turn_id: i64,
    sid: str,
    model_ref: str,
    resp: Shared[Mutex[CmdResp]],
    sig: Shared[Semaphore],
}

struct ServeHub {
    cmds: Vec[PendingCmd],
    subs: Vec[SseSubEntry],
    next_sub_id: i64,
}

fn take_cmds(mut h: ServeHub) -> Vec[PendingCmd] {
    let out = take h.cmds
    h.cmds = Vec.new()
    out
}

struct ServeConfig {
    token: str,
    exposed: bool,
    allow_hosts: StrVec,
    web: bool,
    data_dir: str,
    home_dir: str,
}

fn clone_serve_cfg(c: ServeConfig) -> ServeConfig {
    ServeConfig {
        token: util.str_clone(c.token),
        exposed: c.exposed,
        allow_hosts: util.clone_strvec(c.allow_hosts),
        web: c.web,
        data_dir: util.str_clone(c.data_dir),
        home_dir: util.str_clone(c.home_dir),
    }
}

fn submit_cmd(
    hub: Shared[Mutex[ServeHub]],
    q: engine_types.CompletionQueue,
    kind: i64,
    sid: str,
    arg: str,
    ok_status: i64,
) -> CmdResp {
    let resp_box = Shared.new(Mutex.new(CmdResp { done: false, status: 500, ctype: "application/json", body: "{\"error\":\"internal error\"}" }))
    let sig = Shared.new(Semaphore.new(0))
    let cmd = PendingCmd {
        kind: kind,
        sid: util.str_clone(sid),
        arg: util.str_clone(arg),
        ok_status: ok_status,
        resp: resp_box.clone(),
        sig: sig.clone(),
    }
    var g = hub.get().lock()
    g.get_mut().cmds.push(take cmd)
    g.unlock()
    q.wake()
    sig.get().acquire()
    var rg = resp_box.get().lock()
    let out = CmdResp {
        done: rg.get().done,
        status: rg.get().status,
        ctype: util.str_clone(rg.get().ctype),
        body: util.str_clone(rg.get().body),
    }
    rg.unlock()
    out
}

fn finish_cmd_resp(resp_box: Shared[Mutex[CmdResp]], sig: Shared[Semaphore], status: i64, ctype: str, body: str) {
    var rg = resp_box.get().lock()
    rg.get_mut().done = true
    rg.get_mut().status = status
    rg.get_mut().ctype = util.str_clone(ctype)
    rg.get_mut().body = util.str_clone(body)
    rg.unlock()
    sig.get().release()
}

// ---- HTTP/1.1 Wire Parsing & Response Writing ----------------------------------

struct HttpReq {
    ok: bool,
    too_large: bool,
    method: str,
    path: str,
    query: str,
    host: str,
    authorization: str,
    accept_encoding: str,
    origin: str,
    body: Bytes,
}

fn find_crlfcrlf(buf: Bytes) -> i64 {
    let n = buf.len()
    var i: i64 = 0
    while i + 3 < n {
        if buf[i] == 13 && buf[i + 1] == 10 && buf[i + 2] == 13 && buf[i + 3] == 10 { return i }
        i += 1
    }
    -1
}

fn find_crlf_from(buf: Bytes, from: i64) -> i64 {
    let n = buf.len()
    var i = from
    while i + 1 < n {
        if buf[i] == 13 && buf[i + 1] == 10 { return i }
        i += 1
    }
    -1
}

fn parse_hex_i64(s: str) -> i64 {
    let t = util.trim_space(s)
    if str.len(t) == 0 { return -1 }
    var v: i64 = 0
    var i: i64 = 0
    while i < str.len(t) {
        let c = str.byte_at(t, i) & 255
        if c == 59 { break } // chunk extension ';'
        let hv = hex_val(c)
        if hv < 0 { return -1 }
        v = (v << 4) | hv
        if v > MAX_BODY + 1024 { return v }
        i += 1
    }
    v
}

fn read_http_request(sock: TcpStream) -> HttpReq {
    var empty = HttpReq {
        ok: false, too_large: false, method: "", path: "", query: "",
        host: "", authorization: "", accept_encoding: "", origin: "", body: Bytes.new(),
    }
    sock.set_timeout_ms(30000)
    var buf = Bytes.with_capacity(8192)
    var hdr_end: i64 = -1
    while true {
        hdr_end = find_crlfcrlf(buf)
        if hdr_end >= 0 { break }
        if buf.len() > 65536 { return empty }
        let nr = sock.read_into(mut buf, 8192)
        if nr <= 0 { return empty }
    }
    let head_s = buf.slice_str(0, hdr_end)
    let first_nl = str.find(head_s, "\r\n")
    let req_line = if first_nl >= 0 { str.slice(head_s, 0, first_nl) } else { head_s }
    let sp1 = str.find(req_line, " ")
    if sp1 <= 0 { return empty }
    let method = str.slice(req_line, 0, sp1)
    let rest1 = str.slice(req_line, sp1 + 1, str.len(req_line))
    let sp2 = str.find(rest1, " ")
    let target = if sp2 > 0 { str.slice(rest1, 0, sp2) } else { rest1 }
    let qpos = str.find(target, "?")
    let path = if qpos >= 0 { str.slice(target, 0, qpos) } else { util.str_clone(target) }
    let query = if qpos >= 0 { str.slice(target, qpos + 1, str.len(target)) } else { "" }

    var host = ""
    var auth = ""
    var accept_enc = ""
    var origin = ""
    var content_len: i64 = -1
    var chunked = false
    var expect_100 = false

    if first_nl >= 0 && first_nl + 2 <= str.len(head_s) {
        let hdr_lines = str.split(str.slice(head_s, first_nl + 2, str.len(head_s)), "\r\n")
        var hi: i64 = 0
        while hi < hdr_lines.len() {
            let ln = hdr_lines.get(hi)
            let col = str.find(ln, ":")
            if col > 0 {
                let k = str.to_lower(util.trim_space(str.slice(ln, 0, col)))
                let v = util.trim_space(str.slice(ln, col + 1, str.len(ln)))
                if str.eq(k, "host") { host = v }
                else if str.eq(k, "authorization") { auth = v }
                else if str.eq(k, "accept-encoding") { accept_enc = v }
                else if str.eq(k, "origin") { origin = v }
                else if str.eq(k, "content-length") { content_len = str.parse_i64_or(v, -1) }
                else if str.eq(k, "transfer-encoding") {
                    if str.contains(str.to_lower(v), "chunked") { chunked = true }
                } else if str.eq(k, "expect") {
                    if str.contains(str.to_lower(v), "100-continue") { expect_100 = true }
                }
            }
            hi += 1
        }
    }

    if content_len > MAX_BODY {
        empty.too_large = true
        return empty
    }

    var body = Bytes.new()
    let body_start = hdr_end + 4
    buf.shift_front(body_start)

    if expect_100 && (content_len > 0 || chunked) {
        let _ = sock.write_all(Bytes.from_str("HTTP/1.1 100 Continue\r\n\r\n"))
    }

    if chunked {
        while true {
            var le = find_crlf_from(buf, 0)
            while le < 0 {
                if buf.len() > 1024 { return empty }
                let nr = sock.read_into(mut buf, 8192)
                if nr <= 0 { return empty }
                le = find_crlf_from(buf, 0)
            }
            let sz = parse_hex_i64(buf.slice_str(0, le))
            if sz < 0 { return empty }
            buf.shift_front(le + 2)
            if sz == 0 { break }
            if body.len() + sz > MAX_BODY {
                empty.too_large = true
                return empty
            }
            while buf.len() < sz + 2 {
                let need = sz + 2 - buf.len()
                let ask = if need < 65536 { need } else { 65536 }
                let nr = sock.read_into(mut buf, ask)
                if nr <= 0 { return empty }
            }
            body.push_bytes_slice(buf, 0, sz)
            buf.shift_front(sz + 2)
        }
    } else if content_len > 0 {
        while buf.len() < content_len {
            let need = content_len - buf.len()
            let ask = if need < 65536 { need } else { 65536 }
            let nr = sock.read_into(mut buf, ask)
            if nr <= 0 { return empty }
        }
        body.push_bytes_slice(buf, 0, content_len)
    }

    HttpReq {
        ok: true, too_large: false, method: method, path: path, query: query,
        host: host, authorization: auth, accept_encoding: accept_enc, origin: origin, body: body,
    }
}

fn status_reason(code: i64) -> str {
    if code == 200 { return "OK" }
    if code == 201 { return "Created" }
    if code == 202 { return "Accepted" }
    if code == 204 { return "No Content" }
    if code == 400 { return "Bad Request" }
    if code == 401 { return "Unauthorized" }
    if code == 403 { return "Forbidden" }
    if code == 404 { return "Not Found" }
    if code == 409 { return "Conflict" }
    if code == 413 { return "Payload Too Large" }
    if code == 500 { return "Internal Server Error" }
    "OK"
}

fn write_response_bytes(sock: TcpStream, status: i64, ctype: str, extra_headers: str, body: Bytes) {
    var hdr = StringBuilder.with_capacity(256)
    hdr.push_str("HTTP/1.1 ")
    hdr.push_i64(status)
    hdr.push_byte(32)
    hdr.push_str(status_reason(status))
    hdr.push_str("\r\nContent-Type: ")
    hdr.push_str(ctype)
    hdr.push_str("\r\nContent-Length: ")
    hdr.push_i64(body.len())
    hdr.push_str("\r\nConnection: close\r\n")
    if str.len(extra_headers) > 0 { hdr.push_str(extra_headers) }
    hdr.push_str("\r\n")
    let _ = sock.write_all(Bytes.from_str(hdr.finish()))
    if body.len() > 0 { let _ = sock.write_all(body) }
}

fn write_response(sock: TcpStream, status: i64, ctype: str, body: str) {
    write_response_bytes(sock, status, ctype, "", Bytes.from_str(body))
}

fn write_json(sock: TcpStream, status: i64, body: str) {
    write_response(sock, status, "application/json", body)
}

fn serve_web_page(sock: TcpStream, accept_encoding: str) {
    var body = Bytes.new()
    body.push_bytes(version.WEB_UI_BYTES)
    var use_gzip = false
    if version.WEB_UI_GZIP {
        if str.contains(str.to_lower(accept_encoding), "gzip") {
            use_gzip = true
        } else {
            let dec = compress.gzip_decompress_checked(body)
            if !dec.ok {
                write_response(sock, 500, "text/plain", "cannot inflate the web UI")
                return
            }
            body = take dec.data
        }
    }
    var extra = "Cache-Control: no-cache\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'\r\n"
    if use_gzip { extra = extra + "Content-Encoding: gzip\r\n" }
    write_response_bytes(sock, 200, "text/html; charset=utf-8", extra, body)
}

// ---- Worker-Side FS & Upload Helpers -------------------------------------------

fn abs_path_from_home(home: str, raw: str) -> str {
    let p = util.trim_space(raw)
    var full = p
    if str.eq(p, "~") {
        full = util.str_clone(home)
    } else if str.starts_with(p, "~/") || str.starts_with(p, "~\\") {
        full = util.path_join(home, str.slice(p, 2, str.len(p)))
    }
    if str.len(full) == 0 || !util.is_abs(full) { return "" }
    util.resolve_path("/", full)
}

fn sort_names_visible_first(mut list: StrVec) {
    let n = list.len()
    var i: i64 = 1
    while i < n {
        let cur = list.get(i)
        let cur_h = str.len(cur) > 0 && str.byte_at(cur, 0) == 46
        let cur_l = str.to_lower(cur)
        var j = i
        while j > 0 {
            let prev = list.get(j - 1)
            let prev_h = str.len(prev) > 0 && str.byte_at(prev, 0) == 46
            var swap = false
            if cur_h != prev_h {
                swap = !cur_h
            } else {
                swap = str.cmp(cur_l, str.to_lower(prev)) < 0
            }
            if !swap { break }
            list.set(j, prev)
            j -= 1
        }
        list.set(j, cur)
        i += 1
    }
}

fn handle_fs(sock: TcpStream, home: str, raw_path: str, with_files: bool) with fs.Read {
    let path = abs_path_from_home(home, if str.len(raw_path) > 0 { raw_path } else { "~" })
    if str.len(path) == 0 {
        write_json(sock, 400, "{\"error\":\"path must be absolute (or start with ~)\"}")
        return
    }
    if !fs.exists(path) {
        write_json(sock, 404, "{\"error\":\"no such directory\",\"path\":" + json_util.quote(path) + "}")
        return
    }
    if !fs.is_dir(path) {
        write_json(sock, 404, "{\"error\":\"not a directory\",\"path\":" + json_util.quote(path) + "}")
        return
    }
    let ents = fs.read_dir_entries(path)
    var dirs = StrVec.new()
    var files = StrVec.new()
    var i: i64 = 0
    while i < ents.len() && dirs.len() + files.len() < 5000 {
        let nm = ents.name(i)
        let kd = ents.kind(i)
        var is_d = kd == fs.ENTRY_DIR
        if kd == fs.ENTRY_LINK || kd == fs.ENTRY_OTHER {
            is_d = fs.is_dir(util.path_join(path, nm))
        }
        if is_d {
            dirs.push(nm)
        } else if with_files {
            files.push(nm)
        }
        i += 1
    }
    sort_names_visible_first(mut dirs)
    sort_names_visible_first(mut files)
    let parent = if str.eq(path, "/") { "" } else { util.dirname(path) }
    var sb = StringBuilder.new()
    sb.push_str("{\"path\":")
    json_util.push_quoted(mut sb, path)
    sb.push_str(",\"parent\":")
    json_util.push_quoted(mut sb, parent)
    sb.push_str(",\"home\":")
    json_util.push_quoted(mut sb, home)
    sb.push_str(",\"sep\":\"/\",\"dirs\":")
    sb.push_str(json_util.strvec_to_json(dirs))
    sb.push_str(",\"files\":")
    sb.push_str(json_util.strvec_to_json(files))
    sb.push_byte(125)
    write_json(sock, 200, sb.finish())
}

fn handle_upload(sock: TcpStream, data_dir: str, raw_name: str, body: Bytes) with fs.Write {
    let saved = media.save_upload(data_dir, raw_name, body)
    if !saved.ok {
        write_json(sock, 500, "{\"error\":\"write failed\"}")
        return
    }
    write_json(sock, 201, "{\"path\":" + json_util.quote(saved.path) + ",\"name\":" + json_util.quote(saved.name) + ",\"size\":" + str.from_i64(body.len()) + "}")
}

fn handle_events_stream(
    sock: TcpStream,
    hub: Shared[Mutex[ServeHub]],
    filter: str,
) {
    let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n: oi event stream\n\n"
    if !sock.write_all(Bytes.from_str(hdr)) { return }

    let sub_state = Shared.new(Mutex.new(SseSubState { closed: false, frames: StrVec.new() }))
    let sig = Shared.new(Semaphore.new(0))
    var sub_id: i64 = 0
    var hg = hub.get().lock()
    hg.get_mut().next_sub_id += 1
    sub_id = hg.get().next_sub_id
    hg.get_mut().subs.push(SseSubEntry {
        id: sub_id,
        filter: util.str_clone(filter),
        state: sub_state.clone(),
        sig: sig.clone(),
    })
    hg.unlock()

    let keepalive_ms: i64 = 15000
    var last = util.mono_ms()
    while true {
        var batch = StrVec.new()
        var sg = sub_state.get().lock()
        let closed = sg.get().closed
        if sg.get().frames.len() > 0 {
            batch = util.clone_strvec(sg.get().frames)
            sg.get_mut().frames.clear()
        }
        sg.unlock()

        if batch.len() > 0 {
            var i: i64 = 0
            var failed = false
            while i < batch.len() {
                if !sock.write_all(Bytes.from_str(batch.get(i))) { failed = true; break }
                i += 1
            }
            if failed { break }
            last = util.mono_ms()
            if closed { break }
            continue
        }
        if closed { break }
        if sock.is_peer_closed() { break }

        let elapsed = util.mono_ms() - last
        var wait_ms = keepalive_ms - elapsed
        if wait_ms < 100 { wait_ms = 100 }
        let _ = sig.get().try_acquire_ns(wait_ms * 1_000_000)

        if util.mono_ms() - last >= keepalive_ms {
            if !sock.write_all(Bytes.from_str(": keepalive\n\n")) { break }
            last = util.mono_ms()
        }
    }

    // Unregister subscriber
    var ug = hub.get().lock()
    var kept: Vec[SseSubEntry] = Vec.new()
    var si: i64 = 0
    while si < ug.get().subs.len() {
        if ug.get().subs[si].id != sub_id {
            kept.push(SseSubEntry {
                id: ug.get().subs[si].id,
                filter: util.str_clone(ug.get().subs[si].filter),
                state: ug.get().subs[si].state.clone(),
                sig: ug.get().subs[si].sig.clone(),
            })
        }
        si += 1
    }
    ug.get_mut().subs = take kept
    ug.unlock()
}

// ---- Connection Worker ---------------------------------------------------------

fn handle_connection(
    mut sock: TcpStream,
    hub: Shared[Mutex[ServeHub]],
    q: engine_types.CompletionQueue,
    scfg: ServeConfig,
) with fs.Read + fs.Write {
    defer { sock.close() }
    let req = read_http_request(sock)
    if req.too_large {
        write_json(sock, 413, "{\"error\":\"request body over 32 MB\"}")
        return
    }
    if !req.ok { return }

    if !host_allowed(scfg.exposed, scfg.allow_hosts, req.host) {
        write_json(sock, 403, "{\"error\":\"bad Host header\"}")
        return
    }
    if str.eq(req.path, "/health") {
        let tok_b = if str.len(scfg.token) > 0 { "true" } else { "false" }
        write_json(sock, 200, "{\"ok\":true,\"name\":\"oi\",\"version\":" + json_util.quote(version.VERSION) + ",\"token\":" + tok_b + "}")
        return
    }
    if scfg.web && str.eq(req.method, "GET") && is_web_route(req.path) {
        serve_web_page(sock, req.accept_encoding)
        return
    }
    if !origin_allowed(req.origin, req.host) {
        write_json(sock, 403, "{\"error\":\"cross-site request refused\"}")
        return
    }
    if str.len(scfg.token) > 0 {
        let bearer = "Bearer " + scfg.token
        if !str.eq(req.authorization, bearer) && !str.eq(query_param(req.query, "token"), scfg.token) {
            write_json(sock, 401, "{\"error\":\"missing or bad bearer token (see serve.json)\"}")
            return
        }
    }

    let trimmed_path = util.trim_chars(req.path, "/")
    let parts = if str.len(trimmed_path) > 0 { str.split(trimmed_path, "/") } else { StrVec.new() }
    let first = if parts.len() > 0 { parts.get(0) } else { "" }
    let sid = if parts.len() > 1 { parts.get(1) } else { "" }
    let sub = if parts.len() > 2 { parts.get(2) } else { "" }
    let is_get = str.eq(req.method, "GET")
    let is_post = str.eq(req.method, "POST")
    let is_delete = str.eq(req.method, "DELETE")
    let body_str = req.body.to_str()

    if is_get && str.eq(first, "openapi.json") {
        write_json(sock, 200, openapi_spec())
        return
    }
    if is_get && str.eq(first, "events") {
        handle_events_stream(sock, hub, query_param(req.query, "session"))
        return
    }
    if is_get && str.eq(first, "commands") {
        let r = submit_cmd(hub, q, CMD_COMMANDS, "", "", 200)
        write_response(sock, r.status, r.ctype, r.body)
        return
    }
    if is_get && str.eq(first, "models") {
        let r = submit_cmd(hub, q, CMD_MODELS, "", "", 200)
        write_response(sock, r.status, r.ctype, r.body)
        return
    }
    if str.eq(first, "session") {
        if is_get && str.len(sid) == 0 {
            let r = submit_cmd(hub, q, CMD_LIST_SESSIONS, "", req.query, 200)
            write_response(sock, r.status, r.ctype, r.body)
            return
        }
        if is_post && str.len(sid) == 0 {
            let d = json.parse(body_str)
            let cwd = if d.is_valid() && d.root_kind() == json_util.J_OBJECT { json_util.obj_str_or(d, 0, "cwd", "") } else { "" }
            let r = submit_cmd(hub, q, CMD_NEW_SESSION, "", cwd, 201)
            write_response(sock, r.status, r.ctype, r.body)
            return
        }
        if is_get && str.len(sub) == 0 {
            let r = submit_cmd(hub, q, CMD_SHOW_SESSION, sid, "", 200)
            write_response(sock, r.status, r.ctype, r.body)
            return
        }
        if is_get && str.eq(sub, "tree") {
            let r = submit_cmd(hub, q, CMD_SHOW_TREE, sid, "", 200)
            write_response(sock, r.status, r.ctype, r.body)
            return
        }
        if is_get && str.eq(sub, "children") {
            let r = submit_cmd(hub, q, CMD_CHILDREN, sid, "", 200)
            write_response(sock, r.status, r.ctype, r.body)
            return
        }
        if is_get && str.eq(sub, "checkpoint") {
            let r = submit_cmd(hub, q, CMD_EXPORT, sid, "", 200)
            write_response(sock, r.status, r.ctype, r.body)
            return
        }
        if is_post && str.eq(sub, "prompt") {
            let d = json.parse(body_str)
            var has_any = false
            if d.is_valid() && d.root_kind() == json_util.J_OBJECT {
                if str.len(json_util.obj_str_or(d, 0, "text", "")) > 0 { has_any = true }
                let ii = d.obj_find(0, "images")
                if ii >= 0 && d.node_kind(ii) == json_util.J_ARRAY && d.node_len(ii) > 0 { has_any = true }
                let fi = d.obj_find(0, "files")
                if fi >= 0 && d.node_kind(fi) == json_util.J_ARRAY && d.node_len(fi) > 0 { has_any = true }
            }
            if !has_any {
                write_json(sock, 400, "{\"error\":\"text is required\"}")
                return
            }
            let r = submit_cmd(hub, q, CMD_PROMPT, sid, body_str, 200)
            write_response(sock, r.status, r.ctype, r.body)
            return
        }
        if is_post && str.eq(sub, "cancel") {
            let r = submit_cmd(hub, q, CMD_CANCEL, sid, "", 202)
            write_response(sock, r.status, r.ctype, r.body)
            return
        }
        if is_post && str.eq(sub, "rewind") {
            let d = json.parse(body_str)
            let ev_id = if d.is_valid() && d.root_kind() == json_util.J_OBJECT { json_util.obj_str_or(d, 0, "event_id", "") } else { "" }
            if str.len(ev_id) == 0 {
                write_json(sock, 400, "{\"error\":\"event_id is required\"}")
                return
            }
            let r = submit_cmd(hub, q, CMD_REWIND, sid, body_str, 200)
            write_response(sock, r.status, r.ctype, r.body)
            return
        }
    }
    if str.eq(first, "project") && str.len(sid) == 0 {
        if is_get {
            let r = submit_cmd(hub, q, CMD_LIST_PROJECTS, "", "", 200)
            write_response(sock, r.status, r.ctype, r.body)
            return
        }
        if is_post || is_delete {
            let d = json.parse(body_str)
            let raw = if d.is_valid() && d.root_kind() == json_util.J_OBJECT { json_util.obj_str_or(d, 0, "path", "") } else { "" }
            let abs = abs_path_from_home(scfg.home_dir, raw)
            if str.len(abs) == 0 {
                write_json(sock, 400, "{\"error\":\"path must be absolute (or start with ~)\"}")
                return
            }
            if is_post && !fs.is_dir(abs) {
                write_json(sock, 400, "{\"error\":\"not a directory\"}")
                return
            }
            let r = submit_cmd(hub, q, if is_post { CMD_ADD_PROJECT } else { CMD_REMOVE_PROJECT }, "", abs, if is_post { 201 } else { 200 })
            write_response(sock, r.status, r.ctype, r.body)
            return
        }
    }
    if is_post && str.eq(first, "upload") && str.len(sid) == 0 {
        handle_upload(sock, scfg.data_dir, url_decode(query_param(req.query, "name")), req.body)
        return
    }
    if is_get && str.eq(first, "fs") && str.len(sid) == 0 {
        handle_fs(sock, scfg.home_dir, url_decode(query_param(req.query, "path")), str.eq(query_param(req.query, "files"), "1"))
        return
    }
    if is_post && str.eq(first, "checkpoint") && str.len(sid) == 0 {
        let r = submit_cmd(hub, q, CMD_IMPORT, "", body_str, 201)
        write_response(sock, r.status, r.ctype, r.body)
        return
    }
    if str.eq(first, "permission") {
        if is_get && str.len(sid) == 0 {
            let r = submit_cmd(hub, q, CMD_LIST_PERMS, "", "", 200)
            write_response(sock, r.status, r.ctype, r.body)
            return
        }
        if is_post && str.len(sid) > 0 {
            let d = json.parse(body_str)
            let dec = if d.is_valid() && d.root_kind() == json_util.J_OBJECT { json_util.obj_str_or(d, 0, "decision", "") } else { "" }
            if !str.eq(dec, "allow") && !str.eq(dec, "always") && !str.eq(dec, "reject") {
                write_json(sock, 400, "{\"error\":\"decision must be allow|always|reject\"}")
                return
            }
            let r = submit_cmd(hub, q, CMD_ANSWER_PERM, sid, dec, 200)
            write_response(sock, r.status, r.ctype, r.body)
            return
        }
    }
    write_json(sock, 404, "{\"error\":\"not found\"}")
}

// ---- Main-Thread Command Execution & SSE Fan-Out -------------------------------

fn update_json(u: engine_types.Update) -> str {
    var sb = StringBuilder.with_capacity(256)
    sb.push_str("{\"session_id\":")
    json_util.push_quoted(mut sb, u.session_id)
    sb.push_str(",\"text\":")
    json_util.push_quoted(mut sb, u.text)
    sb.push_str(",\"tool_id\":")
    json_util.push_quoted(mut sb, u.tool_id)
    sb.push_str(",\"tool_name\":")
    json_util.push_quoted(mut sb, u.tool_name)
    sb.push_str(",\"is_error\":")
    sb.push_str(if u.is_error { "true" } else { "false" })
    sb.push_str(",\"parent_session_id\":")
    json_util.push_quoted(mut sb, u.parent_session_id)
    sb.push_str(",\"parent_tool_id\":")
    json_util.push_quoted(mut sb, u.parent_tool_id)
    sb.push_str(",\"root_session_id\":")
    json_util.push_quoted(mut sb, u.root_session_id)
    sb.push_str(",\"agent\":")
    json_util.push_quoted(mut sb, u.agent)
    sb.push_str(",\"depth\":")
    sb.push_i64(u.depth)
    sb.push_str(",\"tokens_in\":")
    sb.push_i64(u.tokens_in)
    sb.push_str(",\"tokens_out\":")
    sb.push_i64(u.tokens_out)
    sb.push_str(",\"cost_usd\":")
    sb.push_str(str.from_f64(u.cost_usd, 8))
    sb.push_str(",\"raw\":")
    json_util.push_quoted(mut sb, u.raw)
    sb.push_byte(125)
    sb.finish()
}

fn broadcast_update(hub: Shared[Mutex[ServeHub]], u: engine_types.Update) {
    let data = update_json(u)
    let frame = "event: " + engine_types.update_kind_name(u.kind) + "\ndata: " + data + "\n\n"
    var hg = hub.get().lock()
    var i: i64 = 0
    while i < hg.get().subs.len() {
        let flt = hg.get().subs[i].filter
        var matches = true
        if str.len(flt) > 0 && str.len(u.session_id) > 0 {
            let m1 = str.starts_with(u.session_id, flt)
            let m2 = str.len(u.root_session_id) > 0 && str.starts_with(u.root_session_id, flt)
            if !m1 && !m2 { matches = false }
        }
        if matches {
            var sg = hg.get().subs[i].state.get().lock()
            if sg.get().frames.len() >= MAX_SSE_QUEUED {
                // Drop oldest frame to keep slow clients bounded
                var trimmed = StrVec.new()
                var fi: i64 = 1
                while fi < sg.get().frames.len() {
                    trimmed.push(sg.get().frames.get(fi))
                    fi += 1
                }
                sg.get_mut().frames = take trimmed
            }
            sg.get_mut().frames.push(frame)
            sg.unlock()
            hg.get().subs[i].sig.get().release()
        }
        i += 1
    }
    hg.unlock()
}

fn exec_cmd(
    mut k: kernel.Kernel,
    opts: Options,
    mut perms: Vec[PendingPerm],
    mut waiting: Vec[WaitingPrompt],
    cmd: PendingCmd,
) with fs.Read + fs.Write {
    if cmd.kind == CMD_CANCEL {
        let ok = k.cancel_session(cmd.sid)
        let st = if ok { 202 } else { 409 }
        let body = if ok { "{\"ok\":true}" } else { "{\"error\":\"no turn is running on this session\"}" }
        finish_cmd_resp(cmd.resp, cmd.sig, st, "application/json", body)
        return
    }
    if cmd.kind == CMD_CHILDREN {
        let kids = k.store.children(cmd.sid)
        var sb = StringBuilder.new()
        sb.push_str("{\"children\":[")
        var i: i64 = 0
        while i < kids.len() {
            let c = kids.get(i)
            if i > 0 { sb.push_byte(44) }
            sb.push_str("{\"id\":")
            json_util.push_quoted(mut sb, c.id)
            sb.push_str(",\"agent\":")
            json_util.push_quoted(mut sb, c.agent)
            sb.push_str(",\"title\":")
            json_util.push_quoted(mut sb, c.title)
            sb.push_str(",\"state\":\"")
            sb.push_str(k.live_child_state(c.id))
            sb.push_str("\",\"events\":")
            sb.push_i64(c.n_events)
            sb.push_str(",\"spawn_event\":")
            json_util.push_quoted(mut sb, c.spawn_event)
            sb.push_byte(125)
            i += 1
        }
        sb.push_str("]}")
        finish_cmd_resp(cmd.resp, cmd.sig, cmd.ok_status, "application/json", sb.finish())
        return
    }
    if cmd.kind == CMD_NEW_SESSION {
        let cwd = if str.len(cmd.arg) > 0 { cmd.arg } else { k.cfg.cwd }
        let sid = k.store.create_session(cwd, "", "", "", "", "", "")
        if str.len(sid) == 0 {
            finish_cmd_resp(cmd.resp, cmd.sig, 500, "application/json", "{\"error\":" + json_util.quote(k.store.errmsg()) + "}")
            return
        }
        finish_cmd_resp(cmd.resp, cmd.sig, cmd.ok_status, "application/json", "{\"id\":" + json_util.quote(sid) + "}")
        return
    }
    if cmd.kind == CMD_LIST_SESSIONS {
        var lim = str.parse_i64_or(query_param(cmd.arg, "limit"), 100)
        if lim < 1 { lim = 1 }
        if lim > 2000 { lim = 2000 }
        let cwd = url_decode(query_param(cmd.arg, "cwd"))
        let list = if str.len(cwd) > 0 { k.store.list_sessions_in(cwd, lim) } else { k.store.list_sessions(lim) }
        var sb = StringBuilder.new()
        sb.push_str("{\"sessions\":[")
        var i: i64 = 0
        while i < list.len() {
            let info = list.get(i)
            if i > 0 { sb.push_byte(44) }
            sb.push_str("{\"id\":")
            json_util.push_quoted(mut sb, info.id)
            sb.push_str(",\"title\":")
            json_util.push_quoted(mut sb, info.title)
            sb.push_str(",\"cwd\":")
            json_util.push_quoted(mut sb, info.cwd)
            sb.push_str(",\"head\":")
            json_util.push_quoted(mut sb, info.head)
            sb.push_str(",\"events\":")
            sb.push_i64(info.n_events)
            sb.push_str(",\"created_ns\":")
            sb.push_i64(info.created_ns)
            sb.push_str(",\"running\":")
            sb.push_str(if k.is_busy_session(info.id) { "true" } else { "false" })
            sb.push_byte(125)
            i += 1
        }
        sb.push_str("]}")
        finish_cmd_resp(cmd.resp, cmd.sig, 200, "application/json", sb.finish())
        return
    }
    if cmd.kind == CMD_SHOW_SESSION {
        let info = k.store.get_session(cmd.sid)
        if !info.found {
            finish_cmd_resp(cmd.resp, cmd.sig, 404, "application/json", "{\"error\":\"no such session\"}")
            return
        }
        let path = k.store.path(info.head)
        var sb = StringBuilder.new()
        sb.push_str("{\"id\":")
        json_util.push_quoted(mut sb, info.id)
        sb.push_str(",\"title\":")
        json_util.push_quoted(mut sb, info.title)
        sb.push_str(",\"cwd\":")
        json_util.push_quoted(mut sb, info.cwd)
        sb.push_str(",\"head\":")
        json_util.push_quoted(mut sb, info.head)
        sb.push_str(",\"running\":")
        sb.push_str(if k.is_busy_session(info.id) { "true" } else { "false" })
        sb.push_str(",\"path\":[")
        var i: i64 = 0
        while i < path.len() {
            let ev = path.get(i)
            if i > 0 { sb.push_byte(44) }
            sb.push_str("{\"id\":")
            json_util.push_quoted(mut sb, ev.id)
            sb.push_str(",\"kind\":")
            json_util.push_quoted(mut sb, ev.kind)
            sb.push_str(",\"ts_ns\":")
            sb.push_i64(ev.ts_ns)
            sb.push_str(",\"tokens_in\":")
            sb.push_i64(ev.tokens_in)
            sb.push_str(",\"tokens_out\":")
            sb.push_i64(ev.tokens_out)
            sb.push_str(",\"tainted\":")
            sb.push_str(if ev.tainted { "true" } else { "false" })
            sb.push_str(",\"payload\":")
            sb.push_str(if str.len(ev.payload) > 0 { ev.payload } else { "{}" })
            sb.push_byte(125)
            i += 1
        }
        sb.push_str("]}")
        finish_cmd_resp(cmd.resp, cmd.sig, 200, "application/json", sb.finish())
        return
    }
    if cmd.kind == CMD_SHOW_TREE {
        let info = k.store.get_session(cmd.sid)
        if !info.found {
            finish_cmd_resp(cmd.resp, cmd.sig, 404, "text/plain", "no such session")
            return
        }
        let tree = checkpoint.render_store_tree(mut k.store, info.id)
        finish_cmd_resp(cmd.resp, cmd.sig, 200, "text/plain; charset=utf-8", tree)
        return
    }
    if cmd.kind == CMD_LIST_PROJECTS {
        let ps = k.store.list_projects()
        var sb = StringBuilder.new()
        sb.push_str("{\"default\":")
        json_util.push_quoted(mut sb, k.cfg.cwd)
        sb.push_str(",\"home\":")
        json_util.push_quoted(mut sb, util.home_dir(k.env))
        sb.push_str(",\"projects\":[")
        var i: i64 = 0
        while i < ps.paths.len() {
            let p = ps.paths.get(i)
            if i > 0 { sb.push_byte(44) }
            sb.push_str("{\"path\":")
            json_util.push_quoted(mut sb, p)
            sb.push_str(",\"name\":")
            json_util.push_quoted(mut sb, util.basename(p))
            sb.push_str(",\"sessions\":")
            sb.push_i64(ps.counts[i])
            sb.push_str(",\"last_ns\":")
            sb.push_i64(ps.last_nss[i])
            sb.push_byte(125)
            i += 1
        }
        sb.push_str("]}")
        finish_cmd_resp(cmd.resp, cmd.sig, 200, "application/json", sb.finish())
        return
    }
    if cmd.kind == CMD_ADD_PROJECT || cmd.kind == CMD_REMOVE_PROJECT {
        let ok = if cmd.kind == CMD_ADD_PROJECT { k.store.add_project(cmd.arg) } else { k.store.remove_project(cmd.arg) }
        if !ok {
            finish_cmd_resp(cmd.resp, cmd.sig, 500, "application/json", "{\"error\":" + json_util.quote(k.store.errmsg()) + "}")
            return
        }
        finish_cmd_resp(cmd.resp, cmd.sig, cmd.ok_status, "application/json", "{\"path\":" + json_util.quote(cmd.arg) + "}")
        return
    }
    if cmd.kind == CMD_MODELS {
        k.refresh_catalog_in_background()
        if opts.has_models_fn {
            let f = opts.models_fn
            let body = f(mut k)
            finish_cmd_resp(cmd.resp, cmd.sig, 200, "application/json", body)
            return
        }
        var sb = StringBuilder.new()
        sb.push_str("{\"current\":")
        json_util.push_quoted(mut sb, k.model.ref_str())
        sb.push_str(",\"effort\":")
        json_util.push_quoted(mut sb, k.cfg.effort)
        sb.push_str(",\"fast\":")
        sb.push_str(if k.cfg.fast { "true" } else { "false" })
        sb.push_str(",\"models\":[")
        var n: i64 = 0
        var mi: i64 = 0
        while mi < k.catalog.m_id.len() {
            let m = k.catalog.get_model_at(mi)
            if m.api != catalog.API_UNSUPPORTED {
                let pi = k.catalog.provider_index(m.provider)
                let pname = if pi >= 0 { k.catalog.prov_names.get(pi) } else { m.provider }
                if n > 0 { sb.push_byte(44) }
                sb.push_str("{\"id\":")
                json_util.push_quoted(mut sb, m.ref_str())
                sb.push_str(",\"name\":")
                json_util.push_quoted(mut sb, m.name)
                sb.push_str(",\"provider\":")
                json_util.push_quoted(mut sb, m.provider)
                sb.push_str(",\"provider_name\":")
                json_util.push_quoted(mut sb, pname)
                sb.push_str(",\"connected\":true,")
                model_caps(mut sb, m)
                sb.push_byte(125)
                n += 1
            }
            mi += 1
        }
        sb.push_str("]}")
        finish_cmd_resp(cmd.resp, cmd.sig, 200, "application/json", sb.finish())
        return
    }
    if cmd.kind == CMD_COMMANDS {
        var sb = StringBuilder.new()
        sb.push_str("{\"commands\":[{\"name\":\"compact\",\"description\":\"Summarize earlier messages to free context space\",\"argument_hint\":\"[focus]\",\"source\":\"builtin\"}")
        var ci: i64 = 0
        while ci < k.commands.list.len() {
            let c = k.commands.list[ci]
            sb.push_str(",{\"name\":")
            json_util.push_quoted(mut sb, c.name)
            sb.push_str(",\"description\":")
            json_util.push_quoted(mut sb, c.description)
            sb.push_str(",\"argument_hint\":")
            json_util.push_quoted(mut sb, c.argument_hint)
            sb.push_str(",\"source\":")
            json_util.push_quoted(mut sb, c.source)
            sb.push_byte(125)
            ci += 1
        }
        var si: i64 = 0
        while si < k.skills.list.len() {
            let sk = k.skills.list[si]
            sb.push_str(",{\"name\":")
            json_util.push_quoted(mut sb, sk.name)
            sb.push_str(",\"description\":")
            json_util.push_quoted(mut sb, sk.description)
            sb.push_str(",\"argument_hint\":\"[task]\",\"source\":")
            json_util.push_quoted(mut sb, sk.path)
            sb.push_byte(125)
            si += 1
        }
        sb.push_str("]}")
        finish_cmd_resp(cmd.resp, cmd.sig, 200, "application/json", sb.finish())
        return
    }
    if cmd.kind == CMD_REWIND {
        let doc = json.parse(cmd.arg)
        let ev_id = if doc.is_valid() && doc.root_kind() == json_util.J_OBJECT { json_util.obj_str_or(doc, 0, "event_id", "") } else { "" }
        let ev = k.store.get_event(ev_id)
        if !ev.found || (str.len(cmd.sid) > 0 && !str.starts_with(ev.session_id, cmd.sid)) {
            finish_cmd_resp(cmd.resp, cmd.sig, 404, "application/json", "{\"error\":\"no such event in this session\"}")
            return
        }
        if k.scope_of(ev.session_id) >= 0 {
            finish_cmd_resp(cmd.resp, cmd.sig, 409, "application/json", "{\"error\":\"the session is busy\"}")
            return
        }
        let files = if doc.is_valid() { json_util.obj_bool_or(doc, 0, "files", true) } else { true }
        let force = if doc.is_valid() { json_util.obj_bool_or(doc, 0, "force", false) } else { false }
        let res = rewind.rewind(mut k.store, k.cfg, k.env, ev.session_id, ev.id, files, force)
        if !res.ok {
            finish_cmd_resp(cmd.resp, cmd.sig, 404, "application/json", "{\"error\":\"no such event in this session\"}")
            return
        }
        finish_cmd_resp(cmd.resp, cmd.sig, 200, "application/json",
            "{\"session_id\":" + json_util.quote(ev.session_id) +
            ",\"head\":" + json_util.quote(ev.id) +
            ",\"restored\":" + json_util.strvec_to_json(res.outcome.restored) +
            ",\"conflicts\":" + json_util.strvec_to_json(res.outcome.conflicts) +
            ",\"failed\":" + json_util.strvec_to_json(res.outcome.failed) + "}")
        return
    }
    if cmd.kind == CMD_EXPORT {
        let ex = checkpoint.export_session(mut k.store, mut k.secrets, cmd.sid)
        if !ex.ok {
            finish_cmd_resp(cmd.resp, cmd.sig, 404, "application/json", "{\"error\":" + json_util.quote(ex.err) + "}")
            return
        }
        finish_cmd_resp(cmd.resp, cmd.sig, 200, "application/json", ex.json)
        return
    }
    if cmd.kind == CMD_IMPORT {
        let imp = checkpoint.import_session(mut k.store, cmd.arg, "")
        if !imp.ok {
            finish_cmd_resp(cmd.resp, cmd.sig, 400, "application/json", "{\"error\":" + json_util.quote(imp.err) + "}")
            return
        }
        finish_cmd_resp(cmd.resp, cmd.sig, 201, "application/json", "{\"id\":" + json_util.quote(imp.sid) + "}")
        return
    }
    if cmd.kind == CMD_LIST_PERMS {
        var sb = StringBuilder.new()
        sb.push_str("{\"permissions\":[")
        var i: i64 = 0
        while i < perms.len() {
            if i > 0 { sb.push_byte(44) }
            sb.push_str(perms[i].update_json)
            i += 1
        }
        sb.push_str("]}")
        finish_cmd_resp(cmd.resp, cmd.sig, 200, "application/json", sb.finish())
        return
    }
    if cmd.kind == CMD_ANSWER_PERM {
        var idx: i64 = -1
        var i: i64 = 0
        while i < perms.len() {
            if str.eq(perms[i].perm_id, cmd.sid) { idx = i; break }
            i += 1
        }
        if idx < 0 {
            finish_cmd_resp(cmd.resp, cmd.sig, 404, "application/json", "{\"error\":\"no such permission request (answered, expired or cancelled)\"}")
            return
        }
        let ask_id = perms[idx].ask_id
        var kept: Vec[PendingPerm] = Vec.new()
        i = 0
        while i < perms.len() {
            if i != idx {
                kept.push(PendingPerm {
                    perm_id: util.str_clone(perms[i].perm_id),
                    ask_id: perms[i].ask_id,
                    update_json: util.str_clone(perms[i].update_json),
                })
            }
            i += 1
        }
        perms.clear()
        i = 0
        while i < kept.len() {
            perms.push(PendingPerm {
                perm_id: util.str_clone(kept[i].perm_id),
                ask_id: kept[i].ask_id,
                update_json: util.str_clone(kept[i].update_json),
            })
            i += 1
        }
        let ans = if str.eq(cmd.arg, "allow") { engine_types.ASK_YES }
                  else if str.eq(cmd.arg, "always") { engine_types.ASK_ALWAYS }
                  else { engine_types.ASK_NO }
        let _ = k.answer(ask_id, ans)
        finish_cmd_resp(cmd.resp, cmd.sig, 200, "application/json", "{\"ok\":true}")
        return
    }
    if cmd.kind == CMD_PROMPT {
        let info = k.store.get_session(cmd.sid)
        if !info.found {
            finish_cmd_resp(cmd.resp, cmd.sig, 404, "application/json", "{\"error\":\"no such session\"}")
            return
        }
        let doc = json.parse(cmd.arg)
        let explicit_model = if doc.is_valid() { json_util.obj_str_or(doc, 0, "model", "") } else { "" }
        var model_ref = util.str_clone(explicit_model)
        if str.len(model_ref) == 0 { model_ref = k.session_last_model(info.id) }
        var mod = catalog.clone_model(k.model)
        if str.len(model_ref) > 0 {
            let rm = k.catalog.resolve(model_ref)
            if str.len(rm.id) > 0 {
                mod = rm
            } else if str.len(explicit_model) > 0 {
                finish_cmd_resp(cmd.resp, cmd.sig, 400, "application/json", "{\"error\":" + json_util.quote("unknown model \"" + model_ref + "\"") + "}")
                return
            }
        }
        var blocks = StrVec.new()
        if doc.is_valid() && doc.root_kind() == json_util.J_OBJECT {
            let ii = doc.obj_find(0, "images")
            if ii >= 0 && doc.node_kind(ii) == json_util.J_ARRAY && doc.node_len(ii) > 0 {
                let ir = expand.image_blocks(doc, ii)
                if !ir.ok {
                    finish_cmd_resp(cmd.resp, cmd.sig, 400, "application/json", "{\"error\":" + json_util.quote(ir.err) + "}")
                    return
                }
                var bi: i64 = 0
                while bi < ir.blocks.len() { blocks.push(ir.blocks.get(bi)); bi += 1 }
            }
            let fi = doc.obj_find(0, "files")
            if fi >= 0 && doc.node_kind(fi) == json_util.J_ARRAY && doc.node_len(fi) > 0 {
                let fr = expand.file_blocks(k.cfg.data_dir, doc, fi)
                if !fr.ok {
                    finish_cmd_resp(cmd.resp, cmd.sig, 400, "application/json", "{\"error\":" + json_util.quote(fr.err) + "}")
                    return
                }
                var bi: i64 = 0
                while bi < fr.blocks.len() { blocks.push(fr.blocks.get(bi)); bi += 1 }
            }
        }
        let effort = if doc.is_valid() { json_util.obj_str_or(doc, 0, "effort", "") } else { "" }
        if str.len(effort) > 0 && !config.is_valid_effort(effort) {
            finish_cmd_resp(cmd.resp, cmd.sig, 400, "application/json", "{\"error\":\"effort must be none, minimal, low, medium, high, xhigh or max\"}")
            return
        }
        var has_fast = false
        var fast_v = false
        if doc.is_valid() && doc.root_kind() == json_util.J_OBJECT {
            let fi = doc.obj_find(0, "fast")
            if fi >= 0 && doc.node_kind(fi) == json_util.J_BOOL {
                has_fast = true
                fast_v = doc.node_bool(fi)
            }
        }
        let wait_flag = if doc.is_valid() { json_util.obj_bool_or(doc, 0, "wait", false) } else { false }
        let text = if doc.is_valid() { json_util.obj_str_or(doc, 0, "text", "") } else { "" }
        let mref = mod.ref_str()

        var popts = kernel.prompt_options(info.id, text)
        popts.has_model = true
        popts.model = mod
        if str.len(effort) > 0 { popts.has_effort = true; popts.effort = effort }
        if has_fast { popts.has_fast = true; popts.fast = fast_v }
        if blocks.len() > 0 { popts.blocks_json = json_util.rawvec_to_json(blocks) }

        let st = k.start_prompt(popts)
        if !st.ok {
            let code = if st.busy { 409 } else { 500 }
            let msg = if st.busy { "a turn is already running on this session" } else if str.len(st.err) > 0 { st.err } else { "store error" }
            finish_cmd_resp(cmd.resp, cmd.sig, code, "application/json", "{\"error\":" + json_util.quote(msg) + "}")
            return
        }
        if wait_flag {
            waiting.push(WaitingPrompt {
                active: true,
                turn_id: st.turn_id,
                sid: util.str_clone(info.id),
                model_ref: mref,
                resp: cmd.resp.clone(),
                sig: cmd.sig.clone(),
            })
            return
        }
        finish_cmd_resp(cmd.resp, cmd.sig, 202, "application/json",
            "{\"session_id\":" + json_util.quote(info.id) + ",\"model\":" + json_util.quote(mref) + ",\"status\":\"running\"}")
    }
}

fn finish_waiting_prompts(mut k: kernel.Kernel, mut waiting: Vec[WaitingPrompt]) {
    var i: i64 = 0
    while i < waiting.len() {
        if waiting[i].active && k.turn_done(waiting[i].turn_id) {
            waiting[i].active = false
            let res = k.take_turn_result(waiting[i].turn_id)
            let err_json = if str.len(res.err) == 0 { "null" } else { json_util.quote(res.err) }
            let body = "{\"session_id\":" + json_util.quote(waiting[i].sid) +
                ",\"model\":" + json_util.quote(waiting[i].model_ref) +
                ",\"stop_reason\":" + json_util.quote(res.stop_reason) +
                ",\"steps\":" + str.from_i64(res.steps) +
                ",\"tokens_in\":" + str.from_i64(res.tokens_in) +
                ",\"tokens_out\":" + str.from_i64(res.tokens_out) +
                ",\"cost_usd\":" + str.from_f64(res.cost_usd, 8) +
                ",\"error\":" + err_json + "}"
            finish_cmd_resp(waiting[i].resp, waiting[i].sig, 200, "application/json", body)
        }
        i += 1
    }
}

fn emit_new_asks(mut k: kernel.Kernel, mut perms: Vec[PendingPerm]) {
    let asks = k.take_new_asks()
    var i: i64 = 0
    while i < asks.len() {
        let q = asks[i]
        i += 1
        let pid = "p" + str.from_i64(q.id)
        let lbl = if str.len(q.label) > 0 { "[" + q.label + "] " } else { "" }
        let text = "permission " + pid + ": " + lbl + util.cut_utf8(q.summary, 800) +
            " (POST /permission/" + pid + " {\"decision\":\"allow|always|reject\"})"
        let raw = "{\"permission_id\":" + json_util.quote(pid) +
            ",\"command\":" + json_util.quote(q.command) +
            ",\"diff\":" + json_util.quote(q.diff) +
            ",\"rules\":" + json_util.strvec_to_json(q.rules) + "}"
        let sc = k.scope_of(q.session_id)
        let root = if sc >= 0 { util.str_clone(k.scopes.scopes[k.scopes.root_id(sc)].sid) } else { util.str_clone(q.session_id) }
        var u = engine_types.empty_update(engine_types.UPD_NOTICE)
        u.session_id = util.str_clone(q.session_id)
        u.parent_session_id = util.str_clone(q.parent_session_id)
        u.root_session_id = root
        u.agent = util.str_clone(q.agent)
        u.tool_name = util.str_clone(q.tool)
        u.tool_id = util.str_clone(pid)
        u.text = text
        u.raw = raw
        let ujson = update_json(u)
        perms.push(PendingPerm { perm_id: pid, ask_id: q.id, update_json: ujson })
        k.emit(u)
    }
}

fn dismiss_asks(mut k: kernel.Kernel, mut perms: Vec[PendingPerm]) {
    let ids = k.take_dismissed_asks()
    if ids.len() == 0 { return }
    var kept: Vec[PendingPerm] = Vec.new()
    var i: i64 = 0
    while i < perms.len() {
        var drop_it = false
        var j: i64 = 0
        while j < ids.len() {
            if perms[i].ask_id == ids[j] { drop_it = true; break }
            j += 1
        }
        if !drop_it {
            kept.push(PendingPerm {
                perm_id: util.str_clone(perms[i].perm_id),
                ask_id: perms[i].ask_id,
                update_json: util.str_clone(perms[i].update_json),
            })
        }
        i += 1
    }
    perms.clear()
    i = 0
    while i < kept.len() {
        perms.push(PendingPerm {
            perm_id: util.str_clone(kept[i].perm_id),
            ask_id: kept[i].ask_id,
            update_json: util.str_clone(kept[i].update_json),
        })
        i += 1
    }
}

// ---- Daemon Entry Point --------------------------------------------------------

/// Runs the local HTTP daemon until killed.
@cold
pub fn run(mut k: kernel.Kernel, opts: Options) -> i64 with fs.Read + fs.Write {
    sys.ignore_sigpipe()
    let bind_host = if str.len(opts.host) == 0 { "127.0.0.1" } else { opts.host }
    if str.len(opts.host) > 0 && !is_ipv4_literal(opts.host) && !is_ipv6_literal(opts.host) {
        eprintln("oi serve: --host needs an IP address (such as 0.0.0.0 or 100.64.0.1), not \"" + opts.host + "\"")
        return 1
    }
    let listener = TcpListener.bind(bind_host, opts.port)
    if !listener.is_valid() {
        eprintln("oi serve: cannot listen on " + bind_host + ":" + str.from_i64(opts.port))
        return 1
    }
    let actual_port = listener.port

    let exposed = str.len(opts.host) > 0 && !is_loopback_host(opts.host) && !str.eq(opts.host, "::1")
    let env_tok = util.env_get(k.env, "OI_SERVE_TOKEN")
    let want_token = opts.require_token || str.len(env_tok) > 0
    var token = ""
    if want_token || exposed {
        if str.len(env_tok) > 0 { token = env_tok }
        else { token = util.hex_bytes(crypto.random_bytes(16)) }
    }
    let is_any = str.eq(opts.host, "0.0.0.0") || str.eq(opts.host, "::")
    let local = if !exposed || is_any {
        "127.0.0.1"
    } else if str.contains(opts.host, ":") {
        "[" + opts.host + "]"
    } else {
        opts.host
    }

    let info_path = util.path_join(k.cfg.data_dir, "serve.json")
    let info_json = "{\"url\":\"http://" + local + ":" + str.from_i64(actual_port) +
        "\",\"token\":" + json_util.quote(token) + ",\"pid\":" + str.from_i64(sys.pid()) + "}"
    if !util.write_file_mode(info_path, info_json, 0o600) {
        eprintln("oi serve: cannot write " + info_path)
    }

    if str.len(token) > 0 {
        println("oi serve: http://" + local + ":" + str.from_i64(actual_port) + "  (token " + token + ", also in " + info_path + ")")
    } else {
        println("oi serve: http://" + local + ":" + str.from_i64(actual_port))
    }
    println("  OpenAPI: GET /openapi.json \u{00b7} stream: GET /events \u{00b7} prompt: POST /session/{id}/prompt")
    if opts.web {
        if str.len(token) > 0 {
            println("  web UI: http://" + local + ":" + str.from_i64(actual_port) + "/#token=" + token)
        } else {
            println("  web UI: http://" + local + ":" + str.from_i64(actual_port) + "/")
        }
    }
    if str.len(token) == 0 {
        println("  warning: no token. Any program or user on this machine can use this port to run commands as you")
        println("  (other websites cannot: their requests are refused). Start with --token to require one.")
    }
    if exposed {
        let wp = if opts.web { "/" } else { "" }
        let frag = if opts.web { "#token=" + token } else { "" }
        if is_any {
            println("  Network:   http://<this machine's address>:" + str.from_i64(actual_port) + wp)
        } else {
            println("  Network:   http://" + local + ":" + str.from_i64(actual_port) + wp + frag)
        }
        println("  warning: listening on " + opts.host + ": anyone who can reach this port and has the token can run commands here,")
        println("  and plain HTTP shows the token to the network. Prefer a private network (Tailscale, a VPN) or a TLS proxy.")
    }

    let hub = Shared.new(Mutex.new(ServeHub { cmds: Vec.new(), subs: Vec.new(), next_sub_id: 0 }))
    let sub_id = k.subscribe()
    k.async_asker = true
    k.refresh_catalog_in_background()

    let scfg = ServeConfig {
        token: util.str_clone(token),
        exposed: exposed,
        allow_hosts: util.clone_strvec(opts.allow_hosts),
        web: opts.web,
        data_dir: util.str_clone(k.cfg.data_dir),
        home_dir: util.home_dir(k.env),
    }
    let hub_acc = hub.clone()
    let q_acc = k.queue.clone_handle()
    let scfg_acc = clone_serve_cfg(scfg)
    thread.spawn(move || {
        while true {
            let sock = listener.accept()
            if !sock.is_valid() { continue }
            let h_c = hub_acc.clone()
            let q_c = q_acc.clone_handle()
            let c_c = clone_serve_cfg(scfg_acc)
            thread.spawn(move || {
                var s = sock
                handle_connection(mut s, h_c, q_c, c_c)
                0
            }).detach()
        }
        0
    }).detach()

    var perms: Vec[PendingPerm] = Vec.new()
    var waiting: Vec[WaitingPrompt] = Vec.new()

    while true {
        var batch: Vec[PendingCmd] = Vec.new()
        var hg = hub.get().lock()
        if hg.get().cmds.len() > 0 {
            batch = take_cmds(mut hg.get_mut())
        }
        hg.unlock()

        var ci: i64 = 0
        while ci < batch.len() {
            let c = PendingCmd {
                kind: batch[ci].kind,
                sid: util.str_clone(batch[ci].sid),
                arg: util.str_clone(batch[ci].arg),
                ok_status: batch[ci].ok_status,
                resp: batch[ci].resp.clone(),
                sig: batch[ci].sig.clone(),
            }
            exec_cmd(mut k, opts, mut perms, mut waiting, c)
            ci += 1
        }

        k.pump_smart(50)

        let upds = k.drain_updates(sub_id)
        var ui: i64 = 0
        while ui < upds.len() {
            broadcast_update(hub, upds[ui])
            engine_types.release_update(upds[ui])
            ui += 1
        }
        dismiss_asks(mut k, mut perms)
        emit_new_asks(mut k, mut perms)
        finish_waiting_prompts(mut k, mut waiting)
    }
    0
}

pub fn openapi_spec() -> str {
    "{\n" +
    "  \"openapi\": \"3.1.0\",\n" +
    "  \"info\": {\"title\": \"oi agent harness\", \"version\": " + json_util.quote(version.VERSION) + ", \"description\": \"Local daemon driving the oi session engine. With a token (--token, OI_SERVE_TOKEN, or --host), all routes except /health require Authorization: Bearer <token>; GET /health says whether one is needed. Requests from other websites (Origin) are refused.\"},\n" +
    "  \"servers\": [{\"url\": \"http://127.0.0.1:4096\"}],\n" +
    "  \"components\": {\n" +
    "    \"securitySchemes\": {\"bearer\": {\"type\": \"http\", \"scheme\": \"bearer\"}},\n" +
    "    \"schemas\": {\n" +
    "      \"Session\": {\"type\": \"object\", \"properties\": {\"id\": {\"type\": \"string\"}, \"title\": {\"type\": \"string\"}, \"cwd\": {\"type\": \"string\"}, \"head\": {\"type\": \"string\"}, \"events\": {\"type\": \"integer\"}, \"created_ns\": {\"type\": \"integer\"}, \"running\": {\"type\": \"boolean\"}}},\n" +
    "      \"Event\": {\"type\": \"object\", \"properties\": {\"id\": {\"type\": \"string\"}, \"kind\": {\"type\": \"string\"}, \"ts_ns\": {\"type\": \"integer\"}, \"tokens_in\": {\"type\": \"integer\"}, \"tokens_out\": {\"type\": \"integer\"}, \"tainted\": {\"type\": \"boolean\"}, \"payload\": {\"type\": \"object\"}}},\n" +
    "      \"Child\": {\"type\": \"object\", \"properties\": {\"id\": {\"type\": \"string\"}, \"agent\": {\"type\": \"string\"}, \"title\": {\"type\": \"string\"}, \"state\": {\"type\": \"string\", \"enum\": [\"queued\", \"running\", \"done\"]}, \"events\": {\"type\": \"integer\"}, \"spawn_event\": {\"type\": \"string\"}}},\n" +
    "      \"Update\": {\"type\": \"object\", \"properties\": {\"session_id\": {\"type\": \"string\"}, \"text\": {\"type\": \"string\"}, \"tool_id\": {\"type\": \"string\"}, \"tool_name\": {\"type\": \"string\"}, \"is_error\": {\"type\": \"boolean\"}, \"parent_session_id\": {\"type\": \"string\"}, \"parent_tool_id\": {\"type\": \"string\"}, \"root_session_id\": {\"type\": \"string\"}, \"agent\": {\"type\": \"string\"}, \"depth\": {\"type\": \"integer\"}, \"tokens_in\": {\"type\": \"integer\"}, \"tokens_out\": {\"type\": \"integer\"}, \"cost_usd\": {\"type\": \"number\"}, \"raw\": {\"type\": \"string\"}}},\n" +
    "      \"TurnResult\": {\"type\": \"object\", \"properties\": {\"session_id\": {\"type\": \"string\"}, \"model\": {\"type\": \"string\"}, \"stop_reason\": {\"type\": \"string\"}, \"steps\": {\"type\": \"integer\"}, \"tokens_in\": {\"type\": \"integer\"}, \"tokens_out\": {\"type\": \"integer\"}, \"cost_usd\": {\"type\": \"number\"}, \"error\": {\"type\": [\"string\", \"null\"]}}},\n" +
    "      \"Error\": {\"type\": \"object\", \"properties\": {\"error\": {\"type\": \"string\"}}}\n" +
    "    }\n" +
    "  },\n" +
    "  \"security\": [{\"bearer\": []}],\n" +
    "  \"paths\": {\n" +
    "    \"/health\": {\"get\": {\"security\": [], \"summary\": \"Liveness\", \"responses\": {\"200\": {\"description\": \"ok\"}}}},\n" +
    "    \"/session\": {\"get\": {\"summary\": \"List root sessions\", \"responses\": {\"200\": {\"description\": \"sessions\"}}}, \"post\": {\"summary\": \"Create a session\", \"responses\": {\"201\": {\"description\": \"created\"}}}},\n" +
    "    \"/session/{id}\": {\"get\": {\"summary\": \"Session with its current branch\", \"responses\": {\"200\": {\"description\": \"session\"}, \"404\": {\"description\": \"not found\"}}}},\n" +
    "    \"/session/{id}/tree\": {\"get\": {\"summary\": \"Event tree (text)\", \"responses\": {\"200\": {\"description\": \"tree\"}}}},\n" +
    "    \"/session/{id}/prompt\": {\"post\": {\"summary\": \"Start a turn\", \"responses\": {\"202\": {\"description\": \"turn started\"}, \"200\": {\"description\": \"turn finished\"}, \"400\": {\"description\": \"invalid\"}, \"409\": {\"description\": \"busy\"}}}},\n" +
    "    \"/session/{id}/cancel\": {\"post\": {\"summary\": \"Cancel running turn\", \"responses\": {\"202\": {\"description\": \"cancelling\"}, \"409\": {\"description\": \"idle\"}}}},\n" +
    "    \"/session/{id}/children\": {\"get\": {\"summary\": \"Sub-agent sessions\", \"responses\": {\"200\": {\"description\": \"children\"}}}},\n" +
    "    \"/session/{id}/rewind\": {\"post\": {\"summary\": \"Rewind head and files\", \"responses\": {\"200\": {\"description\": \"moved\"}, \"409\": {\"description\": \"busy\"}}}},\n" +
    "    \"/project\": {\"get\": {\"summary\": \"List projects\"}, \"post\": {\"summary\": \"Add project\"}, \"delete\": {\"summary\": \"Remove project\"}},\n" +
    "    \"/upload\": {\"post\": {\"summary\": \"Upload file\"}},\n" +
    "    \"/fs\": {\"get\": {\"summary\": \"List directory\"}},\n" +
    "    \"/models\": {\"get\": {\"summary\": \"List models\"}},\n" +
    "    \"/commands\": {\"get\": {\"summary\": \"List slash commands\"}},\n" +
    "    \"/session/{id}/checkpoint\": {\"get\": {\"summary\": \"Export checkpoint\"}},\n" +
    "    \"/checkpoint\": {\"post\": {\"summary\": \"Import checkpoint\"}},\n" +
    "    \"/permission\": {\"get\": {\"summary\": \"List open permission requests\"}},\n" +
    "    \"/permission/{id}\": {\"post\": {\"summary\": \"Answer permission request\"}},\n" +
    "    \"/events\": {\"get\": {\"summary\": \"Server-Sent Events\"}},\n" +
    "    \"/openapi.json\": {\"get\": {\"summary\": \"OpenAPI 3.1\"}}\n" +
    "  }\n" +
    "}"
}

test "serve origin, host, loopback, query, and url_decode" {
    assert(origin_allowed("", "127.0.0.1:4096"))
    assert(origin_allowed("http://127.0.0.1:4096", "127.0.0.1:4096"))
    assert(origin_allowed("http://localhost:5173", "127.0.0.1:4096"))
    assert(origin_allowed("http://192.168.1.5:4096", "192.168.1.5:4096"))
    assert(!origin_allowed("https://evil.example", "127.0.0.1:4096"))
    assert(!origin_allowed("http://localhost.evil.example", "127.0.0.1:4096"))
    assert(!origin_allowed("null", "127.0.0.1:4096"))

    var allow = StrVec.new()
    allow.push("box.tail1234.ts.net")
    assert(host_allowed(false, allow, "localhost:4096"))
    assert(!host_allowed(false, allow, "192.168.1.5:4096"))
    assert(host_allowed(true, allow, "192.168.1.5:4096"))
    assert(host_allowed(true, allow, "[fd7a::1]:4096"))
    assert(host_allowed(true, allow, "Box.tail1234.ts.net:4096"))
    assert(!host_allowed(true, allow, "evil.example:4096"))

    assert(is_loopback_host("127.0.0.1:4096"))
    assert(is_loopback_host("localhost"))
    assert(is_loopback_host("[::1]:80"))
    assert(!is_loopback_host("evil.example"))
    assert(!is_loopback_host("localhost.evil.example:80"))
    assert(str.eq(query_param("x=1&token=abc", "token"), "abc"))
    assert(str.eq(query_param("tokenx=1", "token"), ""))
    assert(is_web_route("/"))
    assert(is_web_route("/s/abc"))
    assert(!is_web_route("/session"))
    assert(!is_web_route("/events"))
    assert(str.eq(url_decode("%2Fhome%2Fme+x%zz"), "/home/me x%zz"))
}
