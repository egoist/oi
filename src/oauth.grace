//! OAuth 2.1 for remote MCP servers (RFC 9728, RFC 8414, RFC 7591, RFC 7636 PKCE S256,
//! RFC 8707 resource indicator, RFC 9207 `iss` validation, CIMD, and step-up scopes).

use std.str
use std.fs
use std.sys
use std.net
use std.net.{TcpListener, TcpStream}
use std.crypto
use std.enc
use std.json
use std.collections.{Dict}
use util
use json_util
use secrets
use transport
use web
use scope

pub const METADATA_TIMEOUT_MS: i64 = 15000
pub const TOKEN_TIMEOUT_MS: i64    = 30000
pub const CALLBACK_TIMEOUT_MS: i64 = 300000

pub struct OAuthTokens {
    pub valid: bool,
    pub access_token: str,
    pub refresh_token: str,
    pub expires_at: i64,
    pub client_id: str,
    pub client_secret: str,
    pub auth_method: str,
    pub token_endpoint: str,
    pub issuer: str,
    pub resource: str,
    pub scope: str,
}

pub struct Discovery {
    pub ok: bool,
    pub err: str,
    pub resource: str,
    pub issuer: str,
    pub authorization_endpoint: str,
    pub token_endpoint: str,
    pub registration_endpoint: str,
    pub scopes: str,
    pub auth_methods_json: str,
    pub iss_param_supported: bool,
    pub cimd_supported: bool,
}

pub struct CallbackResult {
    pub ok: bool,
    pub code: str,
    pub err: str,
}

pub struct LoginTarget {
    pub name: str,
    pub url: str,
    pub extra_headers: str,
    pub client_id: str,
    pub client_secret: str,
    pub client_metadata_url: str,
    pub issuer: str,
    pub scopes: str,
    pub extra_scopes: str,
    pub redirect_port: i64,
}

pub fn empty_tokens() -> OAuthTokens {
    OAuthTokens {
        valid: false, access_token: "", refresh_token: "", expires_at: 0,
        client_id: "", client_secret: "", auth_method: "", token_endpoint: "",
        issuer: "", resource: "", scope: "",
    }
}

pub fn now_s() -> i64 {
    util.unix_sec()
}

pub fn item_name(server: str) -> str {
    "mcp-oauth:" + server
}

pub fn parse_tokens(text: str) -> OAuthTokens {
    let doc = json.parse(text)
    if !doc.is_valid() || doc.node_kind(0) != json_util.J_OBJECT { return empty_tokens() }
    let t = OAuthTokens {
        valid: true,
        access_token: json_util.obj_str_or(doc, 0, "access_token", ""),
        refresh_token: json_util.obj_str_or(doc, 0, "refresh_token", ""),
        expires_at: json_util.obj_i64_or(doc, 0, "expires_at", 0),
        client_id: json_util.obj_str_or(doc, 0, "client_id", ""),
        client_secret: json_util.obj_str_or(doc, 0, "client_secret", ""),
        auth_method: json_util.obj_str_or(doc, 0, "auth_method", ""),
        token_endpoint: json_util.obj_str_or(doc, 0, "token_endpoint", ""),
        issuer: json_util.obj_str_or(doc, 0, "issuer", ""),
        resource: json_util.obj_str_or(doc, 0, "resource", ""),
        scope: json_util.obj_str_or(doc, 0, "scope", ""),
    }
    if str.len(t.access_token) == 0 && str.len(t.refresh_token) == 0 { return empty_tokens() }
    t
}

pub fn tokens_to_json(t: OAuthTokens) -> str {
    "{\"access_token\":" + json_util.quote(t.access_token) +
    ",\"refresh_token\":" + json_util.quote(t.refresh_token) +
    ",\"expires_at\":" + str.from_i64(t.expires_at) +
    ",\"client_id\":" + json_util.quote(t.client_id) +
    ",\"client_secret\":" + json_util.quote(t.client_secret) +
    ",\"auth_method\":" + json_util.quote(t.auth_method) +
    ",\"token_endpoint\":" + json_util.quote(t.token_endpoint) +
    ",\"issuer\":" + json_util.quote(t.issuer) +
    ",\"resource\":" + json_util.quote(t.resource) +
    ",\"scope\":" + json_util.quote(t.scope) + "}"
}

pub fn is_expired(t: OAuthTokens, now_sec: i64) -> bool {
    str.len(t.access_token) == 0 || (t.expires_at != 0 && now_sec + 30 >= t.expires_at)
}

@cold
pub fn load_tokens(env: Dict, server: str) -> OAuthTokens with fs.Read {
    let text = secrets.keychain_get(env, item_name(server))
    if str.len(text) == 0 { return empty_tokens() }
    parse_tokens(text)
}

@cold
pub fn save_tokens(env: Dict, server: str, t: OAuthTokens) -> bool with fs.Read + fs.Write {
    secrets.keychain_set(env, item_name(server), tokens_to_json(t))
}

@cold
pub fn remove_tokens(env: Dict, server: str) -> bool with fs.Read + fs.Write {
    secrets.keychain_delete(env, item_name(server))
}

// ---- Form & query helpers ------------------------------------------------------

pub fn form_encode(keys: StrVec, vals: StrVec) -> str {
    var sb = StringBuilder.new()
    var wrote = false
    var i: i64 = 0
    while i < keys.len() && i < vals.len() {
        let v = vals.get(i)
        if str.len(v) > 0 {
            if wrote { sb.push_byte(38) }
            sb.push_str(web.percent_encode(keys.get(i)))
            sb.push_byte(61)
            sb.push_str(web.percent_encode(v))
            wrote = true
        }
        i += 1
    }
    sb.finish()
}

pub fn query_value(query: str, key: str) -> str {
    if str.len(query) == 0 { return "" }
    let parts = str.split(query, "&")
    var i: i64 = 0
    while i < parts.len() {
        let p = parts.get(i)
        let eq = str.find(p, "=")
        if eq > 0 {
            let k = web.percent_decode(str.slice(p, 0, eq))
            if str.eq(k, key) {
                return web.percent_decode(str.slice(p, eq + 1, str.len(p)))
            }
        }
        i += 1
    }
    ""
}

// ---- PKCE (RFC 7636) -----------------------------------------------------------

/// base64url(SHA-256(verifier)) without padding.
pub fn challenge_s256(verifier: str) -> str {
    let digest_hex = crypto.sha256_str(verifier)
    let raw = enc.hex_decode(digest_hex)
    util.trim_end_chars(enc.base64url_encode_bytes(raw), "=")
}

pub fn random_token() -> str {
    let raw = crypto.random_bytes(32)
    util.trim_end_chars(enc.base64url_encode_bytes(raw), "=")
}

// ---- WWW-Authenticate & Discovery ----------------------------------------------

pub fn auth_param(header: str, name: str) -> str {
    let n = str.len(header)
    var i: i64 = 0
    while i < n && str.byte_at(header, i) != 32 { i += 1 }
    while i < n {
        while i < n {
            let c = str.byte_at(header, i)
            if !(c == 32 || c == 44 || c == 9) { break }
            i += 1
        }
        let ks = i
        while i < n {
            let c = str.byte_at(header, i)
            if c == 61 || c == 44 || c == 32 { break }
            i += 1
        }
        let key = str.slice(header, ks, i)
        if i >= n || str.byte_at(header, i) != 61 { continue }
        i += 1
        var val = ""
        if i < n && str.byte_at(header, i) == 34 {
            i += 1
            let vs = i
            while i < n && str.byte_at(header, i) != 34 {
                if str.byte_at(header, i) == 92 { i += 1 }
                i += 1
            }
            let ve = if i < n { i } else { n }
            val = str.slice(header, vs, ve)
            if i < n { i += 1 }
        } else {
            let vs = i
            while i < n && str.byte_at(header, i) != 44 && str.byte_at(header, i) != 32 { i += 1 }
            val = str.slice(header, vs, i)
        }
        if str.eq(str.to_lower(key), str.to_lower(name)) { return val }
    }
    ""
}

struct UrlSplit {
    ok: bool,
    origin: str,
    path: str,
}

fn split_url(u: str) -> UrlSplit {
    let sep = str.find(u, "://")
    if sep < 0 { return UrlSplit { ok: false, origin: "", path: "" } }
    let rest = str.slice(u, sep + 3, str.len(u))
    var end = str.len(rest)
    let q = str.find(rest, "?")
    if q >= 0 && q < end { end = q }
    let h = str.find(rest, "#")
    if h >= 0 && h < end { end = h }
    let sub = str.slice(rest, 0, end)
    let sl = str.find(sub, "/")
    let host_end = if sl >= 0 { sl } else { end }
    let orig = str.slice(u, 0, sep + 3 + host_end)
    let path = util.trim_end_chars(str.slice(sub, host_end, end), "/")
    UrlSplit { ok: true, origin: orig, path: path }
}

pub fn origin_of(u: str) -> str {
    let sp = split_url(u)
    if sp.ok { sp.origin } else { util.str_clone(u) }
}

pub fn canonical_resource(u: str) -> str {
    let sp = split_url(u)
    if !sp.ok { return util.str_clone(u) }
    let frag = str.find(u, "#")
    let end = if frag >= 0 { frag } else { str.len(u) }
    str.to_lower(sp.origin) + str.slice(u, str.len(sp.origin), end)
}

pub fn resource_metadata_urls(server_url: str) -> StrVec {
    var out = StrVec.new()
    let sp = split_url(server_url)
    if !sp.ok { return out }
    let wk = "/.well-known/oauth-protected-resource"
    if str.len(sp.path) > 0 { out.push(sp.origin + wk + sp.path) }
    out.push(sp.origin + wk)
    out
}

pub fn auth_server_metadata_urls(issuer: str) -> StrVec {
    var out = StrVec.new()
    let sp = split_url(issuer)
    if !sp.ok { return out }
    if str.len(sp.path) > 0 {
        out.push(sp.origin + "/.well-known/oauth-authorization-server" + sp.path)
        out.push(sp.origin + "/.well-known/openid-configuration" + sp.path)
        out.push(sp.origin + sp.path + "/.well-known/openid-configuration")
    } else {
        out.push(sp.origin + "/.well-known/oauth-authorization-server")
        out.push(sp.origin + "/.well-known/openid-configuration")
    }
    out
}

pub fn is_cimd_url(u: str) -> bool {
    if !str.starts_with(str.to_lower(u), "https://") { return false }
    if str.find(u, "#") >= 0 { return false }
    let sp = split_url(u)
    if !sp.ok || str.len(sp.origin) <= 8 { return false }
    str.len(sp.path) > 0
}

pub fn union_scopes(existing: str, added: str) -> str {
    var seen = StrVec.new()
    var sb = StringBuilder.new()
    var pass: i64 = 0
    while pass < 2 {
        let src = if pass == 0 { existing } else { added }
        pass += 1
        let parts = str.split(src, " ")
        var i: i64 = 0
        while i < parts.len() {
            let tok = util.trim_space(parts.get(i))
            i += 1
            if str.len(tok) == 0 { continue }
            if util.strvec_contains(seen, tok) { continue }
            seen.push(tok)
            if sb.len() > 0 { sb.push_byte(32) }
            sb.push_str(tok)
        }
    }
    sb.finish()
}

pub fn validate_callback_issuer(expected_issuer: str, iss_supported: bool, got_iss: str) -> str {
    if str.len(got_iss) > 0 {
        if !str.eq(got_iss, expected_issuer) {
            return "the authorization response issuer (iss) did not match the expected authorization server (possible mix-up attack)"
        }
        return ""
    }
    if iss_supported {
        return "the authorization response omitted the required iss parameter (RFC 9207)"
    }
    ""
}

fn get_json_str(env: Dict, url: str, cancel: scope.CancelToken) -> str with fs.Read {
    let r = transport.fetch(env, "GET", url, "", "", "Accept: application/json\n", METADATA_TIMEOUT_MS, 1048576, cancel)
    if !r.ok || r.status < 200 || r.status >= 300 { return "" }
    let d = json.parse(r.body_str)
    if !d.is_valid() || d.node_kind(0) != json_util.J_OBJECT { return "" }
    r.body_str
}

@cold
pub fn discover_issuer(env: Dict, server_url: str, www_auth: str, cancel: scope.CancelToken) -> str with fs.Read {
    var prm_raw = ""
    let hinted = auth_param(www_auth, "resource_metadata")
    if str.len(hinted) > 0 { prm_raw = get_json_str(env, hinted, cancel) }
    if str.len(prm_raw) == 0 {
        let urls = resource_metadata_urls(server_url)
        var i: i64 = 0
        while i < urls.len() {
            prm_raw = get_json_str(env, urls.get(i), cancel)
            if str.len(prm_raw) > 0 { break }
            i += 1
        }
    }
    if str.len(prm_raw) == 0 { return "" }
    let d = json.parse(prm_raw)
    let servers = json_util.arr_strings(d, d.obj_find(0, "authorization_servers"))
    if servers.len() > 0 { return servers.get(0) }
    ""
}

@cold
pub fn discover(env: Dict, server_url: str, www_auth: str, cancel: scope.CancelToken) -> Discovery with fs.Read {
    var prm_raw = ""
    let hinted = auth_param(www_auth, "resource_metadata")
    if str.len(hinted) > 0 { prm_raw = get_json_str(env, hinted, cancel) }
    if str.len(prm_raw) == 0 {
        let urls = resource_metadata_urls(server_url)
        var i: i64 = 0
        while i < urls.len() {
            prm_raw = get_json_str(env, urls.get(i), cancel)
            if str.len(prm_raw) > 0 { break }
            i += 1
        }
    }

    var d = Discovery {
        ok: false, err: "", resource: canonical_resource(server_url),
        issuer: origin_of(server_url), authorization_endpoint: "",
        token_endpoint: "", registration_endpoint: "", scopes: "",
        auth_methods_json: "", iss_param_supported: false, cimd_supported: false,
    }
    if str.len(prm_raw) > 0 {
        let m = json.parse(prm_raw)
        let r = json_util.obj_str_or(m, 0, "resource", "")
        if str.len(r) > 0 { d.resource = r }
        let servers = json_util.arr_strings(m, m.obj_find(0, "authorization_servers"))
        if servers.len() > 0 { d.issuer = servers.get(0) }
        let scs = json_util.arr_strings(m, m.obj_find(0, "scopes_supported"))
        var sb = StringBuilder.new()
        var i: i64 = 0
        while i < scs.len() {
            if i > 0 { sb.push_byte(32) }
            sb.push_str(scs.get(i))
            i += 1
        }
        d.scopes = sb.finish()
    }
    let challenged = auth_param(www_auth, "scope")
    if str.len(challenged) > 0 { d.scopes = challenged }

    let as_urls = auth_server_metadata_urls(d.issuer)
    var asm_raw = ""
    var ai: i64 = 0
    while ai < as_urls.len() {
        asm_raw = get_json_str(env, as_urls.get(ai), cancel)
        if str.len(asm_raw) > 0 { break }
        ai += 1
    }
    if str.len(asm_raw) > 0 {
        let m = json.parse(asm_raw)
        let iss = json_util.obj_str_or(m, 0, "issuer", "")
        if str.len(iss) > 0 && !str.eq(iss, d.issuer) {
            d.err = "authorization server metadata names issuer " + iss + ", expected " + d.issuer
            return d
        }
        if str.len(iss) > 0 { d.issuer = iss }
        d.authorization_endpoint = json_util.obj_str_or(m, 0, "authorization_endpoint", "")
        d.token_endpoint = json_util.obj_str_or(m, 0, "token_endpoint", "")
        d.registration_endpoint = json_util.obj_str_or(m, 0, "registration_endpoint", "")
        let am_idx = m.obj_find(0, "token_endpoint_auth_methods_supported")
        if am_idx >= 0 { d.auth_methods_json = json_util.node_raw(m, am_idx) }
        d.iss_param_supported = json_util.obj_bool_or(m, 0, "authorization_response_iss_parameter_supported", false)
        d.cimd_supported = json_util.obj_bool_or(m, 0, "client_id_metadata_document_supported", false)
        let methods = json_util.arr_strings(m, m.obj_find(0, "code_challenge_methods_supported"))
        if !util.strvec_contains(methods, "S256") {
            d.err = "the authorization server does not advertise PKCE S256 in code_challenge_methods_supported"
            return d
        }
        if str.len(d.scopes) == 0 && str.len(prm_raw) == 0 {
            let scs = json_util.arr_strings(m, m.obj_find(0, "scopes_supported"))
            var sb = StringBuilder.new()
            var si: i64 = 0
            while si < scs.len() {
                if si > 0 { sb.push_byte(32) }
                sb.push_str(scs.get(si))
                si += 1
            }
            d.scopes = sb.finish()
        }
    } else if str.len(prm_raw) == 0 {
        let orig = origin_of(server_url)
        d.authorization_endpoint = orig + "/authorize"
        d.token_endpoint = orig + "/token"
        d.registration_endpoint = orig + "/register"
    } else {
        d.err = "no authorization server metadata for " + d.issuer
        return d
    }
    if str.len(d.authorization_endpoint) == 0 || str.len(d.token_endpoint) == 0 {
        d.err = "authorization server metadata lacks authorization_endpoint or token_endpoint"
        return d
    }
    d.ok = true
    d
}

// ---- Token request & refresh ---------------------------------------------------

pub fn apply_token_response(mut t: OAuthTokens, body_json: str, now_sec: i64) -> str {
    let v = json.parse(body_json)
    if !v.is_valid() || v.node_kind(0) != json_util.J_OBJECT { return "token endpoint returned invalid JSON" }
    let access = json_util.obj_str_or(v, 0, "access_token", "")
    if str.len(access) == 0 { return "token endpoint returned no access_token" }
    let tt = json_util.obj_str_or(v, 0, "token_type", "")
    if str.len(tt) > 0 && !str.eq(str.to_lower(tt), "bearer") {
        return "token endpoint returned a non-Bearer token"
    }
    t.valid = true
    t.access_token = access
    let ttl = json_util.obj_i64_or(v, 0, "expires_in", 0)
    t.expires_at = if ttl > 0 { now_sec + ttl } else { 0 }
    let rt = json_util.obj_str_or(v, 0, "refresh_token", "")
    if str.len(rt) > 0 { t.refresh_token = rt }
    let sc = json_util.obj_str_or(v, 0, "scope", "")
    if str.len(sc) > 0 { t.scope = sc }
    ""
}

fn token_request(env: Dict, mut t: OAuthTokens, keys_in: StrVec, vals_in: StrVec, cancel: scope.CancelToken) -> str with fs.Read {
    var keys = StrVec.new()
    var vals = StrVec.new()
    var i: i64 = 0
    while i < keys_in.len() { keys.push(keys_in.get(i)); vals.push(vals_in.get(i)); i += 1 }
    var hdrs = "Accept: application/json\n"
    let basic = str.eq(t.auth_method, "client_secret_basic") && str.len(t.client_secret) > 0
    if basic {
        let raw = web.percent_encode(t.client_id) + ":" + web.percent_encode(t.client_secret)
        hdrs = hdrs + "Authorization: Basic " + enc.base64_encode_str(raw) + "\n"
    } else {
        keys.push("client_id"); vals.push(t.client_id)
        if str.len(t.client_secret) > 0 { keys.push("client_secret"); vals.push(t.client_secret) }
    }
    let body = form_encode(keys, vals)
    let r = transport.fetch(env, "POST", t.token_endpoint, body, "application/x-www-form-urlencoded", hdrs, TOKEN_TIMEOUT_MS, 1048576, cancel)
    if !r.ok { return "token endpoint: " + r.err }
    if r.status < 200 || r.status >= 300 {
        let d = json.parse(r.body_str)
        if d.is_valid() && d.node_kind(0) == json_util.J_OBJECT {
            let e = json_util.obj_str_or(d, 0, "error", "")
            let ed = json_util.obj_str_or(d, 0, "error_description", "")
            if str.len(e) > 0 {
                return "token endpoint: " + e + (if str.len(ed) > 0 { ": " + ed } else { "" })
            }
        }
        return "token endpoint: HTTP " + str.from_i64(r.status)
    }
    apply_token_response(mut t, r.body_str, now_s())
}

@cold
pub fn refresh_tokens(env: Dict, mut t: OAuthTokens, cancel: scope.CancelToken) -> str with fs.Read {
    if str.len(t.refresh_token) == 0 { return "no refresh token" }
    if str.len(t.token_endpoint) == 0 { return "no token endpoint recorded" }
    var ks = StrVec.new(); var vs = StrVec.new()
    ks.push("grant_type"); vs.push("refresh_token")
    ks.push("refresh_token"); vs.push(t.refresh_token)
    ks.push("resource"); vs.push(t.resource)
    token_request(env, mut t, ks, vs, cancel)
}

// ---- Loopback callback server & browser open -----------------------------------

pub fn open_browser(url: str) {
    let os = sys.os()
    var argv = StrVec.new()
    if str.eq(os, "macos") { argv.push("open"); argv.push(url) }
    else { argv.push("xdg-open"); argv.push(url) }
    var cmd = sys.Command.from_argv(argv)
    cmd.stdin(sys.STDIO_NULL)
    cmd.stdout(sys.STDIO_NULL)
    cmd.stderr(sys.STDIO_NULL)
    let _ = cmd.spawn()
}

pub fn listener_port(l: TcpListener) -> i64 {
    let addr = l.local_addr()
    let col = str.rfind(addr, ":")
    if col < 0 { return 0 }
    str.parse_i64_or(str.slice(addr, col + 1, str.len(addr)), 0)
}

@cold
pub fn await_callback(
    listener: TcpListener,
    state: str,
    want_path: str,
    expected_issuer: str,
    iss_supported: bool,
    timeout_ms: i64,
) -> CallbackResult {
    let deadline = util.mono_ms() + timeout_ms
    let html_ok = "<!doctype html><title>oi</title><p>oi is authorized. You can close this window.</p>\n"
    let html_bad = "<!doctype html><title>oi</title><p>Authorization failed. See the terminal.</p>\n"

    while util.mono_ms() < deadline {
        if !net.fd_poll_readable(listener.fd, 250) { continue }
        var sock = listener.accept()
        if !sock.is_valid() { continue }
        sock.set_timeout_ms(5000)
        var raw = Bytes.with_capacity(4096)
        while raw.len() < 16384 {
            let n = sock.read_into(mut raw, 4096)
            if n <= 0 { break }
            if str.find(raw.to_str(), "\r\n\r\n") >= 0 { break }
        }
        let head = raw.to_str()
        let line_end = str.find(head, "\r\n")
        if line_end <= 0 { sock.close(); continue }
        let req_line = str.slice(head, 0, line_end)
        let sp1 = str.find(req_line, " ")
        if sp1 < 0 { sock.close(); continue }
        let rest = str.slice(req_line, sp1 + 1, str.len(req_line))
        let sp2 = str.find(rest, " ")
        let target = if sp2 >= 0 { str.slice(rest, 0, sp2) } else { rest }
        let qpos = str.find(target, "?")
        let path = if qpos >= 0 { str.slice(target, 0, qpos) } else { target }
        let query = if qpos >= 0 { str.slice(target, qpos + 1, str.len(target)) } else { "" }

        if !str.eq(path, want_path) {
            let _ = sock.write_all(Bytes.from_str("HTTP/1.1 404 Not Found\r\nContent-Length: 10\r\nConnection: close\r\n\r\nnot found\n"))
            sock.close()
            continue
        }

        let got_state = query_value(query, "state")
        let got_iss = query_value(query, "iss")
        let err = query_value(query, "error")
        let code = query_value(query, "code")

        if !str.eq(got_state, state) {
            send_html(sock, 400, "Bad Request", html_bad)
            sock.close()
            return CallbackResult { ok: false, code: "", err: "the authorization redirect carried the wrong state (possible CSRF); try again" }
        }
        if str.len(expected_issuer) > 0 {
            let imsg = validate_callback_issuer(expected_issuer, iss_supported, got_iss)
            if str.len(imsg) > 0 {
                send_html(sock, 400, "Bad Request", html_bad)
                sock.close()
                return CallbackResult { ok: false, code: "", err: imsg }
            }
        }
        if str.len(err) > 0 || str.len(code) == 0 {
            send_html(sock, 400, "Bad Request", html_bad)
            sock.close()
            let desc = query_value(query, "error_description")
            let ecode = if str.len(err) > 0 { err } else { "no code" }
            return CallbackResult { ok: false, code: "", err: "authorization denied: " + ecode + (if str.len(desc) > 0 { ": " + desc } else { "" }) }
        }
        send_html(sock, 200, "OK", html_ok)
        sock.close()
        return CallbackResult { ok: true, code: code, err: "" }
    }
    CallbackResult { ok: false, code: "", err: "timed out waiting for the authorization redirect" }
}

fn send_html(sock: TcpStream, code: i64, phrase: str, body: str) {
    let resp = "HTTP/1.1 " + str.from_i64(code) + " " + phrase +
               "\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: " +
               str.from_i64(str.len(body)) + "\r\nConnection: close\r\n\r\n" + body
    let _ = sock.write_all(Bytes.from_str(resp))
}

pub fn authorize_url(d: Discovery, client_id: str, redirect_uri: str, state: str, challenge: str) -> str {
    var ks = StrVec.new(); var vs = StrVec.new()
    ks.push("response_type"); vs.push("code")
    ks.push("client_id"); vs.push(client_id)
    ks.push("redirect_uri"); vs.push(redirect_uri)
    ks.push("code_challenge"); vs.push(challenge)
    ks.push("code_challenge_method"); vs.push("S256")
    ks.push("state"); vs.push(state)
    ks.push("resource"); vs.push(d.resource)
    ks.push("scope"); vs.push(d.scopes)
    let sep = if str.find(d.authorization_endpoint, "?") >= 0 { "&" } else { "?" }
    d.authorization_endpoint + sep + form_encode(ks, vs)
}

fn configured_auth_method(auth_methods_json: str, has_secret: bool) -> str {
    if !has_secret { return "none" }
    if str.len(auth_methods_json) == 0 { return "client_secret_basic" }
    let d = json.parse(auth_methods_json)
    if !d.is_valid() { return "client_secret_basic" }
    let ms = json_util.arr_strings(d, 0)
    let post = util.strvec_contains(ms, "client_secret_post")
    let basic = util.strvec_contains(ms, "client_secret_basic")
    if post || !basic { "client_secret_post" } else { "client_secret_basic" }
}

/// Runs the interactive MCP OAuth 2.1 browser flow (`oi mcp login`) and persists tokens.
@cold
pub fn login_mcp(env: Dict, t: LoginTarget, cancel: scope.CancelToken) -> str with fs.Read + fs.Write {
    var hdrs = "MCP-Protocol-Version: 2026-07-28\nMCP-Method: server/discover\nAccept: application/json, text/event-stream\n"
    if str.len(t.extra_headers) > 0 { hdrs = t.extra_headers + hdrs }
    var probe = transport.fetch(
        env, "POST", t.url,
        "{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"server/discover\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientInfo\":{\"name\":\"oi\",\"version\":\"login\"},\"io.modelcontextprotocol/clientCapabilities\":{}}}}",
        "application/json", hdrs, METADATA_TIMEOUT_MS, 262144, cancel,
    )
    if probe.ok && probe.status != 401 && str.len(probe.www_authenticate) == 0 {
        probe = transport.fetch(
            env, "POST", t.url,
            "{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},\"clientInfo\":{\"name\":\"oi\",\"version\":\"login\"}}}",
            "application/json", t.extra_headers + "Accept: application/json, text/event-stream\n", METADATA_TIMEOUT_MS, 262144, cancel,
        )
    }
    if !probe.ok { return "cannot reach " + t.url + ": " + probe.err }
    var d = discover(env, t.url, probe.www_authenticate, cancel)
    if !d.ok { return d.err }
    if str.len(t.issuer) > 0 && !str.eq(t.issuer, d.issuer) {
        return "authorization server issuer changed to " + d.issuer + ", expected " + t.issuer + "; update oauth.issuer before logging in"
    }
    if str.len(t.scopes) > 0 { d.scopes = t.scopes }
    if str.len(t.extra_scopes) > 0 {
        var base = d.scopes
        let prev = load_tokens(env, t.name)
        if prev.valid && str.len(prev.scope) > 0 && (str.len(prev.issuer) == 0 || str.eq(prev.issuer, d.issuer)) {
            base = union_scopes(prev.scope, base)
        }
        d.scopes = union_scopes(base, t.extra_scopes)
    }

    var listener = TcpListener.bind("127.0.0.1", t.redirect_port)
    if !listener.is_valid() {
        return "cannot listen on 127.0.0.1:" + str.from_i64(t.redirect_port)
    }
    defer { listener.close() }
    let port = listener_port(listener)
    let redirect_uri = "http://127.0.0.1:" + str.from_i64(port) + "/callback"

    var tokens = OAuthTokens {
        valid: false, access_token: "", refresh_token: "", expires_at: 0,
        client_id: "", client_secret: "", auth_method: "none",
        token_endpoint: d.token_endpoint, issuer: d.issuer, resource: d.resource, scope: d.scopes,
    }
    if str.len(t.client_id) > 0 {
        tokens.client_id = t.client_id
        tokens.client_secret = t.client_secret
        tokens.auth_method = configured_auth_method(d.auth_methods_json, str.len(t.client_secret) > 0)
    } else if str.len(t.client_metadata_url) > 0 && d.cimd_supported {
        tokens.client_id = t.client_metadata_url
        tokens.auth_method = "none"
    } else if str.len(d.registration_endpoint) > 0 {
        var body = "{\"client_name\":\"oi\",\"application_type\":\"native\",\"redirect_uris\":[" + json_util.quote(redirect_uri) +
                   "],\"grant_types\":[\"authorization_code\",\"refresh_token\"],\"response_types\":[\"code\"],\"token_endpoint_auth_method\":\"none\""
        if str.len(d.scopes) > 0 { body = body + ",\"scope\":" + json_util.quote(d.scopes) }
        body = body + "}"
        let rr = transport.fetch(env, "POST", d.registration_endpoint, body, "application/json", "", TOKEN_TIMEOUT_MS, 262144, cancel)
        if !rr.ok || rr.status < 200 || rr.status >= 300 {
            return "client registration failed: HTTP " + str.from_i64(rr.status)
        }
        let rd = json.parse(rr.body_str)
        if !rd.is_valid() { return "client registration returned invalid JSON" }
        let cid = json_util.obj_str_or(rd, 0, "client_id", "")
        if str.len(cid) == 0 { return "client registration returned no client_id" }
        tokens.client_id = cid
        tokens.client_secret = json_util.obj_str_or(rd, 0, "client_secret", "")
        let m = json_util.obj_str_or(rd, 0, "token_endpoint_auth_method", "")
        tokens.auth_method = if str.len(m) > 0 { m } else if str.len(tokens.client_secret) > 0 { "client_secret_basic" } else { "none" }
    } else if str.len(t.client_metadata_url) > 0 {
        return "the authorization server does not advertise client_id_metadata_document_supported or dynamic client registration; set \"oauth\": {\"client_id\": ...} in mcp.json"
    } else {
        return "the authorization server does not support dynamic client registration; set \"oauth\": {\"client_id\": ...} or {\"client_metadata_url\": ...} in mcp.json"
    }

    let verifier = random_token()
    let state = random_token()
    let url = authorize_url(d, tokens.client_id, redirect_uri, state, challenge_s256(verifier))
    println("Open this URL to authorize oi for MCP server " + t.name + ":\n\n  " + url + "\n\nWaiting for the browser to redirect to " + redirect_uri + " ...")
    if str.len(util.env_get(env, "OI_NO_BROWSER")) == 0 { open_browser(url) }

    let cb = await_callback(listener, state, "/callback", d.issuer, d.iss_param_supported, CALLBACK_TIMEOUT_MS)
    if !cb.ok { return cb.err }

    var ks = StrVec.new(); var vs = StrVec.new()
    ks.push("grant_type"); vs.push("authorization_code")
    ks.push("code"); vs.push(cb.code)
    ks.push("redirect_uri"); vs.push(redirect_uri)
    ks.push("code_verifier"); vs.push(verifier)
    ks.push("resource"); vs.push(d.resource)
    let terr = token_request(env, mut tokens, ks, vs, cancel)
    if str.len(terr) > 0 { return terr }
    if !save_tokens(env, t.name, tokens) {
        return "cannot store the tokens (the OS keychain refused them and the fallback file is not writable)"
    }
    ""
}

test "oauth pkce auth_param metadata urls and rfc9207" {
    // RFC 7636 appendix B vector
    assert(str.eq(challenge_s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"))

    let h = "Bearer error=\"invalid_token\", resource_metadata=\"https://mcp.example.com/.well-known/oauth-protected-resource/mcp\", scope=\"files:read files:write\""
    assert(str.eq(auth_param(h, "resource_metadata"), "https://mcp.example.com/.well-known/oauth-protected-resource/mcp"))
    assert(str.eq(auth_param(h, "scope"), "files:read files:write"))
    assert(str.eq(auth_param(h, "error"), "invalid_token"))
    assert(str.eq(auth_param("Bearer realm=x,scope=y", "realm"), "x"))

    let prm = resource_metadata_urls("https://mcp.example.com/public/mcp/?x=1#f")
    assert(prm.len() == 2)
    assert(str.eq(prm.get(0), "https://mcp.example.com/.well-known/oauth-protected-resource/public/mcp"))
    assert(str.eq(canonical_resource("HTTPS://MCP.Example.com/MCP#frag"), "https://mcp.example.com/MCP"))
    assert(is_cimd_url("https://app.example.com/oauth/client.json"))
    assert(!is_cimd_url("https://example.com/"))
    assert(str.len(validate_callback_issuer("https://auth.example.com/as", true, "https://auth.example.com/as")) == 0)
    assert(str.len(validate_callback_issuer("https://auth.example.com/as", true, "")) > 0)
    assert(str.len(validate_callback_issuer("https://auth.example.com/as", true, "https://auth.example.com/as/")) > 0)
    assert(str.eq(union_scopes("read write", "write admin"), "read write admin"))
}
