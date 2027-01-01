//! MCP supervisor: lazy pool of MCP servers over stdio or streamable HTTP
//! (2026-07-28 stateless core with dual-era fallback to 2025-11-25 /
//! 2025-06-18 / 2025-03-26).
//!
//! Covers:
//!   - Config loading (`~/.config/oi/mcp.json`, `<project>/.oi/mcp.json`,
//!     lazy `ensure_project`, ACP `add_acp_servers`/`check_acp_servers`/`close_session`)
//!   - Plaintext credential rejection, loopback vs HTTPS enforcement, CIMD validation
//!   - Stdio transport (sandbox-wrapped via `sandbox.wrap_argv`, `std.sys.Command`/`Child`)
//!   - Streamable HTTP + SSE transport (`Mcp-Session-Id`, 404 reconnect, OAuth 401 refresh
//!     + SEP-2352 issuer-switch check, 403 `insufficient_scope` step-up)
//!   - MCP 2026-07-28 `server/discover`, per-request `_meta`, `Mcp-Method`/`Mcp-Name`/
//!     `Mcp-Param-*` + RFC 9110 Base64 encoding + SEP-2243 `x-mcp-header` validation +
//!     `-32020` HeaderMismatch retry + `-32022` version negotiation
//!   - Multi Round-Trip Requests (`input_required`, `roots/list`, `requestState`)
//!   - Tasks extension (`resultType: "task"`, `tasks/get`, `tasks/update`, `tasks/cancel`)
//!   - `subscriptions/listen` (stdio + background HTTP SSE worker)
//!   - Per-server TTL caches (`resources/list`, `prompts/list`, `resources/read`,
//!     `cacheScope: "private"` auth-hash isolation) + SQLite `tools/list` catalog TTL
//!   - Content envelopes (`render_tool_result`, `render_resource_contents`, `render_prompt`)
//!   - CLI helpers (`cli_list`, `cli_login`, `cli_logout`)

use std.str
use std.fs
use std.sys
use std.enc
use std.time
use std.json
use std.json.{JsonDoc}
use std.crypto
use std.thread
use std.collections.{Dict}
use std.sync.{Shared, Mutex, AtomicBool}
use util
use version
use json_util
use config
use secrets
use sandbox
use store
use oauth
use scope
use engine_types
use plane.mcp_http

pub const PROTOCOL_VERSION: str      = "2026-07-28"
pub const LEGACY_INIT_VERSION: str   = "2025-11-25"

pub const ERR_HEADER_MISMATCH: i64     = -32020
pub const ERR_MISSING_CAPABILITY: i64  = -32021
pub const ERR_UNSUPPORTED_VERSION: i64 = -32022
const ERR_METHOD_NOT_FOUND: i64        = -32601

const DISCOVER_PROBE_TIMEOUT_MS: i64 = 5000
const INIT_TIMEOUT_MS: i64           = 30000
const LIST_TIMEOUT_MS: i64           = 30000
const CALL_TIMEOUT_MS: i64           = 120000
const NOTIFY_TIMEOUT_MS: i64         = 10000
const DELETE_TIMEOUT_MS: i64         = 3000
const MAX_MRTR_ROUNDS: i64           = 8

const MAX_RES_CACHE_ENTRIES: i64     = 64
const MAX_RES_CACHE_BYTES: i64       = 16 * 1024 * 1024
const MAX_RES_CACHE_ENTRY_BYTES: i64 = 8 * 1024 * 1024

pub const TRANSPORT_STDIO: i64 = 0
pub const TRANSPORT_HTTP: i64  = 1

pub const ERA_UNKNOWN: i64 = 0
pub const ERA_MODERN: i64  = 1
pub const ERA_LEGACY: i64  = 2

pub const PARAM_STRING: i64  = 0
pub const PARAM_INTEGER: i64 = 1
pub const PARAM_BOOLEAN: i64 = 2

const MAX_SAFE_JS_INT: i64 = 9007199254740991

pub struct EnvRef {
    pub name: str,
    pub literal: str,
    pub env: str,
    pub keychain: str,
    pub prefix: str,
}

pub struct OAuthConfig {
    pub configured: bool,
    pub client_id: str,
    pub has_client_secret: bool,
    pub client_secret: EnvRef,
    pub client_metadata_url: str,
    pub issuer: str,
    pub scopes: str,
    pub redirect_port: i64,
}

pub struct Caps {
    pub tools: bool,
    pub resources: bool,
    pub prompts: bool,
    pub tools_list_changed: bool,
    pub resources_list_changed: bool,
    pub prompts_list_changed: bool,
    pub tasks: bool,
}

pub struct CacheEntry {
    pub valid: bool,
    pub data: str,
    pub expires_ms: i64,
    pub is_private: bool,
    pub auth_hash: str,
}

pub struct ResReadCacheItem {
    pub uri: str,
    pub entry: CacheEntry,
}

/// Mutable per-server connection state guarded by per-server `Mutex`.
pub struct ConnState {
    pub childs: Vec[sys.Child],
    pub buf: Bytes,
    pub next_id: i64,
    pub connected: bool,
    pub era: i64,
    pub session_id: str,
    pub protocol: str,
    pub http_headers: Vec[mcp_http.Header],
    pub has_tokens: bool,
    pub tokens: oauth.OAuthTokens,
    pub discover_expires_ms: i64,
    pub stdio_sub_id: i64,
    pub sub_id: i64,
    pub sub_active: bool,
    pub resources_cache: CacheEntry,
    pub prompts_cache: CacheEntry,
    pub res_read_cache: Vec[ResReadCacheItem],
}

/// Cross-thread server metadata & pending secret/warning drains.
pub struct MetaState {
    pub secret_names: StrVec,
    pub secret_vals: StrVec,
    pub warnings: StrVec,
    pub auth_hash: str,
    pub caps: Caps,
    pub caps_known: bool,
    pub instructions: str,
    pub server_info: str,
}

/// Immutable server configuration snapshot passed cleanly to worker threads.
pub struct ServerSpec {
    pub name: str,
    pub transport: i64,
    pub command: str,
    pub args: StrVec,
    pub env: Vec[EnvRef],
    pub url: str,
    pub headers: Vec[EnvRef],
    pub oauth: OAuthConfig,
    pub description: str,
    pub acp: bool,
    pub key: str,
    pub cwd: str,
    pub project: i64,
    pub argv: StrVec,
    pub network_enabled: bool,
    pub default_cwd: str,
}

pub struct Server {
    pub spec: ServerSpec,
    pub owners: StrVec,
    pub retired: bool,
    pub conn: Shared[Mutex[ConnState]],
    pub meta: Shared[Mutex[MetaState]],
    pub tools_changed: Shared[AtomicBool],
    pub resources_changed: Shared[AtomicBool],
    pub prompts_changed: Shared[AtomicBool],
    pub sub_stop: Shared[AtomicBool],
}

pub struct ServerInfo {
    pub found: bool,
    pub caps: Caps,
    pub known: bool,
    pub instructions: str,
    pub server_info: str,
}

pub struct SplitName {
    pub ok: bool,
    pub server: str,
    pub tool: str,
}

pub struct ParamHeader {
    pub path: StrVec,
    pub header_name: str,
    pub kind: i64,
}

pub struct SchemaHeadersResult {
    pub ok: bool,
    pub err: str,
    pub headers: Vec[ParamHeader],
}

pub struct CatalogRow {
    pub server: str,
    pub name: str,
    pub description: str,
    pub schema: str,
}

pub struct DrainedSignals {
    pub secret_names: StrVec,
    pub secret_vals: StrVec,
    pub warnings: StrVec,
}

pub struct Supervisor {
    pub servers: Vec[Server],
    pub projects: StrVec,
    pub dir_keys: StrVec,
    pub dir_ids: Vec[i64],
}

pub fn empty_env_ref() -> EnvRef {
    EnvRef { name: "", literal: "", env: "", keychain: "", prefix: "" }
}

pub fn empty_oauth_config() -> OAuthConfig {
    OAuthConfig {
        configured: false,
        client_id: "",
        has_client_secret: false,
        client_secret: empty_env_ref(),
        client_metadata_url: "",
        issuer: "",
        scopes: "",
        redirect_port: 0,
    }
}

pub fn empty_caps() -> Caps {
    Caps {
        tools: false, resources: false, prompts: false,
        tools_list_changed: false, resources_list_changed: false,
        prompts_list_changed: false, tasks: false,
    }
}

fn empty_cache() -> CacheEntry {
    CacheEntry { valid: false, data: "", expires_ms: 0, is_private: false, auth_hash: "" }
}

fn cache_matches(e: CacheEntry, now_ms: i64, auth_hash: str) -> bool {
    if !e.valid || now_ms >= e.expires_ms { return false }
    if e.is_private && !str.eq(e.auth_hash, auth_hash) { return false }
    true
}

fn clone_env_ref(r: EnvRef) -> EnvRef {
    EnvRef {
        name: util.str_clone(r.name),
        literal: util.str_clone(r.literal),
        env: util.str_clone(r.env),
        keychain: util.str_clone(r.keychain),
        prefix: util.str_clone(r.prefix),
    }
}

fn clone_env_refs(xs: Vec[EnvRef]) -> Vec[EnvRef] {
    var out = Vec[EnvRef].new()
    var i: i64 = 0
    while i < xs.len() {
        out.push(clone_env_ref(xs[i]))
        i += 1
    }
    out
}

fn clone_oauth_config(o: OAuthConfig) -> OAuthConfig {
    OAuthConfig {
        configured: o.configured,
        client_id: util.str_clone(o.client_id),
        has_client_secret: o.has_client_secret,
        client_secret: clone_env_ref(o.client_secret),
        client_metadata_url: util.str_clone(o.client_metadata_url),
        issuer: util.str_clone(o.issuer),
        scopes: util.str_clone(o.scopes),
        redirect_port: o.redirect_port,
    }
}

pub fn clone_spec(s: ServerSpec) -> ServerSpec {
    ServerSpec {
        name: util.str_clone(s.name),
        transport: s.transport,
        command: util.str_clone(s.command),
        args: util.clone_strvec(s.args),
        env: clone_env_refs(s.env),
        url: util.str_clone(s.url),
        headers: clone_env_refs(s.headers),
        oauth: clone_oauth_config(s.oauth),
        description: util.str_clone(s.description),
        acp: s.acp,
        key: util.str_clone(s.key),
        cwd: util.str_clone(s.cwd),
        project: s.project,
        argv: util.clone_strvec(s.argv),
        network_enabled: s.network_enabled,
        default_cwd: util.str_clone(s.default_cwd),
    }
}

fn make_server(take spec: ServerSpec) -> Server {
    let conn_state = ConnState {
        childs: Vec[sys.Child].new(),
        buf: Bytes.new(),
        next_id: 0,
        connected: false,
        era: ERA_UNKNOWN,
        session_id: "",
        protocol: "",
        http_headers: Vec[mcp_http.Header].new(),
        has_tokens: false,
        tokens: oauth.empty_tokens(),
        discover_expires_ms: 0,
        stdio_sub_id: 0,
        sub_id: 0,
        sub_active: false,
        resources_cache: empty_cache(),
        prompts_cache: empty_cache(),
        res_read_cache: Vec[ResReadCacheItem].new(),
    }
    let meta_state = MetaState {
        secret_names: StrVec.new(),
        secret_vals: StrVec.new(),
        warnings: StrVec.new(),
        auth_hash: "",
        caps: empty_caps(),
        caps_known: false,
        instructions: "",
        server_info: "",
    }
    Server {
        spec: take spec,
        owners: StrVec.new(),
        retired: false,
        conn: Shared[Mutex[ConnState]].new(Mutex[ConnState].new(take conn_state)),
        meta: Shared[Mutex[MetaState]].new(Mutex[MetaState].new(take meta_state)),
        tools_changed: Shared[AtomicBool].new(AtomicBool.new(false)),
        resources_changed: Shared[AtomicBool].new(AtomicBool.new(false)),
        prompts_changed: Shared[AtomicBool].new(AtomicBool.new(false)),
        sub_stop: Shared[AtomicBool].new(AtomicBool.new(false)),
    }
}

fn clone_headers(h: Vec[mcp_http.Header]) -> Vec[mcp_http.Header] {
    var out: Vec[mcp_http.Header] = Vec.new()
    var i: i64 = 0
    while i < h.len() {
        out.push(mcp_http.Header { name: util.str_clone(h[i].name), value: util.str_clone(h[i].value) })
        i += 1
    }
    out
}

fn clone_dict(d: Dict) -> Dict {
    var out = Dict.new()
    let ks = d.keys()
    var i: i64 = 0
    while i < ks.len() {
        let k = ks.get(i)
        out.set(k, d.get(k))
        i += 1
    }
    out
}

pub fn new_supervisor() -> Supervisor {
    Supervisor {
        servers: Vec[Server].new(),
        projects: StrVec.new(),
        dir_keys: StrVec.new(),
        dir_ids: Vec[i64].new(),
    }
}

// ---- Name, URI, URL, and Header helpers ----------------------------------------

/// "mcp__server__tool" -> (server, tool)
pub fn split_name(full: str) -> SplitName {
    if !str.starts_with(full, "mcp__") { return SplitName { ok: false, server: "", tool: "" } }
    let rest = str.slice(full, 5, str.len(full))
    let idx = str.find(rest, "__")
    if idx <= 0 || idx + 2 >= str.len(rest) {
        return SplitName { ok: false, server: "", tool: "" }
    }
    SplitName {
        ok: true,
        server: str.slice(rest, 0, idx),
        tool: str.slice(rest, idx + 2, str.len(rest)),
    }
}

pub fn looks_like_auth_value(v: str) -> bool {
    util.starts_with_ignore_ascii_case(v, "bearer ") ||
    util.starts_with_ignore_ascii_case(v, "basic ")
}

pub fn is_loopback_url(url: str) -> bool {
    let o = oauth.origin_of(url)
    let sep = str.find(o, "://")
    if sep < 0 { return false }
    var host = str.slice(o, sep + 3, str.len(o))
    let at = str.find(host, "@")
    if at >= 0 { host = str.slice(host, at + 1, str.len(host)) }
    if str.len(host) > 0 && str.byte_at(host, 0) == 91 {
        return str.starts_with(host, "[::1]")
    }
    let col = str.find(host, ":")
    if col >= 0 { host = str.slice(host, 0, col) }
    if util.eq_ignore_ascii_case(host, "localhost") { return true }
    // Parse IPv4 dotted quad strictly: 127.a.b.c where each octet in 0..255
    let parts = str.split(host, ".")
    if parts.len() != 4 { return false }
    var first: i64 = -1
    var i: i64 = 0
    while i < 4 {
        let p = parts.get(i)
        if str.len(p) == 0 || str.len(p) > 3 { return false }
        var j: i64 = 0
        while j < str.len(p) {
            if !util.is_ascii_digit(str.byte_at(p, j)) { return false }
            j += 1
        }
        let n = util.parse_i64_strict(p, -1)
        if n < 0 || n > 255 { return false }
        if i == 0 { first = n }
        i += 1
    }
    first == 127
}

/// file:// URI of an absolute path (RFC 8089), percent-encoding other bytes.
pub fn file_uri(path: str) -> str {
    let hex = "0123456789ABCDEF"
    let n = str.len(path)
    var sb = StringBuilder.with_capacity(n + 16)
    sb.push_str("file://")
    if n == 0 || (str.byte_at(path, 0) != 47 && str.byte_at(path, 0) != 92) {
        sb.push_byte(47)
    }
    var i: i64 = 0
    while i < n {
        var c = str.byte_at(path, i)
        if c == 92 { c = 47 }
        if util.is_ascii_alnum(c) || c == 45 || c == 46 || c == 95 || c == 126 || c == 47 || c == 58 {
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

fn is_tchar(c: i64) -> bool {
    if util.is_ascii_alnum(c) { return true }
    c == 33 || c == 35 || c == 36 || c == 37 || c == 38 || c == 39 || c == 42 ||
    c == 43 || c == 45 || c == 46 || c == 94 || c == 95 || c == 96 || c == 124 || c == 126
}

pub fn is_valid_header_token(s: str) -> bool {
    let n = str.len(s)
    if n == 0 { return false }
    var i: i64 = 0
    while i < n {
        if !is_tchar(str.byte_at(s, i)) { return false }
        i += 1
    }
    true
}

pub fn needs_base64_header_encoding(s: str) -> bool {
    let n = str.len(s)
    if n > 0 {
        let first = str.byte_at(s, 0)
        let last = str.byte_at(s, n - 1)
        if first == 32 || first == 9 || last == 32 || last == 9 { return true }
    }
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(s, i)
        if !(c == 9 || (c >= 32 && c <= 126)) { return true }
        i += 1
    }
    if str.starts_with(s, "=?base64?") && str.ends_with(s, "?=") { return true }
    false
}

pub fn encode_header_value(raw: str) -> str {
    if !needs_base64_header_encoding(raw) { return util.str_clone(raw) }
    "=?base64?" + enc.base64_encode_str(raw) + "?="
}

// ---- SEP-2243 `x-mcp-header` validation & extraction ---------------------------

fn walk_schema_headers(
    doc: JsonDoc,
    idx: i64,
    reachable: bool,
    mut path: StrVec,
    mut out: Vec[ParamHeader],
    mut seen_lower: StrVec,
) -> str {
    let k = doc.node_kind(idx)
    if k == json_util.J_ARRAY {
        let end = doc.node_end(idx)
        var cur = idx + 1
        while cur < end {
            let err = walk_schema_headers(doc, cur, false, mut path, mut out, mut seen_lower)
            if str.len(err) > 0 { return err }
            cur = doc.node_next(cur)
        }
        return ""
    }
    if k != json_util.J_OBJECT { return "" }

    let has_ref = doc.obj_find(idx, "\$ref") >= 0
    let hi = doc.obj_find(idx, "x-mcp-header")
    if hi >= 0 {
        if !reachable || path.len() == 0 {
            return "x-mcp-header must be on a property statically reachable via properties"
        }
        if has_ref { return "x-mcp-header cannot be applied to a \$ref property" }
        if doc.node_kind(hi) != json_util.J_STRING { return "x-mcp-header must be a string" }
        let hname = doc.node_str(hi)
        if !is_valid_header_token(hname) {
            return "x-mcp-header must be a non-empty RFC 9110 HTTP token"
        }
        let ti = doc.obj_find(idx, "type")
        if ti < 0 {
            return "x-mcp-header requires a primitive type (string, integer, boolean)"
        }
        if doc.node_kind(ti) != json_util.J_STRING {
            return "x-mcp-header only applies to string, integer, or boolean parameters"
        }
        let tstr = doc.node_str(ti)
        var pkind: i64 = -1
        if str.eq(tstr, "string") { pkind = PARAM_STRING }
        else if str.eq(tstr, "integer") { pkind = PARAM_INTEGER }
        else if str.eq(tstr, "boolean") { pkind = PARAM_BOOLEAN }
        else {
            return "x-mcp-header only applies to string, integer, or boolean parameters"
        }
        let lower = str.to_lower(hname)
        if util.strvec_contains(seen_lower, lower) {
            return "duplicate x-mcp-header name (case-insensitive)"
        }
        seen_lower.push(lower)
        out.push(ParamHeader {
            path: util.clone_strvec(path),
            header_name: hname,
            kind: pkind,
        })
    }

    let end = doc.node_end(idx)
    var cur = idx + 1
    while cur < end {
        let key = doc.node_str(cur)
        let vi = doc.node_next(cur)
        if !str.eq(key, "x-mcp-header") {
            if reachable && !has_ref && str.eq(key, "properties") && doc.node_kind(vi) == json_util.J_OBJECT {
                let pend = doc.node_end(vi)
                var pc = vi + 1
                while pc < pend {
                    let pkey = doc.node_str(pc)
                    let pvi = doc.node_next(pc)
                    path.push(pkey)
                    let err = walk_schema_headers(doc, pvi, true, mut path, mut out, mut seen_lower)
                    let _ = path.pop()
                    if str.len(err) > 0 { return err }
                    pc = doc.node_next(pvi)
                }
            } else {
                let err = walk_schema_headers(doc, vi, false, mut path, mut out, mut seen_lower)
                if str.len(err) > 0 { return err }
            }
        }
        cur = doc.node_next(vi)
    }
    ""
}

pub fn extract_schema_headers(doc: JsonDoc, root_idx: i64) -> SchemaHeadersResult {
    var out = Vec[ParamHeader].new()
    var seen_lower = StrVec.new()
    var path = StrVec.new()
    let err = walk_schema_headers(doc, root_idx, true, mut path, mut out, mut seen_lower)
    if str.len(err) > 0 {
        return SchemaHeadersResult { ok: false, err: err, headers: Vec[ParamHeader].new() }
    }
    SchemaHeadersResult { ok: true, err: "", headers: take out }
}

pub fn build_param_headers(schema_text: str, args_json: str) -> Vec[mcp_http.Header] {
    var out = Vec[mcp_http.Header].new()
    let sdoc = json.parse(schema_text)
    if !sdoc.is_valid() { return out }
    let ex = extract_schema_headers(sdoc, 0)
    if !ex.ok || ex.headers.len() == 0 { return out }
    let adoc = json.parse(args_json)
    if !adoc.is_valid() || adoc.root_kind() != json_util.J_OBJECT { return out }

    var i: i64 = 0
    while i < ex.headers.len() {
        let ph = ex.headers[i]
        var cur: i64 = 0
        var ok = true
        var pi: i64 = 0
        while pi < ph.path.len() {
            if adoc.node_kind(cur) != json_util.J_OBJECT { ok = false; break }
            let nxt = adoc.obj_find(cur, ph.path.get(pi))
            if nxt < 0 { ok = false; break }
            cur = nxt
            pi += 1
        }
        if ok && adoc.node_kind(cur) != json_util.J_NULL {
            let vk = adoc.node_kind(cur)
            var has_raw = false
            var raw = ""
            if ph.kind == PARAM_STRING && vk == json_util.J_STRING {
                raw = adoc.node_str(cur)
                has_raw = true
            } else if ph.kind == PARAM_INTEGER && (vk == json_util.J_INT || vk == json_util.J_FLOAT) {
                let raw_num = json_util.node_raw(adoc, cur)
                if str.find(raw_num, ".") < 0 && str.find(raw_num, "e") < 0 && str.find(raw_num, "E") < 0 {
                    let n = util.parse_i64_strict(raw_num, MAX_SAFE_JS_INT + 1)
                    if n >= (0 - MAX_SAFE_JS_INT) && n <= MAX_SAFE_JS_INT {
                        raw = str.from_i64(n)
                        has_raw = true
                    }
                } else {
                    let f = json_util.node_num(adoc, cur)
                    let ni = f as i64
                    if (ni as f64) == f && ni >= (0 - MAX_SAFE_JS_INT) && ni <= MAX_SAFE_JS_INT {
                        raw = str.from_i64(ni)
                        has_raw = true
                    }
                }
            } else if ph.kind == PARAM_BOOLEAN && vk == json_util.J_BOOL {
                raw = if adoc.node_bool(cur) { "true" } else { "false" }
                has_raw = true
            }
            if has_raw {
                out.push(mcp_http.Header {
                    name: "Mcp-Param-" + ph.header_name,
                    value: encode_header_value(raw),
                })
            }
        }
        i += 1
    }
    out
}

// ---- Content rendering (envelopes & prompts) -----------------------------------

fn is_image_type(mime: str) -> bool {
    util.eq_ignore_ascii_case(mime, "image/png") ||
    util.eq_ignore_ascii_case(mime, "image/jpeg") ||
    util.eq_ignore_ascii_case(mime, "image/gif") ||
    util.eq_ignore_ascii_case(mime, "image/webp")
}

struct Rendered {
    text: StringBuilder,
    images: StringBuilder,
    has_text: bool,
    has_images: bool,
}

fn new_rendered() -> Rendered {
    Rendered {
        text: StringBuilder.new(),
        images: StringBuilder.new(),
        has_text: false,
        has_images: false,
    }
}

fn rendered_line(mut r: Rendered, s: str) {
    if r.has_text { r.text.push_byte(10) }
    r.has_text = true
    r.text.push_str(s)
}

fn rendered_image(mut r: Rendered, mime: str, data: str) {
    if r.has_images { r.images.push_byte(44) }
    r.has_images = true
    r.images.push_str("{\"media_type\":")
    json_util.push_quoted(mut r.images, str.to_lower(mime))
    r.images.push_str(",\"data\":")
    json_util.push_quoted(mut r.images, data)
    r.images.push_byte(125)
}

fn base64_decoded_size(b64: str) -> i64 {
    let n = str.len(b64)
    if n == 0 { return 0 }
    var pad: i64 = 0
    if n >= 1 && str.byte_at(b64, n - 1) == 61 { pad += 1 }
    if n >= 2 && str.byte_at(b64, n - 2) == 61 { pad += 1 }
    let est = (n / 4) * 3 - pad
    if est < 0 { 0 } else { est }
}

fn rendered_resource(mut r: Rendered, doc: JsonDoc, idx: i64, header: bool) {
    if idx < 0 || doc.node_kind(idx) != json_util.J_OBJECT { return }
    let uri = doc.obj_get_str(idx, "uri")
    let mime = doc.obj_get_str(idx, "mimeType")
    if header { rendered_line(mut r, "--- " + uri) }
    let ti = doc.obj_find(idx, "text")
    if ti >= 0 && doc.node_kind(ti) == json_util.J_STRING {
        rendered_line(mut r, doc.node_str(ti))
        return
    }
    let blob = doc.obj_get_str(idx, "blob")
    if str.len(blob) > 0 && is_image_type(mime) {
        rendered_image(mut r, mime, blob)
        return
    }
    let n = base64_decoded_size(blob)
    let mt = if str.len(mime) > 0 { mime } else { "application/octet-stream" }
    rendered_line(mut r, "[resource " + uri + ": " + mt + ", " + str.from_i64(n) + " bytes]")
}

fn rendered_block(mut r: Rendered, doc: JsonDoc, idx: i64) {
    if idx < 0 { return }
    if doc.node_kind(idx) != json_util.J_OBJECT {
        rendered_line(mut r, json_util.node_raw(doc, idx))
        return
    }
    let t = doc.obj_get_str(idx, "type")
    if str.eq(t, "text") {
        rendered_line(mut r, doc.obj_get_str(idx, "text"))
    } else if str.eq(t, "image") {
        let mime = doc.obj_get_str(idx, "mimeType")
        let data = doc.obj_get_str(idx, "data")
        if is_image_type(mime) && str.len(data) > 0 {
            rendered_image(mut r, mime, data)
        } else {
            rendered_line(mut r, "[image: " + mime + "]")
        }
    } else if str.eq(t, "audio") {
        rendered_line(mut r, "[audio: " + doc.obj_get_str(idx, "mimeType") + "]")
    } else if str.eq(t, "resource") {
        let ri = doc.obj_find(idx, "resource")
        if ri >= 0 { rendered_resource(mut r, doc, ri, false) }
    } else if str.eq(t, "resource_link") {
        let uri = doc.obj_get_str(idx, "uri")
        let name = doc.obj_get_str(idx, "name")
        if str.len(name) > 0 {
            rendered_line(mut r, uri + " (" + name + ")")
        } else {
            rendered_line(mut r, uri)
        }
    } else {
        rendered_line(mut r, json_util.node_raw(doc, idx))
    }
}

fn rendered_envelope(mut r: Rendered) -> str {
    let txt = r.text.finish()
    let imgs = r.images.finish()
    var sb = StringBuilder.new()
    sb.push_str("{\"content\":")
    json_util.push_quoted(mut sb, txt)
    if str.len(imgs) > 0 {
        sb.push_str(",\"images\":[")
        sb.push_str(imgs)
        sb.push_byte(93)
    }
    sb.push_byte(125)
    sb.finish()
}

@cold
pub fn render_tool_result(doc: JsonDoc, res_idx: i64) -> str {
    var r = new_rendered()
    let ci = doc.obj_find(res_idx, "content")
    if ci >= 0 && doc.node_kind(ci) == json_util.J_ARRAY {
        let end = doc.node_end(ci)
        var cur = ci + 1
        while cur < end {
            rendered_block(mut r, doc, cur)
            cur = doc.node_next(cur)
        }
    }
    if !r.has_text && !r.has_images {
        let sci = doc.obj_find(res_idx, "structuredContent")
        if sci >= 0 { rendered_line(mut r, json_util.node_raw(doc, sci)) }
    }
    rendered_envelope(mut r)
}

@cold
pub fn render_resource_contents(doc: JsonDoc, res_idx: i64) -> str {
    var r = new_rendered()
    let ci = doc.obj_find(res_idx, "contents")
    if ci >= 0 && doc.node_kind(ci) == json_util.J_ARRAY {
        let end = doc.node_end(ci)
        var count: i64 = 0
        var c1 = ci + 1
        while c1 < end {
            count += 1
            c1 = doc.node_next(c1)
        }
        var cur = ci + 1
        while cur < end {
            rendered_resource(mut r, doc, cur, count > 1)
            cur = doc.node_next(cur)
        }
    }
    rendered_envelope(mut r)
}

@cold
pub fn render_prompt(doc: JsonDoc, res_idx: i64) -> str {
    var imgs = StringBuilder.new()
    var has_imgs = false
    var sb = StringBuilder.new()
    sb.push_str("{\"messages\":[")
    let mi = doc.obj_find(res_idx, "messages")
    var idx_out: i64 = 0
    if mi >= 0 && doc.node_kind(mi) == json_util.J_ARRAY {
        let end = doc.node_end(mi)
        var cur = mi + 1
        while cur < end {
            var r = new_rendered()
            let ci = doc.obj_find(cur, "content")
            if ci >= 0 {
                if doc.node_kind(ci) == json_util.J_ARRAY {
                    let cend = doc.node_end(ci)
                    var cc = ci + 1
                    while cc < cend {
                        rendered_block(mut r, doc, cc)
                        cc = doc.node_next(cc)
                    }
                } else {
                    rendered_block(mut r, doc, ci)
                }
            }
            let r_txt = r.text.finish()
            let r_img = r.images.finish()
            if str.len(r_img) > 0 {
                if has_imgs { imgs.push_byte(44) }
                has_imgs = true
                imgs.push_str(r_img)
            }
            let role_raw = doc.obj_get_str(cur, "role")
            let role = if str.eq(role_raw, "assistant") { "assistant" } else { "user" }
            if idx_out > 0 { sb.push_byte(44) }
            sb.push_str("{\"role\":\"")
            sb.push_str(role)
            sb.push_str("\",\"text\":")
            json_util.push_quoted(mut sb, r_txt)
            sb.push_byte(125)
            idx_out += 1
            cur = doc.node_next(cur)
        }
    }
    sb.push_str("],\"images\":[")
    sb.push_str(imgs.finish())
    sb.push_str("]}")
    sb.finish()
}

// ---- Config parsing (mcp.json + ACP) -------------------------------------------

fn valid_server_name(name: str) -> bool {
    let n = str.len(name)
    if n == 0 { return false }
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(name, i)
        if !(util.is_ascii_alnum(c) || c == 45) { return false }
        i += 1
    }
    true
}

fn acp_server_name(label: str) -> str {
    let n = str.len(label)
    var sb = StringBuilder.with_capacity(n)
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(label, i)
        if util.is_ascii_alnum(c) || c == 45 {
            sb.push_byte(c)
        } else {
            sb.push_byte(45)
        }
        i += 1
    }
    sb.finish()
}

fn parse_refs(doc: JsonDoc, obj_idx: i64, what: str, mut out: Vec[EnvRef]) -> str {
    if obj_idx < 0 { return "" }
    if doc.node_kind(obj_idx) != json_util.J_OBJECT { return what + " must be an object" }
    let end = doc.node_end(obj_idx)
    var cur = obj_idx + 1
    while cur < end {
        let key = doc.node_str(cur)
        let vi = doc.node_next(cur)
        let vk = doc.node_kind(vi)
        var r = EnvRef { name: key, literal: "", env: "", keychain: "", prefix: "" }
        if vk == json_util.J_STRING {
            let s = doc.node_str(vi)
            if secrets.is_secret_name(key) || secrets.looks_like_secret_value(s) || looks_like_auth_value(s) {
                return what + " " + key + " holds a plaintext credential; use {\"keychain\": \"<name>\"} (stored with oi secret set) or {\"env\": \"<VAR>\"}"
            }
            r.literal = s
        } else if vk == json_util.J_OBJECT {
            r.env = doc.obj_get_str(vi, "env")
            r.keychain = doc.obj_get_str(vi, "keychain")
            r.prefix = doc.obj_get_str(vi, "prefix")
            if str.len(r.env) == 0 && str.len(r.keychain) == 0 {
                return what + " " + key + ": expected {\"env\": ...} or {\"keychain\": ...}"
            }
        } else {
            return what + " " + key + ": unsupported value"
        }
        out.push(take r)
        cur = doc.node_next(vi)
    }
    ""
}

fn parse_acp_pairs(doc: JsonDoc, list_idx: i64, what: str, label: str, mut out: Vec[EnvRef]) -> str {
    if list_idx < 0 || doc.node_kind(list_idx) == json_util.J_NULL { return "" }
    if doc.node_kind(list_idx) != json_util.J_ARRAY {
        return "MCP server " + label + ": " + what + " must be an array of {\"name\", \"value\"}"
    }
    let end = doc.node_end(list_idx)
    var cur = list_idx + 1
    while cur < end {
        if doc.node_kind(cur) != json_util.J_OBJECT {
            return "MCP server " + label + ": " + what + " entries need a name and a string value"
        }
        let name = doc.obj_get_str(cur, "name")
        let vi = doc.obj_find(cur, "value")
        if str.len(name) == 0 || vi < 0 || doc.node_kind(vi) != json_util.J_STRING {
            return "MCP server " + label + ": " + what + " entries need a name and a string value"
        }
        out.push(EnvRef { name: name, literal: doc.node_str(vi), env: "", keychain: "", prefix: "" })
        cur = doc.node_next(cur)
    }
    ""
}

struct ParsedAcpServer {
    err: str,
    spec: ServerSpec,
}

fn empty_spec() -> ServerSpec {
    ServerSpec {
        name: "",
        transport: TRANSPORT_STDIO,
        command: "",
        args: StrVec.new(),
        env: Vec[EnvRef].new(),
        url: "",
        headers: Vec[EnvRef].new(),
        oauth: empty_oauth_config(),
        description: "",
        acp: false,
        key: "",
        cwd: "",
        project: 0,
        argv: StrVec.new(),
        network_enabled: true,
        default_cwd: "",
    }
}

@cold
pub fn parse_acp_server(doc: JsonDoc, sv_idx: i64, untyped: str) -> ParsedAcpServer {
    if doc.node_kind(sv_idx) != json_util.J_OBJECT {
        return ParsedAcpServer { err: "each MCP server must be an object", spec: empty_spec() }
    }
    let label = doc.obj_get_str(sv_idx, "name")
    if str.len(label) == 0 {
        return ParsedAcpServer { err: "an MCP server needs a name", spec: empty_spec() }
    }
    var spec = empty_spec()
    spec.name = acp_server_name(label)
    spec.acp = true
    let kind = json_util.obj_str_or(doc, sv_idx, "type", untyped)
    if str.eq(kind, "stdio") {
        let cmd = doc.obj_get_str(sv_idx, "command")
        if !util.is_abs(cmd) {
            return ParsedAcpServer { err: "MCP server " + label + ": command must be an absolute path", spec: empty_spec() }
        }
        let ai = doc.obj_find(sv_idx, "args")
        if ai >= 0 && doc.node_kind(ai) == json_util.J_ARRAY {
            let aend = doc.node_end(ai)
            var ac = ai + 1
            while ac < aend {
                if doc.node_kind(ac) != json_util.J_STRING {
                    return ParsedAcpServer { err: "MCP server " + label + ": args must be strings", spec: empty_spec() }
                }
                spec.args.push(doc.node_str(ac))
                ac = doc.node_next(ac)
            }
        }
        let eerr = parse_acp_pairs(doc, doc.obj_find(sv_idx, "env"), "env", label, mut spec.env)
        if str.len(eerr) > 0 { return ParsedAcpServer { err: eerr, spec: empty_spec() } }
        spec.command = cmd
        spec.transport = TRANSPORT_STDIO
    } else if str.eq(kind, "http") {
        let url = doc.obj_get_str(sv_idx, "url")
        let is_https = util.starts_with_ignore_ascii_case(url, "https://")
        let is_http = util.starts_with_ignore_ascii_case(url, "http://")
        if !is_https && !is_http {
            return ParsedAcpServer { err: "MCP server " + label + ": url must be an http(s) URL", spec: empty_spec() }
        }
        if is_http && !is_loopback_url(url) {
            return ParsedAcpServer { err: "MCP server " + label + ": remote MCP servers must use https (plain http is allowed for localhost only)", spec: empty_spec() }
        }
        let herr = parse_acp_pairs(doc, doc.obj_find(sv_idx, "headers"), "headers", label, mut spec.headers)
        if str.len(herr) > 0 { return ParsedAcpServer { err: herr, spec: empty_spec() } }
        spec.transport = TRANSPORT_HTTP
        spec.url = url
    } else if str.len(kind) == 0 {
        return ParsedAcpServer { err: "MCP server " + label + ": type is required (stdio or http)", spec: empty_spec() }
    } else {
        return ParsedAcpServer { err: "MCP server " + label + ": transport \"" + kind + "\" is not supported (stdio or http)", spec: empty_spec() }
    }
    ParsedAcpServer { err: "", spec: take spec }
}

fn same_strvec(a: StrVec, b: StrVec) -> bool {
    if a.len() != b.len() { return false }
    var i: i64 = 0
    while i < a.len() {
        if !str.eq(a.get(i), b.get(i)) { return false }
        i += 1
    }
    true
}

fn same_env_refs(a: Vec[EnvRef], b: Vec[EnvRef]) -> bool {
    if a.len() != b.len() { return false }
    var i: i64 = 0
    while i < a.len() {
        if !str.eq(a[i].name, b[i].name) || !str.eq(a[i].literal, b[i].literal) { return false }
        i += 1
    }
    true
}

pub fn same_acp_server(a: ServerSpec, b: ServerSpec) -> bool {
    str.eq(a.name, b.name) && a.transport == b.transport &&
    str.eq(a.command, b.command) && str.eq(a.url, b.url) && str.eq(a.cwd, b.cwd) &&
    same_strvec(a.args, b.args) && same_env_refs(a.env, b.env) && same_env_refs(a.headers, b.headers)
}

pub fn scoped_key(prefix: str, s: ServerSpec) -> str {
    var b = Bytes.new()
    let tr = if s.transport == TRANSPORT_HTTP { "http" } else { "stdio" }
    b.push_str(tr); b.push(0)
    b.push_str(s.command); b.push(0)
    b.push_str(s.url); b.push(0)
    b.push_str(s.cwd); b.push(0)
    var i: i64 = 0
    while i < s.args.len() {
        b.push_str(s.args.get(i)); b.push(0)
        i += 1
    }
    b.push(1)
    i = 0
    while i < s.env.len() {
        let r = s.env[i]
        b.push_str(r.name); b.push(0)
        b.push_str(r.literal); b.push(0)
        b.push_str(r.env); b.push(0)
        b.push_str(r.keychain); b.push(0)
        b.push_str(r.prefix); b.push(0)
        i += 1
    }
    b.push(1)
    i = 0
    while i < s.headers.len() {
        let r = s.headers[i]
        b.push_str(r.name); b.push(0)
        b.push_str(r.literal); b.push(0)
        b.push_str(r.env); b.push(0)
        b.push_str(r.keychain); b.push(0)
        b.push_str(r.prefix); b.push(0)
        i += 1
    }
    let hex = crypto.sha256_bytes(b)
    prefix + ":" + s.name + ":" + str.slice(hex, 0, 16)
}

pub fn catalog_key(s: ServerSpec) -> str {
    if str.len(s.key) > 0 { util.str_clone(s.key) } else { util.str_clone(s.name) }
}

fn work_dir(s: ServerSpec) -> str {
    if str.len(s.cwd) > 0 { util.str_clone(s.cwd) } else { util.str_clone(s.default_cwd) }
}

// ---- Supervisor config & lookup methods ----------------------------------------

impl Supervisor {
    fn dir_id(self, dir: str) -> i64 {
        var i: i64 = 0
        while i < self.dir_keys.len() {
            if str.eq(self.dir_keys.get(i), dir) { return self.dir_ids[i] }
            i += 1
        }
        0
    }

    fn set_dir_id(mut self, dir: str, id: i64) {
        var i: i64 = 0
        while i < self.dir_keys.len() {
            if str.eq(self.dir_keys.get(i), dir) {
                self.dir_ids[i] = id
                return
            }
            i += 1
        }
        self.dir_keys.push(dir)
        self.dir_ids.push(id)
    }

    fn add_project(mut self, env: Dict, dir: str) -> i64 with fs.Read {
        let canon = util.canonical_path(env, "/", dir)
        var pid: i64 = 0
        var i: i64 = 0
        while i < self.projects.len() {
            if str.eq(self.projects.get(i), canon) {
                pid = i + 1
                break
            }
            i += 1
        }
        if pid == 0 {
            self.projects.push(canon)
            pid = self.projects.len()
        }
        self.set_dir_id(dir, pid)
        pid
    }

    /// Loads ~/.config/oi/mcp.json and <cwd>/.oi/mcp.json. Returns "" on ok or error message.
    pub fn load_config(mut self, env: Dict, cfg: config.Config) -> str with fs.Read {
        let startup = self.add_project(env, cfg.cwd)
        let user_path = util.path_join(util.config_home(env), "mcp.json")
        let proj_path = util.path_join3(cfg.cwd, ".oi", "mcp.json")

        let first0 = self.servers.len()
        if fs.exists(user_path) {
            let err0 = self.load_file(user_path, cfg)
            if str.len(err0) > 0 { return err0 }
            var i = first0
            while i < self.servers.len() {
                self.servers[i].spec.project = 0
                i += 1
            }
        }

        let first1 = self.servers.len()
        if fs.exists(proj_path) {
            let err1 = self.load_file(proj_path, cfg)
            if str.len(err1) > 0 { return err1 }
            var i = first1
            while i < self.servers.len() {
                self.servers[i].spec.project = startup
                i += 1
            }
        }
        ""
    }

    @cold
    fn load_file(mut self, path: str, cfg: config.Config) -> str with fs.Read {
        if !fs.exists(path) { return "" }
        let data = fs.read_text(path)
        let doc = json.parse(data)
        if !doc.is_valid() { return path + ": invalid JSON" }
        var si = doc.obj_find(0, "servers")
        if si < 0 { si = doc.obj_find(0, "mcpServers") }
        if si < 0 || doc.node_kind(si) != json_util.J_OBJECT { return "" }
        let end = doc.node_end(si)
        var cur = si + 1
        while cur < end {
            let sname = doc.node_str(cur)
            let vi = doc.node_next(cur)
            let err = self.add_server(sname, doc, vi, cfg)
            if str.len(err) > 0 {
                return path + ": server \"" + sname + "\": " + err
            }
            cur = doc.node_next(vi)
        }
        ""
    }

    /// Lazily loads `<cwd>/.oi/mcp.json` on first use. Returns notice text if invalid ("" if ok).
    pub fn ensure_project(mut self, env: Dict, cfg: config.Config, cwd: str) -> str with fs.Read {
        if str.len(cwd) == 0 || self.dir_id(cwd) > 0 { return "" }
        let before = self.projects.len()
        let pid = self.add_project(env, cwd)
        if self.projects.len() == before { return "" }
        let dir = self.projects.get(pid - 1)
        let path = util.path_join3(dir, ".oi", "mcp.json")
        if !fs.exists(path) { return "" }
        self.ensure_project_load(pid, dir, path, cfg)
    }

    @cold
    fn ensure_project_load(mut self, pid: i64, dir: str, path: str, cfg: config.Config) -> str with fs.Read {
        var tmp = new_supervisor()
        let err = tmp.load_file(path, cfg)
        if str.len(err) > 0 {
            return "MCP servers of " + dir + " not loaded: " + err
        }
        var i: i64 = 0
        while i < tmp.servers.len() {
            var sp = clone_spec(tmp.servers[i].spec)
            sp.project = pid
            sp.cwd = util.str_clone(dir)
            sp.key = scoped_key("proj", sp)
            self.servers.push(make_server(take sp))
            i += 1
        }
        ""
    }

    @cold
    pub fn add_server(mut self, name: str, doc: JsonDoc, sv_idx: i64, cfg: config.Config) -> str {
        if str.len(name) == 0 { return "server names may not be empty" }
        if !valid_server_name(name) { return "server names may only use [A-Za-z0-9-]" }
        if doc.node_kind(sv_idx) != json_util.J_OBJECT { return "server definition must be an object" }
        let cmd = doc.obj_get_str(sv_idx, "command")
        let url = doc.obj_get_str(sv_idx, "url")
        var kind = doc.obj_get_str(sv_idx, "transport")
        if str.len(kind) == 0 { kind = doc.obj_get_str(sv_idx, "type") }
        if str.eq(kind, "sse") {
            return "the legacy HTTP+SSE transport is not supported; use the server's streamable HTTP endpoint"
        }
        if str.len(cmd) > 0 && str.len(url) > 0 {
            return "use either command (stdio) or url (HTTP), not both"
        }
        if str.len(cmd) == 0 && str.len(url) == 0 { return "command or url is required" }

        var spec = empty_spec()
        spec.name = util.str_clone(name)
        spec.description = doc.obj_get_str(sv_idx, "description")
        spec.network_enabled = cfg.network
        spec.default_cwd = util.str_clone(cfg.cwd)

        if str.len(cmd) > 0 {
            if doc.obj_find(sv_idx, "headers") >= 0 {
                return "headers apply to HTTP servers (url); stdio servers take env"
            }
            if doc.obj_find(sv_idx, "oauth") >= 0 {
                return "oauth applies to HTTP servers (url)"
            }
            let ai = doc.obj_find(sv_idx, "args")
            if ai >= 0 && doc.node_kind(ai) == json_util.J_ARRAY {
                spec.args = json_util.arr_strings(doc, ai)
            }
            let eerr = parse_refs(doc, doc.obj_find(sv_idx, "env"), "env", mut spec.env)
            if str.len(eerr) > 0 { return eerr }
            spec.transport = TRANSPORT_STDIO
            spec.command = cmd
        } else {
            let is_https = util.starts_with_ignore_ascii_case(url, "https://")
            let is_http = util.starts_with_ignore_ascii_case(url, "http://")
            if !is_https && !is_http { return "url must be an http(s) URL" }
            if is_http && !is_loopback_url(url) {
                return "remote MCP servers must use https (plain http is allowed for localhost only)"
            }
            if doc.obj_find(sv_idx, "env") >= 0 {
                return "env applies to stdio servers; HTTP servers take headers"
            }
            let herr = parse_refs(doc, doc.obj_find(sv_idx, "headers"), "header", mut spec.headers)
            if str.len(herr) > 0 { return herr }
            spec.transport = TRANSPORT_HTTP
            spec.url = url

            let oi = doc.obj_find(sv_idx, "oauth")
            if oi >= 0 {
                if doc.node_kind(oi) != json_util.J_OBJECT { return "oauth must be an object" }
                spec.oauth.configured = true
                spec.oauth.client_id = doc.obj_get_str(oi, "client_id")
                spec.oauth.client_metadata_url = doc.obj_get_str(oi, "client_metadata_url")
                if str.len(spec.oauth.client_metadata_url) > 0 && !oauth.is_cimd_url(spec.oauth.client_metadata_url) {
                    return "oauth.client_metadata_url must be an https:// URL with a path component"
                }
                spec.oauth.issuer = doc.obj_get_str(oi, "issuer")
                let csi = doc.obj_find(oi, "client_secret")
                if csi >= 0 {
                    if doc.node_kind(csi) != json_util.J_OBJECT {
                        return "oauth.client_secret holds a plaintext credential; use {\"keychain\": \"<name>\"} (stored with oi secret set) or {\"env\": \"<VAR>\"}"
                    }
                    let cs_env = doc.obj_get_str(csi, "env")
                    let cs_kc = doc.obj_get_str(csi, "keychain")
                    if str.len(cs_env) == 0 && str.len(cs_kc) == 0 {
                        return "oauth.client_secret: expected {\"env\": ...} or {\"keychain\": ...}"
                    }
                    spec.oauth.has_client_secret = true
                    spec.oauth.client_secret = EnvRef {
                        name: "client_secret", literal: "", env: cs_env, keychain: cs_kc, prefix: "",
                    }
                }
                if spec.oauth.has_client_secret && str.len(spec.oauth.client_id) == 0 {
                    return "oauth.client_secret needs oauth.client_id"
                }
                let sci = doc.obj_find(oi, "scopes")
                if sci >= 0 {
                    let sk = doc.node_kind(sci)
                    if sk == json_util.J_STRING {
                        spec.oauth.scopes = doc.node_str(sci)
                    } else if sk == json_util.J_ARRAY {
                        spec.oauth.scopes = util.join_strvec(json_util.arr_strings(doc, sci), " ")
                    } else {
                        return "oauth.scopes must be a string or an array of strings"
                    }
                }
                let port = json_util.obj_i64_or(doc, oi, "redirect_port", 0)
                if port < 0 || port > 65535 { return "oauth.redirect_port must be a port number" }
                spec.oauth.redirect_port = port
            }
        }
        self.servers.push(make_server(take spec))
        ""
    }

    pub fn visible(self, idx: i64, who: engine_types.SessionRef) -> bool {
        if idx < 0 || idx >= self.servers.len() { return false }
        if self.servers[idx].spec.acp {
            return util.strvec_contains(self.servers[idx].owners, who.sid)
        }
        if self.servers[idx].spec.project == 0 { return true }
        self.dir_id(who.cwd) == self.servers[idx].spec.project
    }

    /// Finds server index in user or startup project's mcp.json (`oi mcp`).
    pub fn find_server(self, name: str) -> i64 {
        var i: i64 = 0
        while i < self.servers.len() {
            if !self.servers[i].spec.acp && self.servers[i].spec.project <= 1 &&
               str.eq(self.servers[i].spec.name, name) {
                return i
            }
            i += 1
        }
        -1
    }

    /// Finds server index visible to `who`.
    pub fn find_server_for(self, name: str, who: engine_types.SessionRef) -> i64 {
        var i: i64 = 0
        while i < self.servers.len() {
            if str.eq(self.servers[i].spec.name, name) && self.visible(i, who) {
                return i
            }
            i += 1
        }
        -1
    }

    pub fn any_for(self, who: engine_types.SessionRef) -> bool {
        var i: i64 = 0
        while i < self.servers.len() {
            if self.visible(i, who) { return true }
            i += 1
        }
        false
    }

    fn parse_acp_list(self, doc: JsonDoc, arr_idx: i64, cwd: str, untyped: str, mut out: Vec[ServerSpec]) -> str {
        if doc.node_kind(arr_idx) != json_util.J_ARRAY { return "mcpServers must be an array" }
        let end = doc.node_end(arr_idx)
        var cur = arr_idx + 1
        while cur < end {
            var p = parse_acp_server(doc, cur, untyped)
            if str.len(p.err) > 0 { return p.err }
            var j: i64 = 0
            while j < out.len() {
                if str.eq(out[j].name, p.spec.name) {
                    return "MCP server name \"" + p.spec.name + "\" is used twice"
                }
                j += 1
            }
            let who = engine_types.SessionRef { sid: "", cwd: cwd }
            if self.find_server_for(p.spec.name, who) >= 0 {
                return "MCP server name \"" + p.spec.name + "\" is taken by a server in mcp.json"
            }
            if p.spec.transport == TRANSPORT_STDIO { p.spec.cwd = util.str_clone(cwd) }
            out.push(take p.spec)
            cur = doc.node_next(cur)
        }
        ""
    }

    pub fn check_acp_servers(mut self, env: Dict, cfg: config.Config, list_json: str, cwd: str, untyped: str) -> str with fs.Read {
        let _ = self.ensure_project(env, cfg, cwd)
        let doc = json.parse(list_json)
        if !doc.is_valid() { return "mcpServers must be a JSON array" }
        var tmp = Vec[ServerSpec].new()
        self.parse_acp_list(doc, 0, cwd, untyped, mut tmp)
    }

    @cold
    pub fn add_acp_servers(
        mut self,
        env: Dict,
        cfg: config.Config,
        mut st: store.Store,
        mut sec: secrets.SecretSet,
        list_json: str,
        sid: str,
        cwd: str,
        untyped: str,
    ) -> str with fs.Read {
        let _ = self.ensure_project(env, cfg, cwd)
        let doc = json.parse(list_json)
        if !doc.is_valid() { return "mcpServers must be a JSON array" }
        var parsed = Vec[ServerSpec].new()
        let err = self.parse_acp_list(doc, 0, cwd, untyped, mut parsed)
        if str.len(err) > 0 { return err }

        self.drop_session(sid)
        var i: i64 = 0
        while i < parsed.len() {
            var sp = clone_spec(parsed[i])
            sp.network_enabled = cfg.network
            sp.default_cwd = util.str_clone(cfg.cwd)
            var matched: i64 = -1
            var j: i64 = 0
            while j < self.servers.len() {
                if self.servers[j].spec.acp && same_acp_server(self.servers[j].spec, sp) {
                    matched = j
                    break
                }
                j += 1
            }
            if matched >= 0 {
                if !util.strvec_contains(self.servers[matched].owners, sid) {
                    self.servers[matched].owners.push(sid)
                }
                self.servers[matched].retired = false
            } else {
                sp.key = scoped_key("acp", sp)
                var ei: i64 = 0
                while ei < sp.env.len() {
                    sec.add(sp.env[ei].name, sp.env[ei].literal)
                    ei += 1
                }
                var hi: i64 = 0
                while hi < sp.headers.len() {
                    let h = sp.headers[hi]
                    sec.add(h.name, h.literal)
                    if looks_like_auth_value(h.literal) {
                        let spc = str.find(h.literal, " ")
                        if spc >= 0 {
                            sec.add(h.name, util.trim_space(str.slice(h.literal, spc + 1, str.len(h.literal))))
                        }
                    }
                    hi += 1
                }
                let _ = st.catalog_put(sp.key, StrVec.new(), StrVec.new(), StrVec.new(), 0, "", "")
                var srv = make_server(take sp)
                srv.owners.push(sid)
                self.servers.push(take srv)
            }
            i += 1
        }
        self.retire_unused(env)
        ""
    }

    pub fn drop_session(mut self, sid: str) {
        var i: i64 = 0
        while i < self.servers.len() {
            var kept = StrVec.new()
            var j: i64 = 0
            while j < self.servers[i].owners.len() {
                let o = self.servers[i].owners.get(j)
                if !str.eq(o, sid) { kept.push(o) }
                j += 1
            }
            self.servers[i].owners = take kept
            i += 1
        }
    }

    @cold
    pub fn close_session(mut self, env: Dict, sid: str) with fs.Read {
        self.drop_session(sid)
        self.retire_unused(env)
    }

    fn retire_unused(mut self, env: Dict) with fs.Read {
        var i: i64 = 0
        while i < self.servers.len() {
            if self.servers[i].spec.acp && !self.servers[i].retired && self.servers[i].owners.len() == 0 {
                self.servers[i].retired = true
                let spec_c = clone_spec(self.servers[i].spec)
                let conn_c = self.servers[i].conn.clone()
                let stop_c = self.servers[i].sub_stop.clone()
                let env_c = clone_dict(env)
                thread.spawn(move || {
                    var g = conn_c.get().lock()
                    stop_server_locked(spec_c, env_c, mut g.get_mut(), stop_c)
                    0
                }).detach()
            }
            i += 1
        }
    }

    @cold
    pub fn all_rows(self, mut st: store.Store, who: engine_types.SessionRef) -> Vec[CatalogRow] {
        var out = Vec[CatalogRow].new()
        var i: i64 = 0
        while i < self.servers.len() {
            if self.visible(i, who) {
                let key = catalog_key(self.servers[i].spec)
                let sname = self.servers[i].spec.name
                let rows = st.catalog_get(key)
                var j: i64 = 0
                while j < rows.names.len() {
                    out.push(CatalogRow {
                        server: util.str_clone(sname),
                        name: rows.names.get(j),
                        description: rows.descriptions.get(j),
                        schema: rows.schemas.get(j),
                    })
                    j += 1
                }
            }
            i += 1
        }
        out
    }

    @cold
    pub fn lookup(self, mut st: store.Store, full: str, who: engine_types.SessionRef) -> CatalogRow {
        let sp = split_name(full)
        if !sp.ok { return CatalogRow { server: "", name: "", description: "", schema: "" } }
        let idx = self.find_server_for(sp.server, who)
        if idx < 0 { return CatalogRow { server: "", name: "", description: "", schema: "" } }
        let rows = st.catalog_get(catalog_key(self.servers[idx].spec))
        var i: i64 = 0
        while i < rows.names.len() {
            if str.eq(rows.names.get(i), sp.tool) {
                return CatalogRow {
                    server: util.str_clone(sp.server),
                    name: rows.names.get(i),
                    description: rows.descriptions.get(i),
                    schema: rows.schemas.get(i),
                }
            }
            i += 1
        }
        CatalogRow { server: "", name: "", description: "", schema: "" }
    }

    @cold
    pub fn info(self, name: str) -> ServerInfo {
        let idx = self.find_server(name)
        if idx < 0 {
            return ServerInfo { found: false, caps: empty_caps(), known: false, instructions: "", server_info: "" }
        }
        var g = self.servers[idx].meta.get().lock()
        let m = g.get()
        ServerInfo {
            found: true,
            caps: Caps {
                tools: m.caps.tools,
                resources: m.caps.resources,
                prompts: m.caps.prompts,
                tools_list_changed: m.caps.tools_list_changed,
                resources_list_changed: m.caps.resources_list_changed,
                prompts_list_changed: m.caps.prompts_list_changed,
                tasks: m.caps.tasks,
            },
            known: m.caps_known,
            instructions: util.str_clone(m.instructions),
            server_info: util.str_clone(m.server_info),
        }
    }

    pub fn instructions(self, who: engine_types.SessionRef) -> str {
        if self.servers.len() == 0 { return "" }
        self.instructions_active(who)
    }

    @cold
    fn instructions_active(self, who: engine_types.SessionRef) -> str {
        var sb = StringBuilder.new()
        var any = false
        var i: i64 = 0
        while i < self.servers.len() {
            if self.visible(i, who) {
                var g = self.servers[i].meta.get().lock()
                let txt = util.trim_space(g.get().instructions)
                if str.len(txt) > 0 {
                    if any { sb.push_byte(10) }
                    any = true
                    sb.push_str("## ")
                    sb.push_str(self.servers[i].spec.name)
                    sb.push_byte(10)
                    sb.push_str(txt)
                    sb.push_byte(10)
                }
            }
            i += 1
        }
        sb.finish()
    }

    @cold
    pub fn prepare_server(
        mut self,
        idx: i64,
        env: Dict,
        cfg: config.Config,
        self_exe: str,
        base_roots: StrVec,
    ) with fs.Read {
        if idx < 0 || idx >= self.servers.len() { return }
        if self.servers[idx].spec.transport != TRANSPORT_STDIO { return }
        if self.servers[idx].spec.argv.len() > 0 { return }
        var raw = StrVec.new()
        raw.push(self.servers[idx].spec.command)
        var i: i64 = 0
        while i < self.servers[idx].spec.args.len() {
            raw.push(self.servers[idx].spec.args.get(i))
            i += 1
        }
        var extra = StrVec.new()
        if str.len(self.servers[idx].spec.cwd) > 0 {
            extra.push(util.canonical_path(env, "/", self.servers[idx].spec.cwd))
        }
        let wrapped = sandbox.wrap_argv(
            self_exe,
            cfg.sandbox,
            env,
            base_roots,
            extra,
            cfg.network,
            false,
            raw,
        )
        self.servers[idx].spec.argv = take wrapped
    }

    @cold
    pub fn drain_signals(self, idx: i64) -> DrainedSignals {
        if idx < 0 || idx >= self.servers.len() {
            return DrainedSignals { secret_names: StrVec.new(), secret_vals: StrVec.new(), warnings: StrVec.new() }
        }
        var g = self.servers[idx].meta.get().lock()
        let out = DrainedSignals {
            secret_names: util.clone_strvec(g.get().secret_names),
            secret_vals: util.clone_strvec(g.get().secret_vals),
            warnings: util.clone_strvec(g.get().warnings),
        }
        g.get_mut().secret_names.clear()
        g.get_mut().secret_vals.clear()
        g.get_mut().warnings.clear()
        out
    }

    @cold
    pub fn apply_list_changed(self, idx: i64, mut st: store.Store) {
        if idx < 0 || idx >= self.servers.len() { return }
        if self.servers[idx].tools_changed.get().swap(false) {
            let _ = st.catalog_put(catalog_key(self.servers[idx].spec), StrVec.new(), StrVec.new(), StrVec.new(), 0, "", "")
        }
    }

    pub fn current_auth_hash(self, idx: i64) -> str {
        if idx < 0 || idx >= self.servers.len() { return "" }
        var g = self.servers[idx].meta.get().lock()
        util.str_clone(g.get().auth_hash)
    }

    pub fn shutdown(mut self, env: Dict) with fs.Read {
        if self.servers.len() == 0 { return }
        self.shutdown_active(env)
    }

    @cold
    fn shutdown_active(mut self, env: Dict) with fs.Read {
        var i: i64 = 0
        while i < self.servers.len() {
            var g = self.servers[i].conn.get().lock()
            stop_server_locked(self.servers[i].spec, env, mut g.get_mut(), self.servers[i].sub_stop.clone())
            clear_caches_locked(mut g.get_mut())
            i += 1
        }
    }
}

// ---- Worker protocol core (called under server conn Mutex) ---------------------

struct ResolvedStr {
    ok: bool,
    val: str,
}

fn track_secret(meta: Shared[Mutex[MetaState]], name: str, val: str) {
    if str.len(val) == 0 { return }
    var g = meta.get().lock()
    g.get_mut().secret_names.push(name)
    g.get_mut().secret_vals.push(val)
}

fn track_warning(meta: Shared[Mutex[MetaState]], msg: str) {
    if str.len(msg) == 0 { return }
    var g = meta.get().lock()
    g.get_mut().warnings.push(msg)
}

fn resolve_ref(spec: ServerSpec, env: Dict, meta: Shared[Mutex[MetaState]], r: EnvRef) -> ResolvedStr with fs.Read {
    if str.len(r.literal) > 0 || (str.len(r.env) == 0 && str.len(r.keychain) == 0) {
        return ResolvedStr { ok: true, val: util.str_clone(r.literal) }
    }
    var value = ""
    if str.len(r.env) > 0 {
        value = util.env_get(env, r.env)
        if str.len(value) == 0 {
            return ResolvedStr {
                ok: false,
                val: "MCP server " + spec.name + ": environment variable " + r.env + " is not set",
            }
        }
    } else {
        value = secrets.keychain_get(env, r.keychain)
        if str.len(value) == 0 {
            return ResolvedStr {
                ok: false,
                val: "MCP server " + spec.name + ": keychain item \"" + r.keychain + "\" not found (oi secret set " + r.keychain + ")",
            }
        }
    }
    let sname = if str.len(r.env) > 0 { r.env } else { r.name }
    track_secret(meta, sname, value)
    if str.len(r.prefix) == 0 { return ResolvedStr { ok: true, val: value } }
    ResolvedStr { ok: true, val: r.prefix + value }
}

fn update_auth_hash(conn: ConnState, meta: Shared[Mutex[MetaState]]) -> str {
    var b = Bytes.new()
    if conn.has_tokens {
        b.push_str("oauth"); b.push(0)
        b.push_str(conn.tokens.issuer); b.push(0)
        b.push_str(conn.tokens.access_token); b.push(0)
    }
    var i: i64 = 0
    while i < conn.http_headers.len() {
        let h = conn.http_headers[i]
        if !(conn.has_tokens && util.eq_ignore_ascii_case(h.name, "authorization")) {
            if util.eq_ignore_ascii_case(h.name, "authorization") || secrets.is_secret_name(h.name) {
                b.push_str("hdr"); b.push(0)
                b.push_str(h.name); b.push(0)
                b.push_str(h.value); b.push(0)
            }
        }
        i += 1
    }
    let hex = str.slice(crypto.sha256_bytes(b), 0, 16)
    var g = meta.get().lock()
    g.get_mut().auth_hash = util.str_clone(hex)
    hex
}

fn clear_caches_locked(mut conn: ConnState) {
    conn.resources_cache = empty_cache()
    conn.prompts_cache = empty_cache()
    conn.res_read_cache.clear()
}

fn apply_local_invalidations(
    mut conn: ConnState,
    resources_changed: Shared[AtomicBool],
    prompts_changed: Shared[AtomicBool],
) {
    if resources_changed.get().swap(false) {
        conn.resources_cache = empty_cache()
        conn.res_read_cache.clear()
    }
    if prompts_changed.get().swap(false) {
        conn.prompts_cache = empty_cache()
    }
}

fn store_cache_entry(data: str, ttl_ms: i64, has_ttl: bool, cscope: str, now_ms: i64, auth_hash: str) -> CacheEntry {
    if !has_ttl || ttl_ms <= 0 { return empty_cache() }
    CacheEntry {
        valid: true,
        data: util.str_clone(data),
        expires_ms: now_ms + ttl_ms,
        is_private: str.eq(cscope, "private"),
        auth_hash: util.str_clone(auth_hash),
    }
}

fn store_res_read_cache(
    mut conn: ConnState,
    uri: str,
    data: str,
    ttl_ms: i64,
    has_ttl: bool,
    cscope: str,
    now_ms: i64,
    auth_hash: str,
) {
    if !has_ttl { return }
    if ttl_ms <= 0 {
        var kept = Vec[ResReadCacheItem].new()
        var i: i64 = 0
        while i < conn.res_read_cache.len() {
            if !str.eq(conn.res_read_cache[i].uri, uri) {
                let it = conn.res_read_cache[i]
                kept.push(ResReadCacheItem {
                    uri: util.str_clone(it.uri),
                    entry: CacheEntry {
                        valid: it.entry.valid,
                        data: util.str_clone(it.entry.data),
                        expires_ms: it.entry.expires_ms,
                        is_private: it.entry.is_private,
                        auth_hash: util.str_clone(it.entry.auth_hash),
                    },
                })
            }
            i += 1
        }
        conn.res_read_cache = take kept
        return
    }
    if str.len(data) > MAX_RES_CACHE_ENTRY_BYTES { return }
    let entry = CacheEntry {
        valid: true,
        data: util.str_clone(data),
        expires_ms: now_ms + ttl_ms,
        is_private: str.eq(cscope, "private"),
        auth_hash: util.str_clone(auth_hash),
    }
    // Replace existing if present
    var i: i64 = 0
    while i < conn.res_read_cache.len() {
        if str.eq(conn.res_read_cache[i].uri, uri) {
            conn.res_read_cache[i].entry = take entry
            return
        }
        i += 1
    }
    // Evict expired first if needed
    var total_bytes: i64 = 0
    i = 0
    while i < conn.res_read_cache.len() {
        total_bytes += str.len(conn.res_read_cache[i].entry.data)
        i += 1
    }
    if conn.res_read_cache.len() >= MAX_RES_CACHE_ENTRIES || total_bytes + str.len(data) > MAX_RES_CACHE_BYTES {
        var kept = Vec[ResReadCacheItem].new()
        total_bytes = 0
        i = 0
        while i < conn.res_read_cache.len() {
            let it = conn.res_read_cache[i]
            if now_ms < it.entry.expires_ms {
                total_bytes += str.len(it.entry.data)
                kept.push(ResReadCacheItem {
                    uri: util.str_clone(it.uri),
                    entry: CacheEntry {
                        valid: it.entry.valid,
                        data: util.str_clone(it.entry.data),
                        expires_ms: it.entry.expires_ms,
                        is_private: it.entry.is_private,
                        auth_hash: util.str_clone(it.entry.auth_hash),
                    },
                })
            }
            i += 1
        }
        conn.res_read_cache = take kept
        while conn.res_read_cache.len() > 0 &&
              (conn.res_read_cache.len() >= MAX_RES_CACHE_ENTRIES || total_bytes + str.len(data) > MAX_RES_CACHE_BYTES) {
            var vic: i64 = 0
            var earliest: i64 = conn.res_read_cache[0].entry.expires_ms
            var j: i64 = 1
            while j < conn.res_read_cache.len() {
                if conn.res_read_cache[j].entry.expires_ms < earliest {
                    earliest = conn.res_read_cache[j].entry.expires_ms
                    vic = j
                }
                j += 1
            }
            total_bytes -= str.len(conn.res_read_cache[vic].entry.data)
            let last = conn.res_read_cache.len() - 1
            if vic != last {
                let it = conn.res_read_cache[last]
                conn.res_read_cache[vic] = ResReadCacheItem {
                    uri: util.str_clone(it.uri),
                    entry: CacheEntry {
                        valid: it.entry.valid,
                        data: util.str_clone(it.entry.data),
                        expires_ms: it.entry.expires_ms,
                        is_private: it.entry.is_private,
                        auth_hash: util.str_clone(it.entry.auth_hash),
                    },
                }
            }
            let _ = conn.res_read_cache.pop()
        }
    }
    conn.res_read_cache.push(ResReadCacheItem { uri: util.str_clone(uri), entry: take entry })
}

// ---- Protocol version negotiation, `_meta`, MRTR, Tasks ------------------------

fn pick_modern_version(doc: JsonDoc, arr_idx: i64) -> str {
    if arr_idx < 0 || doc.node_kind(arr_idx) != json_util.J_ARRAY { return "" }
    let items = json_util.arr_strings(doc, arr_idx)
    if util.strvec_contains(items, PROTOCOL_VERSION) { return PROTOCOL_VERSION }
    ""
}

fn pick_legacy_version(doc: JsonDoc, arr_idx: i64) -> str {
    if arr_idx < 0 || doc.node_kind(arr_idx) != json_util.J_ARRAY { return "" }
    let items = json_util.arr_strings(doc, arr_idx)
    if util.strvec_contains(items, "2025-11-25") { return "2025-11-25" }
    if util.strvec_contains(items, "2025-06-18") { return "2025-06-18" }
    if util.strvec_contains(items, "2025-03-26") { return "2025-03-26" }
    ""
}

fn canonical_legacy_version(ver: str) -> str {
    if str.eq(ver, "2025-11-25") { return "2025-11-25" }
    if str.eq(ver, "2025-06-18") { return "2025-06-18" }
    if str.eq(ver, "2025-03-26") { return "2025-03-26" }
    ""
}

fn init_params_json() -> str {
    "{\"protocolVersion\":\"" + LEGACY_INIT_VERSION +
    "\",\"capabilities\":{\"roots\":{\"listChanged\":false}},\"clientInfo\":{\"name\":\"oi\",\"version\":" +
    json_util.quote(version.VERSION) + "}}"
}

pub fn modern_meta_json(ver: str) -> str {
    "{\"io.modelcontextprotocol/protocolVersion\":" + json_util.quote(ver) +
    ",\"io.modelcontextprotocol/clientInfo\":{\"name\":\"oi\",\"version\":" + json_util.quote(version.VERSION) +
    "},\"io.modelcontextprotocol/clientCapabilities\":{\"roots\":{},\"extensions\":{\"io.modelcontextprotocol/tasks\":{}}}}"
}

pub fn inject_modern_meta(params: str, ver: str) -> str {
    let meta = modern_meta_json(ver)
    let trimmed = util.trim_space(params)
    let n = str.len(trimmed)
    if n < 2 || str.byte_at(trimmed, 0) != 123 || str.byte_at(trimmed, n - 1) != 125 {
        return "{\"_meta\":" + meta + "}"
    }
    let inner = util.trim_space(str.slice(trimmed, 1, n - 1))
    if str.len(inner) == 0 { return "{\"_meta\":" + meta + "}" }
    "{\"_meta\":" + meta + "," + inner + "}"
}

pub fn build_mrtr_params(base_params: str, has_ir: bool, ir_json: str, has_state: bool, state: str) -> str {
    let trimmed = util.trim_space(base_params)
    let n = str.len(trimmed)
    let inner = if n >= 2 && str.byte_at(trimmed, 0) == 123 && str.byte_at(trimmed, n - 1) == 125 {
        util.trim_space(str.slice(trimmed, 1, n - 1))
    } else { "" }
    var sb = StringBuilder.new()
    sb.push_byte(123)
    var any = false
    if str.len(inner) > 0 {
        sb.push_str(inner)
        any = true
    }
    if has_ir {
        if any { sb.push_byte(44) }
        sb.push_str("\"inputResponses\":")
        sb.push_str(ir_json)
        any = true
    }
    if has_state {
        if any { sb.push_byte(44) }
        sb.push_str("\"requestState\":")
        json_util.push_quoted(mut sb, state)
    }
    sb.push_byte(125)
    sb.finish()
}

struct TtlParse {
    present: bool,
    ms: i64,
}

fn parse_ttl_ms(doc: JsonDoc, obj_idx: i64) -> TtlParse {
    let ti = doc.obj_find(obj_idx, "ttlMs")
    if ti < 0 { return TtlParse { present: false, ms: 0 } }
    let tk = doc.node_kind(ti)
    if tk != json_util.J_INT && tk != json_util.J_FLOAT {
        return TtlParse { present: false, ms: 0 }
    }
    let f = json_util.node_num(doc, ti)
    var n: i64 = f as i64
    if n < 0 { n = 0 }
    TtlParse { present: true, ms: n }
}

fn record_server_info_meta(meta: Shared[Mutex[MetaState]], doc: JsonDoc, res_idx: i64) {
    let mi = doc.obj_find(res_idx, "_meta")
    if mi < 0 || doc.node_kind(mi) != json_util.J_OBJECT { return }
    let si = doc.obj_find(mi, "io.modelcontextprotocol/serverInfo")
    if si < 0 { return }
    let raw = json_util.node_raw(doc, si)
    var g = meta.get().lock()
    g.get_mut().server_info = raw
}

fn record_init(mut conn: ConnState, meta: Shared[Mutex[MetaState]], doc: JsonDoc, res_idx: i64) {
    let ci = doc.obj_find(res_idx, "capabilities")
    var caps = empty_caps()
    if ci >= 0 && doc.node_kind(ci) == json_util.J_OBJECT {
        let ti = doc.obj_find(ci, "tools")
        let ri = doc.obj_find(ci, "resources")
        let pi = doc.obj_find(ci, "prompts")
        let ei = doc.obj_find(ci, "extensions")
        caps.tools = ti >= 0
        caps.resources = ri >= 0
        caps.prompts = pi >= 0
        if ti >= 0 && doc.node_kind(ti) == json_util.J_OBJECT {
            caps.tools_list_changed = json_util.obj_bool_or(doc, ti, "listChanged", false)
        }
        if ri >= 0 && doc.node_kind(ri) == json_util.J_OBJECT {
            caps.resources_list_changed = json_util.obj_bool_or(doc, ri, "listChanged", false)
        }
        if pi >= 0 && doc.node_kind(pi) == json_util.J_OBJECT {
            caps.prompts_list_changed = json_util.obj_bool_or(doc, pi, "listChanged", false)
        }
        if ei >= 0 && doc.node_kind(ei) == json_util.J_OBJECT {
            caps.tasks = doc.obj_find(ei, "io.modelcontextprotocol/tasks") >= 0
        }
    } else {
        caps.tools = true
    }
    let instr = doc.obj_get_str(res_idx, "instructions")
    var sinfo = ""
    let mi = doc.obj_find(res_idx, "_meta")
    if mi >= 0 && doc.node_kind(mi) == json_util.J_OBJECT {
        let msi = doc.obj_find(mi, "io.modelcontextprotocol/serverInfo")
        if msi >= 0 { sinfo = json_util.node_raw(doc, msi) }
    }
    if str.len(sinfo) == 0 {
        let si = doc.obj_find(res_idx, "serverInfo")
        if si >= 0 { sinfo = json_util.node_raw(doc, si) }
    }
    let ttl = parse_ttl_ms(doc, res_idx)
    conn.discover_expires_ms = if ttl.present && ttl.ms > 0 { util.mono_ms() + ttl.ms } else { 0 }

    var g = meta.get().lock()
    g.get_mut().caps = take caps
    g.get_mut().caps_known = true
    g.get_mut().instructions = instr
    if str.len(sinfo) > 0 { g.get_mut().server_info = sinfo }
}

fn handle_notification(
    doc: JsonDoc,
    v_idx: i64,
    method: str,
    expected_sub_id: i64,
    tools_changed: Shared[AtomicBool],
    resources_changed: Shared[AtomicBool],
    prompts_changed: Shared[AtomicBool],
) {
    if expected_sub_id != 0 {
        let pi = doc.obj_find(v_idx, "params")
        if pi < 0 || doc.node_kind(pi) != json_util.J_OBJECT { return }
        let mi = doc.obj_find(pi, "_meta")
        if mi < 0 || doc.node_kind(mi) != json_util.J_OBJECT { return }
        if json_util.obj_i64_or(doc, mi, "io.modelcontextprotocol/subscriptionId", -1) != expected_sub_id {
            return
        }
    }
    if str.eq(method, "notifications/tools/list_changed") {
        tools_changed.get().store(true)
    } else if str.eq(method, "notifications/resources/list_changed") || str.eq(method, "notifications/resources/updated") {
        resources_changed.get().store(true)
    } else if str.eq(method, "notifications/prompts/list_changed") {
        prompts_changed.get().store(true)
    }
}

fn server_message_reply(
    spec: ServerSpec,
    era: i64,
    stdio_sub_id: i64,
    doc: JsonDoc,
    v_idx: i64,
    tools_changed: Shared[AtomicBool],
    resources_changed: Shared[AtomicBool],
    prompts_changed: Shared[AtomicBool],
) -> str {
    let m = doc.obj_get_str(v_idx, "method")
    let rid = doc.obj_find(v_idx, "id")
    if rid < 0 {
        let sub_id = if era == ERA_MODERN { stdio_sub_id } else { 0 }
        handle_notification(doc, v_idx, m, sub_id, tools_changed, resources_changed, prompts_changed)
        return ""
    }
    if era == ERA_MODERN { return "" }
    let rid_raw = json_util.node_raw(doc, rid)
    if str.eq(m, "ping") {
        return "{\"jsonrpc\":\"2.0\",\"id\":" + rid_raw + ",\"result\":{}}"
    }
    if str.eq(m, "roots/list") {
        let dir = work_dir(spec)
        let uri = file_uri(dir)
        return "{\"jsonrpc\":\"2.0\",\"id\":" + rid_raw +
               ",\"result\":{\"roots\":[{\"uri\":" + json_util.quote(uri) +
               ",\"name\":" + json_util.quote(util.basename(dir)) + "}]}}"
    }
    "{\"jsonrpc\":\"2.0\",\"id\":" + rid_raw + ",\"error\":{\"code\":-32601,\"message\":" + json_util.quote(m + " is not supported by oi") + "}}"
}

// ---- Stdio transport -----------------------------------------------------------

fn send_stdio_line(conn: ConnState, line: str) -> bool {
    if conn.childs.len() == 0 || !conn.childs[0].is_valid() { return false }
    let msg = line + "\n"
    let nw = conn.childs[0].write_stdin(msg)
    nw == str.len(msg)
}

fn read_stdio_line(mut conn: ConnState, deadline_ms: i64) -> ResolvedStr {
    if conn.childs.len() == 0 || !conn.childs[0].is_valid() { return ResolvedStr { ok: false, val: "" } }
    while true {
        // Scan conn.buf for '\n'
        var nl: i64 = -1
        var i: i64 = 0
        while i < conn.buf.len() {
            if conn.buf[i] == 10 { nl = i; break }
            i += 1
        }
        if nl >= 0 {
            var line_b = Bytes.with_capacity(nl)
            var k: i64 = 0
            while k < nl {
                line_b.push(conn.buf[k])
                k += 1
            }
            let rest = conn.buf.len() - (nl + 1)
            var nb = Bytes.with_capacity(if rest > 0 { rest } else { 0 })
            k = nl + 1
            while k < conn.buf.len() {
                nb.push(conn.buf[k])
                k += 1
            }
            conn.buf = take nb
            return ResolvedStr { ok: true, val: line_b.to_str() }
        }
        let left = deadline_ms - util.mono_ms()
        if left <= 0 { return ResolvedStr { ok: false, val: "" } }
        let wait_ms = if left < 1000 { left } else { 1000 }
        if !conn.childs[0].poll_stdout(wait_ms) { continue }
        let chunk = conn.childs[0].read_stdout(65536)
        if chunk.len() == 0 { return ResolvedStr { ok: false, val: "" } }
        conn.buf.push_bytes(chunk)
    }
    ResolvedStr { ok: false, val: "" }
}

fn stop_stdio_locked(mut conn: ConnState) {
    if conn.childs.len() == 0 { return }
    if conn.era == ERA_MODERN && conn.stdio_sub_id != 0 {
        let _ = send_stdio_line(
            conn,
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":" +
            str.from_i64(conn.stdio_sub_id) + "}}",
        )
        conn.stdio_sub_id = 0
    }
    conn.era = ERA_UNKNOWN
    conn.protocol = ""
    conn.discover_expires_ms = 0
    conn.childs[0].close_stdin()
    let _ = conn.childs[0].kill_group(15)
    let _ = conn.childs[0].kill_group(9)
    let _ = conn.childs[0].wait()
    conn.childs[0].close_pipes()
    conn.childs.clear()
    conn.buf = Bytes.new()
}

fn stop_server_locked(
    spec: ServerSpec,
    env: Dict,
    mut conn: ConnState,
    sub_stop: Shared[AtomicBool],
) with fs.Read {
    if spec.transport == TRANSPORT_STDIO {
        stop_stdio_locked(mut conn)
        return
    }
    sub_stop.get().store(true)
    conn.sub_active = false
    conn.sub_id = 0
    if conn.era == ERA_LEGACY && str.len(conn.session_id) > 0 {
        var req = mcp_http.default_request(spec.url)
        req.method = "DELETE"
        req.headers = build_request_headers(conn, "DELETE", empty_req_opts())
        req.timeout_ms = DELETE_TIMEOUT_MS
        let _ = mcp_http.fetch(env, req)
    }
    reset_http_conn(mut conn)
}

fn reset_http_conn(mut conn: ConnState) {
    conn.connected = false
    conn.era = ERA_UNKNOWN
    conn.session_id = ""
    conn.protocol = ""
    conn.discover_expires_ms = 0
    conn.http_headers.clear()
    conn.has_tokens = false
    conn.tokens = oauth.empty_tokens()
}

// ---- RPC request/response layer ------------------------------------------------

struct RpcResponse {
    ok: bool,
    result_json: str,
    code: i64,
    message: str,
    data_json: str,
    text: str,
    is_rpc: bool,
    http_status: i64,
}

fn rpc_err_plain(msg: str) -> RpcResponse {
    RpcResponse {
        ok: false, result_json: "", code: 0, message: "", data_json: "null",
        text: util.str_clone(msg), is_rpc: false, http_status: 0,
    }
}

fn is_modern_rpc_error(r: RpcResponse) -> bool {
    r.is_rpc && (r.code == ERR_HEADER_MISMATCH || r.code == ERR_MISSING_CAPABILITY || r.code == ERR_UNSUPPORTED_VERSION)
}

struct RequestOpts {
    mcp_name: str,
    extra_headers: Vec[mcp_http.Header],
    force_modern: bool,
    version_override: str,
    allow_mrtr: bool,
}

fn empty_req_opts() -> RequestOpts {
    RequestOpts {
        mcp_name: "",
        extra_headers: Vec[mcp_http.Header].new(),
        force_modern: false,
        version_override: "",
        allow_mrtr: true,
    }
}

fn rpc_outcome(method: str, doc: JsonDoc, v_idx: i64, http_status: i64) -> RpcResponse {
    let ei = doc.obj_find(v_idx, "error")
    if ei >= 0 && doc.node_kind(ei) == json_util.J_OBJECT {
        let code = json_util.obj_i64_or(doc, ei, "code", 0)
        let msg = doc.obj_get_str(ei, "message")
        let di = doc.obj_find(ei, "data")
        let data_json = if di >= 0 { json_util.node_raw(doc, di) } else { "null" }
        return RpcResponse {
            ok: false,
            result_json: "",
            code: code,
            message: msg,
            data_json: data_json,
            text: method + " error " + str.from_i64(code) + ": " + msg,
            is_rpc: true,
            http_status: http_status,
        }
    }
    let ri = doc.obj_find(v_idx, "result")
    let res_json = if ri >= 0 { json_util.node_raw(doc, ri) } else { "null" }
    RpcResponse {
        ok: true, result_json: res_json, code: 0, message: "", data_json: "null",
        text: "", is_rpc: false, http_status: http_status,
    }
}

fn stdio_request(
    spec: ServerSpec,
    mut conn: ConnState,
    method: str,
    params: str,
    timeout_ms: i64,
    tools_changed: Shared[AtomicBool],
    resources_changed: Shared[AtomicBool],
    prompts_changed: Shared[AtomicBool],
) -> RpcResponse {
    conn.next_id += 1
    let id = conn.next_id
    let line = "{\"jsonrpc\":\"2.0\",\"id\":" + str.from_i64(id) + ",\"method\":" + json_util.quote(method) + ",\"params\":" + params + "}"
    if !send_stdio_line(conn, line) {
        stop_stdio_locked(mut conn)
        return rpc_err_plain("MCP server closed its stdin")
    }
    let deadline = util.mono_ms() + timeout_ms
    while true {
        let lr = read_stdio_line(mut conn, deadline)
        if !lr.ok {
            stop_stdio_locked(mut conn)
            return rpc_err_plain("no response to " + method + " (server exited or timed out)")
        }
        let doc = json.parse(lr.val)
        if !doc.is_valid() || doc.root_kind() != json_util.J_OBJECT { continue }
        let m = doc.obj_get_str(0, "method")
        if str.len(m) > 0 {
            let reply = server_message_reply(spec, conn.era, conn.stdio_sub_id, doc, 0, tools_changed, resources_changed, prompts_changed)
            if str.len(reply) > 0 { let _ = send_stdio_line(conn, reply) }
            continue
        }
        if json_util.obj_i64_or(doc, 0, "id", -1) != id { continue }
        return rpc_outcome(method, doc, 0, 0)
    }
    rpc_err_plain("no response to " + method)
}

fn build_request_headers(conn: ConnState, method: str, opts: RequestOpts) -> Vec[mcp_http.Header] {
    let is_modern = opts.force_modern || conn.era == ERA_MODERN
    var ver = opts.version_override
    if str.len(ver) == 0 {
        if is_modern {
            ver = if str.len(conn.protocol) > 0 { conn.protocol } else { PROTOCOL_VERSION }
        } else {
            ver = conn.protocol
        }
    }
    var out = Vec[mcp_http.Header].new()
    if str.len(ver) > 0 {
        out.push(mcp_http.Header { name: "MCP-Protocol-Version", value: util.str_clone(ver) })
    }
    if is_modern {
        if str.len(method) > 0 {
            out.push(mcp_http.Header { name: "Mcp-Method", value: util.str_clone(method) })
        }
        if str.len(opts.mcp_name) > 0 {
            out.push(mcp_http.Header { name: "Mcp-Name", value: encode_header_value(opts.mcp_name) })
        }
        var ei: i64 = 0
        while ei < opts.extra_headers.len() {
            out.push(mcp_http.Header {
                name: util.str_clone(opts.extra_headers[ei].name),
                value: util.str_clone(opts.extra_headers[ei].value),
            })
            ei += 1
        }
    } else if str.len(conn.session_id) > 0 {
        out.push(mcp_http.Header { name: "Mcp-Session-Id", value: util.str_clone(conn.session_id) })
    }
    if conn.has_tokens && str.len(conn.tokens.access_token) > 0 {
        out.push(mcp_http.Header { name: "authorization", value: "Bearer " + conn.tokens.access_token })
    }
    var hi: i64 = 0
    while hi < conn.http_headers.len() {
        let h = conn.http_headers[hi]
        if !(conn.has_tokens && util.eq_ignore_ascii_case(h.name, "authorization")) {
            out.push(mcp_http.Header { name: util.str_clone(h.name), value: util.str_clone(h.value) })
        }
        hi += 1
    }
    out
}

fn needs_auth_msg(spec: ServerSpec, conn: ConnState) -> str {
    var has_hdr = false
    if !conn.has_tokens {
        var i: i64 = 0
        while i < spec.headers.len() {
            if util.eq_ignore_ascii_case(spec.headers[i].name, "authorization") || str.len(spec.headers[i].literal) == 0 {
                has_hdr = true
                break
            }
            i += 1
        }
    }
    if has_hdr {
        return "MCP server " + spec.name + " rejected its credentials (HTTP 401); check the headers in mcp.json"
    }
    "MCP server " + spec.name + " needs authorization: run `oi mcp login " + spec.name + "`"
}

const POST_ANSWER: i64       = 0
const POST_ACCEPTED: i64     = 1
const POST_UNAUTH: i64       = 2
const POST_INSUFF_SCOPE: i64 = 3
const POST_STALE_SESS: i64   = 4
const POST_FAILED: i64       = 5

struct PostResult {
    kind: i64,
    answer_json: str,
    status: i64,
    text: str,
}

fn post_http_message(
    spec: ServerSpec,
    env: Dict,
    mut conn: ConnState,
    method: str,
    body: str,
    has_id: bool,
    req_id: i64,
    timeout_ms: i64,
    opts: RequestOpts,
    tools_changed: Shared[AtomicBool],
    resources_changed: Shared[AtomicBool],
    prompts_changed: Shared[AtomicBool],
) -> PostResult with fs.Read {
    var req = mcp_http.default_request(spec.url)
    req.method = "POST"
    req.has_body = true
    req.body = util.str_clone(body)
    req.content_type = "application/json"
    req.accept = "application/json, text/event-stream"
    req.timeout_ms = timeout_ms
    req.headers = build_request_headers(conn, method, opts)

    var stream = mcp_http.open_stream_raw(env, req)
    if !stream.ok && stream.status_code == 0 {
        let em = if str.len(stream.err) > 0 { stream.err } else { "network error: connection failed" }
        return PostResult { kind: POST_FAILED, answer_json: "", status: 0, text: em }
    }
    defer { stream.close() }

    let status = stream.status_code
    let ct = stream.header("content-type")
    let sess = util.trim_space(stream.header("mcp-session-id"))
    let www_auth = stream.header("www-authenticate")
    let ce = stream.header("content-encoding")

    if status == 401 {
        return PostResult { kind: POST_UNAUTH, answer_json: "", status: 401, text: www_auth }
    }
    if status == 403 && str.len(www_auth) > 0 {
        if util.eq_ignore_ascii_case(oauth.auth_param(www_auth, "error"), "insufficient_scope") {
            return PostResult { kind: POST_INSUFF_SCOPE, answer_json: "", status: 403, text: www_auth }
        }
    }
    if status == 404 && conn.era == ERA_LEGACY && str.len(conn.session_id) > 0 {
        return PostResult { kind: POST_STALE_SESS, answer_json: "", status: 404, text: "" }
    }

    let ok_status = status >= 200 && status < 300
    if !ok_status {
        let raw = stream.read_body(16 * 1024 * 1024)
        let body_txt = mcp_http.decompress_body(ce, take raw).to_str()
        if status == 400 || status == 404 {
            let doc = json.parse(body_txt)
            if doc.is_valid() && doc.root_kind() == json_util.J_OBJECT {
                let ei = doc.obj_find(0, "error")
                if ei >= 0 && doc.node_kind(ei) == json_util.J_OBJECT && doc.obj_find(ei, "code") >= 0 {
                    return PostResult { kind: POST_ANSWER, answer_json: body_txt, status: status, text: "" }
                }
            }
        }
        let desc = "HTTP " + str.from_i64(status) +
            if str.len(util.trim_space(body_txt)) > 0 { ": " + util.first_line(util.trim_space(body_txt), 240) } else { "" }
        return PostResult { kind: POST_FAILED, answer_json: "", status: status, text: desc }
    }

    if !(opts.force_modern || conn.era == ERA_MODERN) && str.len(sess) > 0 && str.len(conn.session_id) == 0 {
        conn.session_id = sess
    }
    if status == 202 || !has_id {
        return PostResult { kind: POST_ACCEPTED, answer_json: "", status: status, text: "" }
    }

    let is_sse = util.starts_with_ignore_ascii_case(ct, "text/event-stream")
    if is_sse {
        let deadline = if timeout_ms > 0 { util.mono_ms() + timeout_ms } else { 0 }
        while true {
            if deadline > 0 {
                let left = deadline - util.mono_ms()
                if left <= 0 {
                    return PostResult {
                        kind: POST_FAILED, answer_json: "", status: status,
                        text: "timed out after " + str.from_i64((timeout_ms + 999) / 1000) + "s",
                    }
                }
                let wait_ms = if left < 250 { left } else { 250 }
                if !stream.poll_readable(wait_ms) { continue }
            }
            let ev = stream.next()
            if !ev.ok { break }
            let ans = inspect_http_msg(spec, env, conn, ev.data, req_id, tools_changed, resources_changed, prompts_changed)
            if str.len(ans) > 0 {
                return PostResult { kind: POST_ANSWER, answer_json: ans, status: status, text: "" }
            }
        }
        return PostResult { kind: POST_FAILED, answer_json: "", status: status, text: "the event stream ended without a response" }
    }

    let raw = stream.read_body(16 * 1024 * 1024)
    let body_txt = mcp_http.decompress_body(ce, take raw).to_str()
    let doc = json.parse(body_txt)
    if !doc.is_valid() {
        return PostResult { kind: POST_FAILED, answer_json: "", status: status, text: "invalid JSON in the response body" }
    }
    let ans = inspect_http_msg(spec, env, conn, body_txt, req_id, tools_changed, resources_changed, prompts_changed)
    if str.len(ans) > 0 {
        return PostResult { kind: POST_ANSWER, answer_json: ans, status: status, text: "" }
    }
    PostResult { kind: POST_FAILED, answer_json: "", status: status, text: "the response body held no reply to the request" }
}

fn post_legacy_reply(spec: ServerSpec, env: Dict, conn: ConnState, reply_body: str) with fs.Read {
    var req = mcp_http.default_request(spec.url)
    req.method = "POST"
    req.has_body = true
    req.body = util.str_clone(reply_body)
    req.content_type = "application/json"
    req.accept = "application/json, text/event-stream"
    req.timeout_ms = NOTIFY_TIMEOUT_MS
    req.headers = build_request_headers(conn, "", empty_req_opts())
    let _ = mcp_http.fetch(env, req)
}

fn inspect_http_msg(
    spec: ServerSpec,
    env: Dict,
    conn: ConnState,
    payload: str,
    req_id: i64,
    tools_changed: Shared[AtomicBool],
    resources_changed: Shared[AtomicBool],
    prompts_changed: Shared[AtomicBool],
) -> str with fs.Read {
    let doc = json.parse(payload)
    if !doc.is_valid() { return "" }
    if doc.root_kind() == json_util.J_ARRAY {
        let end = doc.node_end(0)
        var cur: i64 = 1
        while cur < end {
            if doc.node_kind(cur) == json_util.J_OBJECT {
                let m = doc.obj_get_str(cur, "method")
                if str.len(m) > 0 {
                    let rep = server_message_reply(spec, conn.era, 0, doc, cur, tools_changed, resources_changed, prompts_changed)
                    if str.len(rep) > 0 { post_legacy_reply(spec, env, conn, rep) }
                } else if json_util.obj_i64_or(doc, cur, "id", -1) == req_id {
                    return json_util.node_raw(doc, cur)
                }
            }
            cur = doc.node_next(cur)
        }
        return ""
    }
    if doc.root_kind() != json_util.J_OBJECT { return "" }
    let m = doc.obj_get_str(0, "method")
    if str.len(m) > 0 {
        let rep = server_message_reply(spec, conn.era, 0, doc, 0, tools_changed, resources_changed, prompts_changed)
        if str.len(rep) > 0 { post_legacy_reply(spec, env, conn, rep) }
        return ""
    }
    if json_util.obj_i64_or(doc, 0, "id", -1) == req_id { return util.str_clone(payload) }
    ""
}

fn track_tokens(spec: ServerSpec, conn: ConnState, meta: Shared[Mutex[MetaState]]) {
    if !conn.has_tokens { return }
    let nm = "mcp-oauth:" + spec.name
    track_secret(meta, nm, conn.tokens.access_token)
    track_secret(meta, nm, conn.tokens.refresh_token)
}

fn refresh_tokens_locked(
    spec: ServerSpec,
    env: Dict,
    mut conn: ConnState,
    meta: Shared[Mutex[MetaState]],
) -> bool with fs.Read + fs.Write {
    if !conn.has_tokens { return false }
    let cancel = scope.CancelToken.new(Shared[AtomicBool].new(AtomicBool.new(false)))
    let err = oauth.refresh_tokens(env, mut conn.tokens, cancel)
    if str.len(err) > 0 { return false }
    track_tokens(spec, conn, meta)
    let _ = update_auth_hash(conn, meta)
    let _ = oauth.save_tokens(env, spec.name, conn.tokens)
    true
}

fn http_request(
    spec: ServerSpec,
    env: Dict,
    mut conn: ConnState,
    meta: Shared[Mutex[MetaState]],
    method: str,
    params: str,
    timeout_ms: i64,
    opts: RequestOpts,
    tools_changed: Shared[AtomicBool],
    resources_changed: Shared[AtomicBool],
    prompts_changed: Shared[AtomicBool],
    sub_stop: Shared[AtomicBool],
) -> RpcResponse with fs.Read + fs.Write {
    conn.next_id += 1
    let id = conn.next_id
    let body = "{\"jsonrpc\":\"2.0\",\"id\":" + str.from_i64(id) + ",\"method\":" + json_util.quote(method) + ",\"params\":" + params + "}"
    var refreshed = false
    var reconnected = false
    while true {
        let pr = post_http_message(spec, env, mut conn, method, body, true, id, timeout_ms, opts, tools_changed, resources_changed, prompts_changed)
        if pr.kind == POST_ANSWER {
            let doc = json.parse(pr.answer_json)
            if !doc.is_valid() { return rpc_err_plain("invalid JSON-RPC answer") }
            return rpc_outcome(method, doc, 0, pr.status)
        }
        if pr.kind == POST_ACCEPTED {
            return RpcResponse {
                ok: false, result_json: "", code: 0, message: "", data_json: "null",
                text: "no response to " + method, is_rpc: false, http_status: 202,
            }
        }
        if pr.kind == POST_UNAUTH {
            if conn.has_tokens && str.len(conn.tokens.issuer) > 0 && str.len(pr.text) > 0 {
                let cancel = scope.CancelToken.new(Shared[AtomicBool].new(AtomicBool.new(false)))
                let new_iss = oauth.discover_issuer(env, spec.url, pr.text, cancel)
                if str.len(new_iss) > 0 && !str.eq(new_iss, conn.tokens.issuer) {
                    return RpcResponse {
                        ok: false, result_json: "", code: 0, message: "", data_json: "null",
                        text: "MCP server " + spec.name + " switched authorization server to " + new_iss +
                              " (was " + conn.tokens.issuer + "); run `oi mcp login " + spec.name + "`",
                        is_rpc: false, http_status: 401,
                    }
                }
            }
            let can_refresh = conn.has_tokens && str.len(conn.tokens.refresh_token) > 0
            if !refreshed && can_refresh {
                refreshed = true
                if refresh_tokens_locked(spec, env, mut conn, meta) { continue }
            }
            return RpcResponse {
                ok: false, result_json: "", code: 0, message: "", data_json: "null",
                text: needs_auth_msg(spec, conn), is_rpc: false, http_status: 401,
            }
        }
        if pr.kind == POST_INSUFF_SCOPE {
            let needed = oauth.auth_param(pr.text, "scope")
            let desc = oauth.auth_param(pr.text, "error_description")
            let prev_scope = if conn.has_tokens { conn.tokens.scope } else { "" }
            let combined = oauth.union_scopes(prev_scope, needed)
            let msg = if str.len(combined) > 0 {
                let dpart = if str.len(desc) > 0 { " (" + desc + ")" } else { "" }
                "MCP server " + spec.name + " requires additional OAuth scope \"" + needed + "\"" + dpart +
                ": run `oi mcp login " + spec.name + " --scope \"" + combined + "\"`"
            } else {
                "MCP server " + spec.name + " requires additional OAuth permissions (HTTP 403 insufficient_scope): run `oi mcp login " + spec.name + "`"
            }
            return RpcResponse {
                ok: false, result_json: "", code: 0, message: "", data_json: "null",
                text: msg, is_rpc: false, http_status: 403,
            }
        }
        if pr.kind == POST_STALE_SESS {
            if reconnected || str.eq(method, "initialize") {
                return RpcResponse {
                    ok: false, result_json: "", code: 0, message: "", data_json: "null",
                    text: "MCP session expired", is_rpc: false, http_status: 404,
                }
            }
            reconnected = true
            conn.connected = false
            let serr = start_http_locked(spec, env, mut conn, meta, tools_changed, resources_changed, prompts_changed, sub_stop)
            if str.len(serr) > 0 { return rpc_err_plain(serr) }
            continue
        }
        return RpcResponse {
            ok: false, result_json: "", code: 0, message: "", data_json: "null",
            text: pr.text, is_rpc: false, http_status: pr.status,
        }
    }
    rpc_err_plain("request aborted")
}

fn raw_request(
    spec: ServerSpec,
    env: Dict,
    mut conn: ConnState,
    meta: Shared[Mutex[MetaState]],
    method: str,
    params: str,
    timeout_ms: i64,
    opts: RequestOpts,
    tools_changed: Shared[AtomicBool],
    resources_changed: Shared[AtomicBool],
    prompts_changed: Shared[AtomicBool],
    sub_stop: Shared[AtomicBool],
) -> RpcResponse with fs.Read + fs.Write {
    let is_modern = opts.force_modern || conn.era == ERA_MODERN
    var ver = opts.version_override
    if str.len(ver) == 0 {
        ver = if str.len(conn.protocol) > 0 { conn.protocol } else { PROTOCOL_VERSION }
    }
    let wire_params = if is_modern { inject_modern_meta(params, ver) } else { util.str_clone(params) }
    if spec.transport == TRANSPORT_STDIO {
        return stdio_request(spec, mut conn, method, wire_params, timeout_ms, tools_changed, resources_changed, prompts_changed)
    }
    http_request(spec, env, mut conn, meta, method, wire_params, timeout_ms, opts, tools_changed, resources_changed, prompts_changed, sub_stop)
}

fn fulfill_input_requests(spec: ServerSpec, doc: JsonDoc, reqs_idx: i64) -> ResolvedStr {
    if reqs_idx < 0 || doc.node_kind(reqs_idx) != json_util.J_OBJECT {
        return ResolvedStr { ok: false, val: "invalid inputRequests (expected object)" }
    }
    var sb = StringBuilder.new()
    sb.push_byte(123)
    var first = true
    let end = doc.node_end(reqs_idx)
    var cur = reqs_idx + 1
    while cur < end {
        let key = doc.node_str(cur)
        let vi = doc.node_next(cur)
        let m = doc.obj_get_str(vi, "method")
        if str.eq(m, "roots/list") {
            let dir = work_dir(spec)
            let uri = file_uri(dir)
            if !first { sb.push_byte(44) }
            first = false
            json_util.push_quoted(mut sb, key)
            sb.push_str(":{\"roots\":[{\"uri\":")
            json_util.push_quoted(mut sb, uri)
            sb.push_str(",\"name\":")
            json_util.push_quoted(mut sb, util.basename(dir))
            sb.push_str("}]}")
        } else {
            return ResolvedStr { ok: false, val: "MCP server " + spec.name + " requested unsupported client input \"" + m + "\"" }
        }
        cur = doc.node_next(vi)
    }
    sb.push_byte(125)
    ResolvedStr { ok: true, val: sb.finish() }
}

fn cancel_task_best_effort(
    spec: ServerSpec,
    env: Dict,
    mut conn: ConnState,
    meta: Shared[Mutex[MetaState]],
    task_id: str,
    tools_changed: Shared[AtomicBool],
    resources_changed: Shared[AtomicBool],
    prompts_changed: Shared[AtomicBool],
    sub_stop: Shared[AtomicBool],
) with fs.Read + fs.Write {
    var opts = empty_req_opts()
    opts.allow_mrtr = false
    let params = "{\"taskId\":" + json_util.quote(task_id) + "}"
    let _ = raw_request(spec, env, mut conn, meta, "tasks/cancel", params, NOTIFY_TIMEOUT_MS, opts, tools_changed, resources_changed, prompts_changed, sub_stop)
}

fn poll_task(
    spec: ServerSpec,
    env: Dict,
    mut conn: ConnState,
    meta: Shared[Mutex[MetaState]],
    orig_method: str,
    init_json: str,
    timeout_ms: i64,
    tools_changed: Shared[AtomicBool],
    resources_changed: Shared[AtomicBool],
    prompts_changed: Shared[AtomicBool],
    sub_stop: Shared[AtomicBool],
) -> RpcResponse with fs.Read + fs.Write {
    var cur_json = util.str_clone(init_json)
    let idoc = json.parse(cur_json)
    let task_id = if idoc.is_valid() { idoc.obj_get_str(0, "taskId") } else { "" }
    if str.len(task_id) == 0 { return rpc_err_plain("MCP task result missing taskId") }
    let deadline = util.mono_ms() + timeout_ms

    while true {
        let doc = json.parse(cur_json)
        if !doc.is_valid() { return rpc_err_plain("invalid task JSON") }
        let status = doc.obj_get_str(0, "status")
        if str.eq(status, "completed") {
            let ri = doc.obj_find(0, "result")
            let rj = if ri >= 0 { json_util.node_raw(doc, ri) } else { "{}" }
            return RpcResponse {
                ok: true, result_json: rj, code: 0, message: "", data_json: "null",
                text: "", is_rpc: false, http_status: 200,
            }
        }
        if str.eq(status, "failed") {
            let ei = doc.obj_find(0, "error")
            if ei >= 0 && doc.node_kind(ei) == json_util.J_OBJECT {
                let code = json_util.obj_i64_or(doc, ei, "code", 0)
                let msg = doc.obj_get_str(ei, "message")
                let di = doc.obj_find(ei, "data")
                let dj = if di >= 0 { json_util.node_raw(doc, di) } else { "null" }
                return RpcResponse {
                    ok: false, result_json: "", code: code, message: msg, data_json: dj,
                    text: orig_method + " task failed (" + str.from_i64(code) + "): " + msg,
                    is_rpc: true, http_status: 0,
                }
            }
            let sm = doc.obj_get_str(0, "statusMessage")
            return rpc_err_plain(if str.len(sm) > 0 { sm } else { "MCP task failed" })
        }
        if str.eq(status, "cancelled") {
            let sm = doc.obj_get_str(0, "statusMessage")
            return rpc_err_plain(if str.len(sm) > 0 { sm } else { "MCP task cancelled" })
        }
        if str.eq(status, "input_required") {
            let ri = doc.obj_find(0, "inputRequests")
            let fr = fulfill_input_requests(spec, doc, ri)
            if !fr.ok {
                cancel_task_best_effort(spec, env, mut conn, meta, task_id, tools_changed, resources_changed, prompts_changed, sub_stop)
                return rpc_err_plain(fr.val)
            }
            var upd_opts = empty_req_opts()
            upd_opts.allow_mrtr = false
            let up = "{\"taskId\":" + json_util.quote(task_id) + ",\"inputResponses\":" + fr.val + "}"
            let ur = raw_request(spec, env, mut conn, meta, "tasks/update", up, LIST_TIMEOUT_MS, upd_opts, tools_changed, resources_changed, prompts_changed, sub_stop)
            if !ur.ok { return ur }
        }
        let left = deadline - util.mono_ms()
        if left <= 0 {
            cancel_task_best_effort(spec, env, mut conn, meta, task_id, tools_changed, resources_changed, prompts_changed, sub_stop)
            return rpc_err_plain(orig_method + " task timed out")
        }
        var poll_ms = json_util.obj_i64_or(doc, 0, "pollIntervalMs", 500)
        if poll_ms < 20 { poll_ms = 20 }
        if poll_ms > 5000 { poll_ms = 5000 }
        let wait_ms = if poll_ms < left { poll_ms } else { left }
        time.sleep_ms(wait_ms)
        var get_opts = empty_req_opts()
        get_opts.allow_mrtr = false
        let gp = "{\"taskId\":" + json_util.quote(task_id) + "}"
        var tmo = deadline - util.mono_ms()
        if tmo < 1000 { tmo = 1000 }
        if tmo > LIST_TIMEOUT_MS { tmo = LIST_TIMEOUT_MS }
        let gr = raw_request(spec, env, mut conn, meta, "tasks/get", gp, tmo, get_opts, tools_changed, resources_changed, prompts_changed, sub_stop)
        if !gr.ok { return gr }
        cur_json = gr.result_json
    }
    rpc_err_plain("task loop aborted")
}

struct ReqWithOptsResult {
    resp: RpcResponse,
    from_mrtr: bool,
}

fn request_with_opts(
    spec: ServerSpec,
    env: Dict,
    mut conn: ConnState,
    meta: Shared[Mutex[MetaState]],
    method: str,
    params: str,
    timeout_ms: i64,
    opts_in: RequestOpts,
    tools_changed: Shared[AtomicBool],
    resources_changed: Shared[AtomicBool],
    prompts_changed: Shared[AtomicBool],
    sub_stop: Shared[AtomicBool],
) -> ReqWithOptsResult with fs.Read + fs.Write {
    var cur_params = util.str_clone(params)
    var cur_opts = opts_in
    var version_retried = false
    var mrtr_round: i64 = 0
    var from_mrtr = false

    while true {
        let r = raw_request(spec, env, mut conn, meta, method, cur_params, timeout_ms, cur_opts, tools_changed, resources_changed, prompts_changed, sub_stop)
        if !r.ok {
            if !version_retried && !cur_opts.force_modern && conn.era == ERA_MODERN &&
               r.is_rpc && r.code == ERR_UNSUPPORTED_VERSION {
                let ddoc = json.parse(r.data_json)
                if ddoc.is_valid() {
                    let v = pick_modern_version(ddoc, ddoc.obj_find(0, "supported"))
                    if str.len(v) > 0 {
                        version_retried = true
                        conn.protocol = v
                        cur_opts.version_override = v
                        continue
                    }
                }
            }
            return ReqWithOptsResult { resp: r, from_mrtr: from_mrtr }
        }
        let doc = json.parse(r.result_json)
        if !doc.is_valid() || doc.root_kind() != json_util.J_OBJECT {
            return ReqWithOptsResult { resp: r, from_mrtr: from_mrtr }
        }
        if cur_opts.force_modern || conn.era == ERA_MODERN {
            record_server_info_meta(meta, doc, 0)
        }
        let rtype = doc.obj_get_str(0, "resultType")
        if str.len(rtype) == 0 || str.eq(rtype, "complete") {
            return ReqWithOptsResult { resp: r, from_mrtr: from_mrtr }
        }
        if str.eq(rtype, "input_required") && cur_opts.allow_mrtr {
            mrtr_round += 1
            if mrtr_round > MAX_MRTR_ROUNDS {
                return ReqWithOptsResult {
                    resp: rpc_err_plain(method + " exceeded maximum multi round-trip retries (" + str.from_i64(MAX_MRTR_ROUNDS) + ")"),
                    from_mrtr: true,
                }
            }
            let iri = doc.obj_find(0, "inputRequests")
            let rsi = doc.obj_find(0, "requestState")
            if iri < 0 && rsi < 0 {
                return ReqWithOptsResult {
                    resp: rpc_err_plain(method + " returned invalid input_required result (missing inputRequests and requestState)"),
                    from_mrtr: true,
                }
            }
            var has_ir = false
            var ir_json = ""
            if iri >= 0 {
                let fr = fulfill_input_requests(spec, doc, iri)
                if !fr.ok { return ReqWithOptsResult { resp: rpc_err_plain(fr.val), from_mrtr: true } }
                has_ir = true
                ir_json = fr.val
            }
            var has_rs = false
            var rs_str = ""
            if rsi >= 0 {
                if doc.node_kind(rsi) != json_util.J_STRING {
                    return ReqWithOptsResult { resp: rpc_err_plain("invalid requestState (expected string)"), from_mrtr: true }
                }
                has_rs = true
                rs_str = doc.node_str(rsi)
            }
            cur_params = build_mrtr_params(params, has_ir, ir_json, has_rs, rs_str)
            from_mrtr = true
            continue
        }
        if str.eq(rtype, "task") && cur_opts.allow_mrtr {
            let pr = poll_task(spec, env, mut conn, meta, method, r.result_json, timeout_ms, tools_changed, resources_changed, prompts_changed, sub_stop)
            return ReqWithOptsResult { resp: pr, from_mrtr: from_mrtr }
        }
        return ReqWithOptsResult {
            resp: rpc_err_plain(method + " returned unrecognized resultType \"" + rtype + "\""),
            from_mrtr: from_mrtr,
        }
    }
    ReqWithOptsResult { resp: rpc_err_plain("request aborted"), from_mrtr: from_mrtr }
}

// ---- subscriptions/listen (SEP-2575) -------------------------------------------

fn subscription_filter_json(caps: Caps) -> str {
    if !caps.tools_list_changed && !caps.resources_list_changed && !caps.prompts_list_changed {
        return ""
    }
    var sb = StringBuilder.new()
    sb.push_str("{\"notifications\":{")
    var first = true
    if caps.tools_list_changed {
        sb.push_str("\"toolsListChanged\":true")
        first = false
    }
    if caps.resources_list_changed {
        if !first { sb.push_byte(44) }
        sb.push_str("\"resourcesListChanged\":true")
        first = false
    }
    if caps.prompts_list_changed {
        if !first { sb.push_byte(44) }
        sb.push_str("\"promptsListChanged\":true")
    }
    sb.push_str("}}")
    sb.finish()
}

fn start_stdio_subscription(
    mut conn: ConnState,
    meta: Shared[Mutex[MetaState]],
    tools_changed: Shared[AtomicBool],
    resources_changed: Shared[AtomicBool],
    prompts_changed: Shared[AtomicBool],
) {
    var caps = empty_caps()
    {
        var g = meta.get().lock()
        let c = g.get().caps
        caps = Caps {
            tools: c.tools, resources: c.resources, prompts: c.prompts,
            tools_list_changed: c.tools_list_changed,
            resources_list_changed: c.resources_list_changed,
            prompts_list_changed: c.prompts_list_changed,
            tasks: c.tasks,
        }
    }
    let filter = subscription_filter_json(caps)
    if str.len(filter) == 0 { return }
    let params = inject_modern_meta(filter, conn.protocol)
    conn.next_id += 1
    let id = conn.next_id
    let line = "{\"jsonrpc\":\"2.0\",\"id\":" + str.from_i64(id) + ",\"method\":\"subscriptions/listen\",\"params\":" + params + "}"
    if !send_stdio_line(conn, line) { return }
    let deadline = util.mono_ms() + 2000
    while true {
        let lr = read_stdio_line(mut conn, deadline)
        if !lr.ok { return }
        let doc = json.parse(lr.val)
        if !doc.is_valid() || doc.root_kind() != json_util.J_OBJECT { continue }
        let m = doc.obj_get_str(0, "method")
        if str.eq(m, "notifications/subscriptions/acknowledged") {
            let pi = doc.obj_find(0, "params")
            if pi >= 0 {
                let mi = doc.obj_find(pi, "_meta")
                if mi >= 0 && json_util.obj_i64_or(doc, mi, "io.modelcontextprotocol/subscriptionId", -1) == id {
                    conn.stdio_sub_id = id
                    return
                }
            }
            continue
        }
        if str.len(m) > 0 {
            handle_notification(doc, 0, m, conn.stdio_sub_id, tools_changed, resources_changed, prompts_changed)
            continue
        }
        if json_util.obj_i64_or(doc, 0, "id", -1) == id { return }
    }
}

fn start_http_subscription(
    spec: ServerSpec,
    env: Dict,
    mut conn: ConnState,
    meta: Shared[Mutex[MetaState]],
    tools_changed: Shared[AtomicBool],
    resources_changed: Shared[AtomicBool],
    prompts_changed: Shared[AtomicBool],
    sub_stop: Shared[AtomicBool],
) with fs.Read {
    if conn.sub_active { return }
    var caps = empty_caps()
    {
        var g = meta.get().lock()
        let c = g.get().caps
        caps = Caps {
            tools: c.tools, resources: c.resources, prompts: c.prompts,
            tools_list_changed: c.tools_list_changed,
            resources_list_changed: c.resources_list_changed,
            prompts_list_changed: c.prompts_list_changed,
            tasks: c.tasks,
        }
    }
    let filter = subscription_filter_json(caps)
    if str.len(filter) == 0 { return }
    let params = inject_modern_meta(filter, conn.protocol)
    conn.next_id += 1
    let sub_id = conn.next_id
    let body = "{\"jsonrpc\":\"2.0\",\"id\":" + str.from_i64(sub_id) + ",\"method\":\"subscriptions/listen\",\"params\":" + params + "}"
    let hdrs = build_request_headers(conn, "subscriptions/listen", empty_req_opts())
    let url = util.str_clone(spec.url)
    let env_c = clone_dict(env)
    conn.sub_id = sub_id
    conn.sub_active = true
    sub_stop.get().store(false)

    let tc = tools_changed.clone()
    let rc = resources_changed.clone()
    let pc = prompts_changed.clone()
    let sc = sub_stop.clone()

    thread.spawn(move || {
        var req = mcp_http.default_request(url)
        req.method = "POST"
        req.has_body = true
        req.body = body
        req.content_type = "application/json"
        req.accept = "application/json, text/event-stream"
        req.timeout_ms = 0
        req.headers = clone_headers(hdrs)
        var stream = mcp_http.open_stream_raw(env_c, req)
        if !stream.ok { return 0 }
        defer { stream.close() }
        while !sc.get().load() {
            if !stream.poll_readable(250) { continue }
            let ev = stream.next()
            if !ev.ok { break }
            let doc = json.parse(ev.data)
            if !doc.is_valid() || doc.root_kind() != json_util.J_OBJECT { continue }
            let m = doc.obj_get_str(0, "method")
            if str.len(m) == 0 || str.eq(m, "notifications/subscriptions/acknowledged") { continue }
            handle_notification(doc, 0, m, sub_id, tc, rc, pc)
        }
        0
    }).detach()
}

// ---- Connection startup (stdio + HTTP dual-era negotiation) --------------------

fn spawn_stdio_child(
    spec: ServerSpec,
    env: Dict,
    child_env: Dict,
    mut conn: ConnState,
    meta: Shared[Mutex[MetaState]],
) -> str with fs.Read {
    let argv = if spec.argv.len() > 0 {
        util.clone_strvec(spec.argv)
    } else {
        var a = StrVec.new()
        a.push(spec.command)
        var i: i64 = 0
        while i < spec.args.len() { a.push(spec.args.get(i)); i += 1 }
        a
    }
    if argv.len() == 0 { return "cannot start MCP server " + spec.name + ": empty argv" }
    var cmd = sys.Command.new(argv.get(0))
    var i: i64 = 1
    while i < argv.len() {
        cmd.arg(argv.get(i))
        i += 1
    }
    cmd.cwd(work_dir(spec))
    cmd.stdin(sys.STDIO_PIPE)
    cmd.stdout(sys.STDIO_PIPE)
    cmd.stderr(sys.STDIO_NULL)
    cmd.new_session(true)
    let cks = child_env.keys()
    i = 0
    while i < cks.len() {
        let k = cks.get(i)
        cmd.env(k, child_env.get(k))
        i += 1
    }
    i = 0
    while i < spec.env.len() {
        let rr = resolve_ref(spec, env, meta, spec.env[i])
        if !rr.ok { return rr.val }
        cmd.env(spec.env[i].name, rr.val)
        i += 1
    }
    let ch = cmd.spawn()
    if !ch.is_valid() {
        return "cannot start MCP server " + spec.name + " (" + spec.command + ")"
    }
    conn.childs.clear()
    conn.childs.push(ch)
    conn.buf = Bytes.new()
    conn.stdio_sub_id = 0
    ""
}

fn start_stdio_locked(
    spec: ServerSpec,
    env: Dict,
    child_env: Dict,
    mut conn: ConnState,
    meta: Shared[Mutex[MetaState]],
    tools_changed: Shared[AtomicBool],
    resources_changed: Shared[AtomicBool],
    prompts_changed: Shared[AtomicBool],
    sub_stop: Shared[AtomicBool],
) -> str with fs.Read + fs.Write {
    if conn.childs.len() > 0 {
        if conn.era == ERA_MODERN && conn.discover_expires_ms > 0 && util.mono_ms() >= conn.discover_expires_ms {
            var opts = empty_req_opts()
            opts.allow_mrtr = false
            let r = request_with_opts(spec, env, mut conn, meta, "server/discover", "{}", DISCOVER_PROBE_TIMEOUT_MS, opts, tools_changed, resources_changed, prompts_changed, sub_stop)
            if r.resp.ok {
                let doc = json.parse(r.resp.result_json)
                if doc.is_valid() { record_init(mut conn, meta, doc, 0) }
            }
        }
        return ""
    }
    let serr = spawn_stdio_child(spec, env, child_env, mut conn, meta)
    if str.len(serr) > 0 { return serr }

    conn.era = ERA_UNKNOWN
    conn.protocol = ""
    var probe_ver = PROTOCOL_VERSION
    var fallback_legacy = false
    var attempts: i64 = 0
    while attempts < 2 {
        var opts = empty_req_opts()
        opts.force_modern = true
        opts.version_override = probe_ver
        opts.allow_mrtr = false
        let r = request_with_opts(spec, env, mut conn, meta, "server/discover", "{}", DISCOVER_PROBE_TIMEOUT_MS, opts, tools_changed, resources_changed, prompts_changed, sub_stop)
        if r.resp.ok {
            let doc = json.parse(r.resp.result_json)
            let sup_i = if doc.is_valid() { doc.obj_find(0, "supportedVersions") } else { -1 }
            if sup_i < 0 || doc.node_kind(sup_i) != json_util.J_ARRAY || json_util.arr_strings(doc, sup_i).len() == 0 {
                fallback_legacy = true
                break
            }
            let mv = pick_modern_version(doc, sup_i)
            if str.len(mv) > 0 {
                conn.era = ERA_MODERN
                conn.protocol = mv
                record_init(mut conn, meta, doc, 0)
                start_stdio_subscription(mut conn, meta, tools_changed, resources_changed, prompts_changed)
                return ""
            }
            let lv = pick_legacy_version(doc, sup_i)
            if str.len(lv) > 0 {
                fallback_legacy = true
                break
            }
            stop_stdio_locked(mut conn)
            return "MCP server " + spec.name + " does not support a compatible protocol version"
        }
        if r.resp.is_rpc && r.resp.code == ERR_UNSUPPORTED_VERSION {
            let ddoc = json.parse(r.resp.data_json)
            let sup_i = if ddoc.is_valid() { ddoc.obj_find(0, "supported") } else { -1 }
            let mv = if ddoc.is_valid() { pick_modern_version(ddoc, sup_i) } else { "" }
            if str.len(mv) > 0 {
                probe_ver = mv
                attempts += 1
                continue
            }
            let lv = if ddoc.is_valid() { pick_legacy_version(ddoc, sup_i) } else { "" }
            if str.len(lv) > 0 {
                fallback_legacy = true
                break
            }
            stop_stdio_locked(mut conn)
            return "MCP server " + spec.name + " does not support a compatible protocol version (" + r.resp.text + ")"
        }
        fallback_legacy = true
        break
    }

    if !fallback_legacy {
        stop_stdio_locked(mut conn)
        return "MCP server " + spec.name + " failed protocol version negotiation"
    }
    if conn.childs.len() == 0 {
        let serr2 = spawn_stdio_child(spec, env, child_env, mut conn, meta)
        if str.len(serr2) > 0 { return serr2 }
    }
    conn.era = ERA_LEGACY
    var iopts = empty_req_opts()
    iopts.allow_mrtr = false
    let ir = request_with_opts(spec, env, mut conn, meta, "initialize", init_params_json(), INIT_TIMEOUT_MS, iopts, tools_changed, resources_changed, prompts_changed, sub_stop)
    if !ir.resp.ok {
        stop_stdio_locked(mut conn)
        return "MCP server " + spec.name + " failed to initialize: " + ir.resp.text
    }
    let idoc = json.parse(ir.resp.result_json)
    let pver = if idoc.is_valid() { idoc.obj_get_str(0, "protocolVersion") } else { "" }
    let canon = canonical_legacy_version(pver)
    conn.protocol = if str.len(canon) > 0 { canon } else { LEGACY_INIT_VERSION }
    if idoc.is_valid() { record_init(mut conn, meta, idoc, 0) }
    let _ = send_stdio_line(conn, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}")
    ""
}

fn start_http_locked(
    spec: ServerSpec,
    env: Dict,
    mut conn: ConnState,
    meta: Shared[Mutex[MetaState]],
    tools_changed: Shared[AtomicBool],
    resources_changed: Shared[AtomicBool],
    prompts_changed: Shared[AtomicBool],
    sub_stop: Shared[AtomicBool],
) -> str with fs.Read + fs.Write {
    if conn.connected {
        if conn.era == ERA_MODERN && conn.discover_expires_ms > 0 && util.mono_ms() >= conn.discover_expires_ms {
            var opts = empty_req_opts()
            opts.allow_mrtr = false
            let r = request_with_opts(spec, env, mut conn, meta, "server/discover", "{}", INIT_TIMEOUT_MS, opts, tools_changed, resources_changed, prompts_changed, sub_stop)
            if r.resp.ok {
                let doc = json.parse(r.resp.result_json)
                if doc.is_valid() { record_init(mut conn, meta, doc, 0) }
            }
        }
        return ""
    }
    if !spec.network_enabled {
        return "MCP server " + spec.name + " is remote (" + spec.url + ") and network access is off (--no-net / \"network\": false)"
    }
    if conn.http_headers.len() == 0 && !conn.has_tokens {
        var hdrs = Vec[mcp_http.Header].new()
        var i: i64 = 0
        while i < spec.headers.len() {
            let rr = resolve_ref(spec, env, meta, spec.headers[i])
            if !rr.ok {
                reset_http_conn(mut conn)
                return rr.val
            }
            hdrs.push(mcp_http.Header { name: util.str_clone(spec.headers[i].name), value: rr.val })
            i += 1
        }
        conn.http_headers = take hdrs
        if !spec.acp {
            let tok = oauth.load_tokens(env, spec.name)
            if tok.valid {
                conn.has_tokens = true
                conn.tokens = take tok
                track_tokens(spec, conn, meta)
                if oauth.is_expired(conn.tokens, oauth.now_s()) && str.len(conn.tokens.refresh_token) > 0 {
                    let _ = refresh_tokens_locked(spec, env, mut conn, meta)
                }
            }
        }
        let _ = update_auth_hash(conn, meta)
    }
    conn.session_id = ""
    conn.protocol = ""
    conn.era = ERA_UNKNOWN

    var probe_ver = PROTOCOL_VERSION
    var fallback_legacy = false
    var attempts: i64 = 0
    while attempts < 2 {
        var opts = empty_req_opts()
        opts.force_modern = true
        opts.version_override = probe_ver
        opts.allow_mrtr = false
        let r = request_with_opts(spec, env, mut conn, meta, "server/discover", "{}", INIT_TIMEOUT_MS, opts, tools_changed, resources_changed, prompts_changed, sub_stop)
        if r.resp.ok {
            let doc = json.parse(r.resp.result_json)
            let sup_i = if doc.is_valid() { doc.obj_find(0, "supportedVersions") } else { -1 }
            if sup_i < 0 || doc.node_kind(sup_i) != json_util.J_ARRAY || json_util.arr_strings(doc, sup_i).len() == 0 {
                fallback_legacy = true
                break
            }
            let mv = pick_modern_version(doc, sup_i)
            if str.len(mv) > 0 {
                conn.era = ERA_MODERN
                conn.protocol = mv
                conn.session_id = ""
                record_init(mut conn, meta, doc, 0)
                conn.connected = true
                start_http_subscription(spec, env, mut conn, meta, tools_changed, resources_changed, prompts_changed, sub_stop)
                return ""
            }
            let lv = pick_legacy_version(doc, sup_i)
            if str.len(lv) > 0 {
                fallback_legacy = true
                break
            }
            reset_http_conn(mut conn)
            return "MCP server " + spec.name + " does not support a compatible protocol version"
        }
        if r.resp.http_status == 401 || r.resp.http_status == 403 {
            reset_http_conn(mut conn)
            return r.resp.text
        }
        if r.resp.is_rpc && r.resp.code == ERR_UNSUPPORTED_VERSION {
            let ddoc = json.parse(r.resp.data_json)
            let sup_i = if ddoc.is_valid() { ddoc.obj_find(0, "supported") } else { -1 }
            let mv = if ddoc.is_valid() { pick_modern_version(ddoc, sup_i) } else { "" }
            if str.len(mv) > 0 {
                probe_ver = mv
                attempts += 1
                continue
            }
            let lv = if ddoc.is_valid() { pick_legacy_version(ddoc, sup_i) } else { "" }
            if str.len(lv) > 0 {
                fallback_legacy = true
                break
            }
            reset_http_conn(mut conn)
            return "MCP server " + spec.name + " does not support a compatible protocol version (" + r.resp.text + ")"
        }
        if is_modern_rpc_error(r.resp) {
            reset_http_conn(mut conn)
            return "MCP server " + spec.name + " failed discovery: " + r.resp.text
        }
        if r.resp.http_status == 0 && !r.resp.is_rpc {
            reset_http_conn(mut conn)
            if str.starts_with(r.resp.text, "MCP server ") { return r.resp.text }
            return "MCP server " + spec.name + " failed to connect: " + r.resp.text
        }
        fallback_legacy = true
        break
    }

    if !fallback_legacy {
        reset_http_conn(mut conn)
        return "MCP server " + spec.name + " failed protocol version negotiation"
    }

    conn.era = ERA_LEGACY
    conn.session_id = ""
    conn.protocol = ""
    var iopts = empty_req_opts()
    iopts.allow_mrtr = false
    let ir = request_with_opts(spec, env, mut conn, meta, "initialize", init_params_json(), INIT_TIMEOUT_MS, iopts, tools_changed, resources_changed, prompts_changed, sub_stop)
    if !ir.resp.ok {
        reset_http_conn(mut conn)
        if str.starts_with(ir.resp.text, "MCP server ") { return ir.resp.text }
        return "MCP server " + spec.name + " failed to initialize: " + ir.resp.text
    }
    let idoc = json.parse(ir.resp.result_json)
    let ver = if idoc.is_valid() { idoc.obj_get_str(0, "protocolVersion") } else { "" }
    let canon = canonical_legacy_version(ver)
    if str.len(canon) == 0 {
        reset_http_conn(mut conn)
        return "MCP server " + spec.name + " speaks protocol version \"" + ver + "\"; oi supports " + PROTOCOL_VERSION + ", 2025-11-25, 2025-06-18 and 2025-03-26"
    }
    conn.protocol = canon
    record_init(mut conn, meta, idoc, 0)
    conn.connected = true
    let nbody = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}"
    let _ = post_http_message(spec, env, mut conn, "notifications/initialized", nbody, false, 0, NOTIFY_TIMEOUT_MS, empty_req_opts(), tools_changed, resources_changed, prompts_changed)
    ""
}

fn ensure_started(
    spec: ServerSpec,
    env: Dict,
    child_env: Dict,
    mut conn: ConnState,
    meta: Shared[Mutex[MetaState]],
    tools_changed: Shared[AtomicBool],
    resources_changed: Shared[AtomicBool],
    prompts_changed: Shared[AtomicBool],
    sub_stop: Shared[AtomicBool],
) -> str with fs.Read + fs.Write {
    if spec.transport == TRANSPORT_STDIO {
        return start_stdio_locked(spec, env, child_env, mut conn, meta, tools_changed, resources_changed, prompts_changed, sub_stop)
    }
    start_http_locked(spec, env, mut conn, meta, tools_changed, resources_changed, prompts_changed, sub_stop)
}

// ---- Paginated list helper & worker jobs ---------------------------------------

struct ListAllResult {
    ok: bool,
    err: str,
    raw_items: StrVec,
    has_ttl: bool,
    ttl_ms: i64,
    cache_scope: str,
    from_mrtr: bool,
}

fn list_all(
    spec: ServerSpec,
    env: Dict,
    mut conn: ConnState,
    meta: Shared[Mutex[MetaState]],
    method: str,
    key: str,
    tools_changed: Shared[AtomicBool],
    resources_changed: Shared[AtomicBool],
    prompts_changed: Shared[AtomicBool],
    sub_stop: Shared[AtomicBool],
) -> ListAllResult with fs.Read + fs.Write {
    var out = StrVec.new()
    var cursor = ""
    var has_ttl = false
    var min_ttl: i64 = 0
    var cscope = ""
    var any_mrtr = false
    var page: i64 = 0
    while page < 20 {
        let params = if str.len(cursor) == 0 { "{}" } else { "{\"cursor\":" + json_util.quote(cursor) + "}" }
        let r = request_with_opts(spec, env, mut conn, meta, method, params, LIST_TIMEOUT_MS, empty_req_opts(), tools_changed, resources_changed, prompts_changed, sub_stop)
        if !r.resp.ok {
            return ListAllResult { ok: false, err: r.resp.text, raw_items: StrVec.new(), has_ttl: false, ttl_ms: 0, cache_scope: "", from_mrtr: any_mrtr }
        }
        if r.from_mrtr { any_mrtr = true }
        let doc = json.parse(r.resp.result_json)
        if !doc.is_valid() || doc.root_kind() != json_util.J_OBJECT { break }
        let tp = parse_ttl_ms(doc, 0)
        if tp.present {
            if !has_ttl || tp.ms < min_ttl { min_ttl = tp.ms }
            has_ttl = true
        }
        let sc = doc.obj_get_str(0, "cacheScope")
        if str.len(sc) > 0 && str.len(cscope) == 0 { cscope = sc }
        let ki = doc.obj_find(0, key)
        if ki >= 0 && doc.node_kind(ki) == json_util.J_ARRAY {
            let items = json_util.arr_raw_items(doc, ki)
            var i: i64 = 0
            while i < items.len() { out.push(items.get(i)); i += 1 }
        }
        cursor = doc.obj_get_str(0, "nextCursor")
        if str.len(cursor) == 0 { break }
        page += 1
    }
    ListAllResult { ok: true, err: "", raw_items: take out, has_ttl: has_ttl, ttl_ms: min_ttl, cache_scope: cscope, from_mrtr: any_mrtr }
}

pub struct WorkerOutcome {
    pub ok: bool,
    pub text: str,
}

/// Fetches a server's `tools/list` catalog (worker-safe).
@cold
pub fn worker_fetch_catalog(
    spec: ServerSpec,
    env: Dict,
    child_env: Dict,
    conn_m: Shared[Mutex[ConnState]],
    meta_m: Shared[Mutex[MetaState]],
    tc: Shared[AtomicBool],
    rc: Shared[AtomicBool],
    pc: Shared[AtomicBool],
    ss: Shared[AtomicBool],
) -> WorkerOutcome with fs.Read + fs.Write {
    var g = conn_m.get().lock()
    let serr = ensure_started(spec, env, child_env, mut g.get_mut(), meta_m, tc, rc, pc, ss)
    if str.len(serr) > 0 { return WorkerOutcome { ok: false, text: serr } }
    var has_tools = true
    {
        var mg = meta_m.get().lock()
        if mg.get().caps_known && !mg.get().caps.tools { has_tools = false }
    }
    if !has_tools { return WorkerOutcome { ok: true, text: "{\"tools\":[]}" } }

    let listed = list_all(spec, env, mut g.get_mut(), meta_m, "tools/list", "tools", tc, rc, pc, ss)
    if !listed.ok { return WorkerOutcome { ok: false, text: listed.err } }

    var sb = StringBuilder.new()
    sb.push_str("{\"tools\":[")
    var written: i64 = 0
    var i: i64 = 0
    while i < listed.raw_items.len() {
        let tdoc = json.parse(listed.raw_items.get(i))
        if tdoc.is_valid() && tdoc.root_kind() == json_util.J_OBJECT {
            let tname = tdoc.obj_get_str(0, "name")
            let tdesc = tdoc.obj_get_str(0, "description")
            let si = tdoc.obj_find(0, "inputSchema")
            let sraw = if si >= 0 { json_util.node_raw(tdoc, si) } else { "null" }
            var reject = false
            if spec.transport == TRANSPORT_HTTP && si >= 0 {
                let ex = extract_schema_headers(tdoc, si)
                if !ex.ok {
                    track_warning(meta_m, "MCP server " + spec.name + ": rejected tool \"" + tname + "\": " + ex.err)
                    reject = true
                }
            }
            if !reject {
                if written > 0 { sb.push_byte(44) }
                sb.push_str("{\"name\":")
                json_util.push_quoted(mut sb, tname)
                sb.push_str(",\"description\":")
                json_util.push_quoted(mut sb, tdesc)
                sb.push_str(",\"schema\":")
                sb.push_str(sraw)
                sb.push_byte(125)
                written += 1
            }
        }
        i += 1
    }
    sb.push_byte(93)
    if !listed.from_mrtr {
        if listed.has_ttl {
            sb.push_str(",\"ttl_ms\":")
            sb.push_str(str.from_i64(listed.ttl_ms))
        }
        if str.len(listed.cache_scope) > 0 {
            sb.push_str(",\"cache_scope\":")
            json_util.push_quoted(mut sb, listed.cache_scope)
        }
    }
    var ah = ""
    {
        var mg = meta_m.get().lock()
        ah = util.str_clone(mg.get().auth_hash)
    }
    if str.len(ah) > 0 {
        sb.push_str(",\"auth_hash\":")
        json_util.push_quoted(mut sb, ah)
    }
    sb.push_byte(125)
    WorkerOutcome { ok: true, text: sb.finish() }
}

/// Calls a tool on a server (worker-safe).
@cold
pub fn worker_call_tool(
    spec: ServerSpec,
    env: Dict,
    child_env: Dict,
    conn_m: Shared[Mutex[ConnState]],
    meta_m: Shared[Mutex[MetaState]],
    tc: Shared[AtomicBool],
    rc: Shared[AtomicBool],
    pc: Shared[AtomicBool],
    ss: Shared[AtomicBool],
    tool_name: str,
    args_json: str,
    cached_schema: str,
) -> WorkerOutcome with fs.Read + fs.Write {
    var g = conn_m.get().lock()
    let serr = ensure_started(spec, env, child_env, mut g.get_mut(), meta_m, tc, rc, pc, ss)
    if str.len(serr) > 0 { return WorkerOutcome { ok: false, text: serr } }
    apply_local_invalidations(mut g.get_mut(), rc, pc)

    let params = "{\"name\":" + json_util.quote(tool_name) + ",\"arguments\":" + args_json + "}"
    var opts = empty_req_opts()
    opts.mcp_name = util.str_clone(tool_name)
    if spec.transport == TRANSPORT_HTTP && g.get().era == ERA_MODERN && str.len(cached_schema) > 0 {
        opts.extra_headers = build_param_headers(cached_schema, args_json)
    }
    var res = request_with_opts(spec, env, mut g.get_mut(), meta_m, "tools/call", params, CALL_TIMEOUT_MS, opts, tc, rc, pc, ss).resp
    if !res.ok {
        // SEP-2243: HeaderMismatch (-32020) -> refresh tools/list and retry once.
        if spec.transport == TRANSPORT_HTTP && g.get().era == ERA_MODERN && res.is_rpc && res.code == ERR_HEADER_MISMATCH {
            let fresh = refresh_tool_schema(spec, env, mut g.get_mut(), meta_m, tool_name, tc, rc, pc, ss)
            if str.len(fresh) > 0 {
                tc.get().store(true)
                var retry_opts = empty_req_opts()
                retry_opts.mcp_name = util.str_clone(tool_name)
                retry_opts.extra_headers = build_param_headers(fresh, args_json)
                res = request_with_opts(spec, env, mut g.get_mut(), meta_m, "tools/call", params, CALL_TIMEOUT_MS, retry_opts, tc, rc, pc, ss).resp
            }
        }
        if !res.ok { return WorkerOutcome { ok: false, text: res.text } }
    }
    let doc = json.parse(res.result_json)
    if !doc.is_valid() { return WorkerOutcome { ok: true, text: "{\"content\":\"\"}" } }
    let is_err = json_util.obj_bool_or(doc, 0, "isError", false)
    WorkerOutcome { ok: !is_err, text: render_tool_result(doc, 0) }
}

fn refresh_tool_schema(
    spec: ServerSpec,
    env: Dict,
    mut conn: ConnState,
    meta_m: Shared[Mutex[MetaState]],
    tool_name: str,
    tc: Shared[AtomicBool],
    rc: Shared[AtomicBool],
    pc: Shared[AtomicBool],
    ss: Shared[AtomicBool],
) -> str with fs.Read + fs.Write {
    let listed = list_all(spec, env, mut conn, meta_m, "tools/list", "tools", tc, rc, pc, ss)
    if !listed.ok { return "" }
    var i: i64 = 0
    while i < listed.raw_items.len() {
        let tdoc = json.parse(listed.raw_items.get(i))
        if tdoc.is_valid() && str.eq(tdoc.obj_get_str(0, "name"), tool_name) {
            let si = tdoc.obj_find(0, "inputSchema")
            if si < 0 { return "" }
            if spec.transport == TRANSPORT_HTTP {
                if !extract_schema_headers(tdoc, si).ok { return "" }
            }
            return json_util.node_raw(tdoc, si)
        }
        i += 1
    }
    ""
}

/// Reads a resource from a server (worker-safe).
@cold
pub fn worker_read_resource(
    spec: ServerSpec,
    env: Dict,
    child_env: Dict,
    conn_m: Shared[Mutex[ConnState]],
    meta_m: Shared[Mutex[MetaState]],
    tc: Shared[AtomicBool],
    rc: Shared[AtomicBool],
    pc: Shared[AtomicBool],
    ss: Shared[AtomicBool],
    uri: str,
) -> WorkerOutcome with fs.Read + fs.Write {
    var g = conn_m.get().lock()
    let serr = ensure_started(spec, env, child_env, mut g.get_mut(), meta_m, tc, rc, pc, ss)
    if str.len(serr) > 0 { return WorkerOutcome { ok: false, text: serr } }
    apply_local_invalidations(mut g.get_mut(), rc, pc)
    var has_res = true
    var ah = ""
    {
        var mg = meta_m.get().lock()
        if mg.get().caps_known && !mg.get().caps.resources { has_res = false }
        ah = util.str_clone(mg.get().auth_hash)
    }
    if !has_res { return WorkerOutcome { ok: false, text: "MCP server " + spec.name + " does not provide resources" } }

    let now_ms = util.mono_ms()
    var ci: i64 = 0
    while ci < g.get().res_read_cache.len() {
        if str.eq(g.get().res_read_cache[ci].uri, uri) {
            if cache_matches(g.get().res_read_cache[ci].entry, now_ms, ah) {
                return WorkerOutcome { ok: true, text: util.str_clone(g.get().res_read_cache[ci].entry.data) }
            }
            break
        }
        ci += 1
    }

    var opts = empty_req_opts()
    opts.mcp_name = util.str_clone(uri)
    let params = "{\"uri\":" + json_util.quote(uri) + "}"
    let rr = request_with_opts(spec, env, mut g.get_mut(), meta_m, "resources/read", params, LIST_TIMEOUT_MS, opts, tc, rc, pc, ss)
    if !rr.resp.ok { return WorkerOutcome { ok: false, text: rr.resp.text } }
    let doc = json.parse(rr.resp.result_json)
    if !doc.is_valid() { return WorkerOutcome { ok: true, text: "{\"content\":\"\"}" } }
    let rendered = render_resource_contents(doc, 0)
    if !rr.from_mrtr {
        let tp = parse_ttl_ms(doc, 0)
        let cscope = doc.obj_get_str(0, "cacheScope")
        var fresh_ah = ""
        {
            var mg = meta_m.get().lock()
            fresh_ah = util.str_clone(mg.get().auth_hash)
        }
        store_res_read_cache(mut g.get_mut(), uri, rendered, tp.ms, tp.present, cscope, util.mono_ms(), fresh_ah)
    }
    WorkerOutcome { ok: true, text: rendered }
}

/// Expands a prompt from a server (worker-safe).
@cold
pub fn worker_get_prompt(
    spec: ServerSpec,
    env: Dict,
    child_env: Dict,
    conn_m: Shared[Mutex[ConnState]],
    meta_m: Shared[Mutex[MetaState]],
    tc: Shared[AtomicBool],
    rc: Shared[AtomicBool],
    pc: Shared[AtomicBool],
    ss: Shared[AtomicBool],
    name: str,
    args_json: str,
) -> WorkerOutcome with fs.Read + fs.Write {
    var g = conn_m.get().lock()
    let serr = ensure_started(spec, env, child_env, mut g.get_mut(), meta_m, tc, rc, pc, ss)
    if str.len(serr) > 0 { return WorkerOutcome { ok: false, text: serr } }
    apply_local_invalidations(mut g.get_mut(), rc, pc)
    var has_pr = true
    {
        var mg = meta_m.get().lock()
        if mg.get().caps_known && !mg.get().caps.prompts { has_pr = false }
    }
    if !has_pr { return WorkerOutcome { ok: false, text: "MCP server " + spec.name + " does not provide prompts" } }

    var opts = empty_req_opts()
    opts.mcp_name = util.str_clone(name)
    let params = "{\"name\":" + json_util.quote(name) + ",\"arguments\":" + args_json + "}"
    let rr = request_with_opts(spec, env, mut g.get_mut(), meta_m, "prompts/get", params, LIST_TIMEOUT_MS, opts, tc, rc, pc, ss)
    if !rr.resp.ok { return WorkerOutcome { ok: false, text: rr.resp.text } }
    let doc = json.parse(rr.resp.result_json)
    if !doc.is_valid() { return WorkerOutcome { ok: true, text: "{\"messages\":[],\"images\":[]}" } }
    WorkerOutcome { ok: true, text: render_prompt(doc, 0) }
}

/// Lists resources or prompts of one server (worker-safe). Returns comma-separated JSON rows.
@cold
pub fn worker_list_items(
    spec: ServerSpec,
    env: Dict,
    child_env: Dict,
    conn_m: Shared[Mutex[ConnState]],
    meta_m: Shared[Mutex[MetaState]],
    tc: Shared[AtomicBool],
    rc: Shared[AtomicBool],
    pc: Shared[AtomicBool],
    ss: Shared[AtomicBool],
    is_prompts: bool,
    strict: bool,
) -> WorkerOutcome with fs.Read + fs.Write {
    var g = conn_m.get().lock()
    let serr = ensure_started(spec, env, child_env, mut g.get_mut(), meta_m, tc, rc, pc, ss)
    if str.len(serr) > 0 { return WorkerOutcome { ok: false, text: serr } }
    apply_local_invalidations(mut g.get_mut(), rc, pc)
    var has_cap = false
    var ah = ""
    {
        var mg = meta_m.get().lock()
        has_cap = if is_prompts { mg.get().caps.prompts } else { mg.get().caps.resources }
        ah = util.str_clone(mg.get().auth_hash)
    }
    if !has_cap {
        if !strict { return WorkerOutcome { ok: true, text: "" } }
        let what = if is_prompts { "prompts" } else { "resources" }
        return WorkerOutcome { ok: false, text: "MCP server " + spec.name + " does not provide " + what }
    }
    let now_ms = util.mono_ms()
    if is_prompts {
        if cache_matches(g.get().prompts_cache, now_ms, ah) {
            return WorkerOutcome { ok: true, text: util.str_clone(g.get().prompts_cache.data) }
        }
    } else {
        if cache_matches(g.get().resources_cache, now_ms, ah) {
            return WorkerOutcome { ok: true, text: util.str_clone(g.get().resources_cache.data) }
        }
    }

    let method = if is_prompts { "prompts/list" } else { "resources/list" }
    let key = if is_prompts { "prompts" } else { "resources" }
    let listed = list_all(spec, env, mut g.get_mut(), meta_m, method, key, tc, rc, pc, ss)
    if !listed.ok { return WorkerOutcome { ok: false, text: listed.err } }

    var sb = StringBuilder.new()
    var i: i64 = 0
    while i < listed.raw_items.len() {
        let doc = json.parse(listed.raw_items.get(i))
        if doc.is_valid() && doc.root_kind() == json_util.J_OBJECT {
            if i > 0 { sb.push_byte(44) }
            if !is_prompts {
                sb.push_str("{\"server\":")
                json_util.push_quoted(mut sb, spec.name)
                sb.push_str(",\"uri\":")
                json_util.push_quoted(mut sb, doc.obj_get_str(0, "uri"))
                sb.push_str(",\"name\":")
                json_util.push_quoted(mut sb, doc.obj_get_str(0, "name"))
                sb.push_str(",\"description\":")
                json_util.push_quoted(mut sb, doc.obj_get_str(0, "description"))
                sb.push_str(",\"mimeType\":")
                json_util.push_quoted(mut sb, doc.obj_get_str(0, "mimeType"))
                sb.push_byte(125)
            } else {
                sb.push_str("{\"server\":")
                json_util.push_quoted(mut sb, spec.name)
                sb.push_str(",\"name\":")
                json_util.push_quoted(mut sb, doc.obj_get_str(0, "name"))
                sb.push_str(",\"description\":")
                json_util.push_quoted(mut sb, doc.obj_get_str(0, "description"))
                sb.push_str(",\"arguments\":[")
                let ai = doc.obj_find(0, "arguments")
                if ai >= 0 && doc.node_kind(ai) == json_util.J_ARRAY {
                    let end = doc.node_end(ai)
                    var cur = ai + 1
                    var j: i64 = 0
                    while cur < end {
                        if doc.node_kind(cur) == json_util.J_OBJECT {
                            if j > 0 { sb.push_byte(44) }
                            sb.push_str("{\"name\":")
                            json_util.push_quoted(mut sb, doc.obj_get_str(cur, "name"))
                            sb.push_str(",\"description\":")
                            json_util.push_quoted(mut sb, doc.obj_get_str(cur, "description"))
                            sb.push_str(",\"required\":")
                            sb.push_str(if json_util.obj_bool_or(doc, cur, "required", false) { "true" } else { "false" })
                            sb.push_byte(125)
                            j += 1
                        }
                        cur = doc.node_next(cur)
                    }
                }
                sb.push_str("]}")
            }
        }
        i += 1
    }
    let rows_json = sb.finish()
    if !listed.from_mrtr {
        var fresh_ah = ""
        {
            var mg = meta_m.get().lock()
            fresh_ah = util.str_clone(mg.get().auth_hash)
        }
        let ce = store_cache_entry(rows_json, listed.ttl_ms, listed.has_ttl, listed.cache_scope, util.mono_ms(), fresh_ah)
        if is_prompts { g.get_mut().prompts_cache = take ce }
        else { g.get_mut().resources_cache = take ce }
    }
    WorkerOutcome { ok: true, text: rows_json }
}

/// Applies a catalog JSON response from `worker_fetch_catalog` into SQLite (main thread).
pub fn commit_catalog_json(self_sup: Supervisor, idx: i64, mut st: store.Store, catalog_json: str) {
    if idx < 0 || idx >= self_sup.servers.len() { return }
    let _ = self_sup.servers[idx].tools_changed.get().swap(false)
    let doc = json.parse(catalog_json)
    if !doc.is_valid() { return }
    let list_idx = if doc.root_kind() == json_util.J_ARRAY { 0 } else { doc.obj_find(0, "tools") }
    var names = StrVec.new()
    var descs = StrVec.new()
    var schemas = StrVec.new()
    if list_idx >= 0 && doc.node_kind(list_idx) == json_util.J_ARRAY {
        let end = doc.node_end(list_idx)
        var cur = list_idx + 1
        while cur < end {
            if doc.node_kind(cur) == json_util.J_OBJECT {
                names.push(doc.obj_get_str(cur, "name"))
                descs.push(doc.obj_get_str(cur, "description"))
                let si = doc.obj_find(cur, "schema")
                schemas.push(if si >= 0 { json_util.node_raw(doc, si) } else { "null" })
            }
            cur = doc.node_next(cur)
        }
    }
    let cscope = if doc.root_kind() == json_util.J_OBJECT { doc.obj_get_str(0, "cache_scope") } else { "" }
    let ahash = if doc.root_kind() == json_util.J_OBJECT { doc.obj_get_str(0, "auth_hash") } else { "" }
    var expires_ns: i64 = 0
    if doc.root_kind() == json_util.J_OBJECT && doc.obj_find(0, "ttl_ms") >= 0 {
        var ttl = json_util.obj_i64_or(doc, 0, "ttl_ms", 0)
        if ttl < 0 { ttl = 0 }
        expires_ns = util.now_ns() + ttl * 1000000
    }
    let _ = st.catalog_put(catalog_key(self_sup.servers[idx].spec), names, descs, schemas, expires_ns, cscope, ahash)
}

// ---- CLI helpers (`oi mcp list|login|logout`) ----------------------------------

fn auth_status(spec: ServerSpec, env: Dict) -> str with fs.Read {
    var has_refs = false
    if spec.transport == TRANSPORT_HTTP {
        var i: i64 = 0
        while i < spec.headers.len() {
            if str.len(spec.headers[i].literal) == 0 { has_refs = true; break }
            i += 1
        }
    } else {
        var i: i64 = 0
        while i < spec.env.len() {
            if str.len(spec.env[i].literal) == 0 { has_refs = true; break }
            i += 1
        }
    }
    if spec.transport == TRANSPORT_STDIO { return if has_refs { "env refs" } else { "none" } }
    let tok = oauth.load_tokens(env, spec.name)
    if tok.valid {
        let now = oauth.now_s()
        if !oauth.is_expired(tok, now) {
            if tok.expires_at == 0 { return "oauth (logged in)" }
            let left = tok.expires_at - now
            return "oauth (logged in, token expires in " + str.from_i64((left + 59) / 60) + "m)"
        }
        return if str.len(tok.refresh_token) > 0 {
            "oauth (expired; refreshed on next use)"
        } else {
            "oauth (expired; run oi mcp login)"
        }
    }
    if has_refs { return "headers" }
    if spec.oauth.configured { return "oauth (not logged in)" }
    "none"
}

fn pad_right(s: str, width: i64) -> str {
    var sb = StringBuilder.new()
    sb.push_str(s)
    var n = str.len(s)
    while n < width {
        sb.push_byte(32)
        n += 1
    }
    sb.finish()
}

pub fn cli_list(sup: Supervisor, env: Dict, mut st: store.Store) -> str with fs.Read {
    if sup.servers.len() == 0 {
        return "no MCP servers configured (.oi/mcp.json or ~/.config/oi/mcp.json)\n"
    }
    var width: i64 = 4
    var i: i64 = 0
    while i < sup.servers.len() {
        let nl = str.len(sup.servers[i].spec.name)
        if nl > width { width = nl }
        i += 1
    }
    var sb = StringBuilder.new()
    i = 0
    while i < sup.servers.len() {
        let sp = sup.servers[i].spec
        let rows = st.catalog_get(catalog_key(sp))
        let cat = if rows.names.len() > 0 {
            str.from_i64(rows.names.len()) + " tool" + (if rows.names.len() == 1 { "" } else { "s" }) + " cached"
        } else { "not cached" }
        let tname = if sp.transport == TRANSPORT_HTTP { "http" } else { "stdio" }
        sb.push_str(pad_right(sp.name, width + 2))
        sb.push_str(pad_right(tname, 5))
        sb.push_str("  ")
        sb.push_str(pad_right(cat, 16))
        sb.push_str("  auth: ")
        sb.push_str(auth_status(sp, env))
        sb.push_byte(10)
        sb.push_str(pad_right("", width + 2))
        sb.push_str(if sp.transport == TRANSPORT_HTTP { sp.url } else { sp.command })
        sb.push_byte(10)
        i += 1
    }
    sb.finish()
}

pub fn cli_login(
    sup: Supervisor,
    env: Dict,
    mut st: store.Store,
    name: str,
    extra_scopes: str,
    cancel: scope.CancelToken,
) -> str with fs.Read + fs.Write {
    let idx = sup.find_server(name)
    if idx < 0 { return "no MCP server named \"" + name + "\"" }
    let sp = sup.servers[idx].spec
    if sp.transport != TRANSPORT_HTTP {
        return name + " is a stdio server; only HTTP servers use OAuth"
    }
    var hdrs_sb = StringBuilder.new()
    var i: i64 = 0
    while i < sp.headers.len() {
        let rr = resolve_ref(sp, env, sup.servers[idx].meta, sp.headers[i])
        if !rr.ok { return rr.val }
        hdrs_sb.push_str(sp.headers[i].name)
        hdrs_sb.push_str(": ")
        hdrs_sb.push_str(rr.val)
        hdrs_sb.push_byte(10)
        i += 1
    }
    var csecret = ""
    if sp.oauth.has_client_secret {
        let rr = resolve_ref(sp, env, sup.servers[idx].meta, sp.oauth.client_secret)
        if !rr.ok { return rr.val }
        csecret = rr.val
    }
    let target = oauth.LoginTarget {
        name: util.str_clone(sp.name),
        url: util.str_clone(sp.url),
        extra_headers: hdrs_sb.finish(),
        client_id: util.str_clone(sp.oauth.client_id),
        client_secret: csecret,
        client_metadata_url: util.str_clone(sp.oauth.client_metadata_url),
        issuer: util.str_clone(sp.oauth.issuer),
        scopes: util.str_clone(sp.oauth.scopes),
        extra_scopes: util.str_clone(extra_scopes),
        redirect_port: sp.oauth.redirect_port,
    }
    let err = oauth.login_mcp(env, target, cancel)
    if str.len(err) > 0 { return err }
    let _ = st.catalog_put(catalog_key(sp), StrVec.new(), StrVec.new(), StrVec.new(), 0, "", "")
    ""
}

pub fn cli_logout(sup: Supervisor, env: Dict, mut st: store.Store, name: str) -> bool with fs.Read + fs.Write {
    let tok = oauth.load_tokens(env, name)
    if !tok.valid { return false }
    let ok = oauth.remove_tokens(env, name)
    if ok {
        let idx = sup.find_server(name)
        if idx >= 0 {
            let _ = st.catalog_put(catalog_key(sup.servers[idx].spec), StrVec.new(), StrVec.new(), StrVec.new(), 0, "", "")
        }
    }
    ok
}

// ---- Tests ---------------------------------------------------------------------

test "mcp plaintext credentials, http/acp config, visibility, envelopes, SEP-2243, meta & MRTR" {
    let env = Dict.new()
    let cfg = config.defaults(env)

    // 1. Plaintext credentials rejected + split_name
    var sup = new_supervisor()
    let bad = json.parse("{\"command\":\"x\",\"env\":{\"API_KEY\":\"abc123secret\"}}")
    assert(str.contains(sup.add_server("s1", bad, 0, cfg), "plaintext credential"))
    let sneaky = json.parse("{\"command\":\"x\",\"env\":{\"CONFIG\":\"ghp_0123456789abcdefghijklmn\"}}")
    assert(str.len(sup.add_server("s2", sneaky, 0, cfg)) > 0)
    let good = json.parse("{\"command\":\"x\",\"env\":{\"API_KEY\":{\"keychain\":\"svc\"},\"TOKEN\":{\"env\":\"MY_TOKEN\"},\"MODE\":\"fast\"}}")
    assert(str.len(sup.add_server("s3", good, 0, cfg)) == 0)
    assert(str.len(sup.add_server("bad_name", good, 0, cfg)) > 0)
    assert(sup.servers.len() == 1 && sup.servers[0].spec.env.len() == 3)

    let sp = split_name("mcp__s3__do_thing")
    assert(sp.ok && str.eq(sp.server, "s3") && str.eq(sp.tool, "do_thing"))
    assert(!split_name("bash").ok && !split_name("mcp____x").ok)

    // 2. HTTP server config & loopback check
    var sup2 = new_supervisor()
    let h1 = json.parse("{\"url\":\"http://127.0.0.1:9/mcp\",\"headers\":{\"X-Api-Key\":{\"env\":\"K\"},\"Authorization\":{\"keychain\":\"gh\",\"prefix\":\"Bearer \"},\"X-Tenant\":\"acme\"}}")
    assert(str.len(sup2.add_server("s1", h1, 0, cfg)) == 0)
    let h2 = json.parse("{\"url\":\"https://x.test/mcp\",\"oauth\":{\"client_id\":\"abc\",\"client_secret\":{\"keychain\":\"x-secret\"},\"scopes\":[\"read\",\"write\"],\"redirect_port\":8976}}")
    assert(str.len(sup2.add_server("s2", h2, 0, cfg)) == 0)
    assert(str.contains(sup2.add_server("b1", json.parse("{\"url\":\"https://x.test/mcp\",\"headers\":{\"Authorization\":\"Bearer abc\"}}"), 0, cfg), "plaintext credential"))
    assert(str.contains(sup2.add_server("b2", json.parse("{\"url\":\"http://mcp.example.com/mcp\"}"), 0, cfg), "must use https"))
    assert(str.contains(sup2.add_server("b3", json.parse("{\"url\":\"https://x.test/sse\",\"transport\":\"sse\"}"), 0, cfg), "legacy HTTP+SSE"))
    assert(str.eq(sup2.servers[1].spec.oauth.scopes, "read write") && sup2.servers[1].spec.oauth.redirect_port == 8976)
    assert(is_loopback_url("http://localhost:3000/mcp"))
    assert(is_loopback_url("http://[::1]:3000/mcp"))
    assert(is_loopback_url("http://127.0.0.1:8080"))
    assert(!is_loopback_url("http://127.example.com/mcp"))
    assert(!is_loopback_url("http://example.com/mcp"))

    // 3. ACP config & CIMD validation
    let acp_ok = parse_acp_server(json.parse("{\"type\":\"stdio\",\"name\":\"workspace tools\",\"command\":\"/usr/bin/mcp\",\"args\":[\"--stdio\"],\"env\":[{\"name\":\"API_KEY\",\"value\":\"sk-abcdefghijklmnop0123\"}]}"), 0, "")
    assert(str.len(acp_ok.err) == 0 && str.eq(acp_ok.spec.name, "workspace-tools") && acp_ok.spec.acp)
    let acp_v1 = parse_acp_server(json.parse("{\"name\":\"untyped\",\"command\":\"/usr/bin/mcp\"}"), 0, "stdio")
    assert(str.len(acp_v1.err) == 0 && str.eq(acp_v1.spec.command, "/usr/bin/mcp"))
    let acp_bad = parse_acp_server(json.parse("{\"type\":\"stdio\",\"name\":\"rel\",\"command\":\"mcp-server\"}"), 0, "")
    assert(str.contains(acp_bad.err, "absolute path"))
    assert(str.len(sup2.add_server("cimd-ok", json.parse("{\"url\":\"https://x.test/mcp\",\"oauth\":{\"client_metadata_url\":\"https://app.example.com/client.json\",\"issuer\":\"https://as.example.com\"}}"), 0, cfg)) == 0)
    assert(str.len(sup2.add_server("cimd-bad", json.parse("{\"url\":\"https://x.test/mcp\",\"oauth\":{\"client_metadata_url\":\"https://app.example.com\"}}"), 0, cfg)) > 0)

    // 4. Content envelopes & file_uri
    let res_doc = json.parse(
        "{\"content\":[" +
        "{\"type\":\"text\",\"text\":\"hello\"}," +
        "{\"type\":\"image\",\"mimeType\":\"image/png\",\"data\":\"iVBORw0KGgo=\"}," +
        "{\"type\":\"image\",\"mimeType\":\"image/svg+xml\",\"data\":\"PHN2Zy8+\"}," +
        "{\"type\":\"audio\",\"mimeType\":\"audio/wav\",\"data\":\"UklGRg==\"}," +
        "{\"type\":\"resource\",\"resource\":{\"uri\":\"file:///a.txt\",\"mimeType\":\"text/plain\",\"text\":\"file body\"}}," +
        "{\"type\":\"resource\",\"resource\":{\"uri\":\"file:///logo.gif\",\"mimeType\":\"image/gif\",\"blob\":\"R0lGODlh\"}}," +
        "{\"type\":\"resource\",\"resource\":{\"uri\":\"file:///x.bin\",\"mimeType\":\"application/zip\",\"blob\":\"AAECAw==\"}}," +
        "{\"type\":\"resource_link\",\"uri\":\"file:///big.log\",\"name\":\"big log\"}" +
        "]}"
    )
    let env_doc = json.parse(render_tool_result(res_doc, 0))
    assert(str.eq(env_doc.obj_get_str(0, "content"), "hello\n[image: image/svg+xml]\n[audio: audio/wav]\nfile body\n[resource file:///x.bin: application/zip, 4 bytes]\nfile:///big.log (big log)"))
    assert(json_util.arr_raw_items(env_doc, env_doc.obj_find(0, "images")).len() == 2)
    assert(str.eq(render_tool_result(json.parse("{\"content\":[],\"structuredContent\":{\"n\":1}}"), 0), "{\"content\":\"{\\\"n\\\":1}\"}"))
    assert(str.eq(file_uri("/home/me/my project"), "file:///home/me/my%20project"))
    assert(str.eq(file_uri("C:\\src\\oi"), "file:///C:/src/oi"))

    // 5. SEP-2243 header encoding & x-mcp-header validation
    assert(str.eq(encode_header_value("us-west1"), "us-west1"))
    assert(str.eq(encode_header_value("Hello, 世界"), "=?base64?SGVsbG8sIOS4lueVjA==?="))
    assert(str.eq(encode_header_value(" padded "), "=?base64?IHBhZGRlZCA=?="))
    assert(str.eq(encode_header_value("line1\nline2"), "=?base64?bGluZTEKbGluZTI=?="))
    assert(str.eq(encode_header_value("=?base64?literal?="), "=?base64?PT9iYXNlNjQ/bGl0ZXJhbD89?="))
    assert(str.eq(encode_header_value("hello world"), "hello world"))
    assert(is_valid_header_token("Region") && is_valid_header_token("Tenant-Id_1"))
    assert(!is_valid_header_token("") && !is_valid_header_token("Bad Name") && !is_valid_header_token("Bad:Name"))

    let good_schema = "{\"type\":\"object\",\"\$defs\":{\"X\":{\"type\":\"string\"}},\"properties\":{\"region\":{\"type\":\"string\",\"x-mcp-header\":\"Region\"},\"opts\":{\"type\":\"object\",\"properties\":{\"limit\":{\"type\":\"integer\",\"x-mcp-header\":\"Limit\"},\"dryRun\":{\"type\":\"boolean\",\"x-mcp-header\":\"Dry-Run\"}}},\"optional\":{\"type\":\"string\",\"x-mcp-header\":\"Optional\"}}}"
    let ex = extract_schema_headers(json.parse(good_schema), 0)
    assert(ex.ok && ex.headers.len() == 4)
    let phs = build_param_headers(good_schema, "{\"region\":\"us-west1\",\"opts\":{\"limit\":42,\"dryRun\":true},\"optional\":null}")
    assert(phs.len() == 3)
    assert(!extract_schema_headers(json.parse("{\"type\":\"object\",\"properties\":{\"x\":{\"type\":\"number\",\"x-mcp-header\":\"X\"}}}"), 0).ok)
    assert(!extract_schema_headers(json.parse("{\"type\":\"object\",\"properties\":{\"a\":{\"type\":\"string\",\"x-mcp-header\":\"Region\"},\"b\":{\"type\":\"string\",\"x-mcp-header\":\"region\"}}}"), 0).ok)
    assert(!extract_schema_headers(json.parse("{\"type\":\"object\",\"oneOf\":[{\"type\":\"object\",\"properties\":{\"a\":{\"type\":\"string\",\"x-mcp-header\":\"A\"}}}]}"), 0).ok)
    assert(!extract_schema_headers(json.parse("{\"type\":\"string\",\"x-mcp-header\":\"Root\"}"), 0).ok)

    // 6. Meta injection & MRTR params
    let m1 = json.parse(inject_modern_meta("{}", "2026-07-28"))
    let mi1 = m1.obj_find(0, "_meta")
    assert(mi1 >= 0 && str.eq(m1.obj_get_str(mi1, "io.modelcontextprotocol/protocolVersion"), "2026-07-28"))
    let mrtr = json.parse(build_mrtr_params("{\"name\":\"t\",\"arguments\":{}}", true, "{\"r1\":{\"roots\":[]}}", true, "opaque-blob"))
    assert(str.eq(mrtr.obj_get_str(0, "name"), "t") && str.eq(mrtr.obj_get_str(0, "requestState"), "opaque-blob"))
}
