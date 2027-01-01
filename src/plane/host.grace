//! Asynchronous host services for plugins: `oi.fetch` (host-allowlisted HTTP with
//! `{{secret:name}}` placeholder substitution & response redaction) and
//! `oi.llm.complete` request validation/formatting.

use std.str
use std.fs
use std.enc
use std.json
use std.collections.{Dict}
use util
use json_util
use config
use catalog
use secrets
use web
use title
use scope
use wire_common
use plane.mcp_http

pub const MAX_FETCH_BODY: i64               = 8 * 1024 * 1024
pub const DEFAULT_FETCH_MS: i64             = 30000
pub const MAX_FETCH_MS: i64                 = 120000
pub const DEFAULT_LLM_TOKENS: i64           = 4096
pub const DEFAULT_REASONING_LLM_TOKENS: i64 = 16384

pub const SECRET_OPEN: str  = "{{secret:"
pub const SECRET_CLOSE: str = "}}"
const MIN_REDACT: i64       = 6

pub const MOCK_AGENT: str = "plugin"

pub struct SecretRef {
    pub name: str,
    pub env: str,
    pub keychain: str,
    pub prefix: str,
}

pub fn find_plugin_idx(cfg: config.Config, plugin: str) -> i64 {
    var i: i64 = 0
    while i < cfg.plugin_names.len() {
        if str.eq(cfg.plugin_names.get(i), plugin) { return i }
        i += 1
    }
    -1
}

/// Parses `cfg.plugin_secrets[idx]` JSON object (`{"name":{"env":...,"keychain":...,"prefix":...}}`)
/// into `Vec[SecretRef]`.
@cold
pub fn plugin_secret_refs(cfg: config.Config, plugin: str) -> Vec[SecretRef] {
    var out: Vec[SecretRef] = Vec.new()
    let pi = find_plugin_idx(cfg, plugin)
    if pi < 0 { return out }
    let raw = cfg.plugin_secrets.get(pi)
    if str.len(raw) == 0 { return out }
    let doc = json.parse(raw)
    if !doc.is_valid() { return out }
    if doc.root_kind() == json_util.J_OBJECT {
        let end = doc.node_end(0)
        var cur: i64 = 1
        while cur < end {
            let sname = doc.node_str(cur)
            let vi = doc.node_next(cur)
            if doc.node_kind(vi) == json_util.J_OBJECT {
                out.push(SecretRef {
                    name: sname,
                    env: doc.obj_get_str(vi, "env"),
                    keychain: doc.obj_get_str(vi, "keychain"),
                    prefix: doc.obj_get_str(vi, "prefix"),
                })
            }
            cur = doc.node_next(vi)
        }
        return out
    }
    if doc.root_kind() == json_util.J_ARRAY {
        let end = doc.node_end(0)
        var cur: i64 = 1
        while cur < end {
            if doc.node_kind(cur) == json_util.J_OBJECT {
                out.push(SecretRef {
                    name: doc.obj_get_str(cur, "name"),
                    env: doc.obj_get_str(cur, "env"),
                    keychain: doc.obj_get_str(cur, "keychain"),
                    prefix: doc.obj_get_str(cur, "prefix"),
                })
            }
            cur = doc.node_next(cur)
        }
    }
    out
}

@cold
pub fn has_plugin_secret(cfg: config.Config, plugin: str, name: str) -> bool {
    let refs = plugin_secret_refs(cfg, plugin)
    var i: i64 = 0
    while i < refs.len() {
        if str.eq(refs[i].name, name) { return true }
        i += 1
    }
    false
}

/// Returns why `plugin` may not fetch `url`, or `""` when allowed.
@cold
pub fn fetch_denied(cfg: config.Config, plugin: str, url: str) -> str {
    if !cfg.network { return "network access is off (config: network)" }
    let host = web.host_of(url)
    if str.len(host) == 0 { return "oi.fetch takes an http(s) URL" }
    let pi = find_plugin_idx(cfg, plugin)
    if pi >= 0 {
        let nets_raw = cfg.plugin_nets.get(pi)
        if str.len(nets_raw) > 0 {
            let nets = str.split(nets_raw, "\n")
            var i: i64 = 0
            while i < nets.len() {
                let pat = util.trim_space(nets.get(i))
                if str.len(pat) > 0 && web.host_matches(pat, host) { return "" }
                i += 1
            }
        }
    }
    "plugin " + plugin + " may not fetch " + host + ": add it to plugins." + plugin + ".net in your config.json"
}

pub struct UsedSecret {
    pub name: str,
    pub value: str,
}

pub struct FetchExecResult {
    pub ok: bool,
    pub text: str,
    pub used: Vec[UsedSecret],
}

fn clone_used(u: Vec[UsedSecret]) -> Vec[UsedSecret] {
    var out: Vec[UsedSecret] = Vec.new()
    var i: i64 = 0
    while i < u.len() {
        out.push(UsedSecret { name: util.str_clone(u[i].name), value: util.str_clone(u[i].value) })
        i += 1
    }
    out
}

fn redact_used(used: Vec[UsedSecret], text: str) -> str {
    var out = util.str_clone(text)
    var i: i64 = 0
    while i < used.len() {
        let v = used[i].value
        if str.len(v) >= MIN_REDACT && str.find(out, v) >= 0 {
            out = util.replace_all(out, v, "[REDACTED:" + used[i].name + "]")
        }
        i += 1
    }
    out
}

struct SecretValResult {
    ok: bool,
    value: str,
    err: str,
}

fn resolve_secret_placeholder(
    env: Dict,
    plugin: str,
    refs: Vec[SecretRef],
    mut used: Vec[UsedSecret],
    name: str,
) -> SecretValResult with fs.Read {
    var found_idx: i64 = -1
    var i: i64 = 0
    while i < refs.len() {
        if str.eq(refs[i].name, name) { found_idx = i; break }
        i += 1
    }
    if found_idx < 0 {
        return SecretValResult {
            ok: false,
            value: "",
            err: "plugin " + plugin + " has no secret \"" + name + "\" (set plugins." + plugin + ".secrets." + name + " in your config.json)",
        }
    }
    let r = refs[found_idx]
    let label = plugin + "." + name
    var val = ""
    var cached = false
    var ui: i64 = 0
    while ui < used.len() {
        if str.eq(used[ui].name, label) {
            val = util.str_clone(used[ui].value)
            cached = true
            break
        }
        ui += 1
    }
    if !cached {
        if str.len(r.env) > 0 {
            val = util.env_get(env, r.env)
            if str.len(val) == 0 {
                return SecretValResult { ok: false, value: "", err: "secret " + name + ": environment variable " + r.env + " is not set" }
            }
        } else {
            val = secrets.keychain_get(env, r.keychain)
            if str.len(val) == 0 {
                return SecretValResult { ok: false, value: "", err: "secret " + name + ": keychain item \"" + r.keychain + "\" not found (oi secret set " + r.keychain + ")" }
            }
        }
        used.push(UsedSecret { name: label, value: util.str_clone(val) })
    }
    SecretValResult { ok: true, value: r.prefix + val, err: "" }
}

fn fill_placeholders(
    env: Dict,
    plugin: str,
    refs: Vec[SecretRef],
    mut used: Vec[UsedSecret],
    s: str,
) -> SecretValResult with fs.Read {
    if str.find(s, SECRET_OPEN) < 0 {
        return SecretValResult { ok: true, value: util.str_clone(s), err: "" }
    }
    var sb = StringBuilder.with_capacity(str.len(s) + 32)
    var rest = util.str_clone(s)
    while true {
        let i = str.find(rest, SECRET_OPEN)
        if i < 0 { break }
        sb.push_str(str.slice(rest, 0, i))
        let after = str.slice(rest, i + str.len(SECRET_OPEN), str.len(rest))
        let end = str.find(after, SECRET_CLOSE)
        if end < 0 {
            return SecretValResult { ok: false, value: "", err: "unterminated {{secret:...}} placeholder" }
        }
        let sname = str.slice(after, 0, end)
        let rv = resolve_secret_placeholder(env, plugin, refs, mut used, sname)
        if !rv.ok { return rv }
        sb.push_str(rv.value)
        rest = str.slice(after, end + str.len(SECRET_CLOSE), str.len(after))
    }
    sb.push_str(rest)
    SecretValResult { ok: true, value: sb.finish(), err: "" }
}

fn method_allowed(m: str) -> bool {
    str.eq(m, "GET") || str.eq(m, "HEAD") || str.eq(m, "POST") || str.eq(m, "PUT") || str.eq(m, "DELETE") || str.eq(m, "PATCH") || str.eq(m, "OPTIONS")
}

fn method_has_body(m: str) -> bool {
    str.eq(m, "POST") || str.eq(m, "PUT") || str.eq(m, "PATCH") || str.eq(m, "DELETE")
}

pub struct ParsedFetch {
    pub err: str,
    pub req: mcp_http.Request,
}

@cold
pub fn parse_fetch_request(payload_json: str) -> ParsedFetch {
    let doc = json.parse(payload_json)
    if !doc.is_valid() || doc.root_kind() != json_util.J_OBJECT {
        return ParsedFetch { err: "host call: payload must be JSON", req: mcp_http.default_request("") }
    }
    let url = doc.obj_get_str(0, "url")
    let method = json_util.obj_str_or(doc, 0, "method", "GET")
    if !method_allowed(method) {
        return ParsedFetch { err: "unsupported method \"" + method + "\"", req: mcp_http.default_request("") }
    }
    let bi = doc.obj_find(0, "body")
    let has_body = bi >= 0 && doc.node_kind(bi) == json_util.J_STRING
    let body = if has_body { doc.node_str(bi) } else { "" }
    if has_body && !method_has_body(method) {
        return ParsedFetch { err: "a " + method + " request cannot have a body", req: mcp_http.default_request("") }
    }
    var req = mcp_http.default_request(url)
    req.method = method
    req.has_body = has_body
    req.body = body
    req.content_type = "text/plain; charset=utf-8"
    req.accept = "*/*"
    var tms = json_util.obj_i64_or(doc, 0, "timeout_ms", DEFAULT_FETCH_MS)
    if tms <= 0 { tms = DEFAULT_FETCH_MS }
    if tms < 1000 { tms = 1000 }
    if tms > MAX_FETCH_MS { tms = MAX_FETCH_MS }
    req.timeout_ms = tms
    req.max_body = MAX_FETCH_BODY
    req.keep_headers = true

    let hi = doc.obj_find(0, "headers")
    if hi >= 0 && doc.node_kind(hi) == json_util.J_OBJECT {
        let hend = doc.node_end(hi)
        var cur = hi + 1
        while cur < hend {
            let hname = doc.node_str(cur)
            let vi = doc.node_next(cur)
            if doc.node_kind(vi) == json_util.J_STRING {
                let hval = doc.node_str(vi)
                if str.find(hname, "\r") >= 0 || str.find(hname, "\n") >= 0 || str.find(hname, ":") >= 0 ||
                   str.find(hval, "\r") >= 0 || str.find(hval, "\n") >= 0 {
                    return ParsedFetch { err: "header names and values cannot contain line breaks", req: mcp_http.default_request("") }
                }
                if util.eq_ignore_ascii_case(hname, "content-type") {
                    req.content_type = hval
                } else if util.eq_ignore_ascii_case(hname, "accept") {
                    req.accept = hval
                } else if util.eq_ignore_ascii_case(hname, "host") ||
                          util.eq_ignore_ascii_case(hname, "content-length") ||
                          util.eq_ignore_ascii_case(hname, "transfer-encoding") ||
                          util.eq_ignore_ascii_case(hname, "connection") {
                    // skip hop-by-hop headers
                } else {
                    req.headers.push(mcp_http.Header { name: hname, value: hval })
                }
            }
            cur = doc.node_next(vi)
        }
    }
    ParsedFetch { err: "", req: req }
}

@cold
pub fn format_fetch_response(orig_url: str, used: Vec[UsedSecret], r: mcp_http.Reply) -> FetchExecResult {
    if str.len(r.net_err) > 0 {
        return FetchExecResult { ok: false, text: redact_used(used, r.net_err), used: clone_used(used) }
    }
    var sb = StringBuilder.with_capacity(str.len(r.body) + 256)
    let is_ok = r.status >= 200 && r.status < 300
    sb.push_str("{\"url\":")
    json_util.push_quoted(mut sb, orig_url)
    sb.push_str(",\"status\":" + str.from_i64(r.status) + ",\"ok\":" + (if is_ok { "true" } else { "false" }) + ",\"headers\":{")
    var seen = Dict.new()
    var first = true
    var i: i64 = 0
    while i < r.headers.len() {
        let lower = str.to_lower(r.headers[i].name)
        if !seen.contains(lower) {
            seen.set(lower, "1")
            if !first { sb.push_byte(44) }
            first = false
            json_util.push_quoted(mut sb, lower)
            sb.push_byte(58)
            json_util.push_quoted(mut sb, redact_used(used, r.headers[i].value))
        }
        i += 1
    }
    sb.push_byte(125)
    let body = redact_used(used, r.body)
    if str.is_valid_utf8(body) {
        sb.push_str(",\"body\":")
        json_util.push_quoted(mut sb, body)
        sb.push_byte(125)
    } else {
        sb.push_str(",\"body\":")
        json_util.push_quoted(mut sb, enc.base64_encode_bytes(r.body_bytes))
        sb.push_str(",\"encoding\":\"base64\"}")
    }
    FetchExecResult { ok: true, text: sb.finish(), used: clone_used(used) }
}

@cold
pub fn run_fetch(env: Dict, plugin: str, refs: Vec[SecretRef], req_in: mcp_http.Request) -> FetchExecResult with fs.Read {
    var used: Vec[UsedSecret] = Vec.new()
    let orig_url = util.str_clone(req_in.url)
    let before_host = web.host_of(orig_url)

    let fu = fill_placeholders(env, plugin, refs, mut used, orig_url)
    if !fu.ok { return FetchExecResult { ok: false, text: fu.err, used: used } }
    if !str.eq(before_host, web.host_of(fu.value)) {
        return FetchExecResult { ok: false, text: "a secret cannot change the URL's host", used: used }
    }
    var req = mcp_http.default_request(fu.value)
    req.method = util.str_clone(req_in.method)
    req.has_body = req_in.has_body
    req.content_type = util.str_clone(req_in.content_type)
    req.accept = util.str_clone(req_in.accept)
    req.timeout_ms = req_in.timeout_ms
    req.max_body = req_in.max_body
    req.keep_headers = req_in.keep_headers
    if req_in.has_body {
        let fb = fill_placeholders(env, plugin, refs, mut used, req_in.body)
        if !fb.ok { return FetchExecResult { ok: false, text: fb.err, used: used } }
        req.body = fb.value
    }
    var i: i64 = 0
    while i < req_in.headers.len() {
        let fh = fill_placeholders(env, plugin, refs, mut used, req_in.headers[i].value)
        if !fh.ok { return FetchExecResult { ok: false, text: fh.err, used: used } }
        if str.find(fh.value, "\r") >= 0 || str.find(fh.value, "\n") >= 0 {
            return FetchExecResult { ok: false, text: "a secret value contains a line break", used: used }
        }
        req.headers.push(mcp_http.Header { name: util.str_clone(req_in.headers[i].name), value: fh.value })
        i += 1
    }
    let reply = mcp_http.fetch(env, req)
    format_fetch_response(orig_url, used, reply)
}

// ---- oi.llm.complete request builder -------------------------------------------

pub struct ParsedLlm {
    pub err: str,
    pub sid: str,
    pub req: wire_common.LlmRequest,
}

@cold
pub fn parse_llm_request(
    cat: catalog.Catalog,
    base_model: catalog.Model,
    payload_json: str,
    cancel: scope.CancelToken,
) -> ParsedLlm {
    let empty_req = wire_common.LlmRequest {
        purpose: wire_common.PURPOSE_PLUGIN, system: "", messages_json: "[]", tools_json: "[]",
        max_tokens: DEFAULT_LLM_TOKENS, model: catalog.empty_model(), effort: "", has_fast: false,
        fast: false, cache_key: "", agent: MOCK_AGENT, session_id: "", cancel: cancel.clone_token(), input_estimate: 0,
    }
    let doc = json.parse(payload_json)
    if !doc.is_valid() || doc.root_kind() != json_util.J_OBJECT {
        return ParsedLlm { err: "host call: payload must be JSON", sid: "", req: empty_req }
    }
    let sid = doc.obj_get_str(0, "session_id")
    let ref_s = doc.obj_get_str(0, "model")
    var model = catalog.clone_model(base_model)
    if str.len(ref_s) > 0 {
        if str.eq(ref_s, "small") {
            model = title.default_model(cat, base_model)
        } else {
            model = cat.resolve(ref_s)
            if !model.found {
                return ParsedLlm { err: "unknown model \"" + ref_s + "\"", sid: sid, req: empty_req }
            }
        }
    }
    var msgs_sb = StringBuilder.new()
    msgs_sb.push_byte(91)
    var msg_count: i64 = 0
    let prompt = doc.obj_get_str(0, "prompt")
    if str.len(prompt) > 0 {
        msgs_sb.push_str("{\"role\":\"user\",\"content\":[{\"type\":\"text\",\"text\":")
        json_util.push_quoted(mut msgs_sb, prompt)
        msgs_sb.push_str("}]}")
        msg_count = 1
    } else {
        let mi = doc.obj_find(0, "messages")
        if mi >= 0 && doc.node_kind(mi) == json_util.J_ARRAY {
            let mend = doc.node_end(mi)
            var cur = mi + 1
            while cur < mend {
                if doc.node_kind(cur) != json_util.J_OBJECT {
                    return ParsedLlm { err: "each message needs role \"user\" or \"assistant\"", sid: sid, req: empty_req }
                }
                let role = doc.obj_get_str(cur, "role")
                if !str.eq(role, "user") && !str.eq(role, "assistant") {
                    return ParsedLlm { err: "each message needs role \"user\" or \"assistant\"", sid: sid, req: empty_req }
                }
                let ci = doc.obj_find(cur, "content")
                if ci < 0 { return ParsedLlm { err: "each message needs content", sid: sid, req: empty_req } }
                let ck = doc.node_kind(ci)
                var content_raw = ""
                if ck == json_util.J_STRING {
                    content_raw = "[{\"type\":\"text\",\"text\":" + json_util.quote(doc.node_str(ci)) + "}]"
                } else if ck == json_util.J_ARRAY {
                    content_raw = json_util.node_raw(doc, ci)
                } else {
                    return ParsedLlm { err: "message content must be a string or a list of content blocks", sid: sid, req: empty_req }
                }
                if msg_count > 0 { msgs_sb.push_byte(44) }
                msgs_sb.push_str("{\"role\":")
                json_util.push_quoted(mut msgs_sb, role)
                msgs_sb.push_str(",\"content\":" + content_raw + "}")
                msg_count += 1
                cur = doc.node_next(cur)
            }
        }
    }
    msgs_sb.push_byte(93)
    if msg_count == 0 {
        return ParsedLlm { err: "prompt or messages is required", sid: sid, req: empty_req }
    }
    let def_max = if model.reasoning { DEFAULT_REASONING_LLM_TOKENS } else { DEFAULT_LLM_TOKENS }
    var max_t = json_util.obj_i64_or(doc, 0, "max_tokens", def_max)
    if max_t < 1 { max_t = 1 }
    if max_t > (1 << 20) { max_t = (1 << 20) }
    let exp_eff = doc.obj_get_str(0, "effort")
    let eff = if str.len(exp_eff) > 0 { exp_eff }
              else if model.reasoning { if max_t <= DEFAULT_LLM_TOKENS { "low" } else { "medium" } }
              else { "" }
    let req = wire_common.LlmRequest {
        purpose: wire_common.PURPOSE_PLUGIN,
        system: doc.obj_get_str(0, "system"),
        messages_json: msgs_sb.finish(),
        tools_json: "[]",
        max_tokens: max_t,
        model: model,
        effort: eff,
        has_fast: false,
        fast: false,
        cache_key: "",
        agent: MOCK_AGENT,
        session_id: util.str_clone(sid),
        cancel: cancel.clone_token(),
        input_estimate: 0,
    }
    ParsedLlm { err: "", sid: sid, req: req }
}

@cold
pub fn format_llm_reply(res: wire_common.LlmResult) -> str {
    let text = title.extract_text(res.content_json)
    var sb = StringBuilder.with_capacity(str.len(text) + 128)
    sb.push_str("{\"text\":")
    json_util.push_quoted(mut sb, text)
    sb.push_str(",\"stop_reason\":")
    json_util.push_quoted(mut sb, res.stop_reason)
    sb.push_str(",\"model\":")
    json_util.push_quoted(mut sb, res.model)
    sb.push_str(",\"usage\":{\"tokens_in\":" + str.from_i64(res.tokens_in) +
                ",\"tokens_out\":" + str.from_i64(res.tokens_out) +
                ",\"cache_read\":" + str.from_i64(res.cache_read) +
                ",\"cost_usd\":" + str.from_f64(res.cost_usd, 6) + "}}")
    sb.finish()
}

test "plane host secret placeholder fill, redaction, and fetch_denied" {
    var env = Dict.new()
    env.set("GH_TOKEN", "ghp_value_1234567")
    var refs: Vec[SecretRef] = Vec.new()
    refs.push(SecretRef { name: "token", env: "GH_TOKEN", keychain: "", prefix: "Bearer " })
    var used: Vec[UsedSecret] = Vec.new()
    let f1 = fill_placeholders(env, "gh", refs, mut used, "https://api.github.com/x?key={{secret:token}}")
    assert(f1.ok && str.eq(f1.value, "https://api.github.com/x?key=Bearer ghp_value_1234567"))
    assert(used.len() == 1)

    var rep = mcp_http.empty_reply()
    rep.status = 200
    rep.headers.push(mcp_http.Header { name: "X-Echo", value: "ghp_value_1234567" })
    rep.body = "you sent ghp_value_1234567"
    let fr = format_fetch_response("https://api.github.com/x?key={{secret:token}}", used, rep)
    assert(fr.ok)
    assert(str.find(fr.text, "ghp_value") < 0)
    assert(str.find(fr.text, "you sent [REDACTED:gh.token]") >= 0)
    assert(str.find(fr.text, "key={{secret:token}}") >= 0)

    var cfg = config.defaults(env)
    let _ = cfg.apply_json_str("{\"plugins\":{\"gh\":{\"net\":[\"github.com\"]}}}", true, "")
    assert(str.len(fetch_denied(cfg, "gh", "https://github.com/a")) == 0)
    assert(str.len(fetch_denied(cfg, "gh", "https://evil.example/")) > 0)
}
