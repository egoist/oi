//! `oi rpc`: an Agent Client Protocol (ACP) agent over stdio, JSON-RPC 2.0 with
//! newline-delimited messages. `initialize` picks the dialect for the connection:
//! ACP v2 (Preview, schema v2.0.0-beta.4) or ACP v1 (stable, schema v1.22).

use std.str
use std.fs
use std.sys
use std.enc
use std.crypto
use std.time
use std.thread
use std.json
use std.json.{JsonDoc, JsonBuilder}
use std.sync.{Mutex, Shared}
use std.collections.{Dict, StrMap}
use util
use json_util
use version
use config
use catalog
use store
use media
use commands
use skills
use checkpoint
use rewind
use expand
use engine_types
use plane.plane
use kernel

pub const PROTOCOL_VERSION: i64 = 2

const CODE_PARSE_ERROR: i64         = -32700
const CODE_INVALID_REQUEST: i64     = -32600
const CODE_METHOD_NOT_FOUND: i64    = -32601
const CODE_INVALID_PARAMS: i64      = -32602
const CODE_INTERNAL: i64            = -32603
const CODE_REQUEST_CANCELLED: i64   = -32800
const CODE_RESOURCE_NOT_FOUND: i64  = -32002
const CODE_UNSUPPORTED_VERSION: i64 = -32022

const AUTH_METHOD_CREDENTIALS: str = "oi"

// ---- Stdin Reader Inbox --------------------------------------------------------

struct StdinInbox {
    lines: StrVec,
    eof: bool,
}

fn spawn_stdin_reader(take inbox: Shared[Mutex[StdinInbox]], take q: engine_types.CompletionQueue) {
    thread.spawn(move || {
        while true {
            let raw = sys.read_stdin_line()
            let at_eof = sys.stdin_eof()
            let trimmed = util.trim_space(raw)
            if str.len(trimmed) > 0 {
                var guard = inbox.get().lock()
                guard.get_mut().lines.push(trimmed)
                guard.unlock()
                q.wake()
            }
            if at_eof { break }
        }
        var guard = inbox.get().lock()
        guard.get_mut().eof = true
        guard.unlock()
        q.wake()
        0
    }).detach()
}

// ---- Session & RPC State -------------------------------------------------------

struct HeldPrompt {
    id_json: str,
    text: str,
    blocks_json: str,
    key: str,
}

struct RpcSess {
    active: bool,
    id: str,
    cwd: str,
    model: catalog.Model,
    effort: str,
    fast: bool,
    turn_id: i64,
    v1_req_id: str,
    held: Vec[HeldPrompt],
}

struct AskRecord {
    active: bool,
    ask_id: i64,
    req_num: i64,
    sid: str,
    finish_call_id: str,
}

struct RpcState {
    initialized: bool,
    version: i64,
    notices: bool,
    subagents: bool,
    started: bool,
    next_id: i64,
    sessions: Vec[RpcSess],
    asks: Vec[AskRecord],
    agent_calls: Dict,
    pending_calls: StrMap,
    pending_cmd_sids: StrVec,
}

fn new_rpc_state() -> RpcState {
    RpcState {
        initialized: false,
        version: PROTOCOL_VERSION,
        notices: true,
        subagents: true,
        started: false,
        next_id: 0,
        sessions: Vec.new(),
        asks: Vec.new(),
        agent_calls: Dict.new(),
        pending_calls: StrMap.new(),
        pending_cmd_sids: StrVec.new(),
    }
}

fn is_v1(r: RpcState) -> bool { r.version == 1 }

fn find_sess(r: RpcState, sid: str) -> i64 {
    var i: i64 = 0
    while i < r.sessions.len() {
        if r.sessions[i].active && str.eq(r.sessions[i].id, sid) { return i }
        i += 1
    }
    -1
}

fn has_sess(r: RpcState, sid: str) -> bool {
    find_sess(r, sid) >= 0
}

// ---- Output Helpers ------------------------------------------------------------

fn write_line(msg: str) {
    println(msg)
}

fn send_reply(id_json: str, result_json: str) {
    if str.len(id_json) == 0 { return }
    write_line("{\"jsonrpc\":\"2.0\",\"id\":" + id_json + ",\"result\":" + result_json + "}")
}

fn send_fail(id_json: str, code: i64, msg: str) {
    if str.len(id_json) == 0 { return }
    write_line("{\"jsonrpc\":\"2.0\",\"id\":" + id_json + ",\"error\":{\"code\":" + str.from_i64(code) + ",\"message\":" + json_util.quote(msg) + "}}")
}

fn send_fail_data(id_json: str, code: i64, msg: str, data_json: str) {
    if str.len(id_json) == 0 { return }
    write_line("{\"jsonrpc\":\"2.0\",\"id\":" + id_json + ",\"error\":{\"code\":" + str.from_i64(code) + ",\"message\":" + json_util.quote(msg) + ",\"data\":" + data_json + "}}")
}

fn send_update(sid: str, upd_json: str) {
    write_line("{\"jsonrpc\":\"2.0\",\"method\":\"session/update\",\"params\":{\"sessionId\":" + json_util.quote(sid) + ",\"update\":" + upd_json + "}}")
}

fn send_not_found(id_json: str, sid: str) {
    send_fail_data(id_json, CODE_RESOURCE_NOT_FOUND, "unknown or inactive session", "{\"sessionId\":" + json_util.quote(sid) + "}")
}

// ---- Public Helpers & Formatting -----------------------------------------------

pub fn stop_reason(s: str) -> str {
    if str.eq(s, "end_turn") || str.eq(s, "max_tokens") || str.eq(s, "refusal") || str.eq(s, "cancelled") || str.eq(s, "error") {
        return util.str_clone(s)
    }
    if str.eq(s, "max_steps") { return "max_turn_requests" }
    if str.eq(s, "budget") { return "_budget" }
    if str.eq(s, "stuck") { return "_stuck" }
    if str.eq(s, "blocked") { return "_blocked" }
    "end_turn"
}

fn stop_reason_v1(s: str) -> str {
    let v = stop_reason(s)
    if str.eq(v, "_blocked") { return "refusal" }
    if str.starts_with(v, "_") || str.eq(v, "error") { return "end_turn" }
    v
}

pub fn tool_kind(name: str) -> str {
    if str.eq(name, "read") { return "read" }
    if str.eq(name, "write") || str.eq(name, "edit") { return "edit" }
    if str.eq(name, "bash") || str.eq(name, "codemode") { return "execute" }
    if str.eq(name, "tool_search") { return "search" }
    if str.eq(name, "agent") { return "think" }
    "other"
}

fn pad2(n: i64) -> str {
    if n < 10 { "0" + str.from_i64(n) } else { str.from_i64(n) }
}

fn pad4(n: i64) -> str {
    let s = str.from_i64(n)
    if str.len(s) == 1 { return "000" + s }
    if str.len(s) == 2 { return "00" + s }
    if str.len(s) == 3 { return "0" + s }
    s
}

/// Converts Unix epoch nanoseconds to RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn rfc3339(ns: i64) -> str {
    var secs = ns / 1_000_000_000
    if secs < 0 { secs = 0 }
    let days = secs / 86400
    let rem = secs % 86400
    let hour = rem / 3600
    let minute = (rem % 3600) / 60
    let second = rem % 60
    // Howard Hinnant's civil_from_days algorithm (exact UTC Gregorian calendar)
    let z = days + 719468
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097
    let doe = z - era * 146097
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365
    let y = yoe + era * 400
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100)
    let mp = (5 * doy + 2) / 153
    let d = doy - (153 * mp + 2) / 5 + 1
    let m = mp + (if mp < 10 { 3 } else { -9 })
    let year = y + (if m <= 2 { 1 } else { 0 })
    pad4(year) + "-" + pad2(m) + "-" + pad2(d) + "T" + pad2(hour) + ":" + pad2(minute) + ":" + pad2(second) + "Z"
}

pub struct TerminalAuthCaps {
    pub standard: bool,
    pub meta: bool,
}

pub fn terminal_auth_caps_from_doc(doc: JsonDoc, caps_idx: i64) -> TerminalAuthCaps {
    if caps_idx < 0 || doc.node_kind(caps_idx) != json_util.J_OBJECT {
        return TerminalAuthCaps { standard: false, meta: false }
    }
    let auth_idx = doc.obj_find(caps_idx, "auth")
    let std_on = auth_idx >= 0 && doc.node_kind(auth_idx) == json_util.J_OBJECT && json_util.obj_bool_or(doc, auth_idx, "terminal", false)
    let meta_idx = doc.obj_find(caps_idx, "_meta")
    let meta_on = meta_idx >= 0 && doc.node_kind(meta_idx) == json_util.J_OBJECT && json_util.obj_bool_or(doc, meta_idx, "terminal-auth", false)
    TerminalAuthCaps { standard: std_on, meta: meta_on }
}

pub fn auth_methods_v1(caps: TerminalAuthCaps, self_exe: str) -> str {
    var sb = StringBuilder.new()
    sb.push_str("[{\"id\":\"" + AUTH_METHOD_CREDENTIALS + "\",\"name\":\"Configured credentials\",\"description\":\"Use API keys from environment variables, config, or OS keychain (`oi secret set`), or an existing `oi login` subscription\"}")
    if caps.standard || caps.meta {
        let cmd = if str.len(self_exe) > 0 { self_exe } else { "oi" }
        var ids = StrVec.new()
        ids.push("login-codex"); ids.push("login-grok")
        var names = StrVec.new()
        names.push("ChatGPT subscription"); names.push("Grok subscription")
        var descs = StrVec.new()
        descs.push("Sign in with a ChatGPT Plus, Pro, Business, Enterprise or Edu plan (`oi login codex`)")
        descs.push("Sign in with a SuperGrok or X Premium plan (`oi login grok`)")
        var subs = StrVec.new()
        subs.push("codex"); subs.push("grok")
        var i: i64 = 0
        while i < 2 {
            sb.push_str(",{\"id\":")
            json_util.push_quoted(mut sb, ids.get(i))
            sb.push_str(",\"name\":")
            json_util.push_quoted(mut sb, names.get(i))
            sb.push_str(",\"description\":")
            json_util.push_quoted(mut sb, descs.get(i))
            sb.push_str(",\"type\":\"terminal\",\"args\":[\"login\",")
            json_util.push_quoted(mut sb, subs.get(i))
            sb.push_byte(93)
            if caps.meta {
                sb.push_str(",\"_meta\":{\"terminal-auth\":{\"command\":")
                json_util.push_quoted(mut sb, cmd)
                sb.push_str(",\"args\":[\"login\",")
                json_util.push_quoted(mut sb, subs.get(i))
                sb.push_str("],\"label\":")
                json_util.push_quoted(mut sb, names.get(i))
                sb.push_str("}}")
            }
            sb.push_byte(125)
            i += 1
        }
    }
    sb.push_byte(93)
    sb.finish()
}

pub fn validate_authenticate(doc: JsonDoc, params_idx: i64) -> str {
    if params_idx < 0 || doc.node_kind(params_idx) != json_util.J_OBJECT {
        return "methodId is required"
    }
    let mid = doc.obj_find(params_idx, "methodId")
    if mid < 0 { return "methodId is required" }
    if doc.node_kind(mid) != json_util.J_STRING { return "methodId must be a string" }
    let id = doc.node_str(mid)
    if str.len(id) == 0 { return "methodId is required" }
    if str.eq(id, AUTH_METHOD_CREDENTIALS) { return "" }
    if str.eq(id, "login-codex") || str.eq(id, "login-grok") {
        return "terminal auth methods must be run in a terminal, not via authenticate"
    }
    "unknown auth methodId"
}

fn key_digest(sid: str, key: str) -> str {
    var b = Bytes.from_str(sid)
    b.push(0)
    b.push_str(key)
    let h = crypto.sha256_bytes(b)
    // First 16 bytes -> 32 lowercase hex chars
    if str.len(h) >= 32 { str.slice(h, 0, 32) } else { h }
}

fn find_key(mut k: kernel.Kernel, sid: str, key: str) -> str {
    let evs = k.store.all_events(sid)
    var i: i64 = 0
    while i < evs.len() {
        if str.eq(evs.kinds.get(i), "user") {
            let pay_text = evs.payloads.get(i) // named, so that Grace frees it
            let doc = json.parse(pay_text)
            if doc.is_valid() && doc.root_kind() == json_util.J_OBJECT {
                if str.eq(json_util.obj_str_or(doc, 0, "key", ""), key) {
                    return evs.ids.get(i)
                }
            }
        }
        i += 1
    }
    ""
}

fn is_child_session(mut k: kernel.Kernel, sid: str) -> bool {
    let info = k.store.get_session(sid)
    info.found && str.len(info.parent_session) > 0 && str.eq(info.id, sid)
}

fn root_of(mut k: kernel.Kernel, r: RpcState, sid: str) -> str {
    var cur = util.str_clone(sid)
    var hop: i64 = 0
    while hop < 32 {
        if has_sess(r, cur) { return cur }
        let info = k.store.get_session(cur)
        if !info.found || str.len(info.parent_session) == 0 { return cur }
        cur = info.parent_session
        hop += 1
    }
    cur
}

// ---- Modes, Config Options, Commands -------------------------------------------

fn modes_json(k: kernel.Kernel) -> str {
    "{\"currentModeId\":" + json_util.quote(config.mode_name(k.cfg.mode)) +
    ",\"availableModes\":[" +
    "{\"id\":\"ask\",\"name\":\"Ask\",\"description\":\"Reads run; writes, shell and MCP ask\"}," +
    "{\"id\":\"auto\",\"name\":\"Auto\",\"description\":\"A reviewer model checks shell, MCP and web calls first\"}," +
    "{\"id\":\"yolo\",\"name\":\"Yolo\",\"description\":\"Every call runs, unreviewed\"}," +
    "{\"id\":\"read-only\",\"name\":\"Read-only\",\"description\":\"Writes, shell and MCP are denied\"}]}"
}

fn config_options_json(r: RpcState, k: kernel.Kernel, si: i64) -> str {
    let s = r.sessions[si]
    let id_key = if is_v1(r) { "id" } else { "configId" }
    let current = s.model.ref_str()
    let cur_name = if str.len(s.model.name) > 0 { s.model.name } else { current }
    var sb = StringBuilder.new()
    sb.push_str("[{\"" + id_key + "\":\"model\",\"name\":\"Model\",\"category\":\"model\",\"type\":\"select\",\"currentValue\":")
    json_util.push_quoted(mut sb, current)
    sb.push_str(",\"options\":[{\"value\":")
    json_util.push_quoted(mut sb, current)
    sb.push_str(",\"name\":")
    json_util.push_quoted(mut sb, cur_name)
    sb.push_byte(125)
    var n: i64 = 0
    var mi: i64 = 0
    while mi < k.catalog.m_id.len() {
        if str.eq(k.catalog.m_provider.get(mi), s.model.provider) {
            let m = k.catalog.get_model_at(mi)
            if m.api != catalog.API_UNSUPPORTED && !str.eq(m.id, s.model.id) {
                if n >= 40 { break }
                let mref = m.ref_str()
                let mname = if str.len(m.name) > 0 { m.name } else { m.id }
                sb.push_str(",{\"value\":")
                json_util.push_quoted(mut sb, mref)
                sb.push_str(",\"name\":")
                json_util.push_quoted(mut sb, mname)
                sb.push_byte(125)
                n += 1
            }
        }
        mi += 1
    }
    sb.push_str("]},{\"" + id_key + "\":\"mode\",\"name\":\"Permissions\",\"category\":\"mode\",\"type\":\"select\",\"currentValue\":")
    json_util.push_quoted(mut sb, config.mode_name(k.cfg.mode))
    sb.push_str(",\"options\":[" +
        "{\"value\":\"ask\",\"name\":\"Ask\",\"description\":\"Reads run; writes, shell and MCP ask\"}," +
        "{\"value\":\"auto\",\"name\":\"Auto\",\"description\":\"A reviewer model checks shell, MCP and web calls first\"}," +
        "{\"value\":\"yolo\",\"name\":\"Yolo\",\"description\":\"Every call runs, unreviewed\"}," +
        "{\"value\":\"read-only\",\"name\":\"Read-only\",\"description\":\"Writes, shell and MCP are denied\"}]}")
    sb.push_str(",{\"" + id_key + "\":\"effort\",\"name\":\"Effort\",\"category\":\"thought_level\",\"type\":\"select\",\"currentValue\":")
    json_util.push_quoted(mut sb, s.effort)
    sb.push_str(",\"options\":[")
    let levels = config.effort_levels()
    var li: i64 = 0
    while li < levels.len() {
        if li > 0 { sb.push_byte(44) }
        let lv = levels.get(li)
        sb.push_str("{\"value\":")
        json_util.push_quoted(mut sb, lv)
        sb.push_str(",\"name\":")
        json_util.push_quoted(mut sb, lv)
        sb.push_byte(125)
        li += 1
    }
    sb.push_str("]}")
    if s.model.fast_mode() != catalog.FAST_NONE {
        let fv = if s.fast { "on" } else { "off" }
        sb.push_str(",{\"" + id_key + "\":\"fast\",\"name\":\"Fast mode\",\"description\":\"Faster output at premium pricing\",\"type\":\"select\",\"currentValue\":\"" + fv + "\",\"options\":[{\"value\":\"off\",\"name\":\"Off\"},{\"value\":\"on\",\"name\":\"On\"}]}")
    }
    sb.push_byte(93)
    sb.finish()
}

fn available_commands_json(k: kernel.Kernel, extra_json_items: str) -> str {
    var sb = StringBuilder.new()
    sb.push_byte(91)
    // Built-in kernel commands (/compact)
    sb.push_str("{\"name\":\"compact\",\"description\":\"Summarize earlier messages to free context space\",\"input\":{\"hint\":\"[focus]\"}}")
    var ci: i64 = 0
    while ci < k.commands.list.len() {
        let c = k.commands.list[ci]
        sb.push_str(",{\"name\":")
        json_util.push_quoted(mut sb, c.name)
        sb.push_str(",\"description\":")
        json_util.push_quoted(mut sb, c.description)
        sb.push_str(",\"input\":{\"hint\":")
        json_util.push_quoted(mut sb, c.argument_hint)
        sb.push_str("}}")
        ci += 1
    }
    var si: i64 = 0
    while si < k.skills.list.len() {
        let sk = k.skills.list[si]
        if k.commands.find_idx(sk.name) < 0 {
            sb.push_str(",{\"name\":")
            json_util.push_quoted(mut sb, sk.name)
            sb.push_str(",\"description\":")
            json_util.push_quoted(mut sb, util.first_line(sk.description, 200))
            sb.push_str(",\"input\":{\"hint\":\"[task]\"}}")
        }
        si += 1
    }
    if str.len(extra_json_items) > 0 {
        sb.push_byte(44)
        sb.push_str(extra_json_items)
    }
    sb.push_byte(93)
    sb.finish()
}

fn send_commands_v1(mut k: kernel.Kernel, mut r: RpcState, sid: str) with fs.Read + fs.Write {
    let all = available_commands_json(k, "")
    send_update(sid, "{\"sessionUpdate\":\"available_commands_update\",\"availableCommands\":" + all + "}")
    announce_commands(mut k, mut r, sid)
}

fn announce_commands(mut k: kernel.Kernel, mut r: RpcState, sid: str) with fs.Read + fs.Write {
    if !k.plane_started { return }
    let si = find_sess(r, sid)
    let cwd = if si >= 0 { util.str_clone(r.sessions[si].cwd) } else { util.str_clone(k.cfg.cwd) }
    r.pending_cmd_sids.push(sid)
    k.start_mcp_commands_async(engine_types.SessionRef { sid: util.str_clone(sid), cwd: cwd })
}

fn poll_pending_commands(mut k: kernel.Kernel, mut r: RpcState) {
    if r.pending_cmd_sids.len() == 0 || !k.mcp_commands_ready() { return }
    let raw = k.take_mcp_commands()
    let sids = util.clone_strvec(r.pending_cmd_sids)
    r.pending_cmd_sids.clear()
    let doc = json.parse(raw)
    if !doc.is_valid() || doc.root_kind() != json_util.J_OBJECT { return }
    let ci = doc.obj_find(0, "commands")
    if ci < 0 || doc.node_kind(ci) != json_util.J_ARRAY || doc.node_len(ci) == 0 { return }
    var extra = StringBuilder.new()
    let end = doc.node_end(ci)
    var cur = ci + 1
    var n: i64 = 0
    while cur < end {
        if n > 0 { extra.push_byte(44) }
        extra.push_str("{\"name\":")
        json_util.push_quoted(mut extra, json_util.obj_str_or(doc, cur, "name", ""))
        extra.push_str(",\"description\":")
        json_util.push_quoted(mut extra, json_util.obj_str_or(doc, cur, "description", ""))
        extra.push_str(",\"input\":{\"hint\":")
        json_util.push_quoted(mut extra, json_util.obj_str_or(doc, cur, "argument_hint", ""))
        extra.push_str("}}")
        n += 1
        cur = doc.node_next(cur)
    }
    let all = available_commands_json(k, extra.finish())
    var i: i64 = 0
    while i < sids.len() {
        let sid = sids.get(i)
        if has_sess(r, sid) {
            send_update(sid, "{\"sessionUpdate\":\"available_commands_update\",\"availableCommands\":" + all + "}")
        }
        i += 1
    }
}

// ---- State, Usage, Children, History Replay ------------------------------------

fn send_state(k: kernel.Kernel, r: RpcState, sid: str, state: str, stop: str, err: str) {
    if is_v1(r) { return }
    var sb = StringBuilder.new()
    sb.push_str("{\"sessionUpdate\":\"state_update\",\"state\":")
    json_util.push_quoted(mut sb, state)
    if str.len(stop) > 0 {
        sb.push_str(",\"stopReason\":")
        json_util.push_quoted(mut sb, stop)
    }
    if str.len(err) > 0 {
        sb.push_str(",\"error\":{\"code\":" + str.from_i64(CODE_INTERNAL) + ",\"message\":")
        json_util.push_quoted(mut sb, err)
        sb.push_byte(125)
    }
    sb.push_str(",\"background\":[")
    let bg = k.background_children_of(sid)
    var i: i64 = 0
    while i < bg.len() {
        if i > 0 { sb.push_byte(44) }
        sb.push_str("{\"type\":\"subagent\",\"sessionId\":")
        json_util.push_quoted(mut sb, bg.get(i))
        sb.push_byte(125)
        i += 1
    }
    sb.push_str("]}")
    send_update(sid, sb.finish())
}

fn send_usage(mut k: kernel.Kernel, sid: str, m: catalog.Model) {
    var used = k.context_used(sid)
    if used < 0 { used = 0 }
    let cost = k.session_cost(sid)
    send_update(sid, "{\"sessionUpdate\":\"usage_update\",\"used\":" + str.from_i64(used) +
        ",\"size\":" + str.from_i64(m.context_window) +
        ",\"cost\":{\"amount\":" + str.from_f64(cost, 8) + ",\"currency\":\"USD\"}}")
}

fn announce_children(mut k: kernel.Kernel, sid: str) {
    let kids = k.store.children(sid)
    var i: i64 = 0
    while i < kids.len() {
        let c = kids.get(i)
        let st = if !str.eq(k.live_child_state(c.id), "done") { "running" } else { "idle" }
        send_update(sid, "{\"sessionUpdate\":\"subagent_update\",\"sessionId\":" + json_util.quote(c.id) +
            ",\"title\":" + json_util.quote(c.title) +
            ",\"description\":" + json_util.quote(c.agent) +
            ",\"capabilities\":{\"cancel\":{}},\"state\":{\"state\":\"" + st + "\"},\"cwd\":" + json_util.quote(c.cwd) + "}")
        i += 1
    }
}

fn replay_history(mut k: kernel.Kernel, r: RpcState, info: store.SessionInfo) {
    let evs = k.store.path(info.head)
    let v1 = is_v1(r)
    let user_kind = if v1 { "user_message_chunk" } else { "user_message" }
    let thought_kind = if v1 { "agent_thought_chunk" } else { "agent_thought" }
    let message_kind = if v1 { "agent_message_chunk" } else { "agent_message" }
    let call_kind = if v1 { "tool_call" } else { "tool_call_update" }
    let open_c = if v1 { "" } else { "[" }
    let close_c = if v1 { "" } else { "]" }

    var i: i64 = 0
    while i < evs.len() {
        let ev = evs.get(i)
        i += 1
        let doc = json.parse(ev.payload)
        if !doc.is_valid() || doc.root_kind() != json_util.J_OBJECT { continue }
        if str.eq(ev.kind, "user") {
            let txt = json_util.obj_str_or(doc, 0, "text", "")
            send_update(info.id, "{\"sessionUpdate\":\"" + user_kind + "\",\"messageId\":" + json_util.quote(ev.id) +
                ",\"content\":" + open_c + "{\"type\":\"text\",\"text\":" + json_util.quote(txt) + "}" + close_c + "}")
        } else if str.eq(ev.kind, "assistant") {
            let mid = json_util.obj_str_or(doc, 0, "message_id", ev.id)
            let ci = doc.obj_find(0, "content")
            if ci < 0 || doc.node_kind(ci) != json_util.J_ARRAY { continue }
            var text_sb = StringBuilder.new()
            var thought_sb = StringBuilder.new()
            let cend = doc.node_end(ci)
            var cur = ci + 1
            while cur < cend {
                let bt = json_util.obj_str_or(doc, cur, "type", "")
                if str.eq(bt, "text") {
                    text_sb.push_str(json_util.obj_str_or(doc, cur, "text", ""))
                } else if str.eq(bt, "thinking") {
                    thought_sb.push_str(json_util.obj_str_or(doc, cur, "thinking", ""))
                }
                cur = doc.node_next(cur)
            }
            let thought = thought_sb.finish()
            let text = text_sb.finish()
            if str.len(thought) > 0 {
                send_update(info.id, "{\"sessionUpdate\":\"" + thought_kind + "\",\"messageId\":" + json_util.quote(mid) +
                    ",\"content\":" + open_c + "{\"type\":\"text\",\"text\":" + json_util.quote(thought) + "}" + close_c + "}")
            }
            if str.len(text) > 0 {
                send_update(info.id, "{\"sessionUpdate\":\"" + message_kind + "\",\"messageId\":" + json_util.quote(mid) +
                    ",\"content\":" + open_c + "{\"type\":\"text\",\"text\":" + json_util.quote(text) + "}" + close_c + "}")
            }
            cur = ci + 1
            while cur < cend {
                if str.eq(json_util.obj_str_or(doc, cur, "type", ""), "tool_use") {
                    let inp_idx = doc.obj_find(cur, "input")
                    let raw_inp = if inp_idx >= 0 { json_util.node_raw(doc, inp_idx) } else { "{}" }
                    let name = json_util.obj_str_or(doc, cur, "name", "")
                    let prev = checkpoint.tool_preview(name, doc, inp_idx)
                    let title = name + " " + prev
                    send_update(info.id, "{\"sessionUpdate\":\"" + call_kind + "\",\"toolCallId\":" + json_util.quote(json_util.obj_str_or(doc, cur, "id", "")) +
                        ",\"name\":" + json_util.quote(name) + ",\"title\":" + json_util.quote(title) +
                        ",\"kind\":\"" + tool_kind(name) + "\",\"status\":\"pending\",\"rawInput\":" + raw_inp + "}")
                }
                cur = doc.node_next(cur)
            }
        } else if str.eq(ev.kind, "agent_spawn") {
            if !r.subagents { continue }
            send_update(info.id, "{\"sessionUpdate\":\"subagent_update\",\"sessionId\":" + json_util.quote(json_util.obj_str_or(doc, 0, "child", "")) +
                ",\"title\":" + json_util.quote(json_util.obj_str_or(doc, 0, "description", "")) +
                ",\"description\":" + json_util.quote(json_util.obj_str_or(doc, 0, "agent", "")) +
                ",\"state\":{\"state\":\"idle\"}}")
        } else if str.eq(ev.kind, "tool_result") {
            let child = if r.subagents { json_util.obj_str_or(doc, 0, "child", "") } else { "" }
            let st = if json_util.obj_bool_or(doc, 0, "is_error", false) { "failed" } else { "completed" }
            let tid = json_util.obj_str_or(doc, 0, "tool_use_id", "")
            let content = json_util.obj_str_or(doc, 0, "content", "")
            if str.len(child) > 0 {
                send_update(info.id, "{\"sessionUpdate\":\"tool_call_update\",\"toolCallId\":" + json_util.quote(tid) +
                    ",\"status\":\"" + st + "\",\"content\":[{\"type\":\"session\",\"sessionId\":" + json_util.quote(child) +
                    "},{\"type\":\"content\",\"content\":{\"type\":\"text\",\"text\":" + json_util.quote(content) + "}}]}")
            } else {
                send_update(info.id, "{\"sessionUpdate\":\"tool_call_update\",\"toolCallId\":" + json_util.quote(tid) +
                    ",\"status\":\"" + st + "\",\"content\":[{\"type\":\"content\",\"content\":{\"type\":\"text\",\"text\":" + json_util.quote(content) + "}}]}")
            }
        }
    }
}

// ---- Session Activation / Prompts ----------------------------------------------

fn activate_sess(mut r: RpcState, k: kernel.Kernel, sid: str, cwd: str, m: catalog.Model) -> i64 {
    let existing = find_sess(r, sid)
    if existing >= 0 { return existing }
    let idx = r.sessions.len()
    r.sessions.push(RpcSess {
        active: true,
        id: util.str_clone(sid),
        cwd: util.str_clone(cwd),
        model: catalog.clone_model(m),
        effort: util.str_clone(k.cfg.effort),
        fast: k.cfg.fast,
        turn_id: 0,
        v1_req_id: "",
        held: Vec.new(),
    })
    idx
}

fn drop_held(mut r: RpcState, si: i64, why: str) {
    var i: i64 = 0
    while i < r.sessions[si].held.len() {
        let h_id = util.str_clone(r.sessions[si].held[i].id_json)
        if is_v1(r) {
            send_reply(h_id, "{\"stopReason\":\"cancelled\"}")
        } else {
            send_fail(h_id, CODE_REQUEST_CANCELLED, why)
        }
        i += 1
    }
    r.sessions[si].held.clear()
}

fn deactivate_sess(mut r: RpcState, si: i64) {
    if si < 0 || !r.sessions[si].active { return }
    if str.len(r.sessions[si].v1_req_id) > 0 {
        let rid = util.str_clone(r.sessions[si].v1_req_id)
        r.sessions[si].v1_req_id = ""
        send_reply(rid, "{\"stopReason\":\"cancelled\"}")
    }
    r.sessions[si].held.clear()
    r.sessions[si].turn_id = 0
    r.sessions[si].active = false
}

struct PromptTextRes {
    ok: bool,
    text: str,
}

fn extract_prompt_text(doc: JsonDoc, arr_idx: i64) -> PromptTextRes {
    var sb = StringBuilder.new()
    let end = doc.node_end(arr_idx)
    var cur = arr_idx + 1
    while cur < end {
        let t = json_util.obj_str_or(doc, cur, "type", "")
        if str.eq(t, "text") {
            if sb.len() > 0 { sb.push_str("\n\n") }
            sb.push_str(json_util.obj_str_or(doc, cur, "text", ""))
        } else if str.eq(t, "resource") {
            let ri = doc.obj_find(cur, "resource")
            if ri >= 0 && doc.node_kind(ri) == json_util.J_OBJECT {
                if str.len(json_util.obj_str_or(doc, ri, "blob", "")) == 0 {
                    let uri = json_util.obj_str_or(doc, ri, "uri", "")
                    let txt = json_util.obj_str_or(doc, ri, "text", "")
                    sb.push_str("\n\n<resource uri=" + json_util.quote(uri) + ">\n" + txt + "\n</resource>")
                }
            }
        } else if str.eq(t, "resource_link") {
            sb.push_str("\n\n(see " + json_util.obj_str_or(doc, cur, "uri", "") + ")")
        } else if !str.eq(t, "image") && !str.eq(t, "audio") {
            return PromptTextRes { ok: false, text: "" }
        }
        cur = doc.node_next(cur)
    }
    PromptTextRes { ok: true, text: sb.finish() }
}

struct PromptAttRes {
    ok: bool,
    blocks_json: str,
    err: str,
}

fn extract_prompt_attachments(data_dir: str, blocks_json: str) -> PromptAttRes with fs.Write {
    let doc = json.parse(blocks_json)
    if !doc.is_valid() || doc.root_kind() != json_util.J_ARRAY {
        return PromptAttRes { ok: true, blocks_json: "", err: "" }
    }
    var out = StrVec.new()
    var img_n: i64 = 0
    var aud_n: i64 = 0
    var res_n: i64 = 0
    let end = doc.node_end(0)
    var cur: i64 = 1
    while cur < end {
        let t = json_util.obj_str_or(doc, cur, "type", "")
        if str.eq(t, "image") {
            img_n += 1
            let mt = json_util.obj_str_or(doc, cur, "mimeType", "")
            let data = json_util.obj_str_or(doc, cur, "data", "")
            let img = media.from_base64_image(mt, data)
            if str.len(img.err) > 0 {
                return PromptAttRes { ok: false, blocks_json: "", err: "image " + str.from_i64(img_n) + ": " + img.err }
            }
            out.push(media.block_json(img))
        } else if str.eq(t, "audio") {
            aud_n += 1
            let mt = json_util.obj_str_or(doc, cur, "mimeType", "")
            let data = json_util.obj_str_or(doc, cur, "data", "")
            let aud = media.from_base64_audio(mt, data, "")
            if str.len(aud.err) > 0 {
                return PromptAttRes { ok: false, blocks_json: "", err: "audio " + str.from_i64(aud_n) + ": " + aud.err }
            }
            out.push(media.block_json(aud))
        } else if str.eq(t, "resource") {
            let ri = doc.obj_find(cur, "resource")
            if ri >= 0 && doc.node_kind(ri) == json_util.J_OBJECT {
                let b64 = util.trim_space(json_util.obj_str_or(doc, ri, "blob", ""))
                if str.len(b64) > 0 {
                    res_n += 1
                    if ((str.len(b64) * 3) / 4) > media.MAX_UPLOAD_BYTES + 4 {
                        return PromptAttRes { ok: false, blocks_json: "", err: "resource " + str.from_i64(res_n) + ": file is larger than 32 MB" }
                    }
                    let raw = enc.base64_decode(b64)
                    if raw.len() == 0 {
                        return PromptAttRes { ok: false, blocks_json: "", err: "resource " + str.from_i64(res_n) + ": invalid base64 data" }
                    }
                    if raw.len() > media.MAX_UPLOAD_BYTES {
                        return PromptAttRes { ok: false, blocks_json: "", err: "resource " + str.from_i64(res_n) + ": file is larger than 32 MB" }
                    }
                    let uri = json_util.obj_str_or(doc, ri, "uri", "")
                    let name = if str.len(uri) > 0 { util.basename(uri) } else { "" }
                    let mt = json_util.obj_str_or(doc, ri, "mimeType", "")
                    let br = expand.attach_bytes(data_dir, name, mt, raw, b64)
                    if !br.ok {
                        return PromptAttRes { ok: false, blocks_json: "", err: "resource " + str.from_i64(res_n) + ": " + br.err }
                    }
                    out.push(br.json)
                }
            }
        }
        cur = doc.node_next(cur)
    }
    if out.len() == 0 { return PromptAttRes { ok: true, blocks_json: "", err: "" } }
    PromptAttRes { ok: true, blocks_json: json_util.rawvec_to_json(out), err: "" }
}

fn start_turn_for(mut k: kernel.Kernel, mut r: RpcState, si: i64, id_json: str, text: str, blocks_json: str, key: str) with fs.Read + fs.Write {
    let att = extract_prompt_attachments(k.cfg.data_dir, blocks_json)
    if !att.ok {
        send_fail(id_json, CODE_INVALID_PARAMS, att.err)
        return
    }
    var opts = kernel.prompt_options(r.sessions[si].id, text)
    opts.has_model = true
    opts.model = catalog.clone_model(r.sessions[si].model)
    opts.has_effort = true
    opts.effort = util.str_clone(r.sessions[si].effort)
    opts.has_fast = true
    opts.fast = r.sessions[si].fast
    opts.key = util.str_clone(key)
    opts.blocks_json = att.blocks_json
    let st = k.start_prompt(opts)
    if !st.ok {
        let msg = if st.busy { "the session is busy" } else if str.len(st.err) > 0 { st.err } else { k.store.errmsg() }
        send_fail(id_json, CODE_INTERNAL, msg)
        return
    }
    r.sessions[si].turn_id = st.turn_id
    if is_v1(r) {
        r.sessions[si].v1_req_id = util.str_clone(id_json)
        return
    }
    let uev = k.turn_user_event_id(st.turn_id)
    let mid = if str.len(uev) > 0 { uev } else { util.new_id("c_") }
    send_reply(id_json, "{\"messageId\":" + json_util.quote(mid) + "}")
    if str.len(uev) > 0 {
        send_update(r.sessions[si].id, "{\"sessionUpdate\":\"user_message\",\"messageId\":" + json_util.quote(mid) + ",\"content\":" + blocks_json + "}")
    }
}

fn finish_completed_turns(mut k: kernel.Kernel, mut r: RpcState) with fs.Read + fs.Write {
    var si: i64 = 0
    while si < r.sessions.len() {
        if r.sessions[si].active && r.sessions[si].turn_id > 0 && k.turn_done(r.sessions[si].turn_id) {
            let tid = r.sessions[si].turn_id
            r.sessions[si].turn_id = 0
            let res = k.take_turn_result(tid)
            let sid = util.str_clone(r.sessions[si].id)
            send_usage(mut k, sid, r.sessions[si].model)
            let failed = str.eq(res.stop_reason, "error") || str.eq(res.stop_reason, "budget") || str.eq(res.stop_reason, "stuck")
            send_state(k, r, sid, "idle", stop_reason(res.stop_reason), if failed { res.err } else { "" })
            if str.len(r.sessions[si].v1_req_id) > 0 {
                let qid = util.str_clone(r.sessions[si].v1_req_id)
                r.sessions[si].v1_req_id = ""
                if failed {
                    send_fail(qid, CODE_INTERNAL, if str.len(res.err) > 0 { res.err } else { "the turn failed" })
                } else {
                    send_reply(qid, "{\"stopReason\":\"" + stop_reason_v1(res.stop_reason) + "\"}")
                }
            }
            if r.sessions[si].held.len() > 0 {
                let h = HeldPrompt {
                    id_json: util.str_clone(r.sessions[si].held[0].id_json),
                    text: util.str_clone(r.sessions[si].held[0].text),
                    blocks_json: util.str_clone(r.sessions[si].held[0].blocks_json),
                    key: util.str_clone(r.sessions[si].held[0].key),
                }
                var rest_h: Vec[HeldPrompt] = Vec.new()
                var hi: i64 = 1
                while hi < r.sessions[si].held.len() {
                    rest_h.push(HeldPrompt {
                        id_json: util.str_clone(r.sessions[si].held[hi].id_json),
                        text: util.str_clone(r.sessions[si].held[hi].text),
                        blocks_json: util.str_clone(r.sessions[si].held[hi].blocks_json),
                        key: util.str_clone(r.sessions[si].held[hi].key),
                    })
                    hi += 1
                }
                r.sessions[si].held = take rest_h
                start_turn_for(mut k, mut r, si, h.id_json, h.text, h.blocks_json, h.key)
            }
        }
        si += 1
    }
}

// ---- Kernel Updates & Approvals ------------------------------------------------

fn handle_kernel_update(mut k: kernel.Kernel, mut r: RpcState, u: engine_types.Update) {
    let sid = u.session_id
    if str.len(sid) == 0 {
        if u.kind == engine_types.UPD_NOTICE || u.kind == engine_types.UPD_ERROR {
            eprintln("oi: " + u.text)
        }
        return
    }
    if !has_sess(r, sid) && !(r.subagents && str.len(u.root_session_id) > 0 && has_sess(r, u.root_session_id)) {
        return
    }
    if u.kind == engine_types.UPD_TEXT {
        send_update(sid, "{\"sessionUpdate\":\"agent_message_chunk\",\"messageId\":" + json_util.quote(u.message_id) +
            ",\"content\":{\"type\":\"text\",\"text\":" + json_util.quote(u.text) + "}}")
        return
    }
    if u.kind == engine_types.UPD_THINKING {
        send_update(sid, "{\"sessionUpdate\":\"agent_thought_chunk\",\"messageId\":" + json_util.quote(u.message_id) +
            ",\"content\":{\"type\":\"text\",\"text\":" + json_util.quote(u.text) + "}}")
        return
    }
    if u.kind == engine_types.UPD_TOOL_CALL {
        if str.len(u.tool_id) == 0 { return }
        let title = u.tool_name + " " + util.first_line(u.text, 120)
        var kind = "tool_call_update"
        if is_v1(r) {
            if r.pending_calls.get_or(u.tool_id, 0) != 0 {
                r.pending_calls.insert(u.tool_id, 0)
                kind = "tool_call_update"
            } else {
                kind = "tool_call"
            }
        }
        let raw_in = if str.len(u.raw) > 0 { u.raw } else { "{}" }
        send_update(sid, "{\"sessionUpdate\":\"" + kind + "\",\"toolCallId\":" + json_util.quote(u.tool_id) +
            ",\"name\":" + json_util.quote(u.tool_name) + ",\"title\":" + json_util.quote(title) +
            ",\"kind\":\"" + tool_kind(u.tool_name) + "\",\"status\":\"in_progress\",\"rawInput\":" + raw_in + "}")
        return
    }
    if u.kind == engine_types.UPD_TOOL_RESULT {
        if str.len(u.tool_id) == 0 { return }
        let st = if u.is_error { "failed" } else { "completed" }
        let child = if r.subagents && r.agent_calls.contains(u.tool_id) { r.agent_calls.get(u.tool_id) } else { "" }
        if str.len(child) > 0 {
            send_update(sid, "{\"sessionUpdate\":\"tool_call_update\",\"toolCallId\":" + json_util.quote(u.tool_id) +
                ",\"status\":\"" + st + "\",\"content\":[{\"type\":\"session\",\"sessionId\":" + json_util.quote(child) +
                "},{\"type\":\"content\",\"content\":{\"type\":\"text\",\"text\":" + json_util.quote(u.text) + "}}]}")
        } else {
            send_update(sid, "{\"sessionUpdate\":\"tool_call_update\",\"toolCallId\":" + json_util.quote(u.tool_id) +
                ",\"status\":\"" + st + "\",\"content\":[{\"type\":\"content\",\"content\":{\"type\":\"text\",\"text\":" + json_util.quote(u.text) + "}}]}")
        }
        return
    }
    if u.kind == engine_types.UPD_NOTICE || u.kind == engine_types.UPD_ERROR || u.kind == engine_types.UPD_AGENT_STATUS {
        if r.notices {
            let sev = if u.kind == engine_types.UPD_ERROR { "error" } else { "info" }
            send_update(sid, "{\"sessionUpdate\":\"notice\",\"severity\":\"" + sev + "\",\"title\":" + json_util.quote(util.first_line(u.text, 300)) + "}")
        }
        return
    }
    if u.kind == engine_types.UPD_TITLE {
        send_update(sid, "{\"sessionUpdate\":\"session_info_update\",\"title\":" + json_util.quote(u.text) + "}")
        return
    }
    if u.kind == engine_types.UPD_TURN_START {
        if u.depth == 0 { send_state(k, r, sid, "running", "", "") }
        return
    }
    if u.kind == engine_types.UPD_TURN_END {
        let si = find_sess(r, sid)
        let owned = si >= 0 && r.sessions[si].turn_id > 0
        if u.depth == 0 && !owned {
            if si >= 0 { send_usage(mut k, sid, r.sessions[si].model) }
            send_state(k, r, sid, "idle", stop_reason(u.text), "")
        }
        return
    }
    if u.kind == engine_types.UPD_AGENT_START {
        let parent = u.parent_session_id
        send_update(parent, "{\"sessionUpdate\":\"subagent_update\",\"sessionId\":" + json_util.quote(sid) +
            ",\"title\":" + json_util.quote(util.first_line(u.text, 120)) +
            ",\"description\":" + json_util.quote(u.agent) +
            ",\"capabilities\":{\"cancel\":{}},\"state\":{\"state\":\"running\"}}")
        if str.len(u.parent_tool_id) > 0 {
            r.agent_calls.set(u.parent_tool_id, sid)
            send_update(parent, "{\"sessionUpdate\":\"tool_call_update\",\"toolCallId\":" + json_util.quote(u.parent_tool_id) +
                ",\"content\":[{\"type\":\"session\",\"sessionId\":" + json_util.quote(sid) + "}]}")
        }
        send_state(k, r, sid, "running", "", "")
        if str.len(u.raw) > 0 {
            let mid = util.new_id("m_")
            send_update(sid, "{\"sessionUpdate\":\"session_message\",\"messageId\":" + json_util.quote(mid) +
                ",\"senderSessionId\":" + json_util.quote(parent) +
                ",\"content\":[{\"type\":\"text\",\"text\":" + json_util.quote(u.raw) + "}]}")
        }
        return
    }
    if u.kind == engine_types.UPD_AGENT_END {
        let stop = stop_reason(u.text)
        send_state(k, r, sid, "idle", stop, "")
        send_update(u.parent_session_id, "{\"sessionUpdate\":\"subagent_update\",\"sessionId\":" + json_util.quote(sid) +
            ",\"state\":{\"state\":\"idle\",\"stopReason\":\"" + stop + "\"}}")
    }
}

fn finish_ask_call(sid: str, finish_id: str, allowed: bool) {
    if str.len(finish_id) == 0 { return }
    let st = if allowed { "completed" } else { "failed" }
    send_update(sid, "{\"sessionUpdate\":\"tool_call_update\",\"toolCallId\":" + json_util.quote(finish_id) + ",\"status\":\"" + st + "\"}")
}

fn send_new_asks(mut k: kernel.Kernel, mut r: RpcState) {
    let asks = k.take_new_asks()
    var i: i64 = 0
    while i < asks.len() {
        let q = asks[i]
        i += 1
        r.next_id += 1
        let req_num = r.next_id
        let target = if r.subagents { util.str_clone(q.session_id) } else { root_of(mut k, r, q.session_id) }
        let routed = !str.eq(target, q.session_id)
        let call_id = if str.len(q.call_id) > 0 { util.str_clone(q.call_id) } else { "perm-" + str.from_i64(req_num) }
        let finish_id = if is_v1(r) && (str.len(q.call_id) == 0 || routed) { util.str_clone(call_id) } else { "" }
        r.asks.push(AskRecord {
            active: true,
            ask_id: q.id,
            req_num: req_num,
            sid: util.str_clone(target),
            finish_call_id: util.str_clone(finish_id),
        })
        let rules_text = util.join_strvec(q.rules, ", ")
        let always = "Always allow " + rules_text
        let diff_content = if str.len(q.diff) > 0 {
            let trimmed = util.trim_end_chars(q.diff, "\n")
            ",\"content\":[{\"type\":\"content\",\"content\":{\"type\":\"text\",\"text\":" + json_util.quote("```diff\n" + trimmed + "\n```") + "}}]"
        } else { "" }
        let always_opt = if q.rules.len() > 0 {
            ",{\"optionId\":\"always\",\"name\":" + json_util.quote(always) + ",\"kind\":\"allow_always\"}"
        } else { "" }

        if is_v1(r) {
            let title = if str.len(q.label) > 0 && routed {
                q.label + ": " + util.first_line(q.summary, 200)
            } else {
                util.first_line(q.summary, 200)
            }
            let raw_in = if str.len(q.command) > 0 {
                ",\"rawInput\":{\"command\":" + json_util.quote(q.command) + ",\"cwd\":" + json_util.quote(q.cwd) + "}"
            } else { "" }
            send_update(target, "{\"sessionUpdate\":\"tool_call\",\"toolCallId\":" + json_util.quote(call_id) +
                ",\"name\":" + json_util.quote(q.tool) + ",\"title\":" + json_util.quote(title) +
                ",\"kind\":\"" + tool_kind(q.tool) + "\",\"status\":\"pending\"" + raw_in + diff_content + "}")
            if str.len(finish_id) == 0 && str.len(q.call_id) > 0 {
                r.pending_calls.insert(q.call_id, 1)
            }
            write_line("{\"jsonrpc\":\"2.0\",\"id\":\"oi-" + str.from_i64(req_num) + "\",\"method\":\"session/request_permission\",\"params\":{\"sessionId\":" +
                json_util.quote(target) + ",\"toolCall\":{\"toolCallId\":" + json_util.quote(call_id) +
                "},\"options\":[{\"optionId\":\"allow\",\"name\":\"Allow\",\"kind\":\"allow_once\"}" + always_opt +
                ",{\"optionId\":\"reject\",\"name\":\"Reject\",\"kind\":\"reject_once\"}]}}")
        } else {
            let subj = if str.len(q.command) > 0 && str.len(q.call_id) > 0 {
                "{\"type\":\"command\",\"command\":" + json_util.quote(q.command) + ",\"cwd\":" + json_util.quote(q.cwd) + ",\"toolCallId\":" + json_util.quote(q.call_id) + "}"
            } else if str.len(q.command) > 0 {
                "{\"type\":\"command\",\"command\":" + json_util.quote(q.command) + ",\"cwd\":" + json_util.quote(q.cwd) + "}"
            } else {
                "{\"type\":\"tool_call\",\"toolCall\":{\"toolCallId\":" + json_util.quote(call_id) + ",\"name\":" + json_util.quote(q.tool) +
                ",\"title\":" + json_util.quote(q.summary) + ",\"kind\":\"" + tool_kind(q.tool) + "\"" + diff_content + "}}"
            }
            send_state(k, r, q.session_id, "requires_action", "", "")
            write_line("{\"jsonrpc\":\"2.0\",\"id\":\"oi-" + str.from_i64(req_num) + "\",\"method\":\"session/request_permission\",\"params\":{\"sessionId\":" +
                json_util.quote(q.session_id) + ",\"title\":" + json_util.quote(util.first_line(q.summary, 200)) +
                ",\"description\":" + json_util.quote(q.label) + ",\"subject\":" + subj +
                ",\"options\":[{\"optionId\":\"allow\",\"name\":\"Allow\",\"kind\":\"allow_once\"}" + always_opt +
                ",{\"optionId\":\"reject\",\"name\":\"Reject\",\"kind\":\"reject_once\"}]}}")
        }
    }
}

fn dismiss_cancelled_asks(mut k: kernel.Kernel, mut r: RpcState) {
    let ids = k.take_dismissed_asks()
    var i: i64 = 0
    while i < ids.len() {
        let aid = ids[i]
        i += 1
        var ai: i64 = 0
        while ai < r.asks.len() {
            if r.asks[ai].active && r.asks[ai].ask_id == aid {
                r.asks[ai].active = false
                finish_ask_call(r.asks[ai].sid, r.asks[ai].finish_call_id, false)
                write_line("{\"jsonrpc\":\"2.0\",\"method\":\"$/cancel_request\",\"params\":{\"requestId\":\"oi-" + str.from_i64(r.asks[ai].req_num) + "\"}}")
                break
            }
            ai += 1
        }
    }
}

fn on_client_response(mut k: kernel.Kernel, mut r: RpcState, doc: JsonDoc) {
    let id_text = json_util.obj_str_or(doc, 0, "id", "")
    if !str.starts_with(id_text, "oi-") { return }
    let req_num = str.parse_i64_or(str.slice(id_text, 3, str.len(id_text)), -1)
    if req_num <= 0 { return }
    var ai: i64 = -1
    var i: i64 = 0
    while i < r.asks.len() {
        if r.asks[i].active && r.asks[i].req_num == req_num { ai = i; break }
        i += 1
    }
    if ai < 0 { return }
    let ask_id = r.asks[ai].ask_id
    let sid = util.str_clone(r.asks[ai].sid)
    let finish_id = util.str_clone(r.asks[ai].finish_call_id)
    r.asks[ai].active = false

    var ans = engine_types.ASK_NO
    let res_idx = doc.obj_find(0, "result")
    if res_idx >= 0 && doc.node_kind(res_idx) == json_util.J_OBJECT {
        let oi = doc.obj_find(res_idx, "outcome")
        if oi >= 0 && doc.node_kind(oi) == json_util.J_OBJECT && str.eq(json_util.obj_str_or(doc, oi, "outcome", ""), "selected") {
            let opt = json_util.obj_str_or(doc, oi, "optionId", "")
            if str.eq(opt, "allow") { ans = engine_types.ASK_YES }
            if str.eq(opt, "always") { ans = engine_types.ASK_ALWAYS }
        }
    }
    finish_ask_call(sid, finish_id, ans != engine_types.ASK_NO)
    let _ = k.answer(ask_id, ans)
    if str.len(sid) > 0 && k.scope_of(sid) >= 0 {
        send_state(k, r, sid, "running", "", "")
    }
}

// ---- MCP Servers Parameter Handling --------------------------------------------

fn check_mcp_servers_param(mut k: kernel.Kernel, r: RpcState, doc: JsonDoc, params_idx: i64) -> str with fs.Read {
    if params_idx < 0 || doc.node_kind(params_idx) != json_util.J_OBJECT { return "" }
    let li = doc.obj_find(params_idx, "mcpServers")
    if li < 0 || doc.node_kind(li) == json_util.J_NULL { return "" }
    if doc.node_kind(li) != json_util.J_ARRAY { return "mcpServers must be an array" }
    if doc.node_len(li) == 0 { return "" }
    if !k.plane_started { return "MCP servers are not available" }
    let cwd = json_util.obj_str_or(doc, params_idx, "cwd", k.cfg.cwd)
    k.plane.mcp.check_acp_servers(k.env, k.cfg, json_util.node_raw(doc, li), cwd, if is_v1(r) { "stdio" } else { "" })
}

fn add_mcp_servers_param(mut k: kernel.Kernel, r: RpcState, doc: JsonDoc, params_idx: i64, sid: str, cwd: str) -> str with fs.Read {
    if params_idx < 0 || doc.node_kind(params_idx) != json_util.J_OBJECT { return "" }
    let li = doc.obj_find(params_idx, "mcpServers")
    if li < 0 || doc.node_kind(li) == json_util.J_NULL { return "" }
    if doc.node_kind(li) != json_util.J_ARRAY { return "mcpServers must be an array" }
    if !k.plane_started {
        return if doc.node_len(li) == 0 { "" } else { "MCP servers are not available" }
    }
    k.plane.mcp.add_acp_servers(k.env, k.cfg, mut k.store, mut k.secrets, json_util.node_raw(doc, li), sid, cwd, if is_v1(r) { "stdio" } else { "" })
}

struct OpenedSess {
    ok: bool,
    info: store.SessionInfo,
    si: i64,
}

fn open_stored_session(mut k: kernel.Kernel, mut r: RpcState, id_json: str, doc: JsonDoc, params_idx: i64) -> OpenedSess with fs.Read {
    let want = json_util.obj_str_or(doc, params_idx, "sessionId", "")
    let info = k.store.get_session(want)
    if !info.found || !str.eq(info.id, want) {
        send_not_found(id_json, want)
        return OpenedSess { ok: false, info: store.empty_session(), si: -1 }
    }
    if str.len(info.parent_session) > 0 {
        send_fail(id_json, CODE_INVALID_PARAMS, "a sub-agent session cannot be resumed")
        return OpenedSess { ok: false, info: store.empty_session(), si: -1 }
    }
    let cwd = json_util.obj_str_or(doc, params_idx, "cwd", info.cwd)
    let mcp_err = add_mcp_servers_param(mut k, r, doc, params_idx, info.id, cwd)
    if str.len(mcp_err) > 0 {
        send_fail(id_json, CODE_INVALID_PARAMS, mcp_err)
        return OpenedSess { ok: false, info: store.empty_session(), si: -1 }
    }
    var m = catalog.clone_model(k.model)
    let last = k.session_last_model(info.id)
    if str.len(last) > 0 {
        let rm = k.catalog.resolve(last)
        if str.len(rm.id) > 0 { m = rm }
    }
    let si = activate_sess(mut r, k, info.id, cwd, m)
    OpenedSess { ok: true, info: info, si: si }
}

// ---- JSON-RPC Request Dispatch -------------------------------------------------

fn handle_line(mut k: kernel.Kernel, mut r: RpcState, line: str) with fs.Read + fs.Write {
    let doc = json.parse(line)
    if !doc.is_valid() {
        write_line("{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"parse error\"}}")
        return
    }
    if doc.root_kind() == json_util.J_ARRAY {
        write_line("{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32600,\"message\":\"batches are not supported\"}}")
        return
    }
    if doc.root_kind() != json_util.J_OBJECT {
        write_line("{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32600,\"message\":\"invalid request\"}}")
        return
    }
    let name = json_util.obj_str_or(doc, 0, "method", "")
    if str.len(name) == 0 {
        on_client_response(mut k, mut r, doc)
        return
    }
    let id_idx = doc.obj_find(0, "id")
    let id_json = if id_idx >= 0 && doc.node_kind(id_idx) != json_util.J_NULL { json_util.node_raw(doc, id_idx) } else { "" }
    let params_idx = doc.obj_find(0, "params")

    let is_known =
        str.eq(name, "initialize") || str.eq(name, "authenticate") ||
        str.eq(name, "session/load") || str.eq(name, "session/set_mode") ||
        str.eq(name, "session/new") || str.eq(name, "session/list") ||
        str.eq(name, "session/resume") || str.eq(name, "session/close") ||
        str.eq(name, "session/prompt") || str.eq(name, "session/cancel") ||
        str.eq(name, "session/set_config_option") || str.eq(name, "$/cancel_request") ||
        str.eq(name, "_oi/models") || str.eq(name, "_oi/tree") ||
        str.eq(name, "_oi/rewind") || str.eq(name, "_oi/checkpoint/export") ||
        str.eq(name, "_oi/checkpoint/import")
    if !is_known {
        send_fail(id_json, CODE_METHOD_NOT_FOUND, "method not found: " + name)
        return
    }
    if str.eq(name, "initialize") {
        if r.started {
            send_fail(id_json, CODE_INVALID_REQUEST, "initialize must come before any other request")
            return
        }
        handle_initialize(k, mut r, id_json, doc, params_idx)
        return
    }
    if !r.initialized {
        send_fail(id_json, CODE_INVALID_REQUEST, "initialize first")
        return
    }
    r.started = true
    if !is_v1(r) && (str.eq(name, "authenticate") || str.eq(name, "session/load") || str.eq(name, "session/set_mode")) {
        send_fail(id_json, CODE_METHOD_NOT_FOUND, "method not found: " + name)
        return
    }

    if str.eq(name, "authenticate") {
        let err = validate_authenticate(doc, params_idx)
        if str.len(err) > 0 { send_fail(id_json, CODE_INVALID_PARAMS, err) } else { send_reply(id_json, "{}") }
        return
    }
    if str.eq(name, "session/new") {
        let cwd = json_util.obj_str_or(doc, params_idx, "cwd", k.cfg.cwd)
        if !util.is_abs(cwd) {
            send_fail(id_json, CODE_INVALID_PARAMS, "cwd must be an absolute path")
            return
        }
        let chk = check_mcp_servers_param(mut k, r, doc, params_idx)
        if str.len(chk) > 0 { send_fail(id_json, CODE_INVALID_PARAMS, chk); return }
        let sid = k.store.create_session(cwd, "", "", "", "", "", "")
        if str.len(sid) == 0 { send_fail(id_json, CODE_INTERNAL, k.store.errmsg()); return }
        let add_err = add_mcp_servers_param(mut k, r, doc, params_idx, sid, cwd)
        if str.len(add_err) > 0 { send_fail(id_json, CODE_INVALID_PARAMS, add_err); return }
        let si = activate_sess(mut r, k, sid, cwd, k.model)
        if is_v1(r) {
            send_reply(id_json, "{\"sessionId\":" + json_util.quote(sid) + ",\"configOptions\":" + config_options_json(r, k, si) + ",\"modes\":" + modes_json(k) + "}")
            send_commands_v1(mut k, mut r, sid)
            return
        }
        send_reply(id_json, "{\"sessionId\":" + json_util.quote(sid) + ",\"configOptions\":" + config_options_json(r, k, si) + ",\"availableCommands\":" + available_commands_json(k, "") + "}")
        announce_commands(mut k, mut r, sid)
        return
    }
    if str.eq(name, "session/list") {
        let want_cwd = json_util.obj_str_or(doc, params_idx, "cwd", "")
        let list = k.store.list_sessions(200)
        var sb = StringBuilder.new()
        sb.push_str("{\"sessions\":[")
        var n: i64 = 0
        var i: i64 = 0
        while i < list.len() {
            let s = list.get(i)
            i += 1
            if str.len(want_cwd) > 0 && !str.eq(s.cwd, want_cwd) { continue }
            if n > 0 { sb.push_byte(44) }
            n += 1
            var ts = s.created_ns
            if str.len(s.head) > 0 {
                let ets = k.store.event_timestamp(s.head)
                if ets > 0 { ts = ets }
            }
            sb.push_str("{\"sessionId\":")
            json_util.push_quoted(mut sb, s.id)
            sb.push_str(",\"cwd\":")
            json_util.push_quoted(mut sb, s.cwd)
            sb.push_str(",\"title\":")
            json_util.push_quoted(mut sb, s.title)
            sb.push_str(",\"updatedAt\":\"" + rfc3339(ts) + "\"}")
        }
        sb.push_str("]}")
        send_reply(id_json, sb.finish())
        return
    }
    if str.eq(name, "session/load") {
        let opened = open_stored_session(mut k, mut r, id_json, doc, params_idx)
        if !opened.ok { return }
        replay_history(mut k, r, opened.info)
        send_reply(id_json, "{\"configOptions\":" + config_options_json(r, k, opened.si) + ",\"modes\":" + modes_json(k) + "}")
        send_commands_v1(mut k, mut r, opened.info.id)
        return
    }
    if str.eq(name, "session/resume") {
        let opened = open_stored_session(mut k, mut r, id_json, doc, params_idx)
        if !opened.ok { return }
        if is_v1(r) {
            if r.subagents { announce_children(mut k, opened.info.id) }
            send_reply(id_json, "{\"configOptions\":" + config_options_json(r, k, opened.si) + ",\"modes\":" + modes_json(k) + "}")
            send_commands_v1(mut k, mut r, opened.info.id)
            return
        }
        let rfi = if params_idx >= 0 && doc.node_kind(params_idx) == json_util.J_OBJECT { doc.obj_find(params_idx, "replayFrom") } else { -1 }
        if rfi >= 0 && doc.node_kind(rfi) == json_util.J_OBJECT && str.eq(json_util.obj_str_or(doc, rfi, "type", ""), "start") {
            replay_history(mut k, r, opened.info)
            send_update(opened.info.id, "{\"sessionUpdate\":\"replay_complete\"}")
        }
        announce_children(mut k, opened.info.id)
        let st = if k.scope_of(opened.info.id) >= 0 { "running" } else { "idle" }
        send_state(k, r, opened.info.id, st, "", "")
        send_reply(id_json, "{\"configOptions\":" + config_options_json(r, k, opened.si) + ",\"availableCommands\":" + available_commands_json(k, "") + "}")
        announce_commands(mut k, mut r, opened.info.id)
        return
    }
    if str.eq(name, "session/close") {
        let sid = json_util.obj_str_or(doc, params_idx, "sessionId", "")
        let si = find_sess(r, sid)
        if si >= 0 {
            drop_held(mut r, si, "the session was closed")
            let _ = k.cancel_session(sid)
            let _ = k.cancel_children_of(sid, "all")
            deactivate_sess(mut r, si)
            if k.plane_started { k.plane.mcp.close_session(k.env, sid) }
        }
        send_reply(id_json, "{}")
        return
    }
    if str.eq(name, "session/prompt") {
        handle_prompt(mut k, mut r, id_json, doc, params_idx)
        return
    }
    if str.eq(name, "session/cancel") {
        let sid = json_util.obj_str_or(doc, params_idx, "sessionId", "")
        let si = find_sess(r, sid)
        if si >= 0 {
            drop_held(mut r, si, "cancelled")
            let _ = k.cancel_session(sid)
        } else if is_child_session(mut k, sid) {
            let _ = k.cancel_session(sid)
        }
        return
    }
    if str.eq(name, "session/set_config_option") {
        let sid = json_util.obj_str_or(doc, params_idx, "sessionId", "")
        let si = find_sess(r, sid)
        if si < 0 {
            if is_child_session(mut k, sid) { send_fail(id_json, CODE_INVALID_PARAMS, "not permitted for a sub-agent session") }
            else { send_not_found(id_json, sid) }
            return
        }
        let cid = json_util.obj_str_or(doc, params_idx, "configId", "")
        let val = json_util.obj_str_or(doc, params_idx, "value", "")
        if str.eq(cid, "model") {
            let rm = k.catalog.resolve(val)
            if str.len(rm.id) == 0 { send_fail(id_json, CODE_INVALID_PARAMS, "unknown model \"" + val + "\""); return }
            r.sessions[si].model = rm
        } else if str.eq(cid, "mode") {
            let pm = config.parse_mode(val)
            if pm < 0 { send_fail(id_json, CODE_INVALID_PARAMS, "mode must be ask, auto, yolo or read-only"); return }
            k.cfg.mode = pm
            k.cfg.mode_by_user = true
            if is_v1(r) {
                send_update(sid, "{\"sessionUpdate\":\"current_mode_update\",\"currentModeId\":\"" + config.mode_name(pm) + "\"}")
            }
        } else if str.eq(cid, "effort") {
            if !util.strvec_contains(config.effort_levels(), val) {
                send_fail(id_json, CODE_INVALID_PARAMS, "unknown effort level")
                return
            }
            r.sessions[si].effort = util.str_clone(val)
        } else if str.eq(cid, "fast") {
            if !str.eq(val, "on") && !str.eq(val, "off") {
                send_fail(id_json, CODE_INVALID_PARAMS, "fast must be on or off")
                return
            }
            r.sessions[si].fast = str.eq(val, "on")
        } else {
            send_fail(id_json, CODE_INVALID_PARAMS, "unknown configId")
            return
        }
        send_reply(id_json, "{\"configOptions\":" + config_options_json(r, k, si) + "}")
        return
    }
    if str.eq(name, "session/set_mode") {
        let sid = json_util.obj_str_or(doc, params_idx, "sessionId", "")
        let si = find_sess(r, sid)
        if si < 0 {
            if is_child_session(mut k, sid) { send_fail(id_json, CODE_INVALID_PARAMS, "not permitted for a sub-agent session") }
            else { send_not_found(id_json, sid) }
            return
        }
        let val = json_util.obj_str_or(doc, params_idx, "modeId", "")
        let pm = config.parse_mode(val)
        if pm < 0 { send_fail(id_json, CODE_INVALID_PARAMS, "modeId must be ask, auto, yolo or read-only"); return }
        k.cfg.mode = pm
        k.cfg.mode_by_user = true
        send_reply(id_json, "{}")
        send_update(sid, "{\"sessionUpdate\":\"config_option_update\",\"configOptions\":" + config_options_json(r, k, si) + "}")
        return
    }
    if str.eq(name, "$/cancel_request") {
        let ri = if params_idx >= 0 && doc.node_kind(params_idx) == json_util.J_OBJECT { doc.obj_find(params_idx, "requestId") } else { -1 }
        if ri < 0 { return }
        let want = json_util.node_raw(doc, ri)
        var si: i64 = 0
        while si < r.sessions.len() {
            if r.sessions[si].active && r.sessions[si].held.len() > 0 {
                var kept: Vec[HeldPrompt] = Vec.new()
                var hi: i64 = 0
                while hi < r.sessions[si].held.len() {
                    if str.eq(r.sessions[si].held[hi].id_json, want) {
                        send_fail(r.sessions[si].held[hi].id_json, CODE_REQUEST_CANCELLED, "request cancelled")
                    } else {
                        kept.push(HeldPrompt {
                            id_json: util.str_clone(r.sessions[si].held[hi].id_json),
                            text: util.str_clone(r.sessions[si].held[hi].text),
                            blocks_json: util.str_clone(r.sessions[si].held[hi].blocks_json),
                            key: util.str_clone(r.sessions[si].held[hi].key),
                        })
                    }
                    hi += 1
                }
                r.sessions[si].held = take kept
            }
            si += 1
        }
        return
    }
    if str.eq(name, "_oi/models") {
        k.refresh_catalog_in_background()
        var sb = StringBuilder.new()
        sb.push_str("{\"current\":")
        json_util.push_quoted(mut sb, k.cfg.model)
        sb.push_str(",\"models\":[")
        var n: i64 = 0
        var mi: i64 = 0
        while mi < k.catalog.m_id.len() {
            let m = k.catalog.get_model_at(mi)
            if m.api != catalog.API_UNSUPPORTED {
                if n > 0 { sb.push_byte(44) }
                sb.push_str("{\"modelId\":")
                json_util.push_quoted(mut sb, m.ref_str())
                sb.push_str(",\"name\":")
                json_util.push_quoted(mut sb, m.name)
                sb.push_str(",\"api\":\"" + catalog.api_name(m.api) + "\",\"context\":" + str.from_i64(m.context_window) + "}")
                n += 1
            }
            mi += 1
        }
        sb.push_str("]}")
        send_reply(id_json, sb.finish())
        return
    }
    if str.eq(name, "_oi/tree") {
        let sid = json_util.obj_str_or(doc, params_idx, "sessionId", "")
        let info = k.store.get_session(sid)
        if !info.found { send_fail(id_json, CODE_INVALID_PARAMS, "no such session"); return }
        let tree = checkpoint.render_store_tree(mut k.store, info.id)
        send_reply(id_json, "{\"tree\":" + json_util.quote(tree) + "}")
        return
    }
    if str.eq(name, "_oi/rewind") {
        let ev_id = json_util.obj_str_or(doc, params_idx, "eventId", "")
        let ev = k.store.get_event(ev_id)
        if !ev.found { send_fail(id_json, CODE_INVALID_PARAMS, "unknown eventId"); return }
        if k.scope_of(ev.session_id) >= 0 { send_fail(id_json, CODE_INVALID_PARAMS, "the session is busy"); return }
        let files = json_util.obj_bool_or(doc, params_idx, "files", true)
        let force = json_util.obj_bool_or(doc, params_idx, "force", false)
        let res = rewind.rewind(mut k.store, k.cfg, k.env, ev.session_id, ev.id, files, force)
        if !res.ok { send_fail(id_json, CODE_INTERNAL, k.store.errmsg()); return }
        send_reply(id_json, "{\"sessionId\":" + json_util.quote(ev.session_id) +
            ",\"head\":" + json_util.quote(ev.id) +
            ",\"restored\":" + json_util.strvec_to_json(res.outcome.restored) +
            ",\"conflicts\":" + json_util.strvec_to_json(res.outcome.conflicts) +
            ",\"failed\":" + json_util.strvec_to_json(res.outcome.failed) + "}")
        return
    }
    if str.eq(name, "_oi/checkpoint/export") {
        let sid = json_util.obj_str_or(doc, params_idx, "sessionId", "")
        let ex = checkpoint.export_session(mut k.store, mut k.secrets, sid)
        if !ex.ok { send_fail(id_json, CODE_INVALID_PARAMS, ex.err); return }
        send_reply(id_json, util.trim_space(ex.json))
        return
    }
    if str.eq(name, "_oi/checkpoint/import") {
        let ci = if params_idx >= 0 && doc.node_kind(params_idx) == json_util.J_OBJECT { doc.obj_find(params_idx, "checkpoint") } else { -1 }
        let cp_json = if ci >= 0 { json_util.node_raw(doc, ci) } else { "null" }
        let cwd = json_util.obj_str_or(doc, params_idx, "cwd", "")
        let imp = checkpoint.import_session(mut k.store, cp_json, cwd)
        if !imp.ok { send_fail(id_json, CODE_INVALID_PARAMS, imp.err); return }
        send_reply(id_json, "{\"sessionId\":" + json_util.quote(imp.sid) + "}")
    }
}

fn handle_initialize(k: kernel.Kernel, mut r: RpcState, id_json: str, doc: JsonDoc, params_idx: i64) {
    if params_idx < 0 || doc.node_kind(params_idx) != json_util.J_OBJECT {
        send_fail(id_json, CODE_INVALID_PARAMS, "protocolVersion is required")
        return
    }
    let pvi = doc.obj_find(params_idx, "protocolVersion")
    if pvi < 0 {
        send_fail(id_json, CODE_INVALID_PARAMS, "protocolVersion is required")
        return
    }
    if doc.node_kind(pvi) != json_util.J_INT {
        send_fail(id_json, CODE_INVALID_PARAMS, "protocolVersion must be an integer in 0..65535")
        return
    }
    let pv = doc.node_i64(pvi)
    if pv < 0 || pv > 65535 {
        send_fail(id_json, CODE_INVALID_PARAMS, "protocolVersion must be an integer in 0..65535")
        return
    }
    if pv < 1 {
        send_fail_data(id_json, CODE_UNSUPPORTED_VERSION, "Unsupported protocol version",
            "{\"requested\":" + str.from_i64(pv) + ",\"supported\":[1," + str.from_i64(PROTOCOL_VERSION) + "]}")
        return
    }
    r.initialized = true
    if pv == 1 {
        r.version = 1
        let caps_idx = doc.obj_find(params_idx, "clientCapabilities")
        let sess_idx = if caps_idx >= 0 && doc.node_kind(caps_idx) == json_util.J_OBJECT { doc.obj_find(caps_idx, "session") } else { -1 }
        let not_idx = if sess_idx >= 0 && doc.node_kind(sess_idx) == json_util.J_OBJECT { doc.obj_find(sess_idx, "notices") } else { -1 }
        r.notices = not_idx >= 0 && doc.node_kind(not_idx) == json_util.J_OBJECT
        let sub_idx = if caps_idx >= 0 && doc.node_kind(caps_idx) == json_util.J_OBJECT { doc.obj_find(caps_idx, "subagents") } else { -1 }
        r.subagents = sub_idx >= 0 && doc.node_kind(sub_idx) == json_util.J_OBJECT
        let tcaps = terminal_auth_caps_from_doc(doc, caps_idx)
        let auth = auth_methods_v1(tcaps, k.self_exe)
        send_reply(id_json, "{\"protocolVersion\":1,\"agentCapabilities\":{\"loadSession\":true,\"promptCapabilities\":{\"image\":true,\"audio\":true,\"embeddedContext\":true},\"mcpCapabilities\":{\"http\":true,\"sse\":false},\"sessionCapabilities\":{\"list\":{},\"resume\":{},\"close\":{}}},\"authMethods\":" + auth + ",\"agentInfo\":{\"name\":\"oi\",\"title\":\"oi\",\"version\":" + json_util.quote(version.VERSION) + "}}")
        return
    }
    r.version = PROTOCOL_VERSION
    r.notices = true
    r.subagents = true
    send_reply(id_json, "{\"protocolVersion\":" + str.from_i64(PROTOCOL_VERSION) +
        ",\"info\":{\"name\":\"oi\",\"title\":\"oi\",\"version\":" + json_util.quote(version.VERSION) +
        "},\"capabilities\":{\"session\":{\"prompt\":{\"embeddedContext\":{},\"image\":{},\"audio\":{}},\"mcp\":{\"stdio\":{},\"http\":{}}}}}")
}

fn handle_prompt(mut k: kernel.Kernel, mut r: RpcState, id_json: str, doc: JsonDoc, params_idx: i64) with fs.Read + fs.Write {
    let sid = json_util.obj_str_or(doc, params_idx, "sessionId", "")
    let si = find_sess(r, sid)
    if si < 0 {
        if is_child_session(mut k, sid) { send_fail(id_json, CODE_INVALID_PARAMS, "not permitted for a sub-agent session") }
        else { send_not_found(id_json, sid) }
        return
    }
    let bi = if params_idx >= 0 && doc.node_kind(params_idx) == json_util.J_OBJECT { doc.obj_find(params_idx, "prompt") } else { -1 }
    if bi < 0 { send_fail(id_json, CODE_INVALID_PARAMS, "prompt is required"); return }
    if doc.node_kind(bi) != json_util.J_ARRAY || doc.node_len(bi) == 0 {
        send_fail(id_json, CODE_INVALID_PARAMS, "prompt must be a non-empty array of content blocks")
        return
    }
    let pt = extract_prompt_text(doc, bi)
    if !pt.ok {
        send_fail(id_json, CODE_INVALID_PARAMS, "unsupported content block (oi accepts text, image, audio, resource_link and resource)")
        return
    }
    let raw_key = if is_v1(r) { "" } else { json_util.obj_str_or(doc, params_idx, "idempotencyKey", "") }
    if str.len(raw_key) > 255 {
        send_fail(id_json, CODE_INVALID_PARAMS, "idempotencyKey is longer than 255 characters")
        return
    }
    let key = if str.len(raw_key) > 0 { key_digest(sid, raw_key) } else { "" }
    if str.len(key) > 0 {
        let existing_mid = find_key(mut k, sid, key)
        if str.len(existing_mid) > 0 {
            send_reply(id_json, "{\"messageId\":" + json_util.quote(existing_mid) + "}")
            return
        }
    }
    let blocks_json = json_util.node_raw(doc, bi)
    if r.sessions[si].turn_id > 0 || k.scope_of(sid) >= 0 {
        r.sessions[si].held.push(HeldPrompt {
            id_json: util.str_clone(id_json),
            text: pt.text,
            blocks_json: blocks_json,
            key: key,
        })
        return
    }
    start_turn_for(mut k, mut r, si, id_json, pt.text, blocks_json, key)
}

// ---- Main Entry Point ----------------------------------------------------------

/// Serves ACP on stdin/stdout until stdin closes.
@cold
pub fn serve(mut k: kernel.Kernel) -> i64 with fs.Read + fs.Write {
    let perr = k.start_plane()
    if str.len(perr) > 0 {
        eprintln("oi rpc: " + perr)
        return 1
    }
    var r = new_rpc_state()
    let sub_id = k.subscribe()
    k.async_asker = true
    k.refresh_catalog_in_background()

    let inbox = Shared.new(Mutex.new(StdinInbox { lines: StrVec.new(), eof: false }))
    spawn_stdin_reader(take inbox.clone(), take k.queue.clone_handle())

    while true {
        // 1. Drain stdin lines
        var batch = StrVec.new()
        var at_eof = false
        var guard = inbox.get().lock()
        batch = util.clone_strvec(guard.get().lines)
        guard.get_mut().lines.clear()
        at_eof = guard.get().eof
        guard.unlock()

        var i: i64 = 0
        while i < batch.len() {
            handle_line(mut k, mut r, batch.get(i))
            i += 1
        }
        if at_eof {
            k.request_cancel()
            k.wait_idle_all(5000)
            k.unsubscribe(sub_id)
            return 0
        }

        // 2. Pump kernel and drain updates/asks/completed turns
        k.pump_smart(50)
        let upds = k.drain_updates(sub_id)
        var ui: i64 = 0
        while ui < upds.len() {
            handle_kernel_update(mut k, mut r, upds[ui])
            engine_types.release_update(upds[ui])
            ui += 1
        }
        dismiss_cancelled_asks(mut k, mut r)
        send_new_asks(mut k, mut r)
        finish_completed_turns(mut k, mut r)
        poll_pending_commands(mut k, mut r)
    }
    0
}

// ---- Unit Tests ----------------------------------------------------------------

test "rpc stop_reason, tool_kind, rfc3339, authMethodsV1, validateAuthenticate" {
    assert(str.eq(stop_reason("max_steps"), "max_turn_requests"))
    assert(str.eq(stop_reason("stop_sequence"), "end_turn"))
    assert(str.eq(stop_reason("cancelled"), "cancelled"))
    assert(str.eq(stop_reason("error"), "error"))
    assert(str.eq(stop_reason("stuck"), "_stuck"))
    assert(str.eq(stop_reason_v1("blocked"), "refusal"))
    assert(str.eq(stop_reason_v1("max_steps"), "max_turn_requests"))
    assert(str.eq(stop_reason_v1("cancelled"), "cancelled"))
    assert(str.eq(tool_kind("codemode"), "execute"))
    assert(str.eq(tool_kind("mcp__x"), "other"))
    assert(str.eq(rfc3339(1795996800 * 1_000_000_000), "2026-11-30T00:00:00Z"))

    // authMethodsV1 without terminal capability
    let d0 = json.parse("{\"fs\":{\"readTextFile\":false}}")
    let c0 = terminal_auth_caps_from_doc(d0, 0)
    assert(!c0.standard && !c0.meta)
    let a0 = json.parse(auth_methods_v1(c0, "/usr/local/bin/oi"))
    assert(a0.node_len(0) == 1)
    assert(str.eq(json_util.obj_str_or(a0, 1, "id", ""), "oi"))

    // authMethodsV1 with auth.terminal
    let d1 = json.parse("{\"auth\":{\"terminal\":true}}")
    let c1 = terminal_auth_caps_from_doc(d1, 0)
    assert(c1.standard && !c1.meta)
    let a1 = json.parse(auth_methods_v1(c1, "/usr/local/bin/oi"))
    assert(a1.node_len(0) == 3)

    // authMethodsV1 with _meta.terminal-auth
    let d2 = json.parse("{\"_meta\":{\"terminal-auth\":true}}")
    let c2 = terminal_auth_caps_from_doc(d2, 0)
    assert(!c2.standard && c2.meta)
    let a2_raw = auth_methods_v1(c2, "")
    assert(str.contains(a2_raw, "\"terminal-auth\""))
    assert(str.contains(a2_raw, "\"command\":\"oi\""))

    // validateAuthenticate
    assert(str.len(validate_authenticate(json.parse("{\"methodId\":\"oi\"}"), 0)) == 0)
    assert(str.len(validate_authenticate(json.parse("{}"), 0)) > 0)
    assert(str.len(validate_authenticate(json.parse("{\"methodId\":\"\"}"), 0)) > 0)
    assert(str.len(validate_authenticate(json.parse("{\"methodId\":123}"), 0)) > 0)
    assert(str.len(validate_authenticate(json.parse("{\"methodId\":\"none\"}"), 0)) > 0)
    assert(str.len(validate_authenticate(json.parse("{\"methodId\":\"login-codex\"}"), 0)) > 0)
    assert(str.len(validate_authenticate(json.parse("{\"methodId\":\"login-grok\"}"), 0)) > 0)
}
