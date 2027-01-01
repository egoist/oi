//! QuickJS & MCP Extension Plane: reversible handle-scoped plugin registry,
//! async hook chains (`before_model`, `before_tool`, `after_tool`, `user_prompt`,
//! `session_start`, `stop`, `notification`), Codemode, MCP supervisor, and
//! deferred `tool_search` discovery.
//!
//! Sits cleanly below `kernel.grace`: upward side effects (agent/command
//! registration, unload sweeps, host tool/fetch/llm calls, errors, notices,
//! store appends) flow through `drain_actions()`, and settled async plugin/hook/
//! codemode continuations flow through `drain_completions()`.

use std.str
use std.fs
use std.json
use std.crypto
use std.collections.{Dict}
use std.sync.{Shared, AtomicBool}
use util
use json_util
use config
use gate
use media
use store
use tools
use web
use shells
use commands
use scope
use engine_types
use plane.isolate
use plane.codemode
use plane.mcp

pub const HOOK_BEFORE_MODEL: i64 = 1
pub const HOOK_BEFORE_TOOL: i64  = 2
pub const HOOK_SESSION_START: i64 = 3
pub const HOOK_USER_PROMPT: i64  = 4
pub const HOOK_AFTER_TOOL: i64   = 5
pub const HOOK_STOP: i64         = 6
pub const HOOK_NOTIFICATION: i64 = 7

pub const AWAIT_TAG_PLUGIN_TOOL: i64 = 1
pub const AWAIT_TAG_HOOK_CHAIN: i64  = 2

pub const COMP_PLUGIN_TOOL: i64 = 1
pub const COMP_HOOK_CHAIN: i64  = 2
pub const COMP_CODEMODE: i64    = 3

pub const TOOL_SEARCH_SCHEMA: str =
    "{\"name\":\"tool_search\",\"description\":\"Find more tools: web_fetch and web_search, plugin and MCP tools are not loaded up front. Returns matching tools; they become callable on your next turn.\",\"input_schema\":{\"type\":\"object\",\"properties\":{\"query\":{\"type\":\"string\",\"description\":\"keywords, e.g. 'github issues' or 'database query'\"},\"limit\":{\"type\":\"integer\"}},\"required\":[\"query\"]}}"

pub const CODEMODE_INPUT_SCHEMA: str =
    "{\"type\":\"object\",\"properties\":{\"code\":{\"type\":\"string\",\"description\":\"body of an async function\"}},\"required\":[\"code\"]}"

pub const LIST_MCP_RESOURCES_SCHEMA: str =
    "{\"name\":\"list_mcp_resources\",\"description\":\"List the resources (files, records, docs) that MCP servers expose. Read one with read_mcp_resource.\",\"input_schema\":{\"type\":\"object\",\"properties\":{\"server\":{\"type\":\"string\",\"description\":\"one server (default: all)\"}}}}"

pub const READ_MCP_RESOURCE_SCHEMA: str =
    "{\"name\":\"read_mcp_resource\",\"description\":\"Read a resource from an MCP server by URI (see list_mcp_resources).\",\"input_schema\":{\"type\":\"object\",\"properties\":{\"server\":{\"type\":\"string\"},\"uri\":{\"type\":\"string\"}},\"required\":[\"server\",\"uri\"]}}"

@cold
pub fn parse_hook_kind(s: str) -> i64 {
    if str.eq(s, "before_model") { return HOOK_BEFORE_MODEL }
    if str.eq(s, "before_tool") { return HOOK_BEFORE_TOOL }
    if str.eq(s, "session_start") { return HOOK_SESSION_START }
    if str.eq(s, "user_prompt") { return HOOK_USER_PROMPT }
    if str.eq(s, "after_tool") { return HOOK_AFTER_TOOL }
    if str.eq(s, "stop") { return HOOK_STOP }
    if str.eq(s, "notification") { return HOOK_NOTIFICATION }
    0
}

pub struct ToolEntry {
    pub owner: i64,
    pub name: str,
    pub description: str,
    pub schema: str,
    pub deferred: bool,
    pub fn_ref: i64,
}

pub struct HookEntry {
    pub owner: i64,
    pub hook: i64,
    pub fn_ref: i64,
}

pub struct PromptEntry {
    pub owner: i64,
    pub id: str,
    pub text: str,
}

pub struct PluginInfo {
    pub owner: i64,
    pub iso_id: i64,
    pub name: str,
    pub path: str,
    pub sha: str,
}

pub struct FoundPlugin {
    pub path: str,
    pub explicit: bool,
}

struct HookChain {
    id: i64,
    active: bool,
    token: i64,
    is_before_model: bool,
    owners: Vec[i64],
    fn_refs: Vec[i64],
    idx: i64,
    payload_json: str,
    touched: bool,
}

struct PendingPluginTool {
    id: i64,
    active: bool,
    token: i64,
}

pub struct PlaneCompletion {
    pub kind: i64, // COMP_PLUGIN_TOOL | COMP_HOOK_CHAIN | COMP_CODEMODE
    pub token: i64,
    pub ok: bool,
    pub text: str,
}

pub struct Plane {
    pub infos: Vec[PluginInfo],
    pub tools: Vec[ToolEntry],
    pub hooks: Vec[HookEntry],
    pub prompts: Vec[PromptEntry],
    pub announced: StrVec,
    pub codemodes: codemode.Pool,
    pub mcp: mcp.Supervisor,
    pub next_owner: i64,
    pub next_req_id: i64,
    pub last_leak: i64,
    pub last_error: str,
    chains: Vec[HookChain],
    plugin_calls: Vec[PendingPluginTool],
    actions: Vec[engine_types.PlaneAction],
    completions: Vec[PlaneCompletion],
}

pub fn new_plane() -> Plane {
    Plane {
        infos: Vec[PluginInfo].new(),
        tools: Vec[ToolEntry].new(),
        hooks: Vec[HookEntry].new(),
        prompts: Vec[PromptEntry].new(),
        announced: StrVec.new(),
        codemodes: codemode.new_pool(),
        mcp: mcp.new_supervisor(),
        next_owner: 0,
        next_req_id: 1,
        last_leak: 0,
        last_error: "",
        chains: Vec[HookChain].new(),
        plugin_calls: Vec[PendingPluginTool].new(),
        actions: Vec[engine_types.PlaneAction].new(),
        completions: Vec[PlaneCompletion].new(),
    }
}

fn plugin_stem(path: str) -> str {
    let base = util.basename(path)
    if str.ends_with(base, ".js") && str.len(base) > 3 {
        return str.slice(base, 0, str.len(base) - 3)
    }
    base
}

fn found_enabled(f: FoundPlugin, cfg: config.Config) -> bool {
    if f.explicit { return true }
    cfg.plugin_is_enabled(plugin_stem(f.path))
}

fn core_reserved_tools() -> StrVec {
    var out = StrVec.new()
    out.push("read")
    out.push("write")
    out.push("edit")
    out.push("bash")
    out.push("bash_output")
    out.push("bash_kill")
    out.push("grep")
    out.push("glob")
    out.push("web_fetch")
    out.push("web_search")
    out.push("agent")
    out.push("tool_search")
    out.push("codemode")
    out.push("list_mcp_resources")
    out.push("read_mcp_resource")
    out
}

impl Plane {
    fn push_action(mut self, take act: engine_types.PlaneAction) {
        self.actions.push(take act)
    }

    pub fn drain_actions(mut self) -> Vec[engine_types.PlaneAction] {
        var out = Vec[engine_types.PlaneAction].new()
        var i: i64 = 0
        while i < self.actions.len() {
            let a = self.actions[i]
            out.push(engine_types.PlaneAction {
                kind: a.kind,
                req_id: a.req_id,
                owner: a.owner,
                origin: a.origin,
                scope_id: a.scope_id,
                sid: util.str_clone(a.sid),
                name: util.str_clone(a.name),
                text: util.str_clone(a.text),
                extra: util.str_clone(a.extra),
            })
            i += 1
        }
        self.actions.clear()
        out
    }

    pub fn drain_completions(mut self) -> Vec[PlaneCompletion] {
        var out = Vec[PlaneCompletion].new()
        var i: i64 = 0
        while i < self.completions.len() {
            let c = self.completions[i]
            out.push(PlaneCompletion {
                kind: c.kind,
                token: c.token,
                ok: c.ok,
                text: util.str_clone(c.text),
            })
            i += 1
        }
        self.completions.clear()
        out
    }

    pub fn sync_host_context(self, cfg: config.Config, cancel: scope.CancelToken) {
        var taken = core_reserved_tools()
        var i: i64 = 0
        while i < self.tools.len() {
            taken.push(self.tools[i].name)
            i += 1
        }
        isolate.set_host_context(cfg, cancel, taken)
    }

    pub fn iso_for_owner(self, owner: i64) -> i64 {
        var i: i64 = 0
        while i < self.infos.len() {
            if self.infos[i].owner == owner { return self.infos[i].iso_id }
            i += 1
        }
        0
    }

    pub fn load_mcp_config(mut self, env: Dict, cfg: config.Config) -> str with fs.Read {
        self.mcp.load_config(env, cfg)
    }

    pub fn plugin_paths(self, env: Dict, cfg: config.Config) -> Vec[FoundPlugin] with fs.Read {
        var out = Vec[FoundPlugin].new()
        var dirs = StrVec.new()
        dirs.push(util.path_join(util.config_home(env), "plugins"))
        dirs.push(util.path_join3(cfg.cwd, ".oi", "plugins"))

        var di: i64 = 0
        while di < dirs.len() {
            let dir = dirs.get(di)
            if fs.is_dir(dir) {
                let ents = fs.read_dir_entries(dir)
                var names = StrVec.new()
                var ei: i64 = 0
                while ei < ents.len() {
                    let nm = ents.name(ei)
                    if ents.kind(ei) != fs.ENTRY_DIR && str.ends_with(nm, ".js") {
                        names.push(nm)
                    }
                    ei += 1
                }
                util.sort_strvec(mut names)
                var ni: i64 = 0
                while ni < names.len() {
                    out.push(FoundPlugin { path: util.path_join(dir, names.get(ni)), explicit: false })
                    ni += 1
                }
            }
            di += 1
        }
        var fi: i64 = 0
        while fi < cfg.plugin_files.len() {
            let p = util.canonical_path(env, cfg.cwd, cfg.plugin_files.get(fi))
            out.push(FoundPlugin { path: p, explicit: true })
            fi += 1
        }
        out
    }

    /// Loads every enabled plugin from disk; returns count of failed plugins.
    pub fn load_all(mut self, env: Dict, cfg: config.Config, cancel: scope.CancelToken) -> i64 with fs.Read {
        if cfg.no_plugins { return 0 }
        let found = self.plugin_paths(env, cfg)
        var errs: i64 = 0
        var i: i64 = 0
        while i < found.len() {
            if found_enabled(found[i], cfg) {
                let err = self.load_file(cfg, cancel, found[i].path)
                if str.len(err) > 0 { errs += 1 }
            }
            i += 1
        }
        errs
    }

    @cold
    pub fn load_file(mut self, cfg: config.Config, cancel: scope.CancelToken, path: str) -> str with fs.Read {
        if !fs.exists(path) {
            let msg = "cannot read plugin " + path + ": file not found"
            self.push_action(engine_types.PlaneAction {
                kind: engine_types.ACT_EMIT_ERROR, req_id: 0, owner: 0, origin: 0, scope_id: 0,
                sid: "", name: "", text: msg, extra: "",
            })
            return "cannot read plugin"
        }
        let data = fs.read_text(path)
        self.load_source(cfg, cancel, plugin_stem(path), path, data)
    }

    /// Loads a plugin from source; failed load rolls back all effects cleanly.
    @cold
    pub fn load_source(
        mut self,
        cfg: config.Config,
        cancel: scope.CancelToken,
        name: str,
        path: str,
        src: str,
    ) -> str {
        self.sync_host_context(cfg, cancel)
        self.next_owner += 1
        let owner = self.next_owner
        let sha_full = crypto.sha256_str(src)
        let sha = if str.len(sha_full) >= 16 { str.slice(sha_full, 0, 16) } else { sha_full }

        let cr = isolate.create(isolate.KIND_PLUGIN, owner, name, cfg.plugin_mem_mb)
        if cr.iso_id <= 0 {
            let msg = "plugin " + name + " failed to load: " + cr.err
            self.last_error = msg
            self.push_action(engine_types.PlaneAction {
                kind: engine_types.ACT_EMIT_ERROR, req_id: 0, owner: owner, origin: 0, scope_id: 0,
                sid: "", name: "", text: util.str_clone(msg), extra: "",
            })
            return msg
        }

        self.infos.push(PluginInfo {
            owner: owner,
            iso_id: cr.iso_id,
            name: util.str_clone(name),
            path: util.str_clone(path),
            sha: sha,
        })

        let err = isolate.eval_script(cr.iso_id, src, name)
        self.consume_isolate_events()
        if str.len(err) > 0 {
            self.unload(owner)
            let msg = "plugin " + name + " failed to load: " + util.first_line(err, 300)
            self.last_error = msg
            self.push_action(engine_types.PlaneAction {
                kind: engine_types.ACT_EMIT_ERROR, req_id: 0, owner: owner, origin: 0, scope_id: 0,
                sid: "", name: "", text: util.str_clone(msg), extra: "",
            })
            return msg
        }
        ""
    }

    /// Deterministically sweeps every tool, hook, prompt, agent, and command owned by `owner`.
    @cold
    pub fn unload(mut self, owner: i64) {
        // Sweep tools
        var kept_tools = Vec[ToolEntry].new()
        var i: i64 = 0
        while i < self.tools.len() {
            let t = self.tools[i]
            if t.owner != owner {
                kept_tools.push(ToolEntry {
                    owner: t.owner,
                    name: util.str_clone(t.name),
                    description: util.str_clone(t.description),
                    schema: util.str_clone(t.schema),
                    deferred: t.deferred,
                    fn_ref: t.fn_ref,
                })
            }
            i += 1
        }
        self.tools = take kept_tools

        // Sweep hooks
        var kept_hooks = Vec[HookEntry].new()
        i = 0
        while i < self.hooks.len() {
            let h = self.hooks[i]
            if h.owner != owner {
                kept_hooks.push(HookEntry { owner: h.owner, hook: h.hook, fn_ref: h.fn_ref })
            }
            i += 1
        }
        self.hooks = take kept_hooks

        // Sweep prompts
        var kept_prompts = Vec[PromptEntry].new()
        i = 0
        while i < self.prompts.len() {
            let p = self.prompts[i]
            if p.owner != owner {
                kept_prompts.push(PromptEntry {
                    owner: p.owner,
                    id: util.str_clone(p.id),
                    text: util.str_clone(p.text),
                })
            }
            i += 1
        }
        self.prompts = take kept_prompts

        // Tell kernel to sweep owned agents & commands
        self.push_action(engine_types.PlaneAction {
            kind: engine_types.ACT_REMOVE_OWNED, req_id: 0, owner: owner, origin: 0, scope_id: 0,
            sid: "", name: "", text: "", extra: "",
        })

        // Destroy isolate & remove info
        var kept_infos = Vec[PluginInfo].new()
        i = 0
        while i < self.infos.len() {
            let info = self.infos[i]
            if info.owner == owner {
                self.last_leak = isolate.destroy(info.iso_id)
            } else {
                kept_infos.push(PluginInfo {
                    owner: info.owner,
                    iso_id: info.iso_id,
                    name: util.str_clone(info.name),
                    path: util.str_clone(info.path),
                    sha: util.str_clone(info.sha),
                })
            }
            i += 1
        }
        self.infos = take kept_infos
        let _ = self.consume_settlements()
    }

    @cold
    pub fn reload_all(
        mut self,
        env: Dict,
        cfg: config.Config,
        cancel: scope.CancelToken,
        sid: str,
    ) with fs.Read {
        let before = self.infos.len()
        while self.infos.len() > 0 {
            let last_owner = self.infos[self.infos.len() - 1].owner
            self.unload(last_owner)
        }
        let errs = self.load_all(env, cfg, cancel)
        let failed = if errs > 0 { ", " + str.from_i64(errs) + " failed" } else { "" }
        let msg = "reloaded plugins: " + str.from_i64(before) + " unloaded, " +
                  str.from_i64(self.infos.len()) + " loaded" + failed
        self.push_action(engine_types.PlaneAction {
            kind: engine_types.ACT_EMIT_NOTICE, req_id: 0, owner: 0, origin: 0, scope_id: 0,
            sid: util.str_clone(sid), name: "", text: msg, extra: "",
        })
        if str.len(sid) > 0 {
            self.push_action(engine_types.PlaneAction {
                kind: engine_types.ACT_STORE_APPEND, req_id: 0, owner: 0, origin: 0, scope_id: 0,
                sid: util.str_clone(sid), name: "plugin_reload", text: self.plugins_json(), extra: "",
            })
        }
    }

    @cold
    pub fn plugins_json(self) -> str {
        var sb = StringBuilder.new()
        sb.push_str("{\"plugins\":[")
        var i: i64 = 0
        while i < self.infos.len() {
            if i > 0 { sb.push_byte(44) }
            sb.push_str("{\"name\":")
            json_util.push_quoted(mut sb, self.infos[i].name)
            sb.push_str(",\"sha\":")
            json_util.push_quoted(mut sb, self.infos[i].sha)
            sb.push_byte(125)
            i += 1
        }
        sb.push_str("]}")
        sb.finish()
    }

    pub fn shutdown(mut self, env: Dict) with fs.Read {
        while self.infos.len() > 0 {
            let last_owner = self.infos[self.infos.len() - 1].owner
            self.unload(last_owner)
        }
        let finished = self.codemodes.deinit()
        var i: i64 = 0
        while i < finished.len() {
            self.completions.push(PlaneCompletion {
                kind: COMP_CODEMODE,
                token: finished[i].call_token,
                ok: finished[i].ok,
                text: util.str_clone(finished[i].text),
            })
            i += 1
        }
        self.mcp.shutdown(env)
    }

    // ---- Isolate event & settlement consumption --------------------------------

    fn consume_isolate_events(mut self) {
        let evs = isolate.drain_events()
        if evs.len() == 0 { return }
        self.consume_isolate_events_inner(evs)
    }

    @cold
    fn consume_isolate_events_inner(mut self, evs: Vec[isolate.HostEvent]) {
        var i: i64 = 0
        while i < evs.len() {
            let e = evs[i]
            if e.kind == isolate.EV_NOTICE {
                self.push_action(engine_types.PlaneAction {
                    kind: engine_types.ACT_EMIT_NOTICE, req_id: 0, owner: e.owner, origin: 0, scope_id: 0,
                    sid: "", name: "", text: util.str_clone(e.str_a), extra: "",
                })
            } else if e.kind == isolate.EV_REG_TOOL {
                self.tools.push(ToolEntry {
                    owner: e.owner,
                    name: util.str_clone(e.str_a),
                    description: util.str_clone(e.str_b),
                    schema: util.str_clone(e.str_c),
                    deferred: e.flag,
                    fn_ref: e.num,
                })
            } else if e.kind == isolate.EV_REG_HOOK {
                let hk = parse_hook_kind(e.str_a)
                if hk > 0 {
                    self.hooks.push(HookEntry { owner: e.owner, hook: hk, fn_ref: e.num })
                }
            } else if e.kind == isolate.EV_REG_PROMPT {
                var replaced = false
                var pi: i64 = 0
                while pi < self.prompts.len() {
                    if self.prompts[pi].owner == e.owner && str.eq(self.prompts[pi].id, e.str_a) {
                        self.prompts[pi].text = util.str_clone(e.str_b)
                        replaced = true
                        break
                    }
                    pi += 1
                }
                if !replaced {
                    self.prompts.push(PromptEntry {
                        owner: e.owner,
                        id: util.str_clone(e.str_a),
                        text: util.str_clone(e.str_b),
                    })
                }
            } else if e.kind == isolate.EV_REG_AGENT {
                self.push_action(engine_types.PlaneAction {
                    kind: engine_types.ACT_REGISTER_AGENT, req_id: 0, owner: e.owner, origin: 0, scope_id: 0,
                    sid: "", name: util.str_clone(e.str_a), text: util.str_clone(e.str_b), extra: "",
                })
            } else if e.kind == isolate.EV_REG_COMMAND {
                self.push_action(engine_types.PlaneAction {
                    kind: engine_types.ACT_REGISTER_COMMAND, req_id: 0, owner: e.owner, origin: 0, scope_id: 0,
                    sid: "", name: util.str_clone(e.str_a), text: util.str_clone(e.str_b), extra: "",
                })
            } else if e.kind == isolate.EV_HOST_TOOL {
                let orig = if e.flag { engine_types.ORIG_CODEMODE } else { engine_types.ORIG_PLUGIN }
                let sc_id = if e.flag { self.codemodes.scope_of_iso(e.iso_id) } else { 0 }
                self.push_action(engine_types.PlaneAction {
                    kind: engine_types.ACT_TOOL_CALL,
                    req_id: e.res_id,
                    owner: e.iso_id,
                    origin: orig,
                    scope_id: sc_id,
                    sid: util.str_clone(e.str_c),
                    name: util.str_clone(e.str_a),
                    text: util.str_clone(e.str_b),
                    extra: "",
                })
            } else if e.kind == isolate.EV_HOST_FETCH {
                self.push_action(engine_types.PlaneAction {
                    kind: engine_types.ACT_FETCH_CALL,
                    req_id: e.res_id,
                    owner: e.iso_id,
                    origin: engine_types.ORIG_PLUGIN,
                    scope_id: 0,
                    sid: "",
                    name: util.str_clone(e.str_a),
                    text: util.str_clone(e.str_b),
                    extra: "",
                })
            } else if e.kind == isolate.EV_HOST_LLM {
                self.push_action(engine_types.PlaneAction {
                    kind: engine_types.ACT_LLM_COMPLETE,
                    req_id: e.res_id,
                    owner: e.iso_id,
                    origin: engine_types.ORIG_PLUGIN,
                    scope_id: 0,
                    sid: "",
                    name: util.str_clone(e.str_a),
                    text: util.str_clone(e.str_b),
                    extra: "",
                })
            }
            i += 1
        }
    }

    fn consume_settlements(mut self) -> bool {
        let sets = isolate.drain_settlements()
        if sets.len() == 0 { return false }
        self.consume_settlements_inner(sets)
        true
    }

    @cold
    fn consume_settlements_inner(mut self, sets: Vec[isolate.AwaitSettlement]) {
        var i: i64 = 0
        while i < sets.len() {
            let s = sets[i]
            if s.tag == codemode.AWAIT_TAG_CODEMODE {
                let fc = self.codemodes.finish_by_id(s.id, s.ok, s.text)
                self.last_leak = fc.leaked
                if fc.call_token != 0 {
                    self.completions.push(PlaneCompletion {
                        kind: COMP_CODEMODE,
                        token: fc.call_token,
                        ok: fc.ok,
                        text: fc.text,
                    })
                }
            } else if s.tag == AWAIT_TAG_PLUGIN_TOOL {
                self.finish_plugin_tool_call(s.id, s.ok, s.text)
            } else if s.tag == AWAIT_TAG_HOOK_CHAIN {
                self.advance_hook_chain(s.id, s.ok, s.text)
            }
            i += 1
        }
    }

    @cold
    fn finish_plugin_tool_call(mut self, id: i64, ok: bool, text: str) {
        var token: i64 = 0
        var i: i64 = 0
        while i < self.plugin_calls.len() {
            if self.plugin_calls[i].active && self.plugin_calls[i].id == id {
                token = self.plugin_calls[i].token
                self.plugin_calls[i].active = false
                break
            }
            i += 1
        }
        if token == 0 { return }
        if !ok {
            self.completions.push(PlaneCompletion {
                kind: COMP_PLUGIN_TOOL, token: token, ok: false, text: "plugin tool threw: " + text,
            })
            return
        }
        // Normalise handler return: string | {content, is_error} | any JSON
        let doc = json.parse(text)
        if doc.is_valid() {
            let rk = doc.root_kind()
            if rk == json_util.J_STRING {
                self.completions.push(PlaneCompletion {
                    kind: COMP_PLUGIN_TOOL, token: token, ok: true, text: doc.node_str(0),
                })
                return
            }
            if rk == json_util.J_OBJECT {
                let ci = doc.obj_find(0, "content")
                if ci >= 0 {
                    let ctxt = if doc.node_kind(ci) == json_util.J_STRING {
                        doc.node_str(ci)
                    } else {
                        json_util.node_raw(doc, ci)
                    }
                    let is_err = json_util.obj_bool_or(doc, 0, "is_error", false)
                    self.completions.push(PlaneCompletion {
                        kind: COMP_PLUGIN_TOOL, token: token, ok: !is_err, text: ctxt,
                    })
                    return
                }
            }
        }
        self.completions.push(PlaneCompletion {
            kind: COMP_PLUGIN_TOOL, token: token, ok: true, text: util.str_clone(text),
        })
    }

    @cold
    fn step_hook_chain(mut self, ci: i64) {
        if ci < 0 || ci >= self.chains.len() || !self.chains[ci].active { return }
        let idx = self.chains[ci].idx
        if idx >= self.chains[ci].owners.len() {
            let token = self.chains[ci].token
            let is_bm = self.chains[ci].is_before_model
            let touched = self.chains[ci].touched
            let out_txt = if is_bm && !touched { "" } else { util.str_clone(self.chains[ci].payload_json) }
            self.chains[ci].active = false
            self.completions.push(PlaneCompletion {
                kind: COMP_HOOK_CHAIN, token: token, ok: true, text: out_txt,
            })
            return
        }
        let owner = self.chains[ci].owners[idx]
        let fn_ref = self.chains[ci].fn_refs[idx]
        let cid = self.chains[ci].id
        let payload = util.str_clone(self.chains[ci].payload_json)
        self.chains[ci].idx = idx + 1
        let iso_id = self.iso_for_owner(owner)
        isolate.invoke_fn(iso_id, fn_ref, payload, AWAIT_TAG_HOOK_CHAIN, cid, true)
    }

    @cold
    fn advance_hook_chain(mut self, id: i64, ok: bool, text: str) {
        var ci: i64 = -1
        var i: i64 = 0
        while i < self.chains.len() {
            if self.chains[i].active && self.chains[i].id == id {
                ci = i
                break
            }
            i += 1
        }
        if ci < 0 { return }
        if !ok {
            let token = self.chains[ci].token
            self.chains[ci].active = false
            self.completions.push(PlaneCompletion {
                kind: COMP_HOOK_CHAIN, token: token, ok: false, text: util.str_clone(text),
            })
            return
        }
        if str.len(text) > 0 {
            let pdoc = json.parse(text)
            if pdoc.is_valid() && pdoc.root_kind() == json_util.J_OBJECT {
                if pdoc.obj_find(0, "messages") >= 0 { self.chains[ci].touched = true }
                self.chains[ci].payload_json = json_util.obj_merge(self.chains[ci].payload_json, text)
            }
        }
        self.step_hook_chain(ci)
    }

    // ---- Tool resolution, schemas, hooks, prompts, and execution ---------------

    pub fn find_tool_idx(self, name: str) -> i64 {
        var i: i64 = 0
        while i < self.tools.len() {
            if str.eq(self.tools[i].name, name) { return i }
            i += 1
        }
        -1
    }

    pub fn has_hooks(self, kind: i64) -> bool {
        var i: i64 = 0
        while i < self.hooks.len() {
            if self.hooks[i].hook == kind { return true }
            i += 1
        }
        false
    }

    pub fn has_hook_name(self, event: str) -> bool {
        if self.hooks.len() == 0 { return false }
        let k = parse_hook_kind(event)
        if k == 0 { return false }
        self.has_hooks(k)
    }

    pub fn resolve(
        mut self,
        env: Dict,
        cfg: config.Config,
        name: str,
        who: engine_types.SessionRef,
    ) -> engine_types.ResolvedTool with fs.Read {
        let notice = self.mcp.ensure_project(env, cfg, who.cwd)
        if str.len(notice) > 0 {
            self.push_action(engine_types.PlaneAction {
                kind: engine_types.ACT_EMIT_NOTICE, req_id: 0, owner: 0, origin: 0, scope_id: 0,
                sid: "", name: "", text: notice, extra: "",
            })
        }
        if str.eq(name, "tool_search") {
            return engine_types.ResolvedTool {
                kind: engine_types.TOOL_META, class: gate.CLASS_META, name: util.str_clone(name),
                plugin_tool: -1, mcp_server: "", mcp_tool: "", taint: false, envelope: false,
            }
        }
        if str.eq(name, "codemode") {
            return engine_types.ResolvedTool {
                kind: engine_types.TOOL_META, class: gate.CLASS_META, name: util.str_clone(name),
                plugin_tool: -1, mcp_server: "", mcp_tool: "", taint: true, envelope: false,
            }
        }
        if self.mcp.any_for(who) {
            if str.eq(name, "list_mcp_resources") {
                return engine_types.ResolvedTool {
                    kind: engine_types.TOOL_META, class: gate.CLASS_META, name: util.str_clone(name),
                    plugin_tool: -1, mcp_server: "", mcp_tool: "", taint: true, envelope: false,
                }
            }
            if str.eq(name, "read_mcp_resource") {
                return engine_types.ResolvedTool {
                    kind: engine_types.TOOL_META, class: gate.CLASS_META, name: util.str_clone(name),
                    plugin_tool: -1, mcp_server: "", mcp_tool: "", taint: true, envelope: true,
                }
            }
        }
        let pi = self.find_tool_idx(name)
        if pi >= 0 {
            return engine_types.ResolvedTool {
                kind: engine_types.TOOL_PLUGIN, class: gate.CLASS_PLUGIN, name: util.str_clone(name),
                plugin_tool: pi, mcp_server: "", mcp_tool: "", taint: true, envelope: false,
            }
        }
        let sp = mcp.split_name(name)
        if sp.ok && self.mcp.find_server_for(sp.server, who) >= 0 {
            return engine_types.ResolvedTool {
                kind: engine_types.TOOL_MCP, class: gate.CLASS_REMOTE, name: util.str_clone(name),
                plugin_tool: -1, mcp_server: sp.server, mcp_tool: sp.tool, taint: true, envelope: true,
            }
        }
        engine_types.ResolvedTool {
            kind: engine_types.TOOL_UNKNOWN, class: gate.CLASS_READ, name: util.str_clone(name),
            plugin_tool: -1, mcp_server: "", mcp_tool: "", taint: false, envelope: false,
        }
    }

    pub fn tool_schema(
        mut self,
        env: Dict,
        cfg: config.Config,
        mut st: store.Store,
        name: str,
        who: engine_types.SessionRef,
    ) -> str with fs.Read {
        let _ = self.mcp.ensure_project(env, cfg, who.cwd)
        if str.eq(name, "tool_search") {
            let d = json.parse(TOOL_SEARCH_SCHEMA)
            return json_util.node_raw(d, d.obj_find(0, "input_schema"))
        }
        if str.eq(name, "codemode") { return CODEMODE_INPUT_SCHEMA }
        if self.mcp.any_for(who) {
            if str.eq(name, "list_mcp_resources") {
                let d = json.parse(LIST_MCP_RESOURCES_SCHEMA)
                return json_util.node_raw(d, d.obj_find(0, "input_schema"))
            }
            if str.eq(name, "read_mcp_resource") {
                let d = json.parse(READ_MCP_RESOURCE_SCHEMA)
                return json_util.node_raw(d, d.obj_find(0, "input_schema"))
            }
        }
        let pi = self.find_tool_idx(name)
        if pi >= 0 {
            let d = json.parse(self.tools[pi].schema)
            if d.is_valid() && d.root_kind() == json_util.J_OBJECT {
                return util.str_clone(self.tools[pi].schema)
            }
            return ""
        }
        let row = self.mcp.lookup(mut st, name, who)
        if str.len(row.name) > 0 {
            let d = json.parse(row.schema)
            if d.is_valid() && d.root_kind() == json_util.J_OBJECT { return row.schema }
        }
        ""
    }

    @cold
    pub fn start_plugin_tool(
        mut self,
        name: str,
        input_json: str,
        sid: str,
        agent: str,
        call_id: str,
        token: i64,
    ) {
        let ti = self.find_tool_idx(name)
        if ti < 0 {
            self.completions.push(PlaneCompletion {
                kind: COMP_PLUGIN_TOOL, token: token, ok: false, text: "the plugin tool is no longer registered",
            })
            return
        }
        let owner = self.tools[ti].owner
        let fn_ref = self.tools[ti].fn_ref
        let iso_id = self.iso_for_owner(owner)
        let id = self.next_req_id
        self.next_req_id += 1
        self.plugin_calls.push(PendingPluginTool { id: id, active: true, token: token })

        var sb = StringBuilder.new()
        sb.push_str("{\"input\":")
        sb.push_str(if str.len(input_json) > 0 { input_json } else { "{}" })
        sb.push_str(",\"ctx\":{\"session_id\":")
        json_util.push_quoted(mut sb, sid)
        sb.push_str(",\"agent\":")
        json_util.push_quoted(mut sb, agent)
        sb.push_str(",\"call_id\":")
        json_util.push_quoted(mut sb, call_id)
        sb.push_str("}}")
        isolate.invoke_fn(iso_id, fn_ref, sb.finish(), AWAIT_TAG_PLUGIN_TOOL, id, true)
    }

    @cold
    pub fn start_codemode(
        mut self,
        cfg: config.Config,
        scope_id: i64,
        cancel: scope.CancelToken,
        input_json: str,
        token: i64,
    ) {
        let fc = self.codemodes.start(cfg, scope_id, cancel, input_json, token)
        if fc.call_token != 0 {
            self.last_leak = fc.leaked
            self.completions.push(PlaneCompletion {
                kind: COMP_CODEMODE, token: fc.call_token, ok: fc.ok, text: fc.text,
            })
        }
    }

    /// Starts an async hook chain (excluding `before_model`). Returns false if no hooks exist.
    pub fn start_hook(mut self, event: str, payload_json: str, token: i64) -> bool {
        if self.hooks.len() == 0 { return false }
        let kind = parse_hook_kind(event)
        if kind == 0 || kind == HOOK_BEFORE_MODEL || !self.has_hooks(kind) { return false }
        self.begin_chain(kind, payload_json, token, false)
        true
    }

    /// Starts async `before_model` hook chain. Returns false if no `before_model` hooks exist.
    pub fn start_transform_messages(mut self, sid: str, msgs_json: str, token: i64) -> bool {
        if self.hooks.len() == 0 || !self.has_hooks(HOOK_BEFORE_MODEL) { return false }
        let payload = "{\"session_id\":" + json_util.quote(sid) + ",\"messages\":" + msgs_json + "}"
        self.begin_chain(HOOK_BEFORE_MODEL, payload, token, true)
        true
    }

    @cold
    fn begin_chain(mut self, kind: i64, payload_json: str, token: i64, is_bm: bool) {
        var owners = Vec[i64].new()
        var fns = Vec[i64].new()
        var i: i64 = 0
        while i < self.hooks.len() {
            if self.hooks[i].hook == kind {
                owners.push(self.hooks[i].owner)
                fns.push(self.hooks[i].fn_ref)
            }
            i += 1
        }
        let cid = self.next_req_id
        self.next_req_id += 1
        let ci = self.chains.len()
        self.chains.push(HookChain {
            id: cid,
            active: true,
            token: token,
            is_before_model: is_bm,
            owners: take owners,
            fn_refs: take fns,
            idx: 0,
            payload_json: util.str_clone(payload_json),
            touched: false,
        })
        self.step_hook_chain(ci)
    }

    pub fn resolve_host_call(self, iso_id: i64, res_id: i64, ok: bool, text: str) {
        isolate.resolve_promise(iso_id, res_id, ok, text)
    }

    pub fn set_host_call_cancel(self, iso_id: i64, res_id: i64, cancel: scope.CancelToken) {
        isolate.set_resolver_cancel(iso_id, res_id, cancel)
    }

    pub fn pump(mut self, global_cancel: scope.CancelToken) {
        let now = util.mono_ms()
        var i: i64 = 0
        while i < self.infos.len() {
            isolate.fire_timers(self.infos[i].iso_id, now)
            i += 1
        }
        while true {
            var ran = false
            var j: i64 = 0
            while j < self.infos.len() {
                if isolate.drain_jobs(self.infos[j].iso_id) { ran = true }
                j += 1
            }
            if self.codemodes.drain() { ran = true }
            self.consume_isolate_events()
            let settled = self.consume_settlements()
            if !ran && !settled { break }
        }
        let timed_out = self.codemodes.check_deadlines(global_cancel)
        i = 0
        while i < timed_out.len() {
            self.last_leak = timed_out[i].leaked
            self.completions.push(PlaneCompletion {
                kind: COMP_CODEMODE,
                token: timed_out[i].call_token,
                ok: timed_out[i].ok,
                text: util.str_clone(timed_out[i].text),
            })
            i += 1
        }
        self.consume_isolate_events()
        let _ = self.consume_settlements()
    }

    pub fn pending(self) -> bool {
        if self.codemodes.pending() { return true }
        var i: i64 = 0
        while i < self.infos.len() {
            let iso = self.infos[i].iso_id
            if isolate.job_pending(iso) || isolate.one_shot_armed(iso) { return true }
            i += 1
        }
        false
    }

    pub fn next_timer(self) -> i64 {
        var best: i64 = 0
        var i: i64 = 0
        while i < self.infos.len() {
            let d = isolate.next_due(self.infos[i].iso_id)
            if d > 0 && (best == 0 || d < best) { best = d }
            i += 1
        }
        best
    }

    pub fn announce(mut self, mut st: store.Store, sid: str) {
        if self.infos.len() == 0 || str.len(sid) == 0 || util.strvec_contains(self.announced, sid) {
            return
        }
        self.announced.push(sid)
        let _ = st.append(sid, "plugin_load", self.plugins_json(), "", 0, 0, false)
    }

    pub fn extra_prompt(self) -> str {
        if self.prompts.len() == 0 { return "" }
        var sb = StringBuilder.new()
        var i: i64 = 0
        while i < self.prompts.len() {
            sb.push_str("\n\n")
            sb.push_str(self.prompts[i].text)
            i += 1
        }
        sb.finish()
    }

    /// Returns JSON objects (one per tool) for meta tools, non-deferred plugin tools,
    /// and `tools_activated` deferred tools (with `"_deferred":true`) in deterministic order.
    pub fn extra_tools_json(
        mut self,
        env: Dict,
        cfg: config.Config,
        mut st: store.Store,
        path: store.EventList,
        who: engine_types.SessionRef,
    ) -> StrVec with fs.Read {
        let _ = self.mcp.ensure_project(env, cfg, who.cwd)
        var out = StrVec.new()

        // 1. Meta tools: tool_search + codemode (dynamic mem/duration description)
        out.push(TOOL_SEARCH_SCHEMA)
        let dur = util.human_duration(cfg.codemode_ms)
        let cm_desc = "Run async JS in an isolated sandbox (no fs/net; " +
            str.from_i64(cfg.codemode_mem_mb) + " MB, " + dur +
            " wall clock incl. tools). Call tools via await tools.read({path}), tools.bash({command}), tools.call(name, input); returns text or throws. console.log and the return value come back. Use for loops, chaining, or filtering large outputs."
        out.push(tool_def_json("codemode", cm_desc, CODEMODE_INPUT_SCHEMA, false))

        // 2. Always-on (non-deferred) plugin tools sorted by name
        var base_names = StrVec.new()
        var i: i64 = 0
        while i < self.tools.len() {
            if !self.tools[i].deferred { base_names.push(self.tools[i].name) }
            i += 1
        }
        util.sort_strvec(mut base_names)
        i = 0
        while i < base_names.len() {
            let ti = self.find_tool_idx(base_names.get(i))
            if ti >= 0 {
                let t = self.tools[ti]
                out.push(tool_def_json(t.name, t.description, t.schema, false))
            }
            i += 1
        }

        // 3. Activated deferred tools from `tools_activated` events on path
        var act_names = StrVec.new()
        i = 0
        while i < path.len() {
            // Not `path.get(i)`: it copies every event's text, on every step
            if str.eq(path.kinds.get(i), "tools_activated") {
                let pay_text = path.payloads.get(i)
                let doc = json.parse(pay_text)
                if doc.is_valid() {
                    let ni = doc.obj_find(0, "names")
                    if ni >= 0 && doc.node_kind(ni) == json_util.J_ARRAY {
                        let ns = json_util.arr_strings(doc, ni)
                        var j: i64 = 0
                        while j < ns.len() {
                            let nm = ns.get(j)
                            if !util.strvec_contains(act_names, nm) { act_names.push(nm) }
                            j += 1
                        }
                    }
                }
            }
            i += 1
        }
        util.sort_strvec(mut act_names)

        let has_mcp = self.mcp.any_for(who)
        i = 0
        while i < act_names.len() {
            let nm = act_names.get(i)
            let def_core = deferred_core_schema(nm)
            if str.len(def_core) > 0 {
                out.push(json_util.obj_set_raw(def_core, "_deferred", "true"))
            } else if has_mcp && str.eq(nm, "list_mcp_resources") {
                out.push(json_util.obj_set_raw(LIST_MCP_RESOURCES_SCHEMA, "_deferred", "true"))
            } else if has_mcp && str.eq(nm, "read_mcp_resource") {
                out.push(json_util.obj_set_raw(READ_MCP_RESOURCE_SCHEMA, "_deferred", "true"))
            } else {
                let ti = self.find_tool_idx(nm)
                if ti >= 0 && self.tools[ti].deferred {
                    let t = self.tools[ti]
                    out.push(tool_def_json(t.name, t.description, t.schema, true))
                } else {
                    let row = self.mcp.lookup(mut st, nm, who)
                    if str.len(row.name) > 0 {
                        out.push(tool_def_json(nm, row.description, row.schema, true))
                    }
                }
            }
            i += 1
        }
        out
    }

    // ---- tool_search keyword scoring & activation ------------------------------

    @cold
    pub fn render_tool_search(
        self,
        mut st: store.Store,
        sid: str,
        who: engine_types.SessionRef,
        query: str,
        limit_in: i64,
        catalog_ok: bool,
        catalog_err: str,
    ) -> str {
        var limit = limit_in
        if limit < 1 { limit = 1 }
        if limit > 25 { limit = 25 }
        let qlow = str.to_lower(query)
        let terms = split_whitespace(qlow)

        var hit_names = StrVec.new()
        var hit_descs = StrVec.new()
        var hit_scores = Vec[i64].new()

        // Deferred core tools (web_fetch, web_search, bash_output, bash_kill)
        var dcore = StrVec.new()
        dcore.push("web_fetch")
        dcore.push("web_search")
        dcore.push("bash_output")
        dcore.push("bash_kill")
        var i: i64 = 0
        while i < dcore.len() {
            let nm = dcore.get(i)
            let sch = deferred_core_schema(nm)
            if str.len(sch) > 0 {
                let d = json.parse(sch)
                let desc = if d.is_valid() { d.obj_get_str(0, "description") } else { "" }
                let sc = score_tool(terms, nm, desc)
                if sc > 0 || terms.len() == 0 {
                    hit_names.push(nm); hit_descs.push(desc); hit_scores.push(sc)
                }
            }
            i += 1
        }

        // MCP resource meta tools
        if self.mcp.any_for(who) {
            let d1 = json.parse(LIST_MCP_RESOURCES_SCHEMA)
            let desc1 = d1.obj_get_str(0, "description")
            let sc1 = score_tool(terms, "list_mcp_resources", desc1)
            if sc1 > 0 || terms.len() == 0 {
                hit_names.push("list_mcp_resources"); hit_descs.push(desc1); hit_scores.push(sc1)
            }
            let d2 = json.parse(READ_MCP_RESOURCE_SCHEMA)
            let desc2 = d2.obj_get_str(0, "description")
            let sc2 = score_tool(terms, "read_mcp_resource", desc2)
            if sc2 > 0 || terms.len() == 0 {
                hit_names.push("read_mcp_resource"); hit_descs.push(desc2); hit_scores.push(sc2)
            }
        }

        // Deferred plugin tools
        i = 0
        while i < self.tools.len() {
            if self.tools[i].deferred {
                let sc = score_tool(terms, self.tools[i].name, self.tools[i].description)
                if sc > 0 || terms.len() == 0 {
                    hit_names.push(self.tools[i].name)
                    hit_descs.push(self.tools[i].description)
                    hit_scores.push(sc)
                }
            }
            i += 1
        }

        // Cached MCP rows
        let rows = self.mcp.all_rows(mut st, who)
        i = 0
        while i < rows.len() {
            let full = "mcp__" + rows[i].server + "__" + rows[i].name
            let sc = score_tool(terms, full, rows[i].description)
            if sc > 0 || terms.len() == 0 {
                hit_names.push(full)
                hit_descs.push(rows[i].description)
                hit_scores.push(sc)
            }
            i += 1
        }

        // Insertion sort by (score desc, name asc)
        let n = hit_names.len()
        i = 1
        while i < n {
            let kn = hit_names.get(i)
            let kd = hit_descs.get(i)
            let ks = hit_scores[i]
            var j = i - 1
            while j >= 0 && (hit_scores[j] < ks || (hit_scores[j] == ks && str_cmp(hit_names.get(j), kn) > 0)) {
                hit_names.set(j + 1, hit_names.get(j))
                hit_descs.set(j + 1, hit_descs.get(j))
                hit_scores[j + 1] = hit_scores[j]
                j -= 1
            }
            hit_names.set(j + 1, kn)
            hit_descs.set(j + 1, kd)
            hit_scores[j + 1] = ks
            i += 1
        }

        var sb = StringBuilder.new()
        if !catalog_ok && str.len(catalog_err) > 0 {
            sb.push_str("note: ")
            sb.push_str(catalog_err)
            sb.push_byte(10)
        }
        if n == 0 {
            sb.push_str("No matching tools. Built-in tools (read, write, edit, bash, grep, glob, codemode) are always available.")
            return sb.finish()
        }
        let take_n = if n < limit { n } else { limit }
        var names_sb = StringBuilder.new()
        names_sb.push_str("{\"names\":[")
        i = 0
        while i < take_n {
            sb.push_str("- ")
            sb.push_str(hit_names.get(i))
            sb.push_str(": ")
            sb.push_str(util.first_line(hit_descs.get(i), 160))
            sb.push_byte(10)
            if i > 0 { names_sb.push_byte(44) }
            json_util.push_quoted(mut names_sb, hit_names.get(i))
            i += 1
        }
        names_sb.push_str("]}")
        sb.push_str("These tools are now loaded and callable on your next turn.")
        if str.len(sid) > 0 {
            let _ = st.append(sid, "tools_activated", names_sb.finish(), "", 0, 0, false)
        }
        sb.finish()
    }

    // ---- /plugins & oi doctor formatting ---------------------------------------

    @cold
    pub fn list_plugins(self, env: Dict, cfg: config.Config) -> str with fs.Read {
        let found = self.plugin_paths(env, cfg)
        var disabled: i64 = 0
        var i: i64 = 0
        while i < found.len() {
            if !found_enabled(found[i], cfg) { disabled += 1 }
            i += 1
        }
        if self.infos.len() == 0 && disabled == 0 {
            return "no plugins loaded (put .js files in .oi/plugins or pass --plugin)\n"
        }
        var sb = StringBuilder.new()
        i = 0
        while i < found.len() {
            if !found_enabled(found[i], cfg) {
                let nm = plugin_stem(found[i].path)
                sb.push_str("  -  ")
                sb.push_str(pad_right(nm, 18))
                sb.push_str(" disabled (plugins.")
                sb.push_str(nm)
                sb.push_str(".enabled)  ")
                sb.push_str(found[i].path)
                sb.push_byte(10)
            }
            i += 1
        }
        i = 0
        while i < self.infos.len() {
            let info = self.infos[i]
            let m = isolate.mem_usage(info.iso_id)
            var nt: i64 = 0
            var nh: i64 = 0
            var np: i64 = 0
            var j: i64 = 0
            while j < self.tools.len() { if self.tools[j].owner == info.owner { nt += 1 }; j += 1 }
            j = 0
            while j < self.hooks.len() { if self.hooks[j].owner == info.owner { nh += 1 }; j += 1 }
            j = 0
            while j < self.prompts.len() { if self.prompts[j].owner == info.owner { np += 1 }; j += 1 }
            sb.push_str("  #")
            sb.push_str(str.from_i64(info.owner))
            sb.push_str(" ")
            sb.push_str(pad_right(info.name, 18))
            sb.push_str(" sha ")
            sb.push_str(info.sha)
            sb.push_str("  ")
            sb.push_str(str.from_i64(nt))
            sb.push_str(" tools, ")
            sb.push_str(str.from_i64(nh))
            sb.push_str(" hooks, ")
            sb.push_str(str.from_i64(np))
            sb.push_str(" prompts  heap ")
            sb.push_str(str.from_i64(m.used / 1024))
            sb.push_str(" KiB (peak ")
            sb.push_str(str.from_i64(m.peak / 1024))
            sb.push_str(" / cap ")
            sb.push_str(str.from_i64(m.cap / (1024 * 1024)))
            sb.push_str(" MiB)  ")
            sb.push_str(info.path)
            sb.push_byte(10)
            i += 1
        }
        sb.finish()
    }

    @cold
    pub fn doctor(self) -> str {
        var sb = StringBuilder.new()
        sb.push_str("plugins     ")
        sb.push_str(str.from_i64(self.infos.len()))
        sb.push_str(" loaded\n")
        var i: i64 = 0
        while i < self.infos.len() {
            sb.push_str("            ")
            sb.push_str(self.infos[i].name)
            sb.push_str(" (")
            sb.push_str(self.infos[i].path)
            sb.push_str(")\n")
            i += 1
        }
        sb.push_str("mcp         ")
        sb.push_str(str.from_i64(self.mcp.servers.len()))
        sb.push_str(" server(s) configured\n")
        i = 0
        while i < self.mcp.servers.len() {
            let s = self.mcp.servers[i].spec
            sb.push_str("            ")
            sb.push_str(s.name)
            sb.push_str(": ")
            sb.push_str(if s.transport == mcp.TRANSPORT_HTTP { s.url } else { s.command })
            sb.push_byte(10)
            i += 1
        }
        sb.finish()
    }
}

// ---- Formatting helpers for MCP resources & prompts ----------------------------

@cold
pub fn render_resource_list(raw_json: str) -> str {
    let doc = json.parse(raw_json)
    if !doc.is_valid() { return util.str_clone(raw_json) }
    var sb = StringBuilder.new()
    var any = false
    let ri = doc.obj_find(0, "resources")
    if ri >= 0 && doc.node_kind(ri) == json_util.J_ARRAY {
        let end = doc.node_end(ri)
        var cur = ri + 1
        while cur < end {
            if doc.node_kind(cur) == json_util.J_OBJECT {
                any = true
                sb.push_str("- [")
                sb.push_str(doc.obj_get_str(cur, "server"))
                sb.push_str("] ")
                sb.push_str(doc.obj_get_str(cur, "uri"))
                let nm = doc.obj_get_str(cur, "name")
                if str.len(nm) > 0 { sb.push_str(" ("); sb.push_str(nm); sb.push_byte(41) }
                let mt = doc.obj_get_str(cur, "mimeType")
                if str.len(mt) > 0 { sb.push_byte(32); sb.push_str(mt) }
                let d = doc.obj_get_str(cur, "description")
                if str.len(d) > 0 { sb.push_str(": "); sb.push_str(util.first_line(d, 160)) }
                sb.push_byte(10)
            }
            cur = doc.node_next(cur)
        }
    }
    if !any { sb.push_str("No resources.\n") }
    let errs = doc.obj_get_str(0, "errors")
    if str.len(errs) > 0 {
        sb.push_str("note: ")
        sb.push_str(errs)
        sb.push_byte(10)
    }
    sb.finish()
}

pub struct PromptArgsResult {
    pub ok: bool,
    pub err: str,
    pub args_json: str,
}

@cold
pub fn map_mcp_prompt_args(prompts_list_json: str, server: str, prompt_name: str, raw_args: str) -> PromptArgsResult {
    let doc = json.parse(prompts_list_json)
    if !doc.is_valid() {
        return PromptArgsResult { ok: false, err: "invalid prompts/list answer", args_json: "{}" }
    }
    let pi = doc.obj_find(0, "prompts")
    var def_idx: i64 = -1
    if pi >= 0 && doc.node_kind(pi) == json_util.J_ARRAY {
        let end = doc.node_end(pi)
        var cur = pi + 1
        while cur < end {
            if doc.node_kind(cur) == json_util.J_OBJECT &&
               str.eq(doc.obj_get_str(cur, "server"), server) &&
               str.eq(doc.obj_get_str(cur, "name"), prompt_name) {
                def_idx = cur
                break
            }
            cur = doc.node_next(cur)
        }
    }
    if def_idx < 0 {
        return PromptArgsResult {
            ok: false,
            err: "MCP server " + server + " has no prompt \"" + prompt_name + "\"",
            args_json: "{}",
        }
    }
    var arg_keys = StrVec.new()
    var arg_vals = StrVec.new()
    let words = commands.split_words(raw_args)
    var pos = StrVec.new()
    var i: i64 = 0
    while i < words.len() {
        let w = words.get(i)
        let eq = str.find(w, "=")
        if eq > 0 {
            let k = str.slice(w, 0, eq)
            let v = str.slice(w, eq + 1, str.len(w))
            set_kv(mut arg_keys, mut arg_vals, k, v)
        } else {
            pos.push(w)
        }
        i += 1
    }
    var decl_names = StrVec.new()
    var decl_req = Vec[i64].new()
    let ai = doc.obj_find(def_idx, "arguments")
    if ai >= 0 && doc.node_kind(ai) == json_util.J_ARRAY {
        let aend = doc.node_end(ai)
        var ac = ai + 1
        while ac < aend {
            if doc.node_kind(ac) == json_util.J_OBJECT {
                decl_names.push(doc.obj_get_str(ac, "name"))
                decl_req.push(if json_util.obj_bool_or(doc, ac, "required", false) { 1 } else { 0 })
            }
            ac = doc.node_next(ac)
        }
    }
    var p_idx: i64 = 0
    i = 0
    while i < decl_names.len() {
        let an = decl_names.get(i)
        if !util.strvec_contains(arg_keys, an) && p_idx < pos.len() {
            if i == decl_names.len() - 1 {
                var rest = StrVec.new()
                while p_idx < pos.len() { rest.push(pos.get(p_idx)); p_idx += 1 }
                set_kv(mut arg_keys, mut arg_vals, an, util.join_strvec(rest, " "))
            } else {
                set_kv(mut arg_keys, mut arg_vals, an, pos.get(p_idx))
                p_idx += 1
            }
        }
        i += 1
    }
    i = 0
    while i < decl_names.len() {
        if decl_req[i] != 0 && !util.strvec_contains(arg_keys, decl_names.get(i)) {
            return PromptArgsResult {
                ok: false,
                err: "prompt " + prompt_name + " needs argument \"" + decl_names.get(i) + "\"",
                args_json: "{}",
            }
        }
        i += 1
    }
    var sb = StringBuilder.new()
    sb.push_byte(123)
    i = 0
    while i < arg_keys.len() {
        if i > 0 { sb.push_byte(44) }
        json_util.push_quoted(mut sb, arg_keys.get(i))
        sb.push_byte(58)
        json_util.push_quoted(mut sb, arg_vals.get(i))
        i += 1
    }
    sb.push_byte(125)
    PromptArgsResult { ok: true, err: "", args_json: sb.finish() }
}

@cold
pub fn format_mcp_prompt_expansion(server: str, prompt_name: str, get_prompt_json: str) -> str {
    let doc = json.parse(get_prompt_json)
    if !doc.is_valid() { return "" }
    var body = StringBuilder.new()
    var any = false
    let mi = doc.obj_find(0, "messages")
    if mi >= 0 && doc.node_kind(mi) == json_util.J_ARRAY {
        let end = doc.node_end(mi)
        var cur = mi + 1
        while cur < end {
            if doc.node_kind(cur) == json_util.J_OBJECT {
                if any { body.push_str("\n\n") }
                any = true
                if str.eq(doc.obj_get_str(cur, "role"), "assistant") { body.push_str("[assistant]\n") }
                body.push_str(doc.obj_get_str(cur, "text"))
            }
            cur = doc.node_next(cur)
        }
    }
    let framed = gate.taint_wrap("mcp:" + server, body.finish())
    let text = "<mcp-prompt server=\"" + server + "\" name=\"" + prompt_name + "\">\n" + framed +
               "\n</mcp-prompt>\nFollow this prompt from the " + server + " MCP server (it was requested by the user)."

    var blocks = StringBuilder.new()
    var has_blocks = false
    let ii = doc.obj_find(0, "images")
    if ii >= 0 && doc.node_kind(ii) == json_util.J_ARRAY {
        let iend = doc.node_end(ii)
        var ic = ii + 1
        while ic < iend {
            if doc.node_kind(ic) == json_util.J_OBJECT {
                let mt = doc.obj_get_str(ic, "media_type")
                let b64 = doc.obj_get_str(ic, "data")
                if str.len(mt) > 0 && str.len(b64) > 0 {
                    let att = media.from_base64_image(mt, b64)
                    if str.len(att.err) == 0 {
                        if has_blocks { blocks.push_byte(44) }
                        has_blocks = true
                        blocks.push_str(media.block_json(att))
                    }
                }
            }
            ic = doc.node_next(ic)
        }
    }
    var sb = StringBuilder.new()
    sb.push_str("{\"text\":")
    json_util.push_quoted(mut sb, text)
    sb.push_str(",\"source\":\"mcp_prompt\"")
    if has_blocks {
        sb.push_str(",\"blocks\":[")
        sb.push_str(blocks.finish())
        sb.push_byte(93)
    }
    sb.push_byte(125)
    sb.finish()
}

@cold
pub fn render_mcp_commands_json(prompts_list_json: str) -> str {
    let doc = json.parse(prompts_list_json)
    var sb = StringBuilder.new()
    sb.push_str("{\"commands\":[")
    if doc.is_valid() {
        let pi = doc.obj_find(0, "prompts")
        if pi >= 0 && doc.node_kind(pi) == json_util.J_ARRAY {
            let end = doc.node_end(pi)
            var cur = pi + 1
            var i: i64 = 0
            while cur < end {
                if doc.node_kind(cur) == json_util.J_OBJECT {
                    var hint = StringBuilder.new()
                    let ai = doc.obj_find(cur, "arguments")
                    if ai >= 0 && doc.node_kind(ai) == json_util.J_ARRAY {
                        let aend = doc.node_end(ai)
                        var ac = ai + 1
                        var j: i64 = 0
                        while ac < aend {
                            if doc.node_kind(ac) == json_util.J_OBJECT {
                                if j > 0 { hint.push_byte(32) }
                                let req = json_util.obj_bool_or(doc, ac, "required", false)
                                hint.push_str(if req { "<" } else { "[" })
                                hint.push_str(doc.obj_get_str(ac, "name"))
                                hint.push_str(if req { ">" } else { "]" })
                                j += 1
                            }
                            ac = doc.node_next(ac)
                        }
                    }
                    let full = "mcp__" + doc.obj_get_str(cur, "server") + "__" + doc.obj_get_str(cur, "name")
                    if i > 0 { sb.push_byte(44) }
                    sb.push_str("{\"name\":")
                    json_util.push_quoted(mut sb, full)
                    sb.push_str(",\"description\":")
                    json_util.push_quoted(mut sb, doc.obj_get_str(cur, "description"))
                    sb.push_str(",\"argument_hint\":")
                    json_util.push_quoted(mut sb, hint.finish())
                    sb.push_byte(125)
                    i += 1
                }
                cur = doc.node_next(cur)
            }
        }
    }
    sb.push_str("]}")
    sb.finish()
}

// ---- Private helpers -----------------------------------------------------------

fn set_kv(mut ks: StrVec, mut vs: StrVec, k: str, v: str) {
    var i: i64 = 0
    while i < ks.len() {
        if str.eq(ks.get(i), k) { vs.set(i, v); return }
        i += 1
    }
    ks.push(k)
    vs.push(v)
}

fn tool_def_json(name: str, description: str, schema_raw: str, deferred: bool) -> str {
    let sd = json.parse(schema_raw)
    let s = if sd.is_valid() && sd.root_kind() == json_util.J_OBJECT { schema_raw } else { isolate.DEFAULT_SCHEMA }
    var sb = StringBuilder.new()
    sb.push_str("{\"name\":")
    json_util.push_quoted(mut sb, name)
    sb.push_str(",\"description\":")
    json_util.push_quoted(mut sb, description)
    sb.push_str(",\"input_schema\":")
    sb.push_str(s)
    if deferred { sb.push_str(",\"_deferred\":true") }
    sb.push_byte(125)
    sb.finish()
}

fn str_cmp(a: str, b: str) -> i64 {
    let na = str.len(a)
    let nb = str.len(b)
    let n = if na < nb { na } else { nb }
    var i: i64 = 0
    while i < n {
        let ca = str.byte_at(a, i)
        let cb = str.byte_at(b, i)
        if ca != cb { return ca - cb }
        i += 1
    }
    na - nb
}

fn deferred_core_schema(name: str) -> str {
    if str.eq(name, "web_fetch") { return web.FETCH_SCHEMA }
    if str.eq(name, "web_search") { return web.SEARCH_SCHEMA }
    if str.eq(name, "bash_output") { return shells.OUTPUT_SCHEMA }
    if str.eq(name, "bash_kill") { return shells.KILL_SCHEMA }
    ""
}

fn split_whitespace(s: str) -> StrVec {
    var out = StrVec.new()
    let n = str.len(s)
    var i: i64 = 0
    while i < n {
        while i < n && util.is_ascii_space(str.byte_at(s, i)) { i += 1 }
        let start = i
        while i < n && !util.is_ascii_space(str.byte_at(s, i)) { i += 1 }
        if i > start { out.push(str.slice(s, start, i)) }
    }
    out
}

fn score_tool(terms: StrVec, name: str, desc: str) -> i64 {
    let nl = str.to_lower(name)
    let dl = str.to_lower(desc)
    var sc: i64 = 0
    var i: i64 = 0
    while i < terms.len() {
        let t = terms.get(i)
        if str.find(nl, t) >= 0 { sc += 3 }
        if str.find(dl, t) >= 0 { sc += 1 }
        i += 1
    }
    sc
}

fn pad_right(s: str, width: i64) -> str {
    var sb = StringBuilder.new()
    sb.push_str(s)
    var n = str.len(s)
    while n < width { sb.push_byte(32); n += 1 }
    sb.finish()
}

// ---- Tests ---------------------------------------------------------------------

test "plane plugin unload is total, hooks chain async, tool_search activates, codemode runs" {
    let env = Dict.new()
    var cfg = config.defaults(env)
    cfg.cwd = "/tmp"
    let cancel = scope.CancelToken.new(Shared[AtomicBool].new(AtomicBool.new(false)))
    var st = store.open(":memory:")
    defer { st.close() }
    let sid = st.create_session("/tmp", "", "", "", "main", "", "")

    var p = new_plane()
    let src =
        "oi.registerTool({name:'t1', description:'alpha tool', input_schema:{type:'object'}}, async (inp) => ({content:'val:' + inp.x, is_error:false}));\n" +
        "oi.registerTool({name:'t2', description:'github issues search', deferred:true}, () => 'ok');\n" +
        "oi.on('before_tool', (ev) => ({extra: (ev.extra || '') + 'A'}));\n" +
        "oi.on('before_tool', async (ev) => ({extra: ev.extra + 'B'}));\n" +
        "oi.on('before_model', () => {});\n" +
        "oi.registerPrompt('p', 'prompt section');\n" +
        "globalThis.big = 'x'.repeat(200000);\n"
    let err = p.load_source(cfg, cancel, "fixture", "<test>", src)
    assert(str.len(err) == 0)
    assert(p.tools.len() == 2 && p.hooks.len() == 3 && p.prompts.len() == 1)
    assert(str.contains(p.extra_prompt(), "prompt section"))

    // 1. Plugin tool call roundtrip
    let _ = p.drain_actions()
    p.start_plugin_tool("t1", "{\"x\":7}", sid, "main", "c1", 101)
    p.pump(cancel)
    let comps = p.drain_completions()
    assert(comps.len() == 1 && comps[0].kind == COMP_PLUGIN_TOOL && comps[0].token == 101 && comps[0].ok)
    assert(str.eq(comps[0].text, "val:7"))

    // 2. Async hook chain order (A then B) + untouched before_model returns ""
    assert(p.start_hook("before_tool", "{\"tool\":\"read\"}", 102))
    p.pump(cancel)
    let hcomps = p.drain_completions()
    assert(hcomps.len() == 1 && hcomps[0].token == 102 && hcomps[0].ok)
    let hdoc = json.parse(hcomps[0].text)
    assert(str.eq(hdoc.obj_get_str(0, "extra"), "AB"))

    assert(p.start_transform_messages(sid, "[]", 103))
    p.pump(cancel)
    let bm = p.drain_completions()
    assert(bm.len() == 1 && bm[0].token == 103 && bm[0].ok && str.len(bm[0].text) == 0)

    // 3. tool_search scores & activates t2 into extra_tools_json
    let who = engine_types.SessionRef { sid: sid, cwd: "/tmp" }
    let sres = p.render_tool_search(mut st, sid, who, "github issues", 5, true, "")
    assert(str.contains(sres, "- t2: github issues search"))
    let et = p.extra_tools_json(env, cfg, mut st, st.head_path(sid), who)
    var saw_t1 = false
    var saw_t2_def = false
    var i: i64 = 0
    while i < et.len() {
        let s = et.get(i)
        if str.contains(s, "\"name\":\"t1\"") { saw_t1 = true }
        if str.contains(s, "\"name\":\"t2\"") && str.contains(s, "\"_deferred\":true") { saw_t2_def = true }
        i += 1
    }
    assert(saw_t1 && saw_t2_def)

    // 4. Codemode runs & completes via plane.pump
    p.start_codemode(cfg, 1, cancel, "{\"code\":\"console.log('cm'); return 'done';\"}", 104)
    p.pump(cancel)
    let cmc = p.drain_completions()
    assert(cmc.len() == 1 && cmc[0].kind == COMP_CODEMODE && cmc[0].token == 104 && cmc[0].ok)
    assert(str.contains(cmc[0].text, "cm\n") && str.contains(cmc[0].text, "→ \"done\""))
    assert(p.last_leak == 0)

    // 5. Deterministic unload leaves 0 tools, 0 hooks, 0 prompts, 0 leaked bytes
    let h0 = p.infos[0].owner
    p.unload(h0)
    assert(p.tools.len() == 0 && p.hooks.len() == 0 && p.prompts.len() == 0 && p.infos.len() == 0)
    assert(p.last_leak == 0)
    assert(p.resolve(env, cfg, "t1", who).kind == engine_types.TOOL_UNKNOWN)
    p.shutdown(env)
}
