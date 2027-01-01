//! The interactive session shared by the line mode and the full-screen UI:
//! slash-command registry with argument pickers, fuzzy matching, and running
//! slash commands against the `Kernel`.

use std.str
use std.fs
use std.sys
use std.json
use std.thread
use std.sync.{Mutex, Shared}
use std.collections.{Dict}
use util
use json_util
use config
use catalog
use secrets
use sandbox
use llm
use oauth
use subscription
use commands
use checkpoint
use rewind
use engine_types
use kernel
use cli.commands as cli_cmds

// ---- Command Registry ----------------------------------------------------------

pub const PICKER_NONE: i64     = 0
pub const PICKER_SESSION: i64  = 1
pub const PICKER_PROVIDER: i64 = 2
pub const PICKER_LOGIN: i64    = 3
pub const PICKER_LOGOUT: i64   = 4
pub const PICKER_MODEL: i64    = 5
pub const PICKER_EFFORT: i64   = 6
pub const PICKER_MODE: i64     = 7
pub const PICKER_EVENT: i64    = 8

pub struct Choice {
    pub label: str,
    pub desc: str,
    pub current: bool,
}

pub fn clone_choice(c: Choice) -> Choice {
    Choice { label: util.str_clone(c.label), desc: util.str_clone(c.desc), current: c.current }
}

pub struct ReplCommand {
    pub name: str,
    pub aliases: str, // comma-separated
    pub args: str,
    pub desc: str,
    pub noun: str,
    pub picker: i64,
}

pub fn all_commands() -> Vec[ReplCommand] {
    var out: Vec[ReplCommand] = Vec.new()
    out.push(ReplCommand { name: "help",     aliases: "",        args: "",                       desc: "Show commands and keyboard shortcuts",                                         noun: "",                         picker: PICKER_NONE })
    out.push(ReplCommand { name: "new",      aliases: "clear",   args: "",                       desc: "Start a fresh session",                                                        noun: "",                         picker: PICKER_NONE })
    out.push(ReplCommand { name: "resume",   aliases: "",        args: "[session]",              desc: "Resume a session from this directory",                                         noun: "Sessions",                 picker: PICKER_SESSION })
    out.push(ReplCommand { name: "provider", aliases: "",        args: "[provider]",             desc: "Choose a provider and connect it with an API key",                             noun: "Providers",                picker: PICKER_PROVIDER })
    out.push(ReplCommand { name: "login",    aliases: "",        args: "[codex|grok]",           desc: "Sign in with a ChatGPT or SuperGrok subscription",                             noun: "Subscriptions",            picker: PICKER_LOGIN })
    out.push(ReplCommand { name: "logout",   aliases: "",        args: "[provider]",             desc: "Sign out of a subscription, or remove a provider's stored key",                noun: "Sign-ins and stored keys", picker: PICKER_LOGOUT })
    out.push(ReplCommand { name: "usage",    aliases: "",        args: "[codex]",                desc: "Show your subscription's usage limits",                                        noun: "",                         picker: PICKER_NONE })
    out.push(ReplCommand { name: "model",    aliases: "",        args: "[provider/model]",       desc: "Choose a model, or pass provider/model",                                       noun: "Models",                   picker: PICKER_MODEL })
    out.push(ReplCommand { name: "effort",   aliases: "",        args: "[level]",                desc: "Set the reasoning effort for the current model",                               noun: "Effort levels",            picker: PICKER_EFFORT })
    out.push(ReplCommand { name: "fast",     aliases: "",        args: "[on|off]",               desc: "Toggle fast mode: faster output at premium pricing, where the model has it",   noun: "",                         picker: PICKER_NONE })
    out.push(ReplCommand { name: "mode",     aliases: "",        args: "[ask|auto|yolo|read-only]", desc: "Set the permission mode",                                                   noun: "Permission modes",         picker: PICKER_MODE })
    out.push(ReplCommand { name: "status",   aliases: "session", args: "",                       desc: "Show the session, model, permissions and sandbox",                             noun: "",                         picker: PICKER_NONE })
    out.push(ReplCommand { name: "tree",     aliases: "",        args: "",                       desc: "Show this session's event tree",                                               noun: "",                         picker: PICKER_NONE })
    out.push(ReplCommand { name: "rewind",   aliases: "",        args: "<event>",                desc: "Move the head back; the next message branches from there",                     noun: "Events",                   picker: PICKER_EVENT })
    out.push(ReplCommand { name: "tools",    aliases: "",        args: "",                       desc: "List the tools the model can see right now",                                   noun: "",                         picker: PICKER_NONE })
    out.push(ReplCommand { name: "plugins",  aliases: "",        args: "",                       desc: "List loaded plugins",                                                          noun: "",                         picker: PICKER_NONE })
    out.push(ReplCommand { name: "agents",   aliases: "",        args: "[stop <id|all>]",        desc: "List sub-agent types and this session's sub-agents, or stop running ones",     noun: "",                         picker: PICKER_NONE })
    out.push(ReplCommand { name: "reload",   aliases: "",        args: "",                       desc: "Hot-reload plugins, agent profiles, commands and skills",                      noun: "",                         picker: PICKER_NONE })
    out.push(ReplCommand { name: "shells",   aliases: "",        args: "[kill <id>]",            desc: "List background shells, or stop one",                                          noun: "",                         picker: PICKER_NONE })
    out.push(ReplCommand { name: "skills",   aliases: "",        args: "",                       desc: "List installed skills (run one with /<name>)",                                 noun: "",                         picker: PICKER_NONE })
    out.push(ReplCommand { name: "exit",     aliases: "quit",    args: "",                       desc: "Exit oi",                                                                      noun: "",                         picker: PICKER_NONE })
    out
}

pub fn find_command_idx(list: Vec[ReplCommand], name: str) -> i64 {
    var i: i64 = 0
    while i < list.len() {
        if str.eq(list[i].name, name) { return i }
        if str.len(list[i].aliases) > 0 {
            let als = str.split(list[i].aliases, ",")
            var ai: i64 = 0
            while ai < als.len() {
                if str.eq(als.get(ai), name) { return i }
                ai += 1
            }
        }
        i += 1
    }
    -1
}

pub fn find_command_name(name: str) -> str {
    let list = all_commands()
    let idx = find_command_idx(list, name)
    if idx >= 0 { util.str_clone(list[idx].name) } else { "" }
}

pub fn is_kernel_command(k: kernel.Kernel, line: str) -> bool {
    let sp = commands.split(line)
    if str.len(sp.name) == 0 { return false }
    commands.is_builtin(sp.name) ||
        k.commands.find_idx(sp.name) >= 0 ||
        k.skills.find_idx(sp.name) >= 0 ||
        (str.starts_with(sp.name, "mcp__") && k.plane_started)
}

pub const HELP_KEYS: str =
    "\n  enter              send \u{00b7} alt+enter, ctrl+j, or \\ then enter for a newline" +
    "\n  /                  command menu: type to filter, \u{2191}\u{2193} move, tab complete, enter run" +
    "\n  \u{2191} \u{2193}                move between lines, then through earlier prompts" +
    "\n  pgup pgdn, wheel   scroll the conversation          ctrl+o   full tool output and thinking" +
    "\n  shift+tab          cycle the permission mode: ask \u{2192} auto \u{2192} read-only" +
    "\n  ctrl+c             clear the draft \u{00b7} cancel a running turn \u{00b7} twice to exit" +
    "\n  esc esc            clear the draft, or cancel a running turn" +
    "\n  ctrl+d             exit             ctrl+l   redraw             ctrl+z   suspend (not on Windows)" +
    "\n  typing during a turn queues the prompt for when it ends"

fn effort_desc(level: str) -> str {
    if str.eq(level, "none") { return "No reasoning" }
    if str.eq(level, "minimal") { return "Barely any reasoning" }
    if str.eq(level, "low") { return "Fast, light reasoning" }
    if str.eq(level, "medium") { return "Balanced" }
    if str.eq(level, "high") { return "Thorough (oi default)" }
    if str.eq(level, "xhigh") { return "More thorough, slower" }
    if str.eq(level, "max") { return "Most reasoning, slowest" }
    ""
}

pub fn home_path(env: Dict, p: str) -> str {
    let home = util.home_dir(env)
    if str.len(home) > 0 && str.starts_with(p, home) {
        return "~" + str.slice(p, str.len(home), str.len(p))
    }
    util.str_clone(p)
}

fn pad_right(s: str, width: i64) -> str {
    let n = str.len(s)
    if n >= width { return util.str_clone(s) }
    var sb = StringBuilder.with_capacity(width)
    sb.push_str(s)
    var i = n
    while i < width { sb.push_byte(32); i += 1 }
    sb.finish()
}

// ---- Async Login State ---------------------------------------------------------

struct LoginSlot {
    done: bool,
    ok: bool,
    kind: i64,
    text: str,
}

// ---- Session -------------------------------------------------------------------

pub const MCP_IDLE: i64     = 0
pub const MCP_FETCHING: i64 = 1
pub const MCP_DONE: i64     = 2

pub struct RunResult {
    pub quit: bool,
    pub output: str,
}

pub struct Session {
    pub sid: str,
    pub need_key: str,
    pub next_draft: str,
    pub keyed: StrVec,
    pub keyed_at: i64,
    pub mcp_commands: Vec[Choice],
    pub mcp_state: i64,
    pub login_active: bool,
    login_slot: Shared[Mutex[LoginSlot]],
}

impl Session {
    pub fn new(sid: str) -> Session {
        Session {
            sid: util.str_clone(sid),
            need_key: "",
            next_draft: "",
            keyed: StrVec.new(),
            keyed_at: 0,
            mcp_commands: Vec.new(),
            mcp_state: MCP_IDLE,
            login_active: false,
            login_slot: Shared.new(Mutex.new(LoginSlot { done: false, ok: false, kind: subscription.KIND_NONE, text: "" })),
        }
    }

    pub fn set_sid(mut self, sid: str) {
        self.sid = util.str_clone(sid)
    }

    pub fn keychain_cached(mut self, env: Dict) -> StrVec with fs.Read {
        let now = util.mono_ms()
        if self.keyed_at == 0 || now - self.keyed_at > 10_000 {
            self.keyed = secrets.keychain_accounts(env)
            self.keyed_at = now
        }
        util.clone_strvec(self.keyed)
    }

    pub fn keychain_invalidate(mut self) {
        self.keyed_at = 0
    }

    pub fn take_need_key(mut self) -> str {
        let v = util.str_clone(self.need_key)
        self.need_key = ""
        v
    }

    pub fn take_next_draft(mut self) -> str {
        let v = util.str_clone(self.next_draft)
        self.next_draft = ""
        v
    }

    pub fn fetch_mcp_commands(mut self, mut k: kernel.Kernel) with fs.Read + fs.Write {
        if !k.plane_started {
            self.mcp_state = MCP_DONE
            return
        }
        self.mcp_state = MCP_FETCHING
        k.start_mcp_commands_async(engine_types.SessionRef { sid: util.str_clone(self.sid), cwd: util.str_clone(k.cfg.cwd) })
    }

    pub fn poll_background(mut self, mut k: kernel.Kernel) with fs.Read + fs.Write {
        if self.mcp_state == MCP_FETCHING && k.mcp_commands_ready() {
            self.mcp_state = MCP_DONE
            let raw = k.take_mcp_commands()
            let doc = json.parse(raw)
            if doc.is_valid() && doc.root_kind() == json_util.J_OBJECT {
                let ci = doc.obj_find(0, "commands")
                if ci >= 0 && doc.node_kind(ci) == json_util.J_ARRAY {
                    self.mcp_commands.clear()
                    let end = doc.node_end(ci)
                    var cur = ci + 1
                    while cur < end {
                        let nm = json_util.obj_str_or(doc, cur, "name", "")
                        let hint = json_util.obj_str_or(doc, cur, "argument_hint", "")
                        let d0 = util.first_line(json_util.obj_str_or(doc, cur, "description", ""), 100)
                        let desc = if str.len(hint) > 0 { "mcp \u{00b7} " + d0 + "  " + hint } else { "mcp \u{00b7} " + d0 }
                        self.mcp_commands.push(Choice { label: nm, desc: desc, current: str.len(hint) > 0 })
                        cur = doc.node_next(cur)
                    }
                }
            }
        }
        if self.login_active {
            var done = false
            var ok = false
            var kind: i64 = subscription.KIND_NONE
            var text = ""
            var g = self.login_slot.get().lock()
            if g.get().done {
                done = true
                ok = g.get().ok
                kind = g.get().kind
                text = util.str_clone(g.get().text)
                g.get_mut().done = false
            }
            g.unlock()
            if done {
                self.login_active = false
                let name = subscription.kind_name(kind)
                if !ok {
                    k.emit_notice("", name + " sign-in failed: " + text)
                } else {
                    self.keychain_invalidate()
                    subscription.load_models_into(mut k.catalog, k.env)
                    let suf = if str.len(text) > 0 { " (" + text + ")" } else { "" }
                    k.emit_notice("", "signed in to " + name + suf + " \u{00b7} /model " + subscription.kind_id(kind) + "/ picks a model")
                }
            }
        }
    }

    pub fn save_setting(self, k: kernel.Kernel, key: str, value: str) -> str with fs.Read + fs.Write {
        let p = config.set_setting(k.env, k.cfg.cwd, key, value)
        if str.len(p) == 0 { return " \u{00b7} not saved: cannot write the config file" }
        " \u{00b7} saved to " + home_path(k.env, p)
    }

    pub fn key_hint(self, k: kernel.Kernel, id: str) -> str {
        let pi = k.catalog.provider_index(id)
        if pi < 0 { return "" }
        let pid = k.catalog.prov_ids.get(pi)
        var hint = "stored in the OS keychain as \"" + pid + "\" (or a private file without one)"
        let envs_s = k.catalog.prov_envs.get(pi)
        if str.len(envs_s) > 0 {
            let envs = str.split(envs_s, ",")
            hint = hint + "; or set " + util.join_strvec(envs, " or ") + " instead"
        }
        if str.eq(pid, "opencode") { hint = hint + " \u{00b7} free models work without one" }
        hint
    }

    pub fn provider_name(self, k: kernel.Kernel, id: str) -> str {
        let pi = k.catalog.provider_index(id)
        if pi < 0 { return util.str_clone(id) }
        let nm = k.catalog.prov_names.get(pi)
        if str.len(nm) > 0 { nm } else { util.str_clone(id) }
    }

    pub fn save_key(mut self, k: kernel.Kernel, id: str, key: str) -> str with fs.Read + fs.Write {
        let pi = k.catalog.provider_index(id)
        let name = self.provider_name(k, id)
        if !secrets.keychain_set(k.env, id, key) {
            var alt = ""
            if pi >= 0 {
                let envs_s = k.catalog.prov_envs.get(pi)
                if str.len(envs_s) > 0 {
                    let envs = str.split(envs_s, ",")
                    if envs.len() > 0 { alt = "; set " + envs.get(0) + " instead" }
                }
            }
            return "could not store the key: the OS keychain refused it and the fallback file is not writable" + alt + "\n"
        }
        self.keychain_invalidate()
        self.next_draft = "/model " + id + "/"
        name + " connected \u{00b7} key stored in " + secrets.store_of(k.env, id) + "\n"
    }

    fn start_login(mut self, k: kernel.Kernel, kind: i64) -> str with fs.Read + fs.Write {
        if self.login_active {
            return "a sign-in is already waiting for the browser (it gives up after 5 minutes)\n"
        }
        self.login_active = true
        let env_c = util.clone_dict(k.env)
        let cat_c = catalog.clone_catalog(k.catalog)
        let cancel_c = k.global_cancel()
        let slot = self.login_slot.clone()
        let q = k.queue.clone_handle()
        thread.spawn(move || {
            let fin = subscription.login_browser(env_c, cat_c, kind, cancel_c)
            var g = slot.get().lock()
            g.get_mut().done = true
            g.get_mut().ok = fin.ok
            g.get_mut().kind = kind
            g.get_mut().text = if fin.ok { subscription.describe_login(fin.login) } else { util.str_clone(fin.err) }
            g.unlock()
            q.wake()
            0
        }).detach()
        "Sign in to " + subscription.kind_name(kind) + " in the browser (" + subscription.kind_plans(kind) + " plan).\n"
    }

    /// Runs a slash command, returning `{quit, output}`.
    pub fn run(mut self, mut k: kernel.Kernel, line: str) -> RunResult with fs.Read + fs.Write {
        let words = commands.split_words(line)
        if words.len() == 0 { return RunResult { quit: false, output: "" } }
        let first = words.get(0)
        if !str.starts_with(first, "/") { return RunResult { quit: false, output: "" } }
        let cname = find_command_name(str.slice(first, 1, str.len(first)))
        if str.len(cname) == 0 {
            return RunResult { quit: false, output: "unknown command " + first + " (/help lists them)\n" }
        }
        let arg = if words.len() > 1 { words.get(1) } else { "" }
        let rest_after_first = util.trim_space(str.slice(line, str.len(first), str.len(line)))

        if str.eq(cname, "exit") { return RunResult { quit: true, output: "" } }
        var sb = StringBuilder.new()

        if str.eq(cname, "help") {
            sb.push_str("\x1b[1mcommands\x1b[0m\n")
            let cmds = all_commands()
            var i: i64 = 0
            while i < cmds.len() {
                let c = cmds[i]
                let n = "/" + c.name + (if str.len(c.args) > 0 { " " + c.args } else { "" })
                sb.push_str("  \x1b[36m" + pad_right(n, 28) + "\x1b[0m " + c.desc + "\n")
                i += 1
            }
            sb.push_str("\x1b[1magent commands\x1b[0m\n")
            sb.push_str("  \x1b[36m" + pad_right("/compact [focus]", 28) + "\x1b[0m Summarize earlier messages to free context space\n")
            i = 0
            while i < k.commands.list.len() {
                let c = k.commands.list[i]
                let n = "/" + c.name + (if str.len(c.argument_hint) > 0 { " " + c.argument_hint } else { "" })
                sb.push_str("  \x1b[36m" + pad_right(n, 28) + "\x1b[0m " + util.first_line(c.description, 100) + "\n")
                i += 1
            }
            i = 0
            while i < k.skills.list.len() {
                let sk = k.skills.list[i]
                sb.push_str("  \x1b[36m" + pad_right("/" + sk.name + " [task]", 28) + "\x1b[0m skill: " + util.first_line(sk.description, 90) + "\n")
                i += 1
            }
            sb.push_str("  \x1b[2m@path attaches a file (@path:10-20 a range); " + (if str.eq(sys.os(), "windows") { "alt+v" } else { "ctrl+v" }) + " pastes an image\x1b[0m\n")
            sb.push_str("\x1b[1mkeys\x1b[0m\x1b[2m" + HELP_KEYS + "\x1b[0m\n")
        } else if str.eq(cname, "shells") {
            if str.starts_with(rest_after_first, "kill") {
                let id = util.trim_space(str.slice(rest_after_first, 4, str.len(rest_after_first)))
                let out = k.shells.kill("", "{\"id\":" + json_util.quote(id) + "}")
                sb.push_str(out.content + "\n")
            } else {
                let desc = k.shells.describe()
                sb.push_str(if str.len(desc) > 0 { desc } else { "no background shells\n" })
            }
        } else if str.eq(cname, "skills") {
            if k.skills.list.len() == 0 {
                sb.push_str("no skills installed (add folders with a SKILL.md to .oi/skills or ~/.config/oi/skills)\n")
            } else {
                var i: i64 = 0
                while i < k.skills.list.len() {
                    let sk = k.skills.list[i]
                    sb.push_str("  \x1b[36m" + sk.name + "\x1b[0m  " + util.first_line(sk.description, 120) + "\n  \x1b[2m" + sk.path + "\x1b[0m\n")
                    i += 1
                }
            }
        } else if str.eq(cname, "tree") {
            if str.len(self.sid) == 0 {
                sb.push_str("no session yet\n")
            } else {
                sb.push_str(checkpoint.render_store_tree(mut k.store, self.sid))
            }
        } else if str.eq(cname, "rewind") {
            var target = ""
            var files = true
            var force = false
            var wi: i64 = 1
            while wi < words.len() {
                let w = words.get(wi)
                if str.eq(w, "--no-files") { files = false }
                else if str.eq(w, "--force") { force = true }
                else { target = w }
                wi += 1
            }
            if str.len(target) == 0 || str.len(self.sid) == 0 {
                sb.push_str("usage: /rewind <event-id> [--no-files] [--force]\n")
            } else {
                let ev = k.store.get_event(target)
                if !ev.found || !str.eq(ev.session_id, self.sid) {
                    sb.push_str("no event " + target + " in this session\n")
                } else {
                    let res = rewind.rewind(mut k.store, k.cfg, k.env, self.sid, ev.id, files, force)
                    if !res.ok {
                        sb.push_str("rewind failed\n")
                    } else {
                        sb.push_str("head \u{2192} " + checkpoint.short_id(ev.id) + " (" + ev.kind + "). The next message starts a new branch.\n")
                        if str.len(res.summary) > 0 { sb.push_str(res.summary + "\n") }
                    }
                }
            }
        } else if str.eq(cname, "new") {
            self.sid = ""
            sb.push_str("new session\n")
        } else if str.eq(cname, "resume") {
            if str.len(arg) == 0 {
                sb.push_str("usage: /resume <session>  (type /resume and a space to pick one)\n")
            } else {
                let info = k.store.get_session(arg)
                if !info.found {
                    sb.push_str("no session " + arg + "\n")
                } else {
                    self.set_sid(info.id)
                    let mref = k.session_last_model(info.id)
                    if str.len(mref) > 0 && !str.eq(mref, k.cfg.model) && !k.mock.active {
                        let _ = k.set_model(mref)
                    }
                    sb.push_str("resumed " + info.id + " \u{00b7} " + str.from_i64(info.n_events) + " events \u{00b7} " + util.first_line(info.title, 60) + " \u{00b7} " + k.cfg.model + "\n")
                }
            }
        } else if str.eq(cname, "status") {
            let m = k.model
            sb.push_str("session   " + (if str.len(self.sid) > 0 { self.sid } else { "(new; created by the first message)" }) + (if k.cfg.no_save { " (ephemeral)" } else { "" }) + "\n")
            sb.push_str("model     " + k.cfg.model + " \u{00b7} " + catalog.api_name(m.api) + " \u{00b7} context " + util.human_tokens(m.context_window) + " \u{00b7} max out " + util.human_tokens(m.max_output) + (if m.reasoning { " \u{00b7} reasoning" } else { "" }) + "\n")
            let eff = m.clamp_effort(k.cfg.effort)
            if str.len(eff) > 0 { sb.push_str("effort    " + eff + "\n") }
            if k.cfg.fast {
                sb.push_str("fast      " + (if m.fast_mode() != catalog.FAST_NONE { "on" } else { "on (this model has no fast mode)" }) + "\n")
            }
            sb.push_str("mode      " + config.mode_name(k.cfg.mode) + "\n")
            sb.push_str("sandbox   " + (if k.cfg.sandbox == config.SANDBOX_OFF { "off" } else { sandbox.describe() }) + (if k.cfg.network { "" } else { " \u{00b7} no network" }) + "\n")
            sb.push_str("cwd       " + k.cfg.cwd + "\n")
        } else if str.eq(cname, "provider") {
            sb.push_str(self.run_provider(k, arg))
        } else if str.eq(cname, "login") {
            let kind = subscription.parse_kind(if str.len(arg) > 0 { arg } else { k.model.provider })
            if kind == subscription.KIND_NONE {
                sb.push_str("usage: /login codex|grok  (ChatGPT or SuperGrok / X Premium subscription)\n")
            } else {
                sb.push_str(self.start_login(k, kind))
            }
        } else if str.eq(cname, "usage") {
            var kind = subscription.parse_kind(arg)
            if kind == subscription.KIND_NONE { kind = subscription.kind_of_provider(k.model.provider) }
            if kind == subscription.KIND_NONE { kind = subscription.KIND_CODEX }
            sb.push_str(subscription.usage_report(k.env, k.catalog, kind, false, k.global_cancel()))
        } else if str.eq(cname, "logout") {
            let id = if str.len(arg) > 0 { arg } else { k.model.provider }
            let kind = subscription.parse_kind(id)
            if kind != subscription.KIND_NONE {
                if subscription.logout(k.env, kind, k.global_cancel()) {
                    self.keychain_invalidate()
                    sb.push_str("signed out of " + subscription.kind_name(kind) + "\n")
                } else {
                    sb.push_str("not signed in to " + subscription.kind_name(kind) + "\n")
                }
            } else {
                let st_name = secrets.store_of(k.env, id)
                if secrets.keychain_delete(k.env, id) {
                    self.keychain_invalidate()
                    sb.push_str("removed the " + id + " key from " + st_name + "\n")
                } else {
                    sb.push_str("no stored " + id + " key (keys from environment variables or config stay)\n")
                }
            }
        } else if str.eq(cname, "model") {
            if str.len(arg) == 0 {
                let m = k.model
                sb.push_str(k.cfg.model + " \u{00b7} " + catalog.api_name(m.api) + " \u{00b7} " + m.base_url +
                    " \u{00b7} context " + str.from_i64(m.context_window) + " \u{00b7} max out " + str.from_i64(m.max_output) +
                    (if m.reasoning { " \u{00b7} reasoning" } else { "" }) + "\n")
            } else {
                let err = k.set_model(arg)
                if str.len(err) > 0 {
                    sb.push_str(err + "\n")
                } else {
                    sb.push_str("model \u{2192} " + k.cfg.model + " (" + catalog.api_name(k.model.api) + ")" + self.save_setting(k, "model", k.cfg.model) + "\n")
                }
            }
        } else if str.eq(cname, "effort") {
            if str.len(arg) == 0 {
                let eff = k.model.clamp_effort(k.cfg.effort)
                sb.push_str("effort: " + (if str.len(eff) > 0 { eff } else { "(this model does not reason)" }) + "\n")
            } else if !config.is_valid_effort(arg) {
                sb.push_str("usage: /effort none|minimal|low|medium|high|xhigh|max\n")
            } else {
                k.cfg.effort = util.str_clone(arg)
                let eff = k.model.clamp_effort(k.cfg.effort)
                let saved = self.save_setting(k, "effort", arg)
                if str.len(eff) == 0 {
                    sb.push_str("effort \u{2192} " + arg + " (" + k.cfg.model + " does not reason; applies when you switch models)" + saved + "\n")
                } else if !str.eq(eff, arg) {
                    sb.push_str("effort \u{2192} " + arg + " (" + k.cfg.model + " accepts " + eff + ")" + saved + "\n")
                } else {
                    sb.push_str("effort \u{2192} " + eff + saved + "\n")
                }
            }
        } else if str.eq(cname, "fast") {
            var valid = true
            var on = !k.cfg.fast
            if str.len(arg) > 0 {
                if str.eq(arg, "on") { on = true }
                else if str.eq(arg, "off") { on = false }
                else { valid = false }
            }
            if !valid {
                sb.push_str("usage: /fast [on|off]\n")
            } else {
                k.cfg.fast = on
                let saved = self.save_setting(k, "fast", if on { "on" } else { "off" })
                if !on {
                    sb.push_str("fast mode off" + saved + "\n")
                } else if k.model.fast_mode() == catalog.FAST_NONE {
                    sb.push_str("fast mode on (" + k.cfg.model + " has none; applies to models that do)" + saved + "\n")
                } else {
                    sb.push_str("fast mode on: faster output at premium pricing" + saved + "\n")
                }
            }
        } else if str.eq(cname, "mode") {
            if str.len(arg) == 0 {
                sb.push_str("permission mode: " + config.mode_name(k.cfg.mode) + "\n")
            } else {
                let pm = config.parse_mode(arg)
                if pm < 0 {
                    sb.push_str("usage: /mode ask|auto|yolo|read-only\n")
                } else {
                    k.cfg.mode = pm
                    k.cfg.mode_by_user = true
                    sb.push_str("permission mode \u{2192} " + config.mode_name(pm) + "\n")
                }
            }
        } else if str.eq(cname, "agents") {
            if str.starts_with(rest_after_first, "stop") {
                let which = util.trim_space(str.slice(rest_after_first, 4, str.len(rest_after_first)))
                let n = k.cancel_children_of(self.sid, which)
                sb.push_str("stopping " + str.from_i64(n) + " sub-agent" + (if n == 1 { "" } else { "s" }) + "\n")
            } else {
                sb.push_str("agent types:\n")
                var pi: i64 = 0
                while pi < k.profiles.list.len() {
                    let p = k.profiles.list[pi]
                    sb.push_str("  " + pad_right(p.name, 12) + " " + util.first_line(p.description, 70) + "  \x1b[2m(" + p.source + ")\x1b[0m\n")
                    pi += 1
                }
                if str.len(self.sid) > 0 {
                    let kids = k.store.children(self.sid)
                    if kids.len() == 0 {
                        sb.push_str("no sub-agents in this session yet\n")
                    } else {
                        sb.push_str("this session's sub-agents:\n")
                        var ki: i64 = 0
                        while ki < kids.len() {
                            let c = kids.get(ki)
                            let st = k.live_child_state(c.id)
                            sb.push_str("  " + c.id + "  " + pad_right(c.agent, 10) + " " + pad_right(st, 8) + " " + util.first_line(c.title, 60) + "\n")
                            ki += 1
                        }
                    }
                }
            }
        } else if str.eq(cname, "tools") {
            let tjson = k.active_tools_for_session(self.sid)
            let doc = json.parse(tjson)
            if doc.is_valid() && doc.root_kind() == json_util.J_ARRAY {
                let end = doc.node_end(0)
                var cur: i64 = 1
                while cur < end {
                    let nm = json_util.obj_str_or(doc, cur, "name", "")
                    let d = util.first_line(json_util.obj_str_or(doc, cur, "description", ""), 70)
                    sb.push_str("  " + pad_right(nm, 28) + " " + d + "\n")
                    cur = doc.node_next(cur)
                }
            }
        } else if str.eq(cname, "plugins") {
            if k.plane_started {
                sb.push_str(k.plane.list_plugins(k.env, k.cfg))
            } else {
                sb.push_str("no plugins loaded\n")
            }
        } else if str.eq(cname, "reload") {
            k.reload_plane(self.sid)
        }

        RunResult { quit: false, output: sb.finish() }
    }

    fn run_provider(mut self, k: kernel.Kernel, id: str) -> str with fs.Read + fs.Write {
        let keyed = self.keychain_cached(k.env)
        if str.len(id) == 0 {
            let pi = k.catalog.provider_index(k.model.provider)
            if pi >= 0 {
                let st = cli_cmds.provider_status(k.env, k.catalog, pi, keyed)
                if st.connected {
                    return "provider: " + k.model.provider + " \u{00b7} connected via " + st.how + "\ntype /provider and a space to pick another\n"
                }
            }
            return "provider: " + k.model.provider + " \u{00b7} not connected\ntype /provider and a space to pick another\n"
        }
        let pi = k.catalog.provider_index(id)
        if pi < 0 || k.catalog.prov_apis[pi] == catalog.API_UNSUPPORTED {
            return "unknown provider " + id + " (`oi models --refresh` updates the catalog)\n"
        }
        let pid = k.catalog.prov_ids.get(pi)
        let pname0 = k.catalog.prov_names.get(pi)
        let name = if str.len(pname0) > 0 { pname0 } else { pid }
        let sk = subscription.kind_of_provider(pid)
        if sk != subscription.KIND_NONE {
            if !subscription.signed_in(k.env, sk, keyed) {
                return self.start_login(k, sk)
            }
            self.next_draft = "/model " + pid + "/"
            return name + " is connected via oi login " + subscription.kind_id(sk) + "\n"
        }
        var st = cli_cmds.provider_status(k.env, k.catalog, pi, keyed)
        if !st.connected && str.eq(sys.os(), "macos") {
            if str.len(secrets.keychain_get(k.env, pid)) > 0 {
                st = cli_cmds.ProviderStatus { connected: true, how: "stored key" }
            }
        }
        if st.connected {
            self.next_draft = "/model " + pid + "/"
            return name + " is connected via " + st.how + "\n"
        }
        let kenv = k.catalog.prov_key_env.get(pi)
        if str.len(kenv) > 0 {
            return name + ": your config reads the key from $" + kenv + "; set it and restart oi\n"
        }
        self.need_key = util.str_clone(pid)
        ""
    }
}

// ---- Argument Pickers ----------------------------------------------------------

pub fn picker_choices(mut s: Session, mut k: kernel.Kernel, picker: i64, query_lower: str) -> Vec[Choice] with fs.Read + fs.Write {
    if picker == PICKER_PROVIDER { return provider_choices(mut s, mut k) }
    if picker == PICKER_LOGIN    { return login_choices(mut s, k) }
    if picker == PICKER_LOGOUT   { return logout_choices(mut s, k) }
    if picker == PICKER_MODEL    { return model_choices(mut s, mut k, query_lower) }
    if picker == PICKER_EFFORT   { return effort_choices(k) }
    if picker == PICKER_MODE     { return mode_choices(k) }
    if picker == PICKER_SESSION  { return session_choices(s, mut k) }
    if picker == PICKER_EVENT    { return event_choices(s, mut k) }
    Vec.new()
}

fn provider_choices(mut s: Session, mut k: kernel.Kernel) -> Vec[Choice] with fs.Read + fs.Write {
    k.refresh_catalog_in_background()
    let keyed = s.keychain_cached(k.env)
    let np = k.catalog.prov_ids.len()
    // Count models per provider
    var counts: Vec[i64] = Vec.with_capacity(np)
    var pi: i64 = 0
    while pi < np { counts.push(0); pi += 1 }
    var mi: i64 = 0
    while mi < k.catalog.m_id.len() {
        let idx = k.catalog.provider_index(k.catalog.m_provider.get(mi))
        if idx >= 0 { counts[idx] = counts[idx] + 1 }
        mi += 1
    }

    var idxs: Vec[i64] = Vec.new()
    var conns: Vec[i64] = Vec.new()
    var hows = StrVec.new()
    pi = 0
    while pi < np {
        if k.catalog.prov_apis[pi] != catalog.API_UNSUPPORTED && (counts[pi] > 0 || llm.is_local_url(k.catalog.prov_urls.get(pi))) {
            let st = cli_cmds.provider_status(k.env, k.catalog, pi, keyed)
            idxs.push(pi)
            conns.push(if st.connected { 1 } else { 0 })
            hows.push(st.how)
        }
        pi += 1
    }

    // Insertion sort: connected first, then provider_rank, then id
    var i: i64 = 1
    while i < idxs.len() {
        let ki = idxs[i]
        let kc = conns[i]
        let kh = hows.get(i)
        let kpid = k.catalog.prov_ids.get(ki)
        let kr = cli_cmds.provider_rank(kpid)
        var j = i
        while j > 0 {
            let ji = idxs[j - 1]
            let jc = conns[j - 1]
            let jpid = k.catalog.prov_ids.get(ji)
            let jr = cli_cmds.provider_rank(jpid)
            var lt = false
            if kc != jc { lt = kc > jc }
            else if kr != jr { lt = kr < jr }
            else { lt = str.cmp(kpid, jpid) < 0 }
            if !lt { break }
            idxs[j] = ji
            conns[j] = jc
            hows.set(j, hows.get(j - 1))
            j -= 1
        }
        idxs[j] = ki
        conns[j] = kc
        hows.set(j, kh)
        i += 1
    }

    var out: Vec[Choice] = Vec.new()
    i = 0
    while i < idxs.len() {
        let idx = idxs[i]
        let pid = k.catalog.prov_ids.get(idx)
        let pname0 = k.catalog.prov_names.get(idx)
        let name = if str.len(pname0) > 0 { pname0 } else { pid }
        let cnt = counts[idx]
        let h0 = hows.get(i)
        let how = if conns[i] != 0 {
            "connected \u{00b7} " + h0
        } else if str.len(h0) > 0 {
            h0
        } else {
            "not connected \u{00b7} enter to add a key"
        }
        out.push(Choice {
            label: pid,
            desc: name + " \u{00b7} " + str.from_i64(cnt) + " model" + (if cnt == 1 { "" } else { "s" }) + " \u{00b7} " + how,
            current: str.eq(pid, k.model.provider),
        })
        i += 1
    }
    out
}

fn login_choices(mut s: Session, k: kernel.Kernel) -> Vec[Choice] with fs.Read {
    let keyed = s.keychain_cached(k.env)
    var out: Vec[Choice] = Vec.new()
    var i: i64 = 0
    while i < 2 {
        let kind = if i == 0 { subscription.KIND_CODEX } else { subscription.KIND_GROK }
        let signed = subscription.signed_in(k.env, kind, keyed)
        let id = subscription.kind_id(kind)
        out.push(Choice {
            label: id,
            desc: subscription.kind_name(kind) + " \u{00b7} " + subscription.kind_plans(kind) + (if signed { " \u{00b7} signed in" } else { "" }),
            current: str.eq(id, k.model.provider),
        })
        i += 1
    }
    out
}

fn logout_choices(mut s: Session, k: kernel.Kernel) -> Vec[Choice] with fs.Read {
    let keyed = s.keychain_cached(k.env)
    var out: Vec[Choice] = Vec.new()
    var i: i64 = 0
    while i < 2 {
        let kind = if i == 0 { subscription.KIND_CODEX } else { subscription.KIND_GROK }
        if subscription.signed_in(k.env, kind, keyed) {
            let id = subscription.kind_id(kind)
            out.push(Choice {
                label: id,
                desc: subscription.kind_name(kind) + " \u{00b7} signed in with oi login",
                current: str.eq(id, k.model.provider),
            })
        }
        i += 1
    }
    i = 0
    while i < keyed.len() {
        let acct = keyed.get(i)
        let pi = k.catalog.provider_index(acct)
        if pi >= 0 {
            let pname0 = k.catalog.prov_names.get(pi)
            let name = if str.len(pname0) > 0 { pname0 } else { acct }
            out.push(Choice {
                label: acct,
                desc: name + " \u{00b7} stored key",
                current: str.eq(acct, k.model.provider),
            })
        }
        i += 1
    }
    out
}

fn model_choices(mut s: Session, mut k: kernel.Kernel, query_lower: str) -> Vec[Choice] with fs.Read + fs.Write {
    k.refresh_catalog_in_background()
    let keyed = s.keychain_cached(k.env)
    let rows = cli_cmds.model_rows(k, "", str.len(query_lower) > 0, keyed)
    var out: Vec[Choice] = Vec.new()
    var cur_idx: i64 = -1
    var i: i64 = 0
    while i < rows.len() {
        let r = rows[i]
        let nm = if str.len(r.m.name) > 0 { r.m.name } else { r.m.id }
        let cred_tag = if r.cred { "" }
                       else if subscription.kind_of_provider(r.m.provider) != subscription.KIND_NONE { " \u{00b7} not signed in" }
                       else { " \u{00b7} no key" }
        let desc = nm + " \u{00b7} " + util.human_tokens(r.m.context_window) + " ctx" +
            (if r.m.reasoning { " \u{00b7} reasoning" } else { "" }) + cred_tag
        let is_cur = str.eq(r.ref_s, k.cfg.model)
        if is_cur { cur_idx = out.len() }
        out.push(Choice { label: util.str_clone(r.ref_s), desc: desc, current: is_cur })
        i += 1
    }
    if cur_idx > 0 {
        let cur_item = clone_choice(out[cur_idx])
        var reordered: Vec[Choice] = Vec.new()
        reordered.push(cur_item)
        i = 0
        while i < out.len() {
            if i != cur_idx { reordered.push(clone_choice(out[i])) }
            i += 1
        }
        return reordered
    }
    if cur_idx < 0 {
        var reordered: Vec[Choice] = Vec.new()
        reordered.push(Choice {
            label: util.str_clone(k.cfg.model),
            desc: util.human_tokens(k.model.context_window) + " ctx",
            current: true,
        })
        i = 0
        while i < out.len() { reordered.push(clone_choice(out[i])); i += 1 }
        return reordered
    }
    out
}

fn effort_choices(k: kernel.Kernel) -> Vec[Choice] {
    var levels = StrVec.new()
    if str.len(k.model.efforts) > 0 {
        levels = str.split(k.model.efforts, ",")
    } else {
        levels.push("low"); levels.push("medium"); levels.push("high"); levels.push("xhigh"); levels.push("max")
    }
    let cur = k.model.clamp_effort(k.cfg.effort)
    var out: Vec[Choice] = Vec.new()
    var i: i64 = 0
    while i < levels.len() {
        let lv = levels.get(i)
        out.push(Choice { label: lv, desc: effort_desc(lv), current: str.eq(lv, cur) })
        i += 1
    }
    out
}

fn mode_choices(k: kernel.Kernel) -> Vec[Choice] {
    let m = k.cfg.mode
    var out: Vec[Choice] = Vec.new()
    out.push(Choice { label: "ask",       desc: "Reads run; writes, shell and MCP ask first",                     current: m == config.MODE_ASK })
    out.push(Choice { label: "auto",      desc: "A reviewer model checks shell, MCP and web calls first",         current: m == config.MODE_AUTO })
    out.push(Choice { label: "yolo",      desc: "Approve every call, unreviewed",                                 current: m == config.MODE_YOLO })
    out.push(Choice { label: "read-only", desc: "Deny writes, shell and MCP",                                     current: m == config.MODE_READ_ONLY })
    out
}

fn session_choices(s: Session, mut k: kernel.Kernel) -> Vec[Choice] {
    var out: Vec[Choice] = Vec.new()
    let list = k.store.list_sessions(50)
    var i: i64 = 0
    while i < list.len() {
        let info = list.get(i)
        if str.eq(info.cwd, k.cfg.cwd) {
            let title = if str.len(info.title) > 0 { util.first_line(info.title, 60) } else { "(untitled)" }
            out.push(Choice {
                label: info.id,
                desc: cli_cmds.format_date(info.created_ns) + " \u{00b7} " + title + " \u{00b7} " + str.from_i64(info.n_events) + " events",
                current: str.eq(info.id, s.sid),
            })
        }
        i += 1
    }
    out
}

fn event_choices(s: Session, mut k: kernel.Kernel) -> Vec[Choice] {
    var out: Vec[Choice] = Vec.new()
    if str.len(s.sid) == 0 { return out }
    let info = k.store.get_session(s.sid)
    if !info.found { return out }
    let path = k.store.path(info.head)
    var i = path.len()
    while i > 0 {
        i -= 1
        let ev = path.get(i)
        out.push(Choice {
            label: checkpoint.short_id(ev.id),
            desc: pad_right(ev.kind, 11) + " " + checkpoint.event_summary(ev, 70),
            current: str.eq(ev.id, info.head),
        })
    }
    out
}

// ---- Fuzzy Matching ------------------------------------------------------------

/// Returns `0` exact, `1` prefix, `2` substring, `3` letters in order, or `-1` no match.
/// `q_lower` must be lower case.
pub fn match_rank(s: str, q_lower: str) -> i64 {
    let qn = str.len(q_lower)
    if qn == 0 { return 3 }
    let sl = str.to_lower(s)
    let sn = str.len(sl)
    if sn == qn && str.eq(sl, q_lower) { return 0 }
    if sn >= qn && str.starts_with(sl, q_lower) { return 1 }
    if str.contains(sl, q_lower) { return 2 }
    var qi: i64 = 0
    var si: i64 = 0
    while si < sn && qi < qn {
        if str.byte_at(sl, si) == str.byte_at(q_lower, qi) { qi += 1 }
        si += 1
    }
    if qi == qn { 3 } else { -1 }
}

test "repl match_rank" {
    assert(match_rank("model", "model") == 0)
    assert(match_rank("model", "mo") == 1)
    assert(match_rank("model", "ode") == 2)
    assert(match_rank("model", "mdl") == 3)
    assert(match_rank("model", "x") == -1)
}
