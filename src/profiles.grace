//! Sub-agent profiles, schema, worktree isolation helpers, and report extraction.

use std.str
use std.fs
use std.sys
use std.json
use std.collections.{Dict}
use util
use json_util
use config
use catalog
use store

pub const TOOL_NAME: str = "agent"

pub const CTX_FRESH: i64 = 0
pub const CTX_FORK: i64  = 1

pub struct Profile {
    pub found: bool,
    pub name: str,
    pub description: str,
    pub has_tools: bool,
    pub tools: StrVec,
    pub has_mode: bool,
    pub mode: i64,
    pub model: str,
    pub effort: str,
    pub max_steps: i64,
    pub spawn: bool,
    pub context: i64,
    pub worktree: bool,
    pub background: bool,
    pub network: bool,
    pub body: str,
    pub source: str,
    pub owner: i64,
}

pub fn empty_profile() -> Profile {
    Profile {
        found: false,
        name: "",
        description: "",
        has_tools: false,
        tools: StrVec.new(),
        has_mode: false,
        mode: config.MODE_YOLO,
        model: "",
        effort: "",
        max_steps: 50,
        spawn: false,
        context: CTX_FRESH,
        worktree: false,
        background: false,
        network: true,
        body: "",
        source: "builtin",
        owner: 0,
    }
}

pub fn clone_profile(p: Profile) -> Profile {
    Profile {
        found: p.found,
        name: util.str_clone(p.name),
        description: util.str_clone(p.description),
        has_tools: p.has_tools,
        tools: util.clone_strvec(p.tools),
        has_mode: p.has_mode,
        mode: p.mode,
        model: util.str_clone(p.model),
        effort: util.str_clone(p.effort),
        max_steps: p.max_steps,
        spawn: p.spawn,
        context: p.context,
        worktree: p.worktree,
        background: p.background,
        network: p.network,
        body: util.str_clone(p.body),
        source: util.str_clone(p.source),
        owner: p.owner,
    }
}

pub struct ParseResult {
    pub ok: bool,
    pub profile: Profile,
    pub err: str,
}

fn valid_name(n: str) -> bool {
    let ln = str.len(n)
    if ln == 0 || ln > 64 { return false }
    var i: i64 = 0
    while i < ln {
        let c = str.byte_at(n, i)
        let ok = (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 95 || c == 45
        if !ok { return false }
        i += 1
    }
    true
}

fn unquote(v: str) -> str {
    let n = str.len(v)
    if n >= 2 {
        let a = str.byte_at(v, 0)
        let b = str.byte_at(v, n - 1)
        if (a == 34 && b == 34) || (a == 39 && b == 39) {
            return str.slice(v, 1, n - 1)
        }
    }
    util.str_clone(v)
}

fn parse_list(val: str) -> StrVec {
    var v = util.str_clone(val)
    let n = str.len(v)
    if n >= 2 && str.byte_at(v, 0) == 91 && str.byte_at(v, n - 1) == 93 {
        v = str.slice(v, 1, n - 1)
    }
    var out = StrVec.new()
    let parts = str.split(v, ",")
    var i: i64 = 0
    while i < parts.len() {
        let x = unquote(util.trim_space(parts.get(i)))
        if str.len(x) > 0 { out.push(x) }
        i += 1
    }
    out
}

fn apply_key(mut p: Profile, key: str, val: str) -> str {
    if str.eq(key, "name") {
        p.name = util.str_clone(val)
    } else if str.eq(key, "description") {
        p.description = util.str_clone(val)
    } else if str.eq(key, "tools") {
        if str.eq(val, "inherit") || str.len(val) == 0 { return "" }
        p.has_tools = true
        p.tools = parse_list(val)
    } else if str.eq(key, "mode") || str.eq(key, "permission_mode") {
        if str.eq(val, "inherit") { return "" }
        let m = config.parse_mode(val)
        if m < 0 { return "mode must be inherit, ask, auto, yolo or read-only (got \"" + val + "\")" }
        p.has_mode = true
        p.mode = m
    } else if str.eq(key, "model") {
        if !str.eq(val, "inherit") { p.model = util.str_clone(val) }
    } else if str.eq(key, "effort") {
        if !str.eq(val, "inherit") { p.effort = util.str_clone(val) }
    } else if str.eq(key, "max_steps") || str.eq(key, "steps") {
        let n = str.parse_i64_or(val, -1)
        if n <= 0 { return "max_steps must be a positive integer" }
        p.max_steps = n
    } else if str.eq(key, "spawn") {
        if str.eq(val, "true") || str.eq(val, "yes") { p.spawn = true }
        else if str.eq(val, "false") || str.eq(val, "no") { p.spawn = false }
        else { return "expected true or false" }
    } else if str.eq(key, "background") {
        if str.eq(val, "true") || str.eq(val, "yes") { p.background = true }
        else if str.eq(val, "false") || str.eq(val, "no") { p.background = false }
        else { return "expected true or false" }
    } else if str.eq(key, "network") {
        if str.eq(val, "true") || str.eq(val, "yes") { p.network = true }
        else if str.eq(val, "false") || str.eq(val, "no") { p.network = false }
        else { return "expected true or false" }
    } else if str.eq(key, "context") {
        if str.eq(val, "fresh") { p.context = CTX_FRESH }
        else if str.eq(val, "fork") { p.context = CTX_FORK }
        else { return "context must be fresh or fork" }
    } else if str.eq(key, "isolation") {
        if str.eq(val, "worktree") { p.worktree = true }
        else if !str.eq(val, "none") { return "isolation must be none or worktree" }
    } else {
        return "unknown key \"" + key + "\""
    }
    ""
}

pub fn parse_profile(name_default: str, text: str) -> ParseResult {
    var p = empty_profile()
    p.found = true
    p.name = util.str_clone(name_default)
    var body = util.str_clone(text)
    let t0 = util.trim_start_chars(text, " \t\r\n")
    if str.starts_with(t0, "---") {
        let rest = str.slice(t0, 3, str.len(t0))
        let end = str.find(rest, "\n---")
        if end < 0 {
            return ParseResult { ok: false, profile: empty_profile(), err: "unterminated frontmatter (no closing ---)" }
        }
        let front = str.slice(rest, 0, end)
        let after = str.slice(rest, end + 4, str.len(rest))
        let nl = str.find(after, "\n")
        body = if nl >= 0 { str.slice(after, nl + 1, str.len(after)) } else { "" }
        let lines = str.split(front, "\n")
        var i: i64 = 0
        while i < lines.len() {
            let line = util.trim_space(lines.get(i))
            i += 1
            if str.len(line) == 0 || str.byte_at(line, 0) == 35 { continue }
            let colon = str.find(line, ":")
            if colon < 0 {
                return ParseResult { ok: false, profile: empty_profile(), err: "expected key: value, got \"" + util.first_line(line, 60) + "\"" }
            }
            let key = util.trim_space(str.slice(line, 0, colon))
            let val = unquote(util.trim_space(str.slice(line, colon + 1, str.len(line))))
            let err = apply_key(mut p, key, val)
            if str.len(err) > 0 {
                return ParseResult { ok: false, profile: empty_profile(), err: err }
            }
        }
    }
    p.body = util.trim_space(body)
    if !valid_name(p.name) {
        return ParseResult { ok: false, profile: empty_profile(), err: "invalid agent name \"" + p.name + "\" (use [a-z0-9_-])" }
    }
    if str.len(p.description) == 0 {
        return ParseResult { ok: false, profile: empty_profile(), err: "description is required" }
    }
    ParseResult { ok: true, profile: p, err: "" }
}

pub struct ProfileRegistry {
    pub list: Vec[Profile],
}

impl ProfileRegistry {
    pub fn new() -> ProfileRegistry {
        ProfileRegistry { list: Vec.new() }
    }

    pub fn put(mut self, take p: Profile) {
        var i: i64 = 0
        while i < self.list.len() {
            if str.eq(self.list[i].name, p.name) {
                self.list[i] = take p
                return
            }
            i += 1
        }
        self.list.push(take p)
    }

    pub fn find(self, name: str) -> Profile {
        var i: i64 = 0
        while i < self.list.len() {
            if str.eq(self.list[i].name, name) {
                return clone_profile(self.list[i])
            }
            i += 1
        }
        empty_profile()
    }

    /// Loads built-ins, then ~/.config/oi/agents/*.md, then <cwd>/.oi/agents/*.md.
    /// Keeps plugin-owned profiles; returns error messages for malformed files.
    pub fn load(mut self, env: Dict, cwd: str) -> StrVec with fs.Read {
        var keep: Vec[Profile] = Vec.new()
        var i: i64 = 0
        while i < self.list.len() {
            if self.list[i].owner != 0 {
                keep.push(clone_profile(self.list[i]))
            }
            i += 1
        }
        self.list = Vec.new()
        // Built-in: general
        var p_gen = empty_profile()
        p_gen.found = true
        p_gen.name = "general"
        p_gen.description = "your tools and permissions (research, a focused fix, a review)"
        self.put(take p_gen)
        // Built-in: explore
        var p_exp = empty_profile()
        p_exp.found = true
        p_exp.name = "explore"
        p_exp.description = "read-only codebase search: where is X, how does Y work"
        p_exp.has_tools = true
        p_exp.tools.push("read"); p_exp.tools.push("grep"); p_exp.tools.push("glob")
        p_exp.tools.push("bash"); p_exp.tools.push("tool_search"); p_exp.tools.push("codemode")
        p_exp.tools.push("web_fetch"); p_exp.tools.push("web_search")
        p_exp.has_mode = true
        p_exp.mode = config.MODE_READ_ONLY
        p_exp.effort = "low"
        p_exp.max_steps = 40
        p_exp.body = "You search and read; you never modify files. Use grep and glob rather than reading whole directories, and read only the parts of files you need. Quote the exact lines your conclusions rest on, with paths and line numbers."
        self.put(take p_exp)

        var errs = StrVec.new()
        self.load_dir(util.path_join(util.config_home(env), "agents"), mut errs)
        if str.len(cwd) > 0 {
            self.load_dir(util.path_join3(cwd, ".oi", "agents"), mut errs)
        }
        var ki: i64 = 0
        while ki < keep.len() {
            self.put(clone_profile(keep[ki]))
            ki += 1
        }
        errs
    }

    fn load_dir(mut self, dir: str, mut errs: StrVec) with fs.Read {
        if !fs.is_dir(dir) { return }
        let ents = fs.read_dir_entries(dir)
        var names = StrVec.new()
        var i: i64 = 0
        while i < ents.len() {
            let nm = ents.name(i)
            if ents.kind(i) != fs.ENTRY_DIR && str.ends_with(nm, ".md") {
                names.push(nm)
            }
            i += 1
        }
        util.sort_strvec(mut names)
        i = 0
        while i < names.len() {
            let nm = names.get(i)
            i += 1
            let path = util.path_join(dir, nm)
            if !fs.exists(path) || fs.is_dir(path) { continue }
            let text = fs.read_text(path)
            let stem = str.slice(nm, 0, str.len(nm) - 3)
            let r = parse_profile(stem, text)
            if !r.ok {
                errs.push("agent profile " + path + ": " + r.err)
                continue
            }
            var p = clone_profile(r.profile)
            p.source = path
            self.put(take p)
        }
    }

    /// Registers a plugin profile from JSON spec; returns "" on success or error message.
    pub fn add_plugin(mut self, owner: i64, plugin: str, spec_json: str) -> str {
        let doc = json.parse(spec_json)
        if !doc.is_valid() || doc.root_kind() != json_util.J_OBJECT {
            return "registerAgent: spec must be a JSON object"
        }
        var p = empty_profile()
        p.found = true
        p.name = doc.obj_get_str(0, "name")
        p.description = doc.obj_get_str(0, "description")
        p.body = doc.obj_get_str(0, "prompt")
        p.source = "plugin:" + plugin
        p.owner = owner
        if !valid_name(p.name) { return "registerAgent: name must match [a-z0-9_-]+" }
        if str.len(p.description) == 0 { return "registerAgent: description is required" }

        let keys = str.split("mode,model,effort,context,isolation", ",")
        var ki: i64 = 0
        while ki < keys.len() {
            let k = keys.get(ki)
            let v = doc.obj_get_str(0, k)
            if str.len(v) > 0 {
                let err = apply_key(mut p, k, v)
                if str.len(err) > 0 { return err }
            }
            ki += 1
        }
        let ti = doc.obj_find(0, "tools")
        if ti >= 0 && doc.node_kind(ti) == json_util.J_ARRAY {
            p.has_tools = true
            p.tools = json_util.arr_strings(doc, ti)
        }
        let steps = json_util.obj_i64_or(doc, 0, "max_steps", 0)
        if steps > 0 { p.max_steps = if steps > 10000 { 10000 } else { steps } }
        p.spawn = json_util.obj_bool_or(doc, 0, "spawn", false)
        p.background = json_util.obj_bool_or(doc, 0, "background", false)
        p.network = json_util.obj_bool_or(doc, 0, "network", true)
        self.put(p)
        ""
    }

    pub fn remove_owned(mut self, owner: i64, env: Dict, cwd: str) with fs.Read {
        var kept: Vec[Profile] = Vec.new()
        var removed = false
        var i: i64 = 0
        while i < self.list.len() {
            if self.list[i].owner == owner {
                removed = true
            } else {
                kept.push(clone_profile(self.list[i]))
            }
            i += 1
        }
        self.list = take kept
        if removed { let _ = self.load(env, cwd) }
    }

    /// Builds the `agent` tool schema JSON string.
    pub fn tool_schema_json(self, subagents_mode: i64) -> str {
        var desc = StringBuilder.new()
        desc.push_str("Delegate a self-contained task to a sub-agent (sees only `task`, returns one report; parallel within a turn). Use for broad searches or independent work; do small lookups yourself. Parallel writers need disjoint files or isolation \"worktree\". background reports arrive later. Follow up: {to, task} or {to, stop: true}.")
        if subagents_mode == config.SUBAGENTS_EXPLICIT {
            desc.push_str(" Only use this tool when the user explicitly asks for sub-agents or delegation.")
        }
        desc.push_str("\nTypes:")
        let terse = self.list.len() > 8
        var names_sb = StringBuilder.new()
        names_sb.push_byte(91)
        var i: i64 = 0
        while i < self.list.len() {
            let p = self.list[i]
            if terse {
                desc.push_str(" " + p.name)
            } else {
                desc.push_str("\n- " + p.name + ": " + util.first_line(p.description, 160))
            }
            if i > 0 { names_sb.push_byte(44) }
            json_util.push_quoted(mut names_sb, p.name)
            i += 1
        }
        names_sb.push_byte(93)

        var sb = StringBuilder.new()
        sb.push_str("{\"name\":\"agent\",\"description\":")
        json_util.push_quoted(mut sb, desc.finish())
        sb.push_str(",\"input_schema\":{\"type\":\"object\",\"properties\":{")
        sb.push_str("\"description\":{\"type\":\"string\",\"description\":\"3-6 words for the user\"},")
        sb.push_str("\"task\":{\"type\":\"string\",\"description\":\"complete instructions: goal, paths, constraints, what to report\"},")
        sb.push_str("\"type\":{\"type\":\"string\",\"enum\":" + names_sb.finish() + "},")
        sb.push_str("\"effort\":{\"type\":\"string\",\"enum\":[\"none\",\"minimal\",\"low\",\"medium\",\"high\",\"xhigh\",\"max\"]},")
        sb.push_str("\"context\":{\"type\":\"string\",\"enum\":[\"fresh\",\"fork\"],\"description\":\"fork: start from this whole conversation\"},")
        sb.push_str("\"background\":{\"type\":\"boolean\"},")
        sb.push_str("\"isolation\":{\"type\":\"string\",\"enum\":[\"none\",\"worktree\"]},")
        sb.push_str("\"output_schema\":{\"type\":\"object\",\"description\":\"JSON Schema for a structured report\"},")
        sb.push_str("\"to\":{\"type\":\"string\"},")
        sb.push_str("\"stop\":{\"type\":\"boolean\"}")
        sb.push_str("},\"required\":[\"task\"]}}")
        sb.finish()
    }
}

pub fn looks_like_json(s: str) -> bool {
    var t = util.trim_space(s)
    if str.starts_with(t, "```") {
        let nl = str.find(t, "\n")
        if nl >= 0 { t = str.slice(t, nl + 1, str.len(t)) }
        let e = str.rfind(t, "```")
        if e >= 0 { t = str.slice(t, 0, e) }
    }
    let doc = json.parse(util.trim_space(t))
    doc.is_valid()
}

pub fn format_footer(agent: str, background: bool, stop_reason: str, steps: i64, elapsed_ms: i64, tokens_in: i64, cache_read: i64, tokens_out: i64, cost_usd: f64, id: str) -> str {
    let bg = if background { " (background)" } else { "" }
    let s_pl = if steps == 1 { "" } else { "s" }
    "[agent " + agent + bg + " \u{00B7} " + stop_reason + " \u{00B7} " + str.from_i64(steps) + " step" + s_pl +
    " \u{00B7} " + util.human_duration(elapsed_ms) + " \u{00B7} " + util.human_tokens(tokens_in) + " in (" +
    util.human_tokens(cache_read) + " cached) / " + util.human_tokens(tokens_out) + " out \u{00B7} $" +
    str.from_f64(cost_usd, 2) + " \u{00B7} id " + id + "]"
}

// ---- Git worktree isolation ----------------------------------------------------

pub struct Worktree {
    pub ok: bool,
    pub path: str,
    pub base: str,
    pub err: str,
}

struct GitOut {
    ok: bool,
    stdout: str,
}

fn run_git_ex(child_env: Dict, args: StrVec) -> GitOut {
    var cmd = sys.Command.new("git")
    var i: i64 = 0
    while i < args.len() {
        cmd.arg(args.get(i))
        i += 1
    }
    let env_keys = child_env.keys()
    cmd.env_clear()
    var ei: i64 = 0
    while ei < env_keys.len() {
        let k = env_keys.get(ei)
        cmd.env(k, child_env.get(k))
        ei += 1
    }
    cmd.stdin(sys.STDIO_NULL)
    cmd.stdout(sys.STDIO_PIPE)
    cmd.stderr(sys.STDIO_NULL)
    var child = cmd.spawn()
    if !child.is_valid() { return GitOut { ok: false, stdout: "" } }
    var out = Bytes.new()
    while true {
        let ch = child.read_stdout(8192)
        if ch.len() == 0 { break }
        out.push_bytes(ch)
    }
    let rc = child.wait()
    child.close_pipes()
    GitOut { ok: rc == 0, stdout: util.trim_end_chars(out.to_str(), "\r\n") }
}

fn run_git(child_env: Dict, args: StrVec) -> str {
    let r = run_git_ex(child_env, args)
    if !r.ok { return "" }
    r.stdout
}

pub fn make_worktree(child_env: Dict, data_dir: str, cwd: str, id: str) -> Worktree with fs.Write {
    var a1 = StrVec.new(); a1.push("-C"); a1.push(cwd); a1.push("rev-parse"); a1.push("--show-toplevel")
    let top = run_git(child_env, a1)
    if str.len(top) == 0 {
        return Worktree { ok: false, path: "", base: "", err: "isolation \"worktree\" failed: the working directory is not inside a git repository" }
    }
    var a2 = StrVec.new(); a2.push("-C"); a2.push(top); a2.push("rev-parse"); a2.push("HEAD")
    let base = run_git(child_env, a2)
    if str.len(base) == 0 {
        return Worktree { ok: false, path: "", base: "", err: "isolation \"worktree\" failed: the working directory is not inside a git repository" }
    }
    let dir = util.path_join3(data_dir, "worktrees", util.basename(top))
    let _ = fs.mkdir_all(dir)
    let path = util.path_join(dir, id)
    let branch = "oi/" + id
    var a3 = StrVec.new()
    a3.push("-C"); a3.push(top); a3.push("worktree"); a3.push("add"); a3.push("-q"); a3.push("-b"); a3.push(branch); a3.push(path); a3.push(base)
    let r3 = run_git_ex(child_env, a3)
    if !r3.ok {
        return Worktree { ok: false, path: "", base: "", err: "isolation \"worktree\" failed: git worktree add failed" }
    }
    Worktree { ok: true, path: path, base: base, err: "" }
}

pub fn worktree_summary(child_env: Dict, wt: str, base: str, id: str, report: str) -> str {
    var a_st = StrVec.new(); a_st.push("-C"); a_st.push(wt); a_st.push("status"); a_st.push("--porcelain")
    let status = run_git(child_env, a_st)
    var a_log = StrVec.new(); a_log.push("-C"); a_log.push(wt); a_log.push("log"); a_log.push("--oneline"); a_log.push(base + "..HEAD")
    let commits = run_git(child_env, a_log)
    if str.len(status) == 0 && str.len(commits) == 0 {
        var a_gd = StrVec.new(); a_gd.push("-C"); a_gd.push(wt); a_gd.push("rev-parse"); a_gd.push("--git-common-dir")
        let top = run_git(child_env, a_gd)
        var a_rm = StrVec.new(); a_rm.push("-C"); a_rm.push(wt); a_rm.push("worktree"); a_rm.push("remove"); a_rm.push("--force"); a_rm.push(wt)
        let _ = run_git(child_env, a_rm)
        if str.len(top) > 0 {
            var a_br = StrVec.new(); a_br.push("--git-dir"); a_br.push(top); a_br.push("branch"); a_br.push("-D"); a_br.push("oi/" + id)
            let _ = run_git(child_env, a_br)
        }
        return report + "\n\n[worktree: no changes; removed]"
    }
    var a_df = StrVec.new(); a_df.push("-C"); a_df.push(wt); a_df.push("diff"); a_df.push("--stat"); a_df.push(base)
    let stat = run_git(child_env, a_df)
    var sb = StringBuilder.new()
    sb.push_str(report + "\n\n[worktree " + wt + " (branch oi/" + id + ")")
    if str.len(commits) > 0 { sb.push_str("\ncommits:\n" + commits) }
    if str.len(stat) > 0 { sb.push_str("\nchanges:\n" + stat) }
    sb.push_str("]")
    sb.finish()
}

test "profiles parse_profile and builtins" {
    let r = parse_profile("rev", "---\ndescription: \"Reviews a diff\"\ntools: [read, bash, mcp__github__*]\nmode: read-only\nmodel: inherit\nmax_steps: 12\ncontext: fork\n---\nBe strict.\n")
    assert(r.ok && str.eq(r.profile.name, "rev") && str.eq(r.profile.description, "Reviews a diff"))
    assert(r.profile.has_tools && r.profile.tools.len() == 3 && str.eq(r.profile.tools.get(2), "mcp__github__*"))
    assert(r.profile.has_mode && r.profile.mode == config.MODE_READ_ONLY)
    assert(str.len(r.profile.model) == 0 && r.profile.max_steps == 12 && r.profile.context == CTX_FORK)
    assert(str.eq(r.profile.body, "Be strict."))
    let bad1 = parse_profile("x", "---\nfoo: 1\n---\n")
    assert(!bad1.ok && str.eq(bad1.err, "unknown key \"foo\""))
    let bad2 = parse_profile("Bad Name", "---\ndescription: d\n---\n")
    assert(!bad2.ok)

    var reg = ProfileRegistry.new()
    let _ = reg.load(Dict.new(), "")
    assert(reg.find("general").found && reg.find("explore").found)
    let schema = reg.tool_schema_json(config.SUBAGENTS_ON)
    assert(str.find(schema, "\"explore\"") >= 0 && str.find(schema, "\"general\"") >= 0)
}
