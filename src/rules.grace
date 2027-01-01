//! Permission rules: persistent allow / ask / deny lists refining permission modes.
//! Deny beats ask beats allow beats permission mode.

use std.str
use std.json
use std.json.{JsonDoc}
use std.collections.{Dict}
use util
use json_util
use glob

pub const EFF_ALLOW: i64 = 0
pub const EFF_ASK: i64   = 1
pub const EFF_DENY: i64  = 2

pub const CALL_SHELL: i64 = 0
pub const CALL_PATH: i64  = 1
pub const CALL_URL: i64   = 2
pub const CALL_OTHER: i64 = 3

pub struct Rule {
    pub valid: bool,
    pub action: i64,
    pub text: str,
    pub tool: str,
    pub has_spec: bool,
    pub spec: str,
    pub trusted: bool,
}

pub struct RuleCall {
    pub tool: str,
    pub kind: i64,
    pub subject: str,
    pub cwd: str,
    pub home: str,
}

pub struct RuleDecision {
    pub matched: bool,
    pub action: i64,
    pub text: str,
}

pub struct RuleSet {
    pub effects: Vec[i64],
    pub texts: StrVec,
    pub tools: StrVec,
    pub has_specs: Vec[i64],
    pub specs: StrVec,
    pub trusteds: Vec[i64],
}

pub fn clone_ruleset(rs: RuleSet) -> RuleSet {
    RuleSet {
        effects: util.clone_i64_vec(rs.effects),
        texts: util.clone_strvec(rs.texts),
        tools: util.clone_strvec(rs.tools),
        has_specs: util.clone_i64_vec(rs.has_specs),
        specs: util.clone_strvec(rs.specs),
        trusteds: util.clone_i64_vec(rs.trusteds),
    }
}

fn valid_tool(t: str) -> bool {
    let n = str.len(t)
    if n == 0 { return false }
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(t, i)
        if !(util.is_ascii_alnum(c) || c == 95 || c == 45 || c == 42) { return false }
        i += 1
    }
    true
}

pub fn parse_rule(action: i64, text_in: str) -> Rule {
    let text = util.trim_space(text_in)
    let n = str.len(text)
    if n == 0 {
        return Rule { valid: false, action: action, text: "", tool: "", has_spec: false, spec: "", trusted: true }
    }
    let open = str.find(text, "(")
    if open < 0 {
        if !valid_tool(text) {
            return Rule { valid: false, action: action, text: "", tool: "", has_spec: false, spec: "", trusted: true }
        }
        return Rule { valid: true, action: action, text: util.str_clone(text), tool: util.str_clone(text), has_spec: false, spec: "", trusted: true }
    }
    if str.byte_at(text, n - 1) != 41 {
        return Rule { valid: false, action: action, text: "", tool: "", has_spec: false, spec: "", trusted: true }
    }
    let tool = str.slice(text, 0, open)
    if !valid_tool(tool) {
        return Rule { valid: false, action: action, text: "", tool: "", has_spec: false, spec: "", trusted: true }
    }
    let spec = util.trim_space(str.slice(text, open + 1, n - 1))
    if str.len(spec) == 0 {
        return Rule { valid: true, action: action, text: util.str_clone(text), tool: tool, has_spec: false, spec: "", trusted: true }
    }
    Rule { valid: true, action: action, text: util.str_clone(text), tool: tool, has_spec: true, spec: spec, trusted: true }
}

/// Extracts hostname (lowercase, unbracketed IPv6) from an http(s) URL, or "".
pub fn url_host(url_s: str) -> str {
    let sep = str.find(url_s, "://")
    if sep < 0 { return "" }
    var rest = str.slice(url_s, sep + 3, str.len(url_s))
    let slash = str.find(rest, "/")
    if slash >= 0 { rest = str.slice(rest, 0, slash) }
    let q = str.find(rest, "?")
    if q >= 0 { rest = str.slice(rest, 0, q) }
    let at = str.rfind(rest, "@")
    if at >= 0 { rest = str.slice(rest, at + 1, str.len(rest)) }
    if str.starts_with(rest, "[") {
        let rb = str.find(rest, "]")
        if rb > 1 { return str.to_lower(str.slice(rest, 1, rb)) }
        return ""
    }
    let colon = str.rfind(rest, ":")
    if colon >= 0 { rest = str.slice(rest, 0, colon) }
    str.to_lower(rest)
}

/// Matches a domain pattern (`example.com` matches itself + subdomains; `*.example.com` matches subdomains only).
pub fn host_matches(pat_in: str, host_in: str) -> bool {
    let pat = str.to_lower(util.trim_space(pat_in))
    let host = str.to_lower(util.trim_space(host_in))
    if str.len(pat) == 0 || str.len(host) == 0 { return false }
    if str.starts_with(pat, "*.") {
        let suf = str.slice(pat, 1, str.len(pat)) // ".example.com"
        return str.len(host) > str.len(suf) && str.ends_with(host, suf)
    }
    if str.eq(host, pat) { return true }
    let dot_pat = "." + pat
    str.len(host) > str.len(dot_pat) && str.ends_with(host, dot_pat)
}

pub fn absolutize(text: str, cwd: str) -> str {
    let r = parse_rule(EFF_ALLOW, text)
    if !r.valid || !r.has_spec { return util.str_clone(text) }
    let is_path_tool = str.eq(r.tool, "read") || str.eq(r.tool, "write") || str.eq(r.tool, "edit") ||
                       str.eq(r.tool, "grep") || str.eq(r.tool, "glob")
    if !is_path_tool || util.is_abs(r.spec) || str.starts_with(r.spec, "~/") {
        return util.str_clone(text)
    }
    let rel = if str.starts_with(r.spec, "./") { str.slice(r.spec, 2, str.len(r.spec)) } else { r.spec }
    r.tool + "(" + util.trim_end_chars(cwd, "/") + "/" + rel + ")"
}

impl RuleSet {
    pub fn new() -> RuleSet {
        RuleSet {
            effects: Vec.new(),
            texts: StrVec.new(),
            tools: StrVec.new(),
            has_specs: Vec.new(),
            specs: StrVec.new(),
            trusteds: Vec.new(),
        }
    }

    pub fn len(self) -> i64 { self.effects.len() }

    pub fn add_rule(mut self, r: Rule) {
        var i: i64 = 0
        while i < self.effects.len() {
            if self.effects[i] == r.action && str.eq(self.texts.get(i), r.text) { return }
            i += 1
        }
        self.effects.push(r.action)
        self.texts.push(r.text)
        self.tools.push(r.tool)
        self.has_specs.push(if r.has_spec { 1 } else { 0 })
        self.specs.push(r.spec)
        self.trusteds.push(if r.trusted { 1 } else { 0 })
    }

    /// Adds allow/ask/deny lists from JSON object at `obj_idx` in `doc`.
    /// Returns `""` on success, or the invalid rule text on error.
    pub fn add_config(mut self, doc: JsonDoc, obj_idx: i64, trusted: bool, base: str) -> str {
        if obj_idx < 0 || doc.node_kind(obj_idx) != json_util.J_OBJECT {
            return "permissions must be an object of allow/ask/deny lists"
        }
        let err1 = self.add_config_list(doc, doc.obj_find(obj_idx, "allow"), EFF_ALLOW, trusted, base)
        if str.len(err1) > 0 { return err1 }
        let err2 = self.add_config_list(doc, doc.obj_find(obj_idx, "ask"), EFF_ASK, trusted, base)
        if str.len(err2) > 0 { return err2 }
        self.add_config_list(doc, doc.obj_find(obj_idx, "deny"), EFF_DENY, trusted, base)
    }

    fn add_config_list(mut self, doc: JsonDoc, arr_idx: i64, eff: i64, trusted: bool, base: str) -> str {
        if arr_idx < 0 { return "" }
        if doc.node_kind(arr_idx) != json_util.J_ARRAY { return "permission rules must be strings" }
        let end = doc.node_end(arr_idx)
        var cur = arr_idx + 1
        while cur < end {
            if doc.node_kind(cur) != json_util.J_STRING { return "permission rules must be strings" }
            let raw = doc.node_str(cur)
            let text = if str.len(base) > 0 { absolutize(raw, base) } else { util.str_clone(raw) }
            var r = parse_rule(eff, text)
            if !r.valid { return raw }
            r.trusted = trusted
            self.add_rule(r)
            cur = doc.node_next(cur)
        }
        ""
    }

    pub fn decide(self, call: RuleCall) -> RuleDecision {
        self.decide_with(call, false, false)
    }

    pub fn decide_trusted(self, call: RuleCall) -> RuleDecision {
        self.decide_with(call, true, false)
    }

    pub fn decide_reviewed(self, call: RuleCall) -> RuleDecision {
        self.decide_with(call, false, true)
    }

    fn rule_counts(self, i: i64, trusted_only: bool, skip_broad: bool) -> bool {
        if trusted_only && self.trusteds[i] == 0 { return false }
        if skip_broad && self.effects[i] == EFF_ALLOW {
            if is_broad_shell(self.tools.get(i), self.has_specs[i] != 0, self.specs.get(i)) { return false }
        }
        true
    }

    fn decide_with(self, call: RuleCall, trusted_only: bool, skip_broad: bool) -> RuleDecision {
        var best_matched = false
        var best_eff: i64 = -1
        var best_text = ""
        var i: i64 = 0
        while i < self.effects.len() {
            if !self.rule_counts(i, trusted_only, skip_broad) { i += 1; continue }
            if !rule_applies(self.effects[i], self.tools.get(i), self.has_specs[i] != 0, self.specs.get(i), call) {
                i += 1
                continue
            }
            let eff = self.effects[i]
            if !best_matched || eff > best_eff {
                best_matched = true
                best_eff = eff
                best_text = self.texts.get(i)
            }
            if eff == EFF_DENY {
                return RuleDecision { matched: true, action: EFF_DENY, text: best_text }
            }
            i += 1
        }
        if best_matched && best_eff == EFF_ALLOW && call.kind == CALL_SHELL {
            if !self.shell_allowed(call, trusted_only, skip_broad) {
                return RuleDecision { matched: false, action: EFF_ALLOW, text: "" }
            }
        }
        RuleDecision { matched: best_matched, action: best_eff, text: best_text }
    }

    fn shell_allowed(self, call: RuleCall, trusted_only: bool, skip_broad: bool) -> bool {
        if has_substitution(call.subject) { return false }
        let parts = split_command(call.subject)
        if parts.len() == 0 { return false }
        var pi: i64 = 0
        while pi < parts.len() {
            let part = parts.get(pi)
            if has_file_redirect(part) { return false }
            var ok = false
            var ri: i64 = 0
            while ri < self.effects.len() {
                if self.effects[ri] == EFF_ALLOW && tool_matches(self.tools.get(ri), call.tool) && self.rule_counts(ri, trusted_only, skip_broad) {
                    if self.has_specs[ri] == 0 || command_matches(self.specs.get(ri), part) {
                        ok = true
                        break
                    }
                }
                ri += 1
            }
            if !ok { return false }
            pi += 1
        }
        true
    }

    /// The deny and ask rules for files, with symlinks resolved in the literal start of each
    /// pattern. Tools see resolved paths, which `read(~/private/**)` would miss when `~` or
    /// `~/private` is a symlink. Allow rules are left out: following a symlink in a repository
    /// must not widen what they grant.
    pub fn resolved_limits(self, env: Dict, cwd: str) -> RuleSet with fs.Read {
        var out = RuleSet.new()
        var i: i64 = 0
        while i < self.effects.len() {
            let tool = self.tools.get(i)
            if self.effects[i] != EFF_ALLOW && self.has_specs[i] != 0 &&
               !str.eq(tool, "bash") && !str.eq(tool, "web_fetch") && !str.eq(tool, "hook") {
                let spec = self.specs.get(i)
                let real = resolve_pattern(env, cwd, spec)
                if !str.eq(real, spec) { out.push_rule(self, i, real) }
            }
            i += 1
        }
        out
    }

    /// Every deny and ask rule, as written and resolved, for checking many files in one search.
    pub fn search_limits(self, env: Dict, cwd: str) -> RuleSet with fs.Read {
        var out = self.resolved_limits(env, cwd)
        var i: i64 = 0
        while i < self.effects.len() {
            if self.effects[i] != EFF_ALLOW { out.push_rule(self, i, self.specs.get(i)) }
            i += 1
        }
        out
    }

    fn push_rule(mut self, from: RuleSet, i: i64, spec: str) {
        self.effects.push(from.effects[i])
        self.texts.push(from.texts.get(i))
        self.tools.push(from.tools.get(i))
        self.has_specs.push(from.has_specs[i])
        self.specs.push(spec)
        self.trusteds.push(from.trusteds[i])
    }

    /// True if any deny or ask rule covers reading `abs` by `tool` (`grep`/`glob`).
    pub fn blocks_read(self, tool: str, abs: str, cwd: str, home: str) -> bool {
        let call = RuleCall { tool: tool, kind: CALL_PATH, subject: abs, cwd: cwd, home: home }
        var i: i64 = 0
        while i < self.effects.len() {
            if self.effects[i] != EFF_ALLOW {
                if rule_applies(self.effects[i], self.tools.get(i), self.has_specs[i] != 0, self.specs.get(i), call) {
                    return true
                }
            }
            i += 1
        }
        false
    }

    /// Hosts allowed by `web_fetch(domain:...)` allow rules.
    pub fn trusted_hosts(self) -> StrVec {
        var out = StrVec.new()
        var i: i64 = 0
        while i < self.effects.len() {
            if self.effects[i] == EFF_ALLOW && str.eq(self.tools.get(i), "web_fetch") && self.has_specs[i] != 0 {
                let sp = self.specs.get(i)
                if str.starts_with(sp, "domain:") {
                    out.push(str.slice(sp, 7, str.len(sp)))
                }
            }
            i += 1
        }
        out
    }
}

/// `pattern` made absolute, with symlinks resolved up to its first wildcard.
fn resolve_pattern(env: Dict, cwd: str, pattern: str) -> str with fs.Read {
    let full = util.lexical_path(env, cwd, pattern)
    let parts = str.split(full, "/")
    var head = ""
    var i: i64 = 0
    while i < parts.len() && !glob.has_meta(parts.get(i)) {
        head = if i == 0 { parts.get(i) } else { head + "/" + parts.get(i) }
        i += 1
    }
    var out = if str.len(head) == 0 { "" } else { util.canonical_path(env, "/", head) }
    while i < parts.len() {
        out = util.trim_end_chars(out, "/") + "/" + parts.get(i)
        i += 1
    }
    out
}

fn tool_matches(rule_tool: str, tool: str) -> bool {
    if glob.star_match(rule_tool, tool) { return true }
    if str.eq(rule_tool, "edit") && str.eq(tool, "write") { return true }
    if str.eq(rule_tool, "read") && (str.eq(tool, "grep") || str.eq(tool, "glob")) { return true }
    false
}

fn rule_applies(eff: i64, rtool: str, has_spec: bool, spec: str, call: RuleCall) -> bool {
    if !tool_matches(rtool, call.tool) { return false }
    if !has_spec { return true }
    if call.kind == CALL_SHELL {
        if command_matches(spec, call.subject) { return true }
        if eff == EFF_ALLOW { return false }
        let parts = split_command(call.subject)
        var i: i64 = 0
        while i < parts.len() {
            if command_matches(spec, parts.get(i)) { return true }
            i += 1
        }
        return false
    }
    if call.kind == CALL_PATH {
        var pat = util.str_clone(spec)
        if str.starts_with(pat, "~/") {
            pat = call.home + str.slice(pat, 1, str.len(pat))
        } else if !util.is_abs(pat) {
            if str.starts_with(pat, "./") { pat = str.slice(pat, 2, str.len(pat)) }
            pat = util.trim_end_chars(call.cwd, "/") + "/" + pat
        }
        // A limit holds for every spelling the disk accepts, also before the file exists
        if eff != EFF_ALLOW && util.folds_paths() { return glob.glob_match(util.fold_path(pat), util.fold_path(call.subject)) }
        return glob.glob_match(pat, call.subject)
    }
    if call.kind == CALL_URL {
        if !str.starts_with(spec, "domain:") { return false }
        let h = url_host(call.subject)
        if str.len(h) == 0 { return false }
        return host_matches(str.slice(spec, 7, str.len(spec)), h)
    }
    false
}

pub fn command_matches(spec_in: str, cmd_in: str) -> bool {
    let cmd = util.trim_space(cmd_in)
    var spec = util.trim_space(spec_in)
    let legacy_colon = str.ends_with(spec, ":*")
    if legacy_colon {
        spec = str.slice(spec, 0, str.len(spec) - 2)
        return str.eq(cmd, spec) || (str.starts_with(cmd, spec) && str.len(cmd) > str.len(spec) && str.byte_at(cmd, str.len(spec)) == 32)
    }
    if str.ends_with(spec, " *") {
        let prefix = util.trim_space(str.slice(spec, 0, str.len(spec) - 2))
        if str.eq(cmd, prefix) { return true }
    }
    glob.star_match(spec, cmd)
}

pub fn has_substitution(cmd: str) -> bool {
    let n = str.len(cmd)
    var quote: i64 = 0
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(cmd, i)
        if quote == 39 {
            if c == 39 { quote = 0 }
            i += 1
            continue
        }
        if c == 92 { i += 2; continue }
        if c == 39 && quote == 0 { quote = 39 }
        else if c == 34 { quote = if quote == 34 { 0 } else { 34 } }
        if c == 96 { return true } // backtick
        if c == 36 && i + 1 < n && str.byte_at(cmd, i + 1) == 40 { return true } // $(
        if (c == 60 || c == 62) && i + 1 < n && str.byte_at(cmd, i + 1) == 40 && quote == 0 { return true } // <( >(
        i += 1
    }
    false
}

pub fn split_command(cmd: str) -> StrVec {
    var out = StrVec.new()
    let n = str.len(cmd)
    var quote: i64 = 0
    var start: i64 = 0
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(cmd, i)
        if quote == 39 {
            if c == 39 { quote = 0 }
            i += 1
            continue
        }
        if c == 92 { i += 2; continue }
        if c == 34 { quote = if quote == 34 { 0 } else { 34 }; i += 1; continue }
        if quote == 34 { i += 1; continue }
        if c == 39 { quote = 39; i += 1; continue }
        var sep: i64 = 0
        if (c == 38 || c == 124) && i + 1 < n && str.byte_at(cmd, i + 1) == c { sep = 2 }
        else if c == 59 || c == 124 || c == 38 || c == 10 { sep = 1 }
        if sep == 0 { i += 1; continue }
        if c == 38 && sep == 1 && ((i > 0 && str.byte_at(cmd, i - 1) == 62) || (i + 1 < n && str.byte_at(cmd, i + 1) == 62)) {
            i += 1
            continue
        }
        let part = util.trim_space(str.slice(cmd, start, i))
        if str.len(part) > 0 { out.push(part) }
        i += sep
        start = i
    }
    let last = util.trim_space(str.slice(cmd, start, n))
    if str.len(last) > 0 { out.push(last) }
    out
}

pub fn has_file_redirect(part: str) -> bool {
    let n = str.len(part)
    var quote: i64 = 0
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(part, i)
        if quote != 0 {
            if c == quote { quote = 0 }
            else if c == 92 && quote == 34 { i += 1 }
            i += 1
            continue
        }
        if c == 92 { i += 2; continue }
        if c == 39 || c == 34 { quote = c; i += 1; continue }
        if c != 62 { i += 1; continue } // >
        var j = i + 1
        if j < n && (str.byte_at(part, j) == 62 || str.byte_at(part, j) == 124) { j += 1 }
        while j < n && (str.byte_at(part, j) == 32 || str.byte_at(part, j) == 9) { j += 1 }
        if j < n && str.byte_at(part, j) == 38 { i = j + 1; continue }
        if str.starts_with(str.slice(part, j, n), "/dev/null") { i = j + 9; continue }
        return true
    }
    false
}

fn is_wrapper_prog(prog: str) -> bool {
    str.eq(prog, "sh") || str.eq(prog, "bash") || str.eq(prog, "zsh") || str.eq(prog, "fish") ||
    str.eq(prog, "dash") || str.eq(prog, "ksh") || str.eq(prog, "pwsh") || str.eq(prog, "powershell") ||
    str.eq(prog, "cmd") || str.eq(prog, "python") || str.eq(prog, "python3") || str.eq(prog, "python2") ||
    str.eq(prog, "node") || str.eq(prog, "deno") || str.eq(prog, "bun") || str.eq(prog, "ruby") ||
    str.eq(prog, "perl") || str.eq(prog, "php") || str.eq(prog, "lua") || str.eq(prog, "tclsh") ||
    str.eq(prog, "osascript") || str.eq(prog, "env") || str.eq(prog, "sudo") || str.eq(prog, "doas") ||
    str.eq(prog, "su") || str.eq(prog, "xargs") || str.eq(prog, "find") || str.eq(prog, "eval") ||
    str.eq(prog, "exec") || str.eq(prog, "command") || str.eq(prog, "builtin") || str.eq(prog, "nohup") ||
    str.eq(prog, "time") || str.eq(prog, "timeout") || str.eq(prog, "nice") || str.eq(prog, "ionice") ||
    str.eq(prog, "watch") || str.eq(prog, "ssh") || str.eq(prog, "script") || str.eq(prog, "busybox") ||
    str.eq(prog, "npx") || str.eq(prog, "pnpx") || str.eq(prog, "bunx") || str.eq(prog, "uvx") ||
    str.eq(prog, "pipx") || str.eq(prog, "awk") || str.eq(prog, "gawk") || str.eq(prog, "sed") ||
    str.eq(prog, "make") || str.eq(prog, "parallel") || str.eq(prog, "strace") || str.eq(prog, "gdb") ||
    str.eq(prog, "chroot") || str.eq(prog, "unshare") || str.eq(prog, "flock") || str.eq(prog, "stdbuf") ||
    str.eq(prog, "setsid") || str.eq(prog, "systemd-run") || str.eq(prog, "docker") ||
    str.eq(prog, "podman") || str.eq(prog, "kubectl") || str.eq(prog, "git")
}

fn is_script_runner_prefix(prefix: str) -> bool {
    let runners = "npm run|npm exec|pnpm run|pnpm exec|pnpm dlx|yarn run|yarn dlx|bun run|cargo run|go run|uv run|poetry run|pdm run|mise run|mise exec|just|task"
    let list = str.split(runners, "|")
    var i: i64 = 0
    while i < list.len() {
        let sr = list.get(i)
        if str.starts_with(prefix, sr) && (str.len(prefix) == str.len(sr) || str.byte_at(prefix, str.len(sr)) == 32) {
            return true
        }
        i += 1
    }
    false
}

fn runs_anything(prefix: str) -> bool {
    let toks = split_ws(prefix)
    if toks.len() == 0 { return true }
    let prog = util.basename(toks.get(0))
    if !is_wrapper_prog(prog) { return false }
    let scoped = str.eq(prog, "git") || str.eq(prog, "docker") || str.eq(prog, "podman") ||
                 str.eq(prog, "kubectl") || str.eq(prog, "make")
    if scoped && toks.len() >= 2 {
        let sub = toks.get(1)
        if !str.eq(sub, "exec") && !str.eq(sub, "run") && !str.eq(sub, "-c") { return false }
    }
    true
}

fn is_broad_shell(tool: str, has_spec: bool, spec_in: str) -> bool {
    if !(str.eq(tool, "bash") || str.eq(tool, "*") || glob.star_match(tool, "bash")) { return false }
    if !has_spec { return true }
    var spec = util.trim_space(spec_in)
    if str.len(spec) == 0 || str.byte_at(spec, 0) == 42 { return true }
    if str.ends_with(spec, ":*") { spec = str.slice(spec, 0, str.len(spec) - 2) }
    else if str.ends_with(spec, " *") { spec = str.slice(spec, 0, str.len(spec) - 2) }
    else if !str.contains(spec, "*") { return false }
    let star = str.find(spec, "*")
    let prefix = util.trim_space(if star >= 0 { str.slice(spec, 0, star) } else { spec })
    if str.len(prefix) == 0 || runs_anything(prefix) { return true }
    is_script_runner_prefix(prefix)
}

fn split_ws(s: str) -> StrVec {
    var out = StrVec.new()
    let n = str.len(s)
    var i: i64 = 0
    while i < n {
        while i < n && (str.byte_at(s, i) == 32 || str.byte_at(s, i) == 9) { i += 1 }
        if i >= n { break }
        let start = i
        while i < n && str.byte_at(s, i) != 32 && str.byte_at(s, i) != 9 { i += 1 }
        out.push(str.slice(s, start, i))
    }
    out
}

pub fn command_prefix(cmd: str) -> str {
    let toks = split_ws(cmd)
    var idx: i64 = 0
    while idx < toks.len() {
        let t = toks.get(idx)
        let eq = str.find(t, "=")
        if eq > 0 && str.byte_at(t, 0) != 45 {
            idx += 1
            continue
        }
        break
    }
    if idx >= toks.len() { return "" }
    let first = toks.get(idx)
    if idx + 1 >= toks.len() { return first }
    let second = toks.get(idx + 1)
    if str.len(second) == 0 || str.byte_at(second, 0) == 45 { return first }
    var j: i64 = 0
    while j < str.len(second) {
        let c = str.byte_at(second, j)
        if !(util.is_ascii_alnum(c) || c == 45 || c == 95 || c == 58) { return first }
        j += 1
    }
    first + " " + second
}

pub fn suggest(call: RuleCall) -> StrVec {
    var out = StrVec.new()
    if call.kind == CALL_SHELL {
        if has_substitution(call.subject) { return out }
        let parts = split_command(call.subject)
        var i: i64 = 0
        while i < parts.len() {
            let part = parts.get(i)
            let prefix = command_prefix(part)
            if str.len(prefix) == 0 || has_file_redirect(part) || runs_anything(prefix) {
                return StrVec.new()
            }
            let r = call.tool + "(" + prefix + " *)"
            if !util.strvec_contains(out, r) { out.push(r) }
            i += 1
        }
        return out
    }
    if call.kind == CALL_PATH {
        let cwd_t = util.trim_end_chars(call.cwd, "/")
        let rel = if str.len(call.subject) > str.len(cwd_t) + 1 && str.starts_with(call.subject, cwd_t) && str.byte_at(call.subject, str.len(cwd_t)) == 47 {
            str.slice(call.subject, str.len(cwd_t) + 1, str.len(call.subject))
        } else {
            util.str_clone(call.subject)
        }
        let tool = if str.eq(call.tool, "write") { "edit" } else { util.str_clone(call.tool) }
        let dir = util.dirname(rel)
        if util.is_abs(rel) {
            out.push(tool + "(" + (if str.len(dir) > 0 { dir } else { rel }) + "/**)")
        } else if !str.eq(dir, ".") {
            out.push(tool + "(" + dir + "/**)")
        } else {
            out.push(tool + "(*)")
        }
        return out
    }
    if call.kind == CALL_URL {
        let h = url_host(call.subject)
        if str.len(h) > 0 { out.push(call.tool + "(domain:" + h + ")") }
        return out
    }
    out.push(call.tool)
    out
}

test "rules engine" {
    var rs = RuleSet.new()
    let doc = json.parse("{\"allow\":[\"bash(git status *)\",\"bash(ls *)\",\"edit(src/**)\",\"web_fetch(domain:docs.rs)\",\"mcp__gh__*\"],\"ask\":[\"bash(git push *)\"],\"deny\":[\"bash(rm -rf *)\",\"read(.env)\"]}")
    assert(str.len(rs.add_config(doc, 0, true, "")) == 0)
    let d1 = rs.decide(RuleCall { tool: "bash", kind: CALL_SHELL, subject: "git status && ls -la", cwd: "/w", home: "/h" })
    assert(d1.matched && d1.action == EFF_ALLOW)
    let d2 = rs.decide(RuleCall { tool: "bash", kind: CALL_SHELL, subject: "git status && curl x", cwd: "/w", home: "/h" })
    assert(!d2.matched)
    let d3 = rs.decide(RuleCall { tool: "bash", kind: CALL_SHELL, subject: "ls && rm -rf /", cwd: "/w", home: "/h" })
    assert(d3.matched && d3.action == EFF_DENY)
    let d4 = rs.decide(RuleCall { tool: "grep", kind: CALL_PATH, subject: "/w/.env", cwd: "/w", home: "/h" })
    assert(d4.matched && d4.action == EFF_DENY)
    let d5 = rs.decide(RuleCall { tool: "web_fetch", kind: CALL_URL, subject: "https://docs.rs/x", cwd: "/w", home: "/h" })
    assert(d5.matched && d5.action == EFF_ALLOW)
    assert(is_broad_shell("bash", true, "*"))
    assert(is_broad_shell("bash", true, "python *"))
    assert(!is_broad_shell("bash", true, "git status *"))
    let sg = suggest(RuleCall { tool: "edit", kind: CALL_PATH, subject: "/w/README.md", cwd: "/w", home: "/h" })
    assert(sg.len() == 1 && str.eq(sg.get(0), "edit(*)"))
}
