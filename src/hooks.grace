//! Lifecycle hooks (`session_start`, `user_prompt`, `before_tool`, `after_tool`, `stop`, `notification`).
//!
//! Shell hooks run inside the OS sandbox with JSON payload on stdin and
//! `OI_HOOK_EVENT`, `OI_SESSION_ID`, `OI_TOOL_NAME`, `OI_FILE`, `OI_MESSAGE` set.
//! Exit 0 = success, exit 2 = block/deny/continue, other exit codes = warning notice.

use std.str
use std.fs
use std.sys
use std.sys.{Command, Child}
use std.net
use std.json
use std.thread
use std.regex_pure
use std.collections.{Dict}
use util
use json_util
use config
use rules
use platform
use sandbox
use scope
use tools

pub const MAX_STOP_CONTINUES: i64 = 8

pub const HOOK_APPROVE_ALLOW: i64 = 0
pub const HOOK_APPROVE_DENY: i64  = 1
pub const HOOK_APPROVE_ASK: i64   = 2

pub struct HookApproval {
    pub action: i64,
    pub notice: str,
    pub summary: str,
    pub suggest: StrVec,
}

pub struct HookAnswer {
    pub context: str,
    pub append: str,
    pub continue_msg: str,
    pub deny: str,
    pub block: str,
    pub has_content: bool,
    pub content: str,
    pub has_input: bool,
    pub input_json: str,
    pub stopped: bool,
}

pub struct ShellHookResult {
    pub code: i64,
    pub stdout: str,
    pub stderr: str,
    pub timed_out: bool,
}

pub fn empty_answer() -> HookAnswer {
    HookAnswer {
        context: "", append: "", continue_msg: "", deny: "", block: "",
        has_content: false, content: "", has_input: false, input_json: "", stopped: false,
    }
}

pub fn matches_tool(matcher: str, tool: str) -> bool {
    if str.len(matcher) == 0 || str.len(tool) == 0 { return true }
    if str.eq(matcher, "*") { return true }
    let re = regex_pure.compile("^(?:" + matcher + ")$")
    if !re.is_valid() { return str.eq(matcher, tool) }
    re.is_match(tool)
}

pub fn matching_shell_hooks(cfg: config.Config, ev: i64, tool: str) -> Vec[i64] {
    var out: Vec[i64] = Vec.new()
    var i: i64 = 0
    while i < cfg.hook_events.len() {
        if cfg.hook_events[i] == ev && matches_tool(cfg.hook_matchers.get(i), tool) {
            out.push(i)
        }
        i += 1
    }
    out
}

pub fn has_shell_hooks(cfg: config.Config, ev: i64) -> bool {
    var i: i64 = 0
    while i < cfg.hook_events.len() {
        if cfg.hook_events[i] == ev { return true }
        i += 1
    }
    false
}

/// Checks whether an untrusted shell hook from `.oi/config.json` may run.
pub fn check_untrusted_approval(cfg: config.Config, mode: i64, ev: i64, command: str) -> HookApproval {
    let cmd = util.trim_space(command)
    var allowed = false
    var i: i64 = 0
    while i < cfg.permissions.len() {
        if str.eq(cfg.permissions.tools.get(i), "hook") {
            let has_spec = cfg.permissions.has_specs[i] != 0
            let spec = cfg.permissions.specs.get(i)
            if !has_spec || str.eq(spec, cmd) {
                let eff = cfg.permissions.effects[i]
                if eff == rules.EFF_DENY {
                    return HookApproval {
                        action: HOOK_APPROVE_DENY,
                        notice: "hook not run (denied by rule " + cfg.permissions.texts.get(i) + "): " + util.first_line(command, 120),
                        summary: "",
                        suggest: StrVec.new(),
                    }
                }
                if eff == rules.EFF_ALLOW && cfg.permissions.trusteds[i] != 0 {
                    allowed = true
                }
            }
        }
        i += 1
    }
    if allowed {
        return HookApproval { action: HOOK_APPROVE_ALLOW, notice: "", summary: "", suggest: StrVec.new() }
    }
    if mode == config.MODE_READ_ONLY {
        return HookApproval {
            action: HOOK_APPROVE_DENY,
            notice: "project hook not run in read-only mode: " + util.first_line(command, 120),
            summary: "",
            suggest: StrVec.new(),
        }
    }
    if mode == config.MODE_YOLO && cfg.mode_by_user {
        return HookApproval { action: HOOK_APPROVE_ALLOW, notice: "", summary: "", suggest: StrVec.new() }
    }
    var sg = StrVec.new()
    if str.len(cmd) > 0 && str.find(cmd, "\n") < 0 {
        sg.push("hook(" + cmd + ")")
    }
    HookApproval {
        action: HOOK_APPROVE_ASK,
        notice: "",
        summary: config.hook_event_name(ev) + " hook (from .oi/config.json): " + util.first_line(command, 160),
        suggest: sg,
    }
}

fn join_nl(a: str, b: str) -> str {
    if str.len(a) == 0 { return util.str_clone(b) }
    if str.len(b) == 0 { return util.str_clone(a) }
    a + "\n" + b
}

/// Folds a JSON hook response object into `ans`.
pub fn merge_json(mut ans: HookAnswer, raw_json: str) {
    let doc = json.parse(raw_json)
    if !doc.is_valid() || doc.node_kind(0) != json_util.J_OBJECT { return }
    let ctx = json_util.obj_str_or(doc, 0, "context", "")
    if str.len(ctx) > 0 { ans.context = join_nl(ans.context, ctx) }
    let app = json_util.obj_str_or(doc, 0, "append", "")
    if str.len(app) > 0 { ans.append = join_nl(ans.append, app) }
    let cont = json_util.obj_str_or(doc, 0, "continue", "")
    if str.len(cont) > 0 { ans.continue_msg = join_nl(ans.continue_msg, cont) }
    let den = json_util.obj_str_or(doc, 0, "deny", "")
    if str.len(den) > 0 && str.len(ans.deny) == 0 { ans.deny = den; ans.stopped = true }
    let blk = json_util.obj_str_or(doc, 0, "block", "")
    if str.len(blk) > 0 && str.len(ans.block) == 0 { ans.block = blk; ans.stopped = true }
    let cidx = doc.obj_find(0, "content")
    if cidx >= 0 && doc.node_kind(cidx) == json_util.J_STRING {
        ans.has_content = true
        ans.content = doc.node_str(cidx)
    }
    let iidx = doc.obj_find(0, "input")
    if iidx >= 0 && doc.node_kind(iidx) == json_util.J_OBJECT {
        ans.has_input = true
        ans.input_json = json_util.node_raw(doc, iidx)
    }
}

/// Interprets a shell hook result, mutating `ans` and returning any user notice string.
pub fn fold_shell_result(ev: i64, command: str, r: ShellHookResult, mut ans: HookAnswer) -> str {
    let label = util.first_line(command, 80)
    let ev_name = config.hook_event_name(ev)
    if r.timed_out {
        return ev_name + " hook timed out: " + label
    }
    let out = util.trim_space(r.stdout)
    let err = util.trim_space(r.stderr)
    if r.code == 0 {
        if str.len(out) > 0 {
            if str.byte_at(out, 0) == 123 { // '{'
                let doc = json.parse(out)
                if doc.is_valid() && doc.node_kind(0) == json_util.J_OBJECT {
                    merge_json(mut ans, out)
                    return ""
                }
            }
            if ev == config.HOOK_SESSION_START || ev == config.HOOK_USER_PROMPT {
                ans.context = join_nl(ans.context, out)
                return ""
            }
            return ev_name + " hook: " + util.first_line(out, 300)
        }
        return ""
    }
    if r.code == 2 {
        let why = if str.len(err) > 0 { err } else if str.len(out) > 0 { out } else { "blocked by hook" }
        if ev == config.HOOK_BEFORE_TOOL {
            if str.len(ans.deny) == 0 { ans.deny = why; ans.stopped = true }
            return ""
        }
        if ev == config.HOOK_USER_PROMPT {
            if str.len(ans.block) == 0 { ans.block = why; ans.stopped = true }
            return ""
        }
        if ev == config.HOOK_STOP {
            ans.continue_msg = join_nl(ans.continue_msg, why)
            return ""
        }
        if ev == config.HOOK_AFTER_TOOL {
            ans.append = join_nl(ans.append, why)
            return ""
        }
        return ev_name + " hook: " + util.first_line(why, 300)
    }
    let sep = if str.len(err) > 0 { ": " } else { "" }
    ev_name + " hook failed (exit " + str.from_i64(r.code) + "): " + label + sep + util.first_line(err, 200)
}

/// Runs one shell hook with payload on stdin and separate stdout/stderr capture.
pub fn run_shell_hook(
    cfg: config.Config,
    env_base: Dict,
    self_exe: str,
    pool: scope.ScopePool,
    scope_id: i64,
    ev: i64,
    command: str,
    timeout_ms: i64,
    tool_name: str,
    payload_json: str,
    cancel: scope.CancelToken,
) -> ShellHookResult with fs.Read {
    let sh_argv = platform.shell_argv(env_base, command)
    let roots = pool.write_roots(cfg, env_base, scope_id)
    let net = pool.network(cfg, scope_id)
    let nar = pool.roots_narrowed(scope_id)
    let argv = sandbox.wrap_argv(self_exe, cfg.sandbox, env_base, roots, StrVec.new(), net, nar, sh_argv)

    let cwd = pool.scopes[scope_id].cwd
    let sid = pool.scopes[scope_id].sid
    var env = Dict.new()
    let ks = env_base.keys()
    var ki: i64 = 0
    while ki < ks.len() {
        let k = ks.get(ki)
        env.set(k, env_base.get(k))
        ki += 1
    }
    env.set("OI_HOOK_EVENT", config.hook_event_name(ev))
    env.set("OI_SESSION_ID", sid)
    if str.len(tool_name) > 0 { env.set("OI_TOOL_NAME", tool_name) }
    let pdoc = json.parse(payload_json)
    if pdoc.is_valid() && pdoc.node_kind(0) == json_util.J_OBJECT {
        let iidx = pdoc.obj_find(0, "input")
        if iidx >= 0 && pdoc.node_kind(iidx) == json_util.J_OBJECT {
            let file = json_util.obj_str_or(pdoc, iidx, "path", "")
            if str.len(file) > 0 { env.set("OI_FILE", file) }
        }
        let msg = json_util.obj_str_or(pdoc, 0, "message", "")
        if str.len(msg) > 0 { env.set("OI_MESSAGE", msg) }
    }

    var cmd = Command.from_argv(argv)
    cmd.cwd(cwd)
    cmd.env_clear()
    cmd.env_entries(tools.env_dict_to_entries(env))
    cmd.stdin(sys.STDIO_PIPE)
    cmd.stdout(sys.STDIO_PIPE)
    cmd.stderr(sys.STDIO_PIPE)
    cmd.new_session(true)
    var child = cmd.spawn()
    if !child.is_valid() {
        return ShellHookResult { code: -1, stdout: "", stderr: "spawn failed", timed_out: false }
    }

    // Write stdin on a helper thread so large payloads cannot deadlock if hook exits early
    let stdin_fd = child.stdin_fd
    let stdin_data = util.str_clone(payload_json)
    var writer = thread.spawn(move || {
        if str.len(stdin_data) > 0 {
            let _ = net.fd_write_all(stdin_fd, Bytes.from_str(stdin_data), 0, str.len(stdin_data))
        }
        net.fd_close(stdin_fd)
        0
    })

    var out_buf = Bytes.new()
    var err_buf = Bytes.new()
    var out_eof = false
    var err_eof = false
    let eff_timeout = if timeout_ms > 0 { timeout_ms } else { 30000 }
    let deadline = util.mono_ms() + eff_timeout
    var timed_out = false

    while !out_eof || !err_eof {
        var did_io = false
        if !out_eof && child.poll_stdout(50) {
            let ch = child.read_stdout(8192)
            if ch.len() == 0 { out_eof = true }
            else {
                did_io = true
                if out_buf.len() < 1048576 { out_buf.push_bytes(ch) }
            }
        }
        if !err_eof && child.poll_stderr(if did_io { 0 } else { 50 }) {
            let ch = child.read_stderr(8192)
            if ch.len() == 0 { err_eof = true }
            else {
                did_io = true
                if err_buf.len() < 1048576 { err_buf.push_bytes(ch) }
            }
        }
        if util.mono_ms() > deadline || cancel.requested() {
            timed_out = true
            break
        }
        if !did_io {
            let st = child.try_wait()
            if st >= 0 {
                while !out_eof {
                    let ch = child.read_stdout(8192)
                    if ch.len() == 0 { out_eof = true } else if out_buf.len() < 1048576 { out_buf.push_bytes(ch) }
                }
                while !err_eof {
                    let ch = child.read_stderr(8192)
                    if ch.len() == 0 { err_eof = true } else if err_buf.len() < 1048576 { err_buf.push_bytes(ch) }
                }
                break
            }
        }
    }
    if timed_out {
        let _ = child.kill_group(15)
        let _ = child.kill_group(9)
    }
    let code = child.wait()
    let _ = writer.join()
    child.close_pipes()

    ShellHookResult {
        code: code,
        stdout: out_buf.to_str(),
        stderr: err_buf.to_str(),
        timed_out: timed_out,
    }
}

test "hooks matcher and answer folding" {
    assert(matches_tool("edit|edit_notebook", "edit"))
    assert(matches_tool("edit|edit_notebook", "edit_notebook"))
    assert(!matches_tool("edit|edit_notebook", "edits"))
    assert(matches_tool("*", "anything"))

    var ans = empty_answer()
    let n1 = fold_shell_result(config.HOOK_BEFORE_TOOL, "check.sh", ShellHookResult { code: 2, stdout: "", stderr: "forbidden", timed_out: false }, mut ans)
    assert(str.len(n1) == 0 && ans.stopped && str.eq(ans.deny, "forbidden"))
}
