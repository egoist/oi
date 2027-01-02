//! The `oi` command: argument parsing, one-shot (`-p` / `--prompt-file`),
//! line mode, full-screen TUI, and subcommand dispatch.

use std.str
use std.fs
use std.sys
use std.json
use std.term
use std.term.{Tty}
use std.collections.{Dict}
use util
use json_util
use version
use config
use store
use secrets
use sandbox
use gate
use media
use commands
use expand
use checkpoint
use engine_types
use kernel
use rpc
use cli.commands as cli_cmds
use cli.repl as repl
use cli.tui as tui
use cli.update as update
use cli.mcp_cmd as mcp_cmd
use cli.login_cmd as login_cmd
use cli.markdown as md
use cli.osc as osc

const USAGE_TEXT: str =
    "oi \u{2014} a single-binary coding agent harness (Grace kernel + quickjs-ng plane)\n" +
    "\n" +
    "usage:\n" +
    "  oi [flags]                      interactive session (full-screen terminal UI)\n" +
    "  oi [flags] -p \"prompt\"          one-shot: run a turn, print the answer, exit\n" +
    "  oi [flags] --prompt-file <path> one-shot: read the prompt from a file (or - for stdin)\n" +
    "        [--output-format text|json|stream-json] [--file file ...] [--image file ...]\n" +
    "  oi sessions                     list recent sessions\n" +
    "  oi log [session]                show a session's event tree (\u{25cf} on head path, \u{25c9} head)\n" +
    "  oi rewind <event> [-s session] [--no-files] [--force]\n" +
    "                                  move the head to an earlier event and restore the files\n" +
    "                                  oi wrote since (next turn branches)\n" +
    "  oi checkpoint export <session> [file]\n" +
    "  oi checkpoint import <file>     restore a session exported elsewhere\n" +
    "  oi replay <session> [--plugin a.js ...] [--vs b.js ...] [--deep]\n" +
    "                                  re-run a recorded session against other plugins\n" +
    "  oi rpc                          JSON-RPC 2.0 (ACP) agent over stdio\n" +
    "  oi serve [--port N] [--web]     local HTTP daemon (OpenAPI 3.1 + SSE); --web adds the web UI\n" +
    "           [--token] [--host [IP]] [--allow-host NAME]\n" +
    "                                  --token: require a token on this machine too; --host: listen on\n" +
    "                                  the network and Tailscale too (always needs the token)\n" +
    "  oi secret set <name>            store a secret in the OS keychain (reads stdin)\n" +
    "  oi mcp list|login|logout [server]\n" +
    "                                  MCP servers and their status; OAuth login for HTTP servers\n" +
    "  oi login [codex|grok]           sign in with a ChatGPT or SuperGrok subscription\n" +
    "  oi logout <codex|grok>          sign out of a subscription\n" +
    "  oi usage [codex] [--json]       a subscription's usage limits\n" +
    "  oi models [query] [--refresh]   list models (built-in + oi's catalog); --refresh re-downloads\n" +
    "  oi doctor                       report sandbox, runtime and config status\n" +
    "  oi update [--check]             install the latest release (also automatic, daily)\n" +
    "\n" +
    "flags:\n" +
    "  -s, --session <id>   resume a session          -c, --continue   resume the latest session\n" +
    "      --no-save        ephemeral session: in-memory store, nothing saved to disk\n" +
    "      --prompt-file <p> read one-shot prompt from a file (or - for stdin)\n" +
    "  -y, --yes            auto mode: a reviewer model approves or blocks risky calls\n" +
    "      --yolo           approve every call, unreviewed\n" +
    "      --read-only      deny writes, shell and MCP\n" +
    "  -m, --model <ref>    provider/model (default anthropic/claude-opus-5-5), e.g.\n" +
    "                       openai/gpt-6.3-astra, google/gemini-pro-latest, opencode/claude-opus-5-5\n" +
    "      --effort <lvl>   low|medium|high|xhigh|max (default high)\n" +
    "      --fast           fast mode where the model has it (Claude Opus 5.5, OpenAI):\n" +
    "                       faster output at premium pricing\n" +
    "      --no-net         deny outbound network to shell / MCP children\n" +
    "      --sandbox <m>    on|require|off (default off)\n" +
    "      --write-root <d> extra writable root (repeatable)\n" +
    "      --plugin <file>  load a plugin (repeatable); --no-plugins disables all\n" +
    "      --db <path>      event store (default ~/.local/share/oi/oi.db)\n"

const OUT_TEXT: i64        = 0
const OUT_JSON: i64        = 1
const OUT_STREAM_JSON: i64 = 2

const MAX_PROMPT_FILE_BYTES: i64 = 16 * 1024 * 1024

pub struct Cli {
    pub prompt: str,
    pub prompt_flag: bool,
    pub has_prompt_file: bool,
    pub prompt_file: str,
    pub output: i64,
    pub images: StrVec,
    pub files: StrVec,
    pub session: str,
    pub session_flag: bool,
    pub cont: bool,
    pub no_save: bool,
    pub db_flag: bool,
    pub model_flag: bool,
    pub help: bool,
    pub version: bool,
    pub cmd: str,
    pub rest: StrVec,
    pub keep: StrVec,
}

pub fn empty_cli() -> Cli {
    Cli {
        prompt: "", prompt_flag: false, has_prompt_file: false, prompt_file: "",
        output: OUT_TEXT, images: StrVec.new(), files: StrVec.new(),
        session: "", session_flag: false, cont: false, no_save: false,
        db_flag: false, model_flag: false, help: false, version: false,
        cmd: "", rest: StrVec.new(), keep: StrVec.new(),
    }
}

fn is_known_command(s: str) -> bool {
    str.eq(s, "sessions") || str.eq(s, "log") || str.eq(s, "rewind") ||
    str.eq(s, "checkpoint") || str.eq(s, "doctor") || str.eq(s, "secret") ||
    str.eq(s, "rpc") || str.eq(s, "serve") || str.eq(s, "replay") ||
    str.eq(s, "models") || str.eq(s, "update") || str.eq(s, "mcp") ||
    str.eq(s, "login") || str.eq(s, "logout") || str.eq(s, "usage")
}

/// Parses CLI arguments into `cfg` and `cli`. Returns `""` on success, or an error message.
pub fn parse_args(args: StrVec, mut cfg: config.Config, mut cli: Cli) -> str {
    let n = args.len()
    var i: i64 = 0
    while i < n {
        let a = args.get(i)
        if str.eq(a, "-h") || str.eq(a, "--help") {
            cli.help = true
            return ""
        }
        if str.eq(a, "-v") || str.eq(a, "--version") {
            cli.version = true
            return ""
        }
        if str.eq(a, "-p") || str.eq(a, "--print") {
            if i + 1 >= n { return a + " needs a value" }
            i += 1
            cli.prompt = args.get(i)
            cli.prompt_flag = true
        } else if str.eq(a, "--prompt-file") {
            if i + 1 >= n { return a + " needs a value" }
            i += 1
            cli.has_prompt_file = true
            cli.prompt_file = args.get(i)
        } else if str.eq(a, "--output-format") {
            if i + 1 >= n { return a + " needs a value" }
            i += 1
            let v = args.get(i)
            if str.eq(v, "text") { cli.output = OUT_TEXT }
            else if str.eq(v, "json") { cli.output = OUT_JSON }
            else if str.eq(v, "stream-json") { cli.output = OUT_STREAM_JSON }
            else { return "--output-format must be text, json or stream-json" }
        } else if str.eq(a, "--image") {
            if i + 1 >= n { return a + " needs a value" }
            i += 1
            cli.images.push(args.get(i))
        } else if str.eq(a, "--file") {
            if i + 1 >= n { return a + " needs a value" }
            i += 1
            cli.files.push(args.get(i))
        } else if str.eq(a, "-s") || str.eq(a, "--session") {
            if i + 1 >= n { return a + " needs a value" }
            i += 1
            cli.session = args.get(i)
            cli.session_flag = true
        } else if str.eq(a, "-c") || str.eq(a, "--continue") {
            cli.cont = true
        } else if str.eq(a, "--no-save") {
            cli.no_save = true
        } else if str.eq(a, "-y") || str.eq(a, "--yes") {
            cfg.mode = config.MODE_AUTO
            cfg.mode_by_user = true
            cli.keep.push(a)
        } else if str.eq(a, "--yolo") {
            cfg.mode = config.MODE_YOLO
            cfg.mode_by_user = true
            cli.keep.push(a)
        } else if str.eq(a, "--read-only") {
            cfg.mode = config.MODE_READ_ONLY
            cfg.mode_by_user = true
            cli.keep.push(a)
        } else if str.eq(a, "-m") || str.eq(a, "--model") {
            if i + 1 >= n { return a + " needs a value" }
            i += 1
            cfg.model = args.get(i)
            cli.model_flag = true
        } else if str.eq(a, "--effort") {
            if i + 1 >= n { return a + " needs a value" }
            i += 1
            cfg.effort = args.get(i)
            cli.keep.push(a); cli.keep.push(cfg.effort)
        } else if str.eq(a, "--fast") {
            cfg.fast = true
            cli.keep.push(a)
        } else if str.eq(a, "--no-net") {
            cfg.network = false
            cli.keep.push(a)
        } else if str.eq(a, "--db") {
            if i + 1 >= n { return a + " needs a value" }
            i += 1
            cfg.db_path = args.get(i)
            cli.db_flag = true
            cli.keep.push(a); cli.keep.push(cfg.db_path)
        } else if str.eq(a, "--write-root") {
            if i + 1 >= n { return a + " needs a value" }
            i += 1
            let v = args.get(i)
            cfg.write_roots.push(v)
            cli.keep.push(a); cli.keep.push(v)
        } else if str.eq(a, "--plugin") {
            if i + 1 >= n { return a + " needs a value" }
            i += 1
            let v = args.get(i)
            cfg.plugin_files.push(v)
            cli.keep.push(a); cli.keep.push(v)
        } else if str.eq(a, "--no-plugins") {
            cfg.no_plugins = true
            cli.keep.push(a)
        } else if str.eq(a, "--sandbox") {
            if i + 1 >= n { return a + " needs a value" }
            i += 1
            let v = args.get(i)
            let sb = config.parse_sandbox(v)
            if sb < 0 { return "--sandbox must be on|require|off" }
            cfg.sandbox = sb
            cli.keep.push(a); cli.keep.push(v)
        } else if str.len(cli.cmd) == 0 && !str.starts_with(a, "-") && !cli.prompt_flag && !cli.has_prompt_file {
            cli.cmd = a
        } else {
            cli.rest.push(a)
        }
        i += 1
    }

    var positional_prompt = false
    if str.len(cli.cmd) > 0 && !is_known_command(cli.cmd) {
        var words = StrVec.new()
        words.push(cli.cmd)
        var ri: i64 = 0
        while ri < cli.rest.len() { words.push(cli.rest.get(ri)); ri += 1 }
        cli.prompt = util.join_strvec(words, " ")
        cli.cmd = ""
        positional_prompt = true
    }

    if cli.no_save {
        if cli.cont { return "--no-save cannot be used with --continue (-c)" }
        if cli.session_flag { return "--no-save cannot be used with --session (-s)" }
        if cli.db_flag { return "--no-save cannot be used with --db" }
        cfg.no_save = true
        cfg.db_path = ":memory:"
    }

    if cli.has_prompt_file {
        if cli.prompt_flag { return "cannot use both -p and --prompt-file" }
        if positional_prompt || str.len(cli.cmd) > 0 || cli.rest.len() > 0 {
            return "cannot combine --prompt-file with positional arguments"
        }
    }
    ""
}

pub struct PromptFileRes {
    pub ok: bool,
    pub text: str,
    pub err: str,
}

pub fn read_prompt_file(path: str) -> PromptFileRes with fs.Read {
    if str.len(path) == 0 {
        return PromptFileRes { ok: false, text: "", err: "--prompt-file needs a path" }
    }
    let is_stdin = str.eq(path, "-")
    var raw = ""
    if is_stdin {
        raw = sys.read_stdin_all()
        if str.len(raw) > MAX_PROMPT_FILE_BYTES {
            return PromptFileRes { ok: false, text: "", err: "prompt from stdin exceeds 16 MiB limit" }
        }
    } else {
        if !fs.exists(path) || fs.is_dir(path) {
            return PromptFileRes { ok: false, text: "", err: "cannot read prompt file " + path }
        }
        if fs.file_size(path) > MAX_PROMPT_FILE_BYTES {
            return PromptFileRes { ok: false, text: "", err: "prompt file " + path + " exceeds 16 MiB limit" }
        }
        raw = fs.read_text(path)
    }
    if str.len(util.trim_space(raw)) == 0 {
        if is_stdin { return PromptFileRes { ok: false, text: "", err: "prompt from stdin is empty" } }
        return PromptFileRes { ok: false, text: "", err: "prompt file " + path + " is empty" }
    }
    PromptFileRes { ok: true, text: util.trim_end_chars(raw, "\r\n"), err: "" }
}

// ---- Environment & Process Helpers ---------------------------------------------

fn set_if_env(mut d: Dict, key: str) {
    if sys.has_env(key) { d.set(key, sys.env(key)) }
}

/// Minimal env map for read-only store commands (`sessions`, `log`, `checkpoint export`)
/// avoiding copying all ~120 host environment variables at startup.
fn load_light_env() -> Dict {
    var env = Dict.new()
    set_if_env(mut env, "HOME")
    set_if_env(mut env, "USERPROFILE")
    set_if_env(mut env, "XDG_DATA_HOME")
    set_if_env(mut env, "XDG_CONFIG_HOME")
    set_if_env(mut env, "XDG_CACHE_HOME")
    set_if_env(mut env, "OI_DB")
    set_if_env(mut env, "OI_DATA_DIR")
    set_if_env(mut env, "OI_CONFIG_DIR")
    set_if_env(mut env, "OI_OFFLINE")
    set_if_env(mut env, "OI_NO_UPDATE")
    env
}

fn load_env() -> Dict {
    var env = Dict.new()
    let entries = sys.env_entries()
    var i: i64 = 0
    while i < entries.len() {
        let e = entries.get(i)
        let eq = str.find(e, "=")
        if eq > 0 {
            env.set(str.slice(e, 0, eq), str.slice(e, eq + 1, str.len(e)))
        }
        i += 1
    }
    env
}

fn resume_command(argv0: str, flags: StrVec) -> StrVec {
    let bare = str.len(argv0) > 0 && str.byte_at(argv0, 0) != 45 && !str.contains(argv0, "/") && !str.contains(argv0, "\\")
    let exe = if bare { util.str_clone(argv0) } else {
        let se = sys.self_exe()
        if str.len(se) > 0 { se } else { util.str_clone(argv0) }
    }
    var out = StrVec.new()
    out.push(exe)
    var i: i64 = 0
    while i < flags.len() { out.push(flags.get(i)); i += 1 }
    out
}

fn last_assistant_report(mut k: kernel.Kernel, sid: str) -> str {
    let path = k.store.head_path(sid)
    var i = path.len()
    while i > 0 {
        i -= 1
        if str.eq(path.kinds.get(i), "assistant") {
            let pay_text = path.payloads.get(i) // named, so that Grace frees it
            let doc = json.parse(pay_text)
            if doc.is_valid() && doc.root_kind() == json_util.J_OBJECT {
                let ci = doc.obj_find(0, "content")
                if ci >= 0 && doc.node_kind(ci) == json_util.J_ARRAY {
                    var sb = StringBuilder.new()
                    let cend = doc.node_end(ci)
                    var cur = ci + 1
                    while cur < cend {
                        if str.eq(json_util.obj_str_or(doc, cur, "type", ""), "text") {
                            sb.push_str(json_util.obj_str_or(doc, cur, "text", ""))
                        }
                        cur = doc.node_next(cur)
                    }
                    let txt = util.trim_space(sb.finish())
                    if str.len(txt) > 0 { return txt }
                }
            }
        }
    }
    ""
}

// ---- Line-Mode & Stream-JSON Output Sinks --------------------------------------

struct LineClient {
    tty: bool,
    md: md.Md,
    at_bol: bool,
    in_think: bool,
    last_call: str,
}

impl LineClient {
    fn new(is_tty: bool) -> LineClient {
        var r = md.new_md()
        if is_tty { r.width = term.size_fd(1).cols }
        LineClient { tty: is_tty, md: r, at_bol: true, in_think: false, last_call: "" }
    }

    fn out_print(mut self, s: str) {
        if str.len(s) == 0 { return }
        print(s)
        self.at_bol = str.ends_with(s, "\n")
    }

    fn md_flush(mut self) {
        if !self.tty { return }
        let f = self.md.finish()
        if str.len(f.text) > 0 { print(f.text) }
        if str.len(f.text) > 0 || f.mid_line { self.at_bol = !f.mid_line }
    }

    fn stop_think(mut self) {
        if self.in_think {
            eprint("\x1b[0m\n")
            self.in_think = false
        }
    }

    fn end_think(mut self) {
        self.md_flush()
        self.stop_think()
    }

    fn end_line(mut self) {
        self.end_think()
        if !self.at_bol { self.out_print("\n") }
    }

    fn on_agent_update(mut self, u: engine_types.Update, dim: str, reset: str) {
        var pad = ""
        var pi: i64 = 0
        let d = if u.depth < 4 { u.depth } else { 4 }
        while pi < d { pad = pad + "  "; pi += 1 }
        if u.kind == engine_types.UPD_AGENT_START {
            self.end_think()
            if !self.at_bol { self.out_print("\n") }
            let mag = if self.tty { "\x1b[35m" } else { "" }
            let bld = if self.tty { "\x1b[1m" } else { "" }
            eprintln(pad + mag + "\u{25c6}" + reset + " " + bld + u.agent + reset + " " + dim + util.first_line(u.text, 100) + " \u{00b7} " + u.session_id + reset)
        } else if u.kind == engine_types.UPD_TOOL_CALL {
            self.end_think()
            if !self.at_bol { self.out_print("\n") }
            eprintln(pad + dim + "  " + u.agent + ": " + u.tool_name + " " + util.first_line(u.text, 100) + reset)
        } else if u.kind == engine_types.UPD_AGENT_END {
            self.end_think()
            if !self.at_bol { self.out_print("\n") }
            eprintln(pad + dim + "  " + u.agent + " done: " + u.text + " \u{00b7} " + util.human_tokens(u.tokens_in + u.tokens_out) + " tokens \u{00b7} $" + str.from_f64(u.cost_usd, 2) + reset)
        } else if u.kind == engine_types.UPD_AGENT_STATUS || u.kind == engine_types.UPD_NOTICE {
            eprintln(pad + dim + "  " + u.agent + ": " + u.text + reset)
        } else if u.kind == engine_types.UPD_ERROR {
            let red = if self.tty { "\x1b[31m" } else { "" }
            eprintln(pad + red + "  " + u.agent + ": error: " + u.text + reset)
        }
    }

    fn on_update(mut self, u: engine_types.Update) {
        let dim = if self.tty { "\x1b[2m" } else { "" }
        let reset = if self.tty { "\x1b[0m" } else { "" }
        if u.depth > 0 { self.on_agent_update(u, dim, reset); return }
        if u.kind == engine_types.UPD_TEXT {
            self.stop_think()
            if !self.tty { self.out_print(u.text); return }
            let rendered = self.md.feed(u.text)
            if str.len(rendered) > 0 { print(rendered) }
            self.at_bol = !self.md.col
        } else if u.kind == engine_types.UPD_THINKING {
            if !self.tty { return }
            if !self.in_think {
                self.md_flush()
                eprint("\x1b[2;3m")
                self.in_think = true
            }
            eprint(u.text)
        } else if u.kind == engine_types.UPD_TOOL_CALL {
            self.end_think()
            if !self.at_bol { self.out_print("\n") }
            let cy = if self.tty { "\x1b[36m" } else { "" }
            let bld = if self.tty { "\x1b[1m" } else { "" }
            eprintln(cy + "\u{25cf}" + reset + " " + bld + u.tool_name + reset + " " + dim + util.first_line(u.text, 120) + reset)
            self.last_call = util.str_clone(u.tool_id)
        } else if u.kind == engine_types.UPD_TOOL_RESULT {
            let body = util.trim_space(gate.strip_taint(u.text))
            let color = if u.is_error { if self.tty { "\x1b[31m" } else { "" } } else { dim }
            if !str.eq(u.tool_id, self.last_call) {
                eprintln(dim + "  \u{23bf} (" + u.tool_name + ")" + reset)
            }
            let blen = str.len(body)
            var li: i64 = 0
            var pos: i64 = 0
            while true {
                let nl = str.find_from(body, "\n", pos)
                if li >= 3 {
                    var more: i64 = 1
                    var cur = nl
                    while cur >= 0 {
                        more += 1
                        cur = str.find_from(body, "\n", cur + 1)
                    }
                    eprintln(dim + "  \u{23bf} \u{2026} " + str.from_i64(more) + " more lines" + reset)
                    break
                }
                let line_s = if nl >= 0 { str.slice(body, pos, nl) } else { str.slice(body, pos, blen) }
                eprintln(color + "  \u{23bf} " + util.first_line(line_s, 140) + reset)
                li += 1
                if nl < 0 { break }
                pos = nl + 1
            }
        } else if u.kind == engine_types.UPD_NOTICE {
            self.end_think()
            let yl = if self.tty { "\x1b[33m" } else { "" }
            eprintln(yl + "[" + u.text + "]" + reset)
        } else if u.kind == engine_types.UPD_ERROR {
            self.end_think()
            let rd = if self.tty { "\x1b[31m" } else { "" }
            eprintln(rd + "error: " + u.text + reset)
        } else if u.kind == engine_types.UPD_TURN_END {
            self.end_think()
        }
    }

    fn handle_ask(mut self, mut k: kernel.Kernel, q: engine_types.Ask) {
        let summary = if str.len(q.label) > 0 { "[" + q.label + "] " + q.summary } else { util.str_clone(q.summary) }
        if str.len(q.diff) > 0 {
            self.end_think()
            if !self.at_bol { self.out_print("\n") }
            let lines = str.split(util.trim_end_chars(q.diff, "\n"), "\n")
            let reset = if self.tty { "\x1b[0m" } else { "" }
            var i: i64 = 0
            while i < lines.len() {
                let l = lines.get(i)
                let color = if !self.tty { "" }
                            else if str.starts_with(l, "+++") || str.starts_with(l, "---") { "\x1b[1m" }
                            else if str.starts_with(l, "+") { "\x1b[32m" }
                            else if str.starts_with(l, "-") { "\x1b[31m" }
                            else if str.starts_with(l, "@@") { "\x1b[36m" }
                            else { "\x1b[2m" }
                eprintln(color + l + reset)
                i += 1
            }
        }
        if q.rules.len() > 0 {
            let dim = if self.tty { "\x1b[2m" } else { "" }
            let reset = if self.tty { "\x1b[0m" } else { "" }
            eprintln(dim + "(always saves: " + util.join_strvec(q.rules, ", ") + ")" + reset)
        }
        var ans = self.ask_tty(mut k, q.tool, summary)
        if ans == engine_types.ASK_ALWAYS && q.rules.len() == 0 { ans = engine_types.ASK_YES }
        let _ = k.answer(q.id, ans)
    }

    fn ask_tty(mut self, mut k: kernel.Kernel, tool: str, summary: str) -> i64 {
        self.end_think()
        var tty = Tty.open()
        if !tty.is_open() { return engine_types.ASK_NO }
        defer { tty.close() }
        if !self.at_bol { self.out_print("\n") }
        let raw_ans = tui.ask_raw(mut k, mut tty, tool, summary)
        if raw_ans >= 0 { return raw_ans }
        tty.write("\x1b[1;33m? allow\x1b[0m " + util.first_line(summary, 400) + "  \x1b[2m[y]es / [n]o / [a]lways " + tool + "\x1b[0m ")
        let chunk = tty.read(64)
        let ans = str.to_lower(util.trim_space(chunk.to_str()))
        if str.eq(ans, "y") || str.eq(ans, "yes") { return engine_types.ASK_YES }
        if str.eq(ans, "a") || str.eq(ans, "always") { return engine_types.ASK_ALWAYS }
        engine_types.ASK_NO
    }
}

fn emit_stream_json(u: engine_types.Update) {
    var sb = StringBuilder.with_capacity(256)
    sb.push_str("{\"type\":\"")
    sb.push_str(engine_types.update_kind_name(u.kind))
    sb.push_str("\",\"session_id\":")
    json_util.push_quoted(mut sb, u.session_id)
    if str.len(u.text) > 0 { sb.push_str(",\"text\":"); json_util.push_quoted(mut sb, u.text) }
    if str.len(u.tool_id) > 0 { sb.push_str(",\"tool_id\":"); json_util.push_quoted(mut sb, u.tool_id) }
    if str.len(u.tool_name) > 0 { sb.push_str(",\"tool_name\":"); json_util.push_quoted(mut sb, u.tool_name) }
    if str.len(u.raw) > 0 && u.kind == engine_types.UPD_TOOL_CALL {
        let chk = json.parse(u.raw)
        sb.push_str(",\"input\":")
        sb.push_str(if chk.is_valid() { u.raw } else { "{}" })
    }
    if u.is_error { sb.push_str(",\"is_error\":true") }
    if str.len(u.parent_session_id) > 0 {
        sb.push_str(",\"parent_session_id\":")
        json_util.push_quoted(mut sb, u.parent_session_id)
        sb.push_str(",\"agent\":")
        json_util.push_quoted(mut sb, u.agent)
    }
    if str.len(u.message_id) > 0 { sb.push_str(",\"message_id\":"); json_util.push_quoted(mut sb, u.message_id) }
    if u.kind == engine_types.UPD_TURN_END || u.kind == engine_types.UPD_AGENT_END {
        sb.push_str(",\"usage\":{\"input_tokens\":")
        sb.push_i64(u.tokens_in)
        sb.push_str(",\"output_tokens\":")
        sb.push_i64(u.tokens_out)
        sb.push_str("},\"cost_usd\":")
        sb.push_str(str.from_f64(u.cost_usd, 8))
    }
    sb.push_str("}\n")
    print(sb.finish())
}

/// Pumps one turn + any background agents to completion, draining updates/asks/SIGINT.
fn run_turn_and_wait(
    mut k: kernel.Kernel,
    opts: kernel.PromptOptions,
    sub_id: i64,
    output_mode: i64,
    mut line: LineClient,
) -> engine_types.TurnResult with fs.Read + fs.Write {
    k.reset_cancel()
    let st = k.start_prompt(opts)
    if !st.ok {
        var r = engine_types.empty_turn_result()
        r.stop_reason = "error"
        r.err = st.err
        return r
    }
    while !k.turn_done(st.turn_id) {
        if sys.sigint_poll() { k.request_cancel() }
        k.pump_smart(25)
        drain_client(mut k, sub_id, output_mode, mut line)
    }
    drain_client(mut k, sub_id, output_mode, mut line)
    let res = k.take_turn_result(st.turn_id)
    // Wait for background sub-agents and follow-up turns
    while true {
        if sys.sigint_poll() { k.request_cancel() }
        while k.pump_once() {
            drain_client(mut k, sub_id, output_mode, mut line)
        }
        drain_client(mut k, sub_id, output_mode, mut line)
        if k.cancelled() { break }
        if k.running_turns() == 0 && k.active_children_count() == 0 {
            break
        }
        k.pump_smart(25)
    }
    res
}

fn drain_client(mut k: kernel.Kernel, sub_id: i64, output_mode: i64, mut line: LineClient) {
    let upds = k.drain_updates(sub_id)
    var i: i64 = 0
    while i < upds.len() {
        if output_mode == OUT_TEXT {
            line.on_update(upds[i])
        } else if output_mode == OUT_STREAM_JSON {
            emit_stream_json(upds[i])
        }
        engine_types.release_update(upds[i])
        i += 1
    }
    let asks = k.take_new_asks()
    var ai: i64 = 0
    while ai < asks.len() {
        if output_mode == OUT_TEXT {
            line.handle_ask(mut k, asks[ai])
        } else {
            let _ = k.answer(asks[ai].id, engine_types.ASK_NO)
        }
        ai += 1
    }
}

fn print_banner(mut k: kernel.Kernel, sid: str) with fs.Read {
    let sb = if k.cfg.sandbox == config.SANDBOX_OFF { "off" } else { sandbox.describe() }
    let eph = if k.cfg.no_save { " \u{00b7} ephemeral" } else { "" }
    eprintln("\x1b[1;36m\u{25cf}\x1b[0m \x1b[1moi\x1b[0m " + version.VERSION + "  \x1b[2m" + k.cfg.model + " \u{00b7} " + config.mode_name(k.cfg.mode) + " \u{00b7} sandbox: " + sb + eph + "\x1b[0m")
    if str.len(sid) > 0 {
        let info = k.store.get_session(sid)
        if info.found {
            eprintln("  \x1b[2mresumed " + info.id + " \u{00b7} " + str.from_i64(info.n_events) + " events \u{00b7} " + util.first_line(info.title, 60) + "\x1b[0m")
        }
    }
    eprintln("\x1b[2m/help for commands \u{00b7} Ctrl-C cancels a turn \u{00b7} Ctrl-D exits\x1b[0m\n")
}

@cold
fn line_loop(mut k: kernel.Kernel, sub_id: i64, mut line: LineClient, mut s: repl.Session) -> i64 with fs.Read + fs.Write {
    print_banner(mut k, s.sid)
    while true {
        eprint("\x1b[1;32m\u{203a} \x1b[0m")
        let raw = sys.read_stdin_line()
        let at_eof = sys.stdin_eof()
        if at_eof && str.len(raw) == 0 {
            eprint("\n")
            return 0
        }
        let text = util.trim_space(raw)
        if str.len(text) == 0 {
            if at_eof { eprint("\n"); return 0 }
            continue
        }
        let sp = commands.split(text)
        let is_kcmd = str.starts_with(text, "/") && str.len(repl.find_command_name(sp.name)) == 0 && repl.is_kernel_command(k, text)
        if str.starts_with(text, "/") && !is_kcmd {
            let res = s.run(mut k, text)
            if str.len(res.output) > 0 { eprint(res.output) }
            if res.quit { return 0 }
            while s.login_active {
                k.pump_for(100)
                s.poll_background(mut k)
                drain_client(mut k, sub_id, OUT_TEXT, mut line)
            }
            let need = s.take_need_key()
            if str.len(need) > 0 { eprintln("run `oi secret set " + need + "` to store its API key (reads stdin)") }
            let _ = s.take_next_draft()
            if at_eof { eprint("\n"); return 0 }
            continue
        }
        if str.len(s.sid) == 0 {
            let sid = k.new_session()
            if str.len(sid) == 0 {
                eprintln("oi: " + k.store.errmsg())
                continue
            }
            s.set_sid(sid)
        }
        let start = util.mono_ms()
        let res = run_turn_and_wait(mut k, kernel.prompt_options(s.sid, text), sub_id, OUT_TEXT, mut line)
        line.end_line()
        if str.len(res.err) > 0 { eprintln("\x1b[31merror: " + res.err + "\x1b[0m") }
        if str.eq(res.stop_reason, "cancelled") { eprintln("\x1b[33m[cancelled]\x1b[0m") }
        let steps_s = str.from_i64(res.steps) + " step" + (if res.steps == 1 { "" } else { "s" })
        eprintln("\x1b[2m" + k.cfg.model + " \u{00b7} " + steps_s + " \u{00b7} " + tui.format_duration(util.mono_ms() - start, true) + tui.usage_suffix(res) + "\x1b[0m\n")
        if at_eof { return 0 }
    }
    0
}

// ---- Entry Point ---------------------------------------------------------------

fn run_main() -> i64 with fs.Read + fs.Write {
    let argc = sys.argc()
    let argv0 = if argc > 0 { sys.arg(0) } else { "oi" }

    // Ultra-fast path for --help / --version before touching env or disk
    if argc == 2 {
        let a1 = sys.arg(1)
        if str.eq(a1, "-h") || str.eq(a1, "--help") {
            print(USAGE_TEXT)
            return 0
        }
        if str.eq(a1, "-v") || str.eq(a1, "--version") {
            println("oi " + version.VERSION)
            return 0
        }
    }

    var args = StrVec.new()
    var ai: i64 = 1
    while ai < argc {
        args.push(sys.arg(ai))
        ai += 1
    }

    // Internal helper entry points
    if args.len() >= 1 && str.eq(args.get(0), "__sandbox") {
        var rest = StrVec.new()
        var ri: i64 = 1
        while ri < args.len() { rest.push(args.get(ri)); ri += 1 }
        return sandbox.main_helper(rest)
    }

    // Capture and scrub OSC7577_TOKEN from process environment before spawning children
    var resume_token = ""
    if sys.has_env(osc.TOKEN_VAR) {
        resume_token = osc.token_from(sys.env(osc.TOKEN_VAR))
        let _ = sys.unset_env(osc.TOKEN_VAR)
    }

    let is_ro_store_cmd = args.len() >= 1 && (
        str.eq(args.get(0), "sessions") ||
        str.eq(args.get(0), "log") ||
        (str.eq(args.get(0), "checkpoint") && args.len() >= 3 && str.eq(args.get(1), "export"))
    )
    let env = if is_ro_store_cmd { load_light_env() } else { load_env() }
    if args.len() >= 1 && str.eq(args.get(0), "__update") {
        var rest = StrVec.new()
        var ri: i64 = 1
        while ri < args.len() { rest.push(args.get(ri)); ri += 1 }
        return update.main_helper(env, rest)
    }

    sys.ignore_sigpipe()

    var cfg = config.defaults(env)
    let cerr = cfg.load(env)
    if str.len(cerr) > 0 {
        eprintln("oi: " + cerr)
        return 2
    }

    var cli = empty_cli()
    cli.model_flag = str.len(util.env_get(env, "OI_MODEL")) > 0
    let perr = parse_args(args, mut cfg, mut cli)
    if str.len(perr) > 0 {
        eprintln("oi: " + perr)
        return 2
    }
    if cli.help {
        print(USAGE_TEXT)
        return 0
    }
    if cli.version {
        println("oi " + version.VERSION)
        return 0
    }
    if cli.has_prompt_file {
        let pf = read_prompt_file(cli.prompt_file)
        if !pf.ok {
            eprintln("oi: " + pf.err)
            return 2
        }
        cli.prompt = pf.text
    }

    if str.eq(cli.cmd, "secret") { return cli_cmds.cmd_secret(env, cli.rest) }
    update.cleanup()
    if str.eq(cli.cmd, "update") { return update.command(env, cli.rest) }

    // Ultra-fast direct read-only SQLite path for `sessions`, `log`, and `checkpoint export`
    // (skips Catalog, ScopePool, Plane, skills/profiles, and WAL write locks completely!)
    if str.eq(cli.cmd, "sessions") {
        var st = store.open_readonly(cfg.db_path)
        if !st.ok {
            if !fs.exists(cfg.db_path) {
                eprintln("no sessions yet")
                return 0
            }
            st = store.open(cfg.db_path)
            if !st.ok { eprintln("oi: cannot open session store: " + st.err); return 1 }
        }
        defer { st.close() }
        return cli_cmds.cmd_sessions_store(mut st)
    }
    if str.eq(cli.cmd, "log") {
        var st = store.open_readonly(cfg.db_path)
        if !st.ok {
            if !fs.exists(cfg.db_path) {
                eprintln("oi: no such session")
                return 1
            }
            st = store.open(cfg.db_path)
            if !st.ok { eprintln("oi: cannot open session store: " + st.err); return 1 }
        }
        defer { st.close() }
        return cli_cmds.cmd_log_store(mut st, cli.rest, cli.session)
    }
    if str.eq(cli.cmd, "checkpoint") && cli.rest.len() >= 2 && str.eq(cli.rest.get(0), "export") {
        var st = store.open_readonly(cfg.db_path)
        if !st.ok {
            if !fs.exists(cfg.db_path) {
                eprintln("oi: no such session")
                return 1
            }
            st = store.open(cfg.db_path)
            if !st.ok { eprintln("oi: cannot open session store: " + st.err); return 1 }
        }
        defer { st.close() }
        var secs = secrets.SecretSet.new()
        if is_ro_store_cmd {
            secrets.add_from_env_entries(mut secs, sys.env_entries())
        } else {
            secrets.add_from_env(mut secs, env)
        }
        return cli_cmds.cmd_checkpoint_export_store(mut st, mut secs, cli.rest)
    }

    let store_only = str.eq(cli.cmd, "sessions") || str.eq(cli.cmd, "log") || str.eq(cli.cmd, "rewind") || str.eq(cli.cmd, "checkpoint")
    let light_cmd = store_only || str.eq(cli.cmd, "mcp") || str.eq(cli.cmd, "login") || str.eq(cli.cmd, "logout") || str.eq(cli.cmd, "usage")
    let open_opts = kernel.OpenOptions {
        cli_exe: sys.self_exe(),
        load_catalog_cache: !light_cmd && !str.eq(cli.cmd, "models"),
        load_library: !light_cmd && !str.eq(cli.cmd, "models"),
        resolve_model: !store_only && !str.eq(cli.cmd, "login") && !str.eq(cli.cmd, "logout") && !str.eq(cli.cmd, "usage") && !str.eq(cli.cmd, "mcp"),
        for_replay: false,
    }
    var ores = kernel.open_with_owned(take env, cfg, open_opts)
    if !ores.ok {
        eprintln("oi: " + ores.err)
        return 1
    }
    var k = take ores.kernel
    defer { k.close() }

    if str.eq(cli.cmd, "sessions")   { return cli_cmds.cmd_sessions(mut k) }
    if str.eq(cli.cmd, "log")        { return cli_cmds.cmd_log(mut k, cli.rest, cli.session) }
    if str.eq(cli.cmd, "rewind")     { return cli_cmds.cmd_rewind(mut k, cli.rest, cli.session) }
    if str.eq(cli.cmd, "checkpoint") { return cli_cmds.cmd_checkpoint(mut k, cli.rest) }
    if str.eq(cli.cmd, "doctor")     { return cli_cmds.cmd_doctor(mut k) }
    if str.eq(cli.cmd, "models")     { return cli_cmds.cmd_models(mut k, cli.rest) }
    if str.eq(cli.cmd, "rpc") {
        if cli.rest.len() > 0 && str.eq(cli.rest.get(0), "login") {
            var rest = StrVec.new()
            var ri: i64 = 1
            while ri < cli.rest.len() { rest.push(cli.rest.get(ri)); ri += 1 }
            return login_cmd.login(mut k, rest)
        }
        return rpc.serve(mut k)
    }
    if str.eq(cli.cmd, "serve")  { return cli_cmds.cmd_serve(mut k, cli.rest) }
    if str.eq(cli.cmd, "replay") { return cli_cmds.cmd_replay(mut k, cli.rest) }
    if str.eq(cli.cmd, "mcp")    { return mcp_cmd.run(mut k, cli.rest) }
    if str.eq(cli.cmd, "login")  { return login_cmd.login(mut k, cli.rest) }
    if str.eq(cli.cmd, "logout") { return login_cmd.logout(k, cli.rest) }
    if str.eq(cli.cmd, "usage")  { return login_cmd.usage(k, cli.rest) }

    // Interactive or one-shot prompt mode
    let start_err = k.start_plane()
    if str.len(start_err) > 0 {
        eprintln("oi: " + start_err)
        return 1
    }

    let stdin_tty = term.is_tty_fd(0)
    let stdout_tty = term.is_tty_fd(1)
    let stderr_tty = term.is_tty_fd(2)
    let can_ask = stdin_tty || term.has_tty()
    let _ = sys.sigint_enable()
    defer { sys.sigint_disable() }

    var sid = ""
    if str.len(cli.session) > 0 {
        let info = k.store.get_session(cli.session)
        if !info.found {
            eprintln("oi: no session " + cli.session)
            return 1
        }
        sid = info.id
    } else if cli.cont {
        let list = k.store.list_sessions(50)
        var li: i64 = 0
        while li < list.len() {
            let s0 = list.get(li)
            if str.eq(s0.cwd, k.cfg.cwd) { sid = s0.id; break }
            li += 1
        }
    }
    if str.len(sid) > 0 && !cli.model_flag && !k.mock.active {
        let mref = k.session_last_model(sid)
        if str.len(mref) > 0 && !str.eq(mref, k.cfg.model) {
            let merr = k.set_model(mref)
            if str.len(merr) > 0 {
                eprintln("\x1b[2m[session was on " + mref + ", which is no longer available; using " + k.cfg.model + "]\x1b[0m")
            }
        }
    }

    if (cli.images.len() > 0 || cli.files.len() > 0) && str.len(cli.prompt) == 0 {
        eprintln("oi: " + (if cli.files.len() > 0 { "--file" } else { "--image" }) + " needs a prompt (-p or --prompt-file)")
        return 2
    }

    // One-shot prompt mode (-p / --prompt-file / positional prompt)
    if str.len(cli.prompt) > 0 {
        if str.len(sid) == 0 { sid = k.new_session() }
        var blocks = StrVec.new()
        var ii: i64 = 0
        while ii < cli.images.len() {
            let p = cli.images.get(ii)
            if !fs.exists(p) || fs.is_dir(p) { eprintln("oi: cannot read image " + p); return 2 }
            let raw = fs.read_bytes(p)
            let img = media.from_image_bytes(raw)
            if str.len(img.err) > 0 { eprintln("oi: " + p + ": " + img.err); return 2 }
            blocks.push(media.block_json(img))
            ii += 1
        }
        var fi: i64 = 0
        while fi < cli.files.len() {
            let p = cli.files.get(fi)
            let br = expand.attach_local_file(k.env, k.cfg.cwd, p)
            if !br.ok { eprintln("oi: cannot attach " + p + ": " + br.err); return 2 }
            blocks.push(br.json)
            fi += 1
        }

        var line = LineClient.new(stdout_tty)
        let sub_id = k.subscribe()
        if cli.output == OUT_TEXT && can_ask { k.async_asker = true }
        var popts = kernel.prompt_options(sid, cli.prompt)
        if blocks.len() > 0 { popts.blocks_json = json_util.rawvec_to_json(blocks) }
        let res = run_turn_and_wait(mut k, popts, sub_id, cli.output, mut line)
        k.unsubscribe(sub_id)

        if cli.output != OUT_TEXT {
            let answer = last_assistant_report(mut k, sid)
            let failed = str.len(res.err) > 0
            println("{\"type\":\"result\",\"session_id\":" + json_util.quote(sid) +
                ",\"model\":" + json_util.quote(k.cfg.model) +
                ",\"stop_reason\":" + json_util.quote(res.stop_reason) +
                ",\"is_error\":" + (if failed { "true" } else { "false" }) +
                ",\"error\":" + json_util.quote(res.err) +
                ",\"result\":" + json_util.quote(answer) +
                ",\"steps\":" + str.from_i64(res.steps) +
                ",\"usage\":{\"input_tokens\":" + str.from_i64(res.tokens_in) +
                ",\"output_tokens\":" + str.from_i64(res.tokens_out) +
                ",\"cache_read_input_tokens\":" + str.from_i64(res.cache_read) +
                "},\"cost_usd\":" + str.from_f64(res.cost_usd, 8) + "}")
            if failed { return 1 }
            return if str.eq(res.stop_reason, "cancelled") { 130 } else { 0 }
        }
        line.end_line()
        if str.len(res.err) > 0 {
            eprintln("oi: " + res.err)
            return 1
        }
        let steps_s = str.from_i64(res.steps) + " step" + (if res.steps == 1 { "" } else { "s" })
        if k.cfg.no_save {
            eprintln("\x1b[2m[" + k.cfg.model + " \u{00b7} ephemeral \u{00b7} " + res.stop_reason + " \u{00b7} " + steps_s + engine_types.usage_suffix(res) + "]\x1b[0m")
        } else {
            eprintln("\x1b[2m[" + k.cfg.model + " \u{00b7} session " + sid + " \u{00b7} " + res.stop_reason + " \u{00b7} " + steps_s + engine_types.usage_suffix(res) + "]\x1b[0m")
        }
        return if str.eq(res.stop_reason, "cancelled") { 130 } else { 0 }
    }

    // Interactive mode: full-screen TUI when stdin & stderr are TTYs, else line mode
    update.in_background(k.env, k.cfg)
    k.refresh_catalog_in_background()
    var session = repl.Session.new(sid)
    var code: i64 = 0
    if stdin_tty && stderr_tty {
        var topts = tui.default_options()
        if str.len(resume_token) > 0 && !k.cfg.no_save {
            topts.resume_token = resume_token
            topts.resume_cmd = resume_command(argv0, cli.keep)
        }
        let tc = tui.run(mut k, mut session, topts)
        if tc >= 0 {
            code = tc
        } else {
            var line = LineClient.new(stdout_tty)
            let sub_id = k.subscribe()
            if can_ask { k.async_asker = true }
            code = line_loop(mut k, sub_id, mut line, mut session)
            k.unsubscribe(sub_id)
        }
    } else {
        var line = LineClient.new(stdout_tty)
        let sub_id = k.subscribe()
        if can_ask { k.async_asker = true }
        code = line_loop(mut k, sub_id, mut line, mut session)
        k.unsubscribe(sub_id)
    }
    update.report(k.cfg)
    code
}

fn main() with fs.Read + fs.Write {
    let rc = run_main()
    if rc != 0 { sys.exit(rc) }
}

// ---- Unit Tests ----------------------------------------------------------------

test "main parse_args --no-save and --prompt-file" {
    var env = Dict.new()
    var cfg = config.defaults(env)
    var cli = empty_cli()
    var args = StrVec.new()
    args.push("--no-save"); args.push("-p"); args.push("hi")
    assert(str.len(parse_args(args, mut cfg, mut cli)) == 0)
    assert(cli.no_save && cfg.no_save && str.eq(cfg.db_path, ":memory:") && str.eq(cli.prompt, "hi"))

    // Conflicts with --no-save
    var c1 = config.defaults(env); var l1 = empty_cli()
    var a1 = StrVec.new(); a1.push("--no-save"); a1.push("-c")
    assert(str.eq(parse_args(a1, mut c1, mut l1), "--no-save cannot be used with --continue (-c)"))

    var c2 = config.defaults(env); var l2 = empty_cli()
    var a2 = StrVec.new(); a2.push("--no-save"); a2.push("-s"); a2.push("s_1")
    assert(str.eq(parse_args(a2, mut c2, mut l2), "--no-save cannot be used with --session (-s)"))

    var c3 = config.defaults(env); var l3 = empty_cli()
    var a3 = StrVec.new(); a3.push("--no-save"); a3.push("--db"); a3.push("/tmp/x.db")
    assert(str.eq(parse_args(a3, mut c3, mut l3), "--no-save cannot be used with --db"))

    // --prompt-file with flags
    var c4 = config.defaults(env); var l4 = empty_cli()
    var a4 = StrVec.new()
    a4.push("--no-save"); a4.push("--prompt-file"); a4.push("prompt.txt")
    a4.push("--output-format"); a4.push("json"); a4.push("--image"); a4.push("a.png")
    a4.push("--file"); a4.push("spec.pdf"); a4.push("--file"); a4.push("archive.zip")
    assert(str.len(parse_args(a4, mut c4, mut l4)) == 0)
    assert(l4.has_prompt_file && str.eq(l4.prompt_file, "prompt.txt") && l4.output == OUT_JSON)
    assert(l4.images.len() == 1 && l4.files.len() == 2)

    // --prompt-file conflicts
    var c5 = config.defaults(env); var l5 = empty_cli()
    var a5 = StrVec.new(); a5.push("-p"); a5.push("hi"); a5.push("--prompt-file"); a5.push("p.txt")
    assert(str.eq(parse_args(a5, mut c5, mut l5), "cannot use both -p and --prompt-file"))

    var c6 = config.defaults(env); var l6 = empty_cli()
    var a6 = StrVec.new(); a6.push("--prompt-file"); a6.push("p.txt"); a6.push("extra")
    assert(str.eq(parse_args(a6, mut c6, mut l6), "cannot combine --prompt-file with positional arguments"))

    // read_prompt_file multi-line / empty / missing
    let dir = util.path_join(sys.temp_dir(), "oi_main_pf_" + util.new_id("t"))
    let _ = fs.mkdir_all(dir)
    let multi = util.path_join(dir, "multi.txt")
    let empty_f = util.path_join(dir, "empty.txt")
    let blank_f = util.path_join(dir, "blank.txt")
    let _ = fs.write_text(multi, "  line one\nline two\n\n")
    let _ = fs.write_text(empty_f, "")
    let _ = fs.write_text(blank_f, "   \t\r\n  \n")

    let r1 = read_prompt_file(multi)
    assert(r1.ok && str.eq(r1.text, "  line one\nline two"))
    let r2 = read_prompt_file(empty_f)
    assert(!r2.ok && str.contains(r2.err, "is empty"))
    let r3 = read_prompt_file(blank_f)
    assert(!r3.ok && str.contains(r3.err, "is empty"))
    let r4 = read_prompt_file(util.path_join(dir, "nope.txt"))
    assert(!r4.ok && str.contains(r4.err, "cannot read prompt file"))
    let r5 = read_prompt_file("")
    assert(!r5.ok && str.eq(r5.err, "--prompt-file needs a path"))

    let _ = fs.remove(multi); let _ = fs.remove(empty_f); let _ = fs.remove(blank_f); let _ = fs.remove(dir)
}
