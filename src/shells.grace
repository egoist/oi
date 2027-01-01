//! Background shells (`bash` with `run_in_background`, `bash_output`, `bash_kill`).
//!
//! Each shell runs a background reader thread draining merged stdout/stderr into a
//! capped 4 MiB mutex-protected ring buffer; shells belong to their owning root session
//! and are terminated cleanly on shutdown.

use std.str
use std.sys
use std.sys.{Command, Child}
use std.json
use std.sync.{AtomicBool, Mutex, Shared}
use std.thread
use std.regex_pure
use std.collections.{Dict}
use util
use platform
use json_util
use tools

pub const OUTPUT_SCHEMA: str = "{\"name\":\"bash_output\",\"description\":\"Read new output from a background shell (started with bash run_in_background) and whether it is still running.\",\"input_schema\":{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"string\"},\"filter\":{\"type\":\"string\",\"description\":\"only lines matching this regular expression\"}},\"required\":[\"id\"]}}"

pub const KILL_SCHEMA: str = "{\"name\":\"bash_kill\",\"description\":\"Stop a background shell and its child processes.\",\"input_schema\":{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"string\"}},\"required\":[\"id\"]}}"

pub const MAX_SHELLS: i64 = 16
pub const MAX_BUFFER: i64 = 4194304 // 4 MiB

pub const STATUS_RUNNING: i64 = 0
pub const STATUS_EXITED: i64  = 1
pub const STATUS_KILLED: i64  = 2
pub const STATUS_FAILED: i64  = 3

pub struct ShellState {
    pub buf: Bytes,
    pub dropped: i64,
    pub total: i64,
    pub status: i64,
    pub exit_code: i64,
}

pub struct ShellEntry {
    pub id: str,
    pub owner: str,
    pub command: str,
    pub pid: i64,
    pub started_ns: i64,
    pub state: Shared[Mutex[ShellState]],
    pub kill_requested: Shared[AtomicBool],
    pub done: Shared[AtomicBool],
}

pub struct ShellRegistry {
    pub list: Vec[ShellEntry],
    pub next_id: i64,
}

impl ShellRegistry {
    pub fn new() -> ShellRegistry {
        ShellRegistry { list: Vec.new(), next_id: 0 }
    }

    pub fn running_count(self) -> i64 {
        var n: i64 = 0
        var i: i64 = 0
        while i < self.list.len() {
            if !self.list[i].done.get().load_acquire() { n += 1 }
            i += 1
        }
        n
    }

    pub fn find_idx(self, id: str) -> i64 {
        var i: i64 = 0
        while i < self.list.len() {
            if str.eq(self.list[i].id, id) { return i }
            i += 1
        }
        -1
    }

    /// Terminates every active background shell and waits briefly for reader threads.
    pub fn shutdown(mut self) {
        var i: i64 = 0
        while i < self.list.len() {
            terminate_entry(self.list[i])
            i += 1
        }
        var waited: i64 = 0
        while waited < 100 {
            var all = true
            var j: i64 = 0
            while j < self.list.len() {
                if !self.list[j].done.get().load_acquire() { all = false; break }
                j += 1
            }
            if all { break }
            thread.sleep_ns(20_000_000)
            waited += 1
        }
    }

    pub fn start(mut self, owner: str, command: str, argv: StrVec, cwd: str, env: Dict) -> tools.ToolOutput {
        if self.running_count() >= MAX_SHELLS {
            return tools.err_out("too many background shells (" + str.from_i64(MAX_SHELLS) + " running); stop one with bash_kill first")
        }
        var cmd = Command.from_argv(argv)
        cmd.cwd(cwd)
        cmd.env_clear()
        cmd.env_entries(tools.env_dict_to_entries(env))
        cmd.stdin(sys.STDIO_NULL)
        cmd.stdout(sys.STDIO_PIPE)
        cmd.stderr(sys.STDIO_MERGE)
        cmd.new_session(true)
        var child = cmd.spawn()
        if !child.is_valid() {
            return tools.err_out("failed to start shell")
        }
        let pid = child.pid
        self.next_id += 1
        let sid = "sh_" + str.from_i64(self.next_id)
        let state = Shared.new(Mutex.new(ShellState {
            buf: Bytes.new(),
            dropped: 0,
            total: 0,
            status: STATUS_RUNNING,
            exit_code: 0,
        }))
        let kill_req = Shared.new(AtomicBool.new(false))
        let done = Shared.new(AtomicBool.new(false))
        let st_bg = state.clone()
        let kr_bg = kill_req.clone()
        let dn_bg = done.clone()
        self.list.push(ShellEntry {
            id: sid,
            owner: util.str_clone(owner),
            command: util.str_clone(command),
            pid: pid,
            started_ns: util.now_ns(),
            state: state,
            kill_requested: kill_req,
            done: done,
        })
        thread.spawn(move || {
            reader_loop(mut child, st_bg, kr_bg, dn_bg)
            0
        }).detach()
        tools.ok_out("Started background shell " + sid + ": " + util.first_line(command, 200) +
                     "\nRead its output with bash_output {\"id\":\"" + sid + "\"}; stop it with bash_kill.")
    }

    pub fn output(self, owner: str, input_json: str) -> tools.ToolOutput {
        let doc = json.parse(input_json)
        if !doc.is_valid() { return tools.err_out("invalid json") }
        let id = json_util.obj_str_or(doc, 0, "id", "")
        let idx = self.find_idx(id)
        if idx < 0 { return tools.err_out("no background shell \"" + id + "\"") }
        let ent = self.list[idx]
        if str.len(owner) > 0 && !str.eq(ent.owner, owner) {
            return tools.err_out("no background shell \"" + id + "\"")
        }
        var g = ent.state.get().lock()
        let text = g.get().buf.to_str()
        g.get_mut().buf = Bytes.new()
        let dropped = g.get().dropped
        g.get_mut().dropped = 0
        let status = g.get().status
        let code = g.get().exit_code
        g.unlock()

        var body = text
        let filter = json_util.obj_str_or(doc, 0, "filter", "")
        if str.len(filter) > 0 {
            let re = regex_pure.compile(filter)
            if !re.is_valid() { return tools.err_out("invalid filter regular expression") }
            var sb = StringBuilder.new()
            let lines = str.split(text, "\n")
            var i: i64 = 0
            while i < lines.len() {
                let l = lines.get(i)
                if re.is_match(l) { sb.push_str(l); sb.push_byte(10) }
                i += 1
            }
            body = sb.finish()
        }
        body = util.truncate_middle(body, tools.MAX_OUTPUT)
        var sb = StringBuilder.new()
        if dropped > 0 {
            sb.push_str("[" + str.from_i64(dropped) + " earlier bytes were dropped (buffer full)]\n")
        }
        if str.len(body) > 0 {
            sb.push_str(body)
            if str.byte_at(body, str.len(body) - 1) != 10 { sb.push_byte(10) }
        } else {
            sb.push_str("[no new output]\n")
        }
        if status == STATUS_RUNNING {
            sb.push_str("[" + ent.id + " is running]")
        } else if status == STATUS_EXITED {
            sb.push_str("[" + ent.id + " exited with code " + str.from_i64(code) + "]")
        } else if status == STATUS_KILLED {
            sb.push_str("[" + ent.id + " was killed]")
        } else {
            sb.push_str("[" + ent.id + " failed to start]")
        }
        tools.ok_out(sb.finish())
    }

    pub fn kill(self, owner: str, input_json: str) -> tools.ToolOutput {
        let doc = json.parse(input_json)
        if !doc.is_valid() { return tools.err_out("invalid json") }
        let id = json_util.obj_str_or(doc, 0, "id", "")
        let idx = self.find_idx(id)
        if idx < 0 { return tools.err_out("no background shell \"" + id + "\"") }
        let ent = self.list[idx]
        if str.len(owner) > 0 && !str.eq(ent.owner, owner) {
            return tools.err_out("no background shell \"" + id + "\"")
        }
        if ent.done.get().load_acquire() { return tools.err_out(id + " is not running") }
        terminate_entry(ent)
        tools.ok_out("Stopping " + id + " (" + util.first_line(ent.command, 120) + ")")
    }

    pub fn describe(self) -> str {
        var sb = StringBuilder.new()
        var i: i64 = 0
        while i < self.list.len() {
            let ent = self.list[i]
            var g = ent.state.get().lock()
            let st = g.get().status
            let code = g.get().exit_code
            let pending = g.get().buf.len()
            g.unlock()
            let st_s = if st == STATUS_RUNNING { "running" }
                       else if st == STATUS_EXITED { "exited " + str.from_i64(code) }
                       else if st == STATUS_KILLED { "killed" }
                       else { "failed" }
            sb.push_str(ent.id + "  " + st_s + "  " + str.from_i64(pending) + " bytes unread  " + util.first_line(ent.command, 100) + "\n")
            i += 1
        }
        sb.finish()
    }
}

fn terminate_entry(ent: ShellEntry) {
    if ent.done.get().load_acquire() { return }
    ent.kill_requested.get().store_release(true)
    if ent.pid > 0 {
        let _ = sys.kill_group(ent.pid, 15)
    }
}

fn reader_loop(mut child: Child, state: Shared[Mutex[ShellState]], kill_req: Shared[AtomicBool], done: Shared[AtomicBool]) {
    var killed = false
    while true {
        let ready = child.poll_stdout(100)
        if ready {
            let chunk = child.read_stdout(8192)
            if chunk.len() == 0 { break }
            append_buf(state, chunk)
        }
        if kill_req.get().load_acquire() {
            killed = true
            break
        }
        if !ready {
            let st = child.try_wait()
            if st >= 0 {
                while true {
                    let rem = child.read_stdout(8192)
                    if rem.len() == 0 { break }
                    append_buf(state, rem)
                }
                var g = state.get().lock()
                g.get_mut().status = STATUS_EXITED
                g.get_mut().exit_code = st
                g.unlock()
                child.close_pipes()
                done.get().store_release(true)
                return
            }
        }
    }
    if kill_req.get().load_acquire() { killed = true }
    if killed && child.pid > 0 {
        let _ = child.kill_group(15)
        let _ = child.kill_group(9)
    }
    let code = child.wait()
    child.close_pipes()
    if kill_req.get().load_acquire() { killed = true }
    var g = state.get().lock()
    g.get_mut().status = if killed { STATUS_KILLED } else { STATUS_EXITED }
    g.get_mut().exit_code = code
    g.unlock()
    done.get().store_release(true)
}

fn append_buf(state: Shared[Mutex[ShellState]], chunk: Bytes) {
    var g = state.get().lock()
    g.get_mut().total += chunk.len()
    g.get_mut().buf.push_bytes(chunk)
    let blen = g.get().buf.len()
    if blen > MAX_BUFFER {
        let drop = blen - MAX_BUFFER
        var kept = Bytes.with_capacity(MAX_BUFFER)
        var i = drop
        while i < blen { kept.push(g.get().buf[i]); i += 1 }
        g.get_mut().buf = kept
        g.get_mut().dropped += drop
    }
    g.unlock()
}

test "shells start read output and kill" {
    var reg = ShellRegistry.new()
    defer { reg.shutdown() }
    let env = util.capture_env()
    let argv = platform.shell_argv(env, "echo hello-bg; sleep 5")
    let st = reg.start("s_1", "echo hello-bg; sleep 5", argv, sys.temp_dir(), env)
    assert(!st.is_error && str.find(st.content, "sh_1") >= 0)
    // PowerShell takes a while to start
    var seen = false
    for _ in 0..100 {
        let out = reg.output("s_1", "{\"id\":\"sh_1\"}")
        assert(!out.is_error)
        if str.find(out.content, "hello-bg") >= 0 { seen = true; break }
        thread.sleep_ns(50_000_000)
    }
    assert(seen)
    let k = reg.kill("s_1", "{\"id\":\"sh_1\"}")
    assert(!k.is_error && str.find(k.content, "Stopping sh_1") >= 0)
}
