//! Codemode: runs async JavaScript in an ephemeral QuickJS isolate with no
//! filesystem or network access, a heap cap (`codemode_mem_mb`) and a
//! wall-clock deadline (`codemode_ms`) that includes awaited tool calls.

use std.str
use std.json
use std.collections.{Dict}
use std.sync.{Shared, AtomicBool}
use util
use config
use scope
use plane.isolate

pub const AWAIT_TAG_CODEMODE: i64 = 10

pub struct Call {
    pub id: i64,
    pub active: bool,
    pub iso_id: i64,
    pub scope_id: i64,
    pub deadline_ms: i64,
    pub codemode_ms: i64,
    pub posted: bool,
    pub call_token: i64,
    pub cancel: scope.CancelToken,
}

pub struct FinishedCall {
    pub call_token: i64,
    pub ok: bool,
    pub text: str,
    pub leaked: i64,
}

pub struct Pool {
    pub calls: Vec[Call],
    pub next_id: i64,
    pub last_leak: i64,
}

pub fn new_pool() -> Pool {
    Pool {
        calls: Vec[Call].new(),
        next_id: 1,
        last_leak: 0,
    }
}

pub fn format_result(logs: str, ok: bool, text: str, tool_calls: i64, peak_bytes: i64) -> str {
    var sb = StringBuilder.new()
    if str.len(logs) > 0 { sb.push_str(logs) }
    if ok {
        if str.len(text) > 0 {
            if str.len(logs) > 0 { sb.push_byte(10) }
            sb.push_str("→ ")
            sb.push_str(text)
        } else if str.len(logs) == 0 {
            sb.push_str("(no output: use console.log or return a value)")
        }
    } else {
        if str.len(logs) > 0 { sb.push_byte(10) }
        sb.push_str("error: ")
        sb.push_str(text)
    }
    sb.push_str("\n[codemode: ")
    sb.push_str(str.from_i64(tool_calls))
    sb.push_str(if tool_calls == 1 { " tool call, peak heap " } else { " tool calls, peak heap " })
    sb.push_str(str.from_i64(peak_bytes / 1024))
    sb.push_str(" KiB]")
    sb.finish()
}

impl Pool {
    /// Starts a Codemode call. If it fails immediately (before awaiting), returns
    /// a `FinishedCall` with `call_token == token`; otherwise `call_token == 0`
    /// and the result arrives later via `on_settlement` or `check_deadlines`.
    pub fn start(
        mut self,
        cfg: config.Config,
        scope_id: i64,
        cancel: scope.CancelToken,
        input_json: str,
        call_token: i64,
    ) -> FinishedCall {
        let doc = json.parse(input_json)
        let code = if doc.is_valid() { doc.obj_get_str(0, "code") } else { "" }
        if str.len(util.trim_space(code)) == 0 {
            return FinishedCall { call_token: call_token, ok: false, text: "code is required", leaked: 0 }
        }
        let cr = isolate.create(isolate.KIND_CODEMODE, 0, "codemode", cfg.codemode_mem_mb)
        if cr.iso_id <= 0 {
            return FinishedCall { call_token: call_token, ok: false, text: cr.err, leaked: 0 }
        }
        let id = self.next_id
        self.next_id += 1
        let deadline = util.mono_ms() + cfg.codemode_ms
        isolate.set_cancel(cr.iso_id, cancel)
        isolate.set_deadline(cr.iso_id, deadline)

        self.calls.push(Call {
            id: id,
            active: true,
            iso_id: cr.iso_id,
            scope_id: scope_id,
            deadline_ms: deadline,
            codemode_ms: cfg.codemode_ms,
            posted: false,
            call_token: call_token,
            cancel: cancel.clone_token(),
        })

        let src = "(async () => {\n" + code + "\n})()"
        let err = isolate.eval_and_await(cr.iso_id, src, "<codemode>", AWAIT_TAG_CODEMODE, id, false)
        if str.len(err) > 0 {
            return self.finish_by_id(id, false, err)
        }
        FinishedCall { call_token: 0, ok: true, text: "", leaked: 0 }
    }

    pub fn scope_of_iso(self, iso_id: i64) -> i64 {
        var i: i64 = 0
        while i < self.calls.len() {
            if self.calls[i].active && self.calls[i].iso_id == iso_id {
                return self.calls[i].scope_id
            }
            i += 1
        }
        0
    }

    pub fn finish_by_id(mut self, id: i64, ok: bool, text: str) -> FinishedCall {
        var idx: i64 = -1
        var i: i64 = 0
        while i < self.calls.len() {
            if self.calls[i].active && self.calls[i].id == id {
                idx = i
                break
            }
            i += 1
        }
        if idx < 0 {
            return FinishedCall { call_token: 0, ok: ok, text: "", leaked: 0 }
        }
        let iso_id = self.calls[idx].iso_id
        let token = self.calls[idx].call_token
        self.calls[idx].active = false
        self.calls[idx].posted = true

        let logs = isolate.codemode_logs(iso_id)
        let ncalls = isolate.codemode_calls(iso_id)
        let peak = isolate.mem_usage(iso_id).peak
        let formatted = format_result(logs, ok, text, ncalls, peak)
        let leaked = isolate.destroy(iso_id)
        self.last_leak = leaked
        self.compact_inactive()
        FinishedCall { call_token: token, ok: ok, text: formatted, leaked: leaked }
    }

    fn compact_inactive(mut self) {
        var i = self.calls.len() - 1
        while i >= 0 {
            if !self.calls[i].active {
                let last = self.calls.len() - 1
                if i != last {
                    let mv = self.calls[last]
                    self.calls[i] = Call {
                        id: mv.id,
                        active: mv.active,
                        iso_id: mv.iso_id,
                        scope_id: mv.scope_id,
                        deadline_ms: mv.deadline_ms,
                        codemode_ms: mv.codemode_ms,
                        posted: mv.posted,
                        call_token: mv.call_token,
                        cancel: mv.cancel.clone_token(),
                    }
                }
                let _ = self.calls.pop()
            }
            i -= 1
        }
    }

    pub fn check_deadlines(mut self, global_cancel: scope.CancelToken) -> Vec[FinishedCall] {
        var out = Vec[FinishedCall].new()
        if self.calls.len() == 0 { return out }
        let now = util.mono_ms()
        var ids = Vec[i64].new()
        var msgs = StrVec.new()
        var i: i64 = 0
        while i < self.calls.len() {
            if self.calls[i].active && !self.calls[i].posted {
                if self.calls[i].cancel.requested() || global_cancel.requested() {
                    ids.push(self.calls[i].id)
                    msgs.push("cancelled")
                } else if now > self.calls[i].deadline_ms {
                    ids.push(self.calls[i].id)
                    msgs.push("timed out after " + str.from_i64(self.calls[i].codemode_ms) + " ms (wall clock, including awaited tool calls)")
                }
            }
            i += 1
        }
        i = 0
        while i < ids.len() {
            let fc = self.finish_by_id(ids[i], false, msgs.get(i))
            if fc.call_token != 0 { out.push(take fc) }
            i += 1
        }
        out
    }

    pub fn drain(self) -> bool {
        var ran = false
        var i: i64 = 0
        while i < self.calls.len() {
            if self.calls[i].active {
                if isolate.drain_jobs(self.calls[i].iso_id) { ran = true }
            }
            i += 1
        }
        ran
    }

    pub fn pending(self) -> bool {
        var i: i64 = 0
        while i < self.calls.len() {
            if self.calls[i].active { return true }
            i += 1
        }
        false
    }

    pub fn deinit(mut self) -> Vec[FinishedCall] {
        var out = Vec[FinishedCall].new()
        while self.calls.len() > 0 {
            let id = self.calls[self.calls.len() - 1].id
            let fc = self.finish_by_id(id, false, "shutting down")
            if fc.call_token != 0 { out.push(take fc) }
        }
        out
    }
}

test "codemode executes async JS, captures logs, formats summary, and frees with 0 leak" {
    let env = Dict.new()
    var cfg = config.defaults(env)
    cfg.codemode_mem_mb = 8
    cfg.codemode_ms = 5000
    let cancel = scope.CancelToken.new(Shared[AtomicBool].new(AtomicBool.new(false)))
    isolate.set_host_context(cfg, cancel, StrVec.new())
    let _ = isolate.drain_events()
    let _ = isolate.drain_settlements()

    var pool = new_pool()
    let imm = pool.start(cfg, 1, cancel, "{\"code\":\"console.log('hi'); return 20 + 22;\"}", 77)
    assert(imm.call_token == 0 && pool.pending())
    let _ = pool.drain()
    let sets = isolate.drain_settlements()
    assert(sets.len() == 1 && sets[0].tag == AWAIT_TAG_CODEMODE && sets[0].ok)
    let fin = pool.finish_by_id(sets[0].id, sets[0].ok, sets[0].text)
    assert(fin.call_token == 77 && fin.ok && fin.leaked == 0)
    assert(str.contains(fin.text, "hi\n"))
    assert(str.contains(fin.text, "→ 42"))
    assert(str.contains(fin.text, "[codemode: 0 tool calls, peak heap "))
    assert(!pool.pending())
}
