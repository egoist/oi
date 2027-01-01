//! Shared engine types used across both the QuickJS/MCP plane and the Kernel:
//! client Updates (C ABI enum values), Approvals, TurnResult, ResolvedTool,
//! PlaneAction (upward host requests), and thread-safe CompletionQueue.

use __mem
use std.str
use std.sync.{Mutex, Semaphore, Shared}
use std.collections.{Dict}
use util
use wire_common

// ---- Client Updates (values match C ABI include/oi.h) --------------------------

pub const UPD_TEXT: i64         = 0
pub const UPD_THINKING: i64     = 1
pub const UPD_TOOL_CALL: i64    = 2
pub const UPD_TOOL_RESULT: i64  = 3
pub const UPD_NOTICE: i64       = 4
pub const UPD_ERROR: i64        = 5
pub const UPD_TURN_END: i64     = 6
pub const UPD_AGENT_START: i64  = 7
pub const UPD_AGENT_END: i64    = 8
pub const UPD_AGENT_STATUS: i64 = 9
pub const UPD_TURN_START: i64   = 10
pub const UPD_TITLE: i64        = 11

pub fn update_kind_name(k: i64) -> str {
    if k == UPD_TEXT { return "text" }
    if k == UPD_THINKING { return "thinking" }
    if k == UPD_TOOL_CALL { return "tool_call" }
    if k == UPD_TOOL_RESULT { return "tool_result" }
    if k == UPD_NOTICE { return "notice" }
    if k == UPD_ERROR { return "error" }
    if k == UPD_TURN_END { return "turn_end" }
    if k == UPD_AGENT_START { return "agent_start" }
    if k == UPD_AGENT_END { return "agent_end" }
    if k == UPD_AGENT_STATUS { return "agent_status" }
    if k == UPD_TURN_START { return "turn_start" }
    if k == UPD_TITLE { return "title" }
    "notice"
}

pub struct Update {
    pub kind: i64,
    pub session_id: str,
    pub text: str,
    pub tool_id: str,
    pub tool_name: str,
    pub is_error: bool,
    pub parent_session_id: str,
    pub parent_tool_id: str,
    pub agent: str,
    pub depth: i64,
    pub root_session_id: str,
    pub message_id: str,
    pub raw: str,
    pub tokens_in: i64,
    pub tokens_out: i64,
    pub cost_usd: f64,
}

/// Frees the text of an update nobody reads any more; every holder has its own copy.
pub fn release_update(u: Update) {
    util.release(u.session_id)
    util.release(u.text)
    util.release(u.tool_id)
    util.release(u.tool_name)
    util.release(u.parent_session_id)
    util.release(u.parent_tool_id)
    util.release(u.agent)
    util.release(u.root_session_id)
    util.release(u.message_id)
    util.release(u.raw)
}

/// Same for one made with `empty_update`, which Grace does not free because it holds literals.
pub fn release_new_update(u: Update) {
    release_update(u)
    util.release_box(__mem.ptr_of(u))
}

pub fn empty_update(kind: i64) -> Update {
    Update {
        kind: kind, session_id: "", text: "", tool_id: "", tool_name: "", is_error: false,
        parent_session_id: "", parent_tool_id: "", agent: "", depth: 0, root_session_id: "",
        message_id: "", raw: "", tokens_in: 0, tokens_out: 0, cost_usd: 0.0,
    }
}

// ---- Approvals -----------------------------------------------------------------

pub const ASK_NO: i64     = 0
pub const ASK_YES: i64    = 1
pub const ASK_ALWAYS: i64 = 2

pub fn parse_ask_answer(s: str) -> i64 {
    if str.eq(s, "yes") { return ASK_YES }
    if str.eq(s, "always") { return ASK_ALWAYS }
    ASK_NO
}

pub fn ask_answer_name(a: i64) -> str {
    if a == ASK_YES { return "yes" }
    if a == ASK_ALWAYS { return "always" }
    "no"
}

pub struct Ask {
    pub id: i64,
    pub session_id: str,
    pub parent_session_id: str,
    pub agent: str,
    pub label: str,
    pub tool: str,
    pub summary: str,
    pub call_id: str,
    pub command: str,
    pub cwd: str,
    pub diff: str,
    pub rules: StrVec,
}

// ---- Turn result ---------------------------------------------------------------

pub struct TurnResult {
    pub stop_reason: str,
    pub err: str,
    pub steps: i64,
    pub tokens_in: i64,
    pub tokens_out: i64,
    pub cache_read: i64,
    pub cost_usd: f64,
}

pub fn empty_turn_result() -> TurnResult {
    TurnResult { stop_reason: "", err: "", steps: 0, tokens_in: 0, tokens_out: 0, cache_read: 0, cost_usd: 0.0 }
}

// ---- Tool resolution & dispatch ------------------------------------------------

pub const TOOL_UNKNOWN: i64 = 0
pub const TOOL_CORE: i64    = 1
pub const TOOL_META: i64    = 2
pub const TOOL_PLUGIN: i64  = 3
pub const TOOL_MCP: i64     = 4
pub const TOOL_AGENT: i64   = 5

pub const ORIG_LOOP: i64     = 0
pub const ORIG_CODEMODE: i64 = 1
pub const ORIG_PLUGIN: i64   = 2

pub fn origin_name(o: i64) -> str {
    if o == ORIG_CODEMODE { return "codemode" }
    if o == ORIG_PLUGIN { return "plugin" }
    "loop"
}

pub struct ResolvedTool {
    pub kind: i64,
    pub class: i64, // gate.CLASS_*
    pub name: str,
    pub plugin_tool: i64,
    pub mcp_server: str,
    pub mcp_tool: str,
    pub taint: bool,
    pub envelope: bool,
}

pub struct SessionRef {
    pub sid: str,
    pub cwd: str,
}

// ---- Upward host actions from the QuickJS/MCP plane to Kernel ------------------

pub const ACT_TOOL_CALL: i64        = 1  // plugin/codemode calling a tool via dispatch
pub const ACT_LLM_COMPLETE: i64     = 2  // plugin oi.llm.complete
pub const ACT_SPAWN_AGENT: i64      = 3  // plugin oi.agents.spawn
pub const ACT_REGISTER_AGENT: i64   = 4  // plugin oi.registerAgent (sync)
pub const ACT_REGISTER_COMMAND: i64 = 5  // plugin oi.registerCommand (sync)
pub const ACT_REMOVE_OWNED: i64     = 6  // plugin unload sweeps owned agents & commands
pub const ACT_EMIT_ERROR: i64       = 7
pub const ACT_EMIT_NOTICE: i64      = 8
pub const ACT_STORE_APPEND: i64     = 9
pub const ACT_ADD_SECRET: i64       = 10
pub const ACT_FETCH_CALL: i64       = 11

pub struct PlaneAction {
    pub kind: i64,
    pub req_id: i64,
    pub owner: i64,
    pub origin: i64,
    pub scope_id: i64,
    pub sid: str,
    pub name: str,
    pub text: str,
    pub extra: str,
}

// ---- Asynchronous completions for Kernel pump ----------------------------------

pub const COMP_TURN_BEGIN: i64        = 1
pub const COMP_SESSION_START: i64     = 2
pub const COMP_USER_PROMPT: i64       = 3
pub const COMP_MCP_PROMPT: i64        = 4
pub const COMP_COMPACTION_DONE: i64   = 5
pub const COMP_BEFORE_MODEL: i64      = 6
pub const COMP_STREAM_DELTA: i64      = 7
pub const COMP_MODEL_DONE: i64        = 8
pub const COMP_STOP_HOOK: i64         = 9
pub const COMP_BEFORE_TOOL: i64       = 10
pub const COMP_REVIEW_DONE: i64       = 11
pub const COMP_ASK_ANSWERED: i64      = 12
pub const COMP_TOOL_RAW_DONE: i64     = 13
pub const COMP_AFTER_TOOL: i64        = 14
pub const COMP_TITLE_DONE: i64        = 15
pub const COMP_CATALOG_DONE: i64      = 16
pub const COMP_PLANE_CALLBACK: i64    = 17
pub const COMP_PLUGIN_LLM_DONE: i64   = 18
pub const COMP_MCP_RPC_DONE: i64      = 19
pub const COMP_FETCH_DONE: i64        = 20
pub const COMP_WAKE: i64              = 21

pub struct Completion {
    pub kind: i64,
    pub target_id: i64,
    pub sub_kind: i64,
    pub ok: bool,
    pub from_job: bool,
    pub text: str,
    pub extra: str,
    pub n1: i64,
    pub n2: i64,
    pub n3: i64,
    pub f1: f64,
    pub llm_res: wire_common.LlmResult,
}

pub fn make_comp(kind: i64, target_id: i64, ok: bool, text: str, from_job: bool) -> Completion {
    Completion {
        kind: kind,
        target_id: target_id,
        sub_kind: 0,
        ok: ok,
        from_job: from_job,
        text: util.str_clone(text),
        extra: "",
        n1: 0,
        n2: 0,
        n3: 0,
        f1: 0.0,
        llm_res: wire_common.empty_result(),
    }
}

/// Frees the text of a completion that has been handled: handlers copy what they keep.
pub fn release_comp(c: Completion) {
    util.release(c.text)
    util.release(c.extra)
    wire_common.release_result(c.llm_res)
}

/// `" · 4.0k in / 49 out · 40% cached · $0.0087"`
pub fn usage_suffix(r: TurnResult) -> str {
    if r.tokens_in == 0 && r.tokens_out == 0 { return "" }
    var s = " \u{00b7} " + util.human_tokens(r.tokens_in) + " in / " + util.human_tokens(r.tokens_out) + " out"
    if r.cache_read > 0 && r.tokens_in > 0 {
        s = s + " \u{00b7} " + str.from_i64((r.cache_read * 100) / r.tokens_in) + "% cached"
    }
    if r.cost_usd > 0.0 {
        s = s + " \u{00b7} $" + str.from_f64(r.cost_usd, 4)
    }
    s
}

pub struct QueueInner {
    pub items: Vec[Completion],
    pub woken: bool,
}

fn take_items(mut q: QueueInner) -> Vec[Completion] {
    let out = take q.items
    q.items = Vec.new()
    out
}

pub struct CompletionQueue {
    pub inner: Shared[Mutex[QueueInner]],
    pub sem: Shared[Semaphore],
}

impl CompletionQueue {
    pub fn new() -> CompletionQueue {
        CompletionQueue {
            inner: Shared.new(Mutex.new(QueueInner { items: Vec.new(), woken: false })),
            sem: Shared.new(Semaphore.new(0)),
        }
    }

    pub fn clone_handle(self) -> CompletionQueue {
        CompletionQueue { inner: self.inner.clone(), sem: self.sem.clone() }
    }

    pub fn sem_handle(self) -> Shared[Semaphore] {
        self.sem.clone()
    }

    pub fn push(self, take c: Completion) {
        var g = self.inner.get().lock()
        g.get_mut().items.push(take c)
        g.unlock()
        self.sem.get().release()
    }

    pub fn wake(self) {
        var g = self.inner.get().lock()
        g.get_mut().woken = true
        g.unlock()
        self.sem.get().release()
    }

    pub fn drain(self) -> Vec[Completion] {
        var g = self.inner.get().lock()
        defer { g.unlock() }
        let out = take_items(mut g.get_mut())
        g.get_mut().woken = false
        out
    }

    pub fn has_pending(self) -> bool {
        var g = self.inner.get().lock()
        defer { g.unlock() }
        g.get().items.len() > 0 || g.get().woken
    }

    pub fn wait_ms(self, ms: i64) -> bool {
        if self.has_pending() { return true }
        while self.sem.get().try_acquire() {
            if self.has_pending() { return true }
        }
        if self.has_pending() { return true }
        if ms <= 0 { return false }
        let _ = self.sem.get().try_acquire_ns(ms * 1_000_000)
        self.has_pending()
    }
}

test "engine_types queue push and drain" {
    let q = CompletionQueue.new()
    let q2 = q.clone_handle()
    q2.push(take make_comp(COMP_TOOL_RAW_DONE, 7, true, "ok", true))
    assert(q.has_pending())
    let items = q.drain()
    assert(items.len() == 1 && items[0].target_id == 7 && str.eq(items[0].text, "ok"))
    assert(!q.has_pending())
}
