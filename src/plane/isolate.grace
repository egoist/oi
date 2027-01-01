//! QuickJS-ng isolate runtime, bounded C-heap allocator, interrupt handler,
//! Promise bridge, timers, and host preludes (plugin + codemode).
//!
//! Main-thread only (matching QuickJS's single-thread invariant).
//! Zero raw pointer casts to Grace structs: every C callback receives an
//! integer slot ID (`iso_id` or `await_id`) into module-owned registries, and
//! host requests/registrations/settlements flow cleanly upward via typed event
//! queues drained by `plane.grace` and `kernel.grace`.

use __mem
use std.str
use std.json
use std.json.{JsonDoc}
use std.collections.{Dict}
use std.sync.{Shared, AtomicBool}
use util
use version
use json_util
use config
use scope
use tools
use commands
use profiles
use plane.js
use plane.host

pub const KIND_PLUGIN: i64   = 0
pub const KIND_CODEMODE: i64 = 1

/// Max synchronous run time of one plugin entry (30s).
pub const PLUGIN_SLICE_MS: i64 = 30000

/// Max armed timers one plugin may hold.
pub const MAX_TIMERS: i64 = 10000

pub const DEFAULT_SCHEMA: str = "{\"type\":\"object\",\"properties\":{}}"

// ---- Host event kinds emitted upward to plane.grace / kernel.grace -------------

pub const EV_NOTICE: i64      = 1 // str_a = text
pub const EV_REG_TOOL: i64    = 2 // owner, str_a = name, str_b = desc, str_c = schema, flag = deferred, num = fn_ref
pub const EV_REG_HOOK: i64    = 3 // owner, str_a = hook_name, num = fn_ref
pub const EV_REG_PROMPT: i64  = 4 // owner, str_a = id, str_b = text
pub const EV_REG_AGENT: i64   = 5 // owner, str_a = plugin_name, str_b = spec_json
pub const EV_REG_COMMAND: i64 = 6 // owner, str_a = plugin_name, str_b = spec_json
pub const EV_HOST_TOOL: i64   = 7 // iso_id, res_id, owner, flag = is_codemode, str_a = tool_name, str_b = input_json, str_c = session_id
pub const EV_HOST_FETCH: i64  = 8 // iso_id, res_id, owner, str_a = plugin_name, str_b = payload_json
pub const EV_HOST_LLM: i64    = 9 // iso_id, res_id, owner, str_a = plugin_name, str_b = payload_json

pub struct HostEvent {
    pub kind: i64,
    pub iso_id: i64,
    pub res_id: i64,
    pub owner: i64,
    pub num: i64,
    pub flag: bool,
    pub str_a: str,
    pub str_b: str,
    pub str_c: str,
}

pub struct AwaitSettlement {
    pub tag: i64,
    pub id: i64,
    pub ok: bool,
    pub text: str,
}

pub struct MemUsage {
    pub used: i64,
    pub peak: i64,
    pub cap: i64,
}

pub struct CreateResult {
    pub iso_id: i64,
    pub err: str,
}

pub struct TimerEntry {
    pub id: i64,
    pub due_ms: i64,
    pub every_ms: i64,
    pub fn_u: i64,
    pub fn_tag: i64,
}

pub struct ResolverEntry {
    pub id: i64,
    pub active: bool,
    pub resolve_u: i64,
    pub resolve_tag: i64,
    pub reject_u: i64,
    pub reject_tag: i64,
    pub has_cancel: bool,
    pub cancel: scope.CancelToken,
}

pub struct IsolateSlot {
    pub alive: bool,
    pub kind: i64,
    pub owner: i64,
    pub name: str,
    pub rt: i64,
    pub ctx: i64,
    pub heap_ptr: i64,
    pub deadline_ms: i64,
    pub fn_u: Vec[i64],
    pub fn_tag: Vec[i64],
    pub resolvers: Vec[ResolverEntry],
    pub next_res_id: i64,
    pub logs: Bytes,
    pub calls: i64,
    pub timers: Vec[TimerEntry],
    pub next_timer: i64,
    pub has_cancel: bool,
    pub cancel: scope.CancelToken,
}

struct AwaitSlot {
    active: bool,
    settled: bool,
    notify_on_drop: bool,
    refs: i64,
    tag: i64,
    id: i64,
    iso_id: i64,
}

/// Active host configuration snapshot visible to QuickJS callbacks.
pub struct HostContext {
    pub cfg: config.Config,
    pub global_cancel: scope.CancelToken,
    pub taken_tools: StrVec,
}

// ---- Bounded C-heap allocator --------------------------------------------------
// Heap struct layout (24 bytes allocated via libc malloc):
//   [0]  used: i64
//   [8]  peak: i64
//   [16] cap:  i64
// Each QuickJS block has a 16-byte header storing `n` at [base + 0].

const HEAP_HDR: i64 = 16

extern "C" fn heap_malloc(op: i64, n: i64) -> i64 {
    if op == 0 || n < 0 { return 0 }
    let used = __mem.load_i64(op, 0)
    let cap = __mem.load_i64(op, 16)
    if n > cap - used { return 0 }
    if n > 9223372036854775807 - HEAP_HDR { return 0 }
    let base = js.malloc(n + HEAP_HDR)
    if base == 0 { return 0 }
    __mem.store_i64(base, 0, n)
    let nu = used + n
    __mem.store_i64(op, 0, nu)
    if nu > __mem.load_i64(op, 8) { __mem.store_i64(op, 8, nu) }
    base + HEAP_HDR
}

extern "C" fn heap_calloc(op: i64, count: i64, size: i64) -> i64 {
    if count < 0 || size < 0 { return 0 }
    if count > 0 && size > 9223372036854775807 / count { return 0 }
    let n = count * size
    let p = heap_malloc(op, n)
    if p != 0 && n > 0 { __mem.memset(p, 0, n) }
    p
}

extern "C" fn heap_free(op: i64, ptr: i64) {
    if ptr == 0 { return }
    let base = ptr - HEAP_HDR
    let n = __mem.load_i64(base, 0)
    if op != 0 {
        let used = __mem.load_i64(op, 0)
        __mem.store_i64(op, 0, used - n)
    }
    js.free(base)
}

extern "C" fn heap_realloc(op: i64, ptr: i64, n: i64) -> i64 {
    if ptr == 0 { return heap_malloc(op, n) }
    if n == 0 {
        heap_free(op, ptr)
        return 0
    }
    if op == 0 || n < 0 { return 0 }
    let base = ptr - HEAP_HDR
    let old = __mem.load_i64(base, 0)
    let used = __mem.load_i64(op, 0)
    let cap = __mem.load_i64(op, 16)
    let base_used = used - old
    if n > cap - base_used { return 0 }
    if n > 9223372036854775807 - HEAP_HDR { return 0 }
    let nbase = js.realloc(base, n + HEAP_HDR)
    if nbase == 0 { return 0 }
    __mem.store_i64(nbase, 0, n)
    let nu = base_used + n
    __mem.store_i64(op, 0, nu)
    if nu > __mem.load_i64(op, 8) { __mem.store_i64(op, 8, nu) }
    nbase + HEAP_HDR
}

extern "C" fn heap_usable(ptr: i64) -> i64 {
    if ptr == 0 { return 0 }
    __mem.load_i64(ptr - HEAP_HDR, 0)
}

// ---- Module-level main-thread pools --------------------------------------------

static mut g_inited: bool = false
static mut g_mf_ptr: i64 = 0
static mut g_isos: Vec[IsolateSlot] = 0
static mut g_awaits: Vec[AwaitSlot] = 0
static mut g_events: Vec[HostEvent] = 0
static mut g_settlements: Vec[AwaitSettlement] = 0
static mut g_has_ctx: bool = false
static mut g_ctx: HostContext = 0

fn ensure_init() {
    if g_inited { return }
    g_inited = true
    g_isos = Vec[IsolateSlot].new()
    g_awaits = Vec[AwaitSlot].new()
    g_events = Vec[HostEvent].new()
    g_settlements = Vec[AwaitSettlement].new()
    // Reserve index 0 as invalid sentinel.
    g_isos.push(empty_slot())
    g_awaits.push(AwaitSlot {
        active: false, settled: true, notify_on_drop: false,
        refs: 0, tag: 0, id: 0, iso_id: 0,
    })
}

@cold
fn ensure_qjs_mf() {
    if g_mf_ptr != 0 { return }
    // Allocate permanent 40-byte JSMallocFunctions struct in C heap only when a JS isolate is created.
    let mf = js.JSMallocFunctions {
        js_calloc: heap_calloc,
        js_malloc: heap_malloc,
        js_free: heap_free,
        js_realloc: heap_realloc,
        js_malloc_usable_size: heap_usable,
    }
    g_mf_ptr = js.malloc(40)
    __mem.memcpy(g_mf_ptr, __mem.ptr_of(mf), 40)
}

fn fresh_cancel() -> scope.CancelToken {
    scope.CancelToken.new(Shared[AtomicBool].new(AtomicBool.new(false)))
}

fn empty_slot() -> IsolateSlot {
    IsolateSlot {
        alive: false,
        kind: KIND_PLUGIN,
        owner: 0,
        name: "",
        rt: 0,
        ctx: 0,
        heap_ptr: 0,
        deadline_ms: 0,
        fn_u: Vec[i64].new(),
        fn_tag: Vec[i64].new(),
        resolvers: Vec[ResolverEntry].new(),
        next_res_id: 1,
        logs: Bytes.new(),
        calls: 0,
        timers: Vec[TimerEntry].new(),
        next_timer: 0,
        has_cancel: false,
        cancel: fresh_cancel(),
    }
}

/// Updates the active host configuration, global cancel token, and taken tool names.
pub fn set_host_context(cfg: config.Config, cancel: scope.CancelToken, taken_tools: StrVec) {
    ensure_init()
    var copy_cfg = config.defaults(Dict.new())
    copy_cfg.cwd = util.str_clone(cfg.cwd)
    copy_cfg.model = util.str_clone(cfg.model)
    copy_cfg.mode = cfg.mode
    copy_cfg.plugin_names = util.clone_strvec(cfg.plugin_names)
    copy_cfg.plugin_options = util.clone_strvec(cfg.plugin_options)
    copy_cfg.plugin_nets = util.clone_strvec(cfg.plugin_nets)
    copy_cfg.plugin_secrets = util.clone_strvec(cfg.plugin_secrets)
    var tt = util.clone_strvec(taken_tools)
    g_ctx = HostContext {
        cfg: take copy_cfg,
        global_cancel: cancel.clone_token(),
        taken_tools: take tt,
    }
    g_has_ctx = true
}

pub fn add_taken_tool(name: str) {
    ensure_init()
    if !g_has_ctx { return }
    var i: i64 = 0
    while i < g_ctx.taken_tools.len() {
        if str.eq(g_ctx.taken_tools.get(i), name) { return }
        i += 1
    }
    g_ctx.taken_tools.push(name)
}

fn is_taken_tool(name: str) -> bool {
    if !g_has_ctx { return false }
    var i: i64 = 0
    while i < g_ctx.taken_tools.len() {
        if str.eq(g_ctx.taken_tools.get(i), name) { return true }
        i += 1
    }
    false
}

/// Drains all queued host events emitted by JS callbacks since the last call.
pub fn drain_events() -> Vec[HostEvent] {
    if !g_inited || g_events.len() == 0 { return Vec[HostEvent].new() }
    var out = Vec[HostEvent].new()
    var i: i64 = 0
    while i < g_events.len() {
        let e = g_events[i]
        out.push(HostEvent {
            kind: e.kind,
            iso_id: e.iso_id,
            res_id: e.res_id,
            owner: e.owner,
            num: e.num,
            flag: e.flag,
            str_a: e.str_a,
            str_b: e.str_b,
            str_c: e.str_c,
        })
        i += 1
    }
    g_events.clear()
    out
}

/// Drains all settled `await_value` completions since the last call.
pub fn drain_settlements() -> Vec[AwaitSettlement] {
    if !g_inited || g_settlements.len() == 0 { return Vec[AwaitSettlement].new() }
    var out = Vec[AwaitSettlement].new()
    var i: i64 = 0
    while i < g_settlements.len() {
        let s = g_settlements[i]
        out.push(AwaitSettlement {
            tag: s.tag,
            id: s.id,
            ok: s.ok,
            text: s.text,
        })
        i += 1
    }
    g_settlements.clear()
    out
}

fn valid_iso(iso_id: i64) -> bool {
    g_inited && iso_id > 0 && iso_id < g_isos.len() && g_isos[iso_id].alive
}

fn iso_cancelled(iso_id: i64) -> bool {
    if !valid_iso(iso_id) { return false }
    if g_isos[iso_id].has_cancel {
        return g_isos[iso_id].cancel.requested()
    }
    if g_has_ctx { return g_ctx.global_cancel.requested() }
    false
}

fn mono_ms() -> i64 {
    util.mono_ms()
}

// ---- QuickJS interrupt handler -------------------------------------------------

extern "C" fn iso_interrupt(rt: i64, opaque: i64) -> i32 {
    let _ = rt
    let iso_id = opaque
    if !valid_iso(iso_id) { return 0 }
    if iso_cancelled(iso_id) { return 1 }
    let dl = g_isos[iso_id].deadline_ms
    if dl != 0 && mono_ms() > dl { return 1 }
    0
}

// ---- Lifecycle -----------------------------------------------------------------

/// Creates a bounded QuickJS isolate with host prelude installed.
@cold
pub fn create(kind: i64, owner: i64, name: str, mem_cap_mb: i64) -> CreateResult {
    ensure_init()
    ensure_qjs_mf()
    if mem_cap_mb <= 0 {
        return CreateResult { iso_id: 0, err: "JS_NewRuntime2 failed (memory cap too small?)" }
    }
    let heap_ptr = js.malloc(24)
    if heap_ptr == 0 {
        return CreateResult { iso_id: 0, err: "out of memory" }
    }
    __mem.store_i64(heap_ptr, 0, 0)
    __mem.store_i64(heap_ptr, 8, 0)
    __mem.store_i64(heap_ptr, 16, mem_cap_mb * 1024 * 1024)

    let rt = js.JS_NewRuntime2(g_mf_ptr, heap_ptr)
    if rt == 0 {
        js.free(heap_ptr)
        return CreateResult { iso_id: 0, err: "JS_NewRuntime2 failed (memory cap too small?)" }
    }
    js.JS_SetMaxStackSize(rt, 1024 * 1024)
    js.JS_SetGCThreshold(rt, 512 * 1024)

    let ctx = js.JS_NewContext(rt)
    if ctx == 0 {
        js.JS_FreeRuntime(rt)
        js.free(heap_ptr)
        return CreateResult { iso_id: 0, err: "JS_NewRuntime2 failed (memory cap too small?)" }
    }

    // Allocate or reuse slot.
    var iso_id: i64 = 0
    var i: i64 = 1
    while i < g_isos.len() {
        if !g_isos[i].alive {
            iso_id = i
            break
        }
        i += 1
    }
    var slot = empty_slot()
    slot.alive = true
    slot.kind = kind
    slot.owner = owner
    slot.name = util.str_clone(name)
    slot.rt = rt
    slot.ctx = ctx
    slot.heap_ptr = heap_ptr
    if iso_id == 0 {
        iso_id = g_isos.len()
        g_isos.push(take slot)
    } else {
        g_isos[iso_id] = take slot
    }

    js.JS_SetInterruptHandler(rt, iso_interrupt, iso_id)
    js.JS_SetContextOpaque(ctx, iso_id)

    // Install host globals and run prelude.
    let g = js.JS_GetGlobalObject(ctx)
    let c_sync = js.JS_NewCClosure(ctx, host_sync_cb, "__host_sync", js.noop_finalizer, 2, 0, iso_id)
    let _ = js.JS_SetPropertyStr(ctx, g, "__host_sync", c_sync)
    let c_call = js.JS_NewCClosure(ctx, host_call_cb, "__host_call", js.noop_finalizer, 2, 0, iso_id)
    let _ = js.JS_SetPropertyStr(ctx, g, "__host_call", c_call)
    if kind == KIND_PLUGIN {
        let c_reg = js.JS_NewCClosure(ctx, host_register_cb, "__host_register", js.noop_finalizer, 3, 0, iso_id)
        let _ = js.JS_SetPropertyStr(ctx, g, "__host_register", c_reg)
    }
    js.JS_FreeValue(ctx, g)

    let prelude = if kind == KIND_PLUGIN { plugin_prelude() } else { codemode_prelude() }
    let perr = eval_script(iso_id, prelude, "<prelude>")
    if str.len(perr) > 0 {
        let _ = destroy(iso_id)
        let msg = if kind == KIND_PLUGIN {
            "the plugin prelude failed to run (memory cap too small?)"
        } else {
            "the Codemode prelude failed to run (codemode_mem_mb too small?)"
        }
        return CreateResult { iso_id: 0, err: msg }
    }
    CreateResult { iso_id: iso_id, err: "" }
}

/// Frees all retained JSValues, context, and runtime; returns bytes still charged (0 = no leak).
@cold
pub fn destroy(iso_id: i64) -> i64 {
    if !valid_iso(iso_id) { return 0 }
    let ctx = g_isos[iso_id].ctx
    let rt = g_isos[iso_id].rt
    let heap_ptr = g_isos[iso_id].heap_ptr

    var i: i64 = 0
    while i < g_isos[iso_id].fn_u.len() {
        js.JS_FreeValue(ctx, js.mk(g_isos[iso_id].fn_tag[i], g_isos[iso_id].fn_u[i]))
        i += 1
    }
    g_isos[iso_id].fn_u.clear()
    g_isos[iso_id].fn_tag.clear()

    i = 0
    while i < g_isos[iso_id].timers.len() {
        let t = g_isos[iso_id].timers[i]
        js.JS_FreeValue(ctx, js.mk(t.fn_tag, t.fn_u))
        i += 1
    }
    g_isos[iso_id].timers.clear()

    i = 0
    while i < g_isos[iso_id].resolvers.len() {
        if g_isos[iso_id].resolvers[i].active {
            let ru = g_isos[iso_id].resolvers[i].resolve_u
            let rt_v = g_isos[iso_id].resolvers[i].resolve_tag
            let ju = g_isos[iso_id].resolvers[i].reject_u
            let jt_v = g_isos[iso_id].resolvers[i].reject_tag
            js.JS_FreeValue(ctx, js.mk(rt_v, ru))
            js.JS_FreeValue(ctx, js.mk(jt_v, ju))
            if g_isos[iso_id].resolvers[i].has_cancel {
                g_isos[iso_id].resolvers[i].cancel.set()
            }
        }
        i += 1
    }
    g_isos[iso_id].resolvers.clear()

    js.JS_FreeContext(ctx)
    js.JS_FreeRuntime(rt)
    let leaked = if heap_ptr != 0 { __mem.load_i64(heap_ptr, 0) } else { 0 }
    if heap_ptr != 0 { js.free(heap_ptr) }
    g_isos[iso_id] = empty_slot()
    leaked
}

pub fn set_cancel(iso_id: i64, cancel: scope.CancelToken) {
    if !valid_iso(iso_id) { return }
    g_isos[iso_id].has_cancel = true
    g_isos[iso_id].cancel = cancel.clone_token()
}

pub fn set_deadline(iso_id: i64, deadline_ms: i64) {
    if !valid_iso(iso_id) { return }
    g_isos[iso_id].deadline_ms = deadline_ms
}

pub fn interrupt_now(iso_id: i64) {
    if !valid_iso(iso_id) { return }
    g_isos[iso_id].deadline_ms = 1
}

pub fn mem_usage(iso_id: i64) -> MemUsage {
    if !valid_iso(iso_id) { return MemUsage { used: 0, peak: 0, cap: 0 } }
    let hp = g_isos[iso_id].heap_ptr
    if hp == 0 { return MemUsage { used: 0, peak: 0, cap: 0 } }
    MemUsage {
        used: __mem.load_i64(hp, 0),
        peak: __mem.load_i64(hp, 8),
        cap: __mem.load_i64(hp, 16),
    }
}

pub fn codemode_logs(iso_id: i64) -> str {
    if !valid_iso(iso_id) { return "" }
    g_isos[iso_id].logs.to_str()
}

pub fn codemode_calls(iso_id: i64) -> i64 {
    if !valid_iso(iso_id) { return 0 }
    g_isos[iso_id].calls
}

pub fn fn_count(iso_id: i64) -> i64 {
    if !valid_iso(iso_id) { return 0 }
    g_isos[iso_id].fn_u.len()
}

fn enter(iso_id: i64) {
    js.JS_UpdateStackTop(g_isos[iso_id].rt)
}

fn begin_slice(iso_id: i64) {
    enter(iso_id)
    if g_isos[iso_id].kind == KIND_PLUGIN {
        g_isos[iso_id].deadline_ms = mono_ms() + PLUGIN_SLICE_MS
    }
}

fn end_slice(iso_id: i64) {
    if valid_iso(iso_id) && g_isos[iso_id].kind == KIND_PLUGIN {
        g_isos[iso_id].deadline_ms = 0
    }
}

// ---- Evaluation, conversion & errors -------------------------------------------

@cold
pub fn error_text(iso_id: i64, ctx: i64, e: js.JSValue) -> str {
    let sr = js.to_string(ctx, e)
    if !sr.ok {
        js.JS_FreeValue(ctx, js.JS_GetException(ctx))
        return "InternalError: out of memory"
    }
    let msg = sr.text
    if str.eq(msg, "InternalError: interrupted") {
        return if iso_cancelled(iso_id) { "cancelled" } else { "interrupted: deadline exceeded" }
    }
    if js.is_object(e) {
        let st = js.JS_GetPropertyStr(ctx, e, "stack")
        if js.is_string(st) {
            let ssr = js.to_string(ctx, st)
            js.JS_FreeValue(ctx, st)
            if ssr.ok {
                let trimmed = util.trim_space(ssr.text)
                if str.len(trimmed) > 0 { return msg + "\n" + trimmed }
            }
        } else {
            js.JS_FreeValue(ctx, st)
        }
    }
    msg
}

@cold
pub fn take_exception(iso_id: i64) -> str {
    if !valid_iso(iso_id) { return "isolate not active" }
    let ctx = g_isos[iso_id].ctx
    let e = js.JS_GetException(ctx)
    let txt = error_text(iso_id, ctx, e)
    js.JS_FreeValue(ctx, e)
    txt
}

@cold
pub fn stringify_val(iso_id: i64, ctx: i64, v: js.JSValue) -> str {
    if js.is_undefined(v) { return "" }
    let s = js.stringify_json(ctx, v)
    if js.is_exception(s) {
        let e = js.JS_GetException(ctx)
        let err = error_text(iso_id, ctx, e)
        js.JS_FreeValue(ctx, e)
        return "{\"error\":" + json_util.quote(err) + "}"
    }
    if js.is_undefined(s) {
        js.JS_FreeValue(ctx, s)
        return ""
    }
    let sr = js.to_string(ctx, s)
    js.JS_FreeValue(ctx, s)
    if sr.ok { sr.text } else { "" }
}

fn parse_into(ctx: i64, text: str) -> js.JSValue {
    if str.len(text) == 0 { return js.undefined_val() }
    let v = js.parse_json(ctx, text)
    if js.is_exception(v) {
        js.JS_FreeValue(ctx, js.JS_GetException(ctx))
        return js.new_string(ctx, text)
    }
    v
}

/// Evaluates classic script synchronously; returns "" on success or exception text.
@cold
pub fn eval_script(iso_id: i64, src: str, filename: str) -> str {
    if !valid_iso(iso_id) { return "isolate not active" }
    let ctx = g_isos[iso_id].ctx
    begin_slice(iso_id)
    let v = js.eval_global(ctx, src, filename)
    end_slice(iso_id)
    if js.is_exception(v) { return take_exception(iso_id) }
    js.JS_FreeValue(ctx, v)
    ""
}

/// Evaluates a script and awaits its completion value (sync or Promise).
/// Returns "" if awaiting/queued (settlement arrives in `drain_settlements()`),
/// or an immediate synchronous error string if evaluation itself threw.
@cold
pub fn eval_and_await(
    iso_id: i64,
    src: str,
    filename: str,
    await_tag: i64,
    await_id: i64,
    notify_on_drop: bool,
) -> str {
    if !valid_iso(iso_id) { return "isolate not active" }
    let ctx = g_isos[iso_id].ctx
    begin_slice(iso_id)
    let v = js.eval_global(ctx, src, filename)
    end_slice(iso_id)
    if js.is_exception(v) { return take_exception(iso_id) }
    await_js_value(iso_id, v, await_tag, await_id, notify_on_drop)
    ""
}

/// Invokes registered function `fn_ref` with one JSON argument and awaits its result.
/// Always settles asynchronously into `drain_settlements()` (even on throw).
@cold
pub fn invoke_fn(
    iso_id: i64,
    fn_ref: i64,
    payload_json: str,
    await_tag: i64,
    await_id: i64,
    notify_on_drop: bool,
) {
    if !valid_iso(iso_id) || fn_ref < 0 || fn_ref >= g_isos[iso_id].fn_u.len() {
        g_settlements.push(AwaitSettlement {
            tag: await_tag, id: await_id, ok: false, text: "plugin is not loaded",
        })
        return
    }
    let ctx = g_isos[iso_id].ctx
    let f = js.mk(g_isos[iso_id].fn_tag[fn_ref], g_isos[iso_id].fn_u[fn_ref])
    let arg = parse_into(ctx, payload_json)
    begin_slice(iso_id)
    let ret = js.call1(ctx, f, arg)
    end_slice(iso_id)
    js.JS_FreeValue(ctx, arg)
    if js.is_exception(ret) {
        let err = take_exception(iso_id)
        g_settlements.push(AwaitSettlement {
            tag: await_tag, id: await_id, ok: false, text: err,
        })
        return
    }
    await_js_value(iso_id, ret, await_tag, await_id, notify_on_drop)
}

// ---- Promise bridge ------------------------------------------------------------

/// Attaches a cancel token to an in-flight resolver (e.g. plugin `oi.llm.complete`).
pub fn set_resolver_cancel(iso_id: i64, res_id: i64, cancel: scope.CancelToken) {
    if !valid_iso(iso_id) { return }
    var i: i64 = 0
    while i < g_isos[iso_id].resolvers.len() {
        if g_isos[iso_id].resolvers[i].active && g_isos[iso_id].resolvers[i].id == res_id {
            g_isos[iso_id].resolvers[i].has_cancel = true
            g_isos[iso_id].resolvers[i].cancel = cancel.clone_token()
            return
        }
        i += 1
    }
}

/// Settles a pending host Promise in `iso_id` created by `__host_call`.
@cold
pub fn resolve_promise(iso_id: i64, res_id: i64, ok: bool, text: str) {
    if !valid_iso(iso_id) { return }
    var found: i64 = -1
    var i: i64 = 0
    while i < g_isos[iso_id].resolvers.len() {
        if g_isos[iso_id].resolvers[i].active && g_isos[iso_id].resolvers[i].id == res_id {
            found = i
            break
        }
        i += 1
    }
    if found < 0 { return }
    let r_res_u = g_isos[iso_id].resolvers[found].resolve_u
    let r_res_tag = g_isos[iso_id].resolvers[found].resolve_tag
    let r_rej_u = g_isos[iso_id].resolvers[found].reject_u
    let r_rej_tag = g_isos[iso_id].resolvers[found].reject_tag
    g_isos[iso_id].resolvers[found].active = false

    let ctx = g_isos[iso_id].ctx
    enter(iso_id)
    let resolve_fn = js.mk(r_res_tag, r_res_u)
    let reject_fn = js.mk(r_rej_tag, r_rej_u)

    var arg = js.undefined_val()
    var f = resolve_fn
    if ok {
        arg = parse_into(ctx, text)
        f = resolve_fn
    } else {
        arg = js.JS_NewError(ctx)
        if !js.is_exception(arg) {
            let _ = js.JS_SetPropertyStr(ctx, arg, "message", js.new_string(ctx, text))
        }
        f = reject_fn
    }
    let ret = js.call1(ctx, f, arg)
    if js.is_exception(ret) {
        js.JS_FreeValue(ctx, js.JS_GetException(ctx))
    }
    js.JS_FreeValue(ctx, ret)
    js.JS_FreeValue(ctx, arg)
    js.JS_FreeValue(ctx, resolve_fn)
    js.JS_FreeValue(ctx, reject_fn)
}

extern "C" fn await_settle_cb(
    ctx: i64,
    this_val: js.JSValue,
    argc: i32,
    argv: i64,
    magic: i32,
    opaque: i64,
) -> js.JSValue {
    let _ = this_val
    let slot_id = opaque
    if !g_inited || slot_id <= 0 || slot_id >= g_awaits.len() { return js.undefined_val() }
    if !g_awaits[slot_id].active || g_awaits[slot_id].settled { return js.undefined_val() }
    g_awaits[slot_id].settled = true
    let tag = g_awaits[slot_id].tag
    let id = g_awaits[slot_id].id
    let iso_id = g_awaits[slot_id].iso_id
    let v = js.argv_at(argv, argc, 0)
    if magic == 0 {
        let s = stringify_val(iso_id, ctx, v)
        g_settlements.push(AwaitSettlement { tag: tag, id: id, ok: true, text: s })
    } else {
        let e = error_text(iso_id, ctx, v)
        g_settlements.push(AwaitSettlement { tag: tag, id: id, ok: false, text: e })
    }
    js.undefined_val()
}

extern "C" fn await_finalize_cb(opaque: i64) {
    let slot_id = opaque
    if !g_inited || slot_id <= 0 || slot_id >= g_awaits.len() { return }
    if !g_awaits[slot_id].active { return }
    g_awaits[slot_id].refs -= 1
    if g_awaits[slot_id].refs > 0 { return }
    let settled = g_awaits[slot_id].settled
    let notify = g_awaits[slot_id].notify_on_drop
    let tag = g_awaits[slot_id].tag
    let id = g_awaits[slot_id].id
    g_awaits[slot_id].active = false
    if !settled && notify {
        g_settlements.push(AwaitSettlement {
            tag: tag,
            id: id,
            ok: false,
            text: "the call can never finish (its promise was dropped, or the plugin was unloaded)",
        })
    }
}

fn alloc_await_slot(iso_id: i64, tag: i64, id: i64, notify_on_drop: bool) -> i64 {
    var i: i64 = 1
    while i < g_awaits.len() {
        if !g_awaits[i].active {
            g_awaits[i] = AwaitSlot {
                active: true, settled: false, notify_on_drop: notify_on_drop,
                refs: 2, tag: tag, id: id, iso_id: iso_id,
            }
            return i
        }
        i += 1
    }
    let idx = g_awaits.len()
    g_awaits.push(AwaitSlot {
        active: true, settled: false, notify_on_drop: notify_on_drop,
        refs: 2, tag: tag, id: id, iso_id: iso_id,
    })
    idx
}

fn await_js_value(iso_id: i64, v: js.JSValue, tag: i64, id: i64, notify_on_drop: bool) {
    let ctx = g_isos[iso_id].ctx
    if !js.JS_IsPromise(v) {
        let s = stringify_val(iso_id, ctx, v)
        js.JS_FreeValue(ctx, v)
        g_settlements.push(AwaitSettlement { tag: tag, id: id, ok: true, text: s })
        return
    }
    let slot_id = alloc_await_slot(iso_id, tag, id, notify_on_drop)
    let on_ok = js.JS_NewCClosure(ctx, await_settle_cb, "onFulfilled", await_finalize_cb, 1, 0, slot_id)
    if js.is_exception(on_ok) {
        js.JS_FreeValue(ctx, js.JS_GetException(ctx))
        js.JS_FreeValue(ctx, v)
        g_awaits[slot_id].active = false
        g_settlements.push(AwaitSettlement { tag: tag, id: id, ok: false, text: "out of memory" })
        return
    }
    let on_err = js.JS_NewCClosure(ctx, await_settle_cb, "onRejected", await_finalize_cb, 1, 1, slot_id)
    if js.is_exception(on_err) {
        js.JS_FreeValue(ctx, js.JS_GetException(ctx))
        g_awaits[slot_id].refs = 1
        g_awaits[slot_id].settled = true
        js.JS_FreeValue(ctx, on_ok)
        js.JS_FreeValue(ctx, v)
        g_settlements.push(AwaitSettlement { tag: tag, id: id, ok: false, text: "out of memory" })
        return
    }
    let p2 = js.JS_PromiseThen(ctx, v, on_ok, on_err)
    if js.is_exception(p2) { js.JS_FreeValue(ctx, js.JS_GetException(ctx)) }
    js.JS_FreeValue(ctx, p2)
    js.JS_FreeValue(ctx, on_ok)
    js.JS_FreeValue(ctx, on_err)
    js.JS_FreeValue(ctx, v)
}

// ---- Microtask draining & timers -----------------------------------------------

pub fn drain_jobs(iso_id: i64) -> bool {
    if !valid_iso(iso_id) { return false }
    var ran = false
    begin_slice(iso_id)
    let rt = g_isos[iso_id].rt
    while true {
        var pctx: i64 = 0
        let r = js.JS_ExecutePendingJob(rt, __mem.addr_of(pctx))
        if r == 0 { break }
        ran = true
        if r < 0 {
            let err = take_exception(iso_id)
            push_notice(iso_id, g_isos[iso_id].name + ": unhandled error in job: " + util.first_line(err, 300))
        }
    }
    end_slice(iso_id)
    if ran && valid_iso(iso_id) {
        let hp = g_isos[iso_id].heap_ptr
        if hp != 0 && __mem.load_i64(hp, 0) > 4 * 1024 * 1024 {
            js.JS_RunGC(rt)
        }
    }
    ran
}

pub fn job_pending(iso_id: i64) -> bool {
    if !valid_iso(iso_id) { return false }
    js.JS_IsJobPending(g_isos[iso_id].rt)
}

pub fn fire_timers(iso_id: i64, now_ms: i64) {
    if !valid_iso(iso_id) { return }
    while valid_iso(iso_id) {
        var idx: i64 = -1
        var i: i64 = 0
        while i < g_isos[iso_id].timers.len() {
            if g_isos[iso_id].timers[i].due_ms <= now_ms {
                idx = i
                break
            }
            i += 1
        }
        if idx < 0 { return }
        let ctx = g_isos[iso_id].ctx
        let t = g_isos[iso_id].timers[idx]
        let f_orig = js.mk(t.fn_tag, t.fn_u)
        let f = js.JS_DupValue(ctx, f_orig)
        if t.every_ms > 0 {
            g_isos[iso_id].timers[idx].due_ms = now_ms + t.every_ms
        } else {
            js.JS_FreeValue(ctx, f_orig)
            remove_timer_at(iso_id, idx)
        }
        begin_slice(iso_id)
        let ret = js.call0(ctx, f)
        end_slice(iso_id)
        js.JS_FreeValue(ctx, f)
        if js.is_exception(ret) {
            let err = take_exception(iso_id)
            push_notice(iso_id, g_isos[iso_id].name + ": timer callback threw: " + util.first_line(err, 300))
        } else {
            js.JS_FreeValue(ctx, ret)
        }
    }
}

fn remove_timer_at(iso_id: i64, idx: i64) {
    let n = g_isos[iso_id].timers.len()
    var j = idx
    while j + 1 < n {
        g_isos[iso_id].timers[j] = g_isos[iso_id].timers[j + 1]
        j += 1
    }
    let _ = g_isos[iso_id].timers.pop()
}

pub fn next_due(iso_id: i64) -> i64 {
    if !valid_iso(iso_id) { return 0 }
    var best: i64 = 0
    var i: i64 = 0
    while i < g_isos[iso_id].timers.len() {
        let d = g_isos[iso_id].timers[i].due_ms
        if best == 0 || d < best { best = d }
        i += 1
    }
    best
}

pub fn one_shot_armed(iso_id: i64) -> bool {
    if !valid_iso(iso_id) { return false }
    var i: i64 = 0
    while i < g_isos[iso_id].timers.len() {
        if g_isos[iso_id].timers[i].every_ms == 0 { return true }
        i += 1
    }
    false
}

fn arm_timer(iso_id: i64, ctx: i64, doc: JsonDoc, f: js.JSValue) -> js.JSValue {
    if g_isos[iso_id].timers.len() >= MAX_TIMERS {
        return js.throw_error(ctx, "too many timers (at most " + str.from_i64(MAX_TIMERS) + " per plugin)")
    }
    let repeat = json_util.obj_bool_or(doc, 0, "repeat", false)
    var ms = json_util.obj_f64_or(doc, 0, "ms", 0.0) as i64
    if ms < 0 { ms = 0 }
    if ms > 24 * 3600 * 1000 { ms = 24 * 3600 * 1000 }
    let delay = if repeat {
        if ms < 10 { 10 } else { ms }
    } else {
        if ms < 1 { 1 } else { ms }
    }
    g_isos[iso_id].next_timer += 1
    if g_isos[iso_id].next_timer <= 0 { g_isos[iso_id].next_timer = 1 }
    let tid = g_isos[iso_id].next_timer
    let dup = js.JS_DupValue(ctx, f)
    g_isos[iso_id].timers.push(TimerEntry {
        id: tid,
        due_ms: mono_ms() + delay,
        every_ms: if repeat { delay } else { 0 },
        fn_u: dup.u,
        fn_tag: dup.tag,
    })
    js.new_string(ctx, str.from_i64(tid))
}

fn clear_timer(iso_id: i64, tid: i64) {
    var i: i64 = 0
    while i < g_isos[iso_id].timers.len() {
        if g_isos[iso_id].timers[i].id == tid {
            let t = g_isos[iso_id].timers[i]
            js.JS_FreeValue(g_isos[iso_id].ctx, js.mk(t.fn_tag, t.fn_u))
            remove_timer_at(iso_id, i)
            return
        }
        i += 1
    }
}

// ---- Host C callbacks (__host_sync, __host_call, __host_register) --------------

fn arg_str(ctx: i64, argv: i64, argc: i32, idx: i32) -> str {
    if idx >= argc { return "" }
    let sr = js.to_string(ctx, js.argv_at(argv, argc, idx))
    if sr.ok { sr.text } else { "" }
}

fn push_notice(iso_id: i64, text: str) {
    let h = if valid_iso(iso_id) { g_isos[iso_id].owner } else { 0 }
    g_events.push(HostEvent {
        kind: EV_NOTICE, iso_id: iso_id, res_id: 0, owner: h,
        num: 0, flag: false, str_a: util.str_clone(text), str_b: "", str_c: "",
    })
}

fn valid_tool_name(name: str) -> bool {
    let n = str.len(name)
    if n == 0 { return false }
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(name, i)
        let ok = (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 95 || c == 45
        if !ok { return false }
        i += 1
    }
    true
}

fn valid_hook_name(hook: str) -> bool {
    str.eq(hook, "before_model") || str.eq(hook, "before_tool") ||
    str.eq(hook, "after_tool") || str.eq(hook, "user_prompt") ||
    str.eq(hook, "session_start") || str.eq(hook, "stop") ||
    str.eq(hook, "notification")
}

extern "C" fn host_sync_cb(
    ctx: i64,
    this_val: js.JSValue,
    argc: i32,
    argv: i64,
    magic: i32,
    opaque: i64,
) -> js.JSValue {
    let _ = this_val
    let _ = magic
    let iso_id = opaque
    if !valid_iso(iso_id) { return js.throw_error(ctx, "isolate not active") }
    let op = arg_str(ctx, argv, argc, 0)
    let payload = arg_str(ctx, argv, argc, 1)
    let kind = g_isos[iso_id].kind
    let owner = g_isos[iso_id].owner
    let pname = g_isos[iso_id].name

    if str.eq(op, "log") {
        if kind == KIND_CODEMODE {
            if g_isos[iso_id].logs.len() < tools.MAX_OUTPUT {
                g_isos[iso_id].logs.push_str(payload)
                g_isos[iso_id].logs.push(10)
            }
        } else {
            push_notice(iso_id, pname + ": " + payload)
        }
        return js.undefined_val()
    }
    if str.eq(op, "prompt") && kind == KIND_PLUGIN {
        let doc = json.parse(payload)
        if !doc.is_valid() || doc.root_kind() != json_util.J_OBJECT {
            return js.throw_error(ctx, "prompt: payload must be JSON")
        }
        g_events.push(HostEvent {
            kind: EV_REG_PROMPT, iso_id: iso_id, res_id: 0, owner: owner,
            num: 0, flag: false,
            str_a: doc.obj_get_str(0, "id"),
            str_b: doc.obj_get_str(0, "text"),
            str_c: "",
        })
        return js.undefined_val()
    }
    if str.eq(op, "agent") && kind == KIND_PLUGIN {
        let doc = json.parse(payload)
        if !doc.is_valid() || doc.root_kind() != json_util.J_OBJECT {
            return js.throw_error(ctx, "registerAgent: spec must be JSON")
        }
        var tmp = profiles.ProfileRegistry.new()
        let err = tmp.add_plugin(owner, pname, payload)
        if str.len(err) > 0 { return js.throw_error(ctx, err) }
        g_events.push(HostEvent {
            kind: EV_REG_AGENT, iso_id: iso_id, res_id: 0, owner: owner,
            num: 0, flag: false, str_a: util.str_clone(pname), str_b: util.str_clone(payload), str_c: "",
        })
        return js.undefined_val()
    }
    if str.eq(op, "command") && kind == KIND_PLUGIN {
        let doc = json.parse(payload)
        if !doc.is_valid() || doc.root_kind() != json_util.J_OBJECT {
            return js.throw_error(ctx, "registerCommand: spec must be JSON")
        }
        var tmp = commands.CommandRegistry.new()
        let err = tmp.add_plugin(
            owner, pname,
            doc.obj_get_str(0, "name"),
            doc.obj_get_str(0, "description"),
            doc.obj_get_str(0, "argument_hint"),
            doc.obj_get_str(0, "model"),
            doc.obj_get_str(0, "prompt"),
        )
        if str.len(err) > 0 { return js.throw_error(ctx, err) }
        g_events.push(HostEvent {
            kind: EV_REG_COMMAND, iso_id: iso_id, res_id: 0, owner: owner,
            num: 0, flag: false, str_a: util.str_clone(pname), str_b: util.str_clone(payload), str_c: "",
        })
        return js.undefined_val()
    }
    if str.eq(op, "config") {
        var cwd = ""
        var model = ""
        var mname = "normal"
        var opts_raw = "{}"
        if g_has_ctx {
            cwd = g_ctx.cfg.cwd
            model = g_ctx.cfg.model
            mname = config.mode_name(g_ctx.cfg.mode)
            let po = g_ctx.cfg.plugin_options_json(pname)
            if str.len(po) > 0 {
                let d = json.parse(po)
                if d.is_valid() && d.root_kind() == json_util.J_OBJECT { opts_raw = po }
            }
        }
        var sb = StringBuilder.new()
        sb.push_str("{\"cwd\":")
        json_util.push_quoted(mut sb, cwd)
        sb.push_str(",\"model\":")
        json_util.push_quoted(mut sb, model)
        sb.push_str(",\"mode\":")
        json_util.push_quoted(mut sb, mname)
        sb.push_str(",\"plugin\":")
        json_util.push_quoted(mut sb, pname)
        sb.push_str(",\"options\":")
        sb.push_str(opts_raw)
        sb.push_str("}")
        return js.new_string(ctx, sb.finish())
    }
    if str.eq(op, "secret") && kind == KIND_PLUGIN {
        let declared = g_has_ctx && host.has_plugin_secret(g_ctx.cfg, pname, payload)
        if !declared {
            return js.throw_error(
                ctx,
                "plugin " + pname + " has no secret \"" + payload +
                "\" (set plugins." + pname + ".secrets." + payload + " in your config.json)",
            )
        }
        return js.new_string(ctx, host.SECRET_OPEN + payload + host.SECRET_CLOSE)
    }
    if str.eq(op, "timer.clear") && kind == KIND_PLUGIN {
        let tid = util.parse_i64_strict(util.trim_space(payload), 0)
        if tid > 0 { clear_timer(iso_id, tid) }
        return js.undefined_val()
    }
    if str.eq(op, "version") {
        return js.new_string(ctx, "oi/" + version.VERSION)
    }
    js.throw_error(ctx, "unknown host op \"" + op + "\"")
}

struct PromisePair {
    ok: bool,
    promise: js.JSValue,
    res_id: i64,
}

fn new_promise(iso_id: i64, ctx: i64) -> PromisePair {
    var pair_buf = Bytes.zeroed(32)
    let ptr = __mem.load_i64(__mem.ptr_of(pair_buf), 0)
    let p = js.JS_NewPromiseCapability(ctx, ptr)
    if js.is_exception(p) {
        return PromisePair { ok: false, promise: p, res_id: 0 }
    }
    let ru = __mem.load_i64(ptr, 0)
    let rt = __mem.load_i64(ptr, 8)
    let ju = __mem.load_i64(ptr, 16)
    let jt = __mem.load_i64(ptr, 24)
    let rid = g_isos[iso_id].next_res_id
    g_isos[iso_id].next_res_id += 1
    g_isos[iso_id].resolvers.push(ResolverEntry {
        id: rid,
        active: true,
        resolve_u: ru,
        resolve_tag: rt,
        reject_u: ju,
        reject_tag: jt,
        has_cancel: false,
        cancel: fresh_cancel(),
    })
    PromisePair { ok: true, promise: p, res_id: rid }
}

fn undo_promise(iso_id: i64, ctx: i64, promise: js.JSValue, res_id: i64, msg: str) -> js.JSValue {
    let thrown = js.throw_error(ctx, msg)
    js.JS_FreeValue(ctx, promise)
    var i: i64 = g_isos[iso_id].resolvers.len() - 1
    while i >= 0 {
        if g_isos[iso_id].resolvers[i].id == res_id {
            let r = g_isos[iso_id].resolvers[i]
            if r.active {
                js.JS_FreeValue(ctx, js.mk(r.resolve_tag, r.resolve_u))
                js.JS_FreeValue(ctx, js.mk(r.reject_tag, r.reject_u))
                g_isos[iso_id].resolvers[i].active = false
            }
            break
        }
        i -= 1
    }
    thrown
}

extern "C" fn host_call_cb(
    ctx: i64,
    this_val: js.JSValue,
    argc: i32,
    argv: i64,
    magic: i32,
    opaque: i64,
) -> js.JSValue {
    let _ = this_val
    let _ = magic
    let iso_id = opaque
    if !valid_iso(iso_id) { return js.throw_error(ctx, "isolate not active") }
    let op = arg_str(ctx, argv, argc, 0)
    let is_tool = str.eq(op, "tool.call")
    let is_fetch = str.eq(op, "fetch")
    let is_llm = str.eq(op, "llm")
    if !is_tool && !is_fetch && !is_llm {
        return js.throw_error(ctx, "unknown host op \"" + op + "\"")
    }
    let kind = g_isos[iso_id].kind
    if !is_tool && kind != KIND_PLUGIN {
        return js.throw_error(ctx, "unknown host op \"" + op + "\"")
    }
    let payload = arg_str(ctx, argv, argc, 1)
    let doc = json.parse(payload)
    if !doc.is_valid() || doc.root_kind() != json_util.J_OBJECT {
        return js.throw_error(ctx, "host call: payload must be JSON")
    }

    let owner = g_isos[iso_id].owner
    let pname = g_isos[iso_id].name

    if is_fetch {
        let url = doc.obj_get_str(0, "url")
        if g_has_ctx {
            let why = host.fetch_denied(g_ctx.cfg, pname, url)
            if str.len(why) > 0 { return js.throw_error(ctx, why) }
        }
        let pf = host.parse_fetch_request(payload)
        if str.len(pf.err) > 0 { return js.throw_error(ctx, pf.err) }
        let pp = new_promise(iso_id, ctx)
        if !pp.ok { return js.JS_ThrowOutOfMemory(ctx) }
        g_events.push(HostEvent {
            kind: EV_HOST_FETCH, iso_id: iso_id, res_id: pp.res_id, owner: owner,
            num: 0, flag: false, str_a: util.str_clone(pname), str_b: util.str_clone(payload), str_c: "",
        })
        return pp.promise
    }

    if is_llm {
        // Basic request shape validation happens before allocating promise.
        let p_idx = doc.obj_find(0, "prompt")
        let m_idx = doc.obj_find(0, "messages")
        if p_idx < 0 && m_idx < 0 {
            return js.throw_error(ctx, "llm.complete: prompt or messages is required")
        }
        let pp = new_promise(iso_id, ctx)
        if !pp.ok { return js.JS_ThrowOutOfMemory(ctx) }
        g_events.push(HostEvent {
            kind: EV_HOST_LLM, iso_id: iso_id, res_id: pp.res_id, owner: owner,
            num: 0, flag: false, str_a: util.str_clone(pname), str_b: util.str_clone(payload), str_c: "",
        })
        return pp.promise
    }

    // tool.call
    let tname = doc.obj_get_str(0, "name")
    if str.len(tname) == 0 {
        return js.throw_error(ctx, "tool.call: name is required")
    }
    if kind == KIND_CODEMODE && str.eq(tname, "codemode") {
        return js.throw_error(ctx, "codemode cannot call itself")
    }
    let inp_idx = doc.obj_find(0, "input")
    let inp_json = if inp_idx >= 0 { json_util.node_raw(doc, inp_idx) } else { "{}" }
    let sid = doc.obj_get_str(0, "session_id")

    let pp = new_promise(iso_id, ctx)
    if !pp.ok { return js.JS_ThrowOutOfMemory(ctx) }
    g_isos[iso_id].calls += 1
    g_events.push(HostEvent {
        kind: EV_HOST_TOOL, iso_id: iso_id, res_id: pp.res_id, owner: owner,
        num: 0, flag: kind == KIND_CODEMODE,
        str_a: tname, str_b: inp_json, str_c: sid,
    })
    pp.promise
}

extern "C" fn host_register_cb(
    ctx: i64,
    this_val: js.JSValue,
    argc: i32,
    argv: i64,
    magic: i32,
    opaque: i64,
) -> js.JSValue {
    let _ = this_val
    let _ = magic
    let iso_id = opaque
    if !valid_iso(iso_id) { return js.throw_error(ctx, "isolate not active") }
    let rkind = arg_str(ctx, argv, argc, 0)
    let spec = arg_str(ctx, argv, argc, 1)
    let fn_val = js.argv_at(argv, argc, 2)
    if argc < 3 || !js.JS_IsFunction(ctx, fn_val) {
        return js.throw_error(ctx, "register: a function is required")
    }
    let doc = json.parse(spec)
    if !doc.is_valid() || doc.root_kind() != json_util.J_OBJECT {
        return js.throw_error(ctx, "register: spec must be JSON")
    }
    if str.eq(rkind, "timer") {
        return arm_timer(iso_id, ctx, doc, fn_val)
    }

    let owner = g_isos[iso_id].owner
    if str.eq(rkind, "tool") {
        let name = doc.obj_get_str(0, "name")
        if str.len(name) == 0 { return js.throw_error(ctx, "tool name is required") }
        if !valid_tool_name(name) {
            return js.throw_error(ctx, "invalid tool name \"" + name + "\" (use [A-Za-z0-9_-])")
        }
        if is_taken_tool(name) {
            return js.throw_error(ctx, "tool \"" + name + "\" is already registered")
        }
        let desc = doc.obj_get_str(0, "description")
        let s_idx = doc.obj_find(0, "input_schema")
        let schema = if s_idx >= 0 { json_util.node_raw(doc, s_idx) } else { DEFAULT_SCHEMA }
        let deferred = json_util.obj_bool_or(doc, 0, "deferred", false)

        let fn_ref = g_isos[iso_id].fn_u.len()
        let dup = js.JS_DupValue(ctx, fn_val)
        g_isos[iso_id].fn_u.push(dup.u)
        g_isos[iso_id].fn_tag.push(dup.tag)
        add_taken_tool(name)
        g_events.push(HostEvent {
            kind: EV_REG_TOOL, iso_id: iso_id, res_id: 0, owner: owner,
            num: fn_ref, flag: deferred, str_a: name, str_b: desc, str_c: schema,
        })
        return js.undefined_val()
    }
    if str.eq(rkind, "hook") {
        let hook = doc.obj_get_str(0, "hook")
        if !valid_hook_name(hook) {
            return js.throw_error(
                ctx,
                "unknown hook \"" + hook +
                "\" (known: before_model, before_tool, after_tool, user_prompt, session_start, stop, notification)",
            )
        }
        let fn_ref = g_isos[iso_id].fn_u.len()
        let dup = js.JS_DupValue(ctx, fn_val)
        g_isos[iso_id].fn_u.push(dup.u)
        g_isos[iso_id].fn_tag.push(dup.tag)
        g_events.push(HostEvent {
            kind: EV_REG_HOOK, iso_id: iso_id, res_id: 0, owner: owner,
            num: fn_ref, flag: false, str_a: hook, str_b: "", str_c: "",
        })
        return js.undefined_val()
    }
    js.throw_error(ctx, "unknown registration kind \"" + rkind + "\"")
}

// ---- Guest preludes ------------------------------------------------------------

fn plugin_prelude() -> str {
    "(function (sync, call, register) {\n" +
    "  \"use strict\";\n" +
    "  const fmt = (a) => a.map((x) => {\n" +
    "    if (typeof x === \"string\") return x;\n" +
    "    try { return JSON.stringify(x); } catch { return String(x); }\n" +
    "  }).join(\" \");\n" +
    "  const log = (...a) => sync(\"log\", fmt(a));\n" +
    "  globalThis.console = Object.freeze({ log, info: log, warn: log, error: log, debug: log });\n" +
    "  const timer = (repeat) => (fn, ms, ...args) => {\n" +
    "    if (typeof fn !== \"function\") throw new TypeError(\"the callback must be a function\");\n" +
    "    return Number(register(\"timer\", JSON.stringify({ ms: Number(ms) || 0, repeat }), args.length ? () => fn(...args) : fn));\n" +
    "  };\n" +
    "  const clear = (id) => { if (id != null) sync(\"timer.clear\", String(id)); };\n" +
    "  globalThis.setTimeout = timer(false);\n" +
    "  globalThis.setInterval = timer(true);\n" +
    "  globalThis.clearTimeout = clear;\n" +
    "  globalThis.clearInterval = clear;\n" +
    "  globalThis.oi = Object.freeze({\n" +
    "    version: sync(\"version\", \"\"),\n" +
    "    config: JSON.parse(sync(\"config\", \"\")),\n" +
    "    log,\n" +
    "    registerTool(spec, handler) {\n" +
    "      if (!spec || typeof spec.name !== \"string\") throw new TypeError(\"registerTool: spec.name is required\");\n" +
    "      if (typeof handler !== \"function\") throw new TypeError(\"registerTool: a handler function is required\");\n" +
    "      register(\"tool\", JSON.stringify(spec), (p) => handler(p.input, p.ctx));\n" +
    "    },\n" +
    "    on(hook, fn) { register(\"hook\", JSON.stringify({ hook }), fn); },\n" +
    "    registerPrompt(id, text) { sync(\"prompt\", JSON.stringify({ id: String(id), text: String(text) })); },\n" +
    "    registerAgent(spec) {\n" +
    "      if (!spec || typeof spec.name !== \"string\") throw new TypeError(\"registerAgent: spec.name is required\");\n" +
    "      sync(\"agent\", JSON.stringify(spec));\n" +
    "    },\n" +
    "    registerCommand(spec) {\n" +
    "      if (!spec || typeof spec.name !== \"string\" || typeof spec.prompt !== \"string\") throw new TypeError(\"registerCommand: spec.name and spec.prompt are required\");\n" +
    "      sync(\"command\", JSON.stringify(spec));\n" +
    "    },\n" +
    "    tools: Object.freeze({\n" +
    "      call: (name, input, opts) => call(\"tool.call\", JSON.stringify({ name, input: input ?? {}, session_id: opts?.session_id ?? \"\" })),\n" +
    "    }),\n" +
    "    secret: (name) => sync(\"secret\", String(name)),\n" +
    "    async fetch(url, opts) {\n" +
    "      opts = opts ?? {};\n" +
    "      const headers = {};\n" +
    "      for (const [k, v] of Object.entries(opts.headers ?? {})) headers[String(k)] = String(v);\n" +
    "      let body = opts.body ?? null;\n" +
    "      if (body !== null && typeof body !== \"string\") {\n" +
    "        body = JSON.stringify(body);\n" +
    "        if (!Object.keys(headers).some((h) => h.toLowerCase() === \"content-type\")) headers[\"content-type\"] = \"application/json\";\n" +
    "      }\n" +
    "      const r = await call(\"fetch\", JSON.stringify({ url: String(url), method: String(opts.method ?? \"GET\").toUpperCase(), headers, body, timeout_ms: Number(opts.timeout_ms) || 0 }));\n" +
    "      r.json = () => JSON.parse(r.body);\n" +
    "      return Object.freeze(r);\n" +
    "    },\n" +
    "    llm: Object.freeze({\n" +
    "      complete: async (req) => call(\"llm\", JSON.stringify(req ?? {})),\n" +
    "    }),\n" +
    "    agents: Object.freeze({\n" +
    "      async spawn(spec, opts) {\n" +
    "        const r = await call(\"tool.call\", JSON.stringify({ name: \"agent\", input: spec ?? {}, session_id: opts?.session_id ?? \"\" }));\n" +
    "        if (r.is_error && !r.child) throw new Error(r.content);\n" +
    "        return { report: r.content, is_error: r.is_error, child: r.child ?? \"\", usage: r.usage ?? {} };\n" +
    "      },\n" +
    "    }),\n" +
    "  });\n" +
    "})(__host_sync, __host_call, __host_register);\n" +
    "delete globalThis.__host_sync; delete globalThis.__host_call; delete globalThis.__host_register;\n"
}

fn codemode_prelude() -> str {
    "(function (sync, call) {\n" +
    "  \"use strict\";\n" +
    "  const fmt = (a) => a.map((x) => {\n" +
    "    if (typeof x === \"string\") return x;\n" +
    "    try { return JSON.stringify(x, null, 2); } catch { return String(x); }\n" +
    "  }).join(\" \");\n" +
    "  const log = (...a) => sync(\"log\", fmt(a));\n" +
    "  globalThis.console = Object.freeze({ log, info: log, warn: log, error: log, debug: log });\n" +
    "  globalThis.print = log;\n" +
    "  const invoke = async (name, input) => {\n" +
    "    const r = await call(\"tool.call\", JSON.stringify({ name: String(name), input: input ?? {} }));\n" +
    "    if (r.is_error) { const e = new Error(r.content); e.toolResult = r; throw e; }\n" +
    "    return r.content;\n" +
    "  };\n" +
    "  globalThis.tools = new Proxy(Object.create(null), {\n" +
    "    get: (_, name) => name === \"call\" ? invoke : (typeof name === \"string\" && name !== \"then\" ? (input) => invoke(name, input) : undefined),\n" +
    "  });\n" +
    "})(__host_sync, __host_call);\n" +
    "delete globalThis.__host_sync; delete globalThis.__host_call;\n"
}

// ---- Tests ---------------------------------------------------------------------

test "isolate bounded heap, zero leak, OOM catch, interrupt, promises, and timers" {
    let env = Dict.new()
    var cfg = config.defaults(env)
    cfg.cwd = "/tmp/oi-test"
    let _ = cfg.apply_json_str("{\"plugins\":{\"p\":{\"net\":[\"api.example.com\"],\"secrets\":{\"tok\":{\"env\":\"TOK\"}}}}}", true, "")
    var taken = StrVec.new()
    taken.push("read")
    set_host_context(cfg, fresh_cancel(), taken)
    let _ = drain_events()
    let _ = drain_settlements()

    // 1. Plugin registrations + 0-byte leak teardown
    let cr = create(KIND_PLUGIN, 1, "p", 8)
    assert(cr.iso_id > 0 && str.len(cr.err) == 0)
    let src =
        "oi.registerTool({name:'t1', description:'d'}, async (inp) => { const r = await oi.tools.call('echo', inp); return 'got:' + r.content; });\n" +
        "oi.on('before_tool', (p) => p);\n" +
        "oi.registerPrompt('sec', 'hello');\n" +
        "oi.registerCommand({name:'hi', prompt:'say hi'});\n" +
        "oi.registerAgent({name:'helper', description:'helps'});\n" +
        "globalThis.sec = oi.secret('tok');\n" +
        "globalThis.big = 'x'.repeat(200000);\n"
    let err = eval_script(cr.iso_id, src, "p.js")
    assert(str.len(err) == 0)
    assert(mem_usage(cr.iso_id).used > 200000)

    let evs = drain_events()
    assert(evs.len() == 5)
    assert(evs[0].kind == EV_REG_TOOL && str.eq(evs[0].str_a, "t1"))
    assert(evs[1].kind == EV_REG_HOOK && str.eq(evs[1].str_a, "before_tool"))
    assert(evs[2].kind == EV_REG_PROMPT && str.eq(evs[2].str_a, "sec"))
    assert(evs[3].kind == EV_REG_COMMAND)
    assert(evs[4].kind == EV_REG_AGENT)

    // 2. Async Promise bridge roundtrip
    invoke_fn(cr.iso_id, evs[0].num, "{\"input\":{\"x\":1},\"ctx\":{\"session_id\":\"s1\"}}", 99, 7, true)
    let reqs = drain_events()
    assert(reqs.len() == 1 && reqs[0].kind == EV_HOST_TOOL && str.eq(reqs[0].str_a, "echo"))
    resolve_promise(cr.iso_id, reqs[0].res_id, true, "{\"content\":\"pong\",\"is_error\":false}")
    let _ = drain_jobs(cr.iso_id)
    let sets = drain_settlements()
    assert(sets.len() == 1 && sets[0].tag == 99 && sets[0].id == 7 && sets[0].ok)
    assert(str.eq(sets[0].text, "\"got:pong\""))

    // 3. Timers fire cleanly
    let terr = eval_script(cr.iso_id, "globalThis.fired = 0; setTimeout(() => { globalThis.fired = 42; }, 1);", "t.js")
    assert(str.len(terr) == 0 && one_shot_armed(cr.iso_id))
    fire_timers(cr.iso_id, mono_ms() + 100)
    assert(!one_shot_armed(cr.iso_id))
    let check_err = eval_script(cr.iso_id, "if (globalThis.fired !== 42) throw new Error('timer did not fire');", "c.js")
    assert(str.len(check_err) == 0)

    // 4. Duplicate tool name and undeclared secret throw synchronously
    let dup_err = eval_script(cr.iso_id, "oi.registerTool({name:'read'}, () => 'x')", "d.js")
    assert(str.contains(dup_err, "already registered"))
    let sec_err = eval_script(cr.iso_id, "oi.secret('missing')", "s.js")
    assert(str.contains(sec_err, "has no secret"))
    let fetch_err = eval_script(cr.iso_id, "oi.fetch('https://evil.example/x')", "f.js")
    let _ = drain_jobs(cr.iso_id)
    // oi.fetch is async, so error rejects its returned promise (no throw synchronously from eval_script)
    assert(str.len(fetch_err) == 0)

    let leaked = destroy(cr.iso_id)
    assert(leaked == 0)

    // 5. Bounded heap OOM returns out-of-memory error & codemode interrupt stops infinite loop
    let cm = create(KIND_CODEMODE, 0, "codemode", 4)
    assert(cm.iso_id > 0)
    let oom_err = eval_script(cm.iso_id, "'x'.repeat(10 * 1024 * 1024);", "oom.js")
    assert(str.contains(oom_err, "out of memory"))
    let oom_uncaught = eval_script(cm.iso_id, "let a = []; for (let i = 0; i < 1000000; i++) a.push('x'.repeat(1000));", "oom2.js")
    assert(str.contains(oom_uncaught, "out of memory"))

    set_deadline(cm.iso_id, mono_ms() + 20)
    let loop_err = eval_script(cm.iso_id, "while (true) {}", "loop.js")
    assert(str.contains(loop_err, "deadline exceeded"))

    let cm_leaked = destroy(cm.iso_id)
    assert(cm_leaked == 0)
}
