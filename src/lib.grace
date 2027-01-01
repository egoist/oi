//! `liboi`: the oi agent kernel exported as a C-ABI shared library (`include/oi.h`).
//! Build with: `grace build --release --emit shared -o build/lib/liboi.so src/lib.grace`
//!
//! All returned `char *` strings are `malloc`'d and freed by the caller via `oi_free()`.
//! `oi_cancel()` is thread-safe and may be called from any thread while `oi_prompt()` runs.

use __mem
use std.str
use std.fs
use std.sys
use std.json
use std.collections.{Dict}
use std.sync.{Mutex, Shared}
use util
use json_util
use version
use config
use scope
use checkpoint
use engine_types
use kernel

extern "C" {
    fn malloc(size: i64) -> i64
    fn free(ptr: i64)
}

/// Exact C ABI layout of `struct oi_update` (`include/oi.h`).
pub extern "C" struct CUpdate {
    pub kind: i32,
    pub session_id: i64,
    pub text: i64,
    pub tool_id: i64,
    pub tool_name: i64,
    pub is_error: i32,
    pub parent_session_id: i64,
    pub parent_tool_id: i64,
    pub root_session_id: i64,
    pub agent: i64,
    pub depth: i32,
    pub tokens_in: i64,
    pub tokens_out: i64,
    pub cost_usd: f64,
    pub message_id: i64,
}

/// Exact C ABI layout of `struct oi_ask` (`include/oi.h`).
pub extern "C" struct CAsk {
    pub session_id: i64,
    pub agent: i64,
    pub tool: i64,
    pub summary: i64,
    pub diff: i64,
    pub rules: i64,
}

// ---- C String Helpers ----------------------------------------------------------

fn cstr_from_ptr(p: i64) -> str {
    if p == 0 { return "" }
    var n: i64 = 0
    while __mem.load_u8(p, n) != 0 { n += 1 }
    if n == 0 { return "" }
    var b = Bytes.zeroed(n)
    let dst = __mem.load_i64(__mem.ptr_of(b), 0)
    __mem.memcpy(dst, p, n)
    b.to_str()
}

fn cstr_alloc(s: str) -> i64 {
    let n = str.len(s)
    let p = malloc(n + 1)
    if p == 0 { return 0 }
    if n > 0 {
        var b = Bytes.from_str(s)
        let src = __mem.load_i64(__mem.ptr_of(b), 0)
        __mem.memcpy(p, src, n)
    }
    __mem.store_u8(p, n, 0)
    p
}

fn set_err_out(err_out: i64, msg: str) {
    if err_out != 0 {
        __mem.store_i64(err_out, 0, cstr_alloc(msg))
    }
}

fn load_process_env() -> Dict {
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

// ---- Handle Registry (Thread-Safe Cancel + Per-Handle Kernel) ------------------

const HANDLE_BASE: i64 = 0x10000

extern "C" fn dummy_event_cb(user: i64, u: i64) {
    let _ = user
    let _ = u
}

extern "C" fn dummy_approval_cb(user: i64, ask: i64) -> i32 {
    let _ = user
    let _ = ask
    0
}

struct HandleSlot {
    active: bool,
    k: kernel.Kernel,
    has_approval: bool,
    approval_cb: extern "C" fn(i64, i64) -> i32,
    approval_user: i64,
}

struct CancelSlot {
    active: bool,
    cancel: scope.CancelToken,
    queue: engine_types.CompletionQueue,
}

static mut g_init: i64 = 0
static mut g_version_cstr: i64 = 0
static mut g_slots: Vec[HandleSlot] = 0
static mut g_cancels: Vec[CancelSlot] = 0

fn ensure_init() {
    if g_init != 0 { return }
    g_version_cstr = cstr_alloc(version.VERSION)
    g_slots = Vec[HandleSlot].new()
    g_cancels = Vec[CancelSlot].new()
    g_init = 1
}

fn slot_idx_from_handle(p: i64) -> i64 {
    let idx = p - HANDLE_BASE
    if idx < 0 || idx >= g_slots.len() { return -1 }
    if !g_slots[idx].active { return -1 }
    idx
}

// ---- Exported C ABI Functions --------------------------------------------------

@export
pub extern "C" fn oi_version() -> i64 {
    ensure_init()
    g_version_cstr
}

@export
pub extern "C" fn oi_free(p: i64) {
    if p != 0 { free(p) }
}

@export
pub extern "C" fn oi_open(cwd_p: i64, db_path_p: i64, options_json_p: i64, err_out: i64) -> i64 with fs.Read + fs.Write {
    ensure_init()
    let env = load_process_env()
    var cfg = config.defaults(env)
    if cwd_p != 0 {
        let c = cstr_from_ptr(cwd_p)
        if str.len(c) > 0 { cfg.cwd = c }
    }
    let lerr = cfg.load(env)
    if str.len(lerr) > 0 {
        set_err_out(err_out, lerr)
        return 0
    }
    if db_path_p != 0 {
        cfg.db_path = cstr_from_ptr(db_path_p)
    }
    if options_json_p != 0 {
        let opts_s = cstr_from_ptr(options_json_p)
        let d = json.parse(opts_s)
        if !d.is_valid() {
            set_err_out(err_out, "options_json is not valid JSON")
            return 0
        }
        let aerr = cfg.apply_json_str(opts_s, true, "")
        if str.len(aerr) > 0 {
            set_err_out(err_out, aerr)
            return 0
        }
    }
    var ores = kernel.open(env, cfg)
    if !ores.ok {
        set_err_out(err_out, ores.err)
        return 0
    }
    let perr = ores.kernel.start_plane()
    if str.len(perr) > 0 {
        ores.kernel.close()
        set_err_out(err_out, perr)
        return 0
    }
    let ctok = ores.kernel.global_cancel()
    let qh = ores.kernel.queue.clone_handle()

    let idx = g_slots.len()
    g_slots.push(HandleSlot {
        active: true,
        k: take ores.kernel,
        has_approval: false,
        approval_cb: dummy_approval_cb,
        approval_user: 0,
    })
    g_cancels.push(CancelSlot {
        active: true,
        cancel: ctok,
        queue: qh,
    })
    HANDLE_BASE + idx
}

@export
pub extern "C" fn oi_close(p: i64) with fs.Read {
    let idx = slot_idx_from_handle(p)
    if idx < 0 { return }
    g_cancels[idx].active = false
    g_slots[idx].active = false
    g_slots[idx].k.close()
}

@export
pub extern "C" fn oi_session_new(p: i64) -> i64 {
    let idx = slot_idx_from_handle(p)
    if idx < 0 { return 0 }
    let sid = g_slots[idx].k.new_session()
    if str.len(sid) == 0 { return 0 }
    cstr_alloc(sid)
}

@export
pub extern "C" fn oi_set_approval(p: i64, cb: extern "C" fn(i64, i64) -> i32, user: i64) {
    let idx = slot_idx_from_handle(p)
    if idx < 0 { return }
    let cb_addr = cb as i64
    if cb_addr != 0 {
        g_slots[idx].has_approval = true
        g_slots[idx].approval_cb = cb
        g_slots[idx].approval_user = user
        g_slots[idx].k.async_asker = true
    } else {
        g_slots[idx].has_approval = false
        g_slots[idx].approval_cb = dummy_approval_cb
        g_slots[idx].approval_user = 0
        g_slots[idx].k.async_asker = false
    }
}

fn dispatch_c_update(cb: extern "C" fn(i64, i64), user: i64, u: engine_types.Update) {
    let p_sid = cstr_alloc(u.session_id)
    let p_txt = cstr_alloc(u.text)
    let p_tid = cstr_alloc(u.tool_id)
    let p_tnm = cstr_alloc(u.tool_name)
    let p_psid = cstr_alloc(u.parent_session_id)
    let p_ptid = cstr_alloc(u.parent_tool_id)
    let p_rsid = cstr_alloc(u.root_session_id)
    let p_ag = cstr_alloc(u.agent)
    let p_mid = cstr_alloc(u.message_id)
    var cu = CUpdate {
        kind: u.kind as i32,
        session_id: p_sid,
        text: p_txt,
        tool_id: p_tid,
        tool_name: p_tnm,
        is_error: if u.is_error { 1 } else { 0 },
        parent_session_id: p_psid,
        parent_tool_id: p_ptid,
        root_session_id: p_rsid,
        agent: p_ag,
        depth: u.depth as i32,
        tokens_in: u.tokens_in,
        tokens_out: u.tokens_out,
        cost_usd: u.cost_usd,
        message_id: p_mid,
    }
    cb(user, __mem.ptr_of(cu))
    if p_sid != 0 { free(p_sid) }
    if p_txt != 0 { free(p_txt) }
    if p_tid != 0 { free(p_tid) }
    if p_tnm != 0 { free(p_tnm) }
    if p_psid != 0 { free(p_psid) }
    if p_ptid != 0 { free(p_ptid) }
    if p_rsid != 0 { free(p_rsid) }
    if p_ag != 0 { free(p_ag) }
    if p_mid != 0 { free(p_mid) }
}

fn process_c_asks(idx: i64) {
    let asks = g_slots[idx].k.take_new_asks()
    var i: i64 = 0
    while i < asks.len() {
        let q = asks[i]
        i += 1
        if !g_slots[idx].has_approval {
            let _ = g_slots[idx].k.answer(q.id, engine_types.ASK_NO)
            continue
        }
        let p_sid = cstr_alloc(q.session_id)
        let p_ag = cstr_alloc(q.agent)
        let p_tool = cstr_alloc(q.tool)
        let p_sum = cstr_alloc(q.summary)
        let p_diff = cstr_alloc(q.diff)
        let p_rules = cstr_alloc(util.join_strvec(q.rules, ", "))
        var ca = CAsk {
            session_id: p_sid,
            agent: p_ag,
            tool: p_tool,
            summary: p_sum,
            diff: p_diff,
            rules: p_rules,
        }
        let cb = g_slots[idx].approval_cb
        let ans_i = cb(g_slots[idx].approval_user, __mem.ptr_of(ca))
        if p_sid != 0 { free(p_sid) }
        if p_ag != 0 { free(p_ag) }
        if p_tool != 0 { free(p_tool) }
        if p_sum != 0 { free(p_sum) }
        if p_diff != 0 { free(p_diff) }
        if p_rules != 0 { free(p_rules) }
        let choice = if ans_i == 1 { engine_types.ASK_YES } else if ans_i == 2 { engine_types.ASK_ALWAYS } else { engine_types.ASK_NO }
        let _ = g_slots[idx].k.answer(q.id, choice)
    }
}

fn drain_c_updates(idx: i64, sub_id: i64, has_cb: bool, cb: extern "C" fn(i64, i64), user: i64) {
    let upds = g_slots[idx].k.drain_updates(sub_id)
    if !has_cb { return }
    var i: i64 = 0
    while i < upds.len() {
        dispatch_c_update(cb, user, upds[i])
        i += 1
    }
}

@export
pub extern "C" fn oi_prompt(p: i64, session_id_p: i64, text_p: i64, cb: extern "C" fn(i64, i64), user: i64) -> i64 with fs.Read + fs.Write {
    let idx = slot_idx_from_handle(p)
    if idx < 0 { return 0 }
    let sid_in = cstr_from_ptr(session_id_p)
    let text = cstr_from_ptr(text_p)
    let info = g_slots[idx].k.store.get_session(sid_in)
    if !info.found {
        return cstr_alloc("{\"stop_reason\":\"error\",\"steps\":0,\"error\":\"no such session\"}")
    }
    let has_cb = (cb as i64) != 0
    let sub_id = g_slots[idx].k.subscribe()
    g_slots[idx].k.reset_cancel()
    let st = g_slots[idx].k.start_prompt(kernel.prompt_options(info.id, text))
    var res = engine_types.empty_turn_result()
    if !st.ok {
        res.stop_reason = "error"
        res.err = st.err
    } else {
        while !g_slots[idx].k.turn_done(st.turn_id) {
            g_slots[idx].k.pump_smart(25)
            drain_c_updates(idx, sub_id, has_cb, cb, user)
            process_c_asks(idx)
        }
        drain_c_updates(idx, sub_id, has_cb, cb, user)
        res = g_slots[idx].k.take_turn_result(st.turn_id)
        // Wait for background sub-agents and follow-up turns
        while true {
            let _ = g_slots[idx].k.pump_once()
            drain_c_updates(idx, sub_id, has_cb, cb, user)
            process_c_asks(idx)
            if g_slots[idx].k.cancelled() { break }
            if g_slots[idx].k.running_turns() == 0 && g_slots[idx].k.active_children_count() == 0 {
                g_slots[idx].k.pump_for(20)
                drain_c_updates(idx, sub_id, has_cb, cb, user)
                process_c_asks(idx)
                if g_slots[idx].k.running_turns() == 0 && g_slots[idx].k.active_children_count() == 0 { break }
            } else {
                g_slots[idx].k.pump_smart(25)
            }
        }
    }
    g_slots[idx].k.unsubscribe(sub_id)
    let err_json = if str.len(res.err) == 0 { "null" } else { json_util.quote(res.err) }
    let out = "{\"stop_reason\":" + json_util.quote(res.stop_reason) +
        ",\"steps\":" + str.from_i64(res.steps) +
        ",\"error\":" + err_json + "}"
    cstr_alloc(out)
}

@export
pub extern "C" fn oi_cancel(p: i64) {
    let idx = p - HANDLE_BASE
    if idx < 0 || idx >= g_cancels.len() { return }
    if !g_cancels[idx].active { return }
    g_cancels[idx].cancel.set()
    g_cancels[idx].queue.wake()
}

@export
pub extern "C" fn oi_session_info(p: i64, session_id_p: i64) -> i64 {
    let idx = slot_idx_from_handle(p)
    if idx < 0 || session_id_p == 0 { return 0 }
    let info = g_slots[idx].k.store.get_session(cstr_from_ptr(session_id_p))
    if !info.found { return 0 }
    let out = "{\"id\":" + json_util.quote(info.id) +
        ",\"title\":" + json_util.quote(info.title) +
        ",\"parent_session\":" + json_util.quote(info.parent_session) +
        ",\"spawn_event\":" + json_util.quote(info.spawn_event) +
        ",\"agent\":" + json_util.quote(info.agent) + "}"
    cstr_alloc(out)
}

@export
pub extern "C" fn oi_session_children(p: i64, session_id_p: i64) -> i64 {
    let idx = slot_idx_from_handle(p)
    if idx < 0 || session_id_p == 0 { return 0 }
    let kids = g_slots[idx].k.store.children(cstr_from_ptr(session_id_p))
    var sb = StringBuilder.new()
    sb.push_byte(91)
    var i: i64 = 0
    while i < kids.len() {
        let c = kids.get(i)
        if i > 0 { sb.push_byte(44) }
        sb.push_str("{\"id\":")
        json_util.push_quoted(mut sb, c.id)
        sb.push_str(",\"agent\":")
        json_util.push_quoted(mut sb, c.agent)
        sb.push_str(",\"title\":")
        json_util.push_quoted(mut sb, c.title)
        sb.push_str(",\"events\":")
        sb.push_i64(c.n_events)
        sb.push_byte(125)
        i += 1
    }
    sb.push_byte(93)
    cstr_alloc(sb.finish())
}

@export
pub extern "C" fn oi_tree(p: i64, session_id_p: i64) -> i64 {
    let idx = slot_idx_from_handle(p)
    if idx < 0 || session_id_p == 0 { return 0 }
    let sid = cstr_from_ptr(session_id_p)
    let info = g_slots[idx].k.store.get_session(sid)
    if !info.found { return 0 }
    cstr_alloc(checkpoint.render_store_tree(mut g_slots[idx].k.store, info.id))
}

@export
pub extern "C" fn oi_checkpoint_export(p: i64, session_id_p: i64) -> i64 {
    let idx = slot_idx_from_handle(p)
    if idx < 0 || session_id_p == 0 { return 0 }
    let ex = checkpoint.export_session(mut g_slots[idx].k.store, mut g_slots[idx].k.secrets, cstr_from_ptr(session_id_p))
    if !ex.ok { return 0 }
    cstr_alloc(ex.json)
}

@export
pub extern "C" fn oi_checkpoint_import(p: i64, checkpoint_json_p: i64) -> i64 {
    let idx = slot_idx_from_handle(p)
    if idx < 0 || checkpoint_json_p == 0 { return 0 }
    let imp = checkpoint.import_session(mut g_slots[idx].k.store, cstr_from_ptr(checkpoint_json_p), "")
    if !imp.ok { return 0 }
    cstr_alloc(imp.sid)
}
