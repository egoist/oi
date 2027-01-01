//! Kernel: runtime state, non-blocking pump loop, Turn state machine,
//! tool dispatch pipeline, sub-agent supervisor, hook runner, and QuickJS/MCP
//! plane orchestration.
//!
//! Architecture:
//!   - Single main thread owns `Kernel` (Store, Scopes, Plane, Turns, Children,
//!     PendingCalls, PendingAsks, PendingHooks, McpBatches).
//!   - Background worker threads perform all blocking I/O (LLM SSE streaming,
//!     2-stage auto-mode reviewer, core tools, shell hooks, plugin fetch/LLM,
//!     MCP RPCs, title generation, catalog refresh) and deliver results via
//!     lock-protected `CompletionQueue` + `StreamSink`.
//!   - All async continuations are integer-indexed state machines inside
//!     `Kernel` — zero raw pointer casts, zero circular imports, deterministic
//!     cleanup.

use std.str
use std.fs
use std.sys
use std.enc
use std.time
use std.json
use std.thread
use std.collections.{Dict}
use std.sync.{AtomicBool, Shared}
use util
use json_util
use config
use rules
use catalog
use store
use secrets
use sandbox
use scope
use gate
use spill
use tools
use search
use web
use shells
use platform
use transport
use subscription
use commands
use skills
use expand
use hooks
use title
use profiles
use context
use coerce
use wire_common
use llm
use reviewer
use replay_state
use engine_types
use plane.host
use plane.mcp
use plane.plane

// ---- Constants -----------------------------------------------------------------

pub const MAX_CUTOFFS: i64 = 3
pub const REPEAT_WARN: i64 = 2
pub const REPEAT_STOP: i64 = 4

const CHILD_QUEUED: i64  = 0
const CHILD_RUNNING: i64 = 1
const CHILD_DONE: i64    = 2

const SLOT_WAITING: i64 = 0
const SLOT_RUNNING: i64 = 1
const SLOT_DONE: i64    = 2

const CALL_OWNER_TURN_SLOT: i64 = 1
const CALL_OWNER_HOST_JS: i64   = 2

const ASK_OWNER_CALL: i64 = 1
const ASK_OWNER_HOOK: i64 = 2

const HOOK_OWNER_TURN_START: i64  = 1
const HOOK_OWNER_TURN_PROMPT: i64 = 2
const HOOK_OWNER_TURN_STOP: i64   = 3
const HOOK_OWNER_CALL_BEFORE: i64 = 4
const HOOK_OWNER_CALL_AFTER: i64  = 5
const HOOK_OWNER_NOTIFY: i64      = 6

const MCP_BATCH_CATALOG: i64      = 1
const MCP_BATCH_RESOURCES: i64    = 2
const MCP_BATCH_PROMPTS: i64      = 3
const MCP_BATCH_COMMANDS: i64     = 4

const MCP_OP_CALL_TOOL: i64       = 1
const MCP_OP_READ_RESOURCE: i64   = 2
const MCP_OP_GET_PROMPT: i64      = 3
const MCP_OP_FETCH_CATALOG: i64   = 4
const MCP_OP_LIST_ITEMS: i64      = 5

const HOST_OP_FETCH: i64 = 1
const HOST_OP_LLM: i64   = 2

// ---- Options & Public Result Types ---------------------------------------------

pub struct OpenOptions {
    pub load_library: bool,
    pub load_catalog_cache: bool,
    pub resolve_model: bool,
    pub for_replay: bool,
}

pub fn default_open_options() -> OpenOptions {
    OpenOptions { load_library: true, load_catalog_cache: true, resolve_model: true, for_replay: false }
}

pub struct OpenResult {
    pub ok: bool,
    pub err: str,
    pub kernel: Kernel,
}

pub struct PromptOptions {
    pub sid: str,
    pub text: str,
    pub has_model: bool,
    pub model: catalog.Model,
    pub has_effort: bool,
    pub effort: str,
    pub has_fast: bool,
    pub fast: bool,
    pub key: str,
    pub blocks_json: str,
    pub expand: bool,
}

pub fn prompt_options(sid: str, text: str) -> PromptOptions {
    PromptOptions {
        sid: util.str_clone(sid),
        text: util.str_clone(text),
        has_model: false,
        model: catalog.empty_model(),
        has_effort: false,
        effort: "",
        has_fast: false,
        fast: false,
        key: "",
        blocks_json: "",
        expand: true,
    }
}

pub struct StartTurnResult {
    pub ok: bool,
    pub busy: bool,
    pub err: str,
    pub turn_id: i64,
}

// ---- Internal State Machine Records --------------------------------------------

pub struct ToolSlot {
    pub id: str,
    pub name: str,
    pub input_json: str,
    pub access: coerce.Access,
    pub state: i64, // SLOT_*
    pub ran: bool,
    pub result_json: str,
    pub direct_out: bool,
    pub out_content: str,
    pub out_is_error: bool,
    pub out_images: str,
    pub out_attachments: str,
    pub out_files: str,
    pub out_child: str,
    pub out_usage: str,
}

pub struct Turn {
    pub id: i64,
    pub active: bool,
    pub done: bool,
    pub scope_id: i64,
    pub auto_owned: bool,
    pub child_id: i64, // >0 if owned by Child with this id
    pub max_steps: i64,
    pub step: i64,
    pub total: engine_types.TurnResult,
    pub result: engine_types.TurnResult,
    pub path: store.EventList,
    pub messages_json: str,
    pub sys_prompt: str,
    pub tools_json: str,
    pub has_step_cache: bool,
    pub cached_created_ns: i64,
    pub cached_sys_prompt: str,
    pub sys_prompt_dirty: bool,
    pub cached_tools_json: str,
    pub tools_json_dirty: bool,
    pub msg_builder: context.MsgBuilder,
    pub built_ev_count: i64,
    pub built_last_id: str,
    pub pending_blob_hashes: StrVec,
    pub pending_blob_data: StrVec,
    pub slots: Vec[ToolSlot],
    pub wrap_up: bool,
    pub wrap_reason: str,
    pub user_event_id: str,
    pub message_id: str,
    pub has_compact_only: bool,
    pub compact_only: str,
    pub has_mcp_prompt: bool,
    pub mcp_prompt_name: str,
    pub mcp_prompt_args: str,
    pub user_text: str,
    pub notes: str,
    pub stop_continues: i64,
    pub estimate: i64,
    pub compact_mode: i64, // context.COMPACT_*
    pub overflows: i64,
    pub rejected_tokens: i64,
    pub cutoffs: i64,
    pub max_tokens: i64,
    pub effort: str,
    pub nudged_empty: bool,
    pub note: str,
    pub failures: Dict, // call_key -> decimal failure count
    pub started_ms: i64,
    pub warned_steps: bool,
    pub warned_budget: bool,
    pub dispatching: bool,
    pub last_res_id: str,
}

pub struct Child {
    pub id: i64,
    pub active: bool,
    pub sid: str,
    pub parent_sid: str,
    pub call_id: str,
    pub agent: str,
    pub description: str,
    pub scope_id: i64,
    pub parent_pending_call_id: i64, // >0 for foreground
    pub background: bool,
    pub state: i64, // CHILD_*
    pub has_text: bool,
    pub text: str,
    pub schema: str,
    pub worktree: str,
    pub worktree_base: str,
    pub turn_id: i64,
    pub started_ms: i64,
    pub result: engine_types.TurnResult,
    pub steer: StrVec,
    pub report_event: str,
    pub delivered: bool,
}

struct PendingCall {
    id: i64,
    active: bool,
    scope_id: i64,
    origin: i64, // engine_types.ORIG_*
    call_id: str,
    tool: engine_types.ResolvedTool,
    input_json: str,
    ran: bool,
    suggested: StrVec,
    summary: str,
    after_review: bool,
    owner_kind: i64, // CALL_OWNER_*
    owner_id: i64,   // turn_id or iso_id
    owner_sub: i64,  // slot_idx or res_id
    // Post-processing state
    out_content: str,
    out_is_error: bool,
    out_images: str,
    out_attachments: str,
    out_files: str,
    out_footer: str,
    out_has_meta: bool,
    out_child: str,
    out_agent: str,
    out_usage: str,
}

struct PendingAsk {
    id: i64,
    active: bool,
    notified: bool,
    scope_id: i64,
    ask: engine_types.Ask,
    owner_kind: i64, // ASK_OWNER_*
    owner_id: i64,
    deadline_ms: i64,
}

struct PendingHook {
    id: i64,
    active: bool,
    scope_id: i64,
    ev: i64, // config.HOOK_*
    tool_name: str,
    payload_json: str,
    shell_indices: Vec[i64],
    shell_pos: i64,
    ans: hooks.HookAnswer,
    owner_kind: i64, // HOOK_OWNER_*
    owner_id: i64,
}

struct McpBatch {
    id: i64,
    active: bool,
    kind: i64, // MCP_BATCH_*
    total: i64,
    done: i64,
    server_indices: Vec[i64],
    items: StrVec,
    errors: StrVec,
    owner_kind: i64, // 0 = tool_search(call_id), 1 = list_resources(call_id), 2 = turn mcp_prompt(turn_id), 3 = sync commands
    owner_id: i64,
    arg1: str,
    arg2: str,
    arg_int: i64,
    who: engine_types.SessionRef,
}

struct PendingMcpOp {
    id: i64,
    active: bool,
    kind: i64, // MCP_OP_*
    server_idx: i64,
    batch_id: i64,
    call_id: i64,
    turn_id: i64,
    arg1: str,
    arg2: str,
}

struct PendingHostOp {
    id: i64,
    active: bool,
    kind: i64, // HOST_OP_*
    iso_id: i64,
    res_id: i64,
    plugin_name: str,
}

struct PendingTitle {
    id: i64,
    active: bool,
    sid: str,
    placeholder: str,
}

struct UpdateSub {
    id: i64,
    active: bool,
    items: Vec[engine_types.Update],
}

fn default_on_update(u: engine_types.Update) {
    let _ = u
}

@cold
fn default_asker(a: engine_types.Ask) -> i64 {
    let _ = a
    engine_types.ASK_NO
}

pub struct Kernel {
    pub env: Dict,
    pub child_env: Dict,
    pub child_env_ready: bool,
    pub cfg: config.Config,
    pub store: store.Store,
    pub secrets: secrets.SecretSet,
    pub catalog: catalog.Catalog,
    pub model: catalog.Model,
    pub mock: llm.MockProvider,
    pub replay: replay_state.ReplayState,
    pub self_exe: str,
    pub scopes: scope.ScopePool,
    pub base_scope_id: i64,
    pub profiles: profiles.ProfileRegistry,
    pub shells: shells.ShellRegistry,
    pub commands: commands.CommandRegistry,
    pub skills: skills.SkillRegistry,
    pub plane_started: bool,
    pub plane: plane.Plane,
    pub started_sessions: StrVec,
    pub turns: Vec[Turn],
    pub children: Vec[Child],
    pub running_children: i64,
    pub queue: engine_types.CompletionQueue,
    pub stream_sink: wire_common.StreamSink,
    pub inflight: i64,
    pub catalog_refreshing: bool,
    pub catalog_next_check: i64,
    pub has_on_update: bool,
    pub on_update: fn(engine_types.Update),
    pub has_sync_asker: bool,
    pub sync_asker: fn(engine_types.Ask) -> i64,
    pub async_asker: bool,
    pub last_mcp_commands_json: str,
    pub mcp_commands_done: bool,
    calls: Vec[PendingCall],
    asks: Vec[PendingAsk],
    dismissed_asks: Vec[i64],
    hook_runs: Vec[PendingHook],
    mcp_batches: Vec[McpBatch],
    mcp_ops: Vec[PendingMcpOp],
    host_ops: Vec[PendingHostOp],
    titles: Vec[PendingTitle],
    subs: Vec[UpdateSub],
    next_id: i64,
}

// ---- Helpers -------------------------------------------------------------------

pub fn is_oi_binary(path: str) -> bool {
    let base = util.basename(path)
    str.eq(base, "oi") || str.starts_with(base, "oi-") || str.starts_with(base, "oi.")
}

pub fn step_warn_threshold(max_steps: i64) -> i64 {
    var t = max_steps / 5
    if t < 1 { t = 1 }
    if t > 10 { t = 10 }
    t
}

pub fn lower_effort(e: str) -> str {
    if str.eq(e, "max") { return "xhigh" }
    if str.eq(e, "xhigh") { return "high" }
    if str.eq(e, "high") { return "medium" }
    if str.eq(e, "medium") { return "low" }
    ""
}

fn valid_effort(e: str) -> bool {
    str.eq(e, "none") || str.eq(e, "minimal") || str.eq(e, "low") || str.eq(e, "medium") ||
    str.eq(e, "high") || str.eq(e, "xhigh") || str.eq(e, "max")
}

fn clone_update(u: engine_types.Update) -> engine_types.Update {
    engine_types.Update {
        kind: u.kind,
        session_id: util.str_clone(u.session_id),
        text: util.str_clone(u.text),
        tool_id: util.str_clone(u.tool_id),
        tool_name: util.str_clone(u.tool_name),
        is_error: u.is_error,
        parent_session_id: util.str_clone(u.parent_session_id),
        parent_tool_id: util.str_clone(u.parent_tool_id),
        agent: util.str_clone(u.agent),
        depth: u.depth,
        root_session_id: util.str_clone(u.root_session_id),
        message_id: util.str_clone(u.message_id),
        raw: util.str_clone(u.raw),
        tokens_in: u.tokens_in,
        tokens_out: u.tokens_out,
        cost_usd: u.cost_usd,
    }
}

fn clone_ask(a: engine_types.Ask) -> engine_types.Ask {
    engine_types.Ask {
        id: a.id,
        session_id: util.str_clone(a.session_id),
        parent_session_id: util.str_clone(a.parent_session_id),
        agent: util.str_clone(a.agent),
        label: util.str_clone(a.label),
        tool: util.str_clone(a.tool),
        summary: util.str_clone(a.summary),
        call_id: util.str_clone(a.call_id),
        command: util.str_clone(a.command),
        cwd: util.str_clone(a.cwd),
        diff: util.str_clone(a.diff),
        rules: util.clone_strvec(a.rules),
    }
}

fn clone_turn_result(r: engine_types.TurnResult) -> engine_types.TurnResult {
    engine_types.TurnResult {
        stop_reason: util.str_clone(r.stop_reason),
        err: util.str_clone(r.err),
        steps: r.steps,
        tokens_in: r.tokens_in,
        tokens_out: r.tokens_out,
        cache_read: r.cache_read,
        cost_usd: r.cost_usd,
    }
}

fn add_turn_usage(mut dst: engine_types.TurnResult, src: engine_types.TurnResult) {
    dst.tokens_in += src.tokens_in
    dst.tokens_out += src.tokens_out
    dst.cache_read += src.cache_read
    dst.cost_usd += src.cost_usd
}

fn web_search_backend_from_name(s: str) -> i64 {
    let low = str.to_lower(s)
    if str.eq(low, "brave") { return web.BACKEND_BRAVE }
    if str.eq(low, "tavily") { return web.BACKEND_TAVILY }
    if str.eq(low, "exa") { return web.BACKEND_EXA }
    if str.eq(low, "searxng") { return web.BACKEND_SEARXNG }
    if str.eq(low, "duckduckgo") || str.eq(low, "ddg") { return web.BACKEND_DUCKDUCKGO }
    web.BACKEND_AUTO
}

fn empty_kernel() -> Kernel with fs.Read + fs.Write {
    let q = engine_types.CompletionQueue.new()
    let ss = wire_common.StreamSink.with_sem(q.sem_handle())
    Kernel {
        env: Dict.new(),
        child_env: Dict.new(),
        child_env_ready: false,
        cfg: config.defaults(Dict.new()),
        store: store.open(":memory:"),
        secrets: secrets.SecretSet.new(),
        catalog: catalog.Catalog.new(),
        model: catalog.empty_model(),
        mock: llm.no_mock(),
        replay: replay_state.ReplayState.inactive(),
        self_exe: "",
        scopes: scope.ScopePool.new(),
        base_scope_id: 0,
        profiles: profiles.ProfileRegistry.new(),
        shells: shells.ShellRegistry.new(),
        commands: commands.CommandRegistry.new(),
        skills: skills.SkillRegistry.new(),
        plane_started: false,
        plane: plane.new_plane(),
        started_sessions: StrVec.new(),
        turns: Vec.new(),
        children: Vec.new(),
        running_children: 0,
        queue: q,
        stream_sink: ss,
        inflight: 0,
        catalog_refreshing: false,
        catalog_next_check: 0,
        has_on_update: false,
        on_update: default_on_update,
        has_sync_asker: false,
        sync_asker: default_asker,
        async_asker: false,
        last_mcp_commands_json: "{\"commands\":[]}",
        mcp_commands_done: false,
        calls: Vec.new(),
        asks: Vec.new(),
        dismissed_asks: Vec.new(),
        hook_runs: Vec.new(),
        mcp_batches: Vec.new(),
        mcp_ops: Vec.new(),
        host_ops: Vec.new(),
        titles: Vec.new(),
        subs: Vec.new(),
        next_id: 1,
    }
}

// ---- Kernel Construction & Lifecycle -------------------------------------------

pub fn open(env: Dict, cfg: config.Config) -> OpenResult with fs.Read + fs.Write {
    open_with(env, cfg, default_open_options())
}

pub fn open_with(env_in: Dict, cfg_in: config.Config, opts: OpenOptions) -> OpenResult with fs.Read + fs.Write {
    let env_owned = util.clone_dict(env_in)
    open_with_owned(take env_owned, cfg_in, opts)
}

pub fn open_with_owned(take env: Dict, cfg_in: config.Config, opts: OpenOptions) -> OpenResult with fs.Read + fs.Write {
    var secs = secrets.SecretSet.new()
    secrets.add_from_env(mut secs, env)

    let cfg = config.clone_config(cfg_in)
    let db_path = if cfg.no_save { ":memory:" } else { cfg.db_path }
    var st = store.open(db_path)
    if !st.ok {
        return OpenResult { ok: false, err: "cannot open session store: " + st.err, kernel: empty_kernel() }
    }

    var cat = catalog.Catalog.new()
    cat.apply_base_url_env(env)
    let cfg_err = cat.apply_config(cfg.providers_json)
    if str.len(cfg_err) > 0 {
        st.close()
        return OpenResult { ok: false, err: cfg_err, kernel: empty_kernel() }
    }

    var model = catalog.empty_model()
    let is_mock = str.eq(cfg.provider, "mock") || str.len(cfg.mock_script) > 0
    if opts.resolve_model && !is_mock && !opts.for_replay {
        var ref_s = util.str_clone(cfg.model)
        if str.len(cfg.provider) > 0 && str.find(ref_s, "/") < 0 {
            ref_s = cfg.provider + "/" + ref_s
        }
        // Try the cache before synthesizing defaults for an unlisted provider/model.
        model = if opts.load_catalog_cache { cat.resolve_exact(ref_s) } else { cat.resolve(ref_s) }
        if !model.found && opts.load_catalog_cache {
            cat.load_cache(env, false)
            subscription.load_models_into(mut cat, env)
            cat.apply_base_url_env(env)
            let _ = cat.apply_config(cfg.providers_json)
            model = cat.resolve(ref_s)
        }
        if !model.found {
            st.close()
            return OpenResult {
                ok: false,
                err: "unknown model \"" + ref_s + "\" (run `oi models` to see available models)",
                kernel: empty_kernel(),
            }
        }
    } else {
        model = cat.resolve(cfg.model)
        if !model.found {
            model = cat.resolve(config.DEFAULT_MODEL)
        }
    }

    let mock = if str.len(cfg.mock_script) > 0 { llm.load_mock(env, cfg.mock_script) } else { llm.no_mock() }
    if str.len(cfg.mock_script) > 0 && !mock.active {
        st.close()
        return OpenResult { ok: false, err: "cannot read mock script " + cfg.mock_script, kernel: empty_kernel() }
    }

    let helper_env = util.env_get(env, "OI_SANDBOX_HELPER")
    let raw_exe = sys.self_exe()
    let self_exe = if str.len(helper_env) > 0 { helper_env } else if is_oi_binary(raw_exe) { raw_exe } else { "" }

    var pool = scope.ScopePool.new()
    let base_id = pool.create_root("", cfg.cwd, catalog.clone_model(model), cfg.effort, cfg.fast, scope.default_policy())
    let q = engine_types.CompletionQueue.new()
    let ss = wire_common.StreamSink.with_sem(q.sem_handle())

    var k = Kernel {
        env: take env,
        child_env: Dict.new(),
        child_env_ready: false,
        cfg: cfg,
        store: st,
        secrets: secs,
        catalog: cat,
        model: model,
        mock: mock,
        replay: replay_state.ReplayState.inactive(),
        self_exe: self_exe,
        scopes: pool,
        base_scope_id: base_id,
        profiles: profiles.ProfileRegistry.new(),
        shells: shells.ShellRegistry.new(),
        commands: commands.CommandRegistry.new(),
        skills: skills.SkillRegistry.new(),
        plane_started: false,
        plane: plane.new_plane(),
        started_sessions: StrVec.new(),
        turns: Vec.new(),
        children: Vec.new(),
        running_children: 0,
        queue: q,
        stream_sink: ss,
        inflight: 0,
        catalog_refreshing: false,
        catalog_next_check: 0,
        has_on_update: false,
        on_update: default_on_update,
        has_sync_asker: false,
        sync_asker: default_asker,
        async_asker: false,
        last_mcp_commands_json: "{\"commands\":[]}",
        mcp_commands_done: false,
        calls: Vec.new(),
        asks: Vec.new(),
        dismissed_asks: Vec.new(),
        hook_runs: Vec.new(),
        mcp_batches: Vec.new(),
        mcp_ops: Vec.new(),
        host_ops: Vec.new(),
        titles: Vec.new(),
        subs: Vec.new(),
        next_id: 1,
    }

    if opts.load_library {
        k.reload_library()
    }
    OpenResult { ok: true, err: "", kernel: k }
}

impl Kernel {
    fn alloc_id(mut self) -> i64 {
        let id = self.next_id
        self.next_id += 1
        id
    }

    pub fn ensure_child_env(mut self) {
        if !self.child_env_ready {
            self.child_env = secrets.scrubbed_env(self.env)
            self.child_env_ready = true
        }
    }

    pub fn global_cancel(self) -> scope.CancelToken {
        self.scopes.scopes[self.base_scope_id].cancel.clone_token()
    }

    /// Starts the QuickJS plugin & MCP plane. Returns "" on ok or error message.
    pub fn start_plane(mut self) -> str with fs.Read {
        if self.plane_started { return "" }
        let merr = self.plane.load_mcp_config(self.env, self.cfg)
        if str.len(merr) > 0 { return merr }
        self.plane_started = true
        let _ = self.plane.load_all(self.env, self.cfg, self.global_cancel())
        self.drain_plane_actions()
        ""
    }

    pub fn reload_plane(mut self, sid: str) with fs.Read {
        if !self.plane_started { return }
        self.plane.reload_all(self.env, self.cfg, self.global_cancel(), sid)
        self.drain_plane_actions()
    }

    pub fn close(mut self) with fs.Read {
        // Wait briefly for in-flight title jobs
        var waited: i64 = 0
        while self.has_active_titles() && waited < 200 {
            self.pump_smart(10)
            waited += 1
        }
        self.scopes.cancel_all()
        if self.plane_started {
            self.plane.shutdown(self.env)
            self.drain_plane_actions()
            self.plane_started = false
        }
        self.shells.shutdown()
        // Wait briefly for background worker jobs to unwind
        waited = 0
        while self.inflight > 0 && waited < 100 {
            self.pump_smart(10)
            waited += 1
        }
        self.store.close()
    }

    fn has_active_titles(self) -> bool {
        var i: i64 = 0
        while i < self.titles.len() {
            if self.titles[i].active { return true }
            i += 1
        }
        false
    }

    pub fn reload_library(mut self) with fs.Read {
        let perrs = self.profiles.load(self.env, self.cfg.cwd)
        var i: i64 = 0
        while i < perrs.len() {
            self.emit_notice("", perrs.get(i))
            i += 1
        }
        self.commands.load(self.env, self.cfg.cwd)
        i = 0
        while i < self.commands.warnings.len() {
            self.emit_notice("", self.commands.warnings.get(i))
            i += 1
        }
        self.skills.load(self.env, self.cfg)
        i = 0
        while i < self.skills.warnings.len() {
            self.emit_notice("", self.skills.warnings.get(i))
            i += 1
        }
    }

    pub fn ensure_catalog_loaded(mut self) with fs.Read {
        if self.catalog.loaded { return }
        self.reload_catalog()
    }

    pub fn reload_catalog(mut self) with fs.Read {
        self.catalog.load_cache(self.env, true)
        subscription.load_models_into(mut self.catalog, self.env)
        self.catalog.apply_base_url_env(self.env)
        let _ = self.catalog.apply_config(self.cfg.providers_json)
    }

    pub fn refresh_catalog_in_background(mut self) with fs.Read + fs.Write {
        if self.catalog_refreshing || self.mock.active || self.replay.active { return }
        let now_s = util.now_ns() / 1_000_000_000
        if now_s < self.catalog_next_check { return }
        if str.len(util.env_get(self.env, "OI_OFFLINE")) > 0 || !self.cfg.network {
            self.catalog_next_check = now_s + 86400
            return
        }
        if catalog.cache_is_fresh(self.env) {
            self.catalog_next_check = now_s + 60
            return
        }
        self.catalog_refreshing = true
        self.catalog_next_check = now_s + 300
        let env_c = util.clone_dict(self.env)
        let cancel_c = self.global_cancel()
        let q = self.queue.clone_handle()
        self.inflight += 1
        thread.spawn(move || {
            let r = transport.fetch(env_c, "GET", catalog.CATALOG_URL, "", "", "Accept: application/json\n", 15000, 16 * 1024 * 1024, cancel_c)
            var ok = false
            if r.ok && r.status == 200 && str.len(r.body_str) > 2 {
                let d = json.parse(r.body_str)
                if d.is_valid() && d.root_kind() == json_util.J_OBJECT {
                    ok = util.write_file_mkdir(catalog.cache_path(env_c), r.body_str)
                }
            }
            q.push(take engine_types.make_comp(engine_types.COMP_CATALOG_DONE, 0, ok, "", true))
            0
        }).detach()
    }

    pub fn set_model(mut self, ref_s: str) -> str with fs.Read {
        var m = self.catalog.resolve(ref_s)
        if !m.found {
            self.ensure_catalog_loaded()
            m = self.catalog.resolve(ref_s)
        }
        if !m.found {
            return "unknown model \"" + ref_s + "\""
        }
        self.model = catalog.clone_model(m)
        self.cfg.model = m.ref_str()
        self.scopes.scopes[self.base_scope_id].model = m
        ""
    }

    pub fn new_session(mut self) -> str {
        self.store.create_session(self.cfg.cwd, "", "", "", "", "", "")
    }

    pub fn new_session_in(mut self, cwd: str) -> str {
        let dir = if str.len(cwd) > 0 { cwd } else { self.cfg.cwd }
        self.store.create_session(dir, "", "", "", "", "", "")
    }

    pub fn session_last_model(mut self, sid: str) -> str {
        let ev = self.store.latest_event_on_head_path(sid, "assistant")
        if !ev.found { return "" }
        let doc = json.parse(ev.payload)
        if !doc.is_valid() { return "" }
        let src = doc.obj_get_str(0, "src")
        let bar = str.find(src, "|")
        if bar >= 0 && bar + 1 < str.len(src) {
            return str.slice(src, bar + 1, str.len(src))
        }
        doc.obj_get_str(0, "model")
    }

    pub fn allow_always(mut self, cwd: str, new_rules: StrVec) with fs.Read + fs.Write {
        if new_rules.len() == 0 { return }
        var i: i64 = 0
        while i < new_rules.len() {
            let abs = rules.absolutize(new_rules.get(i), cwd)
            let r = rules.parse_rule(rules.EFF_ALLOW, abs)
            if r.valid { self.cfg.permissions.add_rule(r) }
            i += 1
        }
        if !self.cfg.no_save {
            let _ = config.add_permission_rules(self.env, cwd, new_rules)
        }
    }

    pub fn request_cancel(self) {
        self.scopes.cancel_all()
        self.queue.wake()
    }

    pub fn reset_cancel(self) {
        self.scopes.reset_kernel_cancel()
    }

    pub fn cancelled(self) -> bool {
        self.scopes.kernel_cancelled()
    }

    pub fn cancel_session(mut self, sid: str) -> bool {
        var found = false
        var i: i64 = 0
        while i < self.turns.len() {
            if self.turns[i].active && !self.turns[i].done {
                let sc = self.turns[i].scope_id
                let root = self.scopes.root_id(sc)
                if str.eq(self.scopes.scopes[sc].sid, sid) || str.eq(self.scopes.scopes[root].sid, sid) {
                    self.scopes.scopes[sc].cancel.set()
                    found = true
                }
            }
            i += 1
        }
        if found { self.queue.wake() }
        found
    }

    pub fn is_busy_session(self, sid: str) -> bool {
        self.scope_of(sid) >= 0
    }

    pub fn live_child_state(self, child_id: str) -> str {
        var i: i64 = 0
        while i < self.children.len() {
            if str.eq(self.children[i].sid, child_id) {
                let st = self.children[i].state
                if st == CHILD_QUEUED { return "queued" }
                if st == CHILD_RUNNING { return "running" }
                return "done"
            }
            i += 1
        }
        "done"
    }

    pub fn background_children_of(self, parent_sid: str) -> StrVec {
        var out = StrVec.new()
        var i: i64 = 0
        while i < self.children.len() {
            let c = self.children[i]
            if str.eq(c.parent_sid, parent_sid) && c.background {
                if c.state != CHILD_DONE || str.len(c.report_event) > 0 {
                    out.push(c.sid)
                }
            }
            i += 1
        }
        out
    }

    pub fn cancel_children_of(mut self, parent_sid: str, which: str) -> i64 {
        var n: i64 = 0
        var i: i64 = 0
        while i < self.children.len() {
            let c = self.children[i]
            if str.eq(c.parent_sid, parent_sid) && c.state != CHILD_DONE {
                if str.len(which) == 0 || str.eq(which, "all") || str.starts_with(c.sid, which) {
                    self.scopes.scopes[c.scope_id].cancel.set()
                    n += 1
                }
            }
            i += 1
        }
        if n > 0 { self.queue.wake() }
        n
    }

    pub fn session_cost(mut self, sid: str) -> f64 {
        var total: f64 = 0.0
        var sids = StrVec.new()
        sids.push(sid)
        let desc = self.store.descendants(sid)
        var di: i64 = 0
        while di < desc.len() {
            sids.push(desc.ids.get(di))
            di += 1
        }
        var si: i64 = 0
        while si < sids.len() {
            let evs = self.store.all_events(sids.get(si))
            var ei: i64 = 0
            while ei < evs.len() {
                let k = evs.kinds.get(ei)
                if str.eq(k, "assistant") || str.eq(k, "compaction") {
                    let pay_text = evs.payloads.get(ei) // named, so that Grace frees it
                    let doc = json.parse(pay_text)
                    if doc.is_valid() && doc.root_kind() == json_util.J_OBJECT {
                        let ui = doc.obj_find(0, "usage")
                        if ui >= 0 && doc.node_kind(ui) == json_util.J_OBJECT {
                            total += json_util.obj_f64_or(doc, ui, "cost_usd", 0.0)
                        }
                    }
                }
                ei += 1
            }
            si += 1
        }
        total
    }

    pub fn context_used(mut self, sid: str) -> i64 {
        let path = self.store.head_path(sid)
        let anc = context.anchored(path)
        if anc >= 0 { return anc }
        let msgs = context.build_messages(path)
        context.messages_tokens(msgs)
    }

    pub fn active_tools_for_session(mut self, sid: str) -> str with fs.Read {
        let path = if str.len(sid) > 0 { self.store.head_path(sid) } else { store.empty_event_list() }
        let sc = self.scopes.create_root(sid, self.cfg.cwd, catalog.clone_model(self.model), self.cfg.effort, self.cfg.fast, scope.default_policy())
        self.active_tools_json(sc, path)
    }

    pub fn running_turns(self) -> i64 {
        var n: i64 = 0
        var i: i64 = 0
        while i < self.turns.len() {
            if self.turns[i].active && !self.turns[i].done { n += 1 }
            i += 1
        }
        n
    }

    pub fn scope_of(self, sid: str) -> i64 {
        if str.len(sid) == 0 { return -1 }
        var i: i64 = 0
        while i < self.turns.len() {
            if self.turns[i].active && !self.turns[i].done {
                let sc = self.turns[i].scope_id
                if str.eq(self.scopes.scopes[sc].sid, sid) { return sc }
            }
            i += 1
        }
        -1
    }

    fn turn_idx_of_scope(self, scope_id: i64) -> i64 {
        var i: i64 = 0
        while i < self.turns.len() {
            if self.turns[i].active && !self.turns[i].done && self.turns[i].scope_id == scope_id {
                return i
            }
            i += 1
        }
        -1
    }

    fn find_turn_idx(self, turn_id: i64) -> i64 {
        var i: i64 = 0
        while i < self.turns.len() {
            if self.turns[i].id == turn_id { return i }
            i += 1
        }
        -1
    }

    fn find_call_idx(self, id: i64) -> i64 {
        var i: i64 = 0
        while i < self.calls.len() {
            if self.calls[i].active && self.calls[i].id == id { return i }
            i += 1
        }
        -1
    }

    fn find_hook_idx(self, id: i64) -> i64 {
        var i: i64 = 0
        while i < self.hook_runs.len() {
            if self.hook_runs[i].active && self.hook_runs[i].id == id { return i }
            i += 1
        }
        -1
    }

    fn find_child_idx(self, id: i64) -> i64 {
        var i: i64 = 0
        while i < self.children.len() {
            if self.children[i].active && self.children[i].id == id { return i }
            i += 1
        }
        -1
    }

    // ---- Updates & Approvals ---------------------------------------------------

    pub fn subscribe(mut self) -> i64 {
        let id = self.alloc_id()
        self.subs.push(UpdateSub { id: id, active: true, items: Vec.new() })
        id
    }

    pub fn unsubscribe(mut self, sub_id: i64) {
        var i: i64 = 0
        while i < self.subs.len() {
            if self.subs[i].id == sub_id {
                self.subs[i].active = false
                self.subs[i].items.clear()
                return
            }
            i += 1
        }
    }

    pub fn has_pending_updates(self, sub_id: i64) -> bool {
        var i: i64 = 0
        while i < self.subs.len() {
            if self.subs[i].id == sub_id {
                return self.subs[i].items.len() > 0
            }
            i += 1
        }
        false
    }

    pub fn drain_updates(mut self, sub_id: i64) -> Vec[engine_types.Update] {
        var i: i64 = 0
        while i < self.subs.len() {
            if self.subs[i].id == sub_id {
                var out: Vec[engine_types.Update] = Vec.new()
                var j: i64 = 0
                while j < self.subs[i].items.len() {
                    out.push(clone_update(self.subs[i].items[j]))
                    engine_types.release_update(self.subs[i].items[j])
                    j += 1
                }
                self.subs[i].items.clear()
                return out
            }
            i += 1
        }
        Vec.new()
    }

    pub fn emit(mut self, u: engine_types.Update) {
        if self.has_on_update {
            let f = self.on_update
            f(u)
        }
        var i: i64 = 0
        while i < self.subs.len() {
            if self.subs[i].active {
                self.subs[i].items.push(clone_update(u))
            }
            i += 1
        }
    }

    pub fn emit_for(mut self, scope_id: i64, take u_in: engine_types.Update) {
        var u = take u_in
        if scope_id >= 0 && scope_id < self.scopes.scopes.len() {
            let s = self.scopes.scopes[scope_id]
            let root_id = self.scopes.root_id(scope_id)
            u.session_id = util.str_clone(s.sid)
            u.root_session_id = util.str_clone(self.scopes.scopes[root_id].sid)
            if s.parent_id >= 0 {
                u.parent_session_id = util.str_clone(self.scopes.scopes[s.parent_id].sid)
                u.parent_tool_id = util.str_clone(s.parent_call)
            }
            u.agent = util.str_clone(s.agent)
            u.depth = s.depth
        }
        self.emit(u)
        engine_types.release_new_update(u)
    }

    pub fn notice_for(mut self, scope_id: i64, msg: str) {
        var u = engine_types.empty_update(engine_types.UPD_NOTICE)
        u.text = util.str_clone(msg)
        self.emit_for(scope_id, take u)
    }

    pub fn emit_notice(mut self, sid: str, msg: str) {
        var u = engine_types.empty_update(engine_types.UPD_NOTICE)
        u.session_id = util.str_clone(sid)
        u.text = util.str_clone(msg)
        self.emit(u)
        engine_types.release_new_update(u)
    }

    pub fn emit_error(mut self, sid: str, msg: str) {
        var u = engine_types.empty_update(engine_types.UPD_ERROR)
        u.session_id = util.str_clone(sid)
        u.text = util.str_clone(msg)
        u.is_error = true
        self.emit(u)
        engine_types.release_new_update(u)
    }

    pub fn ask_pending(self) -> bool {
        var i: i64 = 0
        while i < self.asks.len() {
            if self.asks[i].active { return true }
            i += 1
        }
        false
    }

    pub fn pending_asks(self) -> Vec[engine_types.Ask] {
        var out: Vec[engine_types.Ask] = Vec.new()
        var i: i64 = 0
        while i < self.asks.len() {
            if self.asks[i].active {
                out.push(clone_ask(self.asks[i].ask))
            }
            i += 1
        }
        out
    }

    /// Returns any newly-created asks not yet seen by an async client (marks them notified).
    pub fn take_new_asks(mut self) -> Vec[engine_types.Ask] {
        var out: Vec[engine_types.Ask] = Vec.new()
        var i: i64 = 0
        while i < self.asks.len() {
            if self.asks[i].active && !self.asks[i].notified {
                self.asks[i].notified = true
                out.push(clone_ask(self.asks[i].ask))
            }
            i += 1
        }
        out
    }

    pub fn set_ask_deadline(mut self, ask_id: i64, deadline_ms: i64) {
        var i: i64 = 0
        while i < self.asks.len() {
            if self.asks[i].active && self.asks[i].id == ask_id {
                self.asks[i].deadline_ms = deadline_ms
                return
            }
            i += 1
        }
    }

    @cold
    fn request_approval(
        mut self,
        scope_id: i64,
        tool: str,
        summary: str,
        call_id: str,
        command: str,
        diff_s: str,
        suggest: StrVec,
        owner_kind: i64,
        owner_id: i64,
    ) {
        if !self.has_sync_asker && !self.async_asker {
            var c = engine_types.make_comp(engine_types.COMP_ASK_ANSWERED, owner_id, true, "none", false)
            c.sub_kind = owner_kind
            self.queue.push(take c)
            return
        }
        let s = self.scopes.scopes[scope_id]
        let ask_id = self.alloc_id()
        let parent_sid = if s.parent_id >= 0 { util.str_clone(self.scopes.scopes[s.parent_id].sid) } else { "" }
        let ask = engine_types.Ask {
            id: ask_id,
            session_id: util.str_clone(s.sid),
            parent_session_id: parent_sid,
            agent: util.str_clone(s.agent),
            label: util.str_clone(s.label),
            tool: util.str_clone(tool),
            summary: util.str_clone(summary),
            call_id: util.str_clone(call_id),
            command: util.str_clone(command),
            cwd: util.str_clone(s.cwd),
            diff: util.str_clone(diff_s),
            rules: util.clone_strvec(suggest),
        }
        if self.has_sync_asker {
            let f = self.sync_asker
            let choice = f(clone_ask(ask))
            var c = engine_types.make_comp(engine_types.COMP_ASK_ANSWERED, owner_id, true, engine_types.ask_answer_name(choice), false)
            c.sub_kind = owner_kind
            self.queue.push(take c)
            return
        }
        self.asks.push(PendingAsk {
            id: ask_id,
            active: true,
            notified: false,
            scope_id: scope_id,
            ask: ask,
            owner_kind: owner_kind,
            owner_id: owner_id,
            deadline_ms: 0,
        })
    }

    pub fn answer(mut self, ask_id: i64, choice: i64) -> bool {
        var i: i64 = 0
        while i < self.asks.len() {
            if self.asks[i].active && self.asks[i].id == ask_id {
                self.asks[i].active = false
                var c = engine_types.make_comp(engine_types.COMP_ASK_ANSWERED, self.asks[i].owner_id, true, engine_types.ask_answer_name(choice), false)
                c.sub_kind = self.asks[i].owner_kind
                self.queue.push(take c)
                return true
            }
            i += 1
        }
        false
    }

    pub fn take_dismissed_asks(mut self) -> Vec[i64] {
        var out: Vec[i64] = Vec.new()
        var i: i64 = 0
        while i < self.dismissed_asks.len() {
            out.push(self.dismissed_asks[i])
            i += 1
        }
        self.dismissed_asks.clear()
        out
    }

    fn expire_asks(mut self) {
        let now = util.mono_ms()
        var i: i64 = 0
        while i < self.asks.len() {
            if self.asks[i].active {
                let sc = self.asks[i].scope_id
                let expired = self.asks[i].deadline_ms > 0 && now >= self.asks[i].deadline_ms
                let canc = sc >= 0 && sc < self.scopes.scopes.len() && self.scopes.scopes[sc].cancel.requested()
                if expired || canc {
                    self.asks[i].active = false
                    self.dismissed_asks.push(self.asks[i].id)
                    var c = engine_types.make_comp(engine_types.COMP_ASK_ANSWERED, self.asks[i].owner_id, true, "no", false)
                    c.sub_kind = self.asks[i].owner_kind
                    self.queue.push(take c)
                }
            }
            i += 1
        }
    }

    // ---- Pump Loop -------------------------------------------------------------

    pub fn wake(self) {
        self.queue.wake()
    }

    pub fn timer_due_in(self) -> i64 {
        let now = util.mono_ms()
        var best: i64 = -1
        if self.plane_started {
            let t = self.plane.next_timer()
            if t > 0 {
                let d = t - now
                best = if d > 0 { d } else { 0 }
            }
        }
        var i: i64 = 0
        while i < self.asks.len() {
            if self.asks[i].active && self.asks[i].deadline_ms > 0 {
                let d = self.asks[i].deadline_ms - now
                let clamped = if d > 0 { d } else { 0 }
                if best < 0 || clamped < best { best = clamped }
            }
            i += 1
        }
        best
    }

    fn drain_stream_deltas(mut self) {
        let deltas = self.stream_sink.drain()
        var i: i64 = 0
        while i < deltas.len() {
            let d = deltas[i]
            let ti = self.find_turn_idx(d.turn_id)
            if ti >= 0 && self.turns[ti].active && !self.turns[ti].done {
                let sc = self.turns[ti].scope_id
                let mid = util.str_clone(self.turns[ti].message_id)
                if d.kind == wire_common.DELTA_TEXT {
                    var u = engine_types.empty_update(engine_types.UPD_TEXT)
                    u.text = util.str_clone(d.text)
                    u.message_id = mid
                    self.emit_for(sc, take u)
                } else if d.kind == wire_common.DELTA_THINKING {
                    var u = engine_types.empty_update(engine_types.UPD_THINKING)
                    u.text = util.str_clone(d.text)
                    u.message_id = mid
                    self.emit_for(sc, take u)
                } else {
                    self.notice_for(sc, d.text)
                }
            }
            util.release(d.text)
            i += 1
        }
    }

    pub fn pump_once(mut self) -> bool with fs.Read + fs.Write {
        var did_work = false
        var guard: i64 = 0
        while guard < 128 {
            guard += 1
            var round = false
            if self.stream_sink.has_pending() {
                self.drain_stream_deltas()
                round = true
            }
            let comps = self.queue.drain()
            if comps.len() > 0 {
                round = true
                var i: i64 = 0
                while i < comps.len() {
                    self.handle_completion(comps[i])
                    engine_types.release_comp(comps[i])
                    i += 1
                }
            }
            if self.plane_started {
                self.plane.pump(self.global_cancel())
                if self.drain_plane_actions() { round = true }
                if self.drain_plane_completions() { round = true }
            }
            self.expire_asks()
            if self.pump_queued_children() { round = true }
            if !round { break }
            did_work = true
        }
        did_work
    }

    pub fn pump_for(mut self, ms: i64) with fs.Read + fs.Write {
        let deadline = util.mono_ms() + ms
        while true {
            let _ = self.pump_once()
            if self.stream_sink.has_pending() || self.queue.has_pending() { continue }
            let left = deadline - util.mono_ms()
            if left <= 0 { break }
            let _ = self.queue.wait_ms(left)
        }
    }

    pub fn pump_smart(mut self, max_ms: i64) with fs.Read + fs.Write {
        if self.pump_once() { return }
        var wait = max_ms
        let due = self.timer_due_in()
        if due >= 0 && due < wait { wait = due }
        if wait <= 0 {
            let _ = self.pump_once()
            return
        }
        if !self.stream_sink.has_pending() && !self.queue.has_pending() {
            let _ = self.queue.wait_ms(wait)
        }
        let _ = self.pump_once()
    }

    fn handle_completion(mut self, c: engine_types.Completion) with fs.Read + fs.Write {
        if c.from_job && self.inflight > 0 { self.inflight -= 1 }
        if c.kind == engine_types.COMP_TURN_BEGIN {
            self.turn_begin(c.target_id)
        } else if c.kind == engine_types.COMP_COMPACTION_DONE {
            self.turn_compacted(c.target_id, c.llm_res)
        } else if c.kind == engine_types.COMP_MODEL_DONE {
            self.drain_stream_deltas()
            self.turn_model_done(c.target_id, c.llm_res)
        } else if c.kind == engine_types.COMP_REVIEW_DONE {
            let v = reviewer.ReviewVerdict {
                kind: c.sub_kind,
                reason: util.str_clone(c.text),
                tokens_in: c.n1,
                tokens_out: c.n2,
                cache_read: c.n3,
                cost_usd: c.f1,
            }
            self.dispatch_reviewed(c.target_id, v)
        } else if c.kind == engine_types.COMP_ASK_ANSWERED {
            if c.sub_kind == ASK_OWNER_CALL {
                self.dispatch_approved(c.target_id, c.text)
            } else if c.sub_kind == ASK_OWNER_HOOK {
                self.hook_approved(c.target_id, c.text)
            }
        } else if c.kind == engine_types.COMP_TOOL_RAW_DONE {
            if c.sub_kind == 1 {
                self.dispatch_finish_plain(c.target_id, c.ok, c.text)
            } else {
                self.dispatch_finish(c.target_id, c.ok, c.text)
            }
        } else if c.kind == engine_types.COMP_BEFORE_TOOL {
            // Shell hook single step completion (reusing COMP_BEFORE_TOOL for shell hook step)
            let shr = hooks.ShellHookResult {
                code: c.n1,
                stdout: util.str_clone(c.text),
                stderr: util.str_clone(c.extra),
                timed_out: c.n2 != 0,
            }
            self.hook_shell_step_done(c.target_id, shr)
        } else if c.kind == engine_types.COMP_TITLE_DONE {
            self.title_done(c.target_id, c.llm_res)
        } else if c.kind == engine_types.COMP_CATALOG_DONE {
            self.catalog_refreshing = false
            if c.ok { self.reload_catalog() }
        } else if c.kind == engine_types.COMP_FETCH_DONE {
            self.finish_host_op(c.target_id, c.ok, c.text)
        } else if c.kind == engine_types.COMP_PLUGIN_LLM_DONE {
            self.finish_host_op(c.target_id, c.ok, c.text)
        } else if c.kind == engine_types.COMP_MCP_RPC_DONE {
            self.finish_mcp_op(c.target_id, c.ok, c.text)
        }
    }

    // ---- Hooks Runner (Shell + Plugin JS) --------------------------------------

    fn any_hooks(self, ev: i64) -> bool {
        if hooks.has_shell_hooks(self.cfg, ev) { return true }
        if self.plane_started && self.plane.has_hook_name(config.hook_event_name(ev)) { return true }
        false
    }

    fn run_hooks(
        mut self,
        scope_id: i64,
        ev: i64,
        payload_json: str,
        tool_name: str,
        owner_kind: i64,
        owner_id: i64,
    ) with fs.Read + fs.Write {
        let id = self.alloc_id()
        let matching = hooks.matching_shell_hooks(self.cfg, ev, tool_name)
        self.hook_runs.push(PendingHook {
            id: id,
            active: true,
            scope_id: scope_id,
            ev: ev,
            tool_name: util.str_clone(tool_name),
            payload_json: util.str_clone(payload_json),
            shell_indices: take matching,
            shell_pos: 0,
            ans: hooks.empty_answer(),
            owner_kind: owner_kind,
            owner_id: owner_id,
        })
        self.step_hook_run(id)
    }

    fn notify_hooks(mut self, scope_id: i64, kind: str, msg: str) with fs.Read + fs.Write {
        if !self.any_hooks(config.HOOK_NOTIFICATION) { return }
        let s = self.scopes.scopes[scope_id]
        let payload = "{\"event\":\"notification\",\"kind\":" + json_util.quote(kind) +
                      ",\"message\":" + json_util.quote(msg) +
                      ",\"session_id\":" + json_util.quote(s.sid) +
                      ",\"agent\":" + json_util.quote(s.agent) + "}"
        self.run_hooks(scope_id, config.HOOK_NOTIFICATION, payload, "", HOOK_OWNER_NOTIFY, 0)
    }

    @cold
    fn step_hook_run(mut self, hid: i64) with fs.Read + fs.Write {
        let hi = self.find_hook_idx(hid)
        if hi < 0 { return }
        let ev = self.hook_runs[hi].ev
        let sc = self.hook_runs[hi].scope_id
        if self.hook_runs[hi].ans.stopped {
            self.finish_hook_run(hid)
            return
        }
        if self.hook_runs[hi].shell_pos < self.hook_runs[hi].shell_indices.len() {
            let idx = self.hook_runs[hi].shell_indices[self.hook_runs[hi].shell_pos]
            let trusted = self.cfg.hook_trusteds[idx] != 0
            let cmd = self.cfg.hook_cmds.get(idx)
            if !trusted {
                let mode = self.scopes.mode(self.cfg, sc)
                let ap = hooks.check_untrusted_approval(self.cfg, mode, ev, cmd)
                if ap.action == hooks.HOOK_APPROVE_DENY {
                    if str.len(ap.notice) > 0 { self.notice_for(sc, ap.notice) }
                    self.hook_runs[hi].shell_pos += 1
                    self.step_hook_run(hid)
                    return
                }
                if ap.action == hooks.HOOK_APPROVE_ASK {
                    self.request_approval(sc, "hook", ap.summary, "", cmd, "", ap.suggest, ASK_OWNER_HOOK, hid)
                    return
                }
            }
            self.spawn_shell_hook(hid, idx)
            return
        }
        // Shell hooks done: run plugin JS hooks if any
        if self.plane_started {
            var payload = util.str_clone(self.hook_runs[hi].payload_json)
            if self.hook_runs[hi].ans.has_input {
                payload = json_util.obj_set_raw(payload, "input", self.hook_runs[hi].ans.input_json)
            }
            if self.hook_runs[hi].ans.has_content {
                payload = json_util.obj_set_raw(payload, "content", json_util.quote(self.hook_runs[hi].ans.content))
            }
            if self.plane.start_hook(config.hook_event_name(ev), payload, hid) {
                return
            }
        }
        self.finish_hook_run(hid)
    }

    @cold
    fn hook_approved(mut self, hid: i64, ans_str: str) with fs.Read + fs.Write {
        let hi = self.find_hook_idx(hid)
        if hi < 0 { return }
        let sc = self.hook_runs[hi].scope_id
        let idx = self.hook_runs[hi].shell_indices[self.hook_runs[hi].shell_pos]
        let cmd = self.cfg.hook_cmds.get(idx)
        let yes = str.eq(ans_str, "yes") || str.eq(ans_str, "always")
        if str.eq(ans_str, "always") {
            let trimmed = util.trim_space(cmd)
            if str.len(trimmed) > 0 && str.find(trimmed, "\n") < 0 {
                var sg = StrVec.new()
                sg.push("hook(" + trimmed + ")")
                self.allow_always(self.scopes.scopes[sc].cwd, sg)
            }
        }
        if !yes {
            self.notice_for(sc, "project hook skipped: " + util.first_line(cmd, 120))
            self.hook_runs[hi].shell_pos += 1
            self.step_hook_run(hid)
            return
        }
        self.spawn_shell_hook(hid, idx)
    }

    fn spawn_shell_hook(mut self, hid: i64, cfg_idx: i64) with fs.Read {
        let hi = self.find_hook_idx(hid)
        if hi < 0 { return }
        let sc = self.hook_runs[hi].scope_id
        let ev = self.hook_runs[hi].ev
        let tool_name = util.str_clone(self.hook_runs[hi].tool_name)
        var payload = util.str_clone(self.hook_runs[hi].payload_json)
        if self.hook_runs[hi].ans.has_input {
            payload = json_util.obj_set_raw(payload, "input", self.hook_runs[hi].ans.input_json)
        }
        if self.hook_runs[hi].ans.has_content {
            payload = json_util.obj_set_raw(payload, "content", json_util.quote(self.hook_runs[hi].ans.content))
        }
        let cmd_s = util.str_clone(self.cfg.hook_cmds.get(cfg_idx))
        let timeout_ms = self.cfg.hook_timeouts[cfg_idx]
        self.ensure_child_env()
        let sh_argv = platform.shell_argv(self.child_env, cmd_s)
        let roots = self.scopes.write_roots(self.cfg, self.env, sc)
        let net = self.scopes.network(self.cfg, sc)
        let nar = self.scopes.roots_narrowed(sc)
        let argv = sandbox.wrap_argv(self.self_exe, self.cfg.sandbox, self.env, roots, StrVec.new(), net, nar, sh_argv)
        let cwd = util.str_clone(self.scopes.scopes[sc].cwd)
        let sid = util.str_clone(self.scopes.scopes[sc].sid)
        let env_base = util.clone_dict(self.child_env)
        let cancel = self.scopes.scopes[sc].cancel.clone_token()
        let q = self.queue.clone_handle()
        self.inflight += 1
        thread.spawn(move || {
            let r = run_shell_hook_argv(argv, cwd, sid, env_base, ev, timeout_ms, tool_name, payload, cancel)
            var c = engine_types.make_comp(engine_types.COMP_BEFORE_TOOL, hid, true, r.stdout, true)
            c.extra = r.stderr
            c.n1 = r.code
            c.n2 = if r.timed_out { 1 } else { 0 }
            q.push(take c)
            0
        }).detach()
    }

    fn hook_shell_step_done(mut self, hid: i64, r: hooks.ShellHookResult) with fs.Read + fs.Write {
        let hi = self.find_hook_idx(hid)
        if hi < 0 { return }
        let idx = self.hook_runs[hi].shell_indices[self.hook_runs[hi].shell_pos]
        let cmd = self.cfg.hook_cmds.get(idx)
        let ev = self.hook_runs[hi].ev
        let sc = self.hook_runs[hi].scope_id
        var ans = self.hook_runs[hi].ans
        let notice = hooks.fold_shell_result(ev, cmd, r, mut ans)
        self.hook_runs[hi].ans = ans
        if str.len(notice) > 0 { self.notice_for(sc, notice) }
        self.hook_runs[hi].shell_pos += 1
        self.step_hook_run(hid)
    }

    fn hook_plugin_chain_done(mut self, hid: i64, ok: bool, text: str) with fs.Read + fs.Write {
        let hi = self.find_hook_idx(hid)
        if hi < 0 { return }
        let ev = self.hook_runs[hi].ev
        let sc = self.hook_runs[hi].scope_id
        if !ok {
            let msg = config.hook_event_name(ev) + " hook failed: " + util.first_line(text, 200)
            if ev == config.HOOK_BEFORE_TOOL {
                if str.len(self.hook_runs[hi].ans.deny) == 0 {
                    self.hook_runs[hi].ans.deny = msg
                    self.hook_runs[hi].ans.stopped = true
                }
            } else {
                self.notice_for(sc, msg)
            }
        } else if str.len(text) > 0 {
            var ans = self.hook_runs[hi].ans
            hooks.merge_json(mut ans, text)
            self.hook_runs[hi].ans = ans
        }
        self.finish_hook_run(hid)
    }

    fn finish_hook_run(mut self, hid: i64) with fs.Read + fs.Write {
        let hi = self.find_hook_idx(hid)
        if hi < 0 { return }
        let owner_kind = self.hook_runs[hi].owner_kind
        let owner_id = self.hook_runs[hi].owner_id
        let ans = self.hook_runs[hi].ans
        self.hook_runs[hi].active = false

        if owner_kind == HOOK_OWNER_NOTIFY { return }
        if owner_kind == HOOK_OWNER_TURN_START {
            self.turn_session_started(owner_id, ans)
        } else if owner_kind == HOOK_OWNER_TURN_PROMPT {
            self.turn_user_prompted(owner_id, ans)
        } else if owner_kind == HOOK_OWNER_TURN_STOP {
            self.turn_stopped(owner_id, ans)
        } else if owner_kind == HOOK_OWNER_CALL_BEFORE {
            self.dispatch_before_done(owner_id, ans)
        } else if owner_kind == HOOK_OWNER_CALL_AFTER {
            self.dispatch_after_done(owner_id, ans)
        }
    }

    // ---- Turn State Machine ----------------------------------------------------

    fn start_turn(
        mut self,
        scope_id: i64,
        has_text: bool,
        text: str,
        key: str,
        blocks_json: str,
        do_expand: bool,
        auto_owned: bool,
        child_id: i64,
    ) -> StartTurnResult with fs.Read + fs.Write {
        if self.turn_idx_of_scope(scope_id) >= 0 {
            return StartTurnResult { ok: false, busy: true, err: "session is busy", turn_id: 0 }
        }
        let s = self.scopes.scopes[scope_id]
        let tid = self.alloc_id()
        let max_steps = if s.max_steps > 0 { s.max_steps } else { self.cfg.max_steps }

        var has_compact_only = false
        var compact_only = ""
        var user_event_id = ""
        var user_text = ""
        var notes = ""
        var has_mcp_prompt = false
        var mcp_prompt_name = ""
        var mcp_prompt_args = ""

        if has_text {
            let exp = if do_expand {
                expand.expand(self.env, self.cfg, s.cwd, self.commands, self.skills, self.plane_started, text, blocks_json)
            } else {
                expand.Expanded {
                    text: util.str_clone(text), blocks_json: util.str_clone(blocks_json),
                    command: "", model: "", is_compact: false, compact_args: "",
                    has_mcp_prompt: false, mcp_name: "", mcp_args: "", notes: "",
                }
            }
            if exp.is_compact {
                has_compact_only = true
                compact_only = util.str_clone(exp.compact_args)
            } else {
                if str.len(exp.model) > 0 {
                    let m = self.catalog.resolve(exp.model)
                    if m.found { self.scopes.scopes[scope_id].model = m }
                }
                var sb = StringBuilder.new()
                sb.push_str("{\"text\":")
                json_util.push_quoted(mut sb, exp.text)
                if str.len(exp.blocks_json) > 0 {
                    sb.push_str(",\"blocks\":")
                    sb.push_str(exp.blocks_json)
                }
                if str.len(exp.command) > 0 {
                    sb.push_str(",\"command\":")
                    json_util.push_quoted(mut sb, exp.command)
                }
                if str.len(key) > 0 {
                    sb.push_str(",\"key\":")
                    json_util.push_quoted(mut sb, key)
                }
                sb.push_byte(125)
                let ev = self.store.append(s.sid, "user", sb.finish(), "", 0, 0, false)
                if !ev.found {
                    return StartTurnResult { ok: false, busy: false, err: self.store.errmsg(), turn_id: 0 }
                }
                user_event_id = ev.id
                user_text = util.str_clone(exp.text)
                notes = util.str_clone(exp.notes)
                if exp.has_mcp_prompt {
                    has_mcp_prompt = true
                    mcp_prompt_name = util.str_clone(exp.mcp_name)
                    mcp_prompt_args = util.str_clone(exp.mcp_args)
                }
                if self.scopes.is_root(scope_id) {
                    self.start_title_job(scope_id, text, exp.command)
                }
            }
        }

        self.turns.push(Turn {
            id: tid,
            active: true,
            done: false,
            scope_id: scope_id,
            auto_owned: auto_owned,
            child_id: child_id,
            max_steps: max_steps,
            step: 0,
            total: engine_types.empty_turn_result(),
            result: engine_types.empty_turn_result(),
            path: store.empty_event_list(),
            messages_json: "[]",
            sys_prompt: "",
            tools_json: "[]",
            has_step_cache: false,
            cached_created_ns: 0,
            cached_sys_prompt: "",
            sys_prompt_dirty: true,
            cached_tools_json: "",
            tools_json_dirty: true,
            msg_builder: context.MsgBuilder.new(),
            built_ev_count: 0,
            built_last_id: "",
            pending_blob_hashes: StrVec.new(),
            pending_blob_data: StrVec.new(),
            slots: Vec.new(),
            wrap_up: false,
            wrap_reason: "max_steps",
            user_event_id: user_event_id,
            message_id: "",
            has_compact_only: has_compact_only,
            compact_only: compact_only,
            has_mcp_prompt: has_mcp_prompt,
            mcp_prompt_name: mcp_prompt_name,
            mcp_prompt_args: mcp_prompt_args,
            user_text: user_text,
            notes: notes,
            stop_continues: 0,
            estimate: 0,
            compact_mode: context.COMPACT_CACHED,
            overflows: 0,
            rejected_tokens: 0,
            cutoffs: 0,
            max_tokens: 0,
            effort: "",
            nudged_empty: false,
            note: "",
            failures: Dict.new(),
            started_ms: util.mono_ms(),
            warned_steps: false,
            warned_budget: false,
            dispatching: false,
            last_res_id: "",
        })

        if self.plane_started {
            self.plane.announce(mut self.store, s.sid)
        }
        self.queue.push(take engine_types.make_comp(engine_types.COMP_TURN_BEGIN, tid, true, "", false))
        StartTurnResult { ok: true, busy: false, err: "", turn_id: tid }
    }

    fn turn_begin(mut self, tid: i64) with fs.Read + fs.Write {
        let ti = self.find_turn_idx(tid)
        if ti < 0 || self.turns[ti].done { return }
        let sc = self.turns[ti].scope_id
        if self.scopes.is_root(sc) {
            var u = engine_types.empty_update(engine_types.UPD_TURN_START)
            u.text = util.str_clone(self.turns[ti].user_event_id)
            self.emit_for(sc, take u)
        }
        if str.len(self.turns[ti].notes) > 0 {
            self.notice_for(sc, self.turns[ti].notes)
        }
        if self.turns[ti].has_compact_only {
            self.turn_start_compaction(tid, context.COMPACT_CACHED)
            return
        }
        self.turn_session_start(tid)
    }

    fn mark_session_started(mut self, sid: str) {
        if str.len(sid) == 0 || util.strvec_contains(self.started_sessions, sid) { return }
        self.started_sessions.push(sid)
    }

    fn turn_session_start(mut self, tid: i64) with fs.Read + fs.Write {
        let ti = self.find_turn_idx(tid)
        if ti < 0 || self.turns[ti].done { return }
        let sc = self.turns[ti].scope_id
        let sid = util.str_clone(self.scopes.scopes[sc].sid)
        let cwd = util.str_clone(self.scopes.scopes[sc].cwd)
        if !self.scopes.is_root(sc) || util.strvec_contains(self.started_sessions, sid) || !self.any_hooks(config.HOOK_SESSION_START) {
            self.mark_session_started(sid)
            self.turn_user_prompt(tid)
            return
        }
        self.mark_session_started(sid)
        var resumed = false
        if str.len(self.turns[ti].user_event_id) > 0 {
            resumed = self.store.head_has_parent(sid)
        } else {
            let sh = self.store.get_session_head(sid)
            resumed = sh.found && str.len(sh.head) > 0
        }
        let payload = "{\"event\":\"session_start\",\"session_id\":" + json_util.quote(sid) +
                      ",\"source\":\"" + (if resumed { "resume" } else { "startup" }) +
                      "\",\"cwd\":" + json_util.quote(cwd) + "}"
        self.run_hooks(sc, config.HOOK_SESSION_START, payload, "", HOOK_OWNER_TURN_START, tid)
    }

    fn turn_add_hook_context(mut self, tid: i64, ctx: str, source: str) {
        if str.len(ctx) == 0 { return }
        let ti = self.find_turn_idx(tid)
        if ti < 0 { return }
        let sid = self.scopes.scopes[self.turns[ti].scope_id].sid
        let text = "<hook-context source=\"" + source + "\">\n" + ctx + "\n</hook-context>"
        let payload = "{\"text\":" + json_util.quote(text) + ",\"source\":" + json_util.quote(source) + "}"
        let _ = self.store.add(sid, "context", payload, "", 0, 0, false)
    }

    fn turn_session_started(mut self, tid: i64, ans: hooks.HookAnswer) with fs.Read + fs.Write {
        self.turn_add_hook_context(tid, ans.context, "session_start")
        self.turn_user_prompt(tid)
    }

    fn turn_user_prompt(mut self, tid: i64) with fs.Read + fs.Write {
        let ti = self.find_turn_idx(tid)
        if ti < 0 || self.turns[ti].done { return }
        let sc = self.turns[ti].scope_id
        let utext = util.str_clone(self.turns[ti].user_text)
        if str.len(utext) == 0 || !self.any_hooks(config.HOOK_USER_PROMPT) {
            self.turn_fetch_prompt(tid)
            return
        }
        let s = self.scopes.scopes[sc]
        let payload = "{\"event\":\"user_prompt\",\"session_id\":" + json_util.quote(s.sid) +
                      ",\"text\":" + json_util.quote(utext) +
                      ",\"agent\":" + json_util.quote(s.agent) + "}"
        self.run_hooks(sc, config.HOOK_USER_PROMPT, payload, "", HOOK_OWNER_TURN_PROMPT, tid)
    }

    fn turn_user_prompted(mut self, tid: i64, ans: hooks.HookAnswer) with fs.Read + fs.Write {
        let ti = self.find_turn_idx(tid)
        if ti < 0 || self.turns[ti].done { return }
        let sc = self.turns[ti].scope_id
        if str.len(ans.block) > 0 {
            let sid = util.str_clone(self.scopes.scopes[sc].sid)
            let ev = self.store.get_event(self.turns[ti].user_event_id)
            if ev.found { let _ = self.store.set_head(sid, ev.parent_id) }
            self.notice_for(sc, "prompt blocked by a user_prompt hook: " + util.first_line(ans.block, 300))
            self.turn_finish(tid, "blocked", ans.block)
            return
        }
        self.turn_add_hook_context(tid, ans.context, "user_prompt")
        self.turn_fetch_prompt(tid)
    }

    fn turn_fetch_prompt(mut self, tid: i64) with fs.Read + fs.Write {
        let ti = self.find_turn_idx(tid)
        if ti < 0 || self.turns[ti].done { return }
        if !self.turns[ti].has_mcp_prompt || !self.plane_started {
            self.turn_begin_step(tid)
            return
        }
        let sc = self.turns[ti].scope_id
        let name = util.str_clone(self.turns[ti].mcp_prompt_name)
        let args = util.str_clone(self.turns[ti].mcp_prompt_args)
        let who = engine_types.SessionRef {
            sid: util.str_clone(self.scopes.scopes[sc].sid),
            cwd: util.str_clone(self.scopes.scopes[sc].cwd),
        }
        if !self.start_mcp_prompt_fetch(tid, name, args, who) {
            self.notice_for(sc, name + " is not an MCP prompt")
            self.turn_begin_step(tid)
        }
    }

    fn turn_prompt_fetched(mut self, tid: i64, ok: bool, text: str) with fs.Read + fs.Write {
        let ti = self.find_turn_idx(tid)
        if ti < 0 || self.turns[ti].done { return }
        let sc = self.turns[ti].scope_id
        if !ok {
            self.notice_for(sc, "MCP prompt failed: " + util.first_line(text, 300))
            self.turn_finish(tid, "error", text)
            return
        }
        let _ = self.store.add(self.scopes.scopes[sc].sid, "context", text, "", 0, 0, true)
        self.turn_begin_step(tid)
    }

    fn root_cost(self, scope_id: i64) -> f64 {
        var sum: f64 = 0.0
        var cur = scope_id
        while cur >= 0 {
            let ti = self.turn_idx_of_scope(cur)
            if ti >= 0 { sum += self.turns[ti].total.cost_usd }
            cur = self.scopes.scopes[cur].parent_id
        }
        sum
    }

    fn turn_add_note(mut self, tid: i64, text: str) {
        let ti = self.find_turn_idx(tid)
        if ti < 0 { return }
        let sid = self.scopes.scopes[self.turns[ti].scope_id].sid
        let framed = "<harness-note>\n" + text + "\n</harness-note>"
        let payload = "{\"text\":" + json_util.quote(framed) + ",\"source\":\"harness\"}"
        let _ = self.store.add(sid, "context", payload, "", 0, 0, false)
    }

    fn turn_flush_note(mut self, tid: i64) {
        let ti = self.find_turn_idx(tid)
        if ti < 0 || str.len(self.turns[ti].note) == 0 { return }
        let n = util.str_clone(self.turns[ti].note)
        self.turns[ti].note = ""
        self.turn_add_note(tid, n)
    }

    fn turn_begin_step(mut self, tid: i64) with fs.Read + fs.Write {
        let ti = self.find_turn_idx(tid)
        if ti < 0 || self.turns[ti].done { return }
        let sc = self.turns[ti].scope_id
        if self.scopes.scopes[sc].cancel.requested() {
            self.turn_finish(tid, "cancelled", "")
            return
        }
        self.subagent_before_step(sc)

        if self.cfg.budget_usd > 0.0 && self.root_cost(sc) >= self.cfg.budget_usd {
            let rc = self.root_cost(sc)
            self.notice_for(sc, "cost budget reached ($" + str.from_f64(rc, 2) + " of $" + str.from_f64(self.cfg.budget_usd, 2) + "); stopping")
            self.turn_finish(tid, "budget", "the cost budget (budget_usd) is used up")
            return
        }

        if self.turns[ti].step >= self.turns[ti].max_steps {
            if self.turns[ti].wrap_up {
                let wr = util.str_clone(self.turns[ti].wrap_reason)
                self.turn_finish(tid, wr, "")
                return
            }
            if self.scopes.is_root(sc) {
                self.turn_finish(tid, "max_steps", "")
                return
            }
            self.turns[ti].wrap_up = true
            let _ = self.store.add(
                self.scopes.scopes[sc].sid,
                "steer",
                "{\"text\":\"Step budget reached. Do not call any more tools. Write your final report now: what you found, what you changed, and what is unfinished.\"}",
                "", 0, 0, false,
            )
        }

        if !self.turns[ti].wrap_up && self.turns[ti].step > 0 {
            if !self.turns[ti].warned_steps && self.turns[ti].max_steps >= 2 {
                let rem = self.turns[ti].max_steps - self.turns[ti].step
                if rem <= step_warn_threshold(self.turns[ti].max_steps) {
                    self.turns[ti].warned_steps = true
                    let elapsed = util.human_duration(util.mono_ms() - self.turns[ti].started_ms)
                    let msg = "Step " + str.from_i64(self.turns[ti].step + 1) + " of " + str.from_i64(self.turns[ti].max_steps) +
                              " (" + str.from_i64(rem) + " remaining including this step, " + elapsed +
                              " elapsed). Plan to finish and verify your work before the step limit."
                    self.turn_add_note(tid, msg)
                }
            }
            if !self.turns[ti].warned_budget && self.cfg.budget_usd > 0.0 {
                let cost = self.root_cost(sc)
                if cost >= self.cfg.budget_usd * 0.8 {
                    self.turns[ti].warned_budget = true
                    let elapsed = util.human_duration(util.mono_ms() - self.turns[ti].started_ms)
                    let msg = "Cost budget: $" + str.from_f64(cost, 2) + " of $" + str.from_f64(self.cfg.budget_usd, 2) +
                              " used (" + elapsed + " elapsed). Wrap up and verify your work before the limit is reached."
                    self.turn_add_note(tid, msg)
                }
            }
        }

        let sid = util.str_clone(self.scopes.scopes[sc].sid)
        // Incremental path fetch & MsgBuilder: O(delta) per step both before AND after compaction!
        var can_inc = false
        if self.turns[ti].built_ev_count > 0 && self.turns[ti].built_ev_count == self.turns[ti].path.len() && str.len(self.turns[ti].built_last_id) > 0 {
            let delta = self.store.path_since(sid, self.turns[ti].built_last_id)
            if delta.connected {
                var has_comp = false
                var di: i64 = 0
                while di < delta.events.len() {
                    if str.eq(delta.events.kinds.get(di), "compaction") { has_comp = true; break }
                    di += 1
                }
                if !has_comp {
                    di = 0
                    while di < delta.events.len() {
                        let pay_text = delta.events.payloads.get(di)
                        self.turns[ti].msg_builder.append_event(delta.events.kinds.get(di), pay_text)
                        di += 1
                    }
                    self.turns[ti].path.append_from(delta.events)
                    store.release_events(delta.events)
                    self.turns[ti].built_ev_count = self.turns[ti].path.len()
                    if self.turns[ti].path.len() > 0 {
                        util.release(self.turns[ti].built_last_id)
                        self.turns[ti].built_last_id = self.turns[ti].path.ids.get(self.turns[ti].path.len() - 1)
                    }
                    can_inc = true
                } else {
                    self.turns[ti].path.append_from(delta.events)
                    store.release_events(delta.events)
                }
            } else {
                store.release_events(self.turns[ti].path)
                self.turns[ti].path = delta.events
            }
        } else {
            let full_path = self.store.head_path(sid)
            store.release_events(self.turns[ti].path)
            self.turns[ti].path = full_path
        }

        var bc = context.BuiltContext { json: "[]", tokens: 0 }
        if can_inc {
            bc = self.turns[ti].msg_builder.snapshot()
        } else {
            var mb = context.builder_for(self.turns[ti].path)
            bc = mb.snapshot()
            self.turns[ti].msg_builder = take mb
            self.turns[ti].built_ev_count = self.turns[ti].path.len()
            util.release(self.turns[ti].built_last_id)
            self.turns[ti].built_last_id = if self.turns[ti].path.len() > 0 { self.turns[ti].path.ids.get(self.turns[ti].path.len() - 1) } else { "" }
        }
        if self.turns[ti].cached_created_ns <= 0 {
            let ps = context.prompt_scope_id(self.scopes, sc)
            let psid = self.scopes.scopes[ps].sid
            if str.len(psid) > 0 {
                let cns = self.store.get_session_created_ns(psid)
                if cns > 0 { self.turns[ti].cached_created_ns = cns }
            }
        }
        let plane_dyn_prompt = self.plane_started && (self.plane.prompts.len() > 0 || self.plane.mcp.servers.len() > 0)
        let sys_p = if !self.turns[ti].sys_prompt_dirty && !plane_dyn_prompt && str.len(self.turns[ti].cached_sys_prompt) > 0 {
            util.str_clone(self.turns[ti].cached_sys_prompt)
        } else {
            let sp = self.system_prompt_for_cached(sc, self.turns[ti].cached_created_ns)
            if !plane_dyn_prompt {
                util.release(self.turns[ti].cached_sys_prompt)
                self.turns[ti].cached_sys_prompt = util.str_clone(sp)
                self.turns[ti].sys_prompt_dirty = false
            }
            sp
        }
        let plane_dyn_tools = self.plane_started && (self.plane.tools.len() > 0 || self.plane.mcp.servers.len() > 0)
        let tools_j = if !self.turns[ti].tools_json_dirty && !plane_dyn_tools && str.len(self.turns[ti].cached_tools_json) > 0 {
            util.str_clone(self.turns[ti].cached_tools_json)
        } else {
            let tj = self.active_tools_json(sc, self.turns[ti].path)
            if !plane_dyn_tools {
                util.release(self.turns[ti].cached_tools_json)
                self.turns[ti].cached_tools_json = util.str_clone(tj)
                self.turns[ti].tools_json_dirty = false
            }
            tj
        }
        let anc = context.anchored(self.turns[ti].path)
        let est = if anc >= 0 { anc } else { context.tokens_of(str.len(sys_p) + str.len(tools_j)) + bc.tokens }
        util.release(self.turns[ti].messages_json)
        self.turns[ti].messages_json = bc.json
        util.release(self.turns[ti].sys_prompt)
        self.turns[ti].sys_prompt = sys_p
        util.release(self.turns[ti].tools_json)
        self.turns[ti].tools_json = tools_j
        self.turns[ti].has_step_cache = true
        self.turns[ti].estimate = est
        if context.needs_compaction(self.cfg, self.scopes.scopes[sc].model, self.turns[ti].path, est) {
            self.turns[ti].has_step_cache = false
            // Drop rendered messages_json so compaction never holds two copies in RAM,
            // while keeping `msg_builder` / `sys_prompt` / `tools_json` intact so both
            // cached compaction and fallback-on-failure avoid re-parsing `path`!
            util.release(self.turns[ti].messages_json)
            self.turns[ti].messages_json = ""
            self.turn_start_compaction(tid, context.COMPACT_CACHED)
            return
        }
        self.turn_start_model(tid)
    }

    pub fn system_prompt_for(mut self, scope_id: i64) -> str with fs.Read {
        self.system_prompt_for_cached(scope_id, 0)
    }

    fn system_prompt_for_cached(mut self, scope_id: i64, created_ns: i64) -> str with fs.Read {
        let ep = if self.plane_started {
            let extra_p = self.plane.extra_prompt()
            let ps = context.prompt_scope_id(self.scopes, scope_id)
            let who = engine_types.SessionRef {
                sid: util.str_clone(self.scopes.scopes[ps].sid),
                cwd: util.str_clone(self.scopes.scopes[ps].cwd),
            }
            let minstr = self.plane.mcp.instructions(who)
            if str.len(minstr) > 0 {
                extra_p + "\n\n<mcp-instructions>\n" + minstr + "</mcp-instructions>"
            } else { extra_p }
        } else { "" }
        context.build_system_prompt_cached(self.env, self.cfg, mut self.store, self.skills, self.scopes, scope_id, self.self_exe, self.plane_started, ep, created_ns)
    }

    pub fn active_tools_json(mut self, scope_id: i64, path: store.EventList) -> str with fs.Read {
        let ps = context.prompt_scope_id(self.scopes, scope_id)
        let filter = (ps == scope_id) && !self.scopes.is_root(scope_id)
        if !filter {
            let core_raw = tools.core_schemas_json(self.cfg.bash_timeout_ms)
            var sb = StringBuilder.with_capacity(str.len(core_raw) + 2048)
            sb.push_byte(91)
            if str.len(core_raw) > 2 {
                sb.push_str(str.slice(core_raw, 1, str.len(core_raw) - 1))
                sb.push_byte(44)
            }
            sb.push_str(search.GREP_SCHEMA)
            sb.push_byte(44)
            sb.push_str(search.GLOB_SCHEMA)
            if self.subagent_offered(ps) {
                sb.push_byte(44)
                sb.push_str(self.profiles.tool_schema_json(self.cfg.subagents))
            }
            if self.plane_started {
                let who = engine_types.SessionRef {
                    sid: util.str_clone(self.scopes.scopes[scope_id].sid),
                    cwd: util.str_clone(self.scopes.scopes[scope_id].cwd),
                }
                let extras = self.plane.extra_tools_json(self.env, self.cfg, mut self.store, path, who)
                var i: i64 = 0
                while i < extras.len() {
                    sb.push_byte(44)
                    sb.push_str(extras.get(i))
                    i += 1
                }
            } else {
                sb.push_byte(44); sb.push_str(web.FETCH_SCHEMA)
                sb.push_byte(44); sb.push_str(web.SEARCH_SCHEMA)
                sb.push_byte(44); sb.push_str(shells.OUTPUT_SCHEMA)
                sb.push_byte(44); sb.push_str(shells.KILL_SCHEMA)
            }
            sb.push_byte(93)
            return sb.finish()
        }
        var items = StrVec.new()
        let core_doc = json.parse(tools.core_schemas_json(self.cfg.bash_timeout_ms))
        if core_doc.is_valid() && core_doc.root_kind() == json_util.J_ARRAY {
            let cs = json_util.arr_raw_items(core_doc, 0)
            var i: i64 = 0
            while i < cs.len() { items.push(cs.get(i)); i += 1 }
        }
        items.push(search.GREP_SCHEMA)
        items.push(search.GLOB_SCHEMA)
        if self.subagent_offered(ps) {
            items.push(self.profiles.tool_schema_json(self.cfg.subagents))
        }
        if self.plane_started {
            let who = engine_types.SessionRef {
                sid: util.str_clone(self.scopes.scopes[scope_id].sid),
                cwd: util.str_clone(self.scopes.scopes[scope_id].cwd),
            }
            let extras = self.plane.extra_tools_json(self.env, self.cfg, mut self.store, path, who)
            var i: i64 = 0
            while i < extras.len() { items.push(extras.get(i)); i += 1 }
        } else {
            items.push(web.FETCH_SCHEMA)
            items.push(web.SEARCH_SCHEMA)
            items.push(shells.OUTPUT_SCHEMA)
            items.push(shells.KILL_SCHEMA)
        }

        var sb = StringBuilder.new()
        sb.push_byte(91)
        var first = true
        var i: i64 = 0
        while i < items.len() {
            let raw = items.get(i)
            var keep = true
            let d = json.parse(raw)
            let nm = if d.is_valid() { d.obj_get_str(0, "name") } else { "" }
            if !self.scopes.allows(scope_id, nm) { keep = false }
            if keep {
                if !first { sb.push_byte(44) }
                first = false
                sb.push_str(raw)
            }
            i += 1
        }
        sb.push_byte(93)
        sb.finish()
    }

    pub fn estimate_input(mut self, scope_id: i64, path: store.EventList) -> i64 with fs.Read {
        let anc = context.anchored(path)
        if anc >= 0 { return anc }
        let sys_p = self.system_prompt_for(scope_id)
        let tools_j = self.active_tools_json(scope_id, path)
        let bc = context.build_messages_with_tokens(path)
        util.release(bc.json)
        context.tokens_of(str.len(sys_p) + str.len(tools_j)) + bc.tokens
    }

    // ---- Compaction ------------------------------------------------------------

    fn build_compaction_request(
        mut self,
        scope_id: i64,
        ti: i64,
        path: store.EventList,
        focus: str,
        mode: i64,
        estimate: i64,
        cap: i64,
    ) -> wire_common.LlmRequest with fs.Read {
        var instr = StringBuilder.new()
        instr.push_str(context.COMPACT_PROMPT)
        if str.len(focus) > 0 {
            instr.push_str("\nThe user asked the summary to focus on: " + focus)
        }
        let sid = util.str_clone(self.scopes.scopes[scope_id].sid)
        var first_bg = true
        var ci: i64 = 0
        while ci < self.children.len() {
            let c = self.children[ci]
            if c.active && c.background && c.state != CHILD_DONE && str.eq(c.parent_sid, sid) {
                if first_bg {
                    instr.push_str("\nBackground agents still running (list them in the summary; their reports will arrive later):")
                    first_bg = false
                }
                instr.push_str("\n- " + c.sid + " (" + c.agent + "): " + c.description)
            }
            ci += 1
        }
        let instr_s = instr.finish()
        let s = self.scopes.scopes[scope_id]

        var system = ""
        var msgs_json = "[]"
        var tools_json = "[]"
        var inp_est = estimate
        if mode == context.COMPACT_CACHED {
            let can_reuse = ti >= 0 && self.turns[ti].built_ev_count > 0 && self.turns[ti].built_ev_count == path.len()
            if can_reuse {
                system = if str.len(self.turns[ti].sys_prompt) > 0 { util.str_clone(self.turns[ti].sys_prompt) } else { self.system_prompt_for(scope_id) }
                msgs_json = self.turns[ti].msg_builder.snapshot_asking(instr_s)
                tools_json = if str.len(self.turns[ti].tools_json) > 0 { util.str_clone(self.turns[ti].tools_json) } else { self.active_tools_json(scope_id, path) }
            } else {
                system = self.system_prompt_for(scope_id)
                msgs_json = context.build_messages_asking(path, instr_s)
                tools_json = self.active_tools_json(scope_id, path)
            }
        } else {
            let vis = context.visible(path)
            var prev = ""
            if vis.has_compaction {
                let pay_text = path.payloads.get(vis.compaction) // named, so that Grace frees it
                let d = json.parse(pay_text)
                if d.is_valid() { prev = d.obj_get_str(0, "summary") }
            }
            let lim6 = (context.limit(self.cfg, s.model) * 6) / 10
            var budget = if lim6 < 120000 { lim6 } else { 120000 }
            if cap > 0 && cap < budget { budget = cap }
            let tr = context.transcript(prev, path, vis.start, vis.compaction, budget)
            let body = "<transcript>\n" + tr + "</transcript>\n\n" + instr_s
            msgs_json = "[{\"role\":\"user\",\"content\":[{\"type\":\"text\",\"text\":" + json_util.quote(body) + "}]}]"
            system = context.CONDENSED_SYSTEM
            inp_est = context.tokens_of(str.len(body) + str.len(system))
        }
        wire_common.LlmRequest {
            purpose: wire_common.PURPOSE_COMPACTION,
            system: system,
            messages_json: msgs_json,
            tools_json: tools_json,
            max_tokens: context.SUMMARY_MAX_TOKENS,
            model: catalog.clone_model(s.model),
            effort: context.compact_effort(s.effort),
            has_fast: true,
            fast: s.fast,
            cache_key: util.str_clone(s.cache_key),
            agent: util.str_clone(s.agent),
            session_id: sid,
            cancel: s.cancel.clone_token(),
            input_estimate: inp_est,
        }
    }

    fn turn_start_compaction(mut self, tid: i64, mode_in: i64) with fs.Read + fs.Write {
        let ti = self.find_turn_idx(tid)
        if ti < 0 || self.turns[ti].done { return }
        let sc = self.turns[ti].scope_id
        let sid = util.str_clone(self.scopes.scopes[sc].sid)
        if self.turns[ti].has_compact_only {
            let p = self.store.head_path(sid)
            let mj = context.build_messages(p)
            let d = json.parse(mj)
            if !d.is_valid() || d.node_len(0) == 0 {
                self.notice_for(sc, "nothing to compact yet")
                self.turn_finish(tid, "end_turn", "")
                return
            }
            let est = self.estimate_input(sc, p)
            store.release_events(self.turns[ti].path)
            self.turns[ti].path = p
            self.turns[ti].estimate = est
        }
        var m = mode_in
        let s_model = catalog.clone_model(self.scopes.scopes[sc].model)
        if m == context.COMPACT_CACHED && !context.fits(s_model, self.turns[ti].estimate + 2000, wire_common.output_limit(self.cfg, s_model, context.SUMMARY_MAX_TOKENS)) {
            m = context.COMPACT_CONDENSED
        }
        self.turns[ti].compact_mode = m
        let cap = self.turns[ti].rejected_tokens / 2
        let focus = if self.turns[ti].has_compact_only { util.str_clone(self.turns[ti].compact_only) } else { "" }
        let req = self.build_compaction_request(sc, ti, self.turns[ti].path, focus, m, self.turns[ti].estimate, cap)
        if self.turns[ti].has_compact_only {
            self.notice_for(sc, "compacting the conversation")
        } else {
            let suf = if m == context.COMPACT_CONDENSED { ", from a condensed transcript" } else { "" }
            self.notice_for(sc, "compacting context (about " + str.from_i64(self.turns[ti].estimate) + " input tokens" + suf + ")")
        }
        self.start_llm_request(tid, take req, false, engine_types.COMP_COMPACTION_DONE)
    }

    fn turn_compacted(mut self, tid: i64, res: wire_common.LlmResult) with fs.Read + fs.Write {
        let ti = self.find_turn_idx(tid)
        if ti < 0 || self.turns[ti].done { return }
        let sc = self.turns[ti].scope_id
        let summary = if str.len(res.err) == 0 { context.summary_text(res) } else { "" }
        if str.len(summary) == 0 {
            if self.scopes.scopes[sc].cancel.requested() || str.eq(res.err, "cancelled") {
                self.turn_finish(tid, "cancelled", "")
                return
            }
            if res.overflow && self.turns[ti].compact_mode == context.COMPACT_CACHED {
                self.notice_for(sc, "the summary request did not fit the context window either; summarizing a condensed transcript instead")
                self.turns[ti].rejected_tokens = context.tokens_of(res.request_bytes)
                self.turn_start_compaction(tid, context.COMPACT_CONDENSED)
                return
            }
            let why = if str.len(res.err) > 0 { res.err } else { "the model returned no summary" }
            self.notice_for(sc, "compaction failed: " + util.first_line(why, 300))
            if self.turns[ti].has_compact_only {
                self.turn_finish(tid, "error", why)
                return
            }
            self.turn_start_model(tid)
            return
        }

        add_turn_usage(mut self.turns[ti].total, engine_types.TurnResult {
            stop_reason: "", err: "", steps: 0,
            tokens_in: res.tokens_in, tokens_out: res.tokens_out, cache_read: res.cache_read, cost_usd: res.cost_usd,
        })
        let s = self.scopes.scopes[sc]
        let budget = if self.turns[ti].overflows > 0 { 0 } else { context.keep_budget(context.limit(self.cfg, s.model), self.turns[ti].estimate) }
        let vis = context.visible(self.turns[ti].path)
        let cut = context.choose_cut(self.turns[ti].path, vis.start, budget)
        let prev_pay = if vis.has_compaction { self.turns[ti].path.payloads.get(vis.compaction) } else { "" }
        let to_idx = if cut < self.turns[ti].path.len() { cut } else { self.turns[ti].path.len() }
        let carry = context.collect_carry(prev_pay, self.turns[ti].path, vis.start, to_idx, vis.compaction, s.cwd)
        let keep_from = if cut < self.turns[ti].path.len() { self.turns[ti].path.ids.get(cut) } else { "" }
        let mode_s = if self.turns[ti].compact_mode == context.COMPACT_CONDENSED { "condensed" } else { "cached" }

        var sb = StringBuilder.new()
        sb.push_str("{\"summary\":")
        json_util.push_quoted(mut sb, summary)
        sb.push_str(",\"keep_from\":")
        json_util.push_quoted(mut sb, keep_from)
        sb.push_str(",\"replaced_tokens\":" + str.from_i64(self.turns[ti].estimate))
        sb.push_str(",\"mode\":\"" + mode_s + "\"")
        sb.push_str(",\"user_messages\":" + json_util.strvec_to_json(carry.user_messages))
        sb.push_str(",\"files\":{\"read\":" + json_util.strvec_to_json(carry.read) + ",\"modified\":" + json_util.strvec_to_json(carry.modified) + "}")
        sb.push_str(",\"usage\":{\"input_tokens\":" + str.from_i64(res.tokens_in) + ",\"output_tokens\":" + str.from_i64(res.tokens_out))
        if res.cost_usd > 0.0 { sb.push_str(",\"cost_usd\":" + str.from_f64(res.cost_usd, 6)) }
        sb.push_str("}}")

        let ev = self.store.append(s.sid, "compaction", sb.finish(), "", res.tokens_in, res.tokens_out, false)
        let ev_ok = ev.found
        store.release_event(ev)
        if !ev_ok {
            let why = self.store.errmsg()
            self.notice_for(sc, "compaction failed: " + why)
            if self.turns[ti].has_compact_only { self.turn_finish(tid, "error", why); return }
            self.turn_start_model(tid)
            return
        }
        let replaced = self.turns[ti].estimate
        if self.turns[ti].has_compact_only {
            self.notice_for(sc, "compacted (about " + str.from_i64(replaced) + " input tokens summarized)")
            self.turn_finish(tid, "compacted", "")
            return
        }
        let prev_last = if self.turns[ti].path.len() > 0 { self.turns[ti].path.ids.get(self.turns[ti].path.len() - 1) } else { "" }
        let delta = self.store.path_since(s.sid, prev_last)
        if delta.connected {
            self.turns[ti].path.append_from(delta.events)
            store.release_events(delta.events)
        } else {
            store.release_events(self.turns[ti].path)
            self.turns[ti].path = delta.events
        }
        var mb = context.builder_for(self.turns[ti].path)
        let bc = mb.snapshot()
        let sys_p = if !self.turns[ti].sys_prompt_dirty && !(self.plane_started && (self.plane.prompts.len() > 0 || self.plane.mcp.servers.len() > 0)) && str.len(self.turns[ti].cached_sys_prompt) > 0 {
            util.str_clone(self.turns[ti].cached_sys_prompt)
        } else {
            self.system_prompt_for_cached(sc, self.turns[ti].cached_created_ns)
        }
        let tools_j = if !self.turns[ti].tools_json_dirty && !(self.plane_started && (self.plane.tools.len() > 0 || self.plane.mcp.servers.len() > 0)) && str.len(self.turns[ti].cached_tools_json) > 0 {
            util.str_clone(self.turns[ti].cached_tools_json)
        } else {
            self.active_tools_json(sc, self.turns[ti].path)
        }
        let anc = context.anchored(self.turns[ti].path)
        let e2 = if anc >= 0 { anc } else { context.tokens_of(str.len(sys_p) + str.len(tools_j)) + bc.tokens }
        self.turns[ti].msg_builder = take mb
        self.turns[ti].built_ev_count = self.turns[ti].path.len()
        util.release(self.turns[ti].built_last_id)
        self.turns[ti].built_last_id = if self.turns[ti].path.len() > 0 { self.turns[ti].path.ids.get(self.turns[ti].path.len() - 1) } else { "" }
        util.release(self.turns[ti].messages_json)
        self.turns[ti].messages_json = bc.json
        util.release(self.turns[ti].sys_prompt)
        self.turns[ti].sys_prompt = sys_p
        util.release(self.turns[ti].tools_json)
        self.turns[ti].tools_json = tools_j
        self.turns[ti].estimate = e2
        self.turns[ti].has_step_cache = true
        self.turn_start_model(tid)
    }

    // ---- Model Request & Response ----------------------------------------------

    fn start_llm_request(mut self, tid: i64, take req: wire_common.LlmRequest, stream_deltas: bool, comp_kind: i64) with fs.Read + fs.Write {
        if self.replay.active {
            let res = self.replay.complete(self.cfg, self.catalog, self.model, req)
            var c = engine_types.make_comp(comp_kind, tid, true, "", false)
            c.llm_res = res
            self.queue.push(take c)
            return
        }
        if self.mock.active && !self.mock.has_delay {
            let sink = if stream_deltas { self.stream_sink.for_turn(tid) } else { wire_common.StreamSink.noop() }
            let res = llm.mock_complete(self.mock, self.cfg, req, sink)
            wire_common.release_request(req)
            var c = engine_types.make_comp(comp_kind, tid, true, "", false)
            c.llm_res = res
            self.queue.push(take c)
            return
        }
        let env_c = util.clone_dict(self.env)
        let cfg_c = config.clone_config(self.cfg)
        let cat_c = catalog.clone_catalog(self.catalog)
        var secs_c = self.secrets.clone_handle()
        let mock_c = llm.clone_mock(self.mock)
        let sink = if stream_deltas { self.stream_sink.for_turn(tid) } else { wire_common.StreamSink.noop() }
        let q = self.queue.clone_handle()
        self.inflight += 1
        thread.spawn(move || {
            let res = llm.complete_stream(env_c, cfg_c, cat_c, mut secs_c, mock_c, req, sink)
            wire_common.release_request(req)
            var c = engine_types.make_comp(comp_kind, tid, true, "", true)
            c.llm_res = res
            q.push(take c)
            0
        }).detach()
    }

    fn turn_start_model(mut self, tid: i64) with fs.Read + fs.Write {
        let ti = self.find_turn_idx(tid)
        if ti < 0 || self.turns[ti].done { return }
        let sc = self.turns[ti].scope_id
        if !self.turns[ti].has_step_cache {
            util.release(self.turns[ti].messages_json)
            if self.turns[ti].built_ev_count > 0 && self.turns[ti].built_ev_count == self.turns[ti].path.len() {
                let bc = self.turns[ti].msg_builder.snapshot()
                self.turns[ti].messages_json = bc.json
                if str.len(self.turns[ti].sys_prompt) > 0 && str.len(self.turns[ti].tools_json) > 0 {
                    self.turns[ti].has_step_cache = true
                }
            } else {
                self.turns[ti].messages_json = context.build_messages(self.turns[ti].path)
            }
        }
        if self.plane_started {
            if self.plane.start_transform_messages(self.scopes.scopes[sc].sid, self.turns[ti].messages_json, tid) {
                return
            }
        }
        self.turn_send_model(tid)
    }

    fn turn_transformed(mut self, tid: i64, ok: bool, text: str) with fs.Read + fs.Write {
        let ti = self.find_turn_idx(tid)
        if ti < 0 || self.turns[ti].done { return }
        let sc = self.turns[ti].scope_id
        if !ok {
            self.notice_for(sc, "before_model hook failed (" + util.first_line(text, 200) + "); using the unmodified context")
        } else if str.len(text) > 0 {
            let d = json.parse(text)
            if d.is_valid() && d.root_kind() == json_util.J_OBJECT {
                let mi = d.obj_find(0, "messages")
                if mi >= 0 && d.node_kind(mi) == json_util.J_ARRAY && d.node_len(mi) > 0 {
                    util.release(self.turns[ti].messages_json)
                    self.turns[ti].messages_json = json_util.node_raw(d, mi)
                }
            }
        }
        self.turn_send_model(tid)
    }

    fn turn_send_model(mut self, tid: i64) with fs.Read + fs.Write {
        let ti = self.find_turn_idx(tid)
        if ti < 0 || self.turns[ti].done { return }
        let sc = self.turns[ti].scope_id
        let mid = util.new_id("m_")
        util.release(self.turns[ti].message_id)
        self.turns[ti].message_id = mid
        let use_cache = self.turns[ti].has_step_cache
        self.turns[ti].has_step_cache = false
        let sys_p = if use_cache { util.str_clone(self.turns[ti].sys_prompt) } else { self.system_prompt_for(sc) }
        let tools_j = if use_cache { util.str_clone(self.turns[ti].tools_json) } else { self.active_tools_json(sc, self.turns[ti].path) }
        let s = self.scopes.scopes[sc]
        let eff = if str.len(self.turns[ti].effort) > 0 { util.str_clone(self.turns[ti].effort) } else { util.str_clone(s.effort) }
        let req = wire_common.LlmRequest {
            purpose: wire_common.PURPOSE_TURN,
            system: sys_p,
            messages_json: util.str_clone(self.turns[ti].messages_json),
            tools_json: tools_j,
            max_tokens: self.turns[ti].max_tokens,
            model: catalog.clone_model(s.model),
            effort: eff,
            has_fast: true,
            fast: s.fast,
            cache_key: util.str_clone(s.cache_key),
            agent: util.str_clone(s.agent),
            session_id: util.str_clone(s.sid),
            cancel: s.cancel.clone_token(),
            input_estimate: self.turns[ti].estimate,
        }
        self.start_llm_request(tid, take req, true, engine_types.COMP_MODEL_DONE)
        // Building a request takes several times its size. Nothing needs that while the model answers.
        sys.release_memory()
    }

    fn record_assistant(mut self, scope_id: i64, res: wire_common.LlmResult, message_id: str) -> bool {
        let s = self.scopes.scopes[scope_id]
        var sb = StringBuilder.with_capacity(str.len(res.content_json) + 256)
        sb.push_str("{\"content\":")
        sb.push_str(if str.len(res.content_json) > 0 { res.content_json } else { "[]" })
        sb.push_str(",\"stop_reason\":")
        json_util.push_quoted(mut sb, res.stop_reason)
        sb.push_str(",\"model\":")
        json_util.push_quoted(mut sb, res.model)
        sb.push_str(",\"id\":")
        json_util.push_quoted(mut sb, res.id)
        sb.push_str(",\"message_id\":")
        json_util.push_quoted(mut sb, message_id)
        sb.push_str(",\"src\":")
        json_util.push_quoted(mut sb, s.model.src_str())
        sb.push_str(",\"usage\":{\"input_tokens\":" + str.from_i64(res.tokens_in) +
                    ",\"output_tokens\":" + str.from_i64(res.tokens_out) +
                    ",\"cache_read_input_tokens\":" + str.from_i64(res.cache_read) +
                    ",\"cache_creation_input_tokens\":" + str.from_i64(res.cache_write))
        if res.cost_usd > 0.0 { sb.push_str(",\"cost_usd\":" + str.from_f64(res.cost_usd, 6)) }
        sb.push_byte(125)
        let inv_keys = res.invalid_inputs.keys()
        if inv_keys.len() > 0 {
            sb.push_str(",\"invalid_inputs\":{")
            var i: i64 = 0
            while i < inv_keys.len() {
                if i > 0 { sb.push_byte(44) }
                let k = inv_keys.get(i)
                json_util.push_quoted(mut sb, k)
                sb.push_byte(58)
                json_util.push_quoted(mut sb, res.invalid_inputs.get(k))
                i += 1
            }
            sb.push_byte(125)
        }
        sb.push_byte(125)
        self.store.add(s.sid, "assistant", sb.finish(), "", res.tokens_in, res.tokens_out, false)
    }

    fn turn_output_cut(mut self, tid: i64, res: wire_common.LlmResult, had_calls: bool) {
        let ti = self.find_turn_idx(tid)
        if ti < 0 { return }
        let sc = self.turns[ti].scope_id
        let m = self.scopes.scopes[sc].model
        let before = wire_common.output_limit(self.cfg, m, self.turns[ti].max_tokens)
        if self.turns[ti].max_tokens == 0 && m.max_output > before {
            self.turns[ti].max_tokens = m.max_output
        }
        if had_calls {
            self.turns[ti].note = "Your previous response reached the output token limit in the middle of a tool call, so none of its tool calls ran. Re-issue them in smaller steps: split large file contents across several write or edit calls."
        } else if context.has_text_block(res.content_json) {
            self.turns[ti].note = "Your previous response was cut off by the output token limit. Continue exactly where it stopped, without repeating what you already wrote."
        } else {
            self.turns[ti].note = "Your previous response reached the output token limit while still reasoning, before any answer or tool call. Reason less and take one small, concrete step now."
            let cur_e = if str.len(self.turns[ti].effort) > 0 { self.turns[ti].effort }
                        else if str.len(self.scopes.scopes[sc].effort) > 0 { self.scopes.scopes[sc].effort }
                        else { self.cfg.effort }
            if m.reasoning {
                let low = lower_effort(cur_e)
                if str.len(low) > 0 { self.turns[ti].effort = low }
            }
        }
        let suf = if self.turns[ti].cutoffs >= MAX_CUTOFFS { "; stopping" } else { "; asking the model to continue" }
        self.notice_for(sc, "the response hit the output limit (" + str.from_i64(before) + " tokens)" + suf)
    }

    fn turn_model_done(mut self, tid: i64, res: wire_common.LlmResult) with fs.Read + fs.Write {
        let ti = self.find_turn_idx(tid)
        if ti < 0 || self.turns[ti].done { return }
        let sc = self.turns[ti].scope_id
        util.release(self.turns[ti].last_res_id)
        self.turns[ti].last_res_id = util.str_clone(res.id)

        if str.len(res.err) > 0 {
            if str.eq(res.err, "cancelled") || self.scopes.scopes[sc].cancel.requested() {
                self.turn_finish(tid, "cancelled", "")
                return
            }
            if res.overflow && self.turns[ti].overflows < 2 {
                self.turns[ti].overflows += 1
                self.turns[ti].rejected_tokens = context.tokens_of(res.request_bytes)
                self.notice_for(sc, "the request did not fit the model's context window (" + util.first_line(res.err, 200) + "); compacting and retrying")
                self.turn_start_compaction(tid, context.COMPACT_CONDENSED)
                return
            }
            let err = if res.overflow {
                res.err + " (the conversation still does not fit after compacting: rewind, or start a new session)"
            } else {
                util.str_clone(res.err)
            }
            var u = engine_types.empty_update(engine_types.UPD_ERROR)
            u.text = util.str_clone(err)
            u.is_error = true
            self.emit_for(sc, take u)
            self.turn_finish(tid, "error", err)
            return
        }

        if !self.record_assistant(sc, res, self.turns[ti].message_id) {
            self.turn_finish(tid, "error", self.store.errmsg())
            return
        }
        add_turn_usage(mut self.turns[ti].total, engine_types.TurnResult {
            stop_reason: "", err: "", steps: 0,
            tokens_in: res.tokens_in, tokens_out: res.tokens_out, cache_read: res.cache_read, cost_usd: res.cost_usd,
        })

        if str.eq(res.stop_reason, "refusal") {
            self.notice_for(sc, "the model declined this request (stop_reason: refusal)")
            self.turn_finish(tid, "refusal", "")
            return
        }
        if str.eq(res.stop_reason, "pause_turn") {
            self.turns[ti].step += 1
            self.turn_begin_step(tid)
            return
        }

        let uses = context.extract_tool_uses(res.content_json)
        let cut_off = str.eq(res.stop_reason, "max_tokens")
        if cut_off {
            self.turns[ti].cutoffs += 1
            self.turn_output_cut(tid, res, uses.len() > 0)
        } else {
            self.turns[ti].cutoffs = 0
        }

        if uses.len() == 0 {
            if self.turns[ti].wrap_up {
                let wr = util.str_clone(self.turns[ti].wrap_reason)
                self.turn_finish(tid, wr, "")
                return
            }
            if cut_off {
                if self.turns[ti].cutoffs >= MAX_CUTOFFS || self.turns[ti].step + 1 >= self.turns[ti].max_steps {
                    self.turn_finish(tid, "max_tokens", "")
                    return
                }
                self.turn_flush_note(tid)
                self.turns[ti].step += 1
                self.turn_begin_step(tid)
                return
            }
            if str.eq(res.stop_reason, "end_turn") && !context.has_text_block(res.content_json) &&
               !self.turns[ti].nudged_empty && self.turns[ti].step + 1 < self.turns[ti].max_steps {
                self.turns[ti].nudged_empty = true
                self.notice_for(sc, "the model returned an empty response; asking it to continue")
                self.turn_add_note(tid, "Your last response was empty. Continue with the task, or give your final answer.")
                self.turns[ti].step += 1
                self.turn_begin_step(tid)
                return
            }
            if str.eq(res.stop_reason, "end_turn") && self.any_hooks(config.HOOK_STOP) &&
               self.turns[ti].stop_continues < hooks.MAX_STOP_CONTINUES && self.turns[ti].step + 1 < self.turns[ti].max_steps {
                let s = self.scopes.scopes[sc]
                let last_msg = title.extract_text(res.content_json)
                let payload = "{\"event\":\"stop\",\"session_id\":" + json_util.quote(s.sid) +
                              ",\"agent\":" + json_util.quote(s.agent) +
                              ",\"stop_reason\":" + json_util.quote(res.stop_reason) +
                              ",\"last_message\":" + json_util.quote(last_msg) +
                              ",\"stop_hook_active\":" + (if self.turns[ti].stop_continues > 0 { "true" } else { "false" }) + "}"
                self.run_hooks(sc, config.HOOK_STOP, payload, "", HOOK_OWNER_TURN_STOP, tid)
                return
            }
            self.turn_finish(tid, res.stop_reason, "")
            return
        }

        // Build parallel tool slots with write-conflict ordering
        let cwd = util.str_clone(self.scopes.scopes[sc].cwd)
        var slots: Vec[ToolSlot] = Vec.new()
        var i: i64 = 0
        while i < uses.len() {
            let u = uses[i]
            var sl = ToolSlot {
                id: util.str_clone(u.id),
                name: util.str_clone(u.name),
                input_json: util.str_clone(u.input_json),
                access: coerce.Access { kind: coerce.ACC_NONE, path: "" },
                state: SLOT_WAITING,
                ran: false,
                result_json: "",
                direct_out: false,
                out_content: "",
                out_is_error: false,
                out_images: "",
                out_attachments: "",
                out_files: "",
                out_child: "",
                out_usage: "",
            }
            if res.invalid_inputs.contains(sl.id) {
                let raw_inv = res.invalid_inputs.get(sl.id)
                sl.result_json = "{\"content\":\"INVALID_JSON: the tool input could not be parsed (" + str.from_i64(str.len(raw_inv)) + " bytes received). Re-issue the call with valid JSON.\",\"is_error\":true}"
                sl.state = SLOT_DONE
            } else if cut_off {
                sl.result_json = "{\"content\":\"not executed: the response reached the output token limit before this tool call was complete. Re-issue it; split large content across several smaller calls.\",\"is_error\":true}"
                sl.state = SLOT_DONE
            } else if self.turns[ti].wrap_up {
                sl.result_json = if str.eq(self.turns[ti].wrap_reason, "max_steps") {
                    "{\"content\":\"not executed: the step budget is used up. Report now without tools.\",\"is_error\":true}"
                } else {
                    "{\"content\":\"not executed: no more tool calls are allowed in this turn. Report now without tools.\",\"is_error\":true}"
                }
                sl.state = SLOT_DONE
            } else {
                sl.access = coerce.access_of(self.env, cwd, sl.name, sl.input_json)
            }
            slots.push(take sl)
            i += 1
        }
        release_uses(uses)
        self.turns[ti].slots = take slots
        self.turn_pump_tools(tid)
    }

    fn turn_stopped(mut self, tid: i64, ans: hooks.HookAnswer) with fs.Read + fs.Write {
        let ti = self.find_turn_idx(tid)
        if ti < 0 || self.turns[ti].done { return }
        let sc = self.turns[ti].scope_id
        if str.len(ans.continue_msg) == 0 || self.scopes.scopes[sc].cancel.requested() {
            let why = if self.scopes.scopes[sc].cancel.requested() { "cancelled" } else { "end_turn" }
            self.turn_finish(tid, why, "")
            return
        }
        self.turns[ti].stop_continues += 1
        self.notice_for(sc, "a stop hook asked the agent to continue")
        let text = "<stop-hook-feedback>\n" + ans.continue_msg + "\n</stop-hook-feedback>\nAddress this, then finish."
        let payload = "{\"text\":" + json_util.quote(text) + ",\"source\":\"stop\"}"
        let _ = self.store.add(self.scopes.scopes[sc].sid, "context", payload, "", 0, 0, false)
        self.turns[ti].step += 1
        self.turn_begin_step(tid)
    }

    fn turn_slot_waits_on(self, ti: i64, idx: i64) -> bool {
        let target = self.turns[ti].slots[idx].access
        var i: i64 = 0
        while i < idx {
            if self.turns[ti].slots[i].state != SLOT_DONE && coerce.access_conflicts(self.turns[ti].slots[i].access, target) {
                return true
            }
            i += 1
        }
        false
    }

    fn turn_pump_tools(mut self, tid: i64) with fs.Read + fs.Write {
        let ti = self.find_turn_idx(tid)
        if ti < 0 || self.turns[ti].done { return }
        self.turns[ti].dispatching = true
        let max_conc: i64 = 6
        var started = true
        while started {
            started = false
            let ti_now = self.find_turn_idx(tid)
            if ti_now < 0 { return }
            let sc = self.turns[ti_now].scope_id
            let n = self.turns[ti_now].slots.len()
            var running: i64 = 0
            var search_running: i64 = 0
            var rj: i64 = 0
            while rj < n {
                if self.turns[ti_now].slots[rj].state == SLOT_RUNNING {
                    running += 1
                    let rn = self.turns[ti_now].slots[rj].name
                    if str.eq(rn, "glob") || str.eq(rn, "grep") { search_running += 1 }
                }
                rj += 1
            }
            var i: i64 = 0
            while i < n {
                if self.turns[ti_now].slots[i].state == SLOT_WAITING && !self.turn_slot_waits_on(ti_now, i) {
                    let sname = self.turns[ti_now].slots[i].name
                    let is_search = str.eq(sname, "glob") || str.eq(sname, "grep")
                    if self.scopes.scopes[sc].cancel.requested() {
                        self.turns[ti_now].slots[i].result_json = "{\"content\":\"not executed: the turn was cancelled\",\"is_error\":true}"
                        self.turns[ti_now].slots[i].state = SLOT_DONE
                    } else if running < max_conc && (!is_search || search_running < 2) {
                        self.turns[ti_now].slots[i].state = SLOT_RUNNING
                        self.turns[ti_now].slots[i].ran = true
                        let call_id = util.str_clone(self.turns[ti_now].slots[i].id)
                        let name = util.str_clone(self.turns[ti_now].slots[i].name)
                        let inp = util.str_clone(self.turns[ti_now].slots[i].input_json)
                        started = true
                        self.dispatch_start(sc, engine_types.ORIG_LOOP, call_id, name, inp, CALL_OWNER_TURN_SLOT, tid, i)
                        let ti_after = self.find_turn_idx(tid)
                        if ti_after >= 0 && i < self.turns[ti_after].slots.len() && self.turns[ti_after].slots[i].state == SLOT_RUNNING {
                            running += 1
                            if is_search { search_running += 1 }
                        }
                    }
                }
                i += 1
            }
        }
        let ti2 = self.find_turn_idx(tid)
        if ti2 < 0 { return }
        self.turns[ti2].dispatching = false
        var all_done = true
        var i: i64 = 0
        while i < self.turns[ti2].slots.len() {
            if self.turns[ti2].slots[i].state != SLOT_DONE { all_done = false; break }
            i += 1
        }
        if all_done { self.turn_tools_done(tid) }
    }

    fn turn_slot_done_direct(
        mut self, tid: i64, slot_idx: i64,
        content: str, is_error: bool, images: str, attachments: str, files: str, child: str, usage: str,
    ) with fs.Read + fs.Write {
        let ti = self.find_turn_idx(tid)
        if ti < 0 || slot_idx < 0 || slot_idx >= self.turns[ti].slots.len() { return }
        self.turns[ti].slots[slot_idx].direct_out = true
        self.turns[ti].slots[slot_idx].out_content = util.str_clone(content)
        self.turns[ti].slots[slot_idx].out_is_error = is_error
        self.turns[ti].slots[slot_idx].out_images = util.str_clone(images)
        self.turns[ti].slots[slot_idx].out_attachments = util.str_clone(attachments)
        self.turns[ti].slots[slot_idx].out_files = util.str_clone(files)
        self.turns[ti].slots[slot_idx].out_child = util.str_clone(child)
        self.turns[ti].slots[slot_idx].out_usage = util.str_clone(usage)
        self.turns[ti].slots[slot_idx].state = SLOT_DONE
        if !self.turns[ti].dispatching {
            self.turn_pump_tools(tid)
        }
    }

    fn turn_slot_done(mut self, tid: i64, slot_idx: i64, result_json: str) with fs.Read + fs.Write {
        let ti = self.find_turn_idx(tid)
        if ti < 0 || slot_idx < 0 || slot_idx >= self.turns[ti].slots.len() { return }
        self.turns[ti].slots[slot_idx].result_json = util.str_clone(result_json)
        self.turns[ti].slots[slot_idx].state = SLOT_DONE
        if !self.turns[ti].dispatching {
            self.turn_pump_tools(tid)
        }
    }

    fn turn_count_failure(mut self, ti: i64, name: str, input_json: str, failed: bool) -> i64 {
        if !failed && self.turns[ti].failures.len() == 0 { return 0 }
        let key = coerce.tool_call_key(name, input_json)
        if !failed {
            if self.turns[ti].failures.contains(key) { self.turns[ti].failures.set(key, "0") }
            return 0
        }
        let prev = if self.turns[ti].failures.contains(key) { str.parse_i64_or(self.turns[ti].failures.get(key), 0) } else { 0 }
        let next = prev + 1
        self.turns[ti].failures.set(key, str.from_i64(next))
        next
    }

    fn turn_tools_done(mut self, tid: i64) with fs.Read + fs.Write {
        let ti = self.find_turn_idx(tid)
        if ti < 0 || self.turns[ti].done { return }
        let sc = self.turns[ti].scope_id
        let sid = util.str_clone(self.scopes.scopes[sc].sid)
        var stuck: i64 = 0
        let n = self.turns[ti].slots.len()
        let n_blobs = self.turns[ti].pending_blob_hashes.len()
        let batched_tx = (n > 1 || n_blobs > 0) && self.store.begin_tx()
        if n_blobs > 0 {
            var bi: i64 = 0
            while bi < n_blobs {
                let bh = self.turns[ti].pending_blob_hashes.get(bi)
                let bd = self.turns[ti].pending_blob_data.get(bi)
                let _ = self.store.put_blob_with_hash(bh, Bytes.from_str(bd))
                bi += 1
            }
            self.turns[ti].pending_blob_hashes = StrVec.new()
            self.turns[ti].pending_blob_data = StrVec.new()
        }
        var i: i64 = 0
        while i < n {
            let sl_id = util.str_clone(self.turns[ti].slots[i].id)
            let sl_name = util.str_clone(self.turns[ti].slots[i].name)
            let sl_inp = util.str_clone(self.turns[ti].slots[i].input_json)
            let sl_ran = self.turns[ti].slots[i].ran
            var is_err = false
            var content = ""
            var ch = ""
            var usage_raw = ""
            var imgs_raw = ""
            var atts_raw = ""
            var files_raw = ""
            if self.turns[ti].slots[i].direct_out {
                is_err = self.turns[ti].slots[i].out_is_error
                content = self.turns[ti].slots[i].out_content
                ch = self.turns[ti].slots[i].out_child
                usage_raw = self.turns[ti].slots[i].out_usage
                imgs_raw = self.turns[ti].slots[i].out_images
                atts_raw = self.turns[ti].slots[i].out_attachments
                files_raw = self.turns[ti].slots[i].out_files
            } else {
                let sl_res = self.turns[ti].slots[i].result_json
                let doc = json.parse(sl_res)
                let ok_doc = doc.is_valid() && doc.root_kind() == json_util.J_OBJECT
                is_err = if ok_doc { json_util.obj_bool_or(doc, 0, "is_error", false) } else { false }
                content = if ok_doc { doc.obj_get_str(0, "content") } else { sl_res }
                if ok_doc {
                    ch = doc.obj_get_str(0, "child")
                    let ui = doc.obj_find(0, "usage")
                    if ui >= 0 { usage_raw = json_util.node_raw(doc, ui) }
                    let ii = doc.obj_find(0, "images")
                    if ii >= 0 && doc.node_kind(ii) == json_util.J_ARRAY && doc.node_len(ii) > 0 {
                        imgs_raw = json_util.node_raw(doc, ii)
                    }
                    let ai = doc.obj_find(0, "attachments")
                    if ai >= 0 && doc.node_kind(ai) == json_util.J_ARRAY && doc.node_len(ai) > 0 {
                        atts_raw = json_util.node_raw(doc, ai)
                    }
                    let fi = doc.obj_find(0, "files")
                    if fi >= 0 && doc.node_kind(fi) == json_util.J_ARRAY && doc.node_len(fi) > 0 {
                        files_raw = json_util.node_raw(doc, fi)
                    }
                }
            }
            if sl_ran {
                if str.eq(sl_name, "bash") || ((str.eq(sl_name, "write") || str.eq(sl_name, "edit")) && (str.contains(sl_inp, "AGENTS.md") || str.contains(sl_inp, "SKILL.md"))) {
                    self.turns[ti].sys_prompt_dirty = true
                }
                if str.eq(sl_name, "tool_search") || str.eq(sl_name, "bash") {
                    self.turns[ti].tools_json_dirty = true
                }
                let fail_n = self.turn_count_failure(ti, sl_name, sl_inp, is_err)
                if fail_n >= REPEAT_WARN {
                    content = content + "\n\n[oi] This exact call (same tool, same input) has now failed " +
                              str.from_i64(fail_n) +
                              " times this turn. Do not run it again unchanged: read the error, check your assumptions, and change approach."
                }
                if fail_n > stuck { stuck = fail_n }
            }
            var sb = StringBuilder.with_capacity(str.len(content) + 128)
            sb.push_str("{\"tool_use_id\":")
            json_util.push_quoted(mut sb, sl_id)
            sb.push_str(",\"name\":")
            json_util.push_quoted(mut sb, sl_name)
            sb.push_str(",\"content\":")
            json_util.push_quoted(mut sb, content)
            sb.push_str(",\"is_error\":" + (if is_err { "true" } else { "false" }))
            if str.len(ch) > 0 { sb.push_str(",\"child\":"); json_util.push_quoted(mut sb, ch) }
            if str.len(usage_raw) > 0 { sb.push_str(",\"usage\":" + usage_raw) }
            if str.len(imgs_raw) > 2 { sb.push_str(",\"images\":" + imgs_raw) }
            if str.len(atts_raw) > 2 { sb.push_str(",\"attachments\":" + atts_raw) }
            if str.len(files_raw) > 2 { sb.push_str(",\"files\":" + files_raw) }
            sb.push_byte(125)
            let record = sb.finish()
            let _ = self.store.add(sid, "tool_result", record, "", 0, 0, true)
            release_slot(self.turns[ti].slots[i])
            i += 1
        }
        self.turns[ti].slots = Vec.new()
        if batched_tx {
            let _ = self.store.commit_tx()
            sys.release_memory()
        }
        self.turn_flush_note(tid)
        if self.scopes.scopes[sc].cancel.requested() {
            self.turn_finish(tid, "cancelled", "")
            return
        }
        if self.turns[ti].wrap_up {
            let wr = util.str_clone(self.turns[ti].wrap_reason)
            self.turn_finish(tid, wr, "")
            return
        }
        if self.turns[ti].cutoffs >= MAX_CUTOFFS {
            self.turn_finish(tid, "max_tokens", "")
            return
        }
        if stuck >= REPEAT_STOP {
            self.notice_for(sc, "the same tool call failed " + str.from_i64(stuck) + " times this turn; stopping")
            if self.scopes.is_root(sc) {
                self.turn_finish(tid, "stuck", "the same tool call kept failing unchanged")
                return
            }
            self.turns[ti].wrap_up = true
            self.turns[ti].wrap_reason = "stuck"
            self.turn_add_note(tid, "You are repeating a tool call that keeps failing. Do not call any more tools. Write your final report now: what you found, what you changed, what failed (with the error), and what is unfinished.")
        }
        self.turns[ti].step += 1
        self.turn_begin_step(tid)
    }

    /// Marks a finished turn as no longer in use and frees its copies of the conversation.
    fn retire_turn(mut self, ti: i64) {
        self.turns[ti].active = false
        util.release(self.turns[ti].messages_json)
        util.release(self.turns[ti].sys_prompt)
        util.release(self.turns[ti].tools_json)
        util.release(self.turns[ti].cached_sys_prompt)
        util.release(self.turns[ti].cached_tools_json)
        self.turns[ti].messages_json = ""
        self.turns[ti].sys_prompt = ""
        self.turns[ti].tools_json = ""
        self.turns[ti].cached_sys_prompt = ""
        self.turns[ti].cached_tools_json = ""
        store.release_events(self.turns[ti].path)
        self.turns[ti].path = store.empty_event_list()
        self.turns[ti].msg_builder = context.MsgBuilder.new()
    }

    fn turn_finish(mut self, tid: i64, stop_reason: str, err: str) with fs.Read + fs.Write {
        let ti = self.find_turn_idx(tid)
        if ti < 0 || self.turns[ti].done { return }
        let sc = self.turns[ti].scope_id
        var r = clone_turn_result(self.turns[ti].total)
        r.stop_reason = util.str_clone(stop_reason)
        r.err = util.str_clone(err)
        let cap_steps = self.turns[ti].max_steps + (if self.turns[ti].wrap_up { 1 } else { 0 })
        r.steps = if self.turns[ti].step + 1 < cap_steps { self.turns[ti].step + 1 } else { cap_steps }
        if str.eq(stop_reason, "cancelled") && self.turns[ti].step == 0 && str.len(self.turns[ti].last_res_id) == 0 {
            r.steps = 0
        }
        self.turns[ti].result = clone_turn_result(r)
        self.turns[ti].done = true
        let child_id = self.turns[ti].child_id
        let auto_owned = self.turns[ti].auto_owned
        let sid = util.str_clone(self.scopes.scopes[sc].sid)

        if self.scopes.is_root(sc) {
            var u = engine_types.empty_update(engine_types.UPD_TURN_END)
            u.text = util.str_clone(r.stop_reason)
            u.is_error = str.len(r.err) > 0
            u.tokens_in = r.tokens_in
            u.tokens_out = r.tokens_out
            u.cost_usd = r.cost_usd
            self.emit_for(sc, take u)
            self.notify_hooks(sc, "turn_end", r.stop_reason)
        }
        if auto_owned {
            self.retire_turn(ti)
        }
        if child_id > 0 {
            self.retire_turn(ti)
            self.child_turn_done(child_id, r)
        }
        if str.len(sid) > 0 && !self.cancelled() {
            self.deliver_waiting_reports(sid)
        }
    }

    // ---- Tool Dispatch Pipeline ------------------------------------------------

    pub fn resolve_tool(mut self, name: str, who: engine_types.SessionRef) -> engine_types.ResolvedTool with fs.Read {
        if str.eq(name, "read") || str.eq(name, "grep") || str.eq(name, "glob") {
            return engine_types.ResolvedTool {
                kind: engine_types.TOOL_CORE, class: gate.CLASS_READ, name: util.str_clone(name),
                plugin_tool: -1, mcp_server: "", mcp_tool: "", taint: true, envelope: true,
            }
        }
        if str.eq(name, "write") || str.eq(name, "edit") {
            return engine_types.ResolvedTool {
                kind: engine_types.TOOL_CORE, class: gate.CLASS_WRITE, name: util.str_clone(name),
                plugin_tool: -1, mcp_server: "", mcp_tool: "", taint: false, envelope: true,
            }
        }
        if str.eq(name, "bash") {
            return engine_types.ResolvedTool {
                kind: engine_types.TOOL_CORE, class: gate.CLASS_SHELL, name: util.str_clone(name),
                plugin_tool: -1, mcp_server: "", mcp_tool: "", taint: true, envelope: true,
            }
        }
        if str.eq(name, "bash_output") {
            return engine_types.ResolvedTool {
                kind: engine_types.TOOL_CORE, class: gate.CLASS_META, name: util.str_clone(name),
                plugin_tool: -1, mcp_server: "", mcp_tool: "", taint: true, envelope: true,
            }
        }
        if str.eq(name, "bash_kill") {
            return engine_types.ResolvedTool {
                kind: engine_types.TOOL_CORE, class: gate.CLASS_META, name: util.str_clone(name),
                plugin_tool: -1, mcp_server: "", mcp_tool: "", taint: false, envelope: true,
            }
        }
        if str.eq(name, "web_fetch") || str.eq(name, "web_search") {
            return engine_types.ResolvedTool {
                kind: engine_types.TOOL_CORE, class: gate.CLASS_NET, name: util.str_clone(name),
                plugin_tool: -1, mcp_server: "", mcp_tool: "", taint: true, envelope: true,
            }
        }
        if str.eq(name, profiles.TOOL_NAME) {
            return engine_types.ResolvedTool {
                kind: engine_types.TOOL_AGENT, class: gate.CLASS_META, name: util.str_clone(name),
                plugin_tool: -1, mcp_server: "", mcp_tool: "", taint: true, envelope: false,
            }
        }
        if self.plane_started {
            return self.plane.resolve(self.env, self.cfg, name, who)
        }
        engine_types.ResolvedTool {
            kind: engine_types.TOOL_UNKNOWN, class: gate.CLASS_META, name: util.str_clone(name),
            plugin_tool: -1, mcp_server: "", mcp_tool: "", taint: false, envelope: false,
        }
    }

    pub fn tool_schema_for(mut self, name: str, who: engine_types.SessionRef) -> str with fs.Read {
        let builtin = coerce.builtin_input_schema(name, self.profiles, self.cfg.subagents, self.cfg.bash_timeout_ms)
        if str.len(builtin) > 0 { return builtin }
        if self.plane_started {
            return self.plane.tool_schema(self.env, self.cfg, mut self.store, name, who)
        }
        ""
    }

    fn dispatch_start(
        mut self,
        scope_id: i64,
        origin: i64,
        call_id: str,
        name: str,
        input_in: str,
        owner_kind: i64,
        owner_id: i64,
        owner_sub: i64,
    ) with fs.Read + fs.Write {
        let s = self.scopes.scopes[scope_id]
        let who = engine_types.SessionRef { sid: util.str_clone(s.sid), cwd: util.str_clone(s.cwd) }
        var input_json = util.str_clone(input_in)
        if str.len(input_json) > 2 && coerce.needs_builtin_coerce(name, input_json) {
            let schema = self.tool_schema_for(name, who)
            if str.len(schema) > 0 {
                let cr = coerce.coerce_input(schema, input_json)
                if cr.changed { input_json = cr.json_str }
            }
        }
        let pid = self.alloc_id()
        let resolved = self.resolve_tool(name, who)
        self.calls.push(PendingCall {
            id: pid,
            active: true,
            scope_id: scope_id,
            origin: origin,
            call_id: util.str_clone(call_id),
            tool: resolved,
            input_json: input_json,
            ran: false,
            suggested: StrVec.new(),
            summary: "",
            after_review: false,
            owner_kind: owner_kind,
            owner_id: owner_id,
            owner_sub: owner_sub,
            out_content: "",
            out_is_error: false,
            out_images: "",
            out_attachments: "",
            out_files: "",
            out_footer: "",
            out_has_meta: false,
            out_child: "",
            out_agent: "",
            out_usage: "",
        })
        if self.any_hooks(config.HOOK_BEFORE_TOOL) {
            let ci = self.find_call_idx(pid)
            let parent_sid = if s.parent_id >= 0 { util.str_clone(self.scopes.scopes[s.parent_id].sid) } else { "" }
            var sb = StringBuilder.new()
            sb.push_str("{\"event\":\"before_tool\",\"name\":")
            json_util.push_quoted(mut sb, name)
            sb.push_str(",\"input\":")
            sb.push_str(if str.len(self.calls[ci].input_json) > 0 { self.calls[ci].input_json } else { "{}" })
            sb.push_str(",\"origin\":")
            json_util.push_quoted(mut sb, engine_types.origin_name(origin))
            sb.push_str(",\"session_id\":")
            json_util.push_quoted(mut sb, s.sid)
            sb.push_str(",\"agent\":")
            json_util.push_quoted(mut sb, s.agent)
            sb.push_str(",\"depth\":" + str.from_i64(s.depth))
            sb.push_str(",\"parent_session_id\":")
            json_util.push_quoted(mut sb, parent_sid)
            sb.push_byte(125)
            self.run_hooks(scope_id, config.HOOK_BEFORE_TOOL, sb.finish(), name, HOOK_OWNER_CALL_BEFORE, pid)
            return
        }
        self.dispatch_start_gated(pid, "")
    }

    fn dispatch_before_done(mut self, pid: i64, ans: hooks.HookAnswer) with fs.Read + fs.Write {
        let ci = self.find_call_idx(pid)
        if ci < 0 { return }
        if str.len(ans.deny) > 0 {
            let why = if str.starts_with(ans.deny, "before_tool hook failed") {
                ans.deny
            } else {
                "blocked by hook policy: " + ans.deny
            }
            self.dispatch_start_gated(pid, why)
            return
        }
        if ans.has_input && str.len(ans.input_json) > 0 {
            self.calls[ci].input_json = util.str_clone(ans.input_json)
        }
        self.dispatch_start_gated(pid, "")
    }

    fn dispatch_start_gated(mut self, pid: i64, deny_reason: str) with fs.Read + fs.Write {
        let ci = self.find_call_idx(pid)
        if ci < 0 { return }
        let sc = self.calls[ci].scope_id
        let origin = self.calls[ci].origin
        let call_id = util.str_clone(self.calls[ci].call_id)
        let tkind = self.calls[ci].tool.kind
        let tclass = self.calls[ci].tool.class
        let tname = util.str_clone(self.calls[ci].tool.name)
        let inp = util.str_clone(self.calls[ci].input_json)

        if self.replay.active {
            if !(self.replay.deep && tkind == engine_types.TOOL_AGENT && origin == engine_types.ORIG_LOOP && str.len(deny_reason) == 0) {
                let r = self.replay.tool_result(self.scopes.scopes[sc].sid, origin == engine_types.ORIG_LOOP, call_id, deny_reason)
                self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, r.ok, r.text, false))
                return
            }
        }
        if tkind == engine_types.TOOL_UNKNOWN {
            let suf = if self.plane_started { "; use tool_search to discover more" } else { "" }
            let msg = "unknown tool \"" + tname + "\". Built-in tools: read, write, edit, bash, grep, glob" + suf
            self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, false, msg, false))
            return
        }
        if !self.scopes.allows(sc, tname) {
            let ag = self.scopes.scopes[sc].agent
            let msg = "\"" + tname + "\" is not available to the " + (if str.len(ag) > 0 { ag } else { "current" }) + " agent"
            self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, false, msg, false))
            return
        }
        let idoc = json.parse(inp)
        if !idoc.is_valid() || idoc.root_kind() != json_util.J_OBJECT {
            self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, false, "tool input must be a JSON object", false))
            return
        }

        var v = gate.check(self.cfg, self.env, self.self_exe, self.scopes, sc, tclass, tname, inp)
        if str.len(deny_reason) > 0 {
            v = gate.Verdict { decision: gate.DEC_DENY, reason: util.str_clone(deny_reason), summary: "", suggest: StrVec.new() }
        }
        if v.decision == gate.DEC_ASK || v.decision == gate.DEC_REVIEW {
            self.calls[ci].summary = util.str_clone(v.summary)
            self.calls[ci].suggested = util.clone_strvec(v.suggest)
            if v.decision == gate.DEC_REVIEW {
                self.dispatch_start_review(pid)
                return
            }
            self.dispatch_ask_user(pid)
            return
        }
        self.dispatch_proceed(pid, v.decision == gate.DEC_ALLOW, v.reason)
    }

    fn dispatch_start_review(mut self, pid: i64) with fs.Read + fs.Write {
        let ci = self.find_call_idx(pid)
        if ci < 0 { return }
        let sc = self.calls[ci].scope_id
        let tname = util.str_clone(self.calls[ci].tool.name)
        let inp = util.str_clone(self.calls[ci].input_json)
        let call_id = util.str_clone(self.calls[ci].call_id)
        let s = self.scopes.scopes[sc]
        let rev_model = reviewer.pick_model(self.cfg, self.catalog, s.model)
        if !rev_model.found {
            var c = engine_types.make_comp(engine_types.COMP_REVIEW_DONE, pid, true, "unknown auto_mode.model \"" + self.cfg.auto_mode_model + "\"", false)
            c.sub_kind = reviewer.VERDICT_UNAVAILABLE
            self.queue.push(take c)
            return
        }
        let transcript = reviewer.build_transcript(mut self.store, self.scopes, sc, tname, inp, call_id)
        let sys_p = reviewer.build_system_prompt(self.cfg, self.scopes, sc, self.self_exe)
        let env_c = util.clone_dict(self.env)
        let cfg_c = config.clone_config(self.cfg)
        let cat_c = catalog.clone_catalog(self.catalog)
        var secs_c = self.secrets.clone_handle()
        let mock_c = llm.clone_mock(self.mock)
        let sid_c = util.str_clone(s.sid)
        let cancel_c = s.cancel.clone_token()
        let q = self.queue.clone_handle()
        self.inflight += 1
        thread.spawn(move || {
            let v = reviewer.run_review(env_c, cfg_c, cat_c, mut secs_c, mock_c, sys_p, transcript, rev_model, sid_c, cancel_c)
            var c = engine_types.make_comp(engine_types.COMP_REVIEW_DONE, pid, true, v.reason, true)
            c.sub_kind = v.kind
            c.n1 = v.tokens_in
            c.n2 = v.tokens_out
            c.n3 = v.cache_read
            c.f1 = v.cost_usd
            q.push(take c)
            0
        }).detach()
    }

    fn dispatch_reviewed(mut self, pid: i64, v: reviewer.ReviewVerdict) with fs.Read + fs.Write {
        let ci = self.find_call_idx(pid)
        if ci < 0 { return }
        let sc = self.calls[ci].scope_id
        let root_id = self.scopes.root_id(sc)
        // Add reviewer cost to running turn if any
        let ti = self.turn_idx_of_scope(sc)
        if ti >= 0 {
            add_turn_usage(mut self.turns[ti].total, engine_types.TurnResult {
                stop_reason: "", err: "", steps: 0,
                tokens_in: v.tokens_in, tokens_out: v.tokens_out, cache_read: v.cache_read, cost_usd: v.cost_usd,
            })
        }
        if v.kind == reviewer.VERDICT_ALLOW {
            self.scopes.scopes[root_id].review_blocks_row = 0
            self.dispatch_proceed(pid, true, "")
            return
        }
        if v.kind == reviewer.VERDICT_BLOCK {
            self.scopes.scopes[root_id].review_blocks_row += 1
            self.scopes.scopes[root_id].review_blocks_total += 1
            let row = self.scopes.scopes[root_id].review_blocks_row
            let tot = self.scopes.scopes[root_id].review_blocks_total
            let summ = util.str_clone(self.calls[ci].summary)
            self.notice_for(sc, "auto mode blocked " + util.first_line(summ, 120) + ": " + util.first_line(v.reason, 200))
            if row >= reviewer.MAX_BLOCKS_IN_ROW || tot >= reviewer.MAX_BLOCKS_TOTAL {
                self.notice_for(sc, "auto mode blocked " + str.from_i64(row) + " calls in a row (" + str.from_i64(tot) + " this session): asking you instead")
                self.calls[ci].after_review = true
                self.dispatch_ask_user(pid)
                return
            }
            let msg = reviewer.BLOCKED_PREFIX + v.reason + ". Do not try to get around this block; find a safer way, or ask the user to run or approve it."
            self.dispatch_proceed(pid, false, msg)
            return
        }
        self.notice_for(sc, "auto-mode review unavailable (" + util.first_line(v.reason, 200) + "): asking you instead")
        self.calls[ci].after_review = true
        self.dispatch_ask_user(pid)
    }

    fn dispatch_ask_user(mut self, pid: i64) with fs.Read + fs.Write {
        let ci = self.find_call_idx(pid)
        if ci < 0 { return }
        let sc = self.calls[ci].scope_id
        let tname = util.str_clone(self.calls[ci].tool.name)
        let tclass = self.calls[ci].tool.class
        let inp = util.str_clone(self.calls[ci].input_json)
        let call_id = util.str_clone(self.calls[ci].call_id)
        let summary = util.str_clone(self.calls[ci].summary)
        let suggested = util.clone_strvec(self.calls[ci].suggested)
        var command = ""
        if tclass == gate.CLASS_SHELL {
            let d = json.parse(inp)
            if d.is_valid() { command = d.obj_get_str(0, "command") }
        }
        let preview_diff = if tclass == gate.CLASS_WRITE {
            coerce.approval_diff(self.env, self.scopes.scopes[sc].cwd, tname, inp)
        } else { "" }
        self.notify_hooks(sc, "approval", summary)
        self.request_approval(sc, tname, summary, call_id, command, preview_diff, suggested, ASK_OWNER_CALL, pid)
    }

    fn dispatch_approved(mut self, pid: i64, ans: str) with fs.Read + fs.Write {
        let ci = self.find_call_idx(pid)
        if ci < 0 { return }
        let sc = self.calls[ci].scope_id
        let yes = str.eq(ans, "yes") || str.eq(ans, "always")
        if yes && self.calls[ci].after_review {
            let root_id = self.scopes.root_id(sc)
            self.scopes.scopes[root_id].review_blocks_row = 0
        }
        if str.eq(ans, "always") {
            let cwd = util.str_clone(self.scopes.scopes[sc].cwd)
            let sg = util.clone_strvec(self.calls[ci].suggested)
            self.allow_always(cwd, sg)
            self.dispatch_proceed(pid, true, "")
            return
        }
        if yes {
            self.dispatch_proceed(pid, true, "")
            return
        }
        if str.eq(ans, "none") {
            let msg = if self.calls[ci].after_review {
                "auto mode held this call back and no interactive client is attached to approve it"
            } else {
                "this call needs approval but no interactive client is attached (use --yes for auto mode, or --yolo to approve every call)"
            }
            self.dispatch_proceed(pid, false, msg)
            return
        }
        let why = if self.scopes.scopes[sc].cancel.requested() { "cancelled" } else { "the user denied this call" }
        self.dispatch_proceed(pid, false, why)
    }

    fn dispatch_proceed(mut self, pid: i64, allow: bool, reason: str) with fs.Read + fs.Write {
        let ci = self.find_call_idx(pid)
        if ci < 0 { return }
        let sc = self.calls[ci].scope_id
        let call_id = util.str_clone(self.calls[ci].call_id)
        let tname = util.str_clone(self.calls[ci].tool.name)
        let tkind = self.calls[ci].tool.kind
        let inp = util.str_clone(self.calls[ci].input_json)

        var u = engine_types.empty_update(engine_types.UPD_TOOL_CALL)
        u.tool_id = call_id
        u.tool_name = util.str_clone(tname)
        u.text = coerce.preview(tname, inp)
        u.raw = util.str_clone(inp)
        self.emit_for(sc, take u)

        if !allow {
            self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, false, "permission denied: " + reason, false))
            return
        }
        self.calls[ci].ran = true

        if tkind == engine_types.TOOL_CORE {
            self.dispatch_start_core(pid)
        } else if tkind == engine_types.TOOL_AGENT {
            self.start_agent(pid)
        } else if tkind == engine_types.TOOL_META || tkind == engine_types.TOOL_PLUGIN || tkind == engine_types.TOOL_MCP {
            self.start_plane_tool(pid)
        } else {
            self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, false, "tool plane not available", false))
        }
    }

    fn shell_argv_for(self, scope_id: i64, input_json: str, cmd: str) -> StrVec with fs.Read {
        let doc = json.parse(input_json)
        let extra = if doc.is_valid() {
            gate.extra_write_roots(self.cfg, self.env, self.scopes, scope_id, doc, 0)
        } else { StrVec.new() }
        let sh_argv = platform.shell_argv(self.env, cmd)
        let roots = self.scopes.write_roots(self.cfg, self.env, scope_id)
        let net = self.scopes.network(self.cfg, scope_id)
        let nar = self.scopes.roots_narrowed(scope_id)
        sandbox.wrap_argv(self.self_exe, self.cfg.sandbox, self.env, roots, extra, net, nar, sh_argv)
    }

    fn dispatch_start_core(mut self, pid: i64) with fs.Read + fs.Write {
        let ci = self.find_call_idx(pid)
        if ci < 0 { return }
        let sc = self.calls[ci].scope_id
        let name = util.str_clone(self.calls[ci].tool.name)
        let inp = util.str_clone(self.calls[ci].input_json)
        let cwd = util.str_clone(self.scopes.scopes[sc].cwd)
        let root_id = self.scopes.root_id(sc)
        let owner_sid = util.str_clone(self.scopes.scopes[root_id].sid)
        let cur_sid = util.str_clone(self.scopes.scopes[sc].sid)

        if str.eq(name, "bash") {
            let doc = json.parse(inp)
            if doc.is_valid() && json_util.obj_bool_or(doc, 0, "run_in_background", false) {
                let cmd = doc.obj_get_str(0, "command")
                let argv = self.shell_argv_for(sc, inp, cmd)
                self.ensure_child_env()
                let out = self.shells.start(owner_sid, cmd, argv, cwd, self.child_env)
                if !out.is_error && str.len(cur_sid) > 0 {
                    let _ = self.store.add(cur_sid, "tools_activated", "{\"names\":[\"bash_kill\",\"bash_output\"]}", "", 0, 0, false)
                }
                let env_json = coerce.envelope_result(out)
                self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, !out.is_error, env_json, false))
                return
            }
        }
        if str.eq(name, "bash_output") {
            let out = self.shells.output(owner_sid, inp)
            let env_json = coerce.envelope_result(out)
            self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, !out.is_error, env_json, false))
            return
        }
        if str.eq(name, "bash_kill") {
            let out = self.shells.kill(owner_sid, inp)
            let env_json = coerce.envelope_result(out)
            self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, !out.is_error, env_json, false))
            return
        }

        // Fast synchronous path for local filesystem tools (zero env Dict cloning, zero pthread spawn,
        // zero envelope JSON + base64 round-trip!)
        if str.eq(name, "read") || str.eq(name, "write") || str.eq(name, "edit") {
            let te = tools.ToolEnv { env: self.env, cwd: cwd }
            let out = if str.eq(name, "read") {
                tools.read_tool(te, inp)
            } else if str.eq(name, "write") {
                tools.write_tool(te, inp)
            } else {
                tools.edit_tool(te, inp)
            }
            self.dispatch_finish_output(pid, out)
            tools.release_output(out)
            return
        }
        if (str.eq(name, "grep") || str.eq(name, "glob")) && !self.async_asker && self.running_turns() <= 1 && self.active_children_count() == 0 {
            let search_perms = self.cfg.permissions.search_limits(self.env, cwd)
            let se = search.SearchEnv { env: self.env, cwd: cwd, real_cwd: util.canonical_path(self.env, "/", cwd), cancel: self.scopes.scopes[sc].cancel.clone_token(), perms: search_perms, tool: name }
            let out = if str.eq(name, "grep") { search.grep_tool(se, inp) } else { search.glob_tool(se, inp) }
            self.dispatch_finish_output(pid, out)
            tools.release_output(out)
            return
        }

        // Prepare worker inputs on main thread
        let env_c = util.clone_dict(self.env)
        var child_env_c = Dict.new()
        let cancel_c = self.scopes.scopes[sc].cancel.clone_token()
        var bash_argv = StrVec.new()
        var bash_timeout: i64 = self.cfg.bash_timeout_ms
        if str.eq(name, "bash") {
            self.ensure_child_env()
            child_env_c = util.clone_dict(self.child_env)
            let doc = json.parse(inp)
            let cmd = if doc.is_valid() { doc.obj_get_str(0, "command") } else { "" }
            bash_argv = self.shell_argv_for(sc, inp, cmd)
            var t = if doc.is_valid() { json_util.obj_i64_or(doc, 0, "timeout_ms", self.cfg.bash_timeout_ms) } else { self.cfg.bash_timeout_ms }
            if t < 1000 { t = 1000 }
            if t > 1800000 { t = 1800000 }
            bash_timeout = t
        }
        var search_perms = rules.RuleSet.new()
        if str.eq(name, "grep") || str.eq(name, "glob") {
            search_perms = self.cfg.permissions.search_limits(self.env, cwd)
        }
        let trusted_hosts = if str.eq(name, "web_fetch") || str.eq(name, "web_search") {
            self.cfg.permissions.trusted_hosts()
        } else { StrVec.new() }
        let net_on = self.scopes.network(self.cfg, sc)
        let allow_priv = self.cfg.web_fetch_allow_private_dns
        let is_web_search = str.eq(name, "web_search")
        let ws_backend = if is_web_search { web_search_backend_from_name(self.cfg.web_search_provider) } else { 0 }
        let ws_url = if is_web_search { util.str_clone(self.cfg.web_search_url) } else { "" }
        let ws_ke = if is_web_search { util.str_clone(self.cfg.web_search_key_env) } else { "" }
        let ws_kk = if is_web_search { util.str_clone(self.cfg.web_search_key_keychain) } else { "" }
        let q = self.queue.clone_handle()
        self.inflight += 1
        thread.spawn(move || {
            let out = run_core_tool_worker(
                name, inp, env_c, child_env_c, cwd, cancel_c,
                bash_argv, bash_timeout, search_perms,
                net_on, trusted_hosts, allow_priv, ws_backend, ws_url, ws_ke, ws_kk,
            )
            if out.images.len() == 0 && out.attachments.len() == 0 && !out.change.valid {
                var c = engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, !out.is_error, out.content, true)
                c.sub_kind = 1
                q.push(take c)
            } else {
                let env_json = coerce.envelope_result(out)
                q.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, !out.is_error, env_json, true))
            }
            tools.release_output(out)
            sys.release_memory()
            0
        }).detach()
    }

    fn record_direct_change(mut self, ci: i64, cwd: str, ch: tools.FileChange) -> str {
        if !ch.valid || str.len(ch.path) == 0 { return "" }
        let max_snap: i64 = 16 * 1024 * 1024
        if str.len(ch.after) > max_snap || (ch.had_before && str.len(ch.before) > max_snap) { return "" }
        let ah = store.hash_of_str(ch.after)
        let bh = if ch.had_before { store.hash_of_str(ch.before) } else { "" }
        let defer_ti = if self.calls[ci].owner_kind == CALL_OWNER_TURN_SLOT { self.find_turn_idx(self.calls[ci].owner_id) } else { -1 }
        if defer_ti >= 0 {
            if !util.strvec_contains(self.turns[defer_ti].pending_blob_hashes, ah) {
                self.turns[defer_ti].pending_blob_hashes.push(ah)
                self.turns[defer_ti].pending_blob_data.push(ch.after)
            }
            if ch.had_before && !util.strvec_contains(self.turns[defer_ti].pending_blob_hashes, bh) {
                self.turns[defer_ti].pending_blob_hashes.push(bh)
                self.turns[defer_ti].pending_blob_data.push(ch.before)
            }
        } else {
            let tx = ch.had_before && self.store.begin_tx()
            let _ = self.store.put_blob_with_hash(ah, Bytes.from_str(ch.after))
            if ch.had_before {
                let _ = self.store.put_blob_with_hash(bh, Bytes.from_str(ch.before))
            }
            if tx { let _ = self.store.commit_tx() }
        }
        let rel = util.rel_to_cwd(cwd, ch.path)
        var sb = StringBuilder.new()
        sb.push_str("[{\"path\":")
        json_util.push_quoted(mut sb, ch.path)
        sb.push_str(",\"after\":")
        json_util.push_quoted(mut sb, ah)
        if str.len(rel) < str.len(ch.path) {
            sb.push_str(",\"rel\":")
            json_util.push_quoted(mut sb, rel)
        }
        sb.push_str(",\"before\":")
        if ch.had_before { json_util.push_quoted(mut sb, bh) } else { sb.push_str("null") }
        sb.push_str("}]")
        sb.finish()
    }

    fn dispatch_finish_plain(mut self, pid: i64, ok: bool, text: str) with fs.Read + fs.Write {
        let ci = self.find_call_idx(pid)
        if ci < 0 { return }
        let sc = self.calls[ci].scope_id
        let tname = util.str_clone(self.calls[ci].tool.name)
        self.calls[ci].out_content = util.str_clone(text)
        self.calls[ci].out_is_error = !ok
        self.calls[ci].out_images = ""
        self.calls[ci].out_attachments = ""
        self.calls[ci].out_files = ""
        self.calls[ci].out_footer = ""
        self.calls[ci].out_has_meta = false
        self.calls[ci].out_child = ""
        self.calls[ci].out_agent = ""
        self.calls[ci].out_usage = ""

        if self.any_hooks(config.HOOK_AFTER_TOOL) {
            let s = self.scopes.scopes[sc]
            let trunc = util.truncate_middle(self.calls[ci].out_content, 65536)
            var sb = StringBuilder.new()
            sb.push_str("{\"event\":\"after_tool\",\"name\":")
            json_util.push_quoted(mut sb, tname)
            sb.push_str(",\"input\":")
            sb.push_str(if str.len(self.calls[ci].input_json) > 0 { self.calls[ci].input_json } else { "{}" })
            sb.push_str(",\"content\":")
            json_util.push_quoted(mut sb, trunc)
            sb.push_str(",\"is_error\":" + (if !ok { "true" } else { "false" }))
            sb.push_str(",\"origin\":")
            json_util.push_quoted(mut sb, engine_types.origin_name(self.calls[ci].origin))
            sb.push_str(",\"session_id\":")
            json_util.push_quoted(mut sb, s.sid)
            sb.push_str(",\"agent\":")
            json_util.push_quoted(mut sb, s.agent)
            sb.push_byte(125)
            self.run_hooks(sc, config.HOOK_AFTER_TOOL, sb.finish(), tname, HOOK_OWNER_CALL_AFTER, pid)
            return
        }
        self.dispatch_deliver(pid)
    }

    fn dispatch_finish_output(mut self, pid: i64, out: tools.ToolOutput) with fs.Read + fs.Write {
        let ci = self.find_call_idx(pid)
        if ci < 0 { return }
        let sc = self.calls[ci].scope_id
        let cwd = util.str_clone(self.scopes.scopes[sc].cwd)
        let tname = util.str_clone(self.calls[ci].tool.name)

        var images = ""
        if out.images.len() > 0 {
            var isb = StringBuilder.new()
            isb.push_byte(91)
            var ii: i64 = 0
            while ii < out.images.len() {
                if ii > 0 { isb.push_byte(44) }
                isb.push_str("{\"media_type\":")
                json_util.push_quoted(mut isb, out.images[ii].media_type)
                isb.push_str(",\"data\":")
                json_util.push_quoted(mut isb, out.images[ii].data)
                isb.push_byte(125)
                ii += 1
            }
            isb.push_byte(93)
            images = isb.finish()
        }
        var attachments = ""
        if out.attachments.len() > 0 {
            var asb = StringBuilder.new()
            asb.push_byte(91)
            var ai: i64 = 0
            while ai < out.attachments.len() {
                if ai > 0 { asb.push_byte(44) }
                asb.push_str("{\"media_type\":")
                json_util.push_quoted(mut asb, out.attachments[ai].media_type)
                asb.push_str(",\"data\":")
                json_util.push_quoted(mut asb, out.attachments[ai].data)
                if str.len(out.attachments[ai].name) > 0 {
                    asb.push_str(",\"name\":")
                    json_util.push_quoted(mut asb, out.attachments[ai].name)
                }
                asb.push_byte(125)
                ai += 1
            }
            asb.push_byte(93)
            attachments = asb.finish()
        }
        let files = if out.change.valid { self.record_direct_change(ci, cwd, out.change) } else { "" }

        self.calls[ci].out_content = util.str_clone(out.content)
        self.calls[ci].out_is_error = out.is_error
        self.calls[ci].out_images = images
        self.calls[ci].out_attachments = attachments
        self.calls[ci].out_files = files
        self.calls[ci].out_footer = ""
        self.calls[ci].out_has_meta = false
        self.calls[ci].out_child = ""
        self.calls[ci].out_agent = ""
        self.calls[ci].out_usage = ""

        if self.any_hooks(config.HOOK_AFTER_TOOL) {
            let s = self.scopes.scopes[sc]
            let trunc = util.truncate_middle(self.calls[ci].out_content, 65536)
            var sb = StringBuilder.new()
            sb.push_str("{\"event\":\"after_tool\",\"name\":")
            json_util.push_quoted(mut sb, tname)
            sb.push_str(",\"input\":")
            sb.push_str(if str.len(self.calls[ci].input_json) > 0 { self.calls[ci].input_json } else { "{}" })
            sb.push_str(",\"content\":")
            json_util.push_quoted(mut sb, trunc)
            sb.push_str(",\"is_error\":" + (if out.is_error { "true" } else { "false" }))
            sb.push_str(",\"origin\":")
            json_util.push_quoted(mut sb, engine_types.origin_name(self.calls[ci].origin))
            sb.push_str(",\"session_id\":")
            json_util.push_quoted(mut sb, s.sid)
            sb.push_str(",\"agent\":")
            json_util.push_quoted(mut sb, s.agent)
            sb.push_byte(125)
            self.run_hooks(sc, config.HOOK_AFTER_TOOL, sb.finish(), tname, HOOK_OWNER_CALL_AFTER, pid)
            return
        }
        self.dispatch_deliver(pid)
    }

    fn record_file_change(mut self, cwd: str, doc: json.JsonDoc, ch_idx: i64) -> str {
        if ch_idx < 0 || doc.node_kind(ch_idx) != json_util.J_OBJECT { return "" }
        let path_in = doc.obj_get_str(ch_idx, "path")
        if str.len(path_in) == 0 || json_util.obj_bool_or(doc, ch_idx, "too_large", false) { return "" }
        let after_b64 = doc.obj_get_str(ch_idx, "after")
        let after_bytes = enc.base64_decode(after_b64)
        let bi = doc.obj_find(ch_idx, "before")
        let has_bi = bi >= 0 && doc.node_kind(bi) == json_util.J_STRING
        let tx = has_bi && self.store.begin_tx()
        let ah = self.store.put_blob(after_bytes)
        var has_bh = false
        var bh = ""
        if has_bi {
            let before_bytes = enc.base64_decode(doc.node_str(bi))
            bh = self.store.put_blob(before_bytes)
            has_bh = true
        }
        if tx { let _ = self.store.commit_tx() }
        let rel = util.rel_to_cwd(cwd, path_in)
        var sb = StringBuilder.new()
        sb.push_str("[{\"path\":")
        json_util.push_quoted(mut sb, path_in)
        sb.push_str(",\"after\":")
        json_util.push_quoted(mut sb, ah)
        if str.len(rel) < str.len(path_in) {
            sb.push_str(",\"rel\":")
            json_util.push_quoted(mut sb, rel)
        }
        sb.push_str(",\"before\":")
        if has_bh { json_util.push_quoted(mut sb, bh) } else { sb.push_str("null") }
        sb.push_str("}]")
        sb.finish()
    }

    fn dispatch_finish(mut self, pid: i64, ok: bool, text: str) with fs.Read + fs.Write {
        let ci = self.find_call_idx(pid)
        if ci < 0 { return }
        let sc = self.calls[ci].scope_id
        let cwd = util.str_clone(self.scopes.scopes[sc].cwd)
        let ran = self.calls[ci].ran
        let envelope = self.calls[ci].tool.envelope
        let tkind = self.calls[ci].tool.kind
        let tname = util.str_clone(self.calls[ci].tool.name)

        var content = ""
        var parsed = false // `content` came from inside `text`
        var is_err = !ok
        var images = ""
        var attachments = ""
        var files = ""
        var footer = ""
        var has_meta = false
        var child = ""
        var agent = ""
        var usage = ""

        if ran && envelope && str.len(text) > 0 && str.byte_at(text, 0) == 123 {
            let doc = json.parse(text)
            if doc.is_valid() && doc.root_kind() == json_util.J_OBJECT {
                let cidx = doc.obj_find(0, "content")
                if cidx >= 0 && doc.node_kind(cidx) == json_util.J_STRING {
                    content = doc.node_str(cidx)
                    parsed = true
                    let ii = doc.obj_find(0, "images")
                    if ii >= 0 && doc.node_kind(ii) == json_util.J_ARRAY && doc.node_len(ii) > 0 {
                        images = json_util.node_raw(doc, ii)
                    }
                    let ai = doc.obj_find(0, "attachments")
                    if ai >= 0 && doc.node_kind(ai) == json_util.J_ARRAY && doc.node_len(ai) > 0 {
                        attachments = json_util.node_raw(doc, ai)
                    }
                    let ch = doc.obj_find(0, "change")
                    if ch >= 0 { files = self.record_file_change(cwd, doc, ch) }
                }
            }
        }
        if tkind == engine_types.TOOL_AGENT && ran {
            let doc = json.parse(text)
            if doc.is_valid() && doc.root_kind() == json_util.J_OBJECT && doc.obj_find(0, "report") >= 0 {
                content = doc.obj_get_str(0, "report")
                parsed = true
                footer = doc.obj_get_str(0, "footer")
                has_meta = true
                child = doc.obj_get_str(0, "child")
                agent = doc.obj_get_str(0, "agent")
                let ui = doc.obj_find(0, "usage")
                if ui >= 0 { usage = json_util.node_raw(doc, ui) }
            }
        }

        self.calls[ci].out_content = if str.len(content) > 0 || parsed { content } else { util.str_clone(text) }
        self.calls[ci].out_is_error = is_err
        self.calls[ci].out_images = images
        self.calls[ci].out_attachments = attachments
        self.calls[ci].out_files = files
        self.calls[ci].out_footer = footer
        self.calls[ci].out_has_meta = has_meta
        self.calls[ci].out_child = child
        self.calls[ci].out_agent = agent
        self.calls[ci].out_usage = usage

        if ran && self.any_hooks(config.HOOK_AFTER_TOOL) {
            let s = self.scopes.scopes[sc]
            let trunc = util.truncate_middle(self.calls[ci].out_content, 65536)
            var sb = StringBuilder.new()
            sb.push_str("{\"event\":\"after_tool\",\"name\":")
            json_util.push_quoted(mut sb, tname)
            sb.push_str(",\"input\":")
            sb.push_str(if str.len(self.calls[ci].input_json) > 0 { self.calls[ci].input_json } else { "{}" })
            sb.push_str(",\"content\":")
            json_util.push_quoted(mut sb, trunc)
            sb.push_str(",\"is_error\":" + (if is_err { "true" } else { "false" }))
            sb.push_str(",\"origin\":")
            json_util.push_quoted(mut sb, engine_types.origin_name(self.calls[ci].origin))
            sb.push_str(",\"session_id\":")
            json_util.push_quoted(mut sb, s.sid)
            sb.push_str(",\"agent\":")
            json_util.push_quoted(mut sb, s.agent)
            sb.push_byte(125)
            self.run_hooks(sc, config.HOOK_AFTER_TOOL, sb.finish(), tname, HOOK_OWNER_CALL_AFTER, pid)
            return
        }
        self.dispatch_deliver(pid)
    }

    fn dispatch_after_done(mut self, pid: i64, ans: hooks.HookAnswer) with fs.Read + fs.Write {
        let ci = self.find_call_idx(pid)
        if ci < 0 { return }
        if ans.has_content {
            self.calls[ci].out_content = util.str_clone(ans.content)
        }
        if str.len(ans.append) > 0 {
            self.calls[ci].out_content = self.calls[ci].out_content + "\n[after_tool hook]\n" + ans.append
        }
        self.dispatch_deliver(pid)
    }

    fn dispatch_deliver(mut self, pid: i64) with fs.Read + fs.Write {
        let ci = self.find_call_idx(pid)
        if ci < 0 { return }
        let sc = self.calls[ci].scope_id
        let origin = self.calls[ci].origin
        let call_id = util.str_clone(self.calls[ci].call_id)
        let name = util.str_clone(self.calls[ci].tool.name)
        let taint = self.calls[ci].tool.taint
        let ran = self.calls[ci].ran
        let is_error = self.calls[ci].out_is_error
        let images = util.str_clone(self.calls[ci].out_images)
        let attachments = util.str_clone(self.calls[ci].out_attachments)
        let files = util.str_clone(self.calls[ci].out_files)
        let footer = util.str_clone(self.calls[ci].out_footer)
        let has_meta = self.calls[ci].out_has_meta
        let child = util.str_clone(self.calls[ci].out_child)
        let agent = util.str_clone(self.calls[ci].out_agent)
        let usage = util.str_clone(self.calls[ci].out_usage)
        let owner_kind = self.calls[ci].owner_kind
        let owner_id = self.calls[ci].owner_id
        let owner_sub = self.calls[ci].owner_sub
        self.calls[ci].active = false

        let sid = util.str_clone(self.scopes.scopes[sc].sid)
        // Each form of the output is released once the next one exists: it can be large, and
        // a session makes thousands of calls
        let valid = util.valid_utf8(self.calls[ci].out_content)
        util.release(self.calls[ci].out_content)
        self.calls[ci].out_content = ""
        let full = self.secrets.redact(valid)
        var content = ""
        var note = ""
        if !self.cfg.no_save && origin == engine_types.ORIG_LOOP && str.len(full) > tools.MAX_OUTPUT {
            let sp = spill.spill(self.cfg.data_dir, sid, call_id, name, full)
            if sp.ok {
                content = sp.preview
                note = sp.note
            } else {
                content = util.truncate_middle(full, tools.MAX_OUTPUT)
            }
        } else {
            content = util.truncate_middle(full, tools.MAX_OUTPUT)
        }

        if taint && ran && origin == engine_types.ORIG_LOOP {
            let src = if has_meta { "agent:" + agent } else { name }
            let framed = gate.taint_wrap(src, content)
            content = framed
        }
        let has_tail = str.len(note) + str.len(footer) > 0
        let for_caller = if origin == engine_types.ORIG_PLUGIN && has_tail { util.str_clone(content) } else { "" }
        if has_tail {
            let tail = (if str.len(note) > 0 { "\n" + note } else { "" }) + (if str.len(footer) > 0 { "\n" + footer } else { "" })
            let joined = content + tail
            content = joined
        }

        var u = engine_types.empty_update(engine_types.UPD_TOOL_RESULT)
        u.tool_id = call_id
        u.tool_name = util.str_clone(name)
        u.text = util.str_clone(content)
        u.is_error = is_error
        self.emit_for(sc, take u)

        if origin != engine_types.ORIG_LOOP && str.len(sid) > 0 {
            var isb = StringBuilder.new()
            isb.push_str("{\"name\":")
            json_util.push_quoted(mut isb, name)
            isb.push_str(",\"origin\":")
            json_util.push_quoted(mut isb, engine_types.origin_name(origin))
            isb.push_str(",\"is_error\":" + (if is_error { "true" } else { "false" }))
            isb.push_str(",\"content\":")
            json_util.push_quoted(mut isb, content)
            if str.len(files) > 0 { isb.push_str(",\"files\":" + files) }
            if has_meta && str.len(child) > 0 { isb.push_str(",\"child\":"); json_util.push_quoted(mut isb, child) }
            isb.push_byte(125)
            let _ = self.store.add(sid, "inner_tool_call", isb.finish(), "", 0, 0, taint)
        }

        if owner_kind == CALL_OWNER_TURN_SLOT {
            // Each text goes straight to the call: a second name for it would keep it from being freed
            let loop_ = origin == engine_types.ORIG_LOOP
            self.turn_slot_done_direct(
                owner_id, owner_sub, if origin == engine_types.ORIG_PLUGIN && has_tail { for_caller } else { content }, is_error,
                if loop_ { images } else { "" }, if loop_ { attachments } else { "" }, files,
                if has_meta { child } else { "" }, if has_meta { usage } else { "" },
            )
            release_call(self.calls[ci])
            return
        }

        var osb = StringBuilder.new()
        osb.push_str("{\"content\":")
        json_util.push_quoted(mut osb, if origin == engine_types.ORIG_PLUGIN && has_tail { for_caller } else { content })
        osb.push_str(",\"is_error\":" + (if is_error { "true" } else { "false" }))
        if str.len(images) > 0 && origin == engine_types.ORIG_LOOP { osb.push_str(",\"images\":" + images) }
        if str.len(attachments) > 0 && origin == engine_types.ORIG_LOOP { osb.push_str(",\"attachments\":" + attachments) }
        if str.len(files) > 0 { osb.push_str(",\"files\":" + files) }
        if has_meta {
            osb.push_str(",\"child\":")
            json_util.push_quoted(mut osb, child)
            if str.len(usage) > 0 { osb.push_str(",\"usage\":" + usage) }
        }
        osb.push_byte(125)
        let out_json = osb.finish()

        if owner_kind == CALL_OWNER_HOST_JS && self.plane_started {
            self.plane.resolve_host_call(owner_id, owner_sub, true, out_json)
        }
        release_call(self.calls[ci])
    }

    // ---- Sub-Agent Supervisor --------------------------------------------------

    pub fn subagent_offered(self, scope_id: i64) -> bool {
        self.cfg.subagents != config.SUBAGENTS_OFF && self.scopes.can_spawn(self.cfg, scope_id)
    }

    @cold
    fn start_agent(mut self, pid: i64) with fs.Read + fs.Write {
        let ci = self.find_call_idx(pid)
        if ci < 0 { return }
        let parent_sc = self.calls[ci].scope_id
        let origin = self.calls[ci].origin
        let call_id = util.str_clone(self.calls[ci].call_id)
        let inp = util.str_clone(self.calls[ci].input_json)
        let doc = json.parse(inp)
        if !doc.is_valid() || doc.root_kind() != json_util.J_OBJECT {
            self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, false, "invalid json", false))
            return
        }
        let to = doc.obj_get_str(0, "to")
        if str.len(to) > 0 {
            self.followup_agent(pid, parent_sc, to, doc)
            return
        }
        if origin == engine_types.ORIG_CODEMODE {
            self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, false, "sub-agents can only be started by the agent loop or a plugin, not from codemode", false))
            return
        }
        let parent_sid = util.str_clone(self.scopes.scopes[parent_sc].sid)
        if origin == engine_types.ORIG_PLUGIN && str.len(parent_sid) == 0 {
            self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, false, "oi.agents.spawn needs the session_id of a running session", false))
            return
        }
        if self.cfg.subagents == config.SUBAGENTS_OFF {
            self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, false, "sub-agents are turned off (config: subagents)", false))
            return
        }
        if !self.scopes.can_spawn(self.cfg, parent_sc) {
            let msg = if self.scopes.scopes[parent_sc].depth >= self.cfg.subagent_max_depth {
                "this agent may not start sub-agents (subagent_max_depth reached)"
            } else {
                "this agent's profile does not allow starting sub-agents"
            }
            self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, false, msg, false))
            return
        }
        let task = util.trim_space(doc.obj_get_str(0, "task"))
        if str.len(task) == 0 {
            self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, false, "task is required", false))
            return
        }
        let type_name = json_util.obj_str_or(doc, 0, "type", "general")
        let prof = self.profiles.find(type_name)
        if !prof.found {
            var names = StrVec.new()
            var pi: i64 = 0
            while pi < self.profiles.list.len() { names.push(self.profiles.list[pi].name); pi += 1 }
            self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, false, "unknown agent type \"" + type_name + "\" (known: " + util.join_strvec(names, ", ") + ")", false))
            return
        }
        let ctx_name = doc.obj_get_str(0, "context")
        var ctx_mode = prof.context
        if str.len(ctx_name) > 0 {
            if str.eq(ctx_name, "fresh") { ctx_mode = profiles.CTX_FRESH }
            else if str.eq(ctx_name, "fork") { ctx_mode = profiles.CTX_FORK }
            else {
                self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, false, "context must be fresh or fork", false))
                return
            }
        }
        if ctx_mode == profiles.CTX_FORK && origin != engine_types.ORIG_LOOP {
            if str.len(ctx_name) > 0 {
                self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, false, "context \"fork\" is only for agents the model starts", false))
                return
            }
            ctx_mode = profiles.CTX_FRESH
        }
        let iso = doc.obj_get_str(0, "isolation")
        let worktree = if str.len(iso) > 0 { str.eq(iso, "worktree") } else { prof.worktree }
        let bg_idx = doc.obj_find(0, "background")
        let background = if bg_idx >= 0 { doc.node_kind(bg_idx) == json_util.J_BOOL && doc.node_bool(bg_idx) } else { prof.background }
        var desc = util.trim_space(doc.obj_get_str(0, "description"))
        if str.len(desc) == 0 { desc = util.first_line(task, 60) }

        var model = catalog.clone_model(self.scopes.scopes[parent_sc].model)
        if str.len(prof.model) > 0 && ctx_mode == profiles.CTX_FRESH {
            model = self.catalog.resolve(prof.model)
            if !model.found {
                self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, false, "agent " + prof.name + ": unknown model \"" + prof.model + "\"", false))
                return
            }
        }
        let effort_in = doc.obj_get_str(0, "effort")
        if str.len(effort_in) > 0 && !valid_effort(effort_in) {
            self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, false, "effort must be one of none, minimal, low, medium, high, xhigh, max", false))
            return
        }
        let sch_idx = doc.obj_find(0, "output_schema")
        let schema_text = if sch_idx >= 0 { json_util.node_raw(doc, sch_idx) } else { "" }

        self.spawn_agent(pid, parent_sc, call_id, prof, task, desc, ctx_mode, worktree, background, model, effort_in, schema_text)
    }

    @cold
    fn spawn_agent(
        mut self,
        pid: i64,
        parent_sc: i64,
        call_id: str,
        prof: profiles.Profile,
        task: str,
        desc: str,
        ctx_mode: i64,
        worktree: bool,
        background: bool,
        model: catalog.Model,
        effort_in: str,
        schema_text: str,
    ) with fs.Read + fs.Write {
        let parent_sid = util.str_clone(self.scopes.scopes[parent_sc].sid)
        let parent_cwd = util.str_clone(self.scopes.scopes[parent_sc].cwd)
        let child_sid = util.new_id("s_")

        var wt_path = ""
        var wt_base = ""
        if worktree {
            self.ensure_child_env()
            let wt = profiles.make_worktree(self.child_env, self.cfg.data_dir, parent_cwd, child_sid)
            if !wt.ok {
                self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, false, wt.err, false))
                return
            }
            wt_path = wt.path
            wt_base = wt.base
        }

        let ctx_s = if ctx_mode == profiles.CTX_FORK { "fork" } else { "fresh" }
        var sp_sb = StringBuilder.new()
        sp_sb.push_str("{\"call_id\":")
        json_util.push_quoted(mut sp_sb, call_id)
        sp_sb.push_str(",\"child\":")
        json_util.push_quoted(mut sp_sb, child_sid)
        sp_sb.push_str(",\"agent\":")
        json_util.push_quoted(mut sp_sb, prof.name)
        sp_sb.push_str(",\"description\":")
        json_util.push_quoted(mut sp_sb, desc)
        sp_sb.push_str(",\"context\":\"" + ctx_s + "\",\"background\":" + (if background { "true" } else { "false" }) + ",\"worktree\":")
        json_util.push_quoted(mut sp_sb, wt_path)
        sp_sb.push_str(",\"model\":")
        json_util.push_quoted(mut sp_sb, model.ref_str())
        sp_sb.push_byte(125)
        let spawn_ev = self.store.append(parent_sid, "agent_spawn", sp_sb.finish(), "", 0, 0, false)
        if !spawn_ev.found {
            self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, false, self.store.errmsg(), false))
            return
        }

        var head = ""
        var has_fork_res = false
        var fork_result = ""
        if ctx_mode == profiles.CTX_FORK {
            let aev = self.store.latest_event_on_head_path(parent_sid, "assistant")
            if !aev.found {
                self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, false, self.store.errmsg(), false))
                return
            }
            head = aev.id
            has_fork_res = true
            let prof_sep = if str.len(prof.body) > 0 { "\n\nInstructions for this agent type:\n" } else { "" }
            fork_result = "You are now a forked sub-agent (" + prof.name + ") handling this call. Everything above is shared history; the parent continues without you and sees only your final message, which becomes this call's result. Step budget: " + str.from_i64(prof.max_steps) + " steps. Your task:\n\n" + task + prof_sep + prof.body
        }

        let cwd = if str.len(wt_path) > 0 { util.str_clone(wt_path) } else { util.str_clone(parent_cwd) }
        let created = self.store.create_session(cwd, child_sid, parent_sid, spawn_ev.id, prof.name, head, desc)
        if str.len(created) == 0 {
            self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, false, self.store.errmsg(), false))
            return
        }

        var pol = scope.default_policy()
        pol.ceiling = if prof.has_mode { prof.mode } else { config.MODE_YOLO }
        pol.has_tools = prof.has_tools
        pol.tools = util.clone_strvec(prof.tools)
        pol.network = prof.network
        pol.can_spawn = prof.spawn
        if prof.has_mode && prof.mode == config.MODE_READ_ONLY {
            pol.has_write_roots = true
            pol.write_roots = StrVec.new()
        }
        if str.len(wt_path) > 0 {
            pol.has_write_roots = true
            pol.write_roots = StrVec.new()
            pol.write_roots.push(wt_path)
            pol.worktree = true
        }

        var instructions = util.str_clone(prof.body)
        if str.len(schema_text) > 0 {
            let sep = if str.len(instructions) > 0 { "\n\n" } else { "" }
            instructions = instructions + sep + "Your final message must be a single JSON value (no prose around it) matching this JSON Schema:\n" + schema_text
        }
        let child_eff = if str.len(effort_in) > 0 { util.str_clone(effort_in) }
                        else if str.len(prof.effort) > 0 && ctx_mode == profiles.CTX_FRESH { util.str_clone(prof.effort) }
                        else { "" }
        let label = prof.name + " \u{00B7} " + desc
        let child_sc = self.scopes.create_child(
            parent_sc, child_sid, cwd, true, model, child_eff, false, false,
            pol, prof.name, label, call_id, prof.max_steps, ctx_mode == profiles.CTX_FORK,
            if ctx_mode == profiles.CTX_FRESH { instructions } else { "" },
            background,
        )

        if has_fork_res {
            let ftxt = if str.len(schema_text) > 0 { fork_result + "\n\n" + instructions } else { fork_result }
            let tr_pay = "{\"tool_use_id\":" + json_util.quote(call_id) + ",\"name\":\"agent\",\"content\":" + json_util.quote(ftxt) + ",\"is_error\":false}"
            let _ = self.store.add(child_sid, "tool_result", tr_pay, "", 0, 0, false)
            let hev = self.store.get_event(head)
            if hev.found {
                let hdoc = json.parse(hev.payload)
                if hdoc.is_valid() {
                    let ci = hdoc.obj_find(0, "content")
                    if ci >= 0 {
                        let uses = context.extract_tool_uses(json_util.node_raw(hdoc, ci))
                        var ui: i64 = 0
                        while ui < uses.len() {
                            if !str.eq(uses[ui].id, call_id) {
                                let sib = "{\"tool_use_id\":" + json_util.quote(uses[ui].id) +
                                          ",\"name\":" + json_util.quote(uses[ui].name) +
                                          ",\"content\":\"(handled by the parent agent; not visible to you)\",\"is_error\":false}"
                                let _ = self.store.add(child_sid, "tool_result", sib, "", 0, 0, false)
                            }
                            ui += 1
                        }
                    }
                }
            }
        } else if prof.has_tools {
            var pre = StrVec.new()
            let who = engine_types.SessionRef { sid: util.str_clone(parent_sid), cwd: util.str_clone(parent_cwd) }
            var ti: i64 = 0
            while ti < prof.tools.len() {
                let tn = prof.tools.get(ti)
                if str.find(tn, "*") < 0 {
                    let rt = self.resolve_tool(tn, who)
                    if rt.kind == engine_types.TOOL_PLUGIN || rt.kind == engine_types.TOOL_MCP {
                        pre.push(tn)
                    }
                }
                ti += 1
            }
            if pre.len() > 0 {
                let _ = self.store.add(child_sid, "tools_activated", "{\"names\":" + json_util.strvec_to_json(pre) + "}", "", 0, 0, false)
            }
        }

        if self.replay.active {
            if !self.replay.bind_child(call_id, child_sid) {
                self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, false, "replay: no recorded child for call", false))
                return
            }
        }

        let cid = self.alloc_id()
        self.children.push(Child {
            id: cid,
            active: true,
            sid: util.str_clone(child_sid),
            parent_sid: parent_sid,
            call_id: util.str_clone(call_id),
            agent: util.str_clone(prof.name),
            description: util.str_clone(desc),
            scope_id: child_sc,
            parent_pending_call_id: if background { 0 } else { pid },
            background: background,
            state: CHILD_QUEUED,
            has_text: !has_fork_res,
            text: if has_fork_res { "" } else { util.str_clone(task) },
            schema: util.str_clone(schema_text),
            worktree: wt_path,
            worktree_base: wt_base,
            turn_id: 0,
            started_ms: 0,
            result: engine_types.empty_turn_result(),
            steer: StrVec.new(),
            report_event: "",
            delivered: false,
        })

        if background {
            let msg = "Started background agent " + child_sid + " (" + prof.name + " \u{00B7} " + desc +
                      "). Its report will arrive as a message when it finishes; continue with other work meanwhile. Follow up with agent {\"to\": \"" +
                      child_sid + "\", \"task\": ...} or stop it with {\"to\": \"" + child_sid + "\", \"stop\": true}."
            let out = "{\"report\":" + json_util.quote(msg) + ",\"footer\":\"\",\"child\":" + json_util.quote(child_sid) +
                      ",\"agent\":" + json_util.quote(prof.name) + ",\"usage\":{}}"
            self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, true, out, false))
        }

        if self.running_children < self.cfg.subagent_max_parallel {
            self.run_child(cid)
        } else {
            var u = engine_types.empty_update(engine_types.UPD_AGENT_STATUS)
            u.text = "queued (subagent_max_parallel reached)"
            u.tool_name = util.str_clone(prof.name)
            self.emit_for(child_sc, take u)
        }
    }

    @cold
    fn followup_agent(mut self, pid: i64, parent_sc: i64, to: str, doc: json.JsonDoc) with fs.Read + fs.Write {
        let stop = json_util.obj_bool_or(doc, 0, "stop", false)
        let task = util.trim_space(doc.obj_get_str(0, "task"))
        let parent_sid = util.str_clone(self.scopes.scopes[parent_sc].sid)

        var i: i64 = 0
        while i < self.children.len() {
            if self.children[i].active && str.eq(self.children[i].sid, to) && str.eq(self.children[i].parent_sid, parent_sid) {
                if stop {
                    self.scopes.scopes[self.children[i].scope_id].cancel.set()
                    let ack = "{\"report\":" + json_util.quote("Stopping agent " + to + "; its partial report will follow.") + ",\"footer\":\"\",\"child\":\"\",\"agent\":\"\",\"usage\":{}}"
                    self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, true, ack, false))
                    return
                }
                if str.len(task) == 0 {
                    self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, false, "task is required (or stop: true)", false))
                    return
                }
                if self.children[i].state == CHILD_DONE {
                    self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, false, "that agent has finished; its report is on its way", false))
                    return
                }
                self.children[i].steer.push(task)
                let ack = "{\"report\":" + json_util.quote("Sent to agent " + to + "; it sees the message at its next step.") + ",\"footer\":\"\",\"child\":\"\",\"agent\":\"\",\"usage\":{}}"
                self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, true, ack, false))
                return
            }
            i += 1
        }
        if stop {
            let ack = "{\"report\":" + json_util.quote("Agent " + to + " is not running.") + ",\"footer\":\"\",\"child\":\"\",\"agent\":\"\",\"usage\":{}}"
            self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, true, ack, false))
            return
        }
        if str.len(task) == 0 {
            self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, false, "task is required", false))
            return
        }
        let info = self.store.get_session(to)
        if !info.found {
            self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, false, "no such agent", false))
            return
        }
        if !str.eq(info.parent_session, parent_sid) {
            self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, false, "that agent was not started by this session", false))
            return
        }
        let prof = self.profiles.find(info.agent)
        if !prof.found {
            self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, false, "the agent's profile is no longer defined", false))
            return
        }
        var model = catalog.clone_model(self.scopes.scopes[parent_sc].model)
        if str.len(prof.model) > 0 {
            let rm = self.catalog.resolve(prof.model)
            if rm.found { model = rm }
        }
        var pol = scope.default_policy()
        pol.ceiling = if prof.has_mode { prof.mode } else { config.MODE_YOLO }
        pol.has_tools = prof.has_tools
        pol.tools = util.clone_strvec(prof.tools)
        pol.network = prof.network
        pol.can_spawn = prof.spawn
        if prof.has_mode && prof.mode == config.MODE_READ_ONLY {
            pol.has_write_roots = true
            pol.write_roots = StrVec.new()
        }
        let label = prof.name + " \u{00B7} " + info.title
        let child_sc = self.scopes.create_child(
            parent_sc, info.id, info.cwd, true, model, prof.effort, false, false,
            pol, prof.name, label, "", prof.max_steps, false, prof.body, false,
        )
        let cid = self.alloc_id()
        self.children.push(Child {
            id: cid,
            active: true,
            sid: util.str_clone(info.id),
            parent_sid: parent_sid,
            call_id: "",
            agent: util.str_clone(prof.name),
            description: util.str_clone(info.title),
            scope_id: child_sc,
            parent_pending_call_id: pid,
            background: false,
            state: CHILD_QUEUED,
            has_text: true,
            text: task,
            schema: "",
            worktree: "",
            worktree_base: "",
            turn_id: 0,
            started_ms: 0,
            result: engine_types.empty_turn_result(),
            steer: StrVec.new(),
            report_event: "",
            delivered: false,
        })
        if self.running_children < self.cfg.subagent_max_parallel {
            self.run_child(cid)
        }
    }

    fn run_child(mut self, cid: i64) with fs.Read + fs.Write {
        let ci = self.find_child_idx(cid)
        if ci < 0 || self.children[ci].state != CHILD_QUEUED { return }
        self.children[ci].state = CHILD_RUNNING
        self.children[ci].started_ms = util.mono_ms()
        self.running_children += 1
        let sc = self.children[ci].scope_id
        var u = engine_types.empty_update(engine_types.UPD_AGENT_START)
        u.text = util.str_clone(self.children[ci].description)
        u.tool_name = util.str_clone(self.children[ci].agent)
        u.raw = util.str_clone(self.children[ci].text)
        self.emit_for(sc, take u)

        let has_txt = self.children[ci].has_text
        let txt = util.str_clone(self.children[ci].text)
        let st = self.start_turn(sc, has_txt, txt, "", "", false, false, cid)
        if !st.ok {
            var r = engine_types.empty_turn_result()
            r.stop_reason = "error"
            r.err = st.err
            self.child_finish_with(cid, r)
            return
        }
        let ci2 = self.find_child_idx(cid)
        if ci2 >= 0 { self.children[ci2].turn_id = st.turn_id }
    }

    fn child_turn_done(mut self, cid: i64, r: engine_types.TurnResult) with fs.Read + fs.Write {
        let ci = self.find_child_idx(cid)
        if ci < 0 { return }
        self.children[ci].turn_id = 0
        self.child_finish_with(cid, r)
    }

    @cold
    fn child_finish_with(mut self, cid: i64, res: engine_types.TurnResult) with fs.Read + fs.Write {
        let ci = self.find_child_idx(cid)
        if ci < 0 { return }
        self.children[ci].state = CHILD_DONE
        if self.running_children > 0 { self.running_children -= 1 }
        self.children[ci].result = clone_turn_result(res)

        let c_sid = util.str_clone(self.children[ci].sid)
        let p_sid = util.str_clone(self.children[ci].parent_sid)
        let c_agent = util.str_clone(self.children[ci].agent)
        let c_desc = util.str_clone(self.children[ci].description)
        let c_sc = self.children[ci].scope_id
        let c_bg = self.children[ci].background
        let c_schema = util.str_clone(self.children[ci].schema)
        let c_wt = util.str_clone(self.children[ci].worktree)
        let c_wt_base = util.str_clone(self.children[ci].worktree_base)
        let c_started = self.children[ci].started_ms
        let c_pid = self.children[ci].parent_pending_call_id

        var report = context.last_report(self.store.head_path(c_sid), c_sid)
        if str.len(report) == 0 {
            report = if str.len(res.err) > 0 { util.str_clone(res.err) } else { "(the agent produced no report)" }
        }
        if str.len(c_schema) > 0 && !profiles.looks_like_json(report) {
            report = report + "\n(note: the report is not valid JSON for the requested output_schema)"
        }
        if str.len(c_wt) > 0 {
            self.ensure_child_env()
            report = profiles.worktree_summary(self.child_env, c_wt, c_wt_base, c_sid, report)
        }
        let ok = str.eq(res.stop_reason, "end_turn") || str.eq(res.stop_reason, "max_steps") ||
                 str.eq(res.stop_reason, "stop_sequence") || str.eq(res.stop_reason, "max_tokens")
        let elapsed = if c_started > 0 { util.mono_ms() - c_started } else { 0 }
        let footer = profiles.format_footer(c_agent, c_bg, res.stop_reason, res.steps, elapsed, res.tokens_in, res.cache_read, res.tokens_out, res.cost_usd, c_sid)

        var u = engine_types.empty_update(engine_types.UPD_AGENT_END)
        u.text = util.str_clone(res.stop_reason)
        u.tool_name = util.str_clone(c_agent)
        u.is_error = !ok
        u.tokens_in = res.tokens_in
        u.tokens_out = res.tokens_out
        u.cost_usd = res.cost_usd
        self.emit_for(c_sc, take u)

        // Parent pays for its children
        let par_sc = self.scopes.scopes[c_sc].parent_id
        if par_sc >= 0 {
            let pti = self.turn_idx_of_scope(par_sc)
            if pti >= 0 { add_turn_usage(mut self.turns[pti].total, res) }
        }

        let usage = "{\"steps\":" + str.from_i64(res.steps) +
                    ",\"tokens_in\":" + str.from_i64(res.tokens_in) +
                    ",\"tokens_out\":" + str.from_i64(res.tokens_out) +
                    ",\"cache_read\":" + str.from_i64(res.cache_read) +
                    ",\"cost_usd\":" + str.from_f64(res.cost_usd, 6) + "}"

        if !c_bg {
            let out = "{\"report\":" + json_util.quote(report) +
                      ",\"footer\":" + json_util.quote(footer) +
                      ",\"child\":" + json_util.quote(c_sid) +
                      ",\"agent\":" + json_util.quote(c_agent) +
                      ",\"usage\":" + usage + "}"
            self.children[ci].active = false
            self.children[ci].parent_pending_call_id = 0
            if c_pid > 0 {
                self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, c_pid, ok, out, false))
            }
            return
        }

        // Background: queue report_event for delivery
        self.children[ci].report_event = "{\"agent_id\":" + json_util.quote(c_sid) +
            ",\"agent\":" + json_util.quote(c_agent) +
            ",\"description\":" + json_util.quote(c_desc) +
            ",\"status\":" + json_util.quote(res.stop_reason) +
            ",\"report\":" + json_util.quote(report) +
            ",\"footer\":" + json_util.quote(footer) +
            ",\"usage\":" + usage + "}"
        self.deliver_reports(p_sid)
    }

    fn subagent_before_step(mut self, scope_id: i64) {
        let sid = util.str_clone(self.scopes.scopes[scope_id].sid)
        var i: i64 = 0
        while i < self.children.len() {
            if self.children[i].active && (self.children[i].scope_id == scope_id || str.eq(self.children[i].sid, sid)) {
                var si: i64 = 0
                while si < self.children[i].steer.len() {
                    let payload = "{\"text\":" + json_util.quote(self.children[i].steer.get(si)) + ",\"from\":\"parent\"}"
                    let _ = self.store.add(sid, "steer", payload, "", 0, 0, false)
                    si += 1
                }
                self.children[i].steer = StrVec.new()
            }
            i += 1
        }
        let _ = self.append_reports(sid)
        let due = self.replay.due_reports(sid)
        var di: i64 = 0
        while di < due.len() {
            let _ = self.store.add(sid, "agent_report", due.get(di), "", 0, 0, true)
            di += 1
        }
    }

    fn append_reports(mut self, sid: str) -> i64 {
        var n: i64 = 0
        var i: i64 = 0
        while i < self.children.len() {
            if self.children[i].active && self.children[i].background &&
               self.children[i].state == CHILD_DONE && str.len(self.children[i].report_event) > 0 &&
               str.eq(self.children[i].parent_sid, sid) {
                let _ = self.store.add(sid, "agent_report", self.children[i].report_event, "", 0, 0, true)
                self.children[i].active = false
                self.children[i].delivered = true
                n += 1
            }
            i += 1
        }
        n
    }

    fn deliver_waiting_reports(mut self, sid: str) with fs.Read + fs.Write {
        var i: i64 = 0
        while i < self.children.len() {
            if self.children[i].active && self.children[i].background &&
               self.children[i].state == CHILD_DONE && str.len(self.children[i].report_event) > 0 &&
               str.eq(self.children[i].parent_sid, sid) {
                self.deliver_reports(sid)
                return
            }
            i += 1
        }
    }

    fn deliver_reports(mut self, parent_sid: str) with fs.Read + fs.Write {
        if self.scope_of(parent_sid) >= 0 { return }
        if self.append_reports(parent_sid) == 0 { return }
        let info = self.store.get_session(parent_sid)
        let cwd = if info.found && str.len(info.cwd) > 0 { info.cwd } else { util.str_clone(self.cfg.cwd) }
        let sc = self.scopes.create_root(parent_sid, cwd, catalog.clone_model(self.model), self.cfg.effort, self.cfg.fast, scope.default_policy())
        let _ = self.start_turn(sc, false, "", "", "", false, true, 0)
    }

    fn pump_queued_children(mut self) -> bool with fs.Read + fs.Write {
        var started = false
        var i: i64 = 0
        while i < self.children.len() && self.running_children < self.cfg.subagent_max_parallel {
            if self.children[i].active && self.children[i].state == CHILD_QUEUED {
                self.run_child(self.children[i].id)
                started = true
            }
            i += 1
        }
        started
    }

    pub fn active_children_count(self) -> i64 {
        var n: i64 = 0
        var i: i64 = 0
        while i < self.children.len() {
            if self.children[i].active { n += 1 }
            i += 1
        }
        n
    }

    // ---- QuickJS Plane & MCP Async Orchestration -------------------------------

    fn drain_plane_actions(mut self) -> bool with fs.Read + fs.Write {
        let acts = self.plane.drain_actions()
        if acts.len() == 0 { return false }
        var i: i64 = 0
        while i < acts.len() {
            let a = acts[i]
            if a.kind == engine_types.ACT_EMIT_ERROR {
                self.emit_error(a.sid, a.text)
            } else if a.kind == engine_types.ACT_EMIT_NOTICE {
                self.emit_notice(a.sid, a.text)
            } else if a.kind == engine_types.ACT_STORE_APPEND {
                if str.len(a.sid) > 0 {
                    let _ = self.store.add(a.sid, a.name, a.text, "", 0, 0, false)
                }
            } else if a.kind == engine_types.ACT_REGISTER_AGENT {
                let err = self.profiles.add_plugin(a.owner, a.name, a.text)
                if str.len(err) > 0 { self.emit_error("", err) }
            } else if a.kind == engine_types.ACT_REGISTER_COMMAND {
                let d = json.parse(a.text)
                if d.is_valid() {
                    let err = self.commands.add_plugin(
                        a.owner, a.name,
                        d.obj_get_str(0, "name"),
                        d.obj_get_str(0, "description"),
                        d.obj_get_str(0, "argument_hint"),
                        d.obj_get_str(0, "model"),
                        d.obj_get_str(0, "prompt"),
                    )
                    if str.len(err) > 0 { self.emit_error("", err) }
                }
            } else if a.kind == engine_types.ACT_REMOVE_OWNED {
                self.profiles.remove_owned(a.owner, self.env, self.cfg.cwd)
                self.commands.remove_owned(a.owner)
            } else if a.kind == engine_types.ACT_TOOL_CALL {
                var sc = self.base_scope_id
                if a.origin == engine_types.ORIG_CODEMODE && a.scope_id >= 0 && a.scope_id < self.scopes.scopes.len() {
                    sc = a.scope_id
                } else if str.len(a.sid) > 0 {
                    let found_sc = self.scope_of(a.sid)
                    if found_sc >= 0 { sc = found_sc }
                }
                self.dispatch_start(sc, a.origin, "", a.name, a.text, CALL_OWNER_HOST_JS, a.owner, a.req_id)
            } else if a.kind == engine_types.ACT_FETCH_CALL {
                self.start_host_fetch(a.owner, a.req_id, a.name, a.text)
            } else if a.kind == engine_types.ACT_LLM_COMPLETE {
                self.start_host_llm(a.owner, a.req_id, a.name, a.text)
            }
            i += 1
        }
        true
    }

    fn drain_plane_completions(mut self) -> bool with fs.Read + fs.Write {
        let comps = self.plane.drain_completions()
        if comps.len() == 0 { return false }
        var i: i64 = 0
        while i < comps.len() {
            let c = comps[i]
            if c.kind == plane.COMP_PLUGIN_TOOL || c.kind == plane.COMP_CODEMODE {
                self.dispatch_finish(c.token, c.ok, c.text)
            } else if c.kind == plane.COMP_HOOK_CHAIN {
                if self.find_hook_idx(c.token) >= 0 {
                    self.hook_plugin_chain_done(c.token, c.ok, c.text)
                } else if self.find_turn_idx(c.token) >= 0 {
                    self.turn_transformed(c.token, c.ok, c.text)
                }
            }
            i += 1
        }
        true
    }

    @cold
    fn start_host_fetch(mut self, iso_id: i64, res_id: i64, plugin_name: str, payload_json: str) with fs.Read {
        let pf = host.parse_fetch_request(payload_json)
        if str.len(pf.err) > 0 {
            self.plane.resolve_host_call(iso_id, res_id, false, pf.err)
            return
        }
        let denied = host.fetch_denied(self.cfg, plugin_name, pf.req.url)
        if str.len(denied) > 0 {
            self.plane.resolve_host_call(iso_id, res_id, false, denied)
            return
        }
        let op_id = self.alloc_id()
        self.host_ops.push(PendingHostOp {
            id: op_id, active: true, kind: HOST_OP_FETCH,
            iso_id: iso_id, res_id: res_id, plugin_name: util.str_clone(plugin_name),
        })
        let refs = host.plugin_secret_refs(self.cfg, plugin_name)
        let env_c = util.clone_dict(self.env)
        let pname_c = util.str_clone(plugin_name)
        var secs_c = self.secrets.clone_handle()
        let q = self.queue.clone_handle()
        self.inflight += 1
        thread.spawn(move || {
            let fr = host.run_fetch(env_c, pname_c, refs, pf.req)
            var ui: i64 = 0
            while ui < fr.used.len() {
                secs_c.add(fr.used[ui].name, fr.used[ui].value)
                ui += 1
            }
            q.push(take engine_types.make_comp(engine_types.COMP_FETCH_DONE, op_id, fr.ok, fr.text, true))
            0
        }).detach()
    }

    @cold
    fn start_host_llm(mut self, iso_id: i64, res_id: i64, plugin_name: str, payload_json: str) with fs.Read + fs.Write {
        let cancel = self.global_cancel().child()
        self.plane.set_host_call_cancel(iso_id, res_id, cancel.clone_token())
        let parsed = host.parse_llm_request(self.catalog, self.model, payload_json, cancel)
        if str.len(parsed.err) > 0 {
            self.plane.resolve_host_call(iso_id, res_id, false, parsed.err)
            return
        }
        let op_id = self.alloc_id()
        self.host_ops.push(PendingHostOp {
            id: op_id, active: true, kind: HOST_OP_LLM,
            iso_id: iso_id, res_id: res_id, plugin_name: util.str_clone(plugin_name),
        })
        if self.replay.active {
            let res = self.replay.complete(self.cfg, self.catalog, self.model, parsed.req)
            let ok = str.len(res.err) == 0
            let txt = if ok { host.format_llm_reply(res) } else { res.err }
            self.queue.push(take engine_types.make_comp(engine_types.COMP_PLUGIN_LLM_DONE, op_id, ok, txt, false))
            return
        }
        let env_c = util.clone_dict(self.env)
        let cfg_c = config.clone_config(self.cfg)
        let cat_c = catalog.clone_catalog(self.catalog)
        var secs_c = self.secrets.clone_handle()
        let mock_c = llm.clone_mock(self.mock)
        let q = self.queue.clone_handle()
        self.inflight += 1
        thread.spawn(move || {
            let res = llm.complete(env_c, cfg_c, cat_c, mut secs_c, mock_c, parsed.req)
            let ok = str.len(res.err) == 0
            let txt = if ok { host.format_llm_reply(res) } else { res.err }
            q.push(take engine_types.make_comp(engine_types.COMP_PLUGIN_LLM_DONE, op_id, ok, txt, true))
            0
        }).detach()
    }

    fn finish_host_op(mut self, op_id: i64, ok: bool, text: str) {
        var i: i64 = 0
        while i < self.host_ops.len() {
            if self.host_ops[i].active && self.host_ops[i].id == op_id {
                self.host_ops[i].active = false
                if self.plane_started {
                    self.plane.resolve_host_call(self.host_ops[i].iso_id, self.host_ops[i].res_id, ok, text)
                }
                return
            }
            i += 1
        }
    }

    @cold
    fn start_plane_tool(mut self, pid: i64) with fs.Read + fs.Write {
        let ci = self.find_call_idx(pid)
        if ci < 0 { return }
        if !self.plane_started {
            self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, false, "tool plane not available", false))
            return
        }
        let sc = self.calls[ci].scope_id
        let tkind = self.calls[ci].tool.kind
        let tname = util.str_clone(self.calls[ci].tool.name)
        let inp = util.str_clone(self.calls[ci].input_json)
        let call_id = util.str_clone(self.calls[ci].call_id)
        let s = self.scopes.scopes[sc]
        let who = engine_types.SessionRef { sid: util.str_clone(s.sid), cwd: util.str_clone(s.cwd) }

        if tkind == engine_types.TOOL_META {
            if str.eq(tname, "tool_search") {
                let d = json.parse(inp)
                let query = if d.is_valid() { d.obj_get_str(0, "query") } else { "" }
                let lim = if d.is_valid() { json_util.obj_i64_or(d, 0, "limit", 10) } else { 10 }
                self.start_mcp_catalog_batch(pid, who, query, lim)
                return
            }
            if str.eq(tname, "codemode") {
                self.plane.sync_host_context(self.cfg, self.global_cancel())
                self.plane.start_codemode(self.cfg, sc, s.cancel.clone_token(), inp, pid)
                return
            }
            if str.eq(tname, "list_mcp_resources") {
                let d = json.parse(inp)
                let server = if d.is_valid() { d.obj_get_str(0, "server") } else { "" }
                self.start_mcp_list_batch(MCP_BATCH_RESOURCES, 1, pid, who, server, "", false)
                return
            }
            if str.eq(tname, "read_mcp_resource") {
                let d = json.parse(inp)
                let server = if d.is_valid() { d.obj_get_str(0, "server") } else { "" }
                let uri = if d.is_valid() { d.obj_get_str(0, "uri") } else { "" }
                if str.len(server) == 0 || str.len(uri) == 0 {
                    self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, false, "server and uri are required", false))
                    return
                }
                self.start_mcp_read_resource(pid, who, server, uri)
                return
            }
            self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, false, "unknown meta tool", false))
            return
        }

        if tkind == engine_types.TOOL_PLUGIN {
            self.plane.sync_host_context(self.cfg, self.global_cancel())
            self.plane.start_plugin_tool(tname, inp, s.sid, s.agent, call_id, pid)
            return
        }

        if tkind == engine_types.TOOL_MCP {
            let srv_name = util.str_clone(self.calls[ci].tool.mcp_server)
            let mcp_tool = util.str_clone(self.calls[ci].tool.mcp_tool)
            self.start_mcp_call_tool(pid, who, srv_name, mcp_tool, inp)
            return
        }
    }

    @cold
    fn drain_mcp_server_signals(mut self, srv_idx: i64) {
        let sig = self.plane.mcp.drain_signals(srv_idx)
        var i: i64 = 0
        while i < sig.secret_names.len() {
            self.secrets.add(sig.secret_names.get(i), sig.secret_vals.get(i))
            i += 1
        }
        i = 0
        while i < sig.warnings.len() {
            self.emit_notice("", sig.warnings.get(i))
            i += 1
        }
    }

    @cold
    fn prepare_mcp_server(mut self, idx: i64) with fs.Read {
        let roots = self.scopes.write_roots(self.cfg, self.env, self.base_scope_id)
        self.plane.mcp.prepare_server(idx, self.env, self.cfg, self.self_exe, roots)
    }

    @cold
    fn start_mcp_catalog_batch(mut self, pid: i64, who: engine_types.SessionRef, query: str, limit: i64) with fs.Read + fs.Write {
        let _ = self.plane.mcp.ensure_project(self.env, self.cfg, who.cwd)
        var need = Vec[i64].new()
        var i: i64 = 0
        while i < self.plane.mcp.servers.len() {
            if self.plane.mcp.visible(i, who) {
                self.plane.mcp.apply_list_changed(i, mut self.store)
                let key = mcp.catalog_key(self.plane.mcp.servers[i].spec)
                let ah = self.plane.mcp.current_auth_hash(i)
                if !self.store.catalog_fresh(key, ah) {
                    need.push(i)
                }
            }
            i += 1
        }
        if need.len() == 0 {
            let txt = self.plane.render_tool_search(mut self.store, who.sid, who, query, limit, true, "")
            self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, true, txt, false))
            return
        }
        let bid = self.alloc_id()
        let total = need.len()
        self.mcp_batches.push(McpBatch {
            id: bid, active: true, kind: MCP_BATCH_CATALOG, total: total, done: 0,
            server_indices: util.clone_i64_vec(need), items: StrVec.new(), errors: StrVec.new(),
            owner_kind: 0, owner_id: pid, arg1: util.str_clone(query), arg2: "", arg_int: limit, who: who,
        })
        i = 0
        while i < need.len() {
            let idx = need[i]
            self.prepare_mcp_server(idx)
            let op_id = self.alloc_id()
            self.mcp_ops.push(PendingMcpOp {
                id: op_id, active: true, kind: MCP_OP_FETCH_CATALOG, server_idx: idx,
                batch_id: bid, call_id: 0, turn_id: 0, arg1: "", arg2: "",
            })
            let spec_c = mcp.clone_spec(self.plane.mcp.servers[idx].spec)
            self.ensure_child_env()
            let env_c = util.clone_dict(self.env)
            let cenv_c = util.clone_dict(self.child_env)
            let conn_c = self.plane.mcp.servers[idx].conn.clone()
            let meta_c = self.plane.mcp.servers[idx].meta.clone()
            let tc = self.plane.mcp.servers[idx].tools_changed.clone()
            let rc = self.plane.mcp.servers[idx].resources_changed.clone()
            let pc = self.plane.mcp.servers[idx].prompts_changed.clone()
            let ss = self.plane.mcp.servers[idx].sub_stop.clone()
            let q = self.queue.clone_handle()
            self.inflight += 1
            thread.spawn(move || {
                let r = mcp.worker_fetch_catalog(spec_c, env_c, cenv_c, conn_c, meta_c, tc, rc, pc, ss)
                q.push(take engine_types.make_comp(engine_types.COMP_MCP_RPC_DONE, op_id, r.ok, r.text, true))
                0
            }).detach()
            i += 1
        }
    }

    @cold
    fn start_mcp_call_tool(mut self, pid: i64, who: engine_types.SessionRef, server: str, tool: str, args_json: str) with fs.Read + fs.Write {
        let idx = self.plane.mcp.find_server_for(server, who)
        if idx < 0 {
            self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, false, "unknown MCP server \"" + server + "\"", false))
            return
        }
        self.prepare_mcp_server(idx)
        let row = self.plane.mcp.lookup(mut self.store, "mcp__" + server + "__" + tool, who)
        let cached_schema = util.str_clone(row.schema)
        let op_id = self.alloc_id()
        self.mcp_ops.push(PendingMcpOp {
            id: op_id, active: true, kind: MCP_OP_CALL_TOOL, server_idx: idx,
            batch_id: 0, call_id: pid, turn_id: 0, arg1: util.str_clone(tool), arg2: "",
        })
        let tool_c = util.str_clone(tool)
        let args_c = util.str_clone(args_json)
        let spec_c = mcp.clone_spec(self.plane.mcp.servers[idx].spec)
        self.ensure_child_env()
        let env_c = util.clone_dict(self.env)
        let cenv_c = util.clone_dict(self.child_env)
        let conn_c = self.plane.mcp.servers[idx].conn.clone()
        let meta_c = self.plane.mcp.servers[idx].meta.clone()
        let tc = self.plane.mcp.servers[idx].tools_changed.clone()
        let rc = self.plane.mcp.servers[idx].resources_changed.clone()
        let pc = self.plane.mcp.servers[idx].prompts_changed.clone()
        let ss = self.plane.mcp.servers[idx].sub_stop.clone()
        let q = self.queue.clone_handle()
        self.inflight += 1
        thread.spawn(move || {
            let r = mcp.worker_call_tool(spec_c, env_c, cenv_c, conn_c, meta_c, tc, rc, pc, ss, tool_c, args_c, cached_schema)
            q.push(take engine_types.make_comp(engine_types.COMP_MCP_RPC_DONE, op_id, r.ok, r.text, true))
            0
        }).detach()
    }

    @cold
    fn start_mcp_read_resource(mut self, pid: i64, who: engine_types.SessionRef, server: str, uri: str) with fs.Read + fs.Write {
        let idx = self.plane.mcp.find_server_for(server, who)
        if idx < 0 {
            self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, pid, false, "unknown MCP server \"" + server + "\"", false))
            return
        }
        self.prepare_mcp_server(idx)
        let op_id = self.alloc_id()
        self.mcp_ops.push(PendingMcpOp {
            id: op_id, active: true, kind: MCP_OP_READ_RESOURCE, server_idx: idx,
            batch_id: 0, call_id: pid, turn_id: 0, arg1: util.str_clone(uri), arg2: "",
        })
        let uri_c = util.str_clone(uri)
        let spec_c = mcp.clone_spec(self.plane.mcp.servers[idx].spec)
        self.ensure_child_env()
        let env_c = util.clone_dict(self.env)
        let cenv_c = util.clone_dict(self.child_env)
        let conn_c = self.plane.mcp.servers[idx].conn.clone()
        let meta_c = self.plane.mcp.servers[idx].meta.clone()
        let tc = self.plane.mcp.servers[idx].tools_changed.clone()
        let rc = self.plane.mcp.servers[idx].resources_changed.clone()
        let pc = self.plane.mcp.servers[idx].prompts_changed.clone()
        let ss = self.plane.mcp.servers[idx].sub_stop.clone()
        let q = self.queue.clone_handle()
        self.inflight += 1
        thread.spawn(move || {
            let r = mcp.worker_read_resource(spec_c, env_c, cenv_c, conn_c, meta_c, tc, rc, pc, ss, uri_c)
            q.push(take engine_types.make_comp(engine_types.COMP_MCP_RPC_DONE, op_id, r.ok, r.text, true))
            0
        }).detach()
    }

    @cold
    fn start_mcp_list_batch(
        mut self,
        batch_kind: i64,
        owner_kind: i64,
        owner_id: i64,
        who: engine_types.SessionRef,
        server_filter: str,
        arg2: str,
        is_prompts: bool,
    ) with fs.Read + fs.Write {
        let _ = self.plane.mcp.ensure_project(self.env, self.cfg, who.cwd)
        var targets = Vec[i64].new()
        let strict = str.len(server_filter) > 0
        if strict {
            let idx = self.plane.mcp.find_server_for(server_filter, who)
            if idx < 0 {
                let err = "unknown MCP server \"" + server_filter + "\""
                if owner_kind == 1 {
                    self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, owner_id, false, err, false))
                } else if owner_kind == 2 {
                    self.turn_prompt_fetched(owner_id, false, err)
                } else if owner_kind == 3 {
                    self.last_mcp_commands_json = "{\"commands\":[]}"
                    self.mcp_commands_done = true
                }
                return
            }
            targets.push(idx)
        } else {
            var i: i64 = 0
            while i < self.plane.mcp.servers.len() {
                if self.plane.mcp.visible(i, who) { targets.push(i) }
                i += 1
            }
        }
        if targets.len() == 0 {
            if owner_kind == 1 {
                self.queue.push(take engine_types.make_comp(engine_types.COMP_TOOL_RAW_DONE, owner_id, true, "No resources.\n", false))
            } else if owner_kind == 2 {
                self.turn_prompt_fetched(owner_id, false, "no MCP servers configured")
            } else if owner_kind == 3 {
                self.last_mcp_commands_json = "{\"commands\":[]}"
                self.mcp_commands_done = true
            }
            return
        }
        let bid = self.alloc_id()
        self.mcp_batches.push(McpBatch {
            id: bid, active: true, kind: batch_kind, total: targets.len(), done: 0,
            server_indices: util.clone_i64_vec(targets), items: StrVec.new(), errors: StrVec.new(),
            owner_kind: owner_kind, owner_id: owner_id, arg1: util.str_clone(server_filter), arg2: util.str_clone(arg2),
            arg_int: 0, who: who,
        })
        var i: i64 = 0
        while i < targets.len() {
            let idx = targets[i]
            self.prepare_mcp_server(idx)
            let op_id = self.alloc_id()
            self.mcp_ops.push(PendingMcpOp {
                id: op_id, active: true, kind: MCP_OP_LIST_ITEMS, server_idx: idx,
                batch_id: bid, call_id: 0, turn_id: 0, arg1: "", arg2: "",
            })
            let spec_c = mcp.clone_spec(self.plane.mcp.servers[idx].spec)
            self.ensure_child_env()
            let env_c = util.clone_dict(self.env)
            let cenv_c = util.clone_dict(self.child_env)
            let conn_c = self.plane.mcp.servers[idx].conn.clone()
            let meta_c = self.plane.mcp.servers[idx].meta.clone()
            let tc = self.plane.mcp.servers[idx].tools_changed.clone()
            let rc = self.plane.mcp.servers[idx].resources_changed.clone()
            let pc = self.plane.mcp.servers[idx].prompts_changed.clone()
            let ss = self.plane.mcp.servers[idx].sub_stop.clone()
            let q = self.queue.clone_handle()
            self.inflight += 1
            thread.spawn(move || {
                let r = mcp.worker_list_items(spec_c, env_c, cenv_c, conn_c, meta_c, tc, rc, pc, ss, is_prompts, strict)
                q.push(take engine_types.make_comp(engine_types.COMP_MCP_RPC_DONE, op_id, r.ok, r.text, true))
                0
            }).detach()
            i += 1
        }
    }

    @cold
    fn start_mcp_prompt_fetch(mut self, tid: i64, full_name: str, raw_args: str, who: engine_types.SessionRef) -> bool with fs.Read + fs.Write {
        let sp = mcp.split_name(full_name)
        if !sp.ok { return false }
        let _ = self.plane.mcp.ensure_project(self.env, self.cfg, who.cwd)
        if self.plane.mcp.find_server_for(sp.server, who) < 0 { return false }
        self.start_mcp_list_batch(MCP_BATCH_PROMPTS, 2, tid, who, sp.server, sp.tool + "\n" + raw_args, true)
        true
    }

    pub fn start_mcp_commands_async(mut self, who: engine_types.SessionRef) with fs.Read + fs.Write {
        if !self.plane_started {
            self.last_mcp_commands_json = "{\"commands\":[]}"
            self.mcp_commands_done = true
            return
        }
        self.mcp_commands_done = false
        self.last_mcp_commands_json = "{\"commands\":[]}"
        self.start_mcp_list_batch(MCP_BATCH_COMMANDS, 3, 0, who, "", "", true)
    }

    pub fn mcp_commands_ready(self) -> bool { self.mcp_commands_done }

    pub fn take_mcp_commands(mut self) -> str {
        self.mcp_commands_done = false
        util.str_clone(self.last_mcp_commands_json)
    }

    pub fn list_mcp_commands_sync(mut self, who: engine_types.SessionRef) -> str with fs.Read + fs.Write {
        if !self.plane_started { return "{\"commands\":[]}" }
        self.mcp_commands_done = false
        self.last_mcp_commands_json = "{\"commands\":[]}"
        self.start_mcp_list_batch(MCP_BATCH_COMMANDS, 3, 0, who, "", "", true)
        var guard: i64 = 0
        while !self.mcp_commands_done && guard < 600 {
            self.pump_smart(25)
            guard += 1
        }
        util.str_clone(self.last_mcp_commands_json)
    }

    @cold
    fn finish_mcp_op(mut self, op_id: i64, ok: bool, text: str) with fs.Read + fs.Write {
        var oi: i64 = -1
        var i: i64 = 0
        while i < self.mcp_ops.len() {
            if self.mcp_ops[i].active && self.mcp_ops[i].id == op_id { oi = i; break }
            i += 1
        }
        if oi < 0 { return }
        let kind = self.mcp_ops[oi].kind
        let srv_idx = self.mcp_ops[oi].server_idx
        let bid = self.mcp_ops[oi].batch_id
        let call_id = self.mcp_ops[oi].call_id
        let turn_id = self.mcp_ops[oi].turn_id
        let arg1 = util.str_clone(self.mcp_ops[oi].arg1)
        let arg2 = util.str_clone(self.mcp_ops[oi].arg2)
        self.mcp_ops[oi].active = false
        self.drain_mcp_server_signals(srv_idx)

        if kind == MCP_OP_CALL_TOOL || kind == MCP_OP_READ_RESOURCE {
            self.dispatch_finish(call_id, ok, text)
            return
        }
        if kind == MCP_OP_GET_PROMPT {
            if !ok {
                self.turn_prompt_fetched(turn_id, false, text)
                return
            }
            let expanded = plane.format_mcp_prompt_expansion(arg1, arg2, text)
            self.turn_prompt_fetched(turn_id, true, expanded)
            return
        }
        if kind == MCP_OP_FETCH_CATALOG && ok {
            mcp.commit_catalog_json(self.plane.mcp, srv_idx, mut self.store, text)
        }
        // Accumulate into batch
        var bi: i64 = -1
        i = 0
        while i < self.mcp_batches.len() {
            if self.mcp_batches[i].active && self.mcp_batches[i].id == bid { bi = i; break }
            i += 1
        }
        if bi < 0 { return }
        if ok {
            if str.len(text) > 0 && kind == MCP_OP_LIST_ITEMS {
                self.mcp_batches[bi].items.push(text)
            }
        } else {
            let sname = self.plane.mcp.servers[srv_idx].spec.name
            self.mcp_batches[bi].errors.push(sname + ": " + text)
        }
        self.mcp_batches[bi].done += 1
        if self.mcp_batches[bi].done < self.mcp_batches[bi].total { return }
        self.finish_mcp_batch(bi)
    }

    @cold
    fn finish_mcp_batch(mut self, bi: i64) with fs.Read + fs.Write {
        let kind = self.mcp_batches[bi].kind
        let owner_kind = self.mcp_batches[bi].owner_kind
        let owner_id = self.mcp_batches[bi].owner_id
        let arg1 = util.str_clone(self.mcp_batches[bi].arg1)
        let arg2 = util.str_clone(self.mcp_batches[bi].arg2)
        let arg_int = self.mcp_batches[bi].arg_int
        let who = engine_types.SessionRef {
            sid: util.str_clone(self.mcp_batches[bi].who.sid),
            cwd: util.str_clone(self.mcp_batches[bi].who.cwd),
        }
        let items = util.clone_strvec(self.mcp_batches[bi].items)
        let errs = util.clone_strvec(self.mcp_batches[bi].errors)
        self.mcp_batches[bi].active = false

        let err_str = util.join_strvec(errs, "; ")
        if kind == MCP_BATCH_CATALOG {
            let txt = self.plane.render_tool_search(mut self.store, who.sid, who, arg1, arg_int, errs.len() == 0, err_str)
            self.dispatch_finish(owner_id, true, txt)
            return
        }
        let list_key = if kind == MCP_BATCH_RESOURCES { "resources" } else { "prompts" }
        var sb = StringBuilder.new()
        sb.push_str("{\"" + list_key + "\":[")
        var i: i64 = 0
        while i < items.len() {
            if i > 0 { sb.push_byte(44) }
            sb.push_str(items.get(i))
            i += 1
        }
        sb.push_byte(93)
        if str.len(err_str) > 0 {
            sb.push_str(",\"errors\":")
            json_util.push_quoted(mut sb, err_str)
        }
        sb.push_byte(125)
        let combined = sb.finish()

        if owner_kind == 1 {
            // list_mcp_resources
            self.dispatch_finish(owner_id, true, plane.render_resource_list(combined))
            return
        }
        if owner_kind == 3 {
            // sync commands listing
            self.last_mcp_commands_json = plane.render_mcp_commands_json(combined)
            self.mcp_commands_done = true
            return
        }
        if owner_kind == 2 {
            // MCP prompt expansion step 2: map args & call prompts/get
            if errs.len() > 0 {
                self.turn_prompt_fetched(owner_id, false, err_str)
                return
            }
            let nl = str.find(arg2, "\n")
            let pname = if nl >= 0 { str.slice(arg2, 0, nl) } else { arg2 }
            let raw_args = if nl >= 0 { str.slice(arg2, nl + 1, str.len(arg2)) } else { "" }
            let mapped = plane.map_mcp_prompt_args(combined, arg1, pname, raw_args)
            if !mapped.ok {
                self.turn_prompt_fetched(owner_id, false, mapped.err)
                return
            }
            let idx = self.plane.mcp.find_server_for(arg1, who)
            if idx < 0 {
                self.turn_prompt_fetched(owner_id, false, "unknown MCP server \"" + arg1 + "\"")
                return
            }
            self.prepare_mcp_server(idx)
            let op_id = self.alloc_id()
            self.mcp_ops.push(PendingMcpOp {
                id: op_id, active: true, kind: MCP_OP_GET_PROMPT, server_idx: idx,
                batch_id: 0, call_id: 0, turn_id: owner_id, arg1: util.str_clone(arg1), arg2: util.str_clone(pname),
            })
            let spec_c = mcp.clone_spec(self.plane.mcp.servers[idx].spec)
            self.ensure_child_env()
            let env_c = util.clone_dict(self.env)
            let cenv_c = util.clone_dict(self.child_env)
            let conn_c = self.plane.mcp.servers[idx].conn.clone()
            let meta_c = self.plane.mcp.servers[idx].meta.clone()
            let tc = self.plane.mcp.servers[idx].tools_changed.clone()
            let rc = self.plane.mcp.servers[idx].resources_changed.clone()
            let pc = self.plane.mcp.servers[idx].prompts_changed.clone()
            let ss = self.plane.mcp.servers[idx].sub_stop.clone()
            let args_c = mapped.args_json
            let q = self.queue.clone_handle()
            self.inflight += 1
            thread.spawn(move || {
                let r = mcp.worker_get_prompt(spec_c, env_c, cenv_c, conn_c, meta_c, tc, rc, pc, ss, pname, args_c)
                q.push(take engine_types.make_comp(engine_types.COMP_MCP_RPC_DONE, op_id, r.ok, r.text, true))
                0
            }).detach()
        }
    }

    // ---- Session Title Generation ----------------------------------------------

    fn start_title_job(mut self, scope_id: i64, text: str, command: str) with fs.Read + fs.Write {
        let sid = util.str_clone(self.scopes.scopes[scope_id].sid)
        if str.len(sid) == 0 { return }
        let ph = title.placeholder(text, command)
        if str.len(ph) == 0 { return }
        if !self.store.set_title(sid, ph) { return }
        var u = engine_types.empty_update(engine_types.UPD_TITLE)
        u.text = util.str_clone(ph)
        self.emit_for(scope_id, take u)

        if !self.cfg.titles || self.replay.active { return }
        if self.mock.active && !llm.mock_answers(self.mock, title.MOCK_AGENT) { return }
        let m = title.pick_model(self.cfg, self.catalog, self.scopes.scopes[scope_id].model)
        if !m.found || m.api == catalog.API_UNSUPPORTED { return }

        let jid = self.alloc_id()
        self.titles.push(PendingTitle { id: jid, active: true, sid: util.str_clone(sid), placeholder: ph })
        let req = title.build_request(sid, text, m, self.global_cancel())
        let env_c = util.clone_dict(self.env)
        let cfg_c = config.clone_config(self.cfg)
        let cat_c = catalog.clone_catalog(self.catalog)
        var secs_c = self.secrets.clone_handle()
        let mock_c = llm.clone_mock(self.mock)
        let q = self.queue.clone_handle()
        self.inflight += 1
        thread.spawn(move || {
            let res = llm.complete(env_c, cfg_c, cat_c, mut secs_c, mock_c, req)
            var c = engine_types.make_comp(engine_types.COMP_TITLE_DONE, jid, str.len(res.err) == 0, "", true)
            c.llm_res = res
            q.push(take c)
            0
        }).detach()
    }

    fn title_done(mut self, jid: i64, res: wire_common.LlmResult) {
        var idx: i64 = -1
        var i: i64 = 0
        while i < self.titles.len() {
            if self.titles[i].active && self.titles[i].id == jid { idx = i; break }
            i += 1
        }
        if idx < 0 { return }
        let sid = util.str_clone(self.titles[idx].sid)
        let ph = util.str_clone(self.titles[idx].placeholder)
        self.titles[idx].active = false
        if str.len(res.err) > 0 { return }
        let raw = title.extract_text(res.content_json)
        let cleaned = title.clean(raw, title.MAX_TITLE)
        if str.len(cleaned) == 0 || str.eq(cleaned, ph) { return }
        if self.store.replace_title(sid, ph, cleaned) {
            var u = engine_types.empty_update(engine_types.UPD_TITLE)
            u.session_id = util.str_clone(sid)
            u.root_session_id = util.str_clone(sid)
            u.text = cleaned
            self.emit(u)
        }
    }

    // ---- Client Entry Points (Non-Blocking & Blocking) -------------------------

    pub fn start_prompt(mut self, opts: PromptOptions) -> StartTurnResult with fs.Read + fs.Write {
        if self.scope_of(opts.sid) >= 0 {
            return StartTurnResult { ok: false, busy: true, err: "session is busy", turn_id: 0 }
        }
        let info = self.store.get_session(opts.sid)
        let cwd = if info.found && str.len(info.cwd) > 0 { info.cwd } else { util.str_clone(self.cfg.cwd) }
        let mod = if opts.has_model { catalog.clone_model(opts.model) } else { catalog.clone_model(self.model) }
        let eff = if opts.has_effort { util.str_clone(opts.effort) } else { util.str_clone(self.cfg.effort) }
        let fst = if opts.has_fast { opts.fast } else { self.cfg.fast }
        let sc = self.scopes.create_root(opts.sid, cwd, mod, eff, fst, scope.default_policy())
        self.start_turn(sc, true, opts.text, opts.key, opts.blocks_json, opts.expand, false, 0)
    }

    pub fn start_resume_turn(mut self, sid: str) -> StartTurnResult with fs.Read + fs.Write {
        if self.scope_of(sid) >= 0 {
            return StartTurnResult { ok: false, busy: true, err: "session is busy", turn_id: 0 }
        }
        let info = self.store.get_session(sid)
        let cwd = if info.found && str.len(info.cwd) > 0 { info.cwd } else { util.str_clone(self.cfg.cwd) }
        let sc = self.scopes.create_root(sid, cwd, catalog.clone_model(self.model), self.cfg.effort, self.cfg.fast, scope.default_policy())
        self.start_turn(sc, false, "", "", "", false, false, 0)
    }

    pub fn turn_user_event_id(self, tid: i64) -> str {
        let ti = self.find_turn_idx(tid)
        if ti < 0 { return "" }
        util.str_clone(self.turns[ti].user_event_id)
    }

    pub fn turn_done(self, tid: i64) -> bool {
        let ti = self.find_turn_idx(tid)
        if ti < 0 { return true }
        self.turns[ti].done
    }

    pub fn take_turn_result(mut self, tid: i64) -> engine_types.TurnResult {
        let ti = self.find_turn_idx(tid)
        if ti < 0 { return engine_types.empty_turn_result() }
        let r = clone_turn_result(self.turns[ti].result)
        self.retire_turn(ti)
        r
    }

    pub fn prompt(mut self, sid: str, text: str) -> engine_types.TurnResult with fs.Read + fs.Write {
        self.prompt_with(prompt_options(sid, text))
    }

    pub fn prompt_with(mut self, opts: PromptOptions) -> engine_types.TurnResult with fs.Read + fs.Write {
        let st = self.start_prompt(opts)
        if !st.ok {
            var r = engine_types.empty_turn_result()
            r.stop_reason = "error"
            r.err = st.err
            return r
        }
        while !self.turn_done(st.turn_id) {
            self.pump_smart(50)
        }
        self.take_turn_result(st.turn_id)
    }

    pub fn resume_turn(mut self, sid: str) -> engine_types.TurnResult with fs.Read + fs.Write {
        let st = self.start_resume_turn(sid)
        if !st.ok {
            var r = engine_types.empty_turn_result()
            r.stop_reason = "error"
            r.err = st.err
            return r
        }
        while !self.turn_done(st.turn_id) {
            self.pump_smart(50)
        }
        self.take_turn_result(st.turn_id)
    }

    /// Waits for all background agents and follow-up turns of `sid` to settle.
    pub fn wait_idle(mut self, sid: str) with fs.Read + fs.Write {
        while true {
            while self.pump_once() {}
            if self.cancelled() { return }
            let busy = self.running_turns() > 0 || self.active_children_count() > 0
            if !busy {
                return
            }
            self.pump_smart(50)
        }
    }

    pub fn wait_idle_all(mut self, timeout_ms: i64) with fs.Read + fs.Write {
        let deadline = util.mono_ms() + timeout_ms
        while (self.running_turns() > 0 || self.active_children_count() > 0) && util.mono_ms() < deadline {
            self.pump_smart(20)
        }
    }
}

/// Frees the text of a finished tool call; the record itself stays in `calls`, inactive.
fn release_call(c: PendingCall) {
    util.release(c.call_id)
    util.release(c.tool.name)
    util.release(c.tool.mcp_server)
    util.release(c.tool.mcp_tool)
    util.release(c.input_json)
    util.release(c.summary)
    util.release(c.out_images)
    util.release(c.out_attachments)
    util.release(c.out_files)
    util.release(c.out_footer)
    util.release(c.out_child)
    util.release(c.out_agent)
    util.release(c.out_usage)
}

fn release_uses(uses: Vec[context.ToolUseItem]) {
    var i: i64 = 0
    while i < uses.len() {
        util.release(uses[i].id)
        util.release(uses[i].name)
        util.release(uses[i].input_json)
        i += 1
    }
}

/// Frees the text of a tool slot whose result has been recorded.
fn release_slot(s: ToolSlot) {
    util.release(s.id)
    util.release(s.name)
    util.release(s.input_json)
    util.release(s.access.path)
    util.release(s.result_json)
    util.release(s.out_content)
    util.release(s.out_images)
    util.release(s.out_attachments)
    util.release(s.out_files)
    util.release(s.out_child)
    util.release(s.out_usage)
}

// ---- Off-Thread Worker Functions -----------------------------------------------

fn run_core_tool_worker(
    name: str,
    input_json: str,
    env: Dict,
    child_env: Dict,
    cwd: str,
    cancel: scope.CancelToken,
    bash_argv: StrVec,
    bash_timeout: i64,
    search_perms: rules.RuleSet,
    net_on: bool,
    trusted_hosts: StrVec,
    allow_priv: bool,
    ws_backend: i64,
    ws_url: str,
    ws_ke: str,
    ws_kk: str,
) -> tools.ToolOutput with fs.Read + fs.Write {
    let te = tools.ToolEnv { env: env, cwd: cwd }
    if str.eq(name, "read") { return tools.read_tool(te, input_json) }
    if str.eq(name, "write") { return tools.write_tool(te, input_json) }
    if str.eq(name, "edit") { return tools.edit_tool(te, input_json) }
    if str.eq(name, "grep") {
        let se = search.SearchEnv { env: te.env, cwd: te.cwd, real_cwd: util.canonical_path(te.env, "/", te.cwd), cancel: cancel, perms: search_perms, tool: "grep" }
        return search.grep_tool(se, input_json)
    }
    if str.eq(name, "glob") {
        let se = search.SearchEnv { env: te.env, cwd: te.cwd, real_cwd: util.canonical_path(te.env, "/", te.cwd), cancel: cancel, perms: search_perms, tool: "glob" }
        return search.glob_tool(se, input_json)
    }
    if str.eq(name, "web_fetch") {
        let we = web.WebEnv {
            env: te.env, network_enabled: net_on, cancel: cancel, trusted_hosts: trusted_hosts,
            allow_private_dns: allow_priv, search_backend: ws_backend, search_url: ws_url,
            search_key_env: ws_ke, search_key_keychain: ws_kk,
        }
        return web.fetch_tool(we, input_json)
    }
    if str.eq(name, "web_search") {
        let we = web.WebEnv {
            env: te.env, network_enabled: net_on, cancel: cancel, trusted_hosts: trusted_hosts,
            allow_private_dns: allow_priv, search_backend: ws_backend, search_url: ws_url,
            search_key_env: ws_ke, search_key_keychain: ws_kk,
        }
        return web.search_tool(we, input_json)
    }
    tools.bash_tool(te.cwd, bash_argv, child_env, bash_timeout, cancel)
}

@cold
fn run_shell_hook_argv(
    argv: StrVec,
    cwd: str,
    sid: str,
    env_base: Dict,
    ev: i64,
    timeout_ms: i64,
    tool_name: str,
    payload_json: str,
    cancel: scope.CancelToken,
) -> hooks.ShellHookResult {
    var env = util.clone_dict(env_base)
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
    var cmd = sys.Command.from_argv(argv)
    cmd.cwd(cwd)
    cmd.env_clear()
    cmd.env_entries(tools.env_dict_to_entries(env))
    cmd.stdin(sys.STDIO_PIPE)
    cmd.stdout(sys.STDIO_PIPE)
    cmd.stderr(sys.STDIO_PIPE)
    cmd.new_session(true)
    var child = cmd.spawn()
    if !child.is_valid() {
        return hooks.ShellHookResult { code: -1, stdout: "", stderr: "spawn failed", timed_out: false }
    }
    if str.len(payload_json) > 0 {
        let _ = child.write_stdin(payload_json)
    }
    child.close_stdin()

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
    child.close_pipes()
    hooks.ShellHookResult { code: code, stdout: out_buf.to_str(), stderr: err_buf.to_str(), timed_out: timed_out }
}

// ---- Integration Tests ---------------------------------------------------------

test "kernel multi-step turn, parallel write-conflict, subagent, plugin hook, and codemode" {
    let tmp = fs.make_temp_dir("oi_kernel_test_")
    defer { let _ = fs.remove_all(tmp) }
    let mock_path = tmp + "/mock.jsonl"
    let plug_path = tmp + "/plug.js"
    let _ = fs.write_text(
        plug_path,
        "oi.registerTool({name:'p_echo', description:'echo', input_schema:{type:'object'}}, (inp) => 'PLUG:' + inp.v);\n" +
        "oi.on('before_tool', (ev) => ev.name === 'bash' && ev.input.command === 'blocked' ? {deny: 'nope'} : {});\n"
    )
    let script =
        "{\"tools\":[{\"name\":\"write\",\"input\":{\"path\":\"a.txt\",\"content\":\"hello\"}},{\"name\":\"read\",\"input\":{\"path\":\"a.txt\"}}]}\n" +
        "{\"tool\":\"p_echo\",\"input\":{\"v\":\"42\"}}\n" +
        "{\"tool\":\"codemode\",\"input\":{\"code\":\"const t = await tools.read({path:'a.txt'}); return t.trim();\"}}\n" +
        "{\"tool\":\"bash\",\"input\":{\"command\":\"blocked\"}}\n" +
        "{\"tool\":\"agent\",\"input\":{\"type\":\"explore\",\"task\":\"say hi\",\"description\":\"greet\"}}\n" +
        "{\"agent\":\"explore\",\"text\":\"SUBAGENT_REPORT\"}\n" +
        "{\"text\":\"ALL_DONE\"}\n"
    let _ = fs.write_text(mock_path, script)

    var env = Dict.new()
    env.set("HOME", tmp)
    env.set("XDG_CONFIG_HOME", tmp + "/cfg")
    env.set("XDG_DATA_HOME", tmp + "/data")
    var cfg = config.defaults(env)
    cfg.cwd = tmp
    cfg.no_save = true
    cfg.mode = config.MODE_YOLO
    cfg.provider = "mock"
    cfg.mock_script = mock_path
    cfg.plugin_files.push(plug_path)

    var res_open = open(env, cfg)
    assert(res_open.ok)
    var k = res_open.kernel
    defer { k.close() }
    assert(str.len(k.start_plane()) == 0)

    let sub = k.subscribe()
    let sid = k.new_session()
    let tr = k.prompt(sid, "run all checks")
    assert(str.len(tr.err) == 0 && str.eq(tr.stop_reason, "end_turn"))
    assert(str.eq(fs.read_text(tmp + "/a.txt"), "hello"))

    let path = k.store.head_path(sid)
    var saw_read = false
    var saw_plug = false
    var saw_cm = false
    var saw_denied = false
    var saw_sub = false
    var i: i64 = 0
    while i < path.len() {
        let ev = path.get(i)
        if str.eq(ev.kind, "tool_result") {
            if str.contains(ev.payload, "1\\thello") { saw_read = true }
            if str.contains(ev.payload, "PLUG:42") { saw_plug = true }
            if str.contains(ev.payload, "[codemode: 1 tool call") { saw_cm = true }
            if str.contains(ev.payload, "blocked by hook policy: nope") { saw_denied = true }
            if str.contains(ev.payload, "SUBAGENT_REPORT") { saw_sub = true }
        }
        i += 1
    }
    assert(saw_read && saw_plug && saw_cm && saw_denied && saw_sub)

    let upds = k.drain_updates(sub)
    var saw_text = false
    i = 0
    while i < upds.len() {
        if upds[i].kind == engine_types.UPD_TEXT && str.contains(upds[i].text, "ALL") { saw_text = true }
        i += 1
    }
    assert(saw_text)
    k.unsubscribe(sub)
}
