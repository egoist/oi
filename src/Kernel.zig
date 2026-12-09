//! The Kernel: one struct that owns all I/O, state and enforcement. The CLI,
//! the ACP server, the HTTP daemon and the C ABI library all drive this
//! same engine.
//!
//! Threading: the thread that opened the kernel is its main thread. It is
//! the only one that touches the store, the catalog, a JS runtime or a
//! client sink. Blocking work (tools, MCP requests, model streams) runs as
//! jobs on `io`; each job reports back through the completion queue and its
//! continuation runs on the main thread inside `pumpUntil`.

const Kernel = @This();

const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const Io = std.Io;

const config = @import("config.zig");
const json = @import("json.zig");
const util = @import("util.zig");
const Store = @import("Store.zig");
const llm = @import("llm.zig");
const transport = @import("transport.zig");
const dispatch = @import("dispatch.zig");
const gate = @import("gate.zig");
const Catalog = @import("catalog.zig").Catalog;
const Model = @import("catalog.zig").Model;
const catalog_mod = @import("catalog.zig");
const refreshCatalog = catalog_mod.refresh;
const SecretSet = @import("secrets.zig").Set;
const secretsFromEnv = @import("secrets.zig").fromEnv;
const scrubbedEnv = @import("secrets.zig").scrubbedEnv;
const ReplayState = @import("replay.zig").State;
pub const Scope = @import("Scope.zig");
const subagent = @import("subagent.zig");
const title = @import("title.zig");
const Shells = @import("shells.zig");
const Commands = @import("commands.zig");
const Skills = @import("skills.zig");
const rules = @import("rules.zig");

gpa: Allocator,
io: Io,
env: *const std.process.Environ.Map,
/// Process-lifetime allocations: config strings, the catalog, ids that
/// outlive a turn.
arena: std.heap.ArenaAllocator,

cfg: config.Config,
store: Store,
/// Shared HTTP(S) client for the model APIs (transport.zig).
http: std.http.Client,
secrets: SecretSet = .{},
catalog: Catalog = .{},
/// The default model for new root agents (`setModel`). A running agent
/// uses its scope's model.
model: Model = .{ .provider = "", .id = "" },
/// Credentials resolved so far, by model ref (see llm.credential).
creds: std.StringHashMapUnmanaged(llm.Credential) = .empty,
mock: ?*llm.Mock = null,
/// Set by `oi replay`: model turns and tool results come from a recording.
replay: ?*ReplayState = null,
/// The `oi __sandbox` helper ("" = run children unwrapped).
self_exe: []const u8 = "",
/// Scrubbed environment for shell and MCP children.
child_env: std.process.Environ.Map,
/// The root of every scope's cancel chain: Ctrl+C cancels everything.
cancel: Scope.Cancel = .{},
/// Live scopes (main thread). `base` is the sessionless scope plugin calls
/// run under when they name no session.
scopes: std.ArrayList(*Scope) = .empty,
base: *Scope = undefined,
asker: ?Asker = null,
/// Approvals waiting for a client's answer.
asks: std.ArrayList(PendingAsk) = .empty,
next_ask: u32 = 0,
/// Model streams in flight, so the pump can cancel them.
streams: std.ArrayList(StreamWatch) = .empty,
/// Agent profiles and running sub-agents (subagent.zig).
agents: subagent.Registry = .{},
/// Background shells (shells.zig).
shells: Shells.Registry = .{},
/// Custom slash commands (commands.zig) and skills (skills.zig).
commands: Commands.Registry = .{},
skills: Skills.Registry = .{},
/// Title requests in flight (title.zig).
titles: title.Registry = .{},
/// Claude Code processes kept for their sessions (claude_code.zig).
claude: @import("claude_code.zig").Registry = .{},
/// Sessions whose session_start hooks ran in this process (gpa keys).
started: std.StringHashMapUnmanaged(void) = .empty,

sinks_mu: Io.Mutex = .init,
sinks: std.ArrayList(Sink) = .empty,
next_sink: u32 = 0,

queue: Queue = .{},
/// Jobs started and not yet reaped by the pump.
inflight: usize = 0,
jobs: Io.Group = .init,
/// A background catalog download is running (main thread).
catalog_refreshing: bool = false,
/// Unix seconds before which `refreshCatalogInBackground` doesn't look again.
catalog_next_check: i64 = 0,
/// Called while a turn waits on the model or tools, so an interactive
/// client on the main thread can read keys and redraw. It must not call
/// back into the kernel.
tick_hook: ?Hook = null,

/// The QuickJS plane, when attached (plane.zig). The native core runs the
/// same without it.
ext: ?Extension = null,

// ---- client-facing types ----------------------------------------------------

/// A client-facing delta. Strings are borrowed for the duration of the sink call.
pub const Update = struct {
    kind: Kind,
    session_id: []const u8 = "",
    text: []const u8 = "",
    tool_id: []const u8 = "",
    tool_name: []const u8 = "",
    is_error: bool = false,
    /// Lineage of a sub-agent's session ("" for a root agent).
    parent_session_id: []const u8 = "",
    /// The parent's `agent` tool_use id that started this session.
    parent_tool_id: []const u8 = "",
    /// Agent profile name.
    agent: []const u8 = "",
    /// Nesting depth (0 = root).
    depth: u8 = 0,
    /// The root agent's session (= session_id for a root agent).
    root_session_id: []const u8 = "",
    /// text / thinking: the model message they belong to (one per step;
    /// recorded on the assistant event as `message_id`).
    message_id: []const u8 = "",
    /// tool_call: the input as JSON; agent_start: the task.
    raw: []const u8 = "",
    /// turn_end / agent_end: usage of the finished turn.
    tokens_in: i64 = 0,
    tokens_out: i64 = 0,
    cost_usd: f64 = 0,

    /// Values are part of the C ABI (include/oi.h).
    pub const Kind = enum(c_int) {
        text = 0,
        thinking = 1,
        tool_call = 2,
        tool_result = 3,
        notice = 4,
        @"error" = 5,
        turn_end = 6,
        /// A sub-agent started (text: its label; tool_id: the parent call).
        agent_start = 7,
        /// A sub-agent finished (text: stop reason).
        agent_end = 8,
        /// A sub-agent's progress line for clients (not model context).
        agent_status = 9,
        /// A root agent's turn started (text: the user message event id,
        /// or "" for a turn the kernel started on its own).
        turn_start = 10,
        /// A root session was named (text: the title): first after its
        /// first message, then again when the generated title replaces it.
        title = 11,

        pub fn name(k: Kind) []const u8 {
            return @tagName(k);
        }
    };
};

pub const Sink = struct {
    ctx: *anyopaque,
    func: *const fn (ctx: *anyopaque, u: Update) void,
    id: u32 = 0,

    pub fn init(ptr: anytype, comptime f: fn (@TypeOf(ptr), Update) void) Sink {
        const P = @TypeOf(ptr);
        return .{ .ctx = @ptrCast(ptr), .func = struct {
            fn call(ctx: *anyopaque, u: Update) void {
                f(@as(P, @ptrCast(@alignCast(ctx))), u);
            }
        }.call };
    }
};

pub const AskAnswer = enum {
    no,
    yes,
    always,

    pub fn parse(s: []const u8) AskAnswer {
        return std.meta.stringToEnum(AskAnswer, s) orelse .no;
    }
};

/// An approval request. Strings are borrowed for the duration of the
/// `Asker.ask` call; the client answers later (from any thread) with
/// `Kernel.answer(id, ...)`.
pub const Ask = struct {
    id: u32,
    session_id: []const u8,
    parent_session_id: []const u8 = "",
    /// Agent profile name ("" for a root agent).
    agent: []const u8 = "",
    /// Agent label ("explore · find retry logic").
    label: []const u8 = "",
    tool: []const u8,
    summary: []const u8,
    /// The tool_use id of the call ("" for Codemode / plugin inner calls).
    call_id: []const u8 = "",
    /// bash: the command and the directory it runs in.
    command: []const u8 = "",
    cwd: []const u8 = "",
    /// write / edit: the unified diff the call would make.
    diff: []const u8 = "",
    /// Rules an "always" answer saves (shown so the user knows what
    /// "always" means), e.g. "bash(git status *)".
    rules: []const []const u8 = &.{},
};

/// The optional parts of an approval request.
pub const AskExtra = struct {
    diff: []const u8 = "",
    rules: []const []const u8 = &.{},
};

/// Asks the attached client to approve a tool call. Asynchronous: a client
/// that can answer at once (a blocking terminal prompt) calls
/// `k.answer(ask.id, ..)` before returning; others answer when the user
/// decides. `dismiss` withdraws a request that no longer needs an answer
/// (its agent was cancelled).
pub const Asker = struct {
    ctx: *anyopaque,
    func: *const fn (ctx: *anyopaque, k: *Kernel, ask: Ask) void,
    dismiss_fn: ?*const fn (ctx: *anyopaque, id: u32) void = null,

    pub fn init(ptr: anytype, comptime f: fn (@TypeOf(ptr), *Kernel, Ask) void, comptime d: ?fn (@TypeOf(ptr), u32) void) Asker {
        const P = @TypeOf(ptr);
        return .{
            .ctx = @ptrCast(ptr),
            .func = struct {
                fn call(ctx: *anyopaque, k: *Kernel, ask: Ask) void {
                    f(@as(P, @ptrCast(@alignCast(ctx))), k, ask);
                }
            }.call,
            .dismiss_fn = if (d) |df| struct {
                fn call(ctx: *anyopaque, id: u32) void {
                    df(@as(P, @ptrCast(@alignCast(ctx))), id);
                }
            }.call else null,
        };
    }
};

const PendingAsk = struct {
    id: u32,
    scope: *Scope,
    cont: Cont,
    /// Monotonic ms after which the request is denied (0 = none).
    deadline_ms: i64 = 0,
};

/// A model stream the pump cancels when its scope is cancelled.
pub const StreamWatch = struct {
    cancel: *const Scope.Cancel,
    ctx: *anyopaque,
    stop: *const fn (ctx: *anyopaque, k: *Kernel) void,
    stopped: bool = false,
};

pub const Hook = struct {
    ctx: *anyopaque,
    func: *const fn (ctx: *anyopaque, k: *Kernel) void,

    pub fn init(ptr: anytype, comptime f: fn (@TypeOf(ptr), *Kernel) void) Hook {
        const P = @TypeOf(ptr);
        return .{ .ctx = @ptrCast(ptr), .func = struct {
            fn call(ctx: *anyopaque, k: *Kernel) void {
                f(@as(P, @ptrCast(@alignCast(ctx))), k);
            }
        }.call };
    }
};

// ---- continuations ------------------------------------------------------------

/// The outcome of an asynchronous operation: a JSON document (ok) or an
/// error message (!ok). The text is only valid during the continuation.
pub const Result = struct {
    ok: bool,
    text: []const u8 = "",

    pub fn success(text: []const u8) Result {
        return .{ .ok = true, .text = text };
    }
    pub fn failure(text: []const u8) Result {
        return .{ .ok = false, .text = text };
    }
};

/// A continuation: runs on the main thread with an operation's Result.
pub const Cont = struct {
    ctx: ?*anyopaque = null,
    func: ?*const fn (ctx: ?*anyopaque, k: *Kernel, r: Result) void = null,

    pub const none: Cont = .{};

    pub fn init(ptr: anytype, comptime f: fn (@TypeOf(ptr), *Kernel, Result) void) Cont {
        const P = @TypeOf(ptr);
        return .{ .ctx = @ptrCast(ptr), .func = struct {
            fn call(ctx: ?*anyopaque, k: *Kernel, r: Result) void {
                f(@as(P, @ptrCast(@alignCast(ctx.?))), k, r);
            }
        }.call };
    }

    pub fn run(c: Cont, k: *Kernel, r: Result) void {
        if (c.func) |f| f(c.ctx, k, r);
    }
};

// ---- extension seam ---------------------------------------------------------------

/// The interface the QuickJS plane implements (plane.zig). Every entry runs
/// on the main thread.
/// The session a tool or MCP lookup is for: its root session and that
/// session's cwd. It decides which MCP servers count: the user's, the
/// project's (the cwd's .oi/mcp.json) and those an ACP client gave the
/// session. The zero value means no session and no project.
pub const SessionRef = struct {
    sid: []const u8 = "",
    cwd: []const u8 = "",

    /// The root session of `s` (sub-agents use their root's servers).
    pub fn of(s: *Scope) SessionRef {
        const r = s.root();
        return .{ .sid = r.sid, .cwd = r.cwd };
    }
};

pub const Extension = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        /// Plugin and MCP tool lookup for a session.
        resolve: *const fn (ptr: *anyopaque, name: []const u8, who: SessionRef) ?dispatch.Resolved,
        /// The `input_schema` JSON object for a meta, plugin or MCP tool, or null when unknown.
        tool_schema: *const fn (ptr: *anyopaque, arena: Allocator, name: []const u8, who: SessionRef) ?json.Value,
        /// Runs a meta, plugin or MCP tool; `cont` receives the dispatch result.
        start: *const fn (ptr: *anyopaque, dc: dispatch.Ctx, tool: dispatch.Resolved, input: json.Value, cont: Cont) void,
        /// True when a plugin registered a hook for this event (hooks.zig).
        has_hook: *const fn (ptr: *anyopaque, event: []const u8) bool,
        /// Runs the plugin hook chain for an event with a JSON payload.
        /// Returns false when no hook is registered; otherwise `cont` later
        /// receives the payload with every hook's answer merged in, or a
        /// failure.
        hook: *const fn (ptr: *anyopaque, event: []const u8, payload: json.Value, cont: Cont) bool,
        /// Plugin `before_model` hooks. Returns false when none is
        /// registered; otherwise `cont` later receives "" (unchanged), a
        /// payload whose `messages` replace the context, or a failure.
        transform_messages: *const fn (ptr: *anyopaque, sid: []const u8, msgs: json.Value, cont: Cont) bool,
        /// `/mcp__server__prompt args`: fetches the MCP prompt. Returns
        /// false when `name` is not an MCP prompt; otherwise `cont` later
        /// receives a `context` event payload {"text", "blocks"?}.
        mcp_prompt: *const fn (ptr: *anyopaque, name: []const u8, args: []const u8, who: SessionRef, cont: Cont) bool,
        /// Lists commands contributed by extensions (MCP prompts) for a
        /// session's client menus; `cont` receives {"commands":
        /// [{"name","description","argument_hint"}]}.
        list_commands: *const fn (ptr: *anyopaque, who: SessionRef, cont: Cont) void,
        /// Appends plugin prompt sections to the system prompt.
        extra_prompt: *const fn (ptr: *anyopaque, w: *Io.Writer) Io.Writer.Error!void,
        /// Appends the meta tools and activated plugin / MCP tools of a
        /// session.
        extra_tools: *const fn (ptr: *anyopaque, arena: Allocator, path: []const Store.Event, who: SessionRef, tools: *json.Value) void,
        /// Drains JS microtasks, enforces deadlines; called every pump tick.
        pump: *const fn (ptr: *anyopaque) void,
        /// True while JS jobs can still make progress.
        pending: *const fn (ptr: *anyopaque) bool,
        /// Monotonic ms when the next plugin timer is due, or null.
        next_timer: *const fn (ptr: *anyopaque) ?i64,
        /// Records which plugins are loaded on a session (once per process).
        announce: *const fn (ptr: *anyopaque, sid: []const u8) void,
        shutdown: *const fn (ptr: *anyopaque) void,
    };
};

// ---- lifecycle ------------------------------------------------------------------

pub const OpenError = error{ OpenFailed, OutOfMemory };

/// A message explaining why `open` (or another fallible kernel call) failed.
pub const Diagnostic = config.Diagnostic;

pub const OpenOptions = struct {
    load_catalog_cache: bool = true,
    load_library: bool = true,
    resolve_model: bool = true,
};

/// Opens the kernel. `cfg` strings must outlive the kernel; they are
/// copied into its arena.
pub fn open(gpa: Allocator, io: Io, env: *const std.process.Environ.Map, cfg: config.Config, diag: *Diagnostic) OpenError!*Kernel {
    return openWith(gpa, io, env, cfg, .{}, diag);
}

pub fn openWith(gpa: Allocator, io: Io, env: *const std.process.Environ.Map, cfg: config.Config, opts: OpenOptions, diag: *Diagnostic) OpenError!*Kernel {
    const k = try gpa.create(Kernel);
    errdefer gpa.destroy(k);
    k.* = .{
        .gpa = gpa,
        .io = io,
        .env = env,
        .arena = .init(gpa),
        .cfg = cfg,
        .store = undefined,
        .http = .{ .allocator = gpa, .io = io },
        .child_env = .init(gpa),
    };
    errdefer k.arena.deinit();
    errdefer k.child_env.deinit();
    errdefer k.http.deinit();
    const a = k.arena.allocator();
    transport.configureClient(&k.http, a, env);

    if (!std.mem.eql(u8, cfg.db_path, ":memory:")) {
        Io.Dir.cwd().createDirPath(io, util.dirname(cfg.db_path)) catch {};
    }
    var msg: [256]u8 = undefined;
    @memset(&msg, 0);
    k.store = Store.open(io, cfg.db_path, &msg) catch {
        diag.set("{s}", .{std.mem.sliceTo(&msg, 0)}) catch {};
        return error.OpenFailed;
    };
    errdefer k.store.close();

    secretsFromEnv(&k.secrets, a, env) catch {};
    scrubbedEnv(&k.child_env, env) catch {};
    // The sandbox helper is this binary re-executed as `oi __sandbox`.
    // Embedders (liboi) point OI_SANDBOX_HELPER at an oi binary.
    const helper = util.getenv(env, "OI_SANDBOX_HELPER");
    if (helper.len > 0) {
        k.self_exe = helper;
    } else if (std.process.executablePathAlloc(io, a)) |exe| {
        if (isOiBinary(exe)) k.self_exe = exe;
    } else |_| {}

    k.catalog.init(a);
    if (opts.load_catalog_cache) k.catalog.loadCache(a, io, env, false);
    @import("subscription.zig").loadModels(&k.catalog, a, io, env);
    k.catalog.applyBaseUrlEnv(a, env) catch {};
    if (cfg.providers) |p| {
        k.catalog.applyConfig(a, p, diag) catch return error.OpenFailed;
    }
    if (std.mem.eql(u8, cfg.provider, "mock")) {
        if (cfg.mock_script.len == 0) {
            diag.set("provider=mock needs OI_MOCK_SCRIPT", .{}) catch {};
            return error.OpenFailed;
        }
        k.mock = llm.Mock.load(a, io, env, cfg.mock_script) catch {
            diag.set("cannot read mock script {s}", .{cfg.mock_script}) catch {};
            return error.OpenFailed;
        };
    }
    if (opts.resolve_model) {
        k.setModel(cfg.model, diag) catch {
            if (k.mock == null) return error.OpenFailed;
            k.model = .{ .provider = "mock", .id = "mock", .api = .anthropic_messages, .reasoning = true, .max_output = 64000, .images = true, .pdf = true, .audio = true };
        };
    }
    k.base = try Scope.create(k, .{ .sid = "" });
    if (opts.load_library) {
        k.agents.loadProfiles(k);
        k.commands.load(k);
        k.skills.load(k);
    }
    return k;
}

/// Ensures the cached model catalog on disk has been merged (no-op if already loaded).
pub fn ensureCatalogLoaded(k: *Kernel) void {
    if (k.catalog.loaded) return;
    k.reloadCatalog();
}

/// Reloads agent profiles, custom commands and skills from disk (`/reload`).
pub fn reloadLibrary(k: *Kernel) void {
    k.agents.loadProfiles(k);
    k.commands.load(k);
    k.skills.load(k);
}

pub fn close(k: *Kernel) void {
    // title requests may still be streaming: they need a working kernel
    k.titles.drain(k);
    // the plane unloads plugins (and their agent profiles) first
    if (k.ext) |e| e.vtable.shutdown(e.ptr);
    k.ext = null;
    k.agents.deinit(k);
    // background shells first: their readers run on the job group
    k.shells.deinit(k);
    k.claude.deinit(k);
    k.jobs.cancel(k.io);
    k.commands.deinit(k);
    k.skills.deinit(k);
    var sit = k.started.keyIterator();
    while (sit.next()) |key| k.gpa.free(key.*);
    k.started.deinit(k.gpa);
    for (k.queue.items.items) |c| k.gpa.free(c.result.text);
    k.base.release();
    // scopes still alive here were leaked by an unfinished operation
    while (k.scopes.items.len > 0) {
        const s = k.scopes.items[k.scopes.items.len - 1];
        s.refs = 1;
        s.release();
    }
    k.scopes.deinit(k.gpa);
    k.asks.deinit(k.gpa);
    k.streams.deinit(k.gpa);
    k.creds.deinit(k.gpa);
    k.store.close();
    k.http.deinit();
    k.child_env.deinit();
    k.sinks.deinit(k.gpa);
    k.queue.items.deinit(k.gpa);
    k.queue.batch.deinit(k.gpa);
    k.arena.deinit();
    k.gpa.destroy(k);
}

/// Only an oi executable understands `__sandbox`; a host program embedding
/// liboi must not be re-executed with it.
pub fn isOiBinary(path: []const u8) bool {
    const base = util.basename(path);
    return std.mem.eql(u8, base, "oi") or std.mem.startsWith(u8, base, "oi-") or std.mem.startsWith(u8, base, "oi.");
}

/// Merges oi's cached catalog again, then re-applies the layers above it:
/// subscription model lists, base-URL variables and config providers.
pub fn reloadCatalog(k: *Kernel) void {
    const a = k.arena.allocator();
    k.catalog.loadCache(a, k.io, k.env, true);
    @import("subscription.zig").loadModels(&k.catalog, a, k.io, k.env);
    k.catalog.applyBaseUrlEnv(a, k.env) catch {};
    if (k.cfg.providers) |p| {
        var d: Diagnostic = .{};
        k.catalog.applyConfig(a, p, &d) catch {};
    }
}

/// Revalidates oi's catalog in the background when it's missing or older
/// than `catalog.fresh_s`, and merges a new one on the main thread when it
/// arrives. Never blocks; cheap enough to call whenever a model list is
/// about to be shown. Main thread.
pub fn refreshCatalogInBackground(k: *Kernel) void {
    if (k.catalog_refreshing or k.mock != null) return;
    const now = Io.Clock.real.now(k.io).toSeconds();
    if (now < k.catalog_next_check) return;
    if (util.getenv(k.env, "OI_OFFLINE").len > 0) {
        k.catalog_next_check = std.math.maxInt(i64);
        return;
    }
    var scratch: std.heap.ArenaAllocator = .init(k.gpa);
    defer scratch.deinit();
    const due = catalog_mod.dueIn(scratch.allocator(), k.io, k.env);
    if (due > 0) {
        k.catalog_next_check = now + due;
        return;
    }
    k.catalog_refreshing = true;
    // not counted in `inflight`: nothing waits on it
    k.jobs.concurrent(k.io, catalogJob, .{k}) catch {
        k.catalog_refreshing = false;
        k.catalog_next_check = now + catalog_retry_s;
    };
}

/// After a failed download, the next attempt waits this long.
const catalog_retry_s = 5 * 60;

fn catalogJob(k: *Kernel) void {
    var arena: std.heap.ArenaAllocator = .init(k.gpa);
    defer arena.deinit();
    const r: Result = if (catalog_mod.download(k, arena.allocator(), true)) |d|
        .{ .ok = true, .text = @tagName(d) }
    else |e|
        .{ .ok = false, .text = @errorName(e) };
    k.complete(.init(k, catalogDone), r);
}

fn catalogDone(k: *Kernel, _: *Kernel, r: Result) void {
    k.catalog_refreshing = false;
    const now = Io.Clock.real.now(k.io).toSeconds();
    k.catalog_next_check = now + if (r.ok) catalog_mod.fresh_s else catalog_retry_s;
    if (r.ok and std.mem.eql(u8, r.text, "updated")) k.reloadCatalog();
}

/// Switches the model the loop talks to. An unknown ref triggers a one-time
/// refresh of oi's model catalog (unless OI_OFFLINE is set).
pub fn setModel(k: *Kernel, ref: []const u8, diag: *Diagnostic) error{OpenFailed}!void {
    if (!k.catalog.loaded and k.catalog.resolveExact(ref) == null) {
        k.ensureCatalogLoaded();
    }
    var m = k.catalog.resolve(ref);
    if (m == null and !k.catalog.loaded and util.getenv(k.env, "OI_OFFLINE").len == 0) {
        refreshCatalog(k) catch {};
        m = k.catalog.resolve(ref);
    }
    const model = m orelse {
        diag.set("unknown model \"{s}\" (try `oi models`, or use provider/model)", .{ref}) catch {};
        return error.OpenFailed;
    };
    if (model.api == .unsupported) {
        diag.set("{s} uses an API oi does not speak yet", .{ref}) catch {};
        return error.OpenFailed;
    }
    k.model = model;
    k.cfg.model = model.ref(k.arena.allocator()) catch ref;
}

/// The model that produced the last assistant turn on a session's branch
/// ("" when none). Allocated in `a`.
pub fn sessionLastModel(k: *Kernel, a: Allocator, sid: []const u8) []const u8 {
    const ev = (k.store.latestEventOnHeadPath(a, sid, "assistant") catch return "") orelse return "";
    const v = json.parseOrNull(a, ev.payload) orelse return "";
    const src = json.str(v, "src");
    const bar = std.mem.findScalar(u8, src, '|') orelse return "";
    return src[bar + 1 ..];
}

pub fn newSession(k: *Kernel, a: Allocator) Store.Error![]const u8 {
    return k.store.createSession(a, k.cfg.cwd, .{});
}

// ---- clients --------------------------------------------------------------------

pub fn subscribe(k: *Kernel, sink: Sink) u32 {
    k.sinks_mu.lockUncancelable(k.io);
    defer k.sinks_mu.unlock(k.io);
    k.next_sink += 1;
    var s = sink;
    s.id = k.next_sink;
    k.sinks.append(k.gpa, s) catch return 0;
    return s.id;
}

pub fn unsubscribe(k: *Kernel, id: u32) void {
    k.sinks_mu.lockUncancelable(k.io);
    defer k.sinks_mu.unlock(k.io);
    for (k.sinks.items, 0..) |s, i| {
        if (s.id == id) {
            _ = k.sinks.orderedRemove(i);
            return;
        }
    }
}

/// Delivers an update to every subscribed client (main thread).
pub fn emit(k: *Kernel, u: Update) void {
    k.sinks_mu.lockUncancelable(k.io);
    defer k.sinks_mu.unlock(k.io);
    for (k.sinks.items) |s| s.func(s.ctx, u);
}

/// Emits an update on behalf of a scope: session id and lineage filled in.
pub fn emitFor(k: *Kernel, s: *const Scope, u_in: Update) void {
    var u = u_in;
    u.session_id = s.sid;
    u.root_session_id = @constCast(s).root().sid;
    if (s.parent) |p| {
        u.parent_session_id = p.sid;
        u.parent_tool_id = s.parent_call;
    }
    u.agent = s.agent;
    u.depth = s.depth;
    k.emit(u);
}

/// Formats and emits a notice on behalf of a scope.
pub fn noticeFor(k: *Kernel, s: *const Scope, comptime fmt: []const u8, args: anytype) void {
    var buf: [1024]u8 = undefined;
    k.emitFor(s, .{ .kind = .notice, .text = std.fmt.bufPrint(&buf, fmt, args) catch fmt });
}

/// The live scope of a session's running agent, if any.
pub fn scopeOf(k: *Kernel, sid: []const u8) ?*Scope {
    if (sid.len == 0) return null;
    for (k.scopes.items) |s| {
        if (s.turn != null and std.mem.eql(u8, s.sid, sid)) return s;
    }
    return null;
}

// ---- approvals ----------------------------------------------------------------

/// Asks the attached client to approve a call made in `s`; `cont` receives
/// Result{text = "yes" | "always" | "no" | "none"} on the main thread.
/// Without a client the answer is "none" at once.
pub fn requestApproval(k: *Kernel, s: *Scope, tool: []const u8, summary: []const u8, call_id: []const u8, command: []const u8, extra: AskExtra, cont: Cont) void {
    const asker = k.asker orelse return k.complete(cont, .success("none"));
    k.next_ask += 1;
    const id = k.next_ask;
    s.retain();
    k.asks.append(k.gpa, .{ .id = id, .scope = s, .cont = cont }) catch {
        s.release();
        return k.complete(cont, .success("no"));
    };
    asker.func(asker.ctx, k, .{
        .id = id,
        .session_id = s.sid,
        .parent_session_id = if (s.parent) |p| p.sid else "",
        .agent = s.agent,
        .label = s.label,
        .tool = tool,
        .summary = summary,
        .call_id = call_id,
        .command = command,
        .cwd = s.cwd,
        .diff = extra.diff,
        .rules = extra.rules,
    });
}

/// Answers an approval request. Safe from any thread; an unknown or
/// already-settled id is ignored.
pub fn answer(k: *Kernel, id: u32, ans: AskAnswer) void {
    var buf: [32]u8 = undefined;
    const text = std.fmt.bufPrint(&buf, "{d} {s}", .{ id, @tagName(ans) }) catch return;
    k.complete(.init(k, struct {
        fn run(kk: *Kernel, _: *Kernel, r: Result) void {
            var it = std.mem.splitScalar(u8, r.text, ' ');
            const n = std.fmt.parseInt(u32, it.next() orelse "", 10) catch return;
            kk.settleAsk(n, it.next() orelse "no", false);
        }
    }.run), .success(text));
}

/// True while approval `id` still waits for an answer (main thread).
pub fn askPending(k: *const Kernel, id: u32) bool {
    for (k.asks.items) |x| if (x.id == id) return true;
    return false;
}

fn settleAsk(k: *Kernel, id: u32, ans: []const u8, dismiss: bool) void {
    for (k.asks.items, 0..) |x, i| if (x.id == id) {
        _ = k.asks.orderedRemove(i);
        if (dismiss) if (k.asker) |asker| if (asker.dismiss_fn) |d| d(asker.ctx, id);
        x.cont.run(k, .success(ans));
        x.scope.release();
        return;
    };
}

/// Denies approvals whose agent was cancelled.
fn expireAsks(k: *Kernel) void {
    var i = k.asks.items.len;
    while (i > 0) {
        i -= 1;
        if (i >= k.asks.items.len) continue;
        const x = k.asks.items[i];
        if (x.scope.cancel.requested()) k.settleAsk(x.id, "no", true);
    }
}

// ---- stream cancellation -----------------------------------------------------

pub fn watchStream(k: *Kernel, w: StreamWatch) void {
    k.streams.append(k.gpa, w) catch {};
}

pub fn unwatchStream(k: *Kernel, ctx: *anyopaque) void {
    for (k.streams.items, 0..) |w, i| if (w.ctx == ctx) {
        _ = k.streams.swapRemove(i);
        return;
    };
}

fn checkStreams(k: *Kernel) void {
    for (k.streams.items) |*w| {
        if (w.stopped or !w.cancel.requested()) continue;
        w.stopped = true;
        w.stop(w.ctx, k);
    }
}

/// Formats and emits a notice.
pub fn notice(k: *Kernel, sid: []const u8, comptime fmt: []const u8, args: anytype) void {
    var buf: [1024]u8 = undefined;
    k.emit(.{ .kind = .notice, .session_id = sid, .text = std.fmt.bufPrint(&buf, fmt, args) catch fmt });
}

/// Requests cancellation of every running turn. Safe from any thread or a
/// signal handler.
pub fn requestCancel(k: *Kernel) void {
    k.cancel.set();
}

/// True after `requestCancel` (until the next turn starts with no other
/// turn running).
pub fn cancelled(k: *const Kernel) bool {
    return k.cancel.requested();
}

/// Cancels one session's running agent and its sub-agents. Main thread.
pub fn cancelSession(k: *Kernel, sid: []const u8) bool {
    const s = k.scopeOf(sid) orelse return false;
    s.cancel.set();
    return true;
}

/// Number of scopes with a running turn.
pub fn runningTurns(k: *const Kernel) usize {
    var n: usize = 0;
    for (k.scopes.items) |s| n += @intFromBool(s.turn != null);
    return n;
}

/// An "always allow" answer for a call made in directory `cwd`: the rules
/// apply from now on (path rules anchored to `cwd`) and are saved to that
/// project's entry in the user's projects.json.
pub fn allowAlways(k: *Kernel, scratch: Allocator, cwd: []const u8, list: []const []const u8) void {
    if (list.len == 0) return;
    const ka = k.arena.allocator();
    for (list) |text| {
        const owned = rules.absolutize(ka, text, cwd) catch continue;
        const r = rules.parse(.allow, owned) catch continue;
        k.cfg.permissions.add(ka, r) catch {};
    }
    const path = config.addPermissionRules(scratch, k.io, k.env, cwd, list) catch |e| {
        k.notice("", "could not save the rule to projects.json: {s}", .{@errorName(e)});
        return;
    };
    const joined = std.mem.join(scratch, ", ", list) catch "";
    k.notice("", "always allowing {s} (saved to {s})", .{ joined, path });
}

// ---- event loop -------------------------------------------------------------------

pub const Queue = struct {
    mu: Io.Mutex = .init,
    cond: Io.Condition = .init,
    items: std.ArrayList(Completion) = .empty,
    /// Reusable drain buffer (main thread only) so `pumpFor` does 0 allocs/tick.
    batch: std.ArrayList(Completion) = .empty,
    /// Set by `wake()` under `mu` so signals arriving before wait aren't lost.
    woken: bool = false,
};

pub const Completion = struct {
    cont: Cont,
    result: Result,
    /// A job finished (the pump decrements `inflight`).
    from_job: bool = false,
};

/// Queues `cont(r)` to run on the main thread at the next pump tick. Safe
/// from any thread. `r.text` is copied.
pub fn complete(k: *Kernel, cont: Cont, r: Result) void {
    k.post(cont, r, false);
}

fn post(k: *Kernel, cont: Cont, r: Result, from_job: bool) void {
    const text = k.gpa.dupe(u8, r.text) catch "out of memory";
    k.queue.mu.lockUncancelable(k.io);
    defer k.queue.mu.unlock(k.io);
    k.queue.items.append(k.gpa, .{ .cont = cont, .result = .{ .ok = r.ok, .text = text }, .from_job = from_job }) catch {
        k.gpa.free(text);
        return;
    };
    k.queue.cond.signal(k.io);
}

/// Marks the start of a job that will report with `finishJob` (for jobs
/// that manage their own future, e.g. a cancellable model stream).
pub fn beginJob(k: *Kernel) void {
    k.inflight += 1;
}

/// Reports a job started with `beginJob`. Safe from any thread.
pub fn finishJob(k: *Kernel, cont: Cont, r: Result) void {
    k.post(cont, r, true);
}

/// Runs `func(arena, payload)` as a job off the main thread; `cont`
/// receives its Result on the main thread. The arena lives until the job
/// returns: anything the continuation needs must be in the Result text.
/// `payload` is copied; pointers in it must stay valid until `cont` runs.
pub fn spawn(k: *Kernel, cont: Cont, comptime func: anytype, payload: anytype) void {
    const P = @TypeOf(payload);
    const Job = struct {
        fn run(kk: *Kernel, c: Cont, p: P) void {
            var arena: std.heap.ArenaAllocator = .init(kk.gpa);
            defer arena.deinit();
            const r: Result = func(arena.allocator(), p);
            kk.post(c, r, true);
        }
    };
    k.inflight += 1;
    k.jobs.concurrent(k.io, Job.run, .{ k, cont, payload }) catch {
        // No unit of concurrency available: run it here. The continuation
        // still goes through the queue, so callers see the same ordering.
        Job.run(k, cont, payload);
    };
}

/// Pumps completions until `done.*` is true. Returns false when nothing can
/// make progress (no jobs in flight, nothing queued, no JS pending): the
/// awaited operation can never settle.
pub fn pumpUntil(k: *Kernel, done: *const bool) bool {
    return k.pump(done, false);
}

/// Like `pumpUntil`, but also returns (false) as soon as cancellation is
/// requested.
pub fn pumpUntilOrCancel(k: *Kernel, done: *const bool) bool {
    return k.pump(done, true);
}

fn pump(k: *Kernel, done: *const bool, stop_on_cancel: bool) bool {
    var batch: std.ArrayList(Completion) = .empty;
    defer batch.deinit(k.gpa);
    while (true) {
        k.housekeeping();
        if (k.tick_hook) |h| h.func(h.ctx, k);
        if (done.*) return true;
        if (stop_on_cancel and k.cancelled()) return false;

        k.queue.mu.lockUncancelable(k.io);
        if (k.queue.items.items.len == 0) {
            const js = if (k.ext) |e| e.vtable.pending(e.ptr) else false;
            if (k.inflight == 0 and !js and k.asks.items.len == 0 and k.agents.queued() == 0) {
                k.queue.mu.unlock(k.io);
                return false;
            }
            k.queue.cond.waitTimeout(k.io, &k.queue.mu, .{ .duration = .{ .raw = .fromMilliseconds(50), .clock = .awake } }) catch {};
        }
        std.mem.swap(std.ArrayList(Completion), &batch, &k.queue.items);
        k.queue.mu.unlock(k.io);

        for (batch.items) |c| {
            if (c.from_job) k.inflight -= 1;
            c.cont.run(k, c.result);
            k.gpa.free(c.result.text);
        }
        batch.clearRetainingCapacity();
    }
}

/// Per-tick work that is not a completion: JS microtasks and deadlines,
/// cancelled streams and approvals, queued sub-agents.
fn housekeeping(k: *Kernel) void {
    if (k.ext) |e| e.vtable.pump(e.ptr);
    k.checkStreams();
    k.expireAsks();
    k.agents.tick(k);
}

/// Pumps for up to `ms` milliseconds (or until a completion batch or `wake()` arrives).
/// For servers whose main thread also waits on client commands.
pub fn pumpFor(k: *Kernel, ms: i64) void {
    k.housekeeping();
    if (k.tick_hook) |h| h.func(h.ctx, k);
    k.queue.mu.lockUncancelable(k.io);
    if (k.queue.items.items.len == 0 and !k.queue.woken) {
        if (ms < 0) {
            k.queue.cond.waitUncancelable(k.io, &k.queue.mu);
        } else if (ms > 0) {
            k.queue.cond.waitTimeout(k.io, &k.queue.mu, .{ .duration = .{ .raw = .fromMilliseconds(ms), .clock = .awake } }) catch {};
        }
    }
    k.queue.woken = false;
    std.mem.swap(std.ArrayList(Completion), &k.queue.batch, &k.queue.items);
    k.queue.mu.unlock(k.io);
    for (k.queue.batch.items) |c| {
        if (c.from_job) k.inflight -= 1;
        c.cont.run(k, c.result);
        k.gpa.free(c.result.text);
    }
    k.queue.batch.clearRetainingCapacity();
}

/// Like `pumpFor`, but when completely idle (no active work, timers, or hooks)
/// blocks until `wake()` or a completion arrives instead of busy-polling.
pub fn pumpSmart(k: *Kernel, active_ms: i64) void {
    const js = if (k.ext) |e| e.vtable.pending(e.ptr) else false;
    const active = k.inflight > 0 or js or k.asks.items.len > 0 or k.agents.queued() > 0 or k.tick_hook != null;
    if (active) {
        k.pumpFor(active_ms);
        return;
    }
    const wait_ms: i64 = k.timerDueIn() orelse -1;
    k.pumpFor(wait_ms);
}

/// Milliseconds until the next plugin timer is due (0 when one is due
/// now), or null when none is armed. A client that pumps only while work
/// is running pumps again by then, so plugin timers fire while it idles.
pub fn timerDueIn(k: *Kernel) ?i64 {
    const e = k.ext orelse return null;
    const due = e.vtable.next_timer(e.ptr) orelse return null;
    return @max(due - util.monoMs(k.io), 0);
}

/// Wakes a thread blocked in `pumpFor` / `pumpUntil`. Safe from any thread.
pub fn wake(k: *Kernel) void {
    k.queue.mu.lockUncancelable(k.io);
    k.queue.woken = true;
    k.queue.cond.signal(k.io);
    k.queue.mu.unlock(k.io);
}

/// Runs queued continuations without waiting.
pub fn pumpOnce(k: *Kernel) void {
    const done = true;
    _ = k.pumpUntil(&done);
    // pumpUntil returns before draining when done is already set; drain here.
    var batch: std.ArrayList(Completion) = .empty;
    defer batch.deinit(k.gpa);
    k.queue.mu.lockUncancelable(k.io);
    std.mem.swap(std.ArrayList(Completion), &batch, &k.queue.items);
    k.queue.mu.unlock(k.io);
    for (batch.items) |c| {
        if (c.from_job) k.inflight -= 1;
        c.cont.run(k, c.result);
        k.gpa.free(c.result.text);
    }
}

test {
    _ = gate;
}
