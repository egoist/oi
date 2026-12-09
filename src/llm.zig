//! LLM supervisor: provider-neutral request/response types, credential
//! resolution, retry policy, and static dispatch to the wire adapter of the
//! resolved model (wire/*.zig). A scripted mock provider is used by tests.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const json = @import("json.zig");
const util = @import("util.zig");
const sse = @import("sse.zig");
const Kernel = @import("Kernel.zig");
const catalog = @import("catalog.zig");
const secrets = @import("secrets.zig");
const transport = @import("transport.zig");
const replay = @import("replay.zig");
const Scope = @import("Scope.zig");
const subscription = @import("subscription.zig");
const claude_code = @import("claude_code.zig");

pub const anthropic = @import("wire/anthropic.zig");
pub const responses = @import("wire/responses.zig");
pub const completions = @import("wire/completions.zig");
pub const gemini = @import("wire/gemini.zig");

pub const Purpose = enum { turn, compaction, review, title, plugin };

/// Canonical request. `messages` are Anthropic-shaped canonical messages
/// (agent.buildMessages); assistant messages carry "_src" provenance so each
/// adapter can decide which opaque reasoning artifacts it may replay.
pub const Request = struct {
    purpose: Purpose = .turn,
    system: []const u8,
    /// JSON array of canonical messages.
    messages: json.Value,
    /// JSON array of {name, description, input_schema} (+ private `_deferred`).
    tools: json.Value,
    max_tokens: u32 = 0,
    /// The model to call (default: the kernel's default model).
    model: ?catalog.Model = null,
    /// Reasoning effort (default: the configured effort).
    effort: []const u8 = "",
    /// Fast mode (default: the configured setting); sent only to models that have it.
    fast: ?bool = null,
    /// Prompt-cache routing key (the root session id), for APIs that take one.
    cache_key: []const u8 = "",
    /// Agent profile of the caller ("" = root); routes mock script lines.
    agent: []const u8 = "",
    /// The calling session (replay routes recorded turns by it).
    session_id: []const u8 = "",
    /// Cancellation token (default: the kernel's root token).
    cancel: ?*const Scope.Cancel = null,
    /// Estimated input tokens (0 = unknown): near a full context window
    /// the output limit is lowered so input and output still fit.
    input_estimate: i64 = 0,

    pub fn modelOf(r: Request, k: *const Kernel) catalog.Model {
        return r.model orelse k.model;
    }

    pub fn effortOf(r: Request, k: *const Kernel) []const u8 {
        return if (r.effort.len > 0) r.effort else k.cfg.effort;
    }

    pub fn fastOf(r: Request, k: *const Kernel) bool {
        return r.fast orelse k.cfg.fast;
    }

    pub fn cancelOf(r: Request, k: *const Kernel) *const Scope.Cancel {
        return r.cancel orelse &k.cancel;
    }
};

/// Streaming callbacks. They run on the main thread.
pub const Callbacks = struct {
    ctx: ?*anyopaque = null,
    on_text: ?*const fn (ctx: ?*anyopaque, s: []const u8) void = null,
    on_thinking: ?*const fn (ctx: ?*anyopaque, s: []const u8) void = null,
};

pub const StopReason = []const u8;

pub const Result = struct {
    /// JSON array of canonical content blocks.
    content: json.Value = .null,
    /// Canonical: end_turn | tool_use | max_tokens | refusal | pause_turn.
    stop_reason: []const u8 = "",
    model: []const u8 = "",
    id: []const u8 = "",
    /// Input incl. cache reads and writes.
    tokens_in: i64 = 0,
    tokens_out: i64 = 0,
    cache_read: i64 = 0,
    cache_write: i64 = 0,
    cost_usd: f64 = 0,
    /// The provider ran the call in fast mode (premium pricing).
    fast: bool = false,
    /// tool_use id -> raw partial JSON that failed to parse.
    invalid_inputs: std.array_hash_map.String([]const u8) = .empty,
    err: []const u8 = "",
    /// The provider rejected the request as larger than the model's
    /// context window (`err` says so too).
    overflow: bool = false,
    request_bytes: usize = 0,

    pub fn contentItems(r: Result) []json.Value {
        return json.items(r.content);
    }
};

pub const Credential = struct {
    value: []const u8,
    /// Authorization: Bearer (vs. the API's native key header).
    bearer: bool = false,
    /// For `oi doctor`: env var name, "keychain", ...
    source: []const u8 = "",
    /// A subscription login (`oi login`): refreshed when it expires.
    login: ?subscription.Kind = null,
    /// The login's account (Codex: chatgpt-account-id).
    account: []const u8 = "",
    /// Unix seconds; 0 when unknown.
    expires_at: i64 = 0,
};

pub const WireRequest = struct {
    url: []const u8,
    headers: std.ArrayList(transport.Header) = .empty,
    body: []const u8,

    pub fn header(w: *WireRequest, a: Allocator, name: []const u8, value: []const u8) Allocator.Error!void {
        try w.headers.append(a, .{ .name = name, .value = value });
    }
};

/// State shared by every adapter while one response streams in. Adapters
/// run on the stream worker: they build `res` in `a` and report deltas
/// through `text` / `thinking`, which forward to the main thread.
pub const Call = struct {
    const PendingKind = enum { none, text, thinking };
    const DeltaKind = enum { text, thinking };

    k: *Kernel,
    a: Allocator,
    model: catalog.Model,
    res: *Result,
    cb: Callbacks = .{},
    /// Deltas are delivered on the main thread (false: call cb directly).
    forward: bool = true,
    got_output: bool = false,
    done: bool = false,
    retryable_err: bool = false,
    /// Per-socket-read coalescing buffer so bursts of SSE events in one TCP
    /// packet cross the worker -> main-thread queue in a single post/emit.
    pending: std.ArrayList(u8) = .empty,
    pending_kind: PendingKind = .none,

    pub fn deinitPending(c: *Call) void {
        c.pending.deinit(std.heap.c_allocator);
        c.pending_kind = .none;
    }

    pub fn text(c: *Call, s: []const u8) void {
        c.got_output = true;
        if (s.len == 0 or c.cb.on_text == null) return;
        c.deliver(s, .text);
    }

    pub fn thinking(c: *Call, s: []const u8) void {
        c.got_output = true;
        if (s.len == 0 or c.cb.on_thinking == null) return;
        c.deliver(s, .thinking);
    }

    pub fn toolStart(c: *Call) void {
        c.got_output = true;
        c.flushPending();
    }

    pub fn flushPending(c: *Call) void {
        if (c.pending.items.len == 0 or c.pending_kind == .none) return;
        const kind = c.pending_kind;
        const s = c.pending.items;
        switch (kind) {
            .text => c.postDelta(s, .text),
            .thinking => c.postDelta(s, .thinking),
            .none => {},
        }
        c.pending.clearRetainingCapacity();
        c.pending_kind = .none;
    }

    fn deliver(c: *Call, s: []const u8, comptime which: DeltaKind) void {
        const f = switch (which) {
            .text => c.cb.on_text.?,
            .thinking => c.cb.on_thinking.?,
        };
        if (!c.forward) return f(c.cb.ctx, s);
        const want: PendingKind = if (which == .text) .text else .thinking;
        if (c.pending_kind != .none and c.pending_kind != want) c.flushPending();
        c.pending_kind = want;
        c.pending.appendSlice(std.heap.c_allocator, s) catch {
            c.flushPending();
            c.postDelta(s, which);
            return;
        };
        if (c.pending.items.len >= 1024) c.flushPending();
    }

    fn postDelta(c: *Call, s: []const u8, comptime which: DeltaKind) void {
        c.k.complete(.init(c, struct {
            fn run(call: *Call, _: *Kernel, r: Kernel.Result) void {
                const g = switch (which) {
                    .text => call.cb.on_text.?,
                    .thinking => call.cb.on_thinking.?,
                };
                g(call.cb.ctx, r.text);
            }
        }.run), .success(s));
    }

    /// Tool arguments arrive as streamed JSON text and are not validated by
    /// any server: unparsable or truncated input becomes an INVALID_JSON
    /// tool error, and the block gets an empty object.
    pub fn parseToolInput(c: *Call, id: []const u8, raw: []const u8) json.Value {
        if (util.trimSpace(raw).len == 0) return json.emptyObject();
        if (json.parseOrNull(c.a, raw)) |v| {
            if (v == .object) return v;
            // Some OpenAI-compatible gateways double-encode the whole arguments object as a JSON string.
            if (v == .string) if (json.parseOrNull(c.a, v.string)) |inner| if (inner == .object) return inner;
        }
        c.res.invalid_inputs.put(c.a, c.a.dupe(u8, id) catch id, c.a.dupe(u8, raw) catch raw) catch {};
        return json.emptyObject();
    }

    pub fn fail(c: *Call, comptime fmt: []const u8, args: anytype) void {
        c.res.err = std.fmt.allocPrint(c.a, fmt, args) catch "out of memory";
    }
};

/// The four wire adapters share this shape; `complete` dispatches on the
/// model's API at compile time.
fn Adapter(comptime api: catalog.WireApi) type {
    return switch (api) {
        .anthropic_messages => anthropic,
        .openai_responses => responses,
        .openai_completions => completions,
        .google_generative => gemini,
        .claude_code, .unsupported => unreachable,
    };
}

/// Builds the wire request for `m` (used by the mock and replay providers to
/// record request bodies in a real wire format).
pub fn buildRequest(a: Allocator, k: *Kernel, m: catalog.Model, cred: Credential, req: Request) Allocator.Error!WireRequest {
    return switch (m.api) {
        .unsupported, .claude_code => anthropic.build(a, k, m, cred, req),
        inline else => |api| Adapter(api).build(a, k, m, cred, req),
    };
}

// ---- credentials ------------------------------------------------------------------
// Order: provider `api_key` ref from config -> provider env vars (the catalog
// list, e.g. GEMINI_API_KEY) -> OS keychain item named after the provider.
// Keyless local servers (ollama, lmstudio, loopback URLs) need none.

pub const CredentialError = error{ NoCredentials, OutOfMemory };

/// Resolves the credential for `m`; strings in `a`. On failure `msg` is set.
pub fn credential(k: *Kernel, a: Allocator, m: catalog.Model, msg: *[]const u8) CredentialError!Credential {
    if (subscription.Kind.of(m.provider)) |kind| return subscription.credential(k, a, kind, msg);
    // Claude Code signs in by itself: oi never sees the credential
    if (m.api == .claude_code) {
        const exe = claude_code.executable(a, k.io, k.env) orelse {
            msg.* = claude_code.not_installed;
            return error.NoCredentials;
        };
        return .{ .value = "", .source = try std.fmt.allocPrint(a, "Claude Code's sign-in ({s})", .{exe}) };
    }
    const p = k.catalog.get(m.provider);
    var c: Credential = .{ .value = "" };
    if (p) |pp| {
        if (pp.api_key.env.len > 0) {
            c = .{ .value = util.getenv(k.env, pp.api_key.env), .source = pp.api_key.env };
        } else if (pp.api_key.keychain.len > 0) {
            c = .{ .value = secrets.keychainGet(a, k.io, pp.api_key.keychain) orelse "", .source = "keychain" };
        }
    }
    if (c.value.len == 0 and std.mem.eql(u8, m.provider, "anthropic")) {
        const tok = util.getenv(k.env, "ANTHROPIC_AUTH_TOKEN");
        if (tok.len > 0 and util.getenv(k.env, "ANTHROPIC_API_KEY").len == 0) c = .{ .value = tok, .bearer = true, .source = "ANTHROPIC_AUTH_TOKEN" };
    }
    if (c.value.len == 0) if (p) |pp| for (pp.env) |e| {
        const v = util.getenv(k.env, e);
        if (v.len > 0) {
            c = .{ .value = v, .source = e };
            break;
        }
    };
    if (c.value.len == 0) {
        if (secrets.keychainGet(a, k.io, m.provider)) |v| c = .{ .value = v, .source = "keychain" };
    }
    if (c.value.len == 0) {
        // OpenCode Zen serves its free models without an account
        if (std.mem.eql(u8, m.provider, "opencode") and m.cost.input == 0 and m.cost.output == 0) {
            return .{ .value = "public", .bearer = m.api != .anthropic_messages, .source = "none (free tier)" };
        }
        if (!std.mem.eql(u8, m.provider, "opencode") and isLocalUrl(m.base_url)) return .{ .value = "local", .bearer = true, .source = "none (local)" };
        const envs = if (p) |pp| try std.mem.join(a, " or ", pp.env) else "";
        msg.* = try std.fmt.allocPrint(a, "no credentials for {s}: set {s}, or run `oi secret set {s}`", .{ m.provider, if (envs.len > 0) envs else "an API key", m.provider });
        return error.NoCredentials;
    }
    if (m.api != .anthropic_messages and m.api != .google_generative) c.bearer = true;
    var up_buf: [64]u8 = undefined;
    const label = if (!std.mem.eql(u8, c.source, "keychain")) c.source else std.ascii.upperString(up_buf[0..@min(64, m.provider.len)], m.provider[0..@min(64, m.provider.len)]);
    k.secrets.add(k.arena.allocator(), k.io, label, c.value);
    return c;
}

pub fn isLocalUrl(url: []const u8) bool {
    return std.mem.startsWith(u8, url, "http://127.0.0.1") or std.mem.startsWith(u8, url, "http://localhost") or std.mem.startsWith(u8, url, "http://[::1]");
}

/// OpenCode's inference gateway (Zen, and Go under /go) routes a
/// conversation by `x-opencode-session`, for prompt-cache affinity; Go
/// rejects requests without it. The root session id names every turn of a
/// conversation, subagents included.
pub fn openCodeSessionHeader(a: Allocator, w: *WireRequest, m: catalog.Model, req: Request) Allocator.Error!void {
    if (std.mem.indexOf(u8, m.base_url, "opencode.ai/inference") == null) return;
    const session = if (req.cache_key.len > 0) req.cache_key else req.session_id;
    if (session.len > 0) try w.header(a, "x-opencode-session", session);
}

/// Fallback output limit when neither `max_tokens` nor the model catalog sets one.
pub const default_max_tokens: u32 = 64000;

/// The output limit for `m`: `requested` (0 = the configured max_tokens, or
/// when that is 0, the model's own max_output with a 64000 fallback), clamped
/// to the model's own limit when known.
pub fn outputLimit(k: *const Kernel, m: catalog.Model, requested: u32) u32 {
    var n = if (requested > 0)
        requested
    else if (k.cfg.max_tokens > 0)
        k.cfg.max_tokens
    else if (m.max_output > 0)
        m.max_output
    else
        default_max_tokens;
    if (m.max_output > 0) n = @min(n, m.max_output);
    return n;
}

/// A request's output limit. Close to a full context window it is lowered
/// so the estimated input and the output fit together (APIs reject a
/// request whose input plus max_tokens exceeds the window), but never
/// below a useful size: past that point compaction has to make room.
pub fn maxTokens(k: *const Kernel, m: catalog.Model, req: Request) u32 {
    var n = outputLimit(k, m, req.max_tokens);
    if (m.context_window > 0 and req.input_estimate > 0) {
        const room = @as(i64, m.context_window) - req.input_estimate - 2048;
        if (room >= 4096 and room < n) n = @intCast(room);
    }
    return n;
}

/// Whether a failed request was refused for being larger than the model's
/// context window, from its HTTP status (0 for an error reported inside a
/// stream) and error text. Providers word it differently; rate limits that
/// mention tokens per minute are 429s and never match.
pub fn isContextOverflow(status: u16, text: []const u8) bool {
    if (status == 413) return true; // request too large (Anthropic: request_too_large)
    if (status != 0 and status != 400 and status != 422) return false;
    var buf: [4096]u8 = undefined;
    const low = std.ascii.lowerString(&buf, text[0..@min(text.len, buf.len)]);
    const has = struct {
        fn f(h: []const u8, n: []const u8) bool {
            return std.mem.find(u8, h, n) != null;
        }
    }.f;
    const needles = [_][]const u8{
        "prompt is too long", // Anthropic
        "prompt too long",
        "input is too long",
        "context_length_exceeded", // OpenAI
        "maximum context length", // OpenAI, OpenRouter, vLLM
        "context length exceeded",
        "exceeds the maximum number of tokens", // Gemini
        "too many input tokens",
        "reduce the length of the messages",
        "request_too_large",
    };
    for (needles) |n| if (has(low, n)) return true;
    // "input length and `max_tokens` exceed context limit", "exceeds the
    // context window", "input length exceeds the context length"
    if (has(low, "exceed") and (has(low, "context limit") or has(low, "context window") or has(low, "context length"))) return true;
    return false;
}

// ---- dispatch -----------------------------------------------------------------

/// Starts one model call. Never blocks: the HTTP stream runs as a job and
/// `cont` runs on the main thread once `out` holds the result (retries
/// included). Allocations (the result included) go to `a`, which the stream
/// worker uses until `cont` runs: the caller must not touch `a` meanwhile.
pub fn start(k: *Kernel, a: Allocator, req: Request, cb: Callbacks, out: *Result, cont: Kernel.Cont) void {
    if (k.replay != null) {
        out.* = replay.complete(k, a, req);
        return k.complete(cont, .success(""));
    }
    if (k.mock) |m| {
        out.* = m.complete(k, a, req, cb);
        if (Mock.last_delay_ms > 0) {
            return k.spawn(cont, sleepJob, SleepJob{ .io = k.io, .ms = Mock.last_delay_ms, .cancel = req.cancelOf(k) });
        }
        return k.complete(cont, .success(""));
    }
    const m = req.modelOf(k);
    out.* = .{};
    if (m.api == .unsupported) {
        out.err = std.fmt.allocPrint(a, "{s}/{s} has no supported wire API", .{ m.provider, m.id }) catch "unsupported model";
        return k.complete(cont, .success(""));
    }
    if (m.api == .claude_code) return claude_code.start(k, a, m, req, cb, out, cont);
    const cred = credentialCached(k, a, m, &out.err) orelse return k.complete(cont, .success(""));
    if (cred.login) |kind| if (subscription.staleAt(cred.expires_at, @divTrunc(util.nowNs(k.io), std.time.ns_per_s))) {
        return Reauth.begin(k, a, m, kind, cred.value, req, cb, out, cont);
    };
    beginOp(k, a, m, cred, req, cb, out, cont, false);
}

fn beginOp(k: *Kernel, a: Allocator, m: catalog.Model, cred: Credential, req: Request, cb: Callbacks, out: *Result, cont: Kernel.Cont, reauthed: bool) void {
    switch (m.api) {
        .unsupported, .claude_code => unreachable,
        inline else => |api| Op(Adapter(api)).begin(k, a, m, cred, req, cb, out, cont, reauthed),
    }
}

/// A subscription token about to expire: refreshed off the main thread,
/// then the call starts.
const Reauth = struct {
    k: *Kernel,
    a: Allocator,
    m: catalog.Model,
    kind: subscription.Kind,
    req: Request,
    cb: Callbacks,
    out: *Result,
    cont: Kernel.Cont,

    fn begin(k: *Kernel, a: Allocator, m: catalog.Model, kind: subscription.Kind, stale: []const u8, req: Request, cb: Callbacks, out: *Result, cont: Kernel.Cont) void {
        const r = a.create(Reauth) catch {
            out.err = "out of memory";
            return k.complete(cont, .success(""));
        };
        r.* = .{ .k = k, .a = a, .m = m, .kind = kind, .req = req, .cb = cb, .out = out, .cont = cont };
        subscription.refreshAsync(k, kind, stale, .init(r, done));
    }

    fn done(r: *Reauth, k: *Kernel, res: Kernel.Result) void {
        const cred = adoptRefresh(k, r.a, r.m, r.kind, res, &r.out.err) orelse return r.cont.run(k, .success(""));
        beginOp(k, r.a, r.m, cred, r.req, r.cb, r.out, r.cont, true);
    }
};

/// The credential of a refreshed login (a `subscription.refreshAsync`
/// result), cached for `m`; null with `err` set when the refresh failed.
fn adoptRefresh(k: *Kernel, a: Allocator, m: catalog.Model, kind: subscription.Kind, res: Kernel.Result, err: *[]const u8) ?Credential {
    if (!res.ok) {
        err.* = a.dupe(u8, res.text) catch "the sign-in could not be refreshed";
        return null;
    }
    const ka = k.arena.allocator();
    const cred = subscription.adopt(k, ka, kind, res.text) orelse {
        err.* = "the refreshed sign-in is not valid";
        return null;
    };
    if (m.ref(ka)) |ref| k.creds.put(k.gpa, ref, cred) catch {} else |_| {}
    return cred;
}

/// The credential for `m`, resolved once per model ref (kernel arena).
/// Null, with `err` set (in `a`), when there is none.
fn credentialCached(k: *Kernel, a: Allocator, m: catalog.Model, err: *[]const u8) ?Credential {
    const ka = k.arena.allocator();
    var ref_buf: [256]u8 = undefined;
    const ref = std.fmt.bufPrint(&ref_buf, "{s}/{s}", .{ m.provider, m.id }) catch (m.ref(a) catch {
        err.* = "out of memory";
        return null;
    });
    if (k.creds.get(ref)) |c| return c;
    var msg: []const u8 = "";
    const cred = credential(k, ka, m, &msg) catch |e| {
        err.* = if (e == error.NoCredentials) (a.dupe(u8, msg) catch msg) else "out of memory";
        return null;
    };
    const key = ka.dupe(u8, ref) catch return cred;
    k.creds.put(k.gpa, key, cred) catch {};
    return cred;
}

/// One model call in flight: attempts, retry timers and the stream job.
/// Lives in the caller's arena until `cont` runs.
fn Op(comptime A: type) type {
    return struct {
        const Self = @This();

        k: *Kernel,
        a: Allocator,
        m: catalog.Model,
        cred: Credential,
        req: Request,
        cb: Callbacks,
        out: *Result,
        cont: Kernel.Cont,
        cancel: *const Scope.Cancel,
        wreq: WireRequest,
        /// A subscription token was already refreshed for this call.
        reauthed: bool,
        attempt: usize = 0,
        call: Call = undefined,
        state: A.State = undefined,
        stream: transport.Stream = .{},
        future: ?Io.Future(void) = null,
        /// The pump cancelled the stream's future (it must not be awaited).
        stopped: bool = false,

        fn begin(k: *Kernel, a: Allocator, m: catalog.Model, cred: Credential, req: Request, cb: Callbacks, out: *Result, cont: Kernel.Cont, reauthed: bool) void {
            const wreq = wire(k, a, m, cred, req) catch {
                out.err = "out of memory";
                return k.complete(cont, .success(""));
            };
            const op = a.create(Self) catch {
                out.err = "out of memory";
                return k.complete(cont, .success(""));
            };
            op.* = .{ .k = k, .a = a, .m = m, .cred = cred, .req = req, .cb = cb, .out = out, .cont = cont, .cancel = req.cancelOf(k), .wreq = wreq, .reauthed = reauthed };
            op.attemptNow();
        }

        fn wire(k: *Kernel, a: Allocator, m: catalog.Model, cred: Credential, req: Request) Allocator.Error!WireRequest {
            var wreq = try A.build(a, k, m, cred, req);
            if (k.catalog.get(m.provider)) |p| {
                var it = p.headers.iterator();
                while (it.next()) |h| try wreq.header(a, h.key_ptr.*, h.value_ptr.*);
            }
            return wreq;
        }

        /// The subscription backend refused the token: refresh it once, then
        /// try again.
        fn reauth(op: *Self, kind: subscription.Kind) void {
            op.reauthed = true;
            subscription.refreshAsync(op.k, kind, op.cred.value, .init(op, reauthDone));
        }

        fn reauthDone(op: *Self, k: *Kernel, r: Kernel.Result) void {
            op.out.* = .{};
            const cred = adoptRefresh(k, op.a, op.m, op.cred.login.?, r, &op.out.err) orelse return op.settle();
            if (op.cancel.requested()) {
                op.out.err = "cancelled";
                return op.settle();
            }
            op.cred = cred;
            op.wreq = wire(k, op.a, op.m, cred, op.req) catch {
                op.out.err = "out of memory";
                return op.settle();
            };
            op.attemptNow();
        }

        fn attemptNow(op: *Self) void {
            const k = op.k;
            op.out.* = .{};
            op.stream = .{};
            op.stopped = false;
            op.future = null;
            op.call = .{ .k = k, .a = op.a, .model = op.m, .res = op.out, .cb = op.cb };
            op.state = A.State.init(&op.call);
            k.beginJob();
            op.future = k.io.concurrent(work, .{op}) catch {
                work(op);
                return;
            };
            k.watchStream(.{ .cancel = op.cancel, .ctx = op, .stop = stop });
        }

        fn flushState(st: *A.State) void {
            st.call.flushPending();
        }

        fn work(op: *Self) void {
            defer op.call.deinitPending();
            op.stream = transport.post(op.k, op.a, op.wreq.url, op.wreq.headers.items, op.wreq.body, sse.Handler.initWithFlush(&op.state, A.State.onEvent, flushState), op.cancel);
            op.call.flushPending();
            op.k.finishJob(.init(op, finished), .success(""));
        }

        /// Pump: the scope was cancelled. Interrupts the blocking read; the
        /// worker still posts `finished`.
        fn stop(ctx: *anyopaque, k: *Kernel) void {
            const op: *Self = @ptrCast(@alignCast(ctx));
            if (op.future) |*f| {
                op.stopped = true;
                f.cancel(k.io);
            }
        }

        /// Frees `op.state` before every exit. Never `defer` it: `settle` runs
        /// the caller's continuation synchronously, and that may free `op`
        /// (it lives in the caller's allocator), so a deferred deinit would
        /// touch freed memory.
        fn finished(op: *Self, k: *Kernel, _: Kernel.Result) void {
            k.unwatchStream(op);
            if (op.future) |*f| if (!op.stopped) f.await(k.io);
            op.future = null;
            const res = op.out;
            const s = op.stream;
            res.request_bytes = op.wreq.body.len;
            var retry = false;
            if (s.cancelled or op.stopped) {
                res.err = "cancelled";
            } else if (!s.ok()) {
                if (s.status == 401 and !op.reauthed and !op.call.got_output) if (op.cred.login) |kind| {
                    op.state.deinit();
                    return op.reauth(kind);
                };
                res.err = s.errorMessage(op.a) catch "request failed";
                res.overflow = isContextOverflow(s.status, s.err_body) or isContextOverflow(s.status, res.err);
                retry = s.retryable() and !op.call.got_output;
                if (op.cred.login) |kind| if (s.status == 429 and subscription.isUsageLimit(s.err_body)) {
                    // waiting seconds cannot help with a plan's usage window
                    retry = false;
                    res.err = std.fmt.allocPrint(op.a, "{s} (your {s} plan's usage limit; `oi usage` shows when it resets)", .{ res.err, kind.info().name }) catch res.err;
                };
            } else if (res.err.len > 0) {
                res.overflow = isContextOverflow(0, res.err);
                retry = op.call.retryable_err and !op.call.got_output;
            } else if (!op.call.done) {
                res.err = "stream ended before the response completed";
                retry = !op.call.got_output;
            } else {
                op.state.finish();
            }
            // idempotent: `finish` already freed it on the success path
            op.state.deinit();
            if (retry and !op.cancel.requested() and op.attempt + 1 < max_attempts) {
                if (retryDelayMs(k.io, op.attempt + 1, s.retry_after_ms)) |wait| {
                    op.attempt += 1;
                    k.notice("", "retrying model request in {d:.1}s (attempt {d} of {d}): {s}", .{ @as(f64, @floatFromInt(wait)) / 1000, op.attempt + 1, max_attempts, util.firstLine(res.err, 160) });
                    k.spawn(.init(op, retryNow), sleepJob, SleepJob{ .io = k.io, .ms = wait, .cancel = op.cancel });
                    return;
                }
                res.err = std.fmt.allocPrint(op.a, "{s} (the provider asked to retry after {d}s)", .{ res.err, @divTrunc(s.retry_after_ms, 1000) }) catch res.err;
            }
            op.settle();
        }

        fn retryNow(op: *Self, _: *Kernel, r: Kernel.Result) void {
            if (!r.ok) {
                op.out.err = "cancelled";
                return op.settle();
            }
            op.attemptNow();
        }

        fn settle(op: *Self) void {
            const res = op.out;
            if (res.err.len == 0 and res.cost_usd == 0) {
                const uncached = res.tokens_in - res.cache_read - res.cache_write;
                res.cost_usd = op.m.costUsd(@max(uncached, 0), res.cache_read, res.cache_write, res.tokens_out);
                if (res.fast) res.cost_usd = fastCost(op.m, res);
            }
            if (res.err.len == 0 and res.model.len == 0) res.model = op.m.id;
            if (res.content == .null) res.content = json.emptyArray(op.a);
            op.cont.run(op.k, .success(""));
        }
    };
}

/// Attempts per model call, the first included. With the delays below a
/// call keeps trying for about two minutes before it gives up.
pub const max_attempts = 8;
/// The longest single wait, and the longest Retry-After that is honoured
/// (a provider asking for more is not waited for).
const max_delay_ms: i64 = 60_000;
const max_retry_after_ms: i64 = 5 * 60_000;

/// The wait before retry number `retry` (1-based): the provider's
/// Retry-After when it sent one, else exponential backoff from one second,
/// both with up to 20% jitter so clients that failed together spread out.
/// Null when the provider asked for a longer wait than is worth blocking on.
pub fn retryDelayMs(io: Io, retry: usize, retry_after_ms: i64) ?i64 {
    if (retry_after_ms > max_retry_after_ms) return null;
    var rnd: [2]u8 = undefined;
    io.random(&rnd);
    const jitter: i64 = @mod(@as(i64, std.mem.readInt(u16, &rnd, .little)), 21); // 0..20 %
    if (retry_after_ms > 0) return retry_after_ms + @divTrunc(retry_after_ms * jitter, 100);
    const shift: u6 = @intCast(@min(retry -| 1, 16));
    const base = @min(@as(i64, 1000) << shift, max_delay_ms);
    return base - @divTrunc(base * jitter, 100);
}

/// A call that ran fast: the tier's price over the standard one, as
/// the catalog lists it (twice the standard rates when it lists none).
fn fastCost(m: catalog.Model, res: *const Result) f64 {
    return res.cost_usd * m.fast_factor;
}

const SleepJob = struct {
    io: Io,
    ms: i64,
    cancel: *const Scope.Cancel,
};

/// A retry backoff off the main thread; fails when cancelled meanwhile.
fn sleepJob(_: Allocator, j: SleepJob) Kernel.Result {
    var left = j.ms;
    while (left > 0) : (left -= 50) {
        if (j.cancel.requested()) return .failure("cancelled");
        j.io.sleep(.fromMilliseconds(50), .awake) catch return .failure("cancelled");
    }
    return if (j.cancel.requested()) .failure("cancelled") else .success("");
}

/// Runs one model call to completion, pumping meanwhile. For one-shot
/// callers outside an agent turn (tests, tools); turns use `start`.
pub fn complete(k: *Kernel, a: Allocator, req: Request, cb: Callbacks) Result {
    var out: Result = .{};
    var done = false;
    const Flag = struct {
        fn set(d: *bool, _: *Kernel, _: Kernel.Result) void {
            d.* = true;
        }
    };
    start(k, a, req, cb, &out, .init(&done, Flag.set));
    if (!done) _ = k.pumpUntil(&done);
    if (!done) out.err = "model call stalled";
    return out;
}

// ---- helpers shared by adapters ---------------------------------------------------

/// Canonical assistant messages carry "_src": "<api>|<provider>/<model>".
pub fn fromModel(msg: json.Value, src: []const u8) bool {
    return std.mem.eql(u8, json.str(msg, "_src"), src);
}

pub fn textBlock(a: Allocator, s: []const u8) Allocator.Error!json.Value {
    return json.object(a, .{ .type = "text", .text = s });
}

// ---- mock provider ---------------------------------------------------------------
// OI_MOCK_SCRIPT is a JSONL file; each line is the next assistant turn:
//   {"text": "..."}                         plain answer (stop_reason end_turn)
//   {"tool": "bash", "input": {...}}        single tool call (stop_reason tool_use)
//   {"tools": [{"name":..,"input":..},..]}  parallel tool calls
//   {"content": [...], "stop_reason": ".."} verbatim content blocks
// Optional keys on any line:
//   "agent": "explore"   the line answers a request from that sub-agent
//                        profile (lines without it answer the root agent)
//   "delay_ms": 200      the response settles after a delay (parallel tests)
//   "error": "...", "status": 400   the request fails with that error
// OI_MOCK_RECORD, when set, receives every request body as one JSON line.

pub const Mock = struct {
    lines: []const []const u8,
    /// Per line: the agent profile it answers ("" = root).
    agents: []const []const u8,
    used: []bool,
    next: usize = 0,
    record: []const u8 = "",
    mu: Io.Mutex = .init,

    pub fn load(a: Allocator, io: Io, env: *const std.process.Environ.Map, path: []const u8) !*Mock {
        const data = util.readFile(a, io, path, 64 << 20) orelse return error.FileNotFound;
        var lines: std.ArrayList([]const u8) = .empty;
        var agents: std.ArrayList([]const u8) = .empty;
        var it = std.mem.splitScalar(u8, data, '\n');
        while (it.next()) |line| {
            const l = util.trimSpace(line);
            if (l.len == 0 or std.mem.startsWith(u8, l, "//")) continue;
            try lines.append(a, l);
            const v = json.parseOrNull(a, l) orelse json.emptyObject();
            try agents.append(a, json.str(v, "agent"));
        }
        const m = try a.create(Mock);
        const used = try a.alloc(bool, lines.items.len);
        @memset(used, false);
        m.* = .{ .lines = lines.items, .agents = agents.items, .used = used, .record = util.getenv(env, "OI_MOCK_RECORD") };
        return m;
    }

    /// True when some line answers the agent profile `agent`.
    pub fn answers(m: *const Mock, agent: []const u8) bool {
        for (m.agents) |x| if (std.mem.eql(u8, x, agent)) return true;
        return false;
    }

    /// The `delay_ms` of the line the last `complete` consumed.
    pub var last_delay_ms: i64 = 0;

    pub fn complete(m: *Mock, k: *Kernel, a: Allocator, req: Request, cb: Callbacks) Result {
        m.mu.lockUncancelable(k.io);
        defer m.mu.unlock(k.io);
        last_delay_ms = 0;
        var res: Result = .{ .model = "mock", .content = json.emptyArray(a) };
        // recorded in Anthropic wire format so tests can assert on request shape
        const body = (anthropic.build(a, k, req.modelOf(k), .{ .value = "mock" }, req) catch return .{ .err = "out of memory" }).body;
        res.request_bytes = body.len;
        if (m.record.len > 0) appendLine(k.io, m.record, body);
        res.tokens_in = util.approxTokens(body.len);
        const idx = for (m.lines, 0..) |_, i| {
            if (!m.used[i] and std.mem.eql(u8, m.agents[i], req.agent)) break i;
        } else {
            res.err = if (req.agent.len > 0)
                std.fmt.allocPrint(a, "mock script exhausted (agent {s})", .{req.agent}) catch "mock script exhausted"
            else
                "mock script exhausted";
            return res;
        };
        m.used[idx] = true;
        m.next += 1;
        const line = m.lines[idx];
        // {"error": "...", "status": 400}: the provider refused the request
        if (json.parseOrNull(a, line)) |v| if (json.str(v, "error").len > 0) {
            const status: u16 = @intCast(std.math.clamp(json.intOr(v, "status", 400), 0, 599));
            res.err = std.fmt.allocPrint(a, "HTTP {d}: {s}", .{ status, json.str(v, "error") }) catch "mock error";
            res.overflow = isContextOverflow(status, json.str(v, "error"));
            return res;
        };
        mockTurn(a, m.next, line, &res) catch {
            res.err = std.fmt.allocPrint(a, "mock script line {d} is not valid", .{idx + 1}) catch "invalid mock line";
            return res;
        };
        if (json.parseOrNull(a, line)) |v| last_delay_ms = json.int(v, "delay_ms");
        // stream it like the real thing
        for (res.contentItems()) |blk| {
            if (!std.mem.eql(u8, json.str(blk, "type"), "text")) continue;
            var s = json.str(blk, "text");
            while (s.len > 0) {
                var n = @min(s.len, 12);
                while (n < s.len and util.isContinuation(s[n])) n += 1;
                if (cb.on_text) |f| f(cb.ctx, s[0..n]);
                s = s[n..];
            }
        }
        res.tokens_out = util.approxTokens(line.len);
        return res;
    }

    fn mockTurn(a: Allocator, n: usize, line: []const u8, res: *Result) !void {
        const v = try json.parse(a, line);
        if (v != .object) return error.NotAnObject;
        res.id = try std.fmt.allocPrint(a, "msg_mock_{d}", .{n});
        if (json.str(v, "text").len > 0) try json.push(&res.content, try textBlock(a, json.str(v, "text")));
        if (json.str(v, "tool").len > 0) {
            try json.push(&res.content, try mockTool(a, n, 0, json.str(v, "tool"), json.get(v, "input")));
        }
        for (json.arr(v, "tools"), 0..) |t, i| {
            try json.push(&res.content, try mockTool(a, n, i, json.str(t, "name"), json.get(t, "input")));
        }
        for (json.arr(v, "content")) |blk| try json.push(&res.content, blk);
        res.stop_reason = json.str(v, "stop_reason");
        if (res.stop_reason.len == 0) {
            res.stop_reason = "end_turn";
            for (res.contentItems()) |blk| {
                if (std.mem.eql(u8, json.str(blk, "type"), "tool_use")) res.stop_reason = "tool_use";
            }
        }
        const raw = json.str(v, "invalid_input");
        if (raw.len > 0) for (res.contentItems()) |blk| {
            if (std.mem.eql(u8, json.str(blk, "type"), "tool_use")) try res.invalid_inputs.put(a, json.str(blk, "id"), raw);
        };
    }

    fn mockTool(a: Allocator, n: usize, i: usize, name: []const u8, input: ?json.Value) !json.Value {
        return json.object(a, .{
            .type = "tool_use",
            .id = try std.fmt.allocPrint(a, "toolu_mock_{d}_{d}", .{ n, i }),
            .name = name,
            .input = if (input) |x| (if (x == .null) json.emptyObject() else x) else json.emptyObject(),
        });
    }
};

/// Appends `line` and a newline to a file (best effort).
pub fn appendLine(io: Io, path: []const u8, line: []const u8) void {
    const f = Io.Dir.cwd().openFile(io, path, .{ .mode = .write_only }) catch
        Io.Dir.cwd().createFile(io, path, .{}) catch return;
    defer f.close(io);
    const end = f.length(io) catch 0;
    var buf: [4096]u8 = undefined;
    var w = f.writer(io, &buf);
    w.seekTo(end) catch return;
    w.interface.writeAll(line) catch return;
    w.interface.writeByte('\n') catch return;
    w.interface.flush() catch {};
}

test isContextOverflow {
    const yes = [_]struct { u16, []const u8 }{
        .{ 400, "{\"type\":\"error\",\"error\":{\"type\":\"invalid_request_error\",\"message\":\"prompt is too long: 210012 tokens > 200000 maximum\"}}" },
        .{ 400, "input length and `max_tokens` exceed context limit: 190000 + 64000 > 200000, decrease input length or `max_tokens` and try again" },
        .{ 400, "{\"error\":{\"message\":\"This model's maximum context length is 128000 tokens.\",\"code\":\"context_length_exceeded\"}}" },
        .{ 400, "Your input exceeds the context window of this model. Please adjust your input and try again." },
        .{ 400, "The input token count (1100000) exceeds the maximum number of tokens allowed (1048576)." },
        .{ 413, "{\"error\":{\"type\":\"request_too_large\"}}" },
        .{ 0, "response failed: Your input exceeds the context window of this model." },
    };
    for (yes) |c| try std.testing.expect(isContextOverflow(c[0], c[1]));
    const no = [_]struct { u16, []const u8 }{
        .{ 429, "Rate limit reached: too many tokens per minute; maximum context length unaffected" },
        .{ 400, "messages.1.content: tool_use ids must be unique" },
        .{ 500, "prompt is too long" },
        .{ 0, "overloaded_error: Overloaded" },
    };
    for (no) |c| try std.testing.expect(!isContextOverflow(c[0], c[1]));
}

test retryDelayMs {
    var threaded: Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    for (1..max_attempts) |n| {
        const d = retryDelayMs(io, n, 0).?;
        const base = @min(@as(i64, 1000) << @intCast(n - 1), max_delay_ms);
        try std.testing.expect(d <= base and d >= @divTrunc(base * 8, 10));
    }
    // Retry-After wins, within the jitter
    const d = retryDelayMs(io, 1, 7000).?;
    try std.testing.expect(d >= 7000 and d <= 8400);
    // too long to wait for
    try std.testing.expectEqual(@as(?i64, null), retryDelayMs(io, 1, 10 * 60_000));
}

test outputLimit {
    const t = std.testing;
    var k: Kernel = undefined;
    k.cfg = .{ .cwd = ".", .data_dir = ".", .db_path = ":memory:" };
    const opus: catalog.Model = .{ .provider = "anthropic", .id = "claude-opus-5-5", .max_output = 128000 };
    const unknown: catalog.Model = .{ .provider = "ollama", .id = "qwen", .max_output = 0 };
    // default (cfg.max_tokens == 0) uses model's max_output, falling back to 64000
    try t.expectEqual(@as(u32, 128000), outputLimit(&k, opus, 0));
    try t.expectEqual(@as(u32, default_max_tokens), outputLimit(&k, unknown, 0));
    // explicit cfg cap is respected and clamped to model's max_output
    k.cfg.max_tokens = 32000;
    try t.expectEqual(@as(u32, 32000), outputLimit(&k, opus, 0));
    try t.expectEqual(@as(u32, 128000), outputLimit(&k, opus, 128000));
    k.cfg.max_tokens = 256000;
    try t.expectEqual(@as(u32, 128000), outputLimit(&k, opus, 0));
}
