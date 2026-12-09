//! The `claude` provider: a Claude plan (Pro, Max, Team, Enterprise) through
//! Claude Code.
//!
//! oi never handles a Claude sign-in. It runs the user's own, unmodified
//! `claude` program in print mode with streaming JSON input and output, the
//! way Anthropic's Agent SDK runs it, and Claude Code authenticates however
//! the user signed in to it (`claude auth login`).
//!
//! Claude Code's built-in tools are off (`--tools ""`). oi's tools reach
//! Claude as an in-process MCP server, "oi" (`{"type": "sdk"}` in
//! --mcp-config), whose JSON-RPC rides the same stdio as `control_request`
//! and `control_response` lines. oi's loop still runs every tool: when
//! Claude calls one, the model call ends with that tool_use while Claude Code
//! holds its `tools/call` request open; oi runs the tool (approvals, sandbox,
//! rewind) and the next model call answers the held request with the result.
//!
//! A session keeps its `claude` process while the history continues the
//! conversation the process holds: the same model, effort, system prompt and
//! tools, and messages that extend the last call's by its answer and one user
//! message (the tool results, or the next prompt). Anything else (a rewind, a
//! compaction, a model switch, a cancelled call, a new oi process) stops it,
//! and a new process gets the history as a transcript in its first message.
//! Titles, reviews and plugin calls run in a process of their own.
//!
//! OI_CLAUDE_PATH names the executable (default: `claude` on PATH).

const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const json = @import("json.zig");
const util = @import("util.zig");
const llm = @import("llm.zig");
const media = @import("media.zig");
const catalog = @import("catalog.zig");
const platform = @import("platform.zig");
const Kernel = @import("Kernel.zig");
const Scope = @import("Scope.zig");
const anthropic = @import("wire/anthropic.zig");

const eql = std.mem.eql;

/// Claude sees oi's tools as `mcp__oi__<name>`.
pub const tool_prefix = "mcp__oi__";
const mcp_config = "{\"mcpServers\":{\"oi\":{\"type\":\"sdk\",\"name\":\"oi\"}}}";
/// Idle processes kept for their sessions' next calls; beyond this the least
/// recently used one stops.
const max_kept = 4;
/// The end of stderr kept for the error when the process exits.
const stderr_keep = 2048;

pub const not_installed = "Claude Code is not installed: install it (https://claude.com/claude-code) and sign in with `claude auth login` (OI_CLAUDE_PATH names another executable)";
pub const not_signed_in = "Claude Code is not signed in: run `claude auth login` (or `oi login claude`)";

/// OI_CLAUDE_PATH, else `claude` on PATH (in `a`); null when there is none.
pub fn executable(a: Allocator, io: Io, env: *const std.process.Environ.Map) ?[]const u8 {
    const set = util.getenv(env, "OI_CLAUDE_PATH");
    if (set.len > 0) return set;
    return platform.findExecutable(a, io, env, "claude") catch null;
}

/// Whether Claude Code looks installed, for provider lists (an access(2)
/// per PATH entry; Windows finds out when it runs).
pub fn installed(env: *const std.process.Environ.Map) bool {
    if (util.getenv(env, "OI_CLAUDE_PATH").len > 0) return true;
    if (builtin.os.tag == .windows) return true;
    var it = std.mem.splitScalar(u8, util.getenv(env, "PATH"), ':');
    var buf: [4096]u8 = undefined;
    while (it.next()) |dir| {
        if (dir.len == 0) continue;
        const p = std.fmt.bufPrint(&buf, "{s}/claude\x00", .{dir}) catch continue;
        if (std.c.access(@ptrCast(p.ptr), std.c.X_OK) == 0) return true;
    }
    return false;
}

// ---- processes ------------------------------------------------------------------

/// Live processes by session, least recently used first. A process moves to
/// `busy` while a call runs on it.
pub const Registry = struct {
    procs: std.ArrayList(*Proc) = .empty,
    busy: std.ArrayList(*Proc) = .empty,

    pub fn deinit(r: *Registry, k: *Kernel) void {
        for (r.procs.items) |p| p.destroy(k);
        // calls still running as oi closes: detached, their results go nowhere
        for (r.busy.items) |p| {
            p.mu.lockUncancelable(k.io);
            p.op = null;
            p.mu.unlock(k.io);
            p.destroy(k);
        }
        r.procs.deinit(k.gpa);
        r.busy.deinit(k.gpa);
        r.* = .{};
    }

    fn release(r: *Registry, p: *Proc) void {
        for (r.busy.items, 0..) |x, i| if (x == p) {
            _ = r.busy.swapRemove(i);
            return;
        };
    }

    fn take(r: *Registry, key: []const u8) ?*Proc {
        for (r.procs.items, 0..) |p, i| if (eql(u8, p.key, key)) {
            _ = r.procs.orderedRemove(i);
            return p;
        };
        return null;
    }

    fn keep(r: *Registry, k: *Kernel, p: *Proc) void {
        if (r.take(p.key)) |old| old.destroy(k);
        while (r.procs.items.len >= max_kept) r.procs.orderedRemove(0).destroy(k);
        r.procs.append(k.gpa, p) catch p.destroy(k);
    }
};

/// A `tools/call` request waiting for oi's result.
const Held = struct {
    request_id: []u8,
    /// The JSON-RPC id, as JSON.
    rpc_id: []u8,
    tool_use_id: []u8,
};

const Proc = struct {
    k: *Kernel,
    /// The session ("" for a one-off call).
    key: []u8,
    child: std.process.Child,
    reader: ?Io.Future(void) = null,
    /// Model, effort, system prompt and tools.
    sig: u64,
    /// The MCP `tools/list` result.
    tools: []u8,

    /// Guards the fields below, and stdin (the reader thread answers MCP
    /// requests while the main thread sends input).
    mu: Io.Mutex = .init,
    /// The call the output belongs to (null between calls).
    op: ?*Op = null,
    /// The process ended.
    dead: bool = false,
    /// Claude produced output between calls: the conversation went on without oi.
    stray: bool = false,
    /// The conversation the process holds: the hash and count of the last
    /// call's messages (its answer comes next).
    conv_hash: u64 = 0,
    conv_len: usize = 0,
    /// The last answer ended in these tool calls; their results come next.
    parked: bool = false,
    tool_ids: std.ArrayList([]u8) = .empty,
    held: std.ArrayList(Held) = .empty,
    /// Results whose `tools/call` request has not arrived: tool_use id -> MCP result.
    results: std.array_hash_map.String([]u8) = .empty,
    /// stdout past the last complete line (reader thread).
    line: std.ArrayList(u8) = .empty,
    err_tail: std.ArrayList(u8) = .empty,

    fn spawn(k: *Kernel, a: Allocator, key: []const u8, m: catalog.Model, effort: []const u8, max_output: u32, system: []const u8, tools: []const u8, sig: u64, err: *[]const u8) ?*Proc {
        const exe = executable(a, k.io, k.env) orelse {
            err.* = not_installed;
            return null;
        };
        var argv: std.ArrayList([]const u8) = .empty;
        argv.appendSlice(a, &.{
            exe,                        "-p",
            "--input-format",           "stream-json",
            "--output-format",          "stream-json",
            "--verbose",                "--include-partial-messages",
            "--tools",                  "",
            "--mcp-config",             mcp_config,
            "--strict-mcp-config",      "--allowedTools",
            "mcp__oi",                  "--setting-sources",
            "",                         "--disable-slash-commands",
            "--no-session-persistence", "--model",
            m.id,
        }) catch return oom(err);
        if (effort.len > 0) argv.appendSlice(a, &.{ "--effort", effort }) catch return oom(err);
        // The plan pays, not an API key oi may have in its environment.
        var env = k.env.clone(a) catch return oom(err);
        _ = env.swapRemove("ANTHROPIC_API_KEY");
        _ = env.swapRemove("ANTHROPIC_AUTH_TOKEN");
        // the output limit oi would send any other provider
        env.put("CLAUDE_CODE_MAX_OUTPUT_TOKENS", std.fmt.allocPrint(a, "{d}", .{max_output}) catch return oom(err)) catch return oom(err);
        const child = std.process.spawn(k.io, .{
            .argv = argv.items,
            .cwd = .{ .path = k.cfg.cwd },
            .environ_map = &env,
            .stdin = .pipe,
            .stdout = .pipe,
            .stderr = .pipe,
            // its own process group, so stopping it stops what it started
            // (a wrapper script's `claude` included)
            .pgid = if (builtin.os.tag == .windows) null else 0,
        }) catch |e| {
            err.* = if (e == error.FileNotFound)
                not_installed
            else
                std.fmt.allocPrint(a, "cannot start Claude Code ({s}): {s}", .{ exe, @errorName(e) }) catch "cannot start Claude Code";
            return null;
        };
        const p = k.gpa.create(Proc) catch {
            var c = child;
            c.kill(k.io);
            return oom(err);
        };
        p.* = .{ .k = k, .key = &.{}, .child = child, .sig = sig, .tools = &.{} };
        p.key = k.gpa.dupe(u8, key) catch return p.fail(k, err);
        p.tools = k.gpa.dupe(u8, tools) catch return p.fail(k, err);
        // The system prompt goes in `initialize`, as the Agent SDK sends it:
        // no argument length limit applies there.
        const init = std.fmt.allocPrint(a, "{{\"type\":\"control_request\",\"request_id\":\"oi-init\",\"request\":{{\"subtype\":\"initialize\",\"systemPrompt\":{f}}}}}\n", .{json.fmtString(system)}) catch return p.fail(k, err);
        p.write(init);
        p.reader = k.io.concurrent(readLoop, .{p}) catch {
            err.* = "cannot start a reader for Claude Code";
            return p.fail(k, null);
        };
        return p;
    }

    fn fail(p: *Proc, k: *Kernel, err: ?*[]const u8) ?*Proc {
        if (err) |e| e.* = "out of memory";
        p.destroy(k);
        return null;
    }

    /// Stops the process and frees it. Main thread; the reader may be running.
    fn destroy(p: *Proc, k: *Kernel) void {
        if (p.child.id != null) p.signal(k);
        // a process that outlives the signal must not hold oi up: interrupt
        // the reader instead of waiting for the pipes to close
        if (p.reader) |*f| f.cancel(k.io);
        if (p.child.id != null) _ = p.child.wait(k.io) catch {};
        const gpa = k.gpa;
        for (p.tool_ids.items) |x| gpa.free(x);
        p.tool_ids.deinit(gpa);
        for (p.held.items) |h| freeHeld(gpa, h);
        p.held.deinit(gpa);
        p.clearResults();
        p.results.deinit(gpa);
        p.line.deinit(gpa);
        p.err_tail.deinit(gpa);
        gpa.free(p.key);
        gpa.free(p.tools);
        gpa.destroy(p);
    }

    /// Kills the process without waiting: its pipes close and the reader ends.
    fn signal(p: *Proc, k: *Kernel) void {
        var scratch: std.heap.ArenaAllocator = .init(k.gpa);
        defer scratch.deinit();
        platform.killTree(scratch.allocator(), k.io, &p.child);
    }

    /// One line to stdin. `mu` held (or the reader not started yet).
    fn write(p: *Proc, line: []const u8) void {
        const f = p.child.stdin orelse return;
        f.writeStreamingAll(p.k.io, line) catch {};
    }

    fn clearResults(p: *Proc) void {
        const gpa = p.k.gpa;
        var it = p.results.iterator();
        while (it.next()) |e| {
            gpa.free(e.key_ptr.*);
            gpa.free(e.value_ptr.*);
        }
        p.results.clearRetainingCapacity();
    }

    fn hasToolId(p: *const Proc, id: []const u8) bool {
        for (p.tool_ids.items) |x| if (eql(u8, x, id)) return true;
        return false;
    }

    /// Answers a held `tools/call` request. `mu` held.
    fn respond(p: *Proc, h: Held, result: []const u8) void {
        var aw: Io.Writer.Allocating = .init(p.k.gpa);
        defer aw.deinit();
        aw.writer.print("{{\"type\":\"control_response\",\"response\":{{\"subtype\":\"success\",\"request_id\":{f},\"response\":{{\"mcp_response\":{{\"jsonrpc\":\"2.0\",\"id\":{s},\"result\":{s}}}}}}}}}\n", .{ json.fmtString(h.request_id), h.rpc_id, result }) catch return;
        p.write(aw.written());
    }

    /// The error for a process that ended during a call.
    fn exitMessage(p: *Proc, a: Allocator) []const u8 {
        const tail = util.trimSpace(p.err_tail.items);
        if (tail.len == 0) return "Claude Code exited unexpectedly";
        // the last line says why
        const last = if (std.mem.findLast(u8, tail, "\n")) |i| tail[i + 1 ..] else tail;
        return std.fmt.allocPrint(a, "Claude Code exited: {s}", .{util.firstLine(util.trimSpace(last), 300)}) catch "Claude Code exited unexpectedly";
    }
};

fn freeHeld(gpa: Allocator, h: Held) void {
    gpa.free(h.request_id);
    gpa.free(h.rpc_id);
    gpa.free(h.tool_use_id);
}

fn oom(err: *[]const u8) ?*Proc {
    err.* = "out of memory";
    return null;
}

// ---- one model call ---------------------------------------------------------------

const Op = struct {
    k: *Kernel,
    a: Allocator,
    m: catalog.Model,
    p: *Proc,
    /// The process stays with its session afterwards.
    keep: bool,
    out: *llm.Result,
    cont: Kernel.Cont,
    cancel: *const Scope.Cancel,
    call: llm.Call = undefined,
    state: anthropic.State = undefined,
    /// The conversation the process holds once this call answers.
    conv_hash: u64,
    conv_len: usize,
    /// Output tokens of earlier API messages in this call.
    tokens_out: i64 = 0,
    /// In the current API message: the index of a tool_use block whose input
    /// is still streaming, and whether one is complete. Claude Code starts
    /// a complete call at once, so whatever the stop reason it then waits
    /// for the result, and the call ends with the message.
    tool_open: ?i64 = null,
    tool_calls: bool = false,
    /// The call ended with the message, Claude Code waiting for tool results.
    handed_off: bool = false,
    /// Claude Code gave up on an answer the output limit cut short.
    cut_off: bool = false,
    /// The request, sized for a context overflow (see finished).
    msgs: []const json.Value,
    extra_bytes: usize,
    /// Set by the reader, under `p.mu`.
    ended: bool = false,
    exited: bool = false,
    result_err: []const u8 = "",
    /// The pump cancelled the call (main thread).
    stopped: bool = false,

    /// Posts the end of the call. `p.mu` held; `op` must not be touched after.
    fn end(op: *Op) void {
        if (op.ended) return;
        op.ended = true;
        op.p.op = null;
        op.call.flushPending();
        op.call.deinitPending();
        op.k.finishJob(.init(op, finished), .success(""));
    }

    /// A second API message in one call (Claude Code went on by itself):
    /// keep the first one's blocks.
    fn nextMessage(op: *Op) void {
        op.dropOpenTool();
        op.state.finish();
        op.tokens_out += op.out.tokens_out;
        op.state = anthropic.State.init(&op.call);
        op.call.done = false;
        op.tool_calls = false;
    }

    /// A tool call the output limit cut short never ran, and Claude Code
    /// leaves it out of the conversation: so does oi.
    fn dropOpenTool(op: *Op) void {
        const i = op.tool_open orelse return;
        op.tool_open = null;
        if (i >= 0 and i < op.state.blocks.items.len) op.state.blocks.items[@intCast(i)].obj = .null;
    }

    /// The pump: the call was cancelled. It ends now; the process is
    /// stopped once it settles (finished destroys it).
    fn stop(ctx: *anyopaque, k: *Kernel) void {
        const op: *Op = @ptrCast(@alignCast(ctx));
        const p = op.p;
        op.stopped = true;
        p.signal(k);
        p.mu.lockUncancelable(k.io);
        defer p.mu.unlock(k.io);
        p.dead = true;
        if (p.op == op) op.end();
    }
};

/// Starts a model call on a `claude-code` model (see llm.start).
pub fn start(k: *Kernel, a: Allocator, m: catalog.Model, req: llm.Request, cb: llm.Callbacks, out: *llm.Result, cont: Kernel.Cont) void {
    begin(k, a, m, req, cb, out, cont) catch {
        out.err = "out of memory";
        k.complete(cont, .success(""));
    };
}

fn begin(k: *Kernel, a: Allocator, m: catalog.Model, req: llm.Request, cb: llm.Callbacks, out: *llm.Result, cont: Kernel.Cont) Allocator.Error!void {
    const msgs = try conversation(a, req.messages);
    if (msgs.len == 0 or !eql(u8, json.str(msgs[msgs.len - 1], "role"), "user")) {
        out.err = "nothing to send to Claude Code: the conversation must end with a user message";
        return k.complete(cont, .success(""));
    }
    const effort = m.effort(req.effortOf(k));
    // Claude Code reads its output limit once, at start, so it is part of
    // the process. Not llm.maxTokens: its trim near a full window changes
    // with every call and would restart the process each step.
    const max_output = llm.outputLimit(k, m, req.max_tokens);
    const tools = try mcpTools(a, req.tools);
    const sig = signature(m, effort, max_output, req.system, tools);
    // a session's turns (and its compaction, which may reuse the context)
    // continue its process; anything else runs on its own
    const key = if ((req.purpose == .turn or req.purpose == .compaction) and req.session_id.len > 0) req.session_id else "";

    var next: Next = .fresh;
    var reuse: ?*Proc = if (key.len > 0) k.claude.take(key) else null;
    if (reuse) |pp| {
        pp.mu.lockUncancelable(k.io);
        next = follow(pp, msgs, sig);
        pp.mu.unlock(k.io);
        if (next == .fresh) {
            pp.destroy(k);
            reuse = null;
        }
    }
    const input: Input = input: {
        errdefer if (reuse) |pp| pp.destroy(k);
        break :input switch (next) {
            .fresh => .{ .line = try userLine(a, try freshInput(a, msgs)) },
            .prompt => |msg| .{ .line = try userLine(a, try inputBlocks(a, json.arr(msg, "content"))) },
            .results => |msg| .{ .results = msg },
        };
    };
    const proc = reuse orelse spawn: {
        var err: []const u8 = "";
        break :spawn Proc.spawn(k, a, key, m, effort, max_output, req.system, tools, sig, &err) orelse {
            out.err = err;
            return k.complete(cont, .success(""));
        };
    };
    errdefer proc.destroy(k);
    const op = try a.create(Op);
    try k.claude.busy.append(k.gpa, proc);
    // nothing fails from here on: the call ends exactly once (Op.end)
    op.* = .{
        .k = k,
        .a = a,
        .m = m,
        .p = proc,
        .keep = req.purpose == .turn and key.len > 0,
        .out = out,
        .cont = cont,
        .cancel = req.cancelOf(k),
        .conv_hash = prefixHash(msgs, msgs.len),
        .conv_len = msgs.len,
        .msgs = msgs,
        .extra_bytes = req.system.len + tools.len,
    };
    op.call = .{ .k = k, .a = a, .model = m, .res = out, .cb = cb };
    op.state = anthropic.State.init(&op.call);
    k.beginJob();
    k.watchStream(.{ .cancel = op.cancel, .ctx = op, .stop = Op.stop });
    proc.mu.lockUncancelable(k.io);
    defer proc.mu.unlock(k.io);
    if (proc.dead) {
        op.exited = true;
        return op.end();
    }
    proc.op = op;
    switch (input) {
        .line => |line| proc.write(line),
        .results => |msg| deliverResults(proc, a, msg) catch {
            op.result_err = "out of memory";
            op.end();
        },
    }
}

const Input = union(enum) { line: []const u8, results: json.Value };

/// Runs on the main thread once the reader ended the call.
fn finished(op: *Op, k: *Kernel, _: Kernel.Result) void {
    k.unwatchStream(op);
    const p = op.p;
    k.claude.release(p);
    const res = op.out;
    if (op.stopped) {
        res.err = "cancelled";
    } else if (op.exited) {
        res.err = p.exitMessage(op.a);
    } else if (op.result_err.len > 0) {
        res.err = op.result_err;
    }
    if (res.err.len > 0 and !op.stopped and llm.isContextOverflow(0, res.err)) {
        // the turn compacts to below this size and sends the step again
        res.overflow = true;
        res.request_bytes = op.extra_bytes;
        for (op.msgs) |msg| res.request_bytes += if (json.stringify(op.a, msg)) |x| x.len else |_| 0;
    }
    if (res.err.len == 0) {
        op.dropOpenTool();
        op.state.finish();
        res.tokens_out += op.tokens_out;
        // Claude Code's own retries did not finish the answer: a cut-off
        // response, which the turn continues as with any provider
        if (op.cut_off) res.stop_reason = "max_tokens";
        cleanContent(op.a, res) catch {
            res.err = "out of memory";
        };
    }
    op.state.deinit();
    var keep = op.keep and res.err.len == 0;
    if (keep) {
        p.mu.lockUncancelable(k.io);
        keep = !p.dead and !p.stray;
        if (keep) {
            p.conv_hash = op.conv_hash;
            p.conv_len = op.conv_len;
            for (p.tool_ids.items) |x| k.gpa.free(x);
            p.tool_ids.clearRetainingCapacity();
            for (res.contentItems()) |blk| {
                if (!eql(u8, json.str(blk, "type"), "tool_use")) continue;
                const id = k.gpa.dupe(u8, json.str(blk, "id")) catch {
                    keep = false;
                    break;
                };
                p.tool_ids.append(k.gpa, id) catch {
                    k.gpa.free(id);
                    keep = false;
                    break;
                };
            }
            p.parked = op.handed_off;
        }
        p.mu.unlock(k.io);
    }
    if (keep) k.claude.keep(k, p) else p.destroy(k);
    if (res.err.len == 0) {
        if (res.stop_reason.len == 0) res.stop_reason = "end_turn";
        if (res.model.len == 0) res.model = op.m.id;
        // the plan covers it
        res.cost_usd = 0;
    }
    if (res.content == .null) res.content = json.emptyArray(op.a);
    op.cont.run(k, .success(""));
}

/// oi's tool names without the MCP prefix, and only the fields oi records.
fn cleanContent(a: Allocator, res: *llm.Result) Allocator.Error!void {
    for (json.items(res.content)) |*blk| {
        if (!eql(u8, json.str(blk.*, "type"), "tool_use")) continue;
        var name = json.str(blk.*, "name");
        if (std.mem.startsWith(u8, name, tool_prefix)) name = name[tool_prefix.len..];
        blk.* = try json.object(a, .{
            .type = "tool_use",
            .id = json.str(blk.*, "id"),
            .name = name,
            .input = json.get(blk.*, "input") orelse json.emptyObject(),
        });
    }
}

// ---- the reader -------------------------------------------------------------------

fn readLoop(p: *Proc) void {
    const k = p.k;
    const io = k.io;
    const files = [_]Io.File{ p.child.stdout.?, p.child.stderr.? };
    var mr_buf: Io.File.MultiReader.Buffer(2) = undefined;
    var mr: Io.File.MultiReader = undefined;
    mr.init(k.gpa, io, mr_buf.toStreams(), &files);
    defer mr.deinit();
    var scratch: std.heap.ArenaAllocator = .init(k.gpa);
    defer scratch.deinit();
    while (true) {
        const eof = blk: {
            mr.fill(4096, .none) catch break :blk true;
            break :blk false;
        };
        const er = mr.reader(1);
        keepTail(p, er.buffered());
        er.tossBuffered();
        const r = mr.reader(0);
        p.line.appendSlice(k.gpa, r.buffered()) catch {};
        r.tossBuffered();
        var from: usize = 0;
        while (std.mem.findScalarPos(u8, p.line.items, from, '\n')) |i| {
            _ = scratch.reset(.retain_capacity);
            handleLine(p, scratch.allocator(), p.line.items[from..i]);
            from = i + 1;
        }
        if (from > 0) {
            const rest = p.line.items.len - from;
            std.mem.copyForwards(u8, p.line.items[0..rest], p.line.items[from..]);
            p.line.shrinkRetainingCapacity(rest);
            // show what arrived now, not once 1 KiB has piled up (as the
            // HTTP path flushes after each read)
            p.mu.lockUncancelable(io);
            if (p.op) |op| op.call.flushPending();
            p.mu.unlock(io);
        }
        if (eof) break;
    }
    p.mu.lockUncancelable(io);
    defer p.mu.unlock(io);
    p.dead = true;
    if (p.op) |op| {
        op.exited = true;
        op.end();
    }
}

fn keepTail(p: *Proc, s: []const u8) void {
    if (s.len == 0) return;
    const gpa = p.k.gpa;
    p.err_tail.appendSlice(gpa, s) catch return;
    if (p.err_tail.items.len > stderr_keep) {
        const drop = p.err_tail.items.len - stderr_keep;
        std.mem.copyForwards(u8, p.err_tail.items[0..stderr_keep], p.err_tail.items[drop..]);
        p.err_tail.shrinkRetainingCapacity(stderr_keep);
    }
}

fn handleLine(p: *Proc, a: Allocator, line: []const u8) void {
    const v = json.parseBorrowedOrNull(a, line) orelse return; // not JSON: noise
    const typ = json.str(v, "type");
    const io = p.k.io;
    p.mu.lockUncancelable(io);
    defer p.mu.unlock(io);
    if (eql(u8, typ, "control_request")) return control(p, a, v);
    const is_output = eql(u8, typ, "stream_event") or eql(u8, typ, "assistant") or eql(u8, typ, "result");
    const op = p.op orelse {
        if (is_output) p.stray = true;
        return;
    };
    if (eql(u8, typ, "stream_event")) {
        if (json.get(v, "parent_tool_use_id")) |x| if (x != .null) return;
        const ev = json.get(v, "event") orelse return;
        const et = json.str(ev, "type");
        if (eql(u8, et, "message_start") and op.call.done) op.nextMessage();
        if (eql(u8, et, "content_block_start")) {
            const blk = json.get(ev, "content_block") orelse .null;
            if (eql(u8, json.str(blk, "type"), "tool_use")) op.tool_open = json.int(ev, "index");
        } else if (eql(u8, et, "content_block_stop")) {
            if (op.tool_open == json.int(ev, "index")) {
                op.tool_open = null;
                op.tool_calls = true;
            }
        }
        const data = json.stringify(a, ev) catch return;
        op.state.onEvent("", data);
        // Claude Code now waits for the tool results (it started the
        // complete calls already, even in a response the output limit cut
        // short): so does the call
        if (eql(u8, et, "message_stop") and (op.tool_calls or eql(u8, op.out.stop_reason, "tool_use"))) {
            op.handed_off = true;
            op.end();
        }
    } else if (eql(u8, typ, "assistant")) {
        // an API error Claude Code reports as a message ("Not logged in")
        const code = json.str(v, "error");
        if (code.len == 0) return;
        if (eql(u8, code, "max_output_tokens")) {
            op.cut_off = true;
        } else if (op.result_err.len == 0) op.result_err = apiError(op.a, v);
    } else if (eql(u8, typ, "result")) {
        if (json.boolean(v, "is_error") and !op.cut_off and op.result_err.len == 0) op.result_err = resultError(op.a, v);
        op.end();
    }
}

fn apiError(a: Allocator, v: json.Value) []const u8 {
    const code = json.str(v, "error");
    if (eql(u8, code, "authentication_failed") or eql(u8, json.str(v, "api_error"), "no_credential")) return not_signed_in;
    var text: []const u8 = "";
    if (json.get(v, "message")) |msg| for (json.arr(msg, "content")) |blk| {
        if (eql(u8, json.str(blk, "type"), "text")) text = json.str(blk, "text");
    };
    return std.fmt.allocPrint(a, "Claude Code: {s}", .{if (text.len > 0) text else code}) catch "Claude Code reported an error";
}

fn resultError(a: Allocator, v: json.Value) []const u8 {
    if (eql(u8, json.str(v, "api_error"), "no_credential")) return not_signed_in;
    const text = json.str(v, "result");
    return std.fmt.allocPrint(a, "Claude Code: {s}", .{if (text.len > 0) text else json.str(v, "subtype")}) catch "Claude Code reported an error";
}

/// A control request from Claude Code. `p.mu` held.
fn control(p: *Proc, a: Allocator, v: json.Value) void {
    const rid = json.str(v, "request_id");
    const r = json.get(v, "request") orelse return;
    const sub = json.str(r, "subtype");
    if (eql(u8, sub, "mcp_message")) {
        const msg = json.get(r, "message") orelse return;
        const method = json.str(msg, "method");
        const id = if (json.get(msg, "id")) |x| (json.stringify(a, x) catch return) else "null";
        if (eql(u8, method, "tools/call")) {
            const meta = if (json.get(msg, "params")) |params| json.get(params, "_meta") orelse .null else .null;
            const tool_use_id = json.str(meta, "claudecode/toolUseId");
            const gpa = p.k.gpa;
            const h: Held = .{
                .request_id = gpa.dupe(u8, rid) catch return,
                .rpc_id = gpa.dupe(u8, id) catch return,
                .tool_use_id = gpa.dupe(u8, tool_use_id) catch return,
            };
            if (p.results.fetchSwapRemove(tool_use_id)) |kv| {
                p.respond(h, kv.value);
                gpa.free(kv.key);
                gpa.free(kv.value);
                freeHeld(gpa, h);
                return;
            }
            p.held.append(gpa, h) catch freeHeld(gpa, h);
            return;
        }
        const result: []const u8 = if (eql(u8, method, "initialize"))
            std.fmt.allocPrint(a, "{{\"protocolVersion\":{f},\"capabilities\":{{\"tools\":{{}}}},\"serverInfo\":{{\"name\":\"oi\",\"version\":\"1\"}}}}", .{json.fmtString(if (json.get(msg, "params")) |params| json.strOr(params, "protocolVersion", "2025-06-18") else "2025-06-18")}) catch return
        else if (eql(u8, method, "tools/list"))
            p.tools
        else
            "{}";
        p.respond(.{ .request_id = @constCast(rid), .rpc_id = @constCast(id), .tool_use_id = &.{} }, result);
        return;
    }
    const response: []const u8 = if (eql(u8, sub, "can_use_tool")) blk: {
        // oi asks for approval itself, before it runs the tool
        const name = json.str(r, "tool_name");
        if (std.mem.startsWith(u8, name, tool_prefix)) {
            const input = json.get(r, "input") orelse json.emptyObject();
            break :blk std.fmt.allocPrint(a, "{{\"behavior\":\"allow\",\"updatedInput\":{f}}}", .{json.fmtValue(input)}) catch return;
        }
        break :blk "{\"behavior\":\"deny\",\"message\":\"only oi's tools are available\"}";
    } else "{}";
    const line = std.fmt.allocPrint(a, "{{\"type\":\"control_response\",\"response\":{{\"subtype\":\"success\",\"request_id\":{f},\"response\":{s}}}}}\n", .{ json.fmtString(rid), response }) catch return;
    p.write(line);
}

/// Answers the held tool calls with the results in `msg` (one user
/// message); what else it carries (text the user sent meanwhile) rides
/// along with the last result. `p.mu` held.
fn deliverResults(p: *Proc, a: Allocator, msg: json.Value) Allocator.Error!void {
    const gpa = p.k.gpa;
    p.clearResults();
    const blocks = json.arr(msg, "content");
    var extras: std.ArrayList(json.Value) = .empty;
    var last: ?usize = null;
    for (blocks, 0..) |blk, i| {
        if (eql(u8, json.str(blk, "type"), "tool_result")) last = i else try extras.append(a, blk);
    }
    for (blocks, 0..) |blk, i| {
        if (!eql(u8, json.str(blk, "type"), "tool_result")) continue;
        const result = try mcpResult(a, blk, if (i == last.?) extras.items else &.{});
        const key = try gpa.dupe(u8, json.str(blk, "tool_use_id"));
        const val = gpa.dupe(u8, result) catch {
            gpa.free(key);
            return error.OutOfMemory;
        };
        const gop = p.results.getOrPut(gpa, key) catch {
            gpa.free(key);
            gpa.free(val);
            return error.OutOfMemory;
        };
        if (gop.found_existing) {
            gpa.free(key);
            gpa.free(gop.value_ptr.*);
        }
        gop.value_ptr.* = val;
    }
    // requests that arrived while oi ran the tools
    while (p.held.items.len > 0) {
        const h = p.held.orderedRemove(0);
        defer freeHeld(gpa, h);
        if (p.results.fetchSwapRemove(h.tool_use_id)) |kv| {
            p.respond(h, kv.value);
            gpa.free(kv.key);
            gpa.free(kv.value);
        } else {
            p.respond(h, "{\"content\":[{\"type\":\"text\",\"text\":\"no result was recorded for this call\"}],\"isError\":true}");
        }
    }
}

// ---- conversation -----------------------------------------------------------------

/// The request's messages without oi's tool-addition notes (role "system"):
/// Claude has every tool from the start.
fn conversation(a: Allocator, messages: json.Value) Allocator.Error![]json.Value {
    var out: std.ArrayList(json.Value) = .empty;
    for (json.items(messages)) |m| {
        if (eql(u8, json.str(m, "role"), "system")) continue;
        try out.append(a, m);
    }
    return out.items;
}

fn prefixHash(msgs: []const json.Value, n: usize) u64 {
    var h: u64 = 0x6f69;
    for (msgs[0..n]) |m| h = json.hashValue(m, h);
    return h;
}

fn signature(m: catalog.Model, effort: []const u8, max_output: u32, system: []const u8, tools: []const u8) u64 {
    var h = std.hash.Wyhash.init(0);
    h.update(std.mem.asBytes(&max_output));
    for ([_][]const u8{ m.id, effort, system, tools }) |s| {
        h.update(s);
        h.update("\x00");
    }
    return h.final();
}

/// The MCP `tools/list` result for the request's tools.
fn mcpTools(a: Allocator, tools: json.Value) Allocator.Error![]u8 {
    var list = json.emptyArray(a);
    for (json.items(tools)) |t| {
        const schema = json.get(t, "input_schema") orelse try json.object(a, .{ .type = "object" });
        try json.push(&list, try json.object(a, .{ .name = json.str(t, "name"), .description = json.str(t, "description"), .inputSchema = schema }));
    }
    return json.stringify(a, try json.object(a, .{ .tools = list }));
}

const Next = union(enum) {
    /// A new process, given the whole history.
    fresh,
    /// The results of the held tool calls (a user message).
    results: json.Value,
    /// The next prompt (a user message).
    prompt: json.Value,
};

/// How the live process continues to `msgs`. `p.mu` held.
fn follow(p: *const Proc, msgs: []const json.Value, sig: u64) Next {
    if (p.dead or p.stray or p.sig != sig) return .fresh;
    const n = p.conv_len;
    if (msgs.len != n + 2 or prefixHash(msgs, n) != p.conv_hash) return .fresh;
    const answer = msgs[n];
    const next = msgs[n + 1];
    if (!eql(u8, json.str(answer, "role"), "assistant") or !eql(u8, json.str(next, "role"), "user")) return .fresh;
    var calls: usize = 0;
    for (json.arr(answer, "content")) |blk| {
        if (!eql(u8, json.str(blk, "type"), "tool_use")) continue;
        if (!p.hasToolId(json.str(blk, "id"))) return .fresh;
        calls += 1;
    }
    if (calls != p.tool_ids.items.len) return .fresh;
    const has_results = for (json.arr(next, "content")) |blk| {
        if (eql(u8, json.str(blk, "type"), "tool_result")) break true;
    } else false;
    if (p.parked) return if (has_results) .{ .results = next } else .fresh;
    return if (has_results) .fresh else .{ .prompt = next };
}

fn userLine(a: Allocator, content: json.Value) Allocator.Error![]u8 {
    return std.fmt.allocPrint(a, "{{\"type\":\"user\",\"message\":{{\"role\":\"user\",\"content\":{f}}},\"parent_tool_use_id\":null,\"session_id\":\"\"}}\n", .{json.fmtValue(content)});
}

/// A user message's blocks as Claude Code takes them: text, images and PDFs.
fn inputBlocks(a: Allocator, blocks: []const json.Value) Allocator.Error!json.Value {
    var out = json.emptyArray(a);
    for (blocks) |blk| {
        const t = json.str(blk, "type");
        if (eql(u8, t, "text")) {
            if (json.str(blk, "text").len > 0) try json.push(&out, try llm.textBlock(a, json.str(blk, "text")));
        } else if (eql(u8, t, "image") or eql(u8, t, "document")) {
            try json.push(&out, try json.withoutPrivate(a, blk));
        } else {
            try json.push(&out, try llm.textBlock(a, try std.fmt.allocPrint(a, "[{s} omitted]", .{t})));
        }
    }
    if (json.items(out).len == 0) try json.push(&out, try llm.textBlock(a, "(empty message)"));
    return out;
}

const replay_intro =
    \\This conversation started before this session. Its history so far is in <conversation-history> below; the tool calls in it used the same tools you have now (named mcp__oi__<name> here). Continue as the assistant. Call tools through tool use, never by writing them out as text.
    \\
    \\
;

/// A new process's first message: the history as a transcript, then the
/// latest prompt as it is (or, when the history ends in tool results, a
/// request to go on from them).
fn freshInput(a: Allocator, msgs: []const json.Value) Allocator.Error!json.Value {
    const last = msgs[msgs.len - 1];
    const last_results = for (json.arr(last, "content")) |blk| {
        if (eql(u8, json.str(blk, "type"), "tool_result")) break true;
    } else false;
    if (msgs.len == 1 and !last_results) return inputBlocks(a, json.arr(last, "content"));
    const history = if (last_results) msgs else msgs[0 .. msgs.len - 1];
    var aw: Io.Writer.Allocating = .init(a);
    const w = &aw.writer;
    transcript(w, history) catch return error.OutOfMemory;
    var out = json.emptyArray(a);
    if (last_results) {
        w.writeAll("\nContinue from the last tool results.") catch return error.OutOfMemory;
        try json.push(&out, try llm.textBlock(a, aw.written()));
        return out;
    }
    w.writeAll("\nThe user's new message follows.") catch return error.OutOfMemory;
    try json.push(&out, try llm.textBlock(a, aw.written()));
    for (json.items(try inputBlocks(a, json.arr(last, "content")))) |blk| try json.push(&out, blk);
    return out;
}

fn transcript(w: *Io.Writer, msgs: []const json.Value) Io.Writer.Error!void {
    try w.writeAll(replay_intro);
    try w.writeAll("<conversation-history>\n");
    for (msgs) |m| {
        const role = json.str(m, "role");
        const assistant = eql(u8, role, "assistant");
        try w.print("<{s}>\n", .{if (assistant) "assistant" else "user"});
        for (json.arr(m, "content")) |blk| {
            const t = json.str(blk, "type");
            if (eql(u8, t, "text")) {
                try w.print("{s}\n", .{json.str(blk, "text")});
            } else if (eql(u8, t, "tool_use")) {
                try w.print("<tool_use id=\"{s}\" name=\"{s}\">{f}</tool_use>\n", .{ json.str(blk, "id"), json.str(blk, "name"), json.fmtValue(json.get(blk, "input") orelse json.emptyObject()) });
            } else if (eql(u8, t, "tool_result")) {
                try w.print("<tool_result tool_use_id=\"{s}\"{s}>\n", .{ json.str(blk, "tool_use_id"), if (json.boolean(blk, "is_error")) " is_error=\"true\"" else "" });
                switch (json.get(blk, "content") orelse .null) {
                    .string => |s| try w.print("{s}\n", .{s}),
                    .array => |xs| for (xs.items) |x| {
                        if (eql(u8, json.str(x, "type"), "text")) try w.print("{s}\n", .{json.str(x, "text")}) else try w.print("[{s}]\n", .{json.str(x, "type")});
                    },
                    else => {},
                }
                for (json.arr(blk, "images")) |_| try w.writeAll("[image]\n");
                try w.writeAll("</tool_result>\n");
            } else if (eql(u8, t, "thinking") or eql(u8, t, "redacted_thinking")) {
                // private to the turn that produced it
            } else {
                try w.print("[{s}]\n", .{t});
            }
        }
        try w.print("</{s}>\n", .{if (assistant) "assistant" else "user"});
    }
    try w.writeAll("</conversation-history>\n");
}

/// A canonical tool_result block (plus blocks the user added) as an MCP
/// `tools/call` result.
fn mcpResult(a: Allocator, blk: json.Value, extras: []const json.Value) Allocator.Error![]u8 {
    var content = json.emptyArray(a);
    switch (json.get(blk, "content") orelse .null) {
        .string => |s| if (s.len > 0) try json.push(&content, try mcpText(a, s)),
        .array => |xs| for (xs.items) |x| try json.push(&content, try mcpBlock(a, x)),
        else => {},
    }
    for ([_][]const u8{ "images", "attachments" }) |key| {
        for (json.arr(blk, key)) |v| if (media.fromJson(v)) |att| try json.push(&content, try mcpMedia(a, att));
    }
    for (extras, 0..) |x, i| {
        if (i == 0) try json.push(&content, try mcpText(a, "The user added this while the tools ran:"));
        try json.push(&content, try mcpBlock(a, x));
    }
    if (json.items(content).len == 0) try json.push(&content, try mcpText(a, "(no output)"));
    return json.stringify(a, try json.object(a, .{ .content = content, .isError = json.boolean(blk, "is_error") }));
}

fn mcpText(a: Allocator, s: []const u8) Allocator.Error!json.Value {
    return json.object(a, .{ .type = "text", .text = s });
}

fn mcpBlock(a: Allocator, blk: json.Value) Allocator.Error!json.Value {
    const t = json.str(blk, "type");
    if (eql(u8, t, "text")) return mcpText(a, json.str(blk, "text"));
    if (media.ofBlock(blk)) |att| return mcpMedia(a, att);
    return mcpText(a, try std.fmt.allocPrint(a, "[{s}]", .{t}));
}

fn mcpMedia(a: Allocator, att: media.Attachment) Allocator.Error!json.Value {
    if (att.kind() == .image) return json.object(a, .{ .type = "image", .data = att.data, .mimeType = att.media_type });
    return mcpText(a, try std.fmt.allocPrint(a, "[attachment {s} ({s}) not shown]", .{ att.name, att.media_type }));
}

// ---- tests ------------------------------------------------------------------------

const testing = std.testing;

fn testProc(sig: u64) Proc {
    return .{ .k = undefined, .key = &.{}, .child = undefined, .sig = sig, .tools = &.{} };
}

test follow {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const msgs = try conversation(a, try json.parse(a,
        \\[{"role":"user","content":[{"type":"text","text":"make hello"}]},
        \\ {"role":"assistant","_src":"claude-code|claude/x","content":[{"type":"text","text":"ok"},{"type":"tool_use","id":"t1","name":"write","input":{}}]},
        \\ {"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"done"},{"type":"text","text":"also this"}]},
        \\ {"role":"system","_tool_additions":["x"]}]
    ));
    try testing.expectEqual(@as(usize, 3), msgs.len);
    var p = testProc(7);
    p.conv_len = 1;
    p.conv_hash = prefixHash(msgs, 1);
    p.parked = true;
    try p.tool_ids.append(a, try a.dupe(u8, "t1"));
    try testing.expect(follow(&p, msgs, 7) == .results);
    // another model, a rewritten past, a lost process: start over
    try testing.expect(follow(&p, msgs, 8) == .fresh);
    p.conv_hash +%= 1;
    try testing.expect(follow(&p, msgs, 7) == .fresh);
    p.conv_hash = prefixHash(msgs, 1);
    p.stray = true;
    try testing.expect(follow(&p, msgs, 7) == .fresh);
    p.stray = false;
    // results for calls it did not make
    p.tool_ids = .empty;
    try testing.expect(follow(&p, msgs, 7) == .fresh);
    // a finished answer continues with the next prompt
    const chat = try conversation(a, try json.parse(a,
        \\[{"role":"user","content":[{"type":"text","text":"hi"}]},
        \\ {"role":"assistant","content":[{"type":"text","text":"hello"}]},
        \\ {"role":"user","content":[{"type":"text","text":"and?"}]}]
    ));
    p.parked = false;
    p.conv_len = 1;
    p.conv_hash = prefixHash(chat, 1);
    try testing.expect(follow(&p, chat, 7) == .prompt);
    try testing.expect(follow(&p, chat[0..1], 7) == .fresh);
}

test freshInput {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const one = try conversation(a, try json.parse(a,
        \\[{"role":"user","content":[{"type":"text","text":"hi"},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AA=="}}]}]
    ));
    const first = try freshInput(a, one);
    try testing.expectEqual(@as(usize, 2), json.items(first).len);
    try testing.expectEqualStrings("image", json.str(json.items(first)[1], "type"));
    const msgs = try conversation(a, try json.parse(a,
        \\[{"role":"user","content":[{"type":"text","text":"make hello"}]},
        \\ {"role":"assistant","content":[{"type":"thinking","thinking":"secret","signature":"s"},{"type":"tool_use","id":"t1","name":"write","input":{"path":"a"}}]},
        \\ {"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"wrote a","is_error":true}]},
        \\ {"role":"assistant","content":[{"type":"text","text":"Done."}]},
        \\ {"role":"user","content":[{"type":"text","text":"again"}]}]
    ));
    const in = try freshInput(a, msgs);
    const blocks = json.items(in);
    try testing.expectEqual(@as(usize, 2), blocks.len);
    const text = json.str(blocks[0], "text");
    try testing.expect(std.mem.find(u8, text, "<tool_use id=\"t1\" name=\"write\">{\"path\":\"a\"}</tool_use>") != null);
    try testing.expect(std.mem.find(u8, text, "<tool_result tool_use_id=\"t1\" is_error=\"true\">\nwrote a\n") != null);
    try testing.expect(std.mem.find(u8, text, "secret") == null);
    try testing.expect(std.mem.find(u8, text, "again") == null);
    try testing.expectEqualStrings("again", json.str(blocks[1], "text"));
    // ending in tool results: everything is history
    const mid = try freshInput(a, msgs[0..3]);
    try testing.expectEqual(@as(usize, 1), json.items(mid).len);
    try testing.expect(std.mem.endsWith(u8, json.str(json.items(mid)[0], "text"), "Continue from the last tool results."));
}

test mcpResult {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const blk = try json.parse(a,
        \\{"type":"tool_result","tool_use_id":"t1","content":"out","is_error":true,"images":[{"media_type":"image/png","data":"AA=="}]}
    );
    const steer = try json.parse(a, "{\"type\":\"text\",\"text\":\"stop\"}");
    const r = try json.parse(a, try mcpResult(a, blk, &.{steer}));
    try testing.expect(json.boolean(r, "isError"));
    const c = json.arr(r, "content");
    try testing.expectEqual(@as(usize, 4), c.len);
    try testing.expectEqualStrings("out", json.str(c[0], "text"));
    try testing.expectEqualStrings("image/png", json.str(c[1], "mimeType"));
    try testing.expectEqualStrings("stop", json.str(c[3], "text"));
    const empty = try json.parse(a, try mcpResult(a, try json.parse(a, "{\"type\":\"tool_result\",\"content\":\"\"}"), &.{}));
    try testing.expectEqualStrings("(no output)", json.str(json.arr(empty, "content")[0], "text"));
}

test cleanContent {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var res: llm.Result = .{ .content = try json.parse(a,
        \\[{"type":"text","text":"hi"},{"type":"tool_use","id":"t","name":"mcp__oi__bash","input":{"command":"ls"},"caller":{"type":"direct"}}]
    ) };
    try cleanContent(a, &res);
    const tu = json.items(res.content)[1];
    try testing.expectEqualStrings("bash", json.str(tu, "name"));
    try testing.expect(json.get(tu, "caller") == null);
    try testing.expectEqualStrings("ls", json.str(json.get(tu, "input").?, "command"));
}

test mcpTools {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const t = try mcpTools(a, try json.parse(a,
        \\[{"name":"read","description":"Read a file","input_schema":{"type":"object","properties":{"path":{"type":"string"}}},"_deferred":true}]
    ));
    try testing.expectEqualStrings("{\"tools\":[{\"description\":\"Read a file\",\"inputSchema\":{\"properties\":{\"path\":{\"type\":\"string\"}},\"type\":\"object\"},\"name\":\"read\"}]}", t);
}
