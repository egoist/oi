//! `oi rpc`: an Agent Client Protocol agent over stdio, JSON-RPC 2.0 with
//! newline-delimited messages. `initialize` picks the dialect for the
//! connection: ACP v2 (Preview, schema v2.0.0-beta.4) or ACP v1 (stable,
//! schema v1.22).
//!
//! A reader job owns stdin and queues every line; the main thread handles
//! them between kernel pumps, so any number of sessions (and their
//! sub-agents) run at once while requests keep being answered.
//!
//! Prompt lifecycle (v2): `session/prompt` answers `{messageId}` as soon as
//! the user message is inserted; progress arrives as `session/update`
//! notifications (`state_update` running → idle with the stop reason).
//! A prompt sent while the session is busy is held and inserted when the
//! current work ends. Updates are upserts keyed by id (`tool_call_update`
//! creates a tool call on first sight).
//!
//! Sub-agents are child sessions: announced with `subagent_update` on the
//! parent before anything carries their id, then reported with ordinary
//! updates under the child's sessionId (the parent's `agent` tool call links
//! to it with `session` content). A child accepts only `session/cancel`.
//!
//! v1 differs where v2 changed the protocol: `session/prompt` answers
//! `{stopReason}` when the turn ends (a failed turn is a JSON-RPC error);
//! there is no `state_update`; tool calls start with `tool_call` and change
//! with `tool_call_update`; history replays as chunks from `session/load`;
//! config options are keyed `id` and sessions also report `modes`. A
//! permission request refers to a tool call the client was already sent
//! (oi announces it as `pending` first). Notices and sub-agent sessions are
//! sent only to clients that advertise `session.notices` / `subagents`;
//! without `subagents`, a sub-agent's approvals are asked on its root session
//! and its other updates are not sent.
//!
//! MCP servers in session/new, session/resume and (v1) session/load
//! (`mcpServers`, stdio and http) join the plane's MCP pool for the rest of the process, beside the
//! mcp.json servers, so every session on the connection can use them.
//!
//! Methods: initialize, session/new, session/list, session/resume,
//! session/close, session/prompt, session/cancel, session/set_config_option,
//! (v1) authenticate, session/load, session/set_mode, plus `_oi/*` extensions
//! (tree, rewind, checkpoint export/import, models). Agent -> client:
//! session/update, session/request_permission, $/cancel_request.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const json = @import("json.zig");
const util = @import("util.zig");
const config = @import("config.zig");
const agent = @import("agent.zig");
const checkpoint = @import("checkpoint.zig");
const rewind = @import("rewind.zig");
const media = @import("media.zig");
const commands = @import("commands.zig");
const dispatch = @import("dispatch.zig");
const plane = @import("plane/plane.zig");
const catalog = @import("catalog.zig");
const Store = @import("Store.zig");
const Kernel = @import("Kernel.zig");
const Turn = @import("Turn.zig");
const version = @import("build_options").version;

/// The latest protocol version; 1 is also served.
pub const protocol_version = 2;

/// JSON-RPC / ACP error codes.
const Code = struct {
    const parse_error = -32700;
    const invalid_request = -32600;
    const method_not_found = -32601;
    const invalid_params = -32602;
    const internal = -32603;
    const request_cancelled = -32800;
    const resource_not_found = -32002;
    const unsupported_version = -32022;
};

/// A session active on this connection (session/new or session/resume).
const Sess = struct {
    rpc: *Rpc,
    id: []const u8,
    cwd: []const u8,
    model: catalog.Model,
    effort: []const u8,
    fast: bool = false,
    /// The turn this connection started (null: idle, or a turn the kernel
    /// started on its own, which the sink reports).
    turn: ?*Turn = null,
    /// v1: the session/prompt request `turn` answers when it ends (JSON, gpa).
    req: ?[]u8 = null,
    /// Prompts received while busy, inserted in order when the work ends.
    held: std.ArrayList(Held) = .empty,
    arena: std.heap.ArenaAllocator,

    const Held = struct {
        /// The request id as JSON (gpa).
        id: []u8,
        text: []u8,
        blocks: []u8,
        key: []u8,
    };

    fn freeHeld(s: *Sess, h: Held) void {
        const gpa = s.rpc.k.gpa;
        gpa.free(h.id);
        gpa.free(h.text);
        gpa.free(h.blocks);
        gpa.free(h.key);
    }
};

const Rpc = struct {
    k: *Kernel,
    io: Io,
    gpa: Allocator,
    out_mu: Io.Mutex = .init,
    in_mu: Io.Mutex = .init,
    /// Lines from stdin for the main thread (gpa).
    inbox: std.ArrayList([]u8) = .empty,
    eof: bool = false,
    initialized: bool = false,
    /// The negotiated protocol version (1 or 2).
    version: u16 = protocol_version,
    /// The client shows `notice` updates (v2: always).
    notices: bool = true,
    /// The client knows sub-agent sessions (v2: always).
    subagents: bool = true,
    /// A request other than initialize was handled (initialize is then final).
    started: bool = false,
    next_id: u32 = 0,
    sessions: std.StringHashMapUnmanaged(*Sess) = .empty,
    /// Our session/request_permission request id -> kernel ask id.
    perms: std.AutoHashMapUnmanaged(u32, u32) = .empty,
    /// kernel ask id -> (request id, session) for $/cancel_request and state.
    asks: std.AutoHashMapUnmanaged(u32, AskInfo) = .empty,
    /// `agent` tool call id -> child session id (gpa), for `session` content.
    agent_calls: std.StringHashMapUnmanaged([]const u8) = .empty,
    /// v1: tool call ids announced `pending` by a permission request (gpa);
    /// the kernel's tool_call for them is then a `tool_call_update`.
    pending_calls: std.StringHashMapUnmanaged(void) = .empty,

    /// `sid`: the session the request was sent on (gpa). `finish`: v1, a
    /// tool call oi announced and ends itself when the request is settled
    /// (gpa): one made up for an ask with no call of its own, or a
    /// sub-agent's call shown on its root session.
    const AskInfo = struct {
        req: u32,
        sid: []const u8,
        finish: []const u8 = "",

        fn free(info: AskInfo, gpa: Allocator) void {
            gpa.free(info.sid);
            gpa.free(info.finish);
        }
    };

    fn v1(r: *const Rpc) bool {
        return r.version == 1;
    }

    fn deinit(r: *Rpc) void {
        const gpa = r.gpa;
        for (r.inbox.items) |l| gpa.free(l);
        r.inbox.deinit(gpa);
        var it = r.sessions.valueIterator();
        while (it.next()) |s| {
            for (s.*.held.items) |h| s.*.freeHeld(h);
            s.*.held.deinit(gpa);
            if (s.*.req) |q| gpa.free(q);
            s.*.arena.deinit();
            gpa.destroy(s.*);
        }
        r.sessions.deinit(gpa);
        r.perms.deinit(gpa);
        var ai = r.asks.valueIterator();
        while (ai.next()) |x| x.free(gpa);
        r.asks.deinit(gpa);
        var ac = r.agent_calls.iterator();
        while (ac.next()) |e| {
            gpa.free(e.key_ptr.*);
            gpa.free(e.value_ptr.*);
        }
        r.agent_calls.deinit(gpa);
        var pc = r.pending_calls.keyIterator();
        while (pc.next()) |key| gpa.free(key.*);
        r.pending_calls.deinit(gpa);
    }
};

/// Serves ACP on stdin/stdout until stdin closes.
pub fn serve(k: *Kernel) u8 {
    var diag: Kernel.Diagnostic = .{};
    plane.start(k, &diag) catch {
        std.debug.print("oi rpc: {s}\n", .{diag.message()});
        return 1;
    };
    var r: Rpc = .{ .k = k, .io = k.io, .gpa = k.gpa };
    defer r.deinit();
    const sink_id = k.subscribe(.init(&r, sink));
    defer k.unsubscribe(sink_id);
    k.asker = .init(&r, ask, dismiss);
    defer k.asker = null;

    k.refreshCatalogInBackground();
    var reader = k.io.concurrent(readLoop, .{&r}) catch {
        std.debug.print("oi rpc: cannot start the stdin reader\n", .{});
        return 1;
    };
    defer reader.cancel(k.io);

    while (true) {
        r.in_mu.lockUncancelable(r.io);
        var batch = r.inbox;
        r.inbox = .empty;
        const eof = r.eof;
        r.in_mu.unlock(r.io);
        for (batch.items) |line| {
            var arena: std.heap.ArenaAllocator = .init(k.gpa);
            defer arena.deinit();
            handle(&r, arena.allocator(), line);
            k.gpa.free(line);
        }
        batch.deinit(k.gpa);
        if (eof) {
            // the connection ended: stop its work
            k.requestCancel();
            agent.waitIdleAll(k, 5000);
            return 0;
        }
        k.pumpFor(50);
    }
}

/// Reader job: splits stdin into lines and queues them.
fn readLoop(r: *Rpc) void {
    const gpa = r.k.gpa;
    var buf: [64 * 1024]u8 = undefined;
    var fr = Io.File.stdin().readerStreaming(r.io, &buf);
    var line: Io.Writer.Allocating = .init(gpa);
    defer line.deinit();
    while (true) {
        line.clearRetainingCapacity();
        const at_end = blk: {
            _ = fr.interface.streamDelimiter(&line.writer, '\n') catch break :blk true;
            fr.interface.toss(1);
            break :blk false;
        };
        const text = util.trimSpace(line.written());
        if (text.len > 0) {
            if (gpa.dupe(u8, text)) |copy| {
                r.in_mu.lockUncancelable(r.io);
                r.inbox.append(gpa, copy) catch gpa.free(copy);
                r.in_mu.unlock(r.io);
                r.k.wake();
            } else |_| {}
        }
        if (at_end) break;
    }
    r.in_mu.lockUncancelable(r.io);
    r.eof = true;
    r.in_mu.unlock(r.io);
    r.k.wake();
}

// ---- output -----------------------------------------------------------------

fn write(r: *Rpc, msg: []const u8) void {
    r.out_mu.lockUncancelable(r.io);
    defer r.out_mu.unlock(r.io);
    var w = Io.File.stdout().writerStreaming(r.io, &.{});
    var parts = [_][]const u8{ msg, "\n" };
    w.interface.writeVecAll(&parts) catch {};
}

/// Formats one message and writes it as a line.
fn send(r: *Rpc, comptime fmt: []const u8, args: anytype) void {
    var aw: Io.Writer.Allocating = .init(r.gpa);
    defer aw.deinit();
    aw.writer.print(fmt, args) catch return;
    write(r, aw.written());
}

const Request = struct {
    r: *Rpc,
    /// null for notifications (no reply is sent).
    id: ?json.Value,

    fn reply(q: Request, comptime fmt: []const u8, args: anytype) void {
        const id = q.id orelse return;
        send(q.r, "{{\"jsonrpc\":\"2.0\",\"id\":{f},\"result\":" ++ fmt ++ "}}", .{json.fmtValue(id)} ++ args);
    }

    fn fail(q: Request, code: i32, msg: []const u8) void {
        const id = q.id orelse return;
        send(q.r, "{{\"jsonrpc\":\"2.0\",\"id\":{f},\"error\":{{\"code\":{d},\"message\":{f}}}}}", .{ json.fmtValue(id), code, json.fmtString(msg) });
    }

    fn failData(q: Request, code: i32, msg: []const u8, comptime data_fmt: []const u8, args: anytype) void {
        const id = q.id orelse return;
        send(q.r, "{{\"jsonrpc\":\"2.0\",\"id\":{f},\"error\":{{\"code\":{d},\"message\":{f},\"data\":" ++ data_fmt ++ "}}}}", .{ json.fmtValue(id), code, json.fmtString(msg) } ++ args);
    }
};

/// Replies to a request whose id was stored as JSON text.
fn replyRaw(r: *Rpc, id_json: []const u8, comptime fmt: []const u8, args: anytype) void {
    send(r, "{{\"jsonrpc\":\"2.0\",\"id\":{s},\"result\":" ++ fmt ++ "}}", .{id_json} ++ args);
}

fn failRaw(r: *Rpc, id_json: []const u8, code: i32, msg: []const u8) void {
    send(r, "{{\"jsonrpc\":\"2.0\",\"id\":{s},\"error\":{{\"code\":{d},\"message\":{f}}}}}", .{ id_json, code, json.fmtString(msg) });
}

fn update(r: *Rpc, sid: []const u8, comptime fmt: []const u8, args: anytype) void {
    send(r, "{{\"jsonrpc\":\"2.0\",\"method\":\"session/update\",\"params\":{{\"sessionId\":{f},\"update\":" ++ fmt ++ "}}}}", .{json.fmtString(sid)} ++ args);
}

// ---- dispatch -----------------------------------------------------------------

const Method = enum {
    initialize,
    authenticate,
    @"session/load",
    @"session/set_mode",
    @"session/new",
    @"session/list",
    @"session/resume",
    @"session/close",
    @"session/prompt",
    @"session/cancel",
    @"session/set_config_option",
    @"$/cancel_request",
    @"_oi/models",
    @"_oi/tree",
    @"_oi/rewind",
    @"_oi/checkpoint/export",
    @"_oi/checkpoint/import",
};

fn handle(r: *Rpc, a: Allocator, line: []const u8) void {
    const v = json.parseOrNull(a, line) orelse {
        write(r, "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"parse error\"}}");
        return;
    };
    if (v == .array) {
        write(r, "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32600,\"message\":\"batches are not supported\"}}");
        return;
    }
    const name = json.str(v, "method");
    // a reply to one of our requests (session/request_permission)
    if (name.len == 0) return onResponse(r, a, v);
    const q: Request = .{ .r = r, .id = if (json.get(v, "id")) |id| (if (id == .null) null else id) else null };
    const params = json.get(v, "params") orelse json.emptyObject();
    const method = std.meta.stringToEnum(Method, name) orelse {
        const msg = std.fmt.allocPrint(a, "method not found: {s}", .{name}) catch "method not found";
        return q.fail(Code.method_not_found, msg);
    };
    if (method == .initialize) {
        if (r.started) return q.fail(Code.invalid_request, "initialize must come before any other request");
    } else {
        if (!r.initialized) return q.fail(Code.invalid_request, "initialize first");
        r.started = true;
        // methods v2 removed
        if (!r.v1() and (method == .authenticate or method == .@"session/load" or method == .@"session/set_mode")) {
            const msg = std.fmt.allocPrint(a, "method not found: {s}", .{name}) catch "method not found";
            return q.fail(Code.method_not_found, msg);
        }
    }
    handleMethod(r, a, q, method, params) catch q.fail(Code.internal, "out of memory");
}

fn handleMethod(r: *Rpc, a: Allocator, q: Request, method: Method, params: json.Value) Allocator.Error!void {
    const k = r.k;
    switch (method) {
        .initialize => {
            const pv = json.get(params, "protocolVersion") orelse return q.fail(Code.invalid_params, "protocolVersion is required");
            if (pv != .integer or pv.integer < 0 or pv.integer > 65535) return q.fail(Code.invalid_params, "protocolVersion must be an integer in 0..65535");
            if (pv.integer < 1) {
                return q.failData(Code.unsupported_version, "Unsupported protocol version", "{{\"requested\":{d},\"supported\":[1,{d}]}}", .{ pv.integer, protocol_version });
            }
            r.initialized = true;
            if (pv.integer == 1) {
                r.version = 1;
                const caps = json.get(params, "clientCapabilities") orelse json.emptyObject();
                r.notices = json.isObject(json.get(json.get(caps, "session") orelse .null, "notices") orelse .null);
                r.subagents = json.isObject(json.get(caps, "subagents") orelse .null);
                return q.reply("{{\"protocolVersion\":1,\"agentCapabilities\":{{\"loadSession\":true,\"promptCapabilities\":{{\"image\":true,\"audio\":false,\"embeddedContext\":true}},\"mcpCapabilities\":{{\"http\":true,\"sse\":false}},\"sessionCapabilities\":{{\"list\":{{}},\"resume\":{{}},\"close\":{{}}}}}},\"authMethods\":[],\"agentInfo\":{{\"name\":\"oi\",\"title\":\"oi\",\"version\":{f}}}}}", .{json.fmtString(version)});
            }
            r.version = protocol_version;
            r.notices = true;
            r.subagents = true;
            q.reply("{{\"protocolVersion\":{d},\"info\":{{\"name\":\"oi\",\"title\":\"oi\",\"version\":{f}}},\"capabilities\":{{\"session\":{{\"prompt\":{{\"embeddedContext\":{{}},\"image\":{{}}}},\"mcp\":{{\"stdio\":{{}},\"http\":{{}}}}}}}}}}", .{ protocol_version, json.fmtString(version) });
        },
        // v1: no auth methods are advertised; nothing to do
        .authenticate => q.reply("{{}}", .{}),
        .@"session/new" => {
            const cwd = json.strOr(params, "cwd", k.cfg.cwd);
            if (!std.fs.path.isAbsolute(cwd)) return q.fail(Code.invalid_params, "cwd must be an absolute path");
            if (try addMcpServers(r, a, params)) |msg| return q.fail(Code.invalid_params, msg);
            const sid = k.store.createSession(a, cwd, .{}) catch return q.fail(Code.internal, k.store.errmsg());
            const s = try activate(r, sid, cwd, k.model);
            if (r.v1()) {
                q.reply("{{\"sessionId\":{f},\"configOptions\":{s},\"modes\":{s}}}", .{ json.fmtString(sid), try configOptions(r, a, s), try modes(r, a) });
                return sendCommands(r, a, s.id);
            }
            q.reply("{{\"sessionId\":{f},\"configOptions\":{s},\"availableCommands\":{s}}}", .{ json.fmtString(sid), try configOptions(r, a, s), try availableCommands(k, a, "") });
            announceCommands(r, s.id);
        },
        .@"session/list" => {
            const want_cwd = json.str(params, "cwd");
            var b: std.ArrayList(u8) = .empty;
            try b.appendSlice(a, "{\"sessions\":[");
            const list = k.store.listSessions(a, 200) catch return q.fail(Code.internal, k.store.errmsg());
            var n: usize = 0;
            for (list) |s| {
                if (want_cwd.len > 0 and !std.mem.eql(u8, s.cwd, want_cwd)) continue;
                if (n > 0) try b.append(a, ',');
                n += 1;
                var ts: [32]u8 = undefined;
                try b.print(a, "{{\"sessionId\":{f},\"cwd\":{f},\"title\":{f},\"updatedAt\":\"{s}\"}}", .{
                    json.fmtString(s.id), json.fmtString(s.cwd), json.fmtString(s.title), rfc3339(&ts, lastActivity(k, a, s)),
                });
            }
            try b.appendSlice(a, "]}");
            q.reply("{s}", .{b.items});
        },
        .@"session/load" => {
            // v1: replay the history, then answer
            const info = (try openSession(r, a, q, params)) orelse return;
            const s = info.s;
            try replayHistory(r, a, info.info);
            q.reply("{{\"configOptions\":{s},\"modes\":{s}}}", .{ try configOptions(r, a, s), try modes(r, a) });
            sendCommands(r, a, s.id);
        },
        .@"session/resume" => {
            const opened = (try openSession(r, a, q, params)) orelse return;
            const info = opened.info;
            const s = opened.s;
            if (r.v1()) {
                if (r.subagents) announceChildren(r, a, info.id);
                q.reply("{{\"configOptions\":{s},\"modes\":{s}}}", .{ try configOptions(r, a, s), try modes(r, a) });
                return sendCommands(r, a, s.id);
            }
            if (json.get(params, "replayFrom")) |rf| if (rf == .object and std.mem.eql(u8, json.str(rf, "type"), "start")) {
                try replayHistory(r, a, info);
                update(r, info.id, "{{\"sessionUpdate\":\"replay_complete\"}}", .{});
            };
            // current-state synchronization: announce children, then the state
            announceChildren(r, a, info.id);
            sendState(r, a, info.id, if (k.scopeOf(info.id) != null) "running" else "idle", "", "");
            q.reply("{{\"configOptions\":{s},\"availableCommands\":{s}}}", .{ try configOptions(r, a, s), try availableCommands(k, a, "") });
            announceCommands(r, s.id);
        },
        .@"session/close" => {
            const sid = json.str(params, "sessionId");
            // closing an unknown or already-closed session still succeeds
            if (r.sessions.get(sid)) |s| {
                dropHeld(r, s, "the session was closed");
                _ = k.cancelSession(sid);
                // background sub-agents stop with the session
                for (k.agents.children.items) |c| if (std.mem.eql(u8, c.parent_sid, sid)) c.scope.cancel.set();
                deactivate(r, sid);
            }
            q.reply("{{}}", .{});
        },
        .@"session/prompt" => try prompt(r, a, q, params),
        .@"session/cancel" => {
            const sid = json.str(params, "sessionId");
            if (r.sessions.get(sid)) |s| {
                dropHeld(r, s, "cancelled");
                _ = k.cancelSession(sid);
            } else if (isChild(r, a, sid)) {
                // a child advertises cancel: stop just that sub-agent
                _ = k.cancelSession(sid);
            }
            // notification: no reply
        },
        .@"session/set_config_option" => {
            const sid = json.str(params, "sessionId");
            const s = r.sessions.get(sid) orelse return if (isChild(r, a, sid)) q.fail(Code.invalid_params, "not permitted for a sub-agent session") else notFound(q, sid);
            const id = json.str(params, "configId");
            const value = json.str(params, "value");
            if (std.mem.eql(u8, id, "model")) {
                s.model = k.catalog.resolve(value) orelse return q.fail(Code.invalid_params, try std.fmt.allocPrint(a, "unknown model \"{s}\"", .{value}));
            } else if (std.mem.eql(u8, id, "mode")) {
                k.cfg.mode = config.PermissionMode.parse(value) orelse return q.fail(Code.invalid_params, "mode must be ask, auto, yolo or read-only");
                k.cfg.mode_by_user = true;
                // v1 clients may track the mode through `modes` instead
                if (r.v1()) update(r, sid, "{{\"sessionUpdate\":\"current_mode_update\",\"currentModeId\":\"{s}\"}}", .{k.cfg.mode.name()});
            } else if (std.mem.eql(u8, id, "effort")) {
                for (config.effort_levels) |l| {
                    if (std.mem.eql(u8, l, value)) break;
                } else return q.fail(Code.invalid_params, "unknown effort level");
                s.effort = try s.arena.allocator().dupe(u8, value);
            } else if (std.mem.eql(u8, id, "fast")) {
                if (!std.mem.eql(u8, value, "on") and !std.mem.eql(u8, value, "off")) return q.fail(Code.invalid_params, "fast must be on or off");
                s.fast = std.mem.eql(u8, value, "on");
            } else return q.fail(Code.invalid_params, "unknown configId");
            q.reply("{{\"configOptions\":{s}}}", .{try configOptions(r, a, s)});
        },
        .@"session/set_mode" => {
            const sid = json.str(params, "sessionId");
            const s = r.sessions.get(sid) orelse return if (isChild(r, a, sid)) q.fail(Code.invalid_params, "not permitted for a sub-agent session") else notFound(q, sid);
            const value = json.str(params, "modeId");
            k.cfg.mode = config.PermissionMode.parse(value) orelse return q.fail(Code.invalid_params, "modeId must be ask, auto, yolo or read-only");
            k.cfg.mode_by_user = true;
            q.reply("{{}}", .{});
            // keep the mode config option in step
            update(r, sid, "{{\"sessionUpdate\":\"config_option_update\",\"configOptions\":{s}}}", .{try configOptions(r, a, s)});
        },
        .@"$/cancel_request" => {
            // best effort: held prompts are dropped; everything else runs to completion
            const want = json.get(params, "requestId") orelse return;
            const want_text = try json.stringify(a, want);
            var it = r.sessions.valueIterator();
            while (it.next()) |sp| {
                const s = sp.*;
                var i: usize = 0;
                while (i < s.held.items.len) {
                    if (std.mem.eql(u8, s.held.items[i].id, want_text)) {
                        const h = s.held.orderedRemove(i);
                        failRaw(r, h.id, Code.request_cancelled, "request cancelled");
                        s.freeHeld(h);
                        continue;
                    }
                    i += 1;
                }
            }
        },
        .@"_oi/models" => {
            k.refreshCatalogInBackground();
            var b: std.ArrayList(u8) = .empty;
            try b.print(a, "{{\"current\":{f},\"models\":[", .{json.fmtString(k.cfg.model)});
            var n: usize = 0;
            for (k.catalog.providers.values()) |p| {
                for (p.models.values()) |m| {
                    if (m.api == .unsupported) continue;
                    if (n > 0) try b.append(a, ',');
                    try b.print(a, "{{\"modelId\":{f},\"name\":{f},\"api\":\"{s}\",\"context\":{d}}}", .{
                        json.fmtString(try m.ref(a)), json.fmtString(m.name), m.api.name(), m.context_window,
                    });
                    n += 1;
                }
            }
            try b.appendSlice(a, "]}");
            q.reply("{s}", .{b.items});
        },
        .@"_oi/tree" => {
            var aw: Io.Writer.Allocating = .init(a);
            checkpoint.renderTree(k, a, json.str(params, "sessionId"), &aw.writer) catch |e| return q.fail(Code.invalid_params, errorText(e));
            q.reply("{{\"tree\":{f}}}", .{json.fmtString(aw.written())});
        },
        .@"_oi/rewind" => {
            const ev = (k.store.getEvent(a, json.str(params, "eventId")) catch null) orelse return q.fail(Code.invalid_params, "unknown eventId");
            if (k.scopeOf(ev.session_id) != null) return q.fail(Code.invalid_params, "the session is busy");
            const res = rewind.rewind(k, a, ev.session_id, ev.id, .{ .files = json.boolOr(params, "files", true), .force = json.boolean(params, "force") }) catch return q.fail(Code.internal, k.store.errmsg());
            const o = res.outcome;
            q.reply("{{\"sessionId\":{f},\"head\":{f},\"restored\":{f},\"conflicts\":{f},\"failed\":{f}}}", .{
                json.fmtString(ev.session_id), json.fmtString(ev.id), json.fmtValue(try json.from(a, o.restored)), json.fmtValue(try json.from(a, o.conflicts)), json.fmtValue(try json.from(a, o.failed)),
            });
        },
        .@"_oi/checkpoint/export" => {
            const data = checkpoint.exportSession(k, a, json.str(params, "sessionId")) catch |e| return q.fail(Code.invalid_params, errorText(e));
            q.reply("{s}", .{util.trimSpace(data)});
        },
        .@"_oi/checkpoint/import" => {
            const doc = try json.stringify(a, json.get(params, "checkpoint") orelse .null);
            const sid = checkpoint.importSession(k, a, doc, json.str(params, "cwd")) catch |e| return q.fail(Code.invalid_params, errorText(e));
            q.reply("{{\"sessionId\":{f}}}", .{json.fmtString(sid)});
        },
    }
}

/// session/resume and session/load: activates a stored root session here
/// (null: an error was sent).
fn openSession(r: *Rpc, a: Allocator, q: Request, params: json.Value) Allocator.Error!?struct { info: Store.SessionInfo, s: *Sess } {
    const k = r.k;
    const want = json.str(params, "sessionId");
    const info = (k.store.getSession(a, want) catch null) orelse {
        notFound(q, want);
        return null;
    };
    if (!std.mem.eql(u8, info.id, want)) {
        notFound(q, want);
        return null;
    }
    if (info.parent_session.len > 0) {
        q.fail(Code.invalid_params, "a sub-agent session cannot be resumed");
        return null;
    }
    if (try addMcpServers(r, a, params)) |msg| {
        q.fail(Code.invalid_params, msg);
        return null;
    }
    // a resumed session continues on its last model
    var model = k.model;
    const last = k.sessionLastModel(a, info.id);
    if (last.len > 0) if (k.catalog.resolve(last)) |m| {
        model = m;
    };
    const s = r.sessions.get(info.id) orelse try activate(r, info.id, json.strOr(params, "cwd", info.cwd), model);
    return .{ .info = info, .s = s };
}

fn notFound(q: Request, sid: []const u8) void {
    q.failData(Code.resource_not_found, "unknown or inactive session", "{{\"sessionId\":{f}}}", .{json.fmtString(sid)});
}

/// Adds the request's `mcpServers` (session/new, session/resume, v1
/// session/load) to the MCP pool. Returns why they were rejected (invalid
/// params).
fn addMcpServers(r: *Rpc, a: Allocator, params: json.Value) Allocator.Error!?[]const u8 {
    const list = json.get(params, "mcpServers") orelse return null;
    if (list == .null) return null;
    if (list != .array) return "mcpServers must be an array";
    if (list.array.items.len == 0) return null;
    const p = plane.of(r.k) orelse return "MCP servers are not available";
    // v1 stdio servers carry no `type`
    return p.mcp.addAcpServers(r.k, a, list.array.items, if (r.v1()) "stdio" else "");
}

fn activate(r: *Rpc, sid: []const u8, cwd: []const u8, model: catalog.Model) Allocator.Error!*Sess {
    const gpa = r.gpa;
    const s = try gpa.create(Sess);
    s.* = .{ .rpc = r, .id = "", .cwd = "", .model = model, .effort = "", .arena = .init(gpa) };
    const sa = s.arena.allocator();
    s.id = try sa.dupe(u8, sid);
    s.cwd = try sa.dupe(u8, cwd);
    s.effort = try sa.dupe(u8, r.k.cfg.effort);
    s.fast = r.k.cfg.fast;
    try r.sessions.put(gpa, s.id, s);
    return s;
}

fn deactivate(r: *Rpc, sid: []const u8) void {
    const kv = r.sessions.fetchRemove(sid) orelse return;
    const s = kv.value;
    if (s.req) |q| {
        replyRaw(r, q, "{{\"stopReason\":\"cancelled\"}}", .{});
        r.gpa.free(q);
        s.req = null;
    }
    if (s.turn) |t| {
        // the cancelled turn ends without this session record
        t.on_done = .init(t, struct {
            fn done(tt: *Turn, _: *Kernel, _: Kernel.Result) void {
                tt.destroy();
            }
        }.done);
    }
    for (s.held.items) |h| s.freeHeld(h);
    s.held.deinit(r.gpa);
    s.arena.deinit();
    r.gpa.destroy(s);
}

fn isChild(r: *Rpc, a: Allocator, sid: []const u8) bool {
    const info = (r.k.store.getSession(a, sid) catch null) orelse return false;
    return info.parent_session.len > 0 and std.mem.eql(u8, info.id, sid);
}

// ---- prompts -----------------------------------------------------------------

fn prompt(r: *Rpc, a: Allocator, q: Request, params: json.Value) Allocator.Error!void {
    const k = r.k;
    const sid = json.str(params, "sessionId");
    const s = r.sessions.get(sid) orelse return if (isChild(r, a, sid)) q.fail(Code.invalid_params, "not permitted for a sub-agent session") else notFound(q, sid);
    const blocks = json.get(params, "prompt") orelse return q.fail(Code.invalid_params, "prompt is required");
    if (blocks != .array or blocks.array.items.len == 0) return q.fail(Code.invalid_params, "prompt must be a non-empty array of content blocks");
    const text = promptText(a, blocks) catch |e| return switch (e) {
        error.Unsupported => q.fail(Code.invalid_params, "unsupported content block (oi accepts text, image, resource_link and resource)"),
        error.OutOfMemory => error.OutOfMemory,
    };
    // idempotency keys are v2
    const raw_key = if (r.v1()) "" else json.str(params, "idempotencyKey");
    if (raw_key.len > 255) return q.fail(Code.invalid_params, "idempotencyKey is longer than 255 characters");
    const key = if (raw_key.len > 0) try keyDigest(a, sid, raw_key) else "";
    // a retried submission: answer with the message it inserted
    if (key.len > 0) if (findKey(k, a, sid, key)) |mid| return q.reply("{{\"messageId\":{f}}}", .{json.fmtString(mid)});

    const id_json = try json.stringify(a, q.id orelse .null);
    const blocks_json = try json.stringify(a, blocks);
    if (s.turn != null or k.scopeOf(sid) != null) {
        // busy: hold it until the current work ends
        const gpa = r.gpa;
        try s.held.append(gpa, .{ .id = try gpa.dupe(u8, id_json), .text = try gpa.dupe(u8, text), .blocks = try gpa.dupe(u8, blocks_json), .key = try gpa.dupe(u8, key) });
        return;
    }
    startTurn(r, s, id_json, text, blocks_json, key);
}

/// Inserts a prompt: starts the turn, answers {messageId}, echoes the user
/// message. The turn's state updates follow from the sink. (v1: the request
/// is answered with the stop reason when the turn ends.)
fn startTurn(r: *Rpc, s: *Sess, id_json: []const u8, text: []const u8, blocks_json: []const u8, key: []const u8) void {
    const k = r.k;
    var scratch: std.heap.ArenaAllocator = .init(k.gpa);
    defer scratch.deinit();
    const sa = scratch.allocator();
    var why: []const u8 = "";
    const images = promptImages(sa, json.parseOrNull(sa, blocks_json) orelse .null, &why) catch |e| {
        return failRaw(r, id_json, Code.invalid_params, if (e == error.Invalid) why else "out of memory");
    };
    const t = agent.startPrompt(k, .{ .sid = s.id, .text = text, .model = s.model, .effort = s.effort, .fast = s.fast, .key = key, .blocks = images }, .init(s, turnDone)) catch |e| {
        return failRaw(r, id_json, Code.internal, switch (e) {
            error.Busy => "the session is busy",
            error.OutOfMemory => "out of memory",
            error.Store => k.store.errmsg(),
        });
    };
    s.turn = t;
    if (r.v1()) {
        s.req = r.gpa.dupe(u8, id_json) catch null;
        return;
    }
    // a command the kernel handles without a user message (/compact) still
    // gets a message id; it inserts nothing to echo
    const mid = if (t.user_event_id.len > 0) t.user_event_id else (util.newId(sa, k.io, "c_") catch "c_");
    replyRaw(r, id_json, "{{\"messageId\":{f}}}", .{json.fmtString(mid)});
    if (t.user_event_id.len > 0) update(r, s.id, "{{\"sessionUpdate\":\"user_message\",\"messageId\":{f},\"content\":{s}}}", .{ json.fmtString(mid), blocks_json });
}

fn turnDone(s: *Sess, k: *Kernel, _: Kernel.Result) void {
    const r = s.rpc;
    const t = s.turn.?;
    s.turn = null;
    var arena: std.heap.ArenaAllocator = .init(k.gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const res = t.result;
    sendUsage(r, a, s.id, s.model);
    const failed = std.mem.eql(u8, res.stop_reason, "error") or std.mem.eql(u8, res.stop_reason, "budget") or std.mem.eql(u8, res.stop_reason, "stuck");
    sendState(r, a, s.id, "idle", stopReason(res.stop_reason), if (failed) res.err else "");
    if (s.req) |q| {
        s.req = null;
        defer r.gpa.free(q);
        if (failed) {
            failRaw(r, q, Code.internal, if (res.err.len > 0) res.err else "the turn failed");
        } else {
            replyRaw(r, q, "{{\"stopReason\":\"{s}\"}}", .{stopReasonV1(res.stop_reason)});
        }
    }
    t.destroy();
    // the next held prompt
    if (s.held.items.len > 0) {
        const h = s.held.orderedRemove(0);
        defer s.freeHeld(h);
        startTurn(r, s, h.id, h.text, h.blocks, h.key);
    }
}

fn dropHeld(r: *Rpc, s: *Sess, why: []const u8) void {
    for (s.held.items) |h| {
        // v1: a cancelled prompt still answers, with stopReason cancelled
        if (r.v1()) replyRaw(r, h.id, "{{\"stopReason\":\"cancelled\"}}", .{}) else failRaw(r, h.id, Code.request_cancelled, why);
        s.freeHeld(h);
    }
    s.held.clearRetainingCapacity();
}

/// A per-session digest of an idempotency key (keys stay private).
fn keyDigest(a: Allocator, sid: []const u8, key: []const u8) Allocator.Error![]const u8 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update(sid);
    h.update("\x00");
    h.update(key);
    var d: [32]u8 = undefined;
    h.final(&d);
    return a.dupe(u8, &std.fmt.bytesToHex(d[0..16].*, .lower));
}

fn findKey(k: *Kernel, a: Allocator, sid: []const u8, key: []const u8) ?[]const u8 {
    const events = k.store.allEvents(a, sid) catch return null;
    for (events) |ev| {
        if (!std.mem.eql(u8, ev.kind, "user")) continue;
        const v = json.parseOrNull(a, ev.payload) orelse continue;
        if (std.mem.eql(u8, json.str(v, "key"), key)) return ev.id;
    }
    return null;
}

/// Flattens ACP prompt content blocks into one user message.
fn promptText(a: Allocator, blocks: json.Value) error{ OutOfMemory, Unsupported }![]const u8 {
    var b: std.ArrayList(u8) = .empty;
    for (json.items(blocks)) |blk| {
        const t = json.str(blk, "type");
        if (std.mem.eql(u8, t, "text")) {
            if (b.items.len > 0) try b.appendSlice(a, "\n\n");
            try b.appendSlice(a, json.str(blk, "text"));
        } else if (std.mem.eql(u8, t, "resource")) {
            const res = json.get(blk, "resource") orelse json.emptyObject();
            // an embedded image travels as an image block (promptImages)
            if (json.str(res, "blob").len > 0 and media.Format.fromMediaType(json.str(res, "mimeType")) != null) continue;
            try b.print(a, "\n\n<resource uri={f}>\n{s}\n</resource>", .{ json.fmtString(json.str(res, "uri")), json.str(res, "text") });
        } else if (std.mem.eql(u8, t, "resource_link")) {
            try b.print(a, "\n\n(see {s})", .{json.str(blk, "uri")});
        } else if (!std.mem.eql(u8, t, "image")) return error.Unsupported;
    }
    return b.items;
}

/// The images of an ACP prompt (image blocks, embedded image resources)
/// as canonical blocks.
fn promptImages(a: Allocator, blocks: json.Value, why: *[]const u8) error{ OutOfMemory, Invalid }!json.Value {
    var list: std.ArrayList(json.Value) = .empty;
    for (json.items(blocks)) |blk| {
        const t = json.str(blk, "type");
        if (std.mem.eql(u8, t, "image")) {
            try list.append(a, try json.object(a, .{ .media_type = json.str(blk, "mimeType"), .data = json.str(blk, "data") }));
        } else if (std.mem.eql(u8, t, "resource")) {
            const res = json.get(blk, "resource") orelse continue;
            if (json.str(res, "blob").len > 0 and media.Format.fromMediaType(json.str(res, "mimeType")) != null) {
                try list.append(a, try json.object(a, .{ .media_type = json.str(res, "mimeType"), .data = json.str(res, "blob") }));
            }
        }
    }
    return agent.imageBlocks(a, list.items, why);
}

/// Custom commands, skills and /compact as ACP `availableCommands`, plus
/// `extra` (a JSON fragment of more entries, e.g. MCP prompts).
fn availableCommands(k: *Kernel, a: Allocator, extra: []const u8) Allocator.Error![]const u8 {
    var b: std.ArrayList(u8) = .empty;
    try b.append(a, '[');
    var n: usize = 0;
    for (commands.builtin) |c| {
        try b.print(a, "{s}{{\"name\":{f},\"description\":{f},\"input\":{{\"hint\":{f}}}}}", .{ if (n > 0) "," else "", json.fmtString(c.name), json.fmtString(c.description), json.fmtString(c.args) });
        n += 1;
    }
    for (k.commands.list.items) |c| {
        try b.print(a, ",{{\"name\":{f},\"description\":{f},\"input\":{{\"hint\":{f}}}}}", .{ json.fmtString(c.name), json.fmtString(c.description), json.fmtString(c.argument_hint) });
    }
    for (k.skills.list.items) |sk| {
        if (k.commands.find(sk.name) != null) continue;
        try b.print(a, ",{{\"name\":{f},\"description\":{f},\"input\":{{\"hint\":\"[task]\"}}}}", .{ json.fmtString(sk.name), json.fmtString(util.firstLine(sk.description, 200)) });
    }
    if (extra.len > 0) {
        try b.append(a, ',');
        try b.appendSlice(a, extra);
    }
    try b.append(a, ']');
    return b.items;
}

/// v1: the commands arrive as an update rather than in the response; MCP
/// prompts follow when they are listed.
fn sendCommands(r: *Rpc, a: Allocator, sid: []const u8) void {
    const all = availableCommands(r.k, a, "") catch return;
    update(r, sid, "{{\"sessionUpdate\":\"available_commands_update\",\"availableCommands\":{s}}}", .{all});
    announceCommands(r, sid);
}

/// Sends `available_commands_update` once MCP prompts are listed.
fn announceCommands(r: *Rpc, sid: []const u8) void {
    const k = r.k;
    const e = k.ext orelse return;
    const Ann = struct {
        r: *Rpc,
        sid: []u8,
        fn done(an: *@This(), kk: *Kernel, res: Kernel.Result) void {
            defer {
                kk.gpa.free(an.sid);
                kk.gpa.destroy(an);
            }
            var scratch: std.heap.ArenaAllocator = .init(kk.gpa);
            defer scratch.deinit();
            const a = scratch.allocator();
            const v = json.parseOrNull(a, res.text) orelse return;
            if (json.arr(v, "commands").len == 0) return;
            var extra: std.ArrayList(u8) = .empty;
            for (json.arr(v, "commands"), 0..) |c, i| {
                extra.print(a, "{s}{{\"name\":{f},\"description\":{f},\"input\":{{\"hint\":{f}}}}}", .{ if (i > 0) "," else "", json.fmtString(json.str(c, "name")), json.fmtString(json.str(c, "description")), json.fmtString(json.str(c, "argument_hint")) }) catch return;
            }
            const all = availableCommands(kk, a, extra.items) catch return;
            if (an.r.sessions.get(an.sid) == null) return;
            update(an.r, an.sid, "{{\"sessionUpdate\":\"available_commands_update\",\"availableCommands\":{s}}}", .{all});
        }
    };
    const an = k.gpa.create(Ann) catch return;
    an.* = .{ .r = r, .sid = k.gpa.dupe(u8, sid) catch {
        k.gpa.destroy(an);
        return;
    } };
    e.vtable.list_commands(e.ptr, .init(an, Ann.done));
}

// ---- state, usage, config ---------------------------------------------------------

/// A `state_update` for a session, with its background sub-agents listed.
fn sendState(r: *Rpc, a: Allocator, sid: []const u8, state: []const u8, stop: []const u8, err: []const u8) void {
    if (r.v1()) return; // v1 has no state_update (a prompt's response ends it)
    var b: std.ArrayList(u8) = .empty;
    b.print(a, "{{\"sessionUpdate\":\"state_update\",\"state\":\"{s}\"", .{state}) catch return;
    if (stop.len > 0) b.print(a, ",\"stopReason\":\"{s}\"", .{stop}) catch {};
    if (err.len > 0) b.print(a, ",\"error\":{{\"code\":{d},\"message\":{f}}}", .{ Code.internal, json.fmtString(err) }) catch {};
    b.appendSlice(a, ",\"background\":[") catch {};
    var n: usize = 0;
    for (r.k.agents.childrenOf(a, sid)) |c| {
        if (!c.background or c.state == .done) continue;
        b.print(a, "{s}{{\"type\":\"subagent\",\"sessionId\":{f}}}", .{ if (n > 0) "," else "", json.fmtString(c.id) }) catch {};
        n += 1;
    }
    b.appendSlice(a, "]}") catch {};
    update(r, sid, "{s}", .{b.items});
}

fn sendUsage(r: *Rpc, a: Allocator, sid: []const u8, model: catalog.Model) void {
    const k = r.k;
    const path = k.store.headPath(a, sid) catch return;
    const used = agent.contextUsed(a, path);
    update(r, sid, "{{\"sessionUpdate\":\"usage_update\",\"used\":{d},\"size\":{d},\"cost\":{{\"amount\":{d},\"currency\":\"USD\"}}}}", .{
        @max(used, 0), model.context_window, sessionCost(k, a, sid),
    });
}

/// Cumulative cost of a session and all of its sub-agents (ACP: a
/// parent's cost includes its descendants).
fn sessionCost(k: *Kernel, a: Allocator, sid: []const u8) f64 {
    var total: f64 = 0;
    var ids: std.ArrayList([]const u8) = .empty;
    ids.append(a, sid) catch return 0;
    for (k.store.descendants(a, sid) catch &.{}) |d| ids.append(a, d.id) catch {};
    for (ids.items) |id| {
        for (k.store.allEvents(a, id) catch &.{}) |ev| {
            if (!std.mem.eql(u8, ev.kind, "assistant") and !std.mem.eql(u8, ev.kind, "compaction")) continue;
            const v = json.parseOrNull(a, ev.payload) orelse continue;
            total += json.float(json.get(v, "usage") orelse .null, "cost_usd");
        }
    }
    return total;
}

/// The permission modes as v1 session modes.
fn modes(r: *Rpc, a: Allocator) Allocator.Error![]const u8 {
    return std.fmt.allocPrint(a, "{{\"currentModeId\":\"{s}\",\"availableModes\":[{{\"id\":\"ask\",\"name\":\"Ask\",\"description\":\"Reads run; writes, shell and MCP ask\"}},{{\"id\":\"auto\",\"name\":\"Auto\",\"description\":\"A reviewer model checks shell, MCP and web calls first\"}},{{\"id\":\"yolo\",\"name\":\"Yolo\",\"description\":\"Every call runs, unreviewed\"}},{{\"id\":\"read-only\",\"name\":\"Read-only\",\"description\":\"Writes, shell and MCP are denied\"}}]}}", .{r.k.cfg.mode.name()});
}

fn configOptions(r: *Rpc, a: Allocator, s: *Sess) Allocator.Error![]const u8 {
    const opts = try configOptionsV2(r, a, s);
    if (!r.v1()) return opts;
    // v1 keys an option `id` (string values are escaped, so this text
    // occurs only as a key)
    return std.mem.replaceOwned(u8, a, opts, "{\"configId\":", "{\"id\":");
}

fn configOptionsV2(r: *Rpc, a: Allocator, s: *Sess) Allocator.Error![]const u8 {
    const k = r.k;
    var b: std.ArrayList(u8) = .empty;
    const current = try s.model.ref(a);
    try b.print(a, "[{{\"configId\":\"model\",\"name\":\"Model\",\"category\":\"model\",\"type\":\"select\",\"currentValue\":{f},\"options\":[", .{json.fmtString(current)});
    try b.print(a, "{{\"value\":{f},\"name\":{f}}}", .{ json.fmtString(current), json.fmtString(if (s.model.name.len > 0) s.model.name else current) });
    // the current provider's other models
    var n: usize = 0;
    if (k.catalog.get(s.model.provider)) |p| for (p.models.values()) |m| {
        if (m.api == .unsupported or std.mem.eql(u8, m.id, s.model.id)) continue;
        if (n >= 40) break;
        try b.print(a, ",{{\"value\":{f},\"name\":{f}}}", .{ json.fmtString(try m.ref(a)), json.fmtString(if (m.name.len > 0) m.name else m.id) });
        n += 1;
    };
    try b.print(a, "]}},{{\"configId\":\"mode\",\"name\":\"Permissions\",\"category\":\"mode\",\"type\":\"select\",\"currentValue\":\"{s}\",\"options\":[{{\"value\":\"ask\",\"name\":\"Ask\",\"description\":\"Reads run; writes, shell and MCP ask\"}},{{\"value\":\"auto\",\"name\":\"Auto\",\"description\":\"A reviewer model checks shell, MCP and web calls first\"}},{{\"value\":\"yolo\",\"name\":\"Yolo\",\"description\":\"Every call runs, unreviewed\"}},{{\"value\":\"read-only\",\"name\":\"Read-only\",\"description\":\"Writes, shell and MCP are denied\"}}]}}", .{k.cfg.mode.name()});
    try b.print(a, ",{{\"configId\":\"effort\",\"name\":\"Effort\",\"category\":\"thought_level\",\"type\":\"select\",\"currentValue\":{f},\"options\":[", .{json.fmtString(s.effort)});
    for (config.effort_levels, 0..) |l, i| try b.print(a, "{s}{{\"value\":\"{s}\",\"name\":\"{s}\"}}", .{ if (i > 0) "," else "", l, l });
    try b.appendSlice(a, "]}");
    // only where the model has it
    if (s.model.fastMode() != .none) try b.print(a, ",{{\"configId\":\"fast\",\"name\":\"Fast mode\",\"description\":\"Faster output at premium pricing\",\"type\":\"select\",\"currentValue\":\"{s}\",\"options\":[{{\"value\":\"off\",\"name\":\"Off\"}},{{\"value\":\"on\",\"name\":\"On\"}}]}}", .{if (s.fast) "on" else "off"});
    try b.append(a, ']');
    return b.items;
}

// ---- kernel sink ------------------------------------------------------------------

/// Kernel updates become session/update notifications. Sub-agents are
/// announced on their parent first.
fn sink(r: *Rpc, u: Kernel.Update) void {
    var arena: std.heap.ArenaAllocator = .init(r.gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const sid = u.session_id;
    if (sid.len == 0) {
        if (u.kind == .notice or u.kind == .@"error") std.debug.print("oi: {s}\n", .{u.text});
        return;
    }
    // only sessions active here, and their sub-agents (for clients that
    // know sub-agent sessions)
    if (!r.sessions.contains(sid) and !(r.subagents and u.root_session_id.len > 0 and r.sessions.contains(u.root_session_id))) return;
    switch (u.kind) {
        .text => update(r, sid, "{{\"sessionUpdate\":\"agent_message_chunk\",\"messageId\":{f},\"content\":{{\"type\":\"text\",\"text\":{f}}}}}", .{ json.fmtString(u.message_id), json.fmtString(u.text) }),
        .thinking => update(r, sid, "{{\"sessionUpdate\":\"agent_thought_chunk\",\"messageId\":{f},\"content\":{{\"type\":\"text\",\"text\":{f}}}}}", .{ json.fmtString(u.message_id), json.fmtString(u.text) }),
        .tool_call => {
            if (u.tool_id.len == 0) return; // inner Codemode/plugin calls are not tool calls of the session
            const title = std.fmt.allocPrint(a, "{s} {s}", .{ u.tool_name, util.firstLine(u.text, 120) }) catch u.tool_name;
            // v1: a new call is a `tool_call`, unless a permission request announced it
            var kind: []const u8 = "tool_call_update";
            if (r.v1()) {
                kind = "tool_call";
                if (r.pending_calls.fetchRemove(u.tool_id)) |kv| {
                    r.gpa.free(kv.key);
                    kind = "tool_call_update";
                }
            }
            update(r, sid, "{{\"sessionUpdate\":\"{s}\",\"toolCallId\":{f},\"name\":{f},\"title\":{f},\"kind\":\"{s}\",\"status\":\"in_progress\",\"rawInput\":{s}}}", .{
                kind, json.fmtString(u.tool_id), json.fmtString(u.tool_name), json.fmtString(title), toolKind(u.tool_name), if (u.raw.len > 0) u.raw else "{}",
            });
        },
        .tool_result => {
            if (u.tool_id.len == 0) return;
            const status = if (u.is_error) "failed" else "completed";
            // the agent tool links its child session (for clients that know them)
            const child: []const u8 = if (r.subagents) (r.agent_calls.get(u.tool_id) orelse "") else "";
            if (child.len > 0) {
                update(r, sid, "{{\"sessionUpdate\":\"tool_call_update\",\"toolCallId\":{f},\"status\":\"{s}\",\"content\":[{{\"type\":\"session\",\"sessionId\":{f}}},{{\"type\":\"content\",\"content\":{{\"type\":\"text\",\"text\":{f}}}}}]}}", .{
                    json.fmtString(u.tool_id), status, json.fmtString(child), json.fmtString(u.text),
                });
                return;
            }
            update(r, sid, "{{\"sessionUpdate\":\"tool_call_update\",\"toolCallId\":{f},\"status\":\"{s}\",\"content\":[{{\"type\":\"content\",\"content\":{{\"type\":\"text\",\"text\":{f}}}}}]}}", .{
                json.fmtString(u.tool_id), status, json.fmtString(u.text),
            });
        },
        .notice, .@"error", .agent_status => if (r.notices) update(r, sid, "{{\"sessionUpdate\":\"notice\",\"severity\":\"{s}\",\"title\":{f}}}", .{ if (u.kind == .@"error") "error" else "info", json.fmtString(util.firstLine(u.text, 300)) }),
        .title => update(r, sid, "{{\"sessionUpdate\":\"session_info_update\",\"title\":{f}}}", .{json.fmtString(u.text)}),
        .turn_start => {
            // root work: running (a turn started by this connection, or one
            // the kernel started on its own after a background report)
            if (u.depth == 0) sendState(r, a, sid, "running", "", "");
        },
        .turn_end => {
            // turns this connection started report idle from turnDone (with
            // the error detail); this covers turns the kernel started itself
            const owned = if (r.sessions.get(sid)) |s| s.turn != null else false;
            if (u.depth == 0 and !owned) {
                if (r.sessions.get(sid)) |s| sendUsage(r, a, sid, s.model);
                sendState(r, a, sid, "idle", stopReason(u.text), "");
            }
        },
        .agent_start => {
            const parent = u.parent_session_id;
            const cap = "{\"cancel\":{}}";
            update(r, parent, "{{\"sessionUpdate\":\"subagent_update\",\"sessionId\":{f},\"title\":{f},\"description\":{f},\"capabilities\":{s},\"state\":{{\"state\":\"running\"}}}}", .{
                json.fmtString(sid), json.fmtString(util.firstLine(u.text, 120)), json.fmtString(u.agent), cap,
            });
            if (u.parent_tool_id.len > 0) {
                const key = r.gpa.dupe(u8, u.parent_tool_id) catch return;
                const val = r.gpa.dupe(u8, sid) catch {
                    r.gpa.free(key);
                    return;
                };
                if (r.agent_calls.fetchPut(r.gpa, key, val) catch null) |old| {
                    r.gpa.free(old.key);
                    r.gpa.free(old.value);
                }
                update(r, parent, "{{\"sessionUpdate\":\"tool_call_update\",\"toolCallId\":{f},\"content\":[{{\"type\":\"session\",\"sessionId\":{f}}}]}}", .{ json.fmtString(u.parent_tool_id), json.fmtString(sid) });
            }
            sendState(r, a, sid, "running", "", "");
            if (u.raw.len > 0) {
                const mid = util.newId(a, r.io, "m_") catch "m_task";
                update(r, sid, "{{\"sessionUpdate\":\"session_message\",\"messageId\":{f},\"senderSessionId\":{f},\"content\":[{{\"type\":\"text\",\"text\":{f}}}]}}", .{ json.fmtString(mid), json.fmtString(parent), json.fmtString(u.raw) });
            }
        },
        .agent_end => {
            const stop = stopReason(u.text);
            sendState(r, a, sid, "idle", stop, "");
            update(r, u.parent_session_id, "{{\"sessionUpdate\":\"subagent_update\",\"sessionId\":{f},\"state\":{{\"state\":\"idle\",\"stopReason\":\"{s}\"}}}}", .{ json.fmtString(sid), stop });
        },
    }
}

/// session/resume: announce the session's sub-agents (current state).
fn announceChildren(r: *Rpc, a: Allocator, sid: []const u8) void {
    for (r.k.store.children(a, sid) catch &.{}) |c| {
        var state: []const u8 = "idle";
        for (r.k.agents.children.items) |live| if (std.mem.eql(u8, live.id, c.id) and live.state != .done) {
            state = "running";
        };
        update(r, sid, "{{\"sessionUpdate\":\"subagent_update\",\"sessionId\":{f},\"title\":{f},\"description\":{f},\"capabilities\":{{\"cancel\":{{}}}},\"state\":{{\"state\":\"{s}\"}},\"cwd\":{f}}}", .{
            json.fmtString(c.id), json.fmtString(c.title), json.fmtString(c.agent), state, json.fmtString(c.cwd),
        });
    }
}

// ---- approvals ----------------------------------------------------------------------

/// session/request_permission, addressed to the session that asks (a
/// sub-agent's requests carry its own sessionId). The session reports
/// requires_action until the user answers.
fn ask(r: *Rpc, k: *Kernel, q: Kernel.Ask) void {
    var arena: std.heap.ArenaAllocator = .init(r.gpa);
    defer arena.deinit();
    const a = arena.allocator();
    r.next_id += 1;
    const id = r.next_id;
    r.perms.put(r.gpa, id, q.id) catch return k.answer(q.id, .no);
    // v1 without sub-agent sessions: a sub-agent asks on its root session
    const target = if (r.subagents) q.session_id else rootOf(r, a, q.session_id);
    const routed = !std.mem.eql(u8, target, q.session_id);
    const call_id = if (q.call_id.len > 0) q.call_id else (std.fmt.allocPrint(a, "perm-{d}", .{id}) catch "perm");
    // v1: the kernel's own updates will not end this call on `target`
    const finish = if (r.v1() and (q.call_id.len == 0 or routed)) (r.gpa.dupe(u8, call_id) catch "") else "";
    r.asks.put(r.gpa, q.id, .{ .req = id, .sid = r.gpa.dupe(u8, target) catch "", .finish = finish }) catch r.gpa.free(finish);
    const rules_text = std.mem.join(a, ", ", q.rules) catch "";
    const always = std.fmt.allocPrint(a, "Always allow {s}", .{rules_text}) catch "Always allow";
    // a write or edit carries the diff it would make
    const diff_content = if (q.diff.len > 0) (std.fmt.allocPrint(a, ",\"content\":[{{\"type\":\"content\",\"content\":{{\"type\":\"text\",\"text\":{f}}}}}]", .{json.fmtString(std.fmt.allocPrint(a, "```diff\n{s}\n```", .{std.mem.trimEnd(u8, q.diff, "\n")}) catch "")}) catch "") else "";
    const subj = (if (q.command.len > 0 and q.call_id.len > 0)
        std.fmt.allocPrint(a, "{{\"type\":\"command\",\"command\":{f},\"cwd\":{f},\"toolCallId\":{f}}}", .{ json.fmtString(q.command), json.fmtString(q.cwd), json.fmtString(q.call_id) })
    else if (q.command.len > 0)
        std.fmt.allocPrint(a, "{{\"type\":\"command\",\"command\":{f},\"cwd\":{f}}}", .{ json.fmtString(q.command), json.fmtString(q.cwd) })
    else
        std.fmt.allocPrint(a, "{{\"type\":\"tool_call\",\"toolCall\":{{\"toolCallId\":{f},\"name\":{f},\"title\":{f},\"kind\":\"{s}\"{s}}}}}", .{
            json.fmtString(call_id), json.fmtString(q.tool), json.fmtString(q.summary), toolKind(q.tool), diff_content,
        })) catch "null";
    // no reusable rule: no "always" option
    const always_opt = if (q.rules.len > 0) (std.fmt.allocPrint(a, ",{{\"optionId\":\"always\",\"name\":{f},\"kind\":\"allow_always\"}}", .{json.fmtString(always)}) catch "") else "";
    if (r.v1()) {
        // the request names a tool call the client already has: announce
        // it pending (the kernel reports it once the call is decided)
        const title = if (q.label.len > 0 and routed)
            std.fmt.allocPrint(a, "{s}: {s}", .{ q.label, util.firstLine(q.summary, 200) }) catch q.summary
        else
            util.firstLine(q.summary, 200);
        const raw = (if (q.command.len > 0) std.fmt.allocPrint(a, ",\"rawInput\":{{\"command\":{f},\"cwd\":{f}}}", .{ json.fmtString(q.command), json.fmtString(q.cwd) }) else "") catch "";
        update(r, target, "{{\"sessionUpdate\":\"tool_call\",\"toolCallId\":{f},\"name\":{f},\"title\":{f},\"kind\":\"{s}\",\"status\":\"pending\"{s}{s}}}", .{
            json.fmtString(call_id), json.fmtString(q.tool), json.fmtString(title), toolKind(q.tool), raw, diff_content,
        });
        if (finish.len == 0) if (r.gpa.dupe(u8, q.call_id)) |key| {
            if (r.pending_calls.fetchPut(r.gpa, key, {}) catch null) |old| r.gpa.free(old.key);
        } else |_| {};
        send(r, "{{\"jsonrpc\":\"2.0\",\"id\":\"oi-{d}\",\"method\":\"session/request_permission\",\"params\":{{\"sessionId\":{f},\"toolCall\":{{\"toolCallId\":{f}}},\"options\":[{{\"optionId\":\"allow\",\"name\":\"Allow\",\"kind\":\"allow_once\"}}{s},{{\"optionId\":\"reject\",\"name\":\"Reject\",\"kind\":\"reject_once\"}}]}}}}", .{
            id, json.fmtString(target), json.fmtString(call_id), always_opt,
        });
        return;
    }
    sendState(r, a, q.session_id, "requires_action", "", "");
    send(r, "{{\"jsonrpc\":\"2.0\",\"id\":\"oi-{d}\",\"method\":\"session/request_permission\",\"params\":{{\"sessionId\":{f},\"title\":{f},\"description\":{f},\"subject\":{s},\"options\":[{{\"optionId\":\"allow\",\"name\":\"Allow\",\"kind\":\"allow_once\"}}{s},{{\"optionId\":\"reject\",\"name\":\"Reject\",\"kind\":\"reject_once\"}}]}}}}", .{
        id, json.fmtString(q.session_id), json.fmtString(util.firstLine(q.summary, 200)), json.fmtString(q.label), subj, always_opt,
    });
}

/// The agent was cancelled before the client answered: withdraw the request.
fn dismiss(r: *Rpc, ask_id: u32) void {
    const kv = r.asks.fetchRemove(ask_id) orelse return;
    defer kv.value.free(r.gpa);
    _ = r.perms.remove(kv.value.req);
    finishCall(r, kv.value, false);
    send(r, "{{\"jsonrpc\":\"2.0\",\"method\":\"$/cancel_request\",\"params\":{{\"requestId\":\"oi-{d}\"}}}}", .{kv.value.req});
}

/// v1: ends a tool call oi announced for a request (AskInfo.finish).
fn finishCall(r: *Rpc, info: Rpc.AskInfo, allowed: bool) void {
    if (info.finish.len == 0) return;
    update(r, info.sid, "{{\"sessionUpdate\":\"tool_call_update\",\"toolCallId\":{f},\"status\":\"{s}\"}}", .{ json.fmtString(info.finish), if (allowed) "completed" else "failed" });
}

/// The root session of a sub-agent's session (itself for a root).
fn rootOf(r: *Rpc, a: Allocator, sid: []const u8) []const u8 {
    var cur = sid;
    for (0..32) |_| {
        if (r.sessions.contains(cur)) return cur;
        const info = (r.k.store.getSession(a, cur) catch null) orelse return cur;
        if (info.parent_session.len == 0) return cur;
        cur = info.parent_session;
    }
    return cur;
}

fn onResponse(r: *Rpc, a: Allocator, v: json.Value) void {
    const id_text = json.str(v, "id");
    if (!std.mem.startsWith(u8, id_text, "oi-")) return;
    const id = std.fmt.parseInt(u32, id_text[3..], 10) catch return;
    const ask_id = (r.perms.fetchRemove(id) orelse return).value;
    const outcome = json.get(json.get(v, "result") orelse .null, "outcome") orelse .null;
    var ans: Kernel.AskAnswer = .no;
    if (std.mem.eql(u8, json.str(outcome, "outcome"), "selected")) {
        const opt = json.str(outcome, "optionId");
        if (std.mem.eql(u8, opt, "allow")) ans = .yes;
        if (std.mem.eql(u8, opt, "always")) ans = .always;
    }
    var sid: []const u8 = "";
    if (r.asks.fetchRemove(ask_id)) |kv| {
        finishCall(r, kv.value, ans != .no);
        sid = a.dupe(u8, kv.value.sid) catch "";
        kv.value.free(r.gpa);
    }
    r.k.answer(ask_id, ans);
    if (sid.len > 0 and r.k.scopeOf(sid) != null) sendState(r, a, sid, "running", "", "");
}

// ---- history replay ---------------------------------------------------------------

/// Streams a session's current branch as session/update upserts
/// (session/resume with replayFrom: start), or for v1 as chunks and tool
/// calls (session/load).
fn replayHistory(r: *Rpc, a: Allocator, info: Store.SessionInfo) Allocator.Error!void {
    const events = r.k.store.path(a, info.head) catch return;
    // v1: whole messages are single chunks; a tool call starts with `tool_call`
    const v1 = r.v1();
    const user_kind = if (v1) "user_message_chunk" else "user_message";
    const thought_kind = if (v1) "agent_thought_chunk" else "agent_thought";
    const message_kind = if (v1) "agent_message_chunk" else "agent_message";
    const call_kind = if (v1) "tool_call" else "tool_call_update";
    // v1 chunk content is one block, v2 message content a list
    const open_c = if (v1) "" else "[";
    const close_c = if (v1) "" else "]";
    for (events) |ev| {
        const v = json.parseOrNull(a, ev.payload) orelse continue;
        const eql = std.mem.eql;
        if (eql(u8, ev.kind, "user")) {
            update(r, info.id, "{{\"sessionUpdate\":\"{s}\",\"messageId\":{f},\"content\":{s}{{\"type\":\"text\",\"text\":{f}}}{s}}}", .{ user_kind, json.fmtString(ev.id), open_c, json.fmtString(json.str(v, "text")), close_c });
        } else if (eql(u8, ev.kind, "assistant")) {
            const mid = json.strOr(v, "message_id", ev.id);
            var text: std.ArrayList(u8) = .empty;
            var thought: std.ArrayList(u8) = .empty;
            for (json.arr(v, "content")) |blk| {
                const t = json.str(blk, "type");
                if (eql(u8, t, "text")) {
                    try text.appendSlice(a, json.str(blk, "text"));
                } else if (eql(u8, t, "thinking")) {
                    try thought.appendSlice(a, json.str(blk, "thinking"));
                }
            }
            if (thought.items.len > 0) update(r, info.id, "{{\"sessionUpdate\":\"{s}\",\"messageId\":{f},\"content\":{s}{{\"type\":\"text\",\"text\":{f}}}{s}}}", .{ thought_kind, json.fmtString(mid), open_c, json.fmtString(thought.items), close_c });
            if (text.items.len > 0) update(r, info.id, "{{\"sessionUpdate\":\"{s}\",\"messageId\":{f},\"content\":{s}{{\"type\":\"text\",\"text\":{f}}}{s}}}", .{ message_kind, json.fmtString(mid), open_c, json.fmtString(text.items), close_c });
            for (json.arr(v, "content")) |blk| {
                if (!eql(u8, json.str(blk, "type"), "tool_use")) continue;
                const input = json.get(blk, "input") orelse json.emptyObject();
                const name = json.str(blk, "name");
                const title = try std.fmt.allocPrint(a, "{s} {s}", .{ name, dispatch.preview(a, name, input) });
                update(r, info.id, "{{\"sessionUpdate\":\"{s}\",\"toolCallId\":{f},\"name\":{f},\"title\":{f},\"kind\":\"{s}\",\"status\":\"pending\",\"rawInput\":{f}}}", .{
                    call_kind, json.fmtString(json.str(blk, "id")), json.fmtString(name), json.fmtString(title), toolKind(name), json.fmtValue(input),
                });
            }
        } else if (eql(u8, ev.kind, "agent_spawn")) {
            if (!r.subagents) continue;
            update(r, info.id, "{{\"sessionUpdate\":\"subagent_update\",\"sessionId\":{f},\"title\":{f},\"description\":{f},\"state\":{{\"state\":\"idle\"}}}}", .{
                json.fmtString(json.str(v, "child")), json.fmtString(json.str(v, "description")), json.fmtString(json.str(v, "agent")),
            });
        } else if (eql(u8, ev.kind, "tool_result")) {
            const child = if (r.subagents) json.str(v, "child") else "";
            if (child.len > 0) {
                update(r, info.id, "{{\"sessionUpdate\":\"tool_call_update\",\"toolCallId\":{f},\"status\":\"{s}\",\"content\":[{{\"type\":\"session\",\"sessionId\":{f}}},{{\"type\":\"content\",\"content\":{{\"type\":\"text\",\"text\":{f}}}}}]}}", .{
                    json.fmtString(json.str(v, "tool_use_id")), if (json.boolean(v, "is_error")) "failed" else "completed", json.fmtString(child), json.fmtString(json.str(v, "content")),
                });
            } else {
                update(r, info.id, "{{\"sessionUpdate\":\"tool_call_update\",\"toolCallId\":{f},\"status\":\"{s}\",\"content\":[{{\"type\":\"content\",\"content\":{{\"type\":\"text\",\"text\":{f}}}}}]}}", .{
                    json.fmtString(json.str(v, "tool_use_id")), if (json.boolean(v, "is_error")) "failed" else "completed", json.fmtString(json.str(v, "content")),
                });
            }
        }
    }
}

// ---- helpers ------------------------------------------------------------------------

fn errorText(e: anyerror) []const u8 {
    return switch (e) {
        error.NoSession, error.NotFound => "no such session",
        error.NotACheckpoint => "not an oi checkpoint",
        error.NoSessionId => "checkpoint has no session id",
        error.SessionExists => "that session already exists in this store",
        error.OutOfMemory => "out of memory",
        else => @errorName(e),
    };
}

/// Maps a kernel stop reason onto ACP's StopReason.
pub fn stopReason(s: []const u8) []const u8 {
    const passthrough = [_][]const u8{ "end_turn", "max_tokens", "refusal", "cancelled", "error" };
    for (passthrough) |p| if (std.mem.eql(u8, s, p)) return p;
    if (std.mem.eql(u8, s, "max_steps")) return "max_turn_requests";
    if (std.mem.eql(u8, s, "budget")) return "_budget";
    // the same tool call kept failing
    if (std.mem.eql(u8, s, "stuck")) return "_stuck";
    // a user_prompt hook blocked the message
    if (std.mem.eql(u8, s, "blocked")) return "_blocked";
    return "end_turn"; // includes "compacted" (/compact)
}

/// A v1 StopReason: v1 has no extension values (failures are errors).
fn stopReasonV1(s: []const u8) []const u8 {
    const v = stopReason(s);
    // a hook refused the message
    if (std.mem.eql(u8, v, "_blocked")) return "refusal";
    if (v[0] == '_' or std.mem.eql(u8, v, "error")) return "end_turn";
    return v;
}

/// ACP ToolKind for a tool name.
pub fn toolKind(name: []const u8) []const u8 {
    const eql = std.mem.eql;
    if (eql(u8, name, "read")) return "read";
    if (eql(u8, name, "write") or eql(u8, name, "edit")) return "edit";
    if (eql(u8, name, "bash") or eql(u8, name, "codemode")) return "execute";
    if (eql(u8, name, "tool_search")) return "search";
    if (eql(u8, name, "agent")) return "think";
    return "other";
}

/// The time of a session's latest event (ns), or its creation.
fn lastActivity(k: *Kernel, a: Allocator, s: Store.SessionInfo) i64 {
    if (s.head.len == 0) return s.created_ns;
    const ev = (k.store.getEvent(a, s.head) catch null) orelse return s.created_ns;
    return ev.ts_ns;
}

/// RFC 3339 UTC timestamp.
fn rfc3339(buf: []u8, ns: i64) []const u8 {
    const secs: u64 = @intCast(@max(@divTrunc(ns, std.time.ns_per_s), 0));
    const es = std.time.epoch.EpochSeconds{ .secs = secs };
    const day = es.getEpochDay().calculateYearDay();
    const md = day.calculateMonthDay();
    const ds = es.getDaySeconds();
    return std.fmt.bufPrint(buf, "{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}Z", .{
        day.year, md.month.numeric(), md.day_index + 1, ds.getHoursIntoDay(), ds.getMinutesIntoHour(), ds.getSecondsIntoMinute(),
    }) catch "1970-01-01T00:00:00Z";
}

test stopReason {
    try std.testing.expectEqualStrings("max_turn_requests", stopReason("max_steps"));
    try std.testing.expectEqualStrings("end_turn", stopReason("stop_sequence"));
    try std.testing.expectEqualStrings("cancelled", stopReason("cancelled"));
    try std.testing.expectEqualStrings("error", stopReason("error"));
    try std.testing.expectEqualStrings("_stuck", stopReason("stuck"));
    try std.testing.expectEqualStrings("refusal", stopReasonV1("blocked"));
    try std.testing.expectEqualStrings("max_turn_requests", stopReasonV1("max_steps"));
    try std.testing.expectEqualStrings("cancelled", stopReasonV1("cancelled"));
    try std.testing.expectEqualStrings("execute", toolKind("codemode"));
    try std.testing.expectEqualStrings("other", toolKind("mcp__x"));
    var b: [32]u8 = undefined;
    try std.testing.expectEqualStrings("2026-11-30T00:00:00Z", rfc3339(&b, 1795996800 * std.time.ns_per_s));
}
