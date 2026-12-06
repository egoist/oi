//! Wire adapter: Anthropic Messages API (also OpenCode Zen's /anthropic route).
//! The canonical history is already Anthropic-shaped, so conversion is mostly
//! filtering: provider-opaque blocks from another model are dropped.
//!
//! Every adapter exposes the same shape (see llm.zig):
//!   build(a, k, model, cred, req) -> WireRequest
//!   State.init(*Call), State.onEvent(event, data), State.finish()

const std = @import("std");
const Allocator = std.mem.Allocator;
const json = @import("../json.zig");
const llm = @import("../llm.zig");
const media = @import("../media.zig");
const catalog = @import("../catalog.zig");
const Kernel = @import("../Kernel.zig");
const config = @import("../config.zig");

pub const api_version = "2026-10-21";
pub const fallback_beta = "server-side-fallback-2026-07-01";
pub const inline_tools_beta = "inline-tools-2026-09-15";

/// Models that accept mid-conversation tool additions (tools[] stays frozen,
/// so activating a tool does not invalidate the cached prefix).
pub fn supportsInlineTools(m: catalog.Model) bool {
    if (!std.mem.eql(u8, m.provider, "anthropic")) return false;
    const ids = [_][]const u8{
        "claude-opus-5",   "claude-opus-5-5",   "claude-opus-4-8",   "claude-fable-5",    "claude-fable-5-1", "claude-fable-5-2",
        "claude-mythos-5", "claude-mythos-5-1", "claude-mythos-5-2", "claude-sonnet-5-5", "claude-haiku-5-5",
    };
    for (ids) |id| if (std.mem.eql(u8, m.id, id)) return true;
    return false;
}

pub fn supportsServerFallbacks(m: catalog.Model) bool {
    if (!std.mem.eql(u8, m.provider, "anthropic")) return false;
    const ids = [_][]const u8{ "claude-opus-5-5", "claude-fable-5-2", "claude-fable-5-1", "claude-opus-5", "claude-sonnet-5-5", "claude-mythos-5-2", "claude-mythos-5-1" };
    for (ids) |id| if (std.mem.eql(u8, m.id, id)) return true;
    return false;
}

pub fn cacheMarker(a: Allocator, ttl: config.PromptCache) Allocator.Error!json.Value {
    return json.object(a, .{ .type = "ephemeral", .ttl = if (ttl == .@"1h") @as(?[]const u8, "1h") else null });
}

fn tool(a: Allocator, t: json.Value) Allocator.Error!json.Value {
    var tt = try json.withoutPrivate(a, t);
    try tt.object.put(a, "eager_input_streaming", .{ .bool = true });
    return tt;
}

pub fn build(a: Allocator, k: *Kernel, m: catalog.Model, cred: llm.Credential, req: llm.Request) Allocator.Error!llm.WireRequest {
    const caching = k.cfg.prompt_cache != .off;
    const inline_tools = supportsInlineTools(m);
    var body = try json.object(a, .{
        .model = m.id,
        .max_tokens = llm.maxTokens(k, m, req),
        .stream = true,
    });
    // Explicit breakpoint at the end of the static prefix (tools + system):
    // a guaranteed read point however the conversation tail changes.
    var sys_block = try json.object(a, .{ .type = "text", .text = req.system });
    if (caching) try sys_block.object.put(a, "cache_control", try cacheMarker(a, k.cfg.prompt_cache));
    var sys_arr = json.emptyArray(a);
    try json.push(&sys_arr, sys_block);
    try body.object.put(a, "system", sys_arr);
    const msgs = try messages(a, req.messages, m, req.tools, inline_tools);
    try body.object.put(a, "messages", msgs);

    if (json.items(req.tools).len > 0) {
        var tools = json.emptyArray(a);
        for (json.items(req.tools)) |t| {
            // activated tools arrive as tool_addition blocks instead
            if (inline_tools and json.boolean(t, "_deferred")) continue;
            try json.push(&tools, try tool(a, t));
        }
        try body.object.put(a, "tools", tools);
    }
    if (m.reasoning) {
        try body.object.put(a, "thinking", try json.object(a, .{ .type = "adaptive", .display = "summarized" }));
        const effort = m.effort(req.effortOf(k));
        if (effort.len > 0) try body.object.put(a, "output_config", try json.object(a, .{ .effort = effort }));
    }
    // fast mode: only where the model has it (anything else is a 400)
    if (req.fastOf(k) and m.fastMode() == .speed) try body.object.put(a, "speed", .{ .string = "fast" });
    // Automatic breakpoint for the growing conversation tail.
    if (caching) try body.object.put(a, "cache_control", try cacheMarker(a, k.cfg.prompt_cache));
    var betas: std.ArrayList([]const u8) = .empty;
    if (inline_tools and hasToolAdditions(msgs)) try betas.append(a, inline_tools_beta);
    if (supportsServerFallbacks(m)) {
        try body.object.put(a, "fallbacks", .{ .string = "default" });
        try betas.append(a, fallback_beta);
    }

    var w: llm.WireRequest = .{
        .url = try std.fmt.allocPrint(a, "{s}/messages", .{m.base_url}),
        .body = try json.stringify(a, body),
    };
    try w.header(a, "content-type", "application/json");
    try w.header(a, "accept", "text/event-stream");
    try w.header(a, "anthropic-version", api_version);
    if (cred.bearer) {
        try w.header(a, "authorization", try std.fmt.allocPrint(a, "Bearer {s}", .{cred.value}));
        if (std.mem.eql(u8, m.provider, "anthropic")) try betas.append(a, "oauth-2025-04-20");
    } else {
        try w.header(a, "x-api-key", cred.value);
    }
    if (betas.items.len > 0) try w.header(a, "anthropic-beta", try std.mem.join(a, ",", betas.items));
    try llm.openCodeSessionHeader(a, &w, m, req);
    return w;
}

/// Canonical -> Anthropic messages. Thinking/redacted_thinking blocks (and
/// the fallback marker) are only replayed to the model that produced them;
/// tool_use ids are sanitised to Anthropic's ^[a-zA-Z0-9_-]{1,64}$.
pub fn messages(a: Allocator, msgs_in: json.Value, m: catalog.Model, tools: json.Value, inline_tools: bool) Allocator.Error!json.Value {
    const src = try m.src(a);
    const msgs = if (m.images) msgs_in else try media.withoutImages(a, msgs_in);
    var out = json.emptyArray(a);
    for (json.items(msgs)) |msg| {
        const role = json.str(msg, "role");
        if (std.mem.eql(u8, role, "system")) {
            // tools activated by tool_search: added in place, tools[] untouched
            if (!inline_tools) continue;
            var blocks = json.emptyArray(a);
            for (json.arr(msg, "_tool_additions")) |n| {
                const name = json.asStr(n) orelse continue;
                for (json.items(tools)) |t| {
                    if (!std.mem.eql(u8, json.str(t, "name"), name)) continue;
                    try json.push(&blocks, try json.object(a, .{
                        .type = "tool_addition",
                        .tool = .{ .type = "tool_definition", .definition = try tool(a, t) },
                    }));
                    break;
                }
            }
            if (json.items(blocks).len == 0) continue;
            try json.push(&out, try json.object(a, .{ .role = "system", .content = blocks }));
            continue;
        }
        const same = llm.fromModel(msg, src);
        var blocks = json.emptyArray(a);
        for (json.arr(msg, "content")) |blk| {
            var b = blk;
            const t = json.str(blk, "type");
            if (std.mem.eql(u8, t, "thinking")) {
                // only signed thinking from this very model can be replayed
                if (!same or json.str(blk, "signature").len == 0) continue;
            } else if (isOpaque(t)) {
                if (!same) continue;
            } else if (std.mem.eql(u8, t, "tool_use")) {
                b = try json.withoutPrivate(a, blk);
                try b.object.put(a, "id", .{ .string = try toolId(a, json.str(blk, "id")) });
            } else if (std.mem.eql(u8, t, "tool_result")) {
                b = try json.withoutPrivate(a, blk);
                try b.object.put(a, "tool_use_id", .{ .string = try toolId(a, json.str(blk, "tool_use_id")) });
                // images returned by the tool: text plus image blocks
                if (json.get(b, "images")) |imgs| {
                    _ = b.object.orderedRemove("images");
                    var parts = json.emptyArray(a);
                    const text = json.str(blk, "content");
                    if (text.len > 0) try json.push(&parts, try json.object(a, .{ .type = "text", .text = text }));
                    for (json.items(imgs)) |iv| if (media.fromJson(iv)) |img| try json.push(&parts, try media.block(a, img));
                    try b.object.put(a, "content", parts);
                }
            } else if (std.mem.eql(u8, t, "text")) {
                if (json.str(blk, "text").len == 0) continue;
            }
            if (json.hasPrivate(b)) b = try json.withoutPrivate(a, b);
            try json.push(&blocks, b);
        }
        if (json.items(blocks).len == 0) continue;
        try json.push(&out, try json.object(a, .{ .role = role, .content = blocks }));
    }
    return out;
}

fn isOpaque(t: []const u8) bool {
    for ([_][]const u8{ "redacted_thinking", "fallback", "server_tool_use", "web_search_tool_result", "web_fetch_tool_result" }) |x| {
        if (std.mem.eql(u8, t, x)) return true;
    }
    return false;
}

pub fn toolId(a: Allocator, id: []const u8) Allocator.Error![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    for (id) |c| {
        try out.append(a, if (std.ascii.isAlphanumeric(c) or c == '_' or c == '-') c else '_');
        if (out.items.len >= 64) break;
    }
    if (out.items.len == 0) return "toolu_empty";
    return out.items;
}

fn hasToolAdditions(msgs: json.Value) bool {
    for (json.items(msgs)) |msg| if (std.mem.eql(u8, json.str(msg, "role"), "system")) return true;
    return false;
}

// ---- stream parsing -------------------------------------------------------------

const Block = struct {
    obj: json.Value = .null,
    kind: []const u8 = "",
    text: std.ArrayList(u8) = .empty,
    sig: std.ArrayList(u8) = .empty,
    partial: std.ArrayList(u8) = .empty,
};

pub const State = struct {
    call: *llm.Call,
    blocks: std.ArrayList(Block) = .empty,

    pub fn init(call: *llm.Call) State {
        return .{ .call = call };
    }

    pub fn onEvent(st: *State, event: []const u8, data: []const u8) void {
        _ = event;
        st.handle(data) catch st.call.fail("out of memory", .{});
    }

    fn handle(st: *State, data: []const u8) Allocator.Error!void {
        const call = st.call;
        const a = call.a;
        const res = call.res;
        const v = json.parseOrNull(a, data) orelse return;
        const typ = json.str(v, "type");
        if (std.mem.eql(u8, typ, "message_start")) {
            const msg = json.get(v, "message") orelse return;
            res.id = json.str(msg, "id");
            res.model = json.str(msg, "model");
            if (json.get(msg, "usage")) |u| {
                res.cache_read = json.int(u, "cache_read_input_tokens");
                res.cache_write = json.int(u, "cache_creation_input_tokens");
                res.tokens_in = json.int(u, "input_tokens") + res.cache_read + res.cache_write;
                res.tokens_out = json.int(u, "output_tokens");
                res.fast = std.mem.eql(u8, json.str(u, "speed"), "fast");
            }
        } else if (std.mem.eql(u8, typ, "content_block_start")) {
            const idx: usize = @intCast(@max(json.int(v, "index"), 0));
            const cb = json.get(v, "content_block") orelse return;
            if (cb != .object) return;
            while (st.blocks.items.len <= idx) try st.blocks.append(a, .{});
            const b = &st.blocks.items[idx];
            b.* = .{ .obj = try json.shallowCopy(a, cb), .kind = json.str(cb, "type") };
            if (std.mem.eql(u8, b.kind, "text")) try b.text.appendSlice(a, json.str(cb, "text"));
            if (std.mem.eql(u8, b.kind, "tool_use")) call.toolStart();
            call.got_output = true;
        } else if (std.mem.eql(u8, typ, "content_block_delta")) {
            const idx: usize = @intCast(@max(json.int(v, "index"), 0));
            if (idx >= st.blocks.items.len) return;
            const b = &st.blocks.items[idx];
            const d = json.get(v, "delta") orelse return;
            const dt = json.str(d, "type");
            if (std.mem.eql(u8, dt, "text_delta")) {
                const s = json.str(d, "text");
                try b.text.appendSlice(a, s);
                call.text(s);
            } else if (std.mem.eql(u8, dt, "thinking_delta")) {
                const s = json.str(d, "thinking");
                try b.text.appendSlice(a, s);
                call.thinking(s);
            } else if (std.mem.eql(u8, dt, "signature_delta")) {
                try b.sig.appendSlice(a, json.str(d, "signature"));
            } else if (std.mem.eql(u8, dt, "input_json_delta")) {
                try b.partial.appendSlice(a, json.str(d, "partial_json"));
            } else if (std.mem.eql(u8, dt, "citations_delta")) {
                if (json.get(d, "citation")) |cit| {
                    const gop = try b.obj.object.getOrPut(a, "citations");
                    if (!gop.found_existing or gop.value_ptr.* != .array) gop.value_ptr.* = json.emptyArray(a);
                    try gop.value_ptr.array.append(cit);
                }
            }
        } else if (std.mem.eql(u8, typ, "content_block_stop")) {
            const idx: usize = @intCast(@max(json.int(v, "index"), 0));
            if (idx >= st.blocks.items.len) return;
            const b = &st.blocks.items[idx];
            if (std.mem.eql(u8, b.kind, "text")) {
                try b.obj.object.put(a, "text", .{ .string = b.text.items });
            } else if (std.mem.eql(u8, b.kind, "thinking")) {
                try b.obj.object.put(a, "thinking", .{ .string = b.text.items });
                if (b.sig.items.len > 0) try b.obj.object.put(a, "signature", .{ .string = b.sig.items });
            } else if (std.mem.eql(u8, b.kind, "tool_use") or std.mem.eql(u8, b.kind, "server_tool_use")) {
                try b.obj.object.put(a, "input", call.parseToolInput(json.str(b.obj, "id"), b.partial.items));
            }
        } else if (std.mem.eql(u8, typ, "message_delta")) {
            if (json.get(v, "delta")) |d| {
                if (json.str(d, "stop_reason").len > 0) res.stop_reason = json.str(d, "stop_reason");
            }
            if (json.get(v, "usage")) |u| {
                if (json.str(u, "speed").len > 0) res.fast = std.mem.eql(u8, json.str(u, "speed"), "fast");
                const out_n = json.int(u, "output_tokens");
                if (out_n > 0) res.tokens_out = out_n;
                const in_n = json.int(u, "input_tokens");
                if (in_n > 0) {
                    res.cache_read = json.intOr(u, "cache_read_input_tokens", res.cache_read);
                    res.cache_write = json.intOr(u, "cache_creation_input_tokens", res.cache_write);
                    res.tokens_in = in_n + res.cache_read + res.cache_write;
                }
            }
        } else if (std.mem.eql(u8, typ, "message_stop")) {
            call.done = true;
        } else if (std.mem.eql(u8, typ, "error")) {
            const e = json.get(v, "error") orelse json.emptyObject();
            call.fail("{s}: {s}", .{ json.str(e, "type"), json.str(e, "message") });
            call.retryable_err = std.mem.eql(u8, json.str(e, "type"), "overloaded_error");
        }
    }

    pub fn finish(st: *State) void {
        const res = st.call.res;
        if (res.content == .null) res.content = json.emptyArray(st.call.a);
        for (st.blocks.items) |b| {
            if (b.obj != .null) json.push(&res.content, b.obj) catch {};
        }
    }
};
