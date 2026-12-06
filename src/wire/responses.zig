//! Wire adapter: OpenAI Responses API (api.openai.com, OpenCode Zen's
//! /openai route for GPT models, and the ChatGPT and Grok subscription
//! backends). Stateless: store=false, with encrypted reasoning items
//! requested and replayed verbatim to the same model.
//!
//! Canonical mapping:
//!   reasoning item  -> {type:"thinking", thinking:<summary>, _openai_item:<item>}
//!   message item    -> {type:"text", text, _openai_id}
//!   function_call   -> {type:"tool_use", id:<call_id>, name, input, _openai_id:<item id>}

const std = @import("std");
const Allocator = std.mem.Allocator;
const json = @import("../json.zig");
const util = @import("../util.zig");
const llm = @import("../llm.zig");
const media = @import("../media.zig");
const catalog = @import("../catalog.zig");
const Kernel = @import("../Kernel.zig");
const completions = @import("completions.zig");
const subscription = @import("../subscription.zig");

const eql = std.mem.eql;

pub fn build(a: Allocator, k: *Kernel, m: catalog.Model, cred: llm.Credential, req: llm.Request) Allocator.Error!llm.WireRequest {
    const login = subscription.Kind.of(m.provider);
    var body = try json.object(a, .{
        .model = m.id,
        .stream = true,
        .store = false,
        .instructions = req.system,
        .max_output_tokens = llm.maxTokens(k, m, req),
        .input = try input(a, req.messages, m),
        .parallel_tool_calls = true,
    });
    // routes requests of one session to the same cache shard (Grok: x-grok-conv-id)
    if (req.cache_key.len > 0 and login != .grok) try body.object.put(a, "prompt_cache_key", .{ .string = util.firstLine(req.cache_key, 64) });
    // extended prompt caching
    if (k.cfg.prompt_cache == .@"1h" and eql(u8, m.provider, "openai")) try body.object.put(a, "prompt_cache_retention", .{ .string = "24h" });
    if (json.items(req.tools).len > 0) {
        // (tools[] order is deterministic; activated tools are appended last)
        var tools = json.emptyArray(a);
        for (json.items(req.tools)) |t| try json.push(&tools, try json.object(a, .{
            .type = "function",
            .name = json.str(t, "name"),
            .description = json.str(t, "description"),
            .parameters = json.get(t, "input_schema") orelse .null,
            .strict = false,
        }));
        try body.object.put(a, "tools", tools);
        try body.object.put(a, "tool_choice", .{ .string = "auto" });
    }
    if (m.reasoning) {
        // Grok models pick their own reasoning depth: effort goes only to models that list levels
        if (login != .grok or m.efforts.len > 0) {
            const effort = m.effort(req.effortOf(k));
            try body.object.put(a, "reasoning", try json.object(a, .{
                .effort = if (effort.len > 0) @as(?[]const u8, effort) else null,
                .summary = "auto",
            }));
        }
        try body.object.put(a, "include", try json.from(a, @as([]const []const u8, &.{"reasoning.encrypted_content"})));
    }
    // fast mode (what Codex calls `service_tier = "fast"`)
    if (req.fastOf(k) and m.fastMode() == .service_tier) try body.object.put(a, "service_tier", .{ .string = m.fastTier() });
    var w: llm.WireRequest = .{
        .url = try std.fmt.allocPrint(a, "{s}/responses", .{m.base_url}),
        .body = try json.stringify(a, body),
    };
    try w.header(a, "content-type", "application/json");
    try w.header(a, "accept", "text/event-stream");
    try w.header(a, "authorization", try std.fmt.allocPrint(a, "Bearer {s}", .{cred.value}));
    if (login) |kind| try subscription.addHeaders(&w, a, kind, m.id, cred, util.firstLine(req.cache_key, 64));
    try llm.openCodeSessionHeader(a, &w, m, req);
    return w;
}

/// Canonical messages -> Responses `input` items. Reasoning items and item
/// ids are only replayed to the model that produced them.
pub fn input(a: Allocator, msgs_in: json.Value, m: catalog.Model) Allocator.Error!json.Value {
    const src = try m.src(a);
    const msgs = if (m.images) msgs_in else try media.withoutImages(a, msgs_in);
    var out = json.emptyArray(a);
    for (json.items(msgs)) |msg| {
        const role = json.str(msg, "role");
        if (eql(u8, role, "system")) continue; // tool additions: the full tool list is sent
        const same = llm.fromModel(msg, src);
        if (eql(u8, role, "user")) {
            var parts = json.emptyArray(a);
            for (json.arr(msg, "content")) |blk| {
                const t = json.str(blk, "type");
                if (eql(u8, t, "tool_result")) {
                    var content = json.str(blk, "content");
                    if (json.boolean(blk, "is_error")) content = try std.fmt.allocPrint(a, "[tool error]\n{s}", .{content});
                    const imgs = json.arr(blk, "images");
                    // images returned by the tool: the output becomes a list of parts
                    const output: json.Value = if (imgs.len == 0) .{ .string = content } else blk: {
                        var op = json.emptyArray(a);
                        if (content.len > 0) try json.push(&op, try json.object(a, .{ .type = "input_text", .text = content }));
                        for (imgs) |iv| if (media.fromJson(iv)) |img| try json.push(&op, try json.object(a, .{ .type = "input_image", .image_url = try media.dataUrl(a, img) }));
                        break :blk op;
                    };
                    try json.push(&out, try json.object(a, .{
                        .type = "function_call_output",
                        .call_id = try completions.toolId(a, json.str(blk, "tool_use_id"), 64),
                        .output = output,
                    }));
                } else if (eql(u8, t, "text")) {
                    try json.push(&parts, try json.object(a, .{ .type = "input_text", .text = json.str(blk, "text") }));
                } else if (eql(u8, t, "image")) {
                    const img = media.ofBlock(blk) orelse continue;
                    try json.push(&parts, try json.object(a, .{ .type = "input_image", .image_url = try media.dataUrl(a, img) }));
                }
            }
            if (json.items(parts).len > 0) try json.push(&out, try json.object(a, .{ .role = "user", .content = parts }));
            continue;
        }
        for (json.arr(msg, "content")) |blk| {
            const t = json.str(blk, "type");
            const item_id = json.str(blk, "_openai_id");
            const id: ?[]const u8 = if (same and item_id.len > 0) item_id else null;
            if (eql(u8, t, "thinking")) {
                // encrypted reasoning only pairs with the model that wrote it
                if (!same) continue;
                if (json.get(blk, "_openai_item")) |item| try json.push(&out, item);
            } else if (eql(u8, t, "text")) {
                const text = json.str(blk, "text");
                if (text.len == 0) continue;
                var parts = json.emptyArray(a);
                try json.push(&parts, try json.object(a, .{ .type = "output_text", .text = text }));
                try json.push(&out, try json.object(a, .{
                    .type = "message",
                    .role = "assistant",
                    .content = parts,
                    .status = "completed",
                    .id = id,
                }));
            } else if (eql(u8, t, "tool_use")) {
                try json.push(&out, try json.object(a, .{
                    .type = "function_call",
                    .call_id = try completions.toolId(a, json.str(blk, "id"), 64),
                    .name = json.str(blk, "name"),
                    .arguments = try json.stringify(a, json.get(blk, "input") orelse .null),
                    .id = id,
                }));
            }
        }
    }
    return out;
}

// ---- stream parsing -------------------------------------------------------------

const Item = struct {
    /// reasoning | message | function_call
    kind: []const u8 = "",
    call_id: []const u8 = "",
    name: []const u8 = "",
    /// Output text / reasoning summary.
    text: std.ArrayList(u8) = .empty,
    args: std.ArrayList(u8) = .empty,
    /// The finished canonical block.
    block: json.Value = .null,
};

pub const State = struct {
    call: *llm.Call,
    /// By output_index.
    items: std.ArrayList(Item) = .empty,
    status: []const u8 = "",
    reason: []const u8 = "",
    refusal: bool = false,

    pub fn init(call: *llm.Call) State {
        return .{ .call = call };
    }

    pub fn onEvent(st: *State, event: []const u8, data: []const u8) void {
        st.handle(event, data) catch st.call.fail("out of memory", .{});
    }

    fn itemAt(st: *State, idx: usize) Allocator.Error!*Item {
        while (st.items.items.len <= idx) try st.items.append(st.call.a, .{});
        return &st.items.items[idx];
    }

    fn handle(st: *State, event: []const u8, data: []const u8) Allocator.Error!void {
        const call = st.call;
        const a = call.a;
        const res = call.res;
        const v = json.parseOrNull(a, data) orelse return;
        var typ = json.str(v, "type");
        if (typ.len == 0) typ = event;
        const idx: usize = @intCast(std.math.clamp(json.int(v, "output_index"), 0, 1 << 20));
        const is = struct {
            fn f(t: []const u8, names: []const []const u8) bool {
                for (names) |n| if (eql(u8, t, n)) return true;
                return false;
            }
        }.f;
        if (is(typ, &.{ "response.created", "response.in_progress" })) {
            const r = json.get(v, "response") orelse .null;
            if (json.str(r, "id").len > 0) res.id = json.str(r, "id");
            if (json.str(r, "model").len > 0) res.model = json.str(r, "model");
        } else if (eql(u8, typ, "response.output_item.added")) {
            const item = json.get(v, "item") orelse .null;
            const it = try st.itemAt(idx);
            it.kind = json.str(item, "type");
            it.call_id = json.str(item, "call_id");
            it.name = json.str(item, "name");
            if (eql(u8, it.kind, "function_call")) call.toolStart();
        } else if (is(typ, &.{ "response.reasoning_summary_text.delta", "response.reasoning_text.delta" })) {
            const s = json.str(v, "delta");
            try (try st.itemAt(idx)).text.appendSlice(a, s);
            call.thinking(s);
        } else if (eql(u8, typ, "response.reasoning_summary_part.done")) {
            try (try st.itemAt(idx)).text.appendSlice(a, "\n\n");
        } else if (eql(u8, typ, "response.output_text.delta")) {
            const s = json.str(v, "delta");
            try (try st.itemAt(idx)).text.appendSlice(a, s);
            call.text(s);
        } else if (eql(u8, typ, "response.refusal.delta")) {
            const s = json.str(v, "delta");
            try (try st.itemAt(idx)).text.appendSlice(a, s);
            st.refusal = true;
            call.text(s);
        } else if (eql(u8, typ, "response.function_call_arguments.delta")) {
            try (try st.itemAt(idx)).args.appendSlice(a, json.str(v, "delta"));
        } else if (eql(u8, typ, "response.output_item.done")) {
            const item = json.get(v, "item") orelse .null;
            const it = try st.itemAt(idx);
            if (it.kind.len == 0) it.kind = json.str(item, "type");
            const item_id = json.str(item, "id");
            const oid: ?[]const u8 = if (item_id.len > 0) item_id else null;
            if (eql(u8, it.kind, "reasoning")) {
                it.block = try json.object(a, .{
                    .type = "thinking",
                    .thinking = try a.dupe(u8, util.trimSpace(it.text.items)),
                    ._openai_item = item, // verbatim, incl. encrypted_content
                });
            } else if (eql(u8, it.kind, "message")) {
                var text: []const u8 = try a.dupe(u8, it.text.items);
                if (text.len == 0) {
                    // text only in the final item (no deltas seen)
                    var tb: std.ArrayList(u8) = .empty;
                    for (json.arr(item, "content")) |part| {
                        try tb.appendSlice(a, json.str(part, "text"));
                        try tb.appendSlice(a, json.str(part, "refusal"));
                    }
                    text = tb.items;
                }
                it.block = try json.object(a, .{ .type = "text", .text = text, ._openai_id = oid });
            } else if (eql(u8, it.kind, "function_call")) {
                var args = json.str(item, "arguments");
                if (args.len == 0) args = it.args.items;
                var call_id = json.str(item, "call_id");
                if (call_id.len == 0) call_id = it.call_id;
                it.block = try json.object(a, .{
                    .type = "tool_use",
                    .id = call_id,
                    .name = json.strOr(item, "name", it.name),
                    .input = call.parseToolInput(call_id, args),
                    ._openai_id = oid,
                });
            }
            // web_search_call etc. are not used by oi
        } else if (is(typ, &.{ "response.completed", "response.incomplete", "response.done" })) {
            const r = json.get(v, "response") orelse .null;
            st.status = json.str(r, "status");
            st.reason = json.str(json.get(r, "incomplete_details") orelse .null, "reason");
            // the tier that actually ran (priority may fall back to default)
            res.fast = std.mem.eql(u8, json.str(r, "service_tier"), "priority");
            if (json.get(r, "usage")) |u| {
                res.tokens_in = json.int(u, "input_tokens");
                res.tokens_out = json.int(u, "output_tokens");
                res.cache_read = json.int(json.get(u, "input_tokens_details") orelse .null, "cached_tokens");
            }
            call.done = true;
        } else if (eql(u8, typ, "response.failed")) {
            const r = json.get(v, "response") orelse .null;
            const e = json.get(r, "error") orelse .null;
            call.fail("response failed: {s}", .{json.strOr(e, "message", "unknown error")});
            call.retryable_err = eql(u8, json.str(e, "code"), "server_error");
        } else if (eql(u8, typ, "error")) {
            call.fail("{s}: {s}", .{ json.strOr(v, "code", "error"), json.str(v, "message") });
        }
    }

    pub fn finish(st: *State) void {
        const res = st.call.res;
        if (res.content == .null) res.content = json.emptyArray(st.call.a);
        var has_calls = false;
        for (st.items.items) |it| {
            if (it.block == .null) continue;
            json.push(&res.content, it.block) catch {};
            if (eql(u8, it.kind, "function_call")) has_calls = true;
        }
        const incomplete = eql(u8, st.status, "incomplete");
        res.stop_reason = if (st.refusal)
            "refusal"
        else if (has_calls)
            "tool_use"
        else if (incomplete and eql(u8, st.reason, "max_output_tokens"))
            "max_tokens"
        else if (incomplete and eql(u8, st.reason, "content_filter"))
            "refusal"
        else
            "end_turn";
    }
};
