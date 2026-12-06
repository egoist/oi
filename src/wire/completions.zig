//! Wire adapter: OpenAI Chat Completions, the lingua franca of
//! OpenAI-compatible servers (OpenRouter, Groq, xAI, DeepSeek, Mistral,
//! Together, OpenCode Zen's /openai route for open models, Ollama, LM Studio,
//! vLLM, ...). Hosts differ in small ways; `Compat` captures them.

const std = @import("std");
const Allocator = std.mem.Allocator;
const json = @import("../json.zig");
const util = @import("../util.zig");
const llm = @import("../llm.zig");
const media = @import("../media.zig");
const catalog = @import("../catalog.zig");
const config = @import("../config.zig");
const Kernel = @import("../Kernel.zig");
const anthropic = @import("anthropic.zig");

const eql = std.mem.eql;
const contains = struct {
    fn f(s: []const u8, needle: []const u8) bool {
        return std.mem.find(u8, s, needle) != null;
    }
}.f;

pub const Compat = struct {
    /// "max_completion_tokens" | "max_tokens"
    max_tokens_field: []const u8 = "max_tokens",
    /// System prompt as role "developer" (OpenAI reasoning models).
    developer_role: bool = false,
    /// reasoning_effort | reasoning:{effort} (OpenRouter)
    reasoning: enum { none, effort, openrouter } = .effort,
    /// Send store:false (OpenAI only).
    send_store: bool = false,
    /// prompt_cache_key (OpenAI).
    cache_key: bool = false,
    /// Anthropic-style cache_control on content parts (OpenRouter
    /// anthropic/*, Claude proxies).
    cache_markers: bool = false,
    tool_id_max: usize = 64,
};

pub fn compat(m: catalog.Model) Compat {
    var c: Compat = .{};
    const url = m.base_url;
    if (contains(url, "api.openai.com")) {
        c.max_tokens_field = "max_completion_tokens";
        c.developer_role = m.reasoning;
        c.send_store = true;
        c.cache_key = true;
        c.tool_id_max = 40;
        c.reasoning = .effort;
    } else if (contains(url, "openrouter.ai")) {
        c.reasoning = .openrouter;
        c.cache_markers = std.mem.startsWith(u8, m.id, "anthropic/");
    } else if (contains(url, "opencode.ai") or contains(url, "groq.com") or contains(url, "api.mistral.ai") or contains(url, "cerebras.ai")) {
        c.reasoning = .effort;
    } else if (contains(url, "x.ai") or contains(url, "together") or contains(url, "moonshot") or contains(url, "z.ai") or contains(url, "bigmodel")) {
        c.reasoning = .none; // reasoning is model-intrinsic or uses non-standard knobs
    } else {
        c.reasoning = .effort;
    }
    if (!m.reasoning) c.reasoning = .none;
    return c;
}

pub fn build(a: Allocator, k: *Kernel, m: catalog.Model, cred: llm.Credential, req: llm.Request) Allocator.Error!llm.WireRequest {
    var c = compat(m);
    if (k.catalog.get(m.provider)) |p| if (p.cache_control) {
        c.cache_markers = true;
    };
    if (k.cfg.prompt_cache == .off) {
        c.cache_markers = false;
        c.cache_key = false;
    }
    var body = try json.object(a, .{
        .model = m.id,
        .stream = true,
        .stream_options = .{ .include_usage = true },
    });
    try body.object.put(a, c.max_tokens_field, .{ .integer = llm.maxTokens(k, m, req) });
    if (c.send_store) try body.object.put(a, "store", .{ .bool = false });

    var msgs = json.emptyArray(a);
    try json.push(&msgs, try json.object(a, .{ .role = if (c.developer_role) "developer" else "system", .content = req.system }));
    try messages(a, &msgs, req.messages, m, c);
    if (c.cache_markers) try cacheMarkers(a, &msgs, k.cfg.prompt_cache);
    try body.object.put(a, "messages", msgs);
    if (c.cache_key and req.cache_key.len > 0) {
        try body.object.put(a, "prompt_cache_key", .{ .string = util.firstLine(req.cache_key, 64) });
        if (k.cfg.prompt_cache == .@"1h") try body.object.put(a, "prompt_cache_retention", .{ .string = "24h" });
    }

    if (json.items(req.tools).len > 0) {
        var tools = json.emptyArray(a);
        for (json.items(req.tools)) |t| try json.push(&tools, try json.object(a, .{
            .type = "function",
            .function = .{
                .name = json.str(t, "name"),
                .description = json.str(t, "description"),
                .parameters = json.get(t, "input_schema") orelse .null,
            },
        }));
        try body.object.put(a, "tools", tools);
    }
    const effort = m.effort(req.effortOf(k));
    if (effort.len > 0) switch (c.reasoning) {
        .effort => try body.object.put(a, "reasoning_effort", .{ .string = effort }),
        .openrouter => try body.object.put(a, "reasoning", try json.object(a, .{ .effort = effort })),
        .none => {},
    };
    // fast mode, in each API's own words (the catalog says which tier)
    if (req.fastOf(k)) switch (m.fastMode()) {
        .service_tier => try body.object.put(a, "service_tier", .{ .string = m.fastTier() }),
        .gateway => try body.object.put(a, "providerOptions", try json.object(a, .{ .gateway = .{ .serviceTier = m.fastTier() } })),
        .speed, .none => {},
    };
    var w: llm.WireRequest = .{
        .url = try std.fmt.allocPrint(a, "{s}/chat/completions", .{m.base_url}),
        .body = try json.stringify(a, body),
    };
    try w.header(a, "content-type", "application/json");
    try w.header(a, "accept", "text/event-stream");
    try w.header(a, "authorization", try std.fmt.allocPrint(a, "Bearer {s}", .{cred.value}));
    if (req.cache_key.len > 0 and contains(m.base_url, "openrouter.ai")) {
        try w.header(a, "x-session-id", req.cache_key);
    }
    try llm.openCodeSessionHeader(a, &w, m, req);
    return w;
}

/// Canonical -> chat messages, appended to `out`. Reasoning text is replayed
/// only to the model that produced it, in the field it arrived in (DeepSeek
/// requires this).
pub fn messages(a: Allocator, out: *json.Value, msgs_in: json.Value, m: catalog.Model, c: Compat) Allocator.Error!void {
    const src = try m.src(a);
    const msgs = if (m.images) msgs_in else try media.withoutImages(a, msgs_in);
    for (json.items(msgs)) |msg| {
        const role = json.str(msg, "role");
        if (eql(u8, role, "system")) continue; // tool additions: the full tool list is sent
        const same = llm.fromModel(msg, src);
        if (eql(u8, role, "user")) {
            var text: std.ArrayList(u8) = .empty;
            // Images go in content parts. Tool messages are text-only, so
            // images a tool returned follow its results as a user message.
            var images = json.emptyArray(a);
            var tool_images = json.emptyArray(a);
            for (json.arr(msg, "content")) |blk| {
                const t = json.str(blk, "type");
                if (eql(u8, t, "tool_result")) {
                    var content = json.str(blk, "content");
                    if (json.boolean(blk, "is_error")) content = try std.fmt.allocPrint(a, "[tool error]\n{s}", .{content});
                    const id = try toolId(a, json.str(blk, "tool_use_id"), c.tool_id_max);
                    const imgs = json.arr(blk, "images");
                    if (imgs.len > 0) {
                        content = try std.fmt.allocPrint(a, "{s}\n[{d} image{s} attached in the next message]", .{ content, imgs.len, if (imgs.len == 1) "" else "s" });
                        try json.push(&tool_images, try json.object(a, .{ .type = "text", .text = try std.fmt.allocPrint(a, "Images returned by tool call {s}:", .{id}) }));
                        for (imgs) |iv| if (media.fromJson(iv)) |img| try json.push(&tool_images, try imagePart(a, img));
                    }
                    try json.push(out, try json.object(a, .{
                        .role = "tool",
                        .tool_call_id = id,
                        .content = content,
                    }));
                } else if (eql(u8, t, "text")) {
                    if (text.items.len > 0) try text.appendSlice(a, "\n\n");
                    try text.appendSlice(a, json.str(blk, "text"));
                } else if (eql(u8, t, "image")) {
                    if (media.ofBlock(blk)) |img| try json.push(&images, try imagePart(a, img));
                }
            }
            if (json.items(tool_images).len > 0) try json.push(out, try json.object(a, .{ .role = "user", .content = tool_images }));
            if (json.items(images).len > 0) {
                // text first, then the images, as one multi-part message
                var parts = json.emptyArray(a);
                if (text.items.len > 0) try json.push(&parts, try json.object(a, .{ .type = "text", .text = text.items }));
                for (json.items(images)) |p| try json.push(&parts, p);
                try json.push(out, try json.object(a, .{ .role = "user", .content = parts }));
            } else if (text.items.len > 0) try json.push(out, try json.object(a, .{ .role = "user", .content = text.items }));
            continue;
        }
        // assistant
        var o = try json.object(a, .{ .role = "assistant" });
        var text: std.ArrayList(u8) = .empty;
        var calls = json.emptyArray(a);
        for (json.arr(msg, "content")) |blk| {
            const t = json.str(blk, "type");
            if (eql(u8, t, "text")) {
                try text.appendSlice(a, json.str(blk, "text"));
            } else if (eql(u8, t, "thinking")) {
                const field = json.str(blk, "_reasoning_field");
                if (same and field.len > 0) try o.object.put(a, field, .{ .string = json.str(blk, "thinking") });
            } else if (eql(u8, t, "tool_use")) {
                try json.push(&calls, try json.object(a, .{
                    .id = try toolId(a, json.str(blk, "id"), c.tool_id_max),
                    .type = "function",
                    .function = .{
                        .name = json.str(blk, "name"),
                        .arguments = try json.stringify(a, json.get(blk, "input") orelse .null),
                    },
                }));
            }
        }
        if (text.items.len == 0 and json.items(calls).len == 0) continue;
        try o.object.put(a, "content", if (text.items.len > 0) .{ .string = text.items } else .null);
        if (json.items(calls).len > 0) try o.object.put(a, "tool_calls", calls);
        try json.push(out, o);
    }
}

fn imagePart(a: Allocator, img: media.Image) Allocator.Error!json.Value {
    return json.object(a, .{ .type = "image_url", .image_url = .{ .url = try media.dataUrl(a, img) } });
}

/// Tool-call ids must be stable between the assistant turn and its results;
/// sanitising is deterministic, so both sides map to the same id. Ids over
/// `max_len` keep a prefix plus an FNV-1a hash of the whole sanitised id.
pub fn toolId(a: Allocator, id: []const u8, max_len: usize) Allocator.Error![]const u8 {
    const s = try a.alloc(u8, id.len);
    for (id, s) |ch, *o| o.* = if (std.ascii.isAlphanumeric(ch) or ch == '_' or ch == '-') ch else '_';
    if (s.len == 0) return "call_empty";
    if (s.len <= max_len) return s;
    var h: u32 = 2166136261;
    for (s) |ch| h = (h ^ ch) *% 16777619;
    return std.fmt.allocPrint(a, "{s}_{x:0>8}", .{ s[0 .. max_len - 9], h });
}

// ---- stream parsing -------------------------------------------------------------

const PendingCall = struct {
    id: []const u8 = "",
    name: []const u8 = "",
    args: std.ArrayList(u8) = .empty,
};

pub const State = struct {
    call: *llm.Call,
    text: std.ArrayList(u8) = .empty,
    reasoning: std.ArrayList(u8) = .empty,
    /// The delta field reasoning arrived in (replayed in the same field).
    rfield: []const u8 = "",
    /// By delta index.
    calls: std.ArrayList(PendingCall) = .empty,
    finish_reason: []const u8 = "",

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
        if (eql(u8, util.trimSpace(data), "[DONE]")) {
            call.done = true;
            return;
        }
        const v = json.parseOrNull(a, data) orelse return;
        if (json.get(v, "error")) |e| if (e != .null) {
            const msg = json.strOr(e, "message", "");
            call.fail("provider error: {s}", .{if (msg.len > 0) msg else try json.stringify(a, e)});
            return;
        };
        if (json.str(v, "id").len > 0 and res.id.len == 0) res.id = json.str(v, "id");
        if (json.str(v, "model").len > 0 and res.model.len == 0) res.model = json.str(v, "model");
        if (json.get(v, "usage")) |u| usage(res, u);
        if (servedFast(v)) |fast| res.fast = fast;
        for (json.arr(v, "choices")) |ch| {
            if (json.get(ch, "usage")) |u| usage(res, u); // Moonshot
            const d = json.get(ch, "delta") orelse .null;
            for ([_][]const u8{ "reasoning_content", "reasoning", "reasoning_text" }) |field| {
                const s = json.str(d, field);
                if (s.len == 0) continue;
                try st.reasoning.appendSlice(a, s);
                st.rfield = field;
                call.thinking(s);
                break;
            }
            const s = json.str(d, "content");
            if (s.len > 0) {
                try st.text.appendSlice(a, s);
                call.text(s);
            }
            for (json.arr(d, "tool_calls")) |tc| {
                const idx: usize = @intCast(std.math.clamp(json.intOr(tc, "index", @intCast(st.calls.items.len)), 0, 1 << 16));
                while (st.calls.items.len <= idx) try st.calls.append(a, .{});
                const pc = &st.calls.items[idx];
                if (json.str(tc, "id").len > 0 and pc.id.len == 0) pc.id = json.str(tc, "id");
                const f = json.get(tc, "function") orelse .null;
                if (json.str(f, "name").len > 0 and pc.name.len == 0) {
                    pc.name = json.str(f, "name");
                    call.toolStart();
                }
                try pc.args.appendSlice(a, json.str(f, "arguments"));
            }
            if (json.str(ch, "finish_reason").len > 0) st.finish_reason = json.str(ch, "finish_reason");
        }
        // usage may still follow in a final chunk; [DONE] or EOF ends it
        if (st.finish_reason.len > 0 and res.stop_reason.len == 0) call.done = true;
    }

    /// Whether a chunk says the call ran fast: `service_tier` (OpenAI,
    /// OpenRouter) or Vercel's `provider_metadata.gateway` (`routing.speed`,
    /// `serviceTier`). Null when the chunk does not say.
    fn servedFast(v: json.Value) ?bool {
        const tier = json.str(v, "service_tier");
        if (tier.len > 0) return eql(u8, tier, "priority") or eql(u8, tier, "fast") or eql(u8, tier, "ultrafast");
        const meta = json.get(v, "provider_metadata") orelse return null;
        const gw = json.get(meta, "gateway") orelse return null;
        if (json.str(json.get(gw, "routing") orelse .null, "speed").len > 0) return eql(u8, json.str(json.get(gw, "routing").?, "speed"), "fast");
        if (json.str(gw, "serviceTier").len > 0) return eql(u8, json.str(gw, "serviceTier"), "priority");
        return null;
    }

    fn usage(res: *llm.Result, u: json.Value) void {
        const prompt = json.int(u, "prompt_tokens");
        if (prompt == 0 and json.int(u, "completion_tokens") == 0) return;
        var cached: i64 = 0;
        if (json.get(u, "prompt_tokens_details")) |d| if (d != .null) {
            cached = json.int(d, "cached_tokens");
            res.cache_write = json.int(d, "cache_write_tokens");
        };
        if (cached == 0) cached = json.int(u, "prompt_cache_hit_tokens"); // DeepSeek
        res.cache_read = cached;
        res.tokens_in = prompt;
        res.tokens_out = json.int(u, "completion_tokens");
        // gateways (OpenRouter, OpenCode Zen, LiteLLM) report the billed cost
        if (json.get(u, "cost")) |cv| switch (cv) {
            .float => |x| res.cost_usd = x,
            .integer => |x| res.cost_usd = @floatFromInt(x),
            else => {},
        };
    }

    pub fn finish(st: *State) void {
        st.finishInner() catch st.call.fail("out of memory", .{});
    }

    fn finishInner(st: *State) Allocator.Error!void {
        const call = st.call;
        const a = call.a;
        const res = call.res;
        if (res.content == .null) res.content = json.emptyArray(a);
        if (st.reasoning.items.len > 0) try json.push(&res.content, try json.object(a, .{
            .type = "thinking",
            .thinking = st.reasoning.items,
            ._reasoning_field = st.rfield,
        }));
        if (st.text.items.len > 0) try json.push(&res.content, try llm.textBlock(a, st.text.items));
        for (st.calls.items, 0..) |pc, i| {
            if (pc.name.len == 0) continue;
            const id = if (pc.id.len > 0) pc.id else try std.fmt.allocPrint(a, "call_{d}", .{i});
            try json.push(&res.content, try json.object(a, .{
                .type = "tool_use",
                .id = id,
                .name = pc.name,
                .input = call.parseToolInput(id, pc.args.items),
            }));
        }
        const fr = st.finish_reason;
        res.stop_reason = if (eql(u8, fr, "tool_calls") or eql(u8, fr, "function_call"))
            "tool_use"
        else if (eql(u8, fr, "length"))
            "max_tokens"
        else if (eql(u8, fr, "content_filter"))
            "refusal"
        else
            "end_turn";
        // some servers say "stop" even when they emitted tool calls
        if (eql(u8, res.stop_reason, "end_turn") and st.calls.items.len > 0) res.stop_reason = "tool_use";
    }
};

/// Anthropic-style breakpoints for Claude behind an OpenAI-compatible API
/// (OpenRouter passes them through): the system prompt, and the last user
/// message. Content strings become a single text part carrying the marker.
pub fn cacheMarkers(a: Allocator, msgs: *json.Value, ttl: config.PromptCache) Allocator.Error!void {
    const list = json.items(msgs.*);
    if (list.len == 0) return;
    try mark(a, &list[0], ttl);
    var i = list.len - 1;
    while (i > 0) : (i -= 1) {
        if (eql(u8, json.str(list[i], "role"), "user")) {
            try mark(a, &list[i], ttl);
            break;
        }
    }
}

fn mark(a: Allocator, m: *json.Value, ttl: config.PromptCache) Allocator.Error!void {
    const text = json.asStr(json.get(m.*, "content") orelse return) orelse return;
    var parts = json.emptyArray(a);
    try json.push(&parts, try json.object(a, .{ .type = "text", .text = text, .cache_control = try anthropic.cacheMarker(a, ttl) }));
    try m.object.put(a, "content", parts);
}
