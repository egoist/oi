//! Wire adapter: Google Gemini API, generateContent streamed as SSE
//! (generativelanguage.googleapis.com and OpenCode Zen's /google route).
//!
//! Canonical mapping:
//!   {thought:true, text, thoughtSignature} -> {type:"thinking", thinking, _gemini_sig}
//!   {text, thoughtSignature?}              -> {type:"text", text, _gemini_sig?}
//!   {functionCall:{name,args,id?}, sig?}   -> {type:"tool_use", id, name, input, _gemini_sig?, _gemini_id?}
//! Signatures are replayed only to the model that produced them; function
//! calls from other models carry Google's documented validator sentinel.

const std = @import("std");
const Allocator = std.mem.Allocator;
const json = @import("../json.zig");
const llm = @import("../llm.zig");
const media = @import("../media.zig");
const catalog = @import("../catalog.zig");
const Kernel = @import("../Kernel.zig");

const eql = std.mem.eql;

pub const skip_signature = "skip_thought_signature_validator";

pub fn build(a: Allocator, k: *Kernel, m: catalog.Model, cred: llm.Credential, req: llm.Request) Allocator.Error!llm.WireRequest {
    var body = try json.object(a, .{
        .systemInstruction = .{ .parts = try textParts(a, req.system) },
        .contents = try contents(a, req.messages, m),
    });
    if (json.items(req.tools).len > 0) {
        var decls = json.emptyArray(a);
        for (json.items(req.tools)) |t| try json.push(&decls, try json.object(a, .{
            .name = json.str(t, "name"),
            .description = json.str(t, "description"),
            .parametersJsonSchema = try cleanSchema(a, json.get(t, "input_schema") orelse .null),
        }));
        var tools = json.emptyArray(a);
        try json.push(&tools, try json.object(a, .{ .functionDeclarations = decls }));
        try body.object.put(a, "tools", tools);
    }
    var gen = try json.object(a, .{ .maxOutputTokens = llm.maxTokens(k, m, req) });
    if (m.reasoning) {
        var tc = try json.object(a, .{ .includeThoughts = true });
        if (m.efforts.len > 0) {
            // Gemini 3+: discrete levels (enum names)
            const effort = m.effort(req.effortOf(k));
            try tc.object.put(a, "thinkingLevel", .{ .string = try std.ascii.allocUpperString(a, effort) });
        } else {
            try tc.object.put(a, "thinkingBudget", .{ .integer = -1 }); // dynamic (2.5 family)
        }
        try gen.object.put(a, "thinkingConfig", tc);
    }
    try body.object.put(a, "generationConfig", gen);

    var w: llm.WireRequest = .{
        .url = try std.fmt.allocPrint(a, "{s}/models/{s}:streamGenerateContent?alt=sse", .{ m.base_url, m.id }),
        .body = try json.stringify(a, body),
    };
    try w.header(a, "content-type", "application/json");
    try w.header(a, "accept", "text/event-stream");
    if (cred.bearer) {
        try w.header(a, "authorization", try std.fmt.allocPrint(a, "Bearer {s}", .{cred.value}));
    } else {
        try w.header(a, "x-goog-api-key", cred.value);
    }
    try llm.openCodeSessionHeader(a, &w, m, req);
    return w;
}

fn textParts(a: Allocator, s: []const u8) Allocator.Error!json.Value {
    var arr = json.emptyArray(a);
    try json.push(&arr, try json.object(a, .{ .text = s }));
    return arr;
}

fn inlineData(a: Allocator, img: media.Image) Allocator.Error!json.Value {
    return json.object(a, .{ .inlineData = .{ .mimeType = img.media_type, .data = img.data } });
}

/// Canonical messages -> Gemini `contents`. Function responses name their
/// call, which canonical tool_results don't carry: names are recovered
/// from the preceding tool_use blocks.
pub fn contents(a: Allocator, msgs_in: json.Value, m: catalog.Model) Allocator.Error!json.Value {
    const src = try m.src(a);
    const msgs = if (m.images) msgs_in else try media.withoutImages(a, msgs_in);
    var out = json.emptyArray(a);
    // tool_use id -> function name / Gemini call id
    var names: std.StringHashMapUnmanaged([]const u8) = .empty;
    var gem_ids: std.StringHashMapUnmanaged([]const u8) = .empty;
    for (json.items(msgs)) |msg| {
        const role = json.str(msg, "role");
        if (eql(u8, role, "system")) continue; // tool additions: the full tool list is sent
        const same = llm.fromModel(msg, src);
        var parts = json.emptyArray(a);
        for (json.arr(msg, "content")) |blk| {
            const t = json.str(blk, "type");
            const sig = json.str(blk, "_gemini_sig");
            const p: json.Value = if (eql(u8, t, "thinking")) blk: {
                if (!same or sig.len == 0) continue;
                break :blk try json.object(a, .{ .thought = true, .text = json.str(blk, "thinking"), .thoughtSignature = sig });
            } else if (eql(u8, t, "text")) blk: {
                const text = json.str(blk, "text");
                if (text.len == 0) continue;
                break :blk try json.object(a, .{ .text = text, .thoughtSignature = if (same and sig.len > 0) @as(?[]const u8, sig) else null });
            } else if (eql(u8, t, "tool_use")) blk: {
                const id = json.str(blk, "id");
                const name = json.str(blk, "name");
                try names.put(a, id, name);
                const gid = json.str(blk, "_gemini_id");
                const fid: ?[]const u8 = if (same and gid.len > 0) gid else null;
                if (fid) |g| try gem_ids.put(a, id, g);
                break :blk try json.object(a, .{
                    .functionCall = .{ .name = name, .args = json.get(blk, "input") orelse .null, .id = fid },
                    .thoughtSignature = if (same and sig.len > 0) sig else skip_signature,
                });
            } else if (eql(u8, t, "tool_result")) blk: {
                const id = json.str(blk, "tool_use_id");
                var resp = json.emptyObject();
                try resp.object.put(a, if (json.boolean(blk, "is_error")) "error" else "output", .{ .string = json.str(blk, "content") });
                break :blk try json.object(a, .{ .functionResponse = .{
                    .name = names.get(id) orelse "tool",
                    .id = gem_ids.get(id),
                    .response = resp,
                } });
            } else if (eql(u8, t, "image")) blk: {
                const img = media.ofBlock(blk) orelse continue;
                break :blk try inlineData(a, img);
            } else continue;
            try json.push(&parts, p);
            // images a tool returned follow its response as inline data
            if (eql(u8, t, "tool_result")) for (json.arr(blk, "images")) |iv| if (media.fromJson(iv)) |img| try json.push(&parts, try inlineData(a, img));
        }
        if (json.items(parts).len == 0) continue;
        try json.push(&out, try json.object(a, .{ .role = if (eql(u8, role, "assistant")) "model" else "user", .parts = parts }));
    }
    return out;
}

/// Gemini accepts most of JSON Schema via parametersJsonSchema, but rejects
/// meta keywords and `required` entries that name undeclared properties.
pub fn cleanSchema(a: Allocator, v: json.Value) Allocator.Error!json.Value {
    switch (v) {
        .object => |o| {
            var out: json.ObjectMap = .empty;
            var it = o.iterator();
            while (it.next()) |e| {
                const key = e.key_ptr.*;
                if (eql(u8, key, "$schema") or eql(u8, key, "$id") or eql(u8, key, "$comment")) continue;
                try out.put(a, key, try cleanSchema(a, e.value_ptr.*));
            }
            if (out.get("required")) |req| if (req == .array) {
                const props = out.get("properties") orelse .null;
                var kept = json.emptyArray(a);
                for (req.array.items) |r| {
                    const s = json.asStr(r) orelse continue;
                    if (props == .object and props.object.contains(s)) try json.push(&kept, r);
                }
                if (json.items(kept).len > 0) {
                    try out.put(a, "required", kept);
                } else {
                    _ = out.orderedRemove("required");
                }
            };
            return .{ .object = out };
        },
        .array => |xs| {
            var out = json.emptyArray(a);
            for (xs.items) |x| try json.push(&out, try cleanSchema(a, x));
            return out;
        },
        else => return v,
    }
}

// ---- stream parsing -------------------------------------------------------------

pub const State = struct {
    call: *llm.Call,
    blocks: std.ArrayList(json.Value) = .empty,
    /// Text of the open text/thinking block.
    cur: std.ArrayList(u8) = .empty,
    cur_typ: []const u8 = "",
    cur_sig: []const u8 = "",
    n_calls: usize = 0,
    finish_reason: []const u8 = "",
    blocked: bool = false,

    pub fn init(call: *llm.Call) State {
        return .{ .call = call };
    }

    pub fn onEvent(st: *State, event: []const u8, data: []const u8) void {
        _ = event;
        st.handle(data) catch st.call.fail("out of memory", .{});
    }

    fn closeBlock(st: *State) Allocator.Error!void {
        if (st.cur_typ.len == 0) return;
        const a = st.call.a;
        var b = try json.object(a, .{ .type = st.cur_typ });
        try b.object.put(a, if (eql(u8, st.cur_typ, "thinking")) "thinking" else "text", .{ .string = try a.dupe(u8, st.cur.items) });
        if (st.cur_sig.len > 0) try b.object.put(a, "_gemini_sig", .{ .string = st.cur_sig });
        try st.blocks.append(a, b);
        st.cur.clearRetainingCapacity();
        st.cur_typ = "";
        st.cur_sig = "";
    }

    fn handle(st: *State, data: []const u8) Allocator.Error!void {
        const call = st.call;
        const a = call.a;
        const res = call.res;
        const v = json.parseOrNull(a, data) orelse return;
        if (json.get(v, "error")) |e| {
            call.fail("{s}: {s}", .{ json.strOr(e, "status", "error"), json.str(e, "message") });
            return;
        }
        if (json.str(v, "responseId").len > 0 and res.id.len == 0) res.id = json.str(v, "responseId");
        if (json.str(v, "modelVersion").len > 0 and res.model.len == 0) res.model = json.str(v, "modelVersion");
        if (json.get(v, "promptFeedback")) |pf| if (json.str(pf, "blockReason").len > 0) {
            st.blocked = true;
            call.done = true;
        };
        if (json.get(v, "usageMetadata")) |u| {
            res.tokens_in = json.int(u, "promptTokenCount");
            res.cache_read = json.int(u, "cachedContentTokenCount");
            res.tokens_out = json.int(u, "candidatesTokenCount") + json.int(u, "thoughtsTokenCount");
        }
        for (json.arr(v, "candidates")) |cand| {
            const content = json.get(cand, "content") orelse .null;
            for (json.arr(content, "parts")) |part| {
                const sig = json.str(part, "thoughtSignature");
                if (json.get(part, "functionCall")) |fc| {
                    try st.closeBlock();
                    st.n_calls += 1;
                    const gid = json.str(fc, "id");
                    const name = json.str(fc, "name");
                    const id = if (gid.len > 0) gid else try std.fmt.allocPrint(a, "call_{s}_{d}", .{ name, st.n_calls });
                    const args = json.get(fc, "args") orelse .null;
                    try st.blocks.append(a, try json.object(a, .{
                        .type = "tool_use",
                        .id = id,
                        .name = name,
                        .input = if (args == .object) args else json.emptyObject(),
                        ._gemini_id = if (gid.len > 0) @as(?[]const u8, gid) else null,
                        ._gemini_sig = if (sig.len > 0) @as(?[]const u8, sig) else null,
                    }));
                    call.toolStart();
                    continue;
                }
                const text = json.get(part, "text");
                const s = if (text) |t| json.asStr(t) orelse "" else "";
                const typ: []const u8 = if (json.boolean(part, "thought")) "thinking" else "text";
                if (!eql(u8, typ, st.cur_typ)) {
                    try st.closeBlock();
                    st.cur_typ = typ;
                }
                if (text != null) {
                    try st.cur.appendSlice(a, s);
                    if (eql(u8, typ, "thinking")) call.thinking(s) else call.text(s);
                }
                // a signature may arrive on a later (even empty) part of the same block
                if (sig.len > 0) st.cur_sig = sig;
            }
            if (json.str(cand, "finishReason").len > 0) {
                st.finish_reason = json.str(cand, "finishReason");
                call.done = true;
            }
        }
    }

    pub fn finish(st: *State) void {
        const call = st.call;
        const res = call.res;
        st.closeBlock() catch return call.fail("out of memory", .{});
        if (res.content == .null) res.content = json.emptyArray(call.a);
        for (st.blocks.items) |b| {
            const keep = eql(u8, json.str(b, "type"), "tool_use") or json.str(b, "text").len > 0 or
                json.str(b, "thinking").len > 0 or json.str(b, "_gemini_sig").len > 0;
            if (keep) json.push(&res.content, b) catch {};
        }
        const fr = st.finish_reason;
        const refusals = [_][]const u8{ "SAFETY", "RECITATION", "PROHIBITED_CONTENT", "BLOCKLIST", "SPII" };
        const refused = for (refusals) |r| {
            if (eql(u8, fr, r)) break true;
        } else false;
        if (st.blocked) {
            res.stop_reason = "refusal";
        } else if (eql(u8, fr, "MAX_TOKENS")) {
            res.stop_reason = "max_tokens";
        } else if (refused) {
            res.stop_reason = "refusal";
        } else if (eql(u8, fr, "MALFORMED_FUNCTION_CALL")) {
            call.fail("the model produced a malformed function call", .{});
        } else if (st.n_calls > 0) {
            res.stop_reason = "tool_use";
        } else {
            res.stop_reason = "end_turn";
        }
    }
};
