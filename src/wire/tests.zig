//! Unit tests for the catalog and the four wire adapters: canonical history
//! conversion per API, request-level caching hints, and stream parsing of
//! each API's event format.

const std = @import("std");
const testing = std.testing;
const Allocator = std.mem.Allocator;
const json = @import("../json.zig");
const llm = @import("../llm.zig");
const catalog = @import("../catalog.zig");
const config = @import("../config.zig");
const Kernel = @import("../Kernel.zig");
const Store = @import("../Store.zig");
const agent = @import("../agent.zig");
const anthropic = @import("anthropic.zig");
const responses = @import("responses.zig");
const completions = @import("completions.zig");
const gemini = @import("gemini.zig");

const Model = catalog.Model;
const expectStr = testing.expectEqualStrings;

fn types(a: Allocator, xs: []const json.Value, comptime key: []const u8, comptime alt: []const u8) ![]const u8 {
    var parts: std.ArrayList([]const u8) = .empty;
    for (xs) |x| {
        const t = json.str(x, key);
        try parts.append(a, if (t.len > 0) t else json.str(x, alt));
    }
    return std.mem.join(a, ",", parts.items);
}

// ---- catalog ------------------------------------------------------------------

fn testCatalog(a: Allocator) !catalog.Catalog {
    var cat: catalog.Catalog = .{};
    cat.init(a);
    const doc = try json.parse(a,
        \\{
        \\  "opencode": {"name":"OpenCode","api":"openai-completions","base_url":"https://opencode.ai/inference/openai/v1","env":["OPENCODE_API_KEY"],"models":{
        \\    "gpt-z":    {"name":"GPT Z","reasoning":true,"context":400000,"max_output":64000,"api":"openai-responses"},
        \\    "gem-z":    {"name":"Gem Z","api":"google-generative-ai","base_url":"https://opencode.ai/inference/google/v1beta"},
        \\    "free-z":   {"name":"Free","cost":{"input":0,"output":0}}}},
        \\  "groq": {"api":"openai-completions","base_url":"https://api.groq.com/openai/v1","env":["GROQ_API_KEY"],"models":{"llama-z":{"context":131072,"max_output":8192}}},
        \\  "weird": {"api":"soap","base_url":"https://weird.example","models":{"x":{}}}
        \\}
    );
    try cat.merge(a, doc);
    return cat;
}

test "catalog resolution" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const cat = try testCatalog(arena.allocator());
    const m = cat.resolve("anthropic/claude-opus-5-5").?;
    try testing.expectEqual(catalog.WireApi.anthropic_messages, m.api);
    try expectStr("https://api.anthropic.com/v1", m.base_url);
    try testing.expectEqual(@as(f64, 4.0), m.cost.input);

    // bare ids prefer the first-party provider
    try expectStr("anthropic", cat.resolve("claude-opus-5-5").?.provider);

    // a gateway model is routed per model (OpenCode Zen)
    const z = cat.resolve("opencode/gpt-z").?;
    try testing.expectEqual(catalog.WireApi.openai_responses, z.api);
    try testing.expectEqual(@as(u32, 400000), z.context_window);
    const g = cat.resolve("opencode/gem-z").?;
    try testing.expectEqual(catalog.WireApi.google_generative, g.api);
    try expectStr("https://opencode.ai/inference/google/v1beta", g.base_url);
    try testing.expectEqual(catalog.WireApi.openai_completions, cat.resolve("opencode/free-z").?.api);

    // an API oi doesn't speak is unsupported
    const q = cat.resolve("groq/llama-z").?;
    try testing.expectEqual(catalog.WireApi.openai_completions, q.api);
    try expectStr("https://api.groq.com/openai/v1", q.base_url);
    try testing.expectEqual(catalog.WireApi.unsupported, cat.resolve("weird/x").?.api);

    // an unlisted id on a known provider resolves with defaults
    try testing.expectEqual(@as(u32, 128000), cat.resolve("opencode/old-z").?.context_window);
    try testing.expect(cat.resolve("nope/x") == null);
}

test "catalog user providers" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var cat = try testCatalog(a);
    var diag: Kernel.Diagnostic = .{};
    const cfg = try json.parse(a,
        \\{"vllm": {"api":"openai-completions","base_url":"http://gpu:8000/v1/","api_key":{"env":"VLLM_KEY"},"headers":{"X-Team":"a"},
        \\  "models":{"qwen":{"context":262144,"max_output":32768,"reasoning":true,"cost":{"input":0.5,"output":1},"fast":{"tier":"priority","factor":1.5}}}}}
    );
    try cat.applyConfig(a, cfg, &diag);
    const m = cat.resolve("vllm/qwen").?;
    try expectStr("http://gpu:8000/v1", m.base_url);
    try testing.expectEqual(@as(u32, 262144), m.context_window);
    try testing.expect(m.reasoning);
    // config models read like catalog ones, fast tier included
    try expectStr("priority", m.fast_tier);
    try testing.expectEqual(@as(f64, 1.5), m.fast_factor);
    // a catalog merged later adds models but leaves the configured endpoint
    try cat.merge(a, try json.parse(a,
        \\{"vllm": {"api":"openai-responses","base_url":"https://elsewhere/v1","models":{"qwen-2":{}}}}
    ));
    try expectStr("http://gpu:8000/v1", cat.resolve("vllm/qwen-2").?.base_url);
    try testing.expectEqual(catalog.WireApi.openai_completions, cat.resolve("vllm/qwen-2").?.api);
    const p = cat.get("vllm").?;
    try expectStr("VLLM_KEY", p.api_key.env);
    try expectStr("a", p.headers.get("X-Team").?);

    const plain = try json.parse(a,
        \\{"bad": {"api":"openai-completions","base_url":"http://x/v1","api_key":"sk-plaintext"}}
    );
    try testing.expectError(error.InvalidConfig, cat.applyConfig(a, plain, &diag));
    const unknown = try json.parse(a,
        \\{"bad2": {"api":"soap","base_url":"http://x"}}
    );
    try testing.expectError(error.InvalidConfig, cat.applyConfig(a, unknown, &diag));
}

test "effort and cost" {
    const m: Model = .{ .provider = "p", .id = "m", .reasoning = true, .efforts = &.{ "low", "medium", "high" } };
    try expectStr("high", m.effort("high"));
    try expectStr("high", m.effort("max")); // clamp down
    try expectStr("low", m.effort("minimal")); // nothing lower: lowest offered
    const g: Model = .{ .provider = "p", .id = "g", .reasoning = true, .efforts = &.{ "minimal", "low", "medium", "high" } };
    try expectStr("high", g.effort("xhigh"));
    try expectStr("", (Model{ .provider = "p", .id = "n" }).effort("high"));
    const c: Model = .{ .provider = "p", .id = "c", .cost = .{ .input = 4, .output = 20, .cache_read = 0.2, .cache_write = 5 } };
    const usd = c.costUsd(1_000_000, 1_000_000, 0, 100_000);
    try testing.expect(usd > 6.19 and usd < 6.21);
}

// ---- history conversion -------------------------------------------------------

const ANTH: Model = .{ .provider = "anthropic", .id = "claude-x", .api = .anthropic_messages };
const RESP: Model = .{ .provider = "openai", .id = "gpt-x", .api = .openai_responses };
const GEMI: Model = .{ .provider = "google", .id = "gem-x", .api = .google_generative };

const long_id = "call|weird/id-with-a-very-long-suffix-that-exceeds-forty-characters";

/// A user turn, an assistant turn by `producer` carrying every provider's
/// opaque annotations, and the tool result.
fn history(a: Allocator, producer: Model) !json.Value {
    const text = try std.mem.concat(a, u8, &.{
        \\[
        \\  {"role":"user","content":[{"type":"text","text":"hi"}]},
        \\  {"role":"assistant","_src":"
        ,
        try producer.src(a),
        \\","content":[
        \\     {"type":"thinking","thinking":"plan","signature":"SIG","_gemini_sig":"GSIG","_openai_item":{"type":"reasoning","id":"rs_1","encrypted_content":"ENC"}},
        \\     {"type":"text","text":"ok","_openai_id":"msg_1","_gemini_sig":"TSIG"},
        \\     {"type":"tool_use","id":"
        ++ long_id ++
            \\","name":"read","input":{"path":"a"},"_openai_id":"fc_1"}]},
            \\  {"role":"user","content":[{"type":"tool_result","tool_use_id":"
        ++ long_id ++
            \\","content":"data"}]}
            \\]
        ,
    });
    return json.parse(a, text);
}

test "anthropic conversion" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const same = json.items(try anthropic.messages(a, try history(a, ANTH), ANTH, json.emptyArray(a), false));
    const blocks = json.arr(same[1], "content");
    try expectStr("thinking", json.str(blocks[0], "type"));
    try expectStr("SIG", json.str(blocks[0], "signature"));
    try testing.expect(json.get(blocks[0], "_openai_item") == null); // private annotations never go on the wire
    try testing.expect(json.get(same[1], "_src") == null);
    const id = json.str(blocks[2], "id");
    try testing.expect(std.mem.findAny(u8, id, "|/") == null and id.len <= 64);
    try expectStr(id, json.str(json.arr(same[2], "content")[0], "tool_use_id")); // results map to the same id

    const other = json.items(try anthropic.messages(a, try history(a, RESP), ANTH, json.emptyArray(a), false));
    const ob = json.arr(other[1], "content");
    try testing.expectEqual(@as(usize, 2), ob.len); // foreign thinking dropped
    try expectStr("text", json.str(ob[0], "type"));
}

test "responses conversion" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const same = json.items(try responses.input(a, try history(a, RESP), RESP));
    try expectStr("user,reasoning,message,function_call,function_call_output", try types(a, same, "type", "role"));
    try expectStr("ENC", json.str(same[1], "encrypted_content"));
    try expectStr("fc_1", json.str(same[3], "id"));
    try expectStr(json.str(same[3], "call_id"), json.str(same[4], "call_id"));

    const other = json.items(try responses.input(a, try history(a, ANTH), RESP));
    try testing.expectEqual(@as(usize, 4), other.len); // no reasoning item
    try testing.expect(json.get(other[2], "id") == null); // foreign item ids are omitted
}

test "completions conversion" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c: completions.Compat = .{ .max_tokens_field = "max_completion_tokens", .tool_id_max = 40 };
    var out = json.emptyArray(a);
    try completions.messages(a, &out, try history(a, ANTH), RESP, c);
    const msgs = json.items(out);
    try testing.expectEqual(@as(usize, 3), msgs.len);
    const id = json.str(json.arr(msgs[1], "tool_calls")[0], "id");
    try testing.expect(id.len <= 40);
    try expectStr(id, json.str(msgs[2], "tool_call_id"));
    try testing.expect(json.get(msgs[1], "reasoning_content") == null);
    try expectStr("call_x", try completions.toolId(a, "call|x", 40));
    var long: [80]u8 = @splat('a');
    const h1 = try completions.toolId(a, &long, 40);
    try testing.expectEqual(@as(usize, 40), h1.len);
    try expectStr(h1, try completions.toolId(a, &long, 40));
    long[79] = 'b';
    try testing.expect(!std.mem.eql(u8, h1, try completions.toolId(a, &long, 40)));
    try expectStr("call_empty", try completions.toolId(a, "", 40));
}

test "gemini conversion" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const same = json.items(try gemini.contents(a, try history(a, GEMI), GEMI));
    const parts = json.arr(same[1], "parts");
    try testing.expectEqual(@as(usize, 3), parts.len);
    try testing.expect(json.boolean(parts[0], "thought"));
    try expectStr("GSIG", json.str(parts[0], "thoughtSignature"));
    try expectStr(gemini.skip_signature, json.str(parts[2], "thoughtSignature")); // the call itself carried none
    const fr = json.get(json.arr(same[2], "parts")[0], "functionResponse").?;
    try expectStr("read", json.str(fr, "name")); // name recovered from the call

    const other = json.items(try gemini.contents(a, try history(a, ANTH), GEMI));
    const op = json.arr(other[1], "parts");
    try testing.expectEqual(@as(usize, 2), op.len); // thinking dropped
    try testing.expect(json.get(op[0], "thoughtSignature") == null); // foreign text signature dropped
    try expectStr("model", json.str(other[1], "role"));

    const schema = try json.parse(a,
        \\{"$schema":"x","type":"object","properties":{"a":{"type":"string"}},"required":["a","ghost"]}
    );
    const clean = try gemini.cleanSchema(a, schema);
    try testing.expect(json.get(clean, "$schema") == null);
    try testing.expectEqual(@as(usize, 1), json.arr(clean, "required").len);
    const none = try gemini.cleanSchema(a, try json.parse(a,
        \\{"type":"object","required":["ghost"]}
    ));
    try testing.expect(json.get(none, "required") == null);
}

// ---- request building with a kernel ---------------------------------------------

const TestKernel = struct {
    threaded: std.Io.Threaded,
    env: std.process.Environ.Map,
    k: *Kernel,

    fn open(t: *TestKernel) !void {
        t.threaded = .init(testing.allocator, .{});
        t.env = .init(testing.allocator);
        var diag: Kernel.Diagnostic = .{};
        t.k = Kernel.open(testing.allocator, t.threaded.io(), &t.env, .{
            .cwd = "/tmp",
            .data_dir = "/tmp",
            .db_path = ":memory:",
            .no_plugins = true,
        }, &diag) catch |e| {
            std.debug.print("kernel open: {s}\n", .{diag.message()});
            return e;
        };
    }

    fn close(t: *TestKernel) void {
        t.k.close();
        t.env.deinit();
        t.threaded.deinit();
    }
};

fn twoTools(a: Allocator) !json.Value {
    return json.parse(a,
        \\[{"name":"read","description":"r","input_schema":{"type":"object"}},
        \\ {"name":"word_count","description":"w","input_schema":{"type":"object"},"_deferred":true}]
    );
}

fn withAddition(a: Allocator) !json.Value {
    return json.parse(a,
        \\[{"role":"user","content":[{"type":"text","text":"hi"}]},
        \\ {"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"tool_search","input":{}}]},
        \\ {"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"found"}]},
        \\ {"role":"system","_tool_additions":["word_count"]}]
    );
}

fn headerValue(w: llm.WireRequest, name: []const u8) []const u8 {
    for (w.headers.items) |h| if (std.ascii.eqlIgnoreCase(h.name, name)) return h.value;
    return "";
}

fn buildBody(comptime A: type, a: Allocator, k: *Kernel, m: Model, req: llm.Request) !struct { json.Value, llm.WireRequest } {
    const w = try A.build(a, k, m, .{ .value = "x" }, req);
    return .{ try json.parse(a, w.body), w };
}

test "anthropic breakpoints" {
    var t: TestKernel = undefined;
    try t.open();
    defer t.close();
    const k = t.k;
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const m = k.catalog.resolve("anthropic/claude-opus-5-5").?;
    const req: llm.Request = .{ .system = "S", .messages = try withAddition(a), .tools = try twoTools(a) };

    const v, _ = try buildBody(anthropic, a, k, m, req);
    const sc = json.get(json.arr(v, "system")[0], "cache_control").?;
    try expectStr("ephemeral", json.str(sc, "type"));
    try testing.expect(json.get(sc, "ttl") == null);
    try expectStr("ephemeral", json.str(json.get(v, "cache_control").?, "type"));

    k.cfg.prompt_cache = .@"1h"; // both markers carry the same TTL (ordering rule)
    const v1, _ = try buildBody(anthropic, a, k, m, req);
    try expectStr("1h", json.str(json.get(json.arr(v1, "system")[0], "cache_control").?, "ttl"));
    try expectStr("1h", json.str(json.get(v1, "cache_control").?, "ttl"));

    k.cfg.prompt_cache = .off;
    const v2, _ = try buildBody(anthropic, a, k, m, req);
    try testing.expect(json.get(v2, "cache_control") == null);
    try testing.expect(json.get(json.arr(v2, "system")[0], "cache_control") == null);
}

test "inline tool additions" {
    var t: TestKernel = undefined;
    try t.open();
    defer t.close();
    const k = t.k;
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const req: llm.Request = .{ .system = "S", .messages = try withAddition(a), .tools = try twoTools(a) };

    // supported model: tools[] frozen, activation rendered in place
    const m = k.catalog.resolve("anthropic/claude-opus-5-5").?;
    const v, const w = try buildBody(anthropic, a, k, m, req);
    const tools = json.arr(v, "tools");
    try testing.expectEqual(@as(usize, 1), tools.len);
    try expectStr("read", json.str(tools[0], "name"));
    try testing.expect(json.get(tools[0], "_deferred") == null);
    const msgs = json.arr(v, "messages");
    try testing.expectEqual(@as(usize, 4), msgs.len);
    try expectStr("system", json.str(msgs[3], "role"));
    const add = json.arr(msgs[3], "content")[0];
    try expectStr("tool_addition", json.str(add, "type"));
    const tool = json.get(add, "tool").?;
    try expectStr("tool_definition", json.str(tool, "type"));
    try expectStr("word_count", json.str(json.get(tool, "definition").?, "name"));
    try testing.expect(std.mem.find(u8, headerValue(w, "anthropic-beta"), anthropic.inline_tools_beta) != null);

    // other Anthropic-format endpoints: full tool list, no system message
    const z: Model = .{ .provider = "opencode", .id = "claude-opus-5-5", .api = .anthropic_messages, .base_url = "https://x/v1", .reasoning = true };
    const v2, const w2 = try buildBody(anthropic, a, k, z, req);
    try testing.expectEqual(@as(usize, 2), json.arr(v2, "tools").len);
    try testing.expectEqual(@as(usize, 3), json.arr(v2, "messages").len);
    for (w2.headers.items) |h| try testing.expect(std.mem.find(u8, h.value, anthropic.inline_tools_beta) == null);
}

fn ev(kind: []const u8, payload: []const u8) Store.Event {
    return .{ .id = kind, .session_id = "s", .kind = kind, .payload = payload };
}

test "additions placement" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const path = [_]Store.Event{
        ev("user", "{\"text\":\"hi\"}"),
        ev("assistant", "{\"src\":\"anthropic-messages|anthropic/claude-opus-5-5\",\"content\":[{\"type\":\"tool_use\",\"id\":\"t1\",\"name\":\"tool_search\",\"input\":{}}]}"),
        ev("tools_activated", "{\"names\":[\"word_count\"]}"), // recorded mid-dispatch
        ev("tool_result", "{\"tool_use_id\":\"t1\",\"content\":\"found\"}"),
        ev("assistant", "{\"src\":\"anthropic-messages|anthropic/claude-opus-5-5\",\"content\":[{\"type\":\"text\",\"text\":\"done\"}]}"),
    };
    const msgs = json.items(try agent.buildMessages(a, &path));
    try expectStr("user,assistant,user,system,assistant", try types(a, msgs, "role", "role"));

    // trailing additions stay last even when user content follows
    const tail = path[0..4].* ++ [_]Store.Event{ev("user", "{\"text\":\"summarize\"}")};
    const t2 = json.items(try agent.buildMessages(a, &tail));
    try expectStr("user,assistant,user,system", try types(a, t2, "role", "role"));
    try testing.expectEqual(@as(usize, 2), json.arr(t2[2], "content").len); // tool_result + summarize text merged
}

test "completions cache hints" {
    var t: TestKernel = undefined;
    try t.open();
    defer t.close();
    const k = t.k;
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const req: llm.Request = .{ .cache_key = "s_session", .system = "S", .messages = try json.parse(a,
        \\[{"role":"user","content":[{"type":"text","text":"hi"}]}]
    ), .tools = json.emptyArray(a) };

    const or_: Model = .{ .provider = "openrouter", .id = "anthropic/claude-opus-5-5", .api = .openai_completions, .base_url = "https://openrouter.ai/api/v1" };
    const v, const w = try buildBody(completions, a, k, or_, req);
    const ms = json.arr(v, "messages");
    try testing.expect(json.get(json.arr(ms[0], "content")[0], "cache_control") != null);
    try testing.expect(json.get(json.arr(ms[1], "content")[0], "cache_control") != null);
    try expectStr("s_session", headerValue(w, "x-session-id"));

    const other: Model = .{ .provider = "openrouter", .id = "qwen/qwen3", .api = .openai_completions, .base_url = "https://openrouter.ai/api/v1" };
    const v2, _ = try buildBody(completions, a, k, other, req);
    try expectStr("S", json.str(json.arr(v2, "messages")[0], "content")); // untouched

    const oa: Model = .{ .provider = "openai", .id = "gpt-x", .api = .openai_completions, .base_url = "https://api.openai.com/v1" };
    const v3, _ = try buildBody(completions, a, k, oa, req);
    try expectStr("s_session", json.str(v3, "prompt_cache_key"));
    try testing.expect(json.get(v3, "max_completion_tokens") != null);
    try testing.expect(json.get(v3, "store") != null);

    const ro: Model = .{ .provider = "openai", .id = "gpt-x", .api = .openai_responses, .base_url = "https://api.openai.com/v1", .reasoning = true };
    const v4, _ = try buildBody(responses, a, k, ro, req);
    try expectStr("s_session", json.str(v4, "prompt_cache_key"));
    try testing.expect(json.get(v4, "prompt_cache_retention") == null);
    try expectStr("reasoning.encrypted_content", json.asStr(json.arr(v4, "include")[0]).?);
}

test "opencode session header" {
    var t: TestKernel = undefined;
    try t.open();
    defer t.close();
    const k = t.k;
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const req: llm.Request = .{ .cache_key = "ses_root", .session_id = "ses_leaf", .system = "S", .messages = try json.parse(a,
        \\[{"role":"user","content":[{"type":"text","text":"hi"}]}]
    ), .tools = json.emptyArray(a) };

    // every API route on the Go gateway carries it; the conversation's root
    // session id wins over the calling (sub)agent's own
    const go = "https://opencode.ai/inference/go";
    const m: Model = .{ .provider = "opencode", .id = "x", .api = .openai_completions, .base_url = go ++ "/openai/v1" };
    const bc, const wc = try buildBody(completions, a, k, m, req);
    _ = bc;
    try expectStr("ses_root", headerValue(wc, "x-opencode-session"));
    const mr: Model = .{ .provider = "opencode", .id = "x", .api = .openai_responses, .base_url = go ++ "/openai/v1" };
    const br, const wr = try buildBody(responses, a, k, mr, req);
    _ = br;
    try expectStr("ses_root", headerValue(wr, "x-opencode-session"));
    const ma: Model = .{ .provider = "opencode", .id = "x", .api = .anthropic_messages, .base_url = go ++ "/anthropic/v1" };
    const ba, const wa = try buildBody(anthropic, a, k, ma, req);
    _ = ba;
    try expectStr("ses_root", headerValue(wa, "x-opencode-session"));
    const mg: Model = .{ .provider = "opencode", .id = "x", .api = .google_generative, .base_url = go ++ "/google/v1beta" };
    const bg, const wg = try buildBody(gemini, a, k, mg, req);
    _ = bg;
    try expectStr("ses_root", headerValue(wg, "x-opencode-session"));

    // title and review calls carry only the session, and Zen takes it too
    const titled: llm.Request = .{ .session_id = "ses_title", .system = "S", .messages = req.messages, .tools = json.emptyArray(a) };
    const zen: Model = .{ .provider = "opencode", .id = "x", .api = .openai_completions, .base_url = "https://opencode.ai/inference/openai/v1" };
    const bz, const wz = try buildBody(completions, a, k, zen, titled);
    _ = bz;
    try expectStr("ses_title", headerValue(wz, "x-opencode-session"));

    // other providers keep their request untouched
    const bo, const wo = try buildBody(completions, a, k, .{ .provider = "openai", .id = "gpt-x", .api = .openai_completions, .base_url = "https://api.openai.com/v1" }, req);
    _ = bo;
    try expectStr("", headerValue(wo, "x-opencode-session"));
}

test "gemini request shape" {
    var t: TestKernel = undefined;
    try t.open();
    defer t.close();
    const k = t.k;
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const req: llm.Request = .{ .system = "S", .messages = try history(a, GEMI), .tools = try twoTools(a) };
    const m = k.catalog.resolve("google/gemini-pro-latest").?;
    const v, const w = try buildBody(gemini, a, k, m, req);
    try testing.expect(std.mem.endsWith(u8, w.url, "/models/gemini-pro-latest:streamGenerateContent?alt=sse"));
    try expectStr("x", headerValue(w, "x-goog-api-key"));
    const gen = json.get(v, "generationConfig").?;
    try expectStr("HIGH", json.str(json.get(gen, "thinkingConfig").?, "thinkingLevel"));
    const decls = json.arr(json.arr(v, "tools")[0], "functionDeclarations");
    try testing.expectEqual(@as(usize, 2), decls.len);
    try expectStr("S", json.str(json.arr(json.get(v, "systemInstruction").?, "parts")[0], "text"));
}

// ---- stream parsing -------------------------------------------------------------

/// Feeds SSE (event, data) pairs to an adapter's State like the transport
/// does, then finishes it.
fn stream(comptime A: type, a: Allocator, events: []const [2][]const u8) !llm.Result {
    var res: llm.Result = .{};
    var call: llm.Call = .{ .k = undefined, .a = a, .model = .{ .provider = "p", .id = "m" }, .res = &res, .forward = false };
    var st = A.State.init(&call);
    for (events) |e| A.State.onEvent(&st, e[0], e[1]);
    try testing.expect(call.done);
    try testing.expectEqualStrings("", res.err);
    st.finish();
    return res;
}

test "responses stream" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const res = try stream(responses, a, &.{
        .{ "", "{\"type\":\"response.created\",\"response\":{\"id\":\"resp_1\",\"model\":\"gpt-x\"}}" },
        .{ "", "{\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"reasoning\",\"id\":\"rs_1\"}}" },
        .{ "", "{\"type\":\"response.reasoning_summary_text.delta\",\"output_index\":0,\"delta\":\"Need it.\"}" },
        .{ "", "{\"type\":\"response.reasoning_summary_part.done\",\"output_index\":0}" },
        .{ "", "{\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"reasoning\",\"id\":\"rs_1\",\"encrypted_content\":\"ENC\"}}" },
        .{ "", "{\"type\":\"response.output_item.added\",\"output_index\":1,\"item\":{\"type\":\"message\",\"id\":\"msg_1\"}}" },
        .{ "", "{\"type\":\"response.output_item.done\",\"output_index\":1,\"item\":{\"type\":\"message\",\"id\":\"msg_1\",\"content\":[{\"type\":\"output_text\",\"text\":\"Final only.\"}]}}" },
        .{ "", "{\"type\":\"response.output_item.added\",\"output_index\":2,\"item\":{\"type\":\"function_call\",\"id\":\"fc_1\",\"call_id\":\"call_1\",\"name\":\"read\"}}" },
        .{ "", "{\"type\":\"response.function_call_arguments.delta\",\"output_index\":2,\"delta\":\"{\\\"path\\\":\"}" },
        .{ "", "{\"type\":\"response.function_call_arguments.delta\",\"output_index\":2,\"delta\":\"\\\"a\\\"}\"}" },
        .{ "", "{\"type\":\"response.output_item.done\",\"output_index\":2,\"item\":{\"type\":\"function_call\",\"id\":\"fc_1\",\"call_id\":\"call_1\"}}" },
        .{ "", "{\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"usage\":{\"input_tokens\":900,\"input_tokens_details\":{\"cached_tokens\":300},\"output_tokens\":50}}}" },
    });
    try expectStr("resp_1", res.id);
    try expectStr("tool_use", res.stop_reason);
    try testing.expectEqual(@as(i64, 900), res.tokens_in);
    try testing.expectEqual(@as(i64, 300), res.cache_read);
    const c = res.contentItems();
    try testing.expectEqual(@as(usize, 3), c.len);
    try expectStr("Need it.", json.str(c[0], "thinking"));
    try expectStr("ENC", json.str(json.get(c[0], "_openai_item").?, "encrypted_content"));
    try expectStr("Final only.", json.str(c[1], "text"));
    try expectStr("msg_1", json.str(c[1], "_openai_id"));
    try expectStr("call_1", json.str(c[2], "id"));
    try expectStr("read", json.str(c[2], "name"));
    try expectStr("a", json.str(json.get(c[2], "input").?, "path"));

    const inc = try stream(responses, a, &.{
        .{ "response.incomplete", "{\"response\":{\"status\":\"incomplete\",\"incomplete_details\":{\"reason\":\"max_output_tokens\"}}}" },
    });
    try expectStr("max_tokens", inc.stop_reason);
}

test "completions stream" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const chunk = "{\"id\":\"chatcmpl-1\",\"model\":\"m\",\"choices\":[{\"index\":0,\"delta\":";
    const res = try stream(completions, a, &.{
        .{ "", chunk ++ "{\"role\":\"assistant\",\"reasoning_content\":\"Think \"},\"finish_reason\":null}]}" },
        .{ "", chunk ++ "{\"reasoning_content\":\"more.\"}}]}" },
        .{ "", chunk ++ "{\"content\":\"Reading.\"}}]}" },
        .{ "", chunk ++ "{\"tool_calls\":[{\"index\":0,\"id\":\"call_chat_1\",\"function\":{\"name\":\"read\",\"arguments\":\"\"}}]}}]}" },
        .{ "", chunk ++ "{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"{\\\"path\\\": \\\"a\\\"}\"}}]}}]}" },
        .{ "", chunk ++ "{\"tool_calls\":[{\"index\":1,\"function\":{\"name\":\"bash\",\"arguments\":\"{oops\"}}]}}]}" },
        .{ "", chunk ++ "{},\"finish_reason\":\"stop\"}]}" },
        .{ "", "{\"id\":\"chatcmpl-1\",\"choices\":[],\"usage\":{\"prompt_tokens\":700,\"completion_tokens\":30,\"prompt_tokens_details\":{\"cached_tokens\":100},\"cost\":0.0123}}" },
        .{ "", "[DONE]" },
    });
    try expectStr("tool_use", res.stop_reason); // "stop" with tool calls
    try testing.expectEqual(@as(i64, 700), res.tokens_in);
    try testing.expectEqual(@as(i64, 100), res.cache_read);
    try testing.expectEqual(@as(f64, 0.0123), res.cost_usd);
    const c = res.contentItems();
    try testing.expectEqual(@as(usize, 4), c.len);
    try expectStr("Think more.", json.str(c[0], "thinking"));
    try expectStr("reasoning_content", json.str(c[0], "_reasoning_field"));
    try expectStr("Reading.", json.str(c[1], "text"));
    try expectStr("call_chat_1", json.str(c[2], "id"));
    try expectStr("a", json.str(json.get(c[2], "input").?, "path"));
    try expectStr("call_1", json.str(c[3], "id"));
    try testing.expectEqual(@as(usize, 0), json.get(c[3], "input").?.object.count());
    try expectStr("{oops", res.invalid_inputs.get("call_1").?);

    // double-encoded top-level arguments string unwraps to an object; plain strings stay invalid
    const dbl = try stream(completions, a, &.{
        .{ "", chunk ++ "{\"tool_calls\":[{\"index\":0,\"id\":\"call_dbl\",\"function\":{\"name\":\"read\",\"arguments\":\"\\\"{\\\\\\\"path\\\\\\\":\\\\\\\"b\\\\\\\"}\\\"\"}}]}}]}" },
        .{ "", chunk ++ "{\"tool_calls\":[{\"index\":1,\"id\":\"call_str\",\"function\":{\"name\":\"read\",\"arguments\":\"\\\"just a string\\\"\"}}]}}]}" },
        .{ "", chunk ++ "{},\"finish_reason\":\"tool_calls\"}]}" },
        .{ "", "[DONE]" },
    });
    const dc = dbl.contentItems();
    try expectStr("b", json.str(json.get(dc[0], "input").?, "path"));
    try testing.expect(dbl.invalid_inputs.get("call_dbl") == null);
    try testing.expect(dbl.invalid_inputs.get("call_str") != null);
}

test "gemini stream" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const head = "{\"responseId\":\"gem_1\",\"modelVersion\":\"gemini-fake\",\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":";
    const res = try stream(gemini, a, &.{
        .{ "", head ++ "[{\"text\":\"Considering \",\"thought\":true}]}}]}" },
        .{ "", head ++ "[{\"text\":\"it.\",\"thought\":true,\"thoughtSignature\":\"TSIG\"}]}}]}" },
        .{ "", head ++ "[{\"text\":\"Reads.\"}]}}]}" },
        .{ "", head ++ "[{\"functionCall\":{\"name\":\"read\",\"args\":{\"path\":\"a\"}},\"thoughtSignature\":\"CSIG\"}]},\"finishReason\":\"STOP\"}]," ++
            "\"usageMetadata\":{\"promptTokenCount\":600,\"cachedContentTokenCount\":200,\"candidatesTokenCount\":20,\"thoughtsTokenCount\":10}}" },
    });
    try expectStr("gem_1", res.id);
    try expectStr("gemini-fake", res.model);
    try expectStr("tool_use", res.stop_reason);
    try testing.expectEqual(@as(i64, 600), res.tokens_in);
    try testing.expectEqual(@as(i64, 200), res.cache_read);
    try testing.expectEqual(@as(i64, 30), res.tokens_out);
    const c = res.contentItems();
    try testing.expectEqual(@as(usize, 3), c.len);
    try expectStr("Considering it.", json.str(c[0], "thinking"));
    try expectStr("TSIG", json.str(c[0], "_gemini_sig"));
    try expectStr("Reads.", json.str(c[1], "text"));
    try testing.expect(json.get(c[1], "_gemini_sig") == null);
    try expectStr("call_read_1", json.str(c[2], "id"));
    try expectStr("CSIG", json.str(c[2], "_gemini_sig"));

    const blocked = try stream(gemini, a, &.{.{ "", "{\"promptFeedback\":{\"blockReason\":\"SAFETY\"}}" }});
    try expectStr("refusal", blocked.stop_reason);
}

test "fast mode" {
    var t: TestKernel = undefined;
    try t.open();
    defer t.close();
    const k = t.k;
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const msgs = try json.parse(a, "[{\"role\":\"user\",\"content\":[{\"type\":\"text\",\"text\":\"hi\"}]}]");
    const req: llm.Request = .{ .system = "S", .messages = msgs, .tools = json.emptyArray(a), .fast = true };

    // Claude Opus 5.5 on the Claude API: speed fast; other Claude models would 400
    const opus = k.catalog.resolve("anthropic/claude-opus-5-5").?;
    try testing.expectEqual(catalog.FastMode.speed, opus.fastMode());
    const v, _ = try buildBody(anthropic, a, k, opus, req);
    try expectStr("fast", json.str(v, "speed"));
    const sonnet = k.catalog.resolve("anthropic/claude-sonnet-5-5").?;
    const v2, _ = try buildBody(anthropic, a, k, sonnet, req);
    try testing.expect(json.get(v2, "speed") == null);
    // off unless asked
    var off = req;
    off.fast = false;
    const v3, _ = try buildBody(anthropic, a, k, opus, off);
    try testing.expect(json.get(v3, "speed") == null);
    // OpenCode Zen serves it too, over the Messages API (the catalog says so)
    const zen = k.catalog.resolve("opencode/claude-opus-5-5").?;
    try testing.expectEqual(catalog.FastMode.speed, zen.fastMode());

    // OpenAI: the priority tier, on the Responses API and the ChatGPT subscription
    const gpt = k.catalog.resolve("openai/gpt-6.2-sol").?;
    try testing.expectEqual(catalog.FastMode.service_tier, gpt.fastMode());
    const v4, _ = try buildBody(responses, a, k, gpt, req);
    try expectStr("priority", json.str(v4, "service_tier"));
    const codex = k.catalog.resolve("codex/gpt-6.2-sol").?;
    try testing.expectEqual(catalog.FastMode.service_tier, codex.fastMode());
    try testing.expectEqual(catalog.FastMode.none, k.catalog.resolve("deepseek/deepseek-v4-pro").?.fastMode());
}

test "fast mode in streams" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ran = try stream(responses, a, &.{
        .{ "", "{\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"service_tier\":\"priority\",\"usage\":{\"input_tokens\":10,\"output_tokens\":5}}}" },
    });
    try testing.expect(ran.fast);
    // asked for priority, ran at default: billed at default
    const fell_back = try stream(responses, a, &.{
        .{ "", "{\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"service_tier\":\"default\",\"usage\":{\"input_tokens\":10,\"output_tokens\":5}}}" },
    });
    try testing.expect(!fell_back.fast);
    const claude = try stream(anthropic, a, &.{
        .{ "", "{\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"model\":\"claude-opus-5-5\",\"usage\":{\"input_tokens\":10,\"output_tokens\":1,\"speed\":\"fast\"}}}" },
        .{ "", "{\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":5}}" },
        .{ "", "{\"type\":\"message_stop\"}" },
    });
    try testing.expect(claude.fast);
}

test "fast mode through gateways" {
    var t: TestKernel = undefined;
    try t.open();
    defer t.close();
    const k = t.k;
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // oi's catalog: each model's fast tier on that provider
    try k.catalog.merge(a, try json.parse(a,
        \\{"vercel": {"name":"Vercel AI Gateway","api":"openai-completions","base_url":"https://ai-gateway.vercel.sh/v1","env":["AI_GATEWAY_API_KEY"],"models":{
        \\   "google/gemini-4-neon":{"name":"Gemini 4 Neon","fast":{"tier":"priority","factor":1.8}},
        \\   "anthropic/claude-opus-5.5":{"name":"Claude Opus 5.5"}}},
        \\ "openrouter": {"models":{"anthropic/claude-opus-5.5":{"name":"Claude Opus 5.5"}}}}
    ));
    const FM = catalog.FastMode;
    // Vercel AI Gateway: usable at all (one OpenAI-compatible API) ...
    const neon = k.catalog.resolve("vercel/google/gemini-4-neon").?;
    try testing.expectEqual(catalog.WireApi.openai_completions, neon.api);
    try expectStr("https://ai-gateway.vercel.sh/v1", neon.base_url);
    // ... with the tier in providerOptions, where the catalog says it has one
    try testing.expectEqual(FM.gateway, neon.fastMode());
    try testing.expectEqual(@as(f64, 1.8), neon.fast_factor);
    try testing.expectEqual(FM.none, k.catalog.resolve("vercel/anthropic/claude-opus-5.5").?.fastMode());
    // OpenRouter: no tiers listed there
    try testing.expectEqual(FM.none, k.catalog.resolve("openrouter/anthropic/claude-opus-5.5").?.fastMode());
    // OpenCode Zen serves Claude's fast tier over the Messages API
    const zen = k.catalog.resolve("opencode/claude-opus-5-5").?;
    try testing.expectEqual(FM.speed, zen.fastMode());

    const msgs = try json.parse(a, "[{\"role\":\"user\",\"content\":[{\"type\":\"text\",\"text\":\"hi\"}]}]");
    const req: llm.Request = .{ .system = "S", .messages = msgs, .tools = json.emptyArray(a), .fast = true };
    const b1, _ = try buildBody(completions, a, k, neon, req);
    try expectStr("priority", json.str(json.get(json.get(b1, "providerOptions").?, "gateway").?, "serviceTier"));
    try testing.expect(json.get(b1, "service_tier") == null);
    const b2, _ = try buildBody(anthropic, a, k, zen, req);
    try expectStr("fast", json.str(b2, "speed"));
    const b3, _ = try buildBody(completions, a, k, k.catalog.resolve("openrouter/anthropic/claude-opus-5.5").?, req);
    try testing.expect(json.get(b3, "service_tier") == null and json.get(b3, "providerOptions") == null);

    // what actually ran
    const v_ran = try stream(completions, a, &.{
        .{ "", "{\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"},\"finish_reason\":\"stop\"}],\"provider_metadata\":{\"gateway\":{\"serviceTier\":\"priority\"}}}" },
        .{ "", "[DONE]" },
    });
    try testing.expect(v_ran.fast);
    const v_std = try stream(completions, a, &.{
        .{ "", "{\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"},\"finish_reason\":\"stop\"}],\"provider_metadata\":{\"gateway\":{\"routing\":{\"provider\":\"google\"}}}}" },
        .{ "", "[DONE]" },
    });
    try testing.expect(!v_std.fast);
}
