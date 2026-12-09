//! Model catalog. Three layers, later ones override earlier ones:
//!   1. a built-in snapshot (works offline, covers the main providers);
//!   2. oi's catalog (https://oi.egoist.dev/v1/models.json, built from
//!      models.dev by website/scripts/models.ts), cached at
//!      ~/.cache/oi/catalog.json. Interactive sessions, `oi rpc` and
//!      `oi serve` revalidate it in the background at launch and when a
//!      model list is shown, at most every `fresh_s` (ETag, so usually a
//!      304); `oi models --refresh` and an unknown model fetch it at once;
//!   3. user `providers` in config.json (custom/self-hosted endpoints).
//! All three share one shape, config.json's `providers`:
//!   {"<provider>": {"name", "api", "base_url", "env": [...], "models": {
//!     "<model>": {"name", "context", "max_output", "reasoning", "efforts": [...],
//!                 "temperature", "images", "cost": {"input", "output", "cache_read",
//!                 "cache_write"}, "fast": {"tier", "factor"}, "api", "base_url"}}}}
//! (a model's `api`/`base_url` override its provider's: gateways like OpenCode
//! Zen serve some models over another API).
//! A model is addressed as "provider/model"; a bare id is looked up across
//! providers, preferring the model's first-party provider.
//!
//! All catalog memory lives in the kernel arena. Registry documents are
//! parsed into a throwaway arena and copied out: the catalog JSON is
//! a few MB and its parsed tree several times that.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const json = @import("json.zig");
const util = @import("util.zig");
const Kernel = @import("Kernel.zig");
const transport = @import("transport.zig");

pub const WireApi = enum {
    /// POST {base}/messages
    anthropic_messages,
    /// POST {base}/responses
    openai_responses,
    /// POST {base}/chat/completions (OpenAI-compatible)
    openai_completions,
    /// POST {base}/models/{id}:streamGenerateContent?alt=sse
    google_generative,
    /// The user's `claude` program (claude_code.zig): a Claude plan.
    claude_code,
    unsupported,

    pub fn name(api: WireApi) []const u8 {
        return switch (api) {
            .anthropic_messages => "anthropic-messages",
            .openai_responses => "openai-responses",
            .openai_completions => "openai-completions",
            .google_generative => "google-generative-ai",
            .claude_code => "claude-code",
            .unsupported => "unsupported",
        };
    }

    pub fn fromName(s: []const u8) WireApi {
        inline for (@typeInfo(WireApi).@"enum".field_names) |f| {
            const api = @field(WireApi, f);
            if (std.mem.eql(u8, s, api.name())) return api;
        }
        const aliases = .{
            .{ "anthropic", WireApi.anthropic_messages },
            .{ "openai", WireApi.openai_responses },
            .{ "responses", WireApi.openai_responses },
            .{ "openai-compatible", WireApi.openai_completions },
            .{ "chat", WireApi.openai_completions },
            .{ "google", WireApi.google_generative },
            .{ "gemini", WireApi.google_generative },
        };
        inline for (aliases) |al| if (std.mem.eql(u8, s, al[0])) return al[1];
        return .unsupported;
    }
};

/// USD per million tokens.
pub const Cost = struct {
    input: f64 = 0,
    output: f64 = 0,
    cache_read: f64 = 0,
    cache_write: f64 = 0,

    fn fromJson(c: json.Value) Cost {
        return .{ .input = json.float(c, "input"), .output = json.float(c, "output"), .cache_read = json.float(c, "cache_read"), .cache_write = json.float(c, "cache_write") };
    }
};

pub const Model = struct {
    provider: []const u8,
    id: []const u8,
    name: []const u8 = "",
    api: WireApi = .unsupported,
    base_url: []const u8 = "",
    context_window: u32 = 0,
    max_output: u32 = 0,
    reasoning: bool = false,
    /// Accepted effort values, e.g. {"low","medium","high"}.
    efforts: []const []const u8 = &.{},
    temperature: bool = true,
    images: bool = false,
    pdf: bool = false,
    audio: bool = false,
    cost: Cost = .{},
    /// The service tier that runs it faster on this provider ("fast",
    /// "priority"; "" = none).
    fast_tier: []const u8 = "",
    /// That tier's price over the standard one.
    fast_factor: f64 = 2,

    /// "provider/model".
    pub fn ref(m: Model, a: Allocator) Allocator.Error![]u8 {
        return std.mem.concat(a, u8, &.{ m.provider, "/", m.id });
    }

    /// Provenance tag on recorded assistant turns: "<api>|<provider>/<model>".
    pub fn src(m: Model, a: Allocator) Allocator.Error![]u8 {
        return std.mem.concat(a, u8, &.{ m.api.name(), "|", m.provider, "/", m.id });
    }

    /// USD cost of one call.
    pub fn costUsd(m: Model, input_uncached: i64, cache_read: i64, cache_write: i64, output: i64) f64 {
        const c = m.cost;
        const f = struct {
            fn f(x: i64) f64 {
                return @floatFromInt(x);
            }
        }.f;
        return (f(input_uncached) * c.input + f(cache_read) * c.cache_read + f(cache_write) * c.cache_write + f(output) * c.output) / 1_000_000;
    }

    /// How to ask for this model's fast tier (as opencode does): on the
    /// Messages API the "fast" tier is `speed`;
    /// elsewhere it is `service_tier`; Vercel AI Gateway takes it in
    /// `providerOptions.gateway`. ChatGPT plans (Codex) always offer priority.
    pub fn fastMode(m: Model) FastMode {
        const eql = std.mem.eql;
        if (eql(u8, m.provider, "codex") and m.api == .openai_responses) return .service_tier;
        if (m.fast_tier.len == 0) return .none;
        if (eql(u8, m.provider, "vercel")) return .gateway;
        return switch (m.api) {
            .anthropic_messages => if (eql(u8, m.fast_tier, "fast")) .speed else .none,
            .openai_responses, .openai_completions => .service_tier,
            else => .none,
        };
    }

    /// The tier value to send ("priority" for a ChatGPT plan).
    pub fn fastTier(m: Model) []const u8 {
        return if (m.fast_tier.len > 0) m.fast_tier else "priority";
    }

    /// Clamps the configured effort to what the model accepts ("" = don't send).
    pub fn effort(m: Model, want: []const u8) []const u8 {
        if (!m.reasoning) return "";
        if (m.efforts.len == 0) return want;
        for (m.efforts) |e| if (std.mem.eql(u8, e, want)) return want;
        const order = [_][]const u8{ "none", "minimal", "low", "medium", "high", "xhigh", "max" };
        const rank = struct {
            fn rank(s: []const u8) i32 {
                for (order, 0..) |o, i| if (std.mem.eql(u8, o, s)) return @intCast(i);
                return -1;
            }
        }.rank;
        const w = rank(want);
        var best: []const u8 = "";
        var best_rank: i32 = -1;
        for (m.efforts) |e| {
            const r = rank(e);
            if (r <= w and r > best_rank) {
                best = e;
                best_rank = r;
            }
        }
        return if (best.len > 0) best else m.efforts[0];
    }
};

pub const FastMode = enum {
    none,
    /// Anthropic Messages: `"speed": "fast"`, reported back as `usage.speed`.
    speed,
    /// OpenAI-style APIs: `"service_tier": <tier>`, reported back as `service_tier`.
    service_tier,
    /// Vercel AI Gateway: `"providerOptions": {"gateway": {"serviceTier": <tier>}}`,
    /// reported back in `provider_metadata.gateway`.
    gateway,
};

/// The tier oi's fast mode means among a model's service tiers: "fast", or
/// else "priority" (the tier people know as fast). Slower tiers don't count.
fn pickFastTier(tier: []const u8) []const u8 {
    for ([_][]const u8{ "fast", "priority" }) |want| if (std.mem.eql(u8, tier, want)) return want;
    return "";
}

/// A credential reference from config: `{"env": "VAR"}` or `{"keychain": "name"}`.
pub const KeyRef = struct {
    env: []const u8 = "",
    keychain: []const u8 = "",
};

pub const Provider = struct {
    id: []const u8,
    name: []const u8,
    api: WireApi = .unsupported,
    base_url: []const u8 = "",
    /// API key env vars, first match wins.
    env: []const []const u8 = &.{},
    /// Explicit {env|keychain} ref from config.
    api_key: KeyRef = .{},
    /// Extra request headers from config.
    headers: std.array_hash_map.String([]const u8) = .empty,
    /// Send Anthropic-style cache_control markers over chat completions
    /// (proxies to Claude).
    cache_control: bool = false,
    /// Its endpoint comes from config or the environment: catalogs don't move it.
    configured: bool = false,
    models: std.array_hash_map.String(Model) = .empty,

    /// Adds (or replaces) the models of a provider entry: `pv.models`.
    fn putModels(p: *Provider, a: Allocator, pv: json.Value) Allocator.Error!void {
        const models = json.get(pv, "models") orelse return;
        if (models != .object) return;
        var it = models.object.iterator();
        while (it.next()) |me| {
            const m = try modelFromJson(a, p, me.key_ptr.*, me.value_ptr.*);
            try p.models.put(a, m.id, m);
        }
    }
};

pub const Catalog = struct {
    providers: std.array_hash_map.String(*Provider) = .empty,
    /// oi's cached catalog has been merged.
    loaded: bool = false,

    pub fn init(cat: *Catalog, a: Allocator) void {
        cat.mergeText(a, builtin_snapshot) catch {}; // a valid literal: only OOM fails
    }

    /// The provider entry for `pid`, created on first use.
    pub fn provider(cat: *Catalog, a: Allocator, pid: []const u8) Allocator.Error!*Provider {
        if (cat.providers.get(pid)) |p| return p;
        const p = try a.create(Provider);
        const id = try a.dupe(u8, pid);
        p.* = .{ .id = id, .name = id };
        try cat.providers.put(a, id, p);
        return p;
    }

    pub fn get(cat: *const Catalog, pid: []const u8) ?*Provider {
        return cat.providers.get(pid);
    }

    /// Merges a catalog document (see the top of this file): later ones win,
    /// except over endpoints set in config or the environment.
    pub fn merge(cat: *Catalog, a: Allocator, doc: json.Value) Allocator.Error!void {
        if (doc != .object) return;
        var it = doc.object.iterator();
        while (it.next()) |e| {
            const pid = e.key_ptr.*;
            const pv = e.value_ptr.*;
            const p = try cat.provider(a, pid);
            if (json.str(pv, "name").len > 0) p.name = try dupeIfChanged(a, p.name, json.str(pv, "name"));
            if (!p.configured) {
                if (json.str(pv, "api").len > 0) p.api = WireApi.fromName(json.str(pv, "api"));
                if (json.str(pv, "base_url").len > 0) {
                    const trimmed = std.mem.trimEnd(u8, json.str(pv, "base_url"), "/");
                    const def = defaultBaseUrl(p.id);
                    p.base_url = if (std.mem.eql(u8, def, trimmed)) def else try dupeIfChanged(a, p.base_url, trimmed);
                }
                if (json.arr(pv, "env").len > 0) p.env = try strings(a, json.arr(pv, "env"));
            }
            if (p.base_url.len == 0) p.base_url = defaultBaseUrl(pid);
            try p.putModels(a, pv);
        }
    }

    /// Parses `text` with a streaming JSON scanner (no DOM tree) and merges
    /// it into the catalog. Unchanged strings are reused so reloads don't leak.
    pub fn mergeText(cat: *Catalog, a: Allocator, text: []const u8) (Allocator.Error || error{InvalidRegistry})!void {
        var scratch: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
        defer scratch.deinit();
        const sa = scratch.allocator();
        var sc = std.json.Scanner.initCompleteInput(sa, text);
        defer sc.deinit();

        const first = sc.next() catch return error.InvalidRegistry;
        if (first != .object_begin) {
            // Non-object valid JSON is a no-op (matches merge's `if (doc != .object) return;`).
            if (first == .array_begin) {
                sc.skipUntilStackHeight(0) catch return error.InvalidRegistry;
            } else if (first == .end_of_document or first == .object_end or first == .array_end) {
                return error.InvalidRegistry;
            }
            if ((sc.next() catch return error.InvalidRegistry) != .end_of_document) return error.InvalidRegistry;
            return;
        }

        // Per-provider/model scratch for unescaped strings & temporary arrays.
        var temp: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
        defer temp.deinit();

        while (true) {
            _ = temp.reset(.{ .retain_with_limit = 64 * 1024 });
            const ta = temp.allocator();
            const tok = sc.nextAlloc(ta, .alloc_if_needed) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidRegistry,
            };
            const pid = switch (tok) {
                .object_end => break,
                .string, .allocated_string => |s| s,
                else => return error.InvalidRegistry,
            };
            const pval = sc.peekNextTokenType() catch return error.InvalidRegistry;
            if (pval != .object_begin) {
                sc.skipValue() catch return error.InvalidRegistry;
                continue;
            }
            _ = sc.next() catch return error.InvalidRegistry; // .object_begin
            const p = try cat.provider(a, pid);

            // Defer `models` parsing until provider-level `api`/`base_url` are known if they appear later,
            // or parse inline (in models.json `models` is always last; handle both orders by updating inherited fields).
            var seen_models_start: usize = p.models.count();
            var env_buf: std.ArrayList([]const u8) = .empty;
            var new_api: ?WireApi = null;
            var new_base_url: []const u8 = "";
            const old_api = p.api;
            const old_base = p.base_url;

            while (true) {
                const ftok = sc.nextAlloc(ta, .alloc_if_needed) catch |e| switch (e) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.InvalidRegistry,
                };
                const field = switch (ftok) {
                    .object_end => break,
                    .string, .allocated_string => |s| s,
                    else => return error.InvalidRegistry,
                };
                if (std.mem.eql(u8, field, "name")) {
                    if (try scanOptStr(&sc, ta)) |s| if (s.len > 0) {
                        p.name = try dupeIfChanged(a, p.name, s);
                    };
                } else if (std.mem.eql(u8, field, "api")) {
                    if (try scanOptStr(&sc, ta)) |s| if (s.len > 0) {
                        if (!p.configured) {
                            p.api = WireApi.fromName(s);
                            new_api = p.api;
                        }
                    };
                } else if (std.mem.eql(u8, field, "base_url")) {
                    if (try scanOptStr(&sc, ta)) |s| if (s.len > 0) {
                        if (!p.configured) {
                            const trimmed = std.mem.trimEnd(u8, s, "/");
                            const def = defaultBaseUrl(p.id);
                            p.base_url = if (std.mem.eql(u8, def, trimmed)) def else try dupeIfChanged(a, p.base_url, trimmed);
                            new_base_url = p.base_url;
                        }
                    };
                } else if (std.mem.eql(u8, field, "env")) {
                    if ((sc.peekNextTokenType() catch return error.InvalidRegistry) == .array_begin) {
                        _ = sc.next() catch return error.InvalidRegistry;
                        env_buf.clearRetainingCapacity();
                        while (true) {
                            const et = sc.nextAlloc(ta, .alloc_if_needed) catch |e| switch (e) {
                                error.OutOfMemory => return error.OutOfMemory,
                                else => return error.InvalidRegistry,
                            };
                            switch (et) {
                                .array_end => break,
                                .string, .allocated_string => |s| try env_buf.append(ta, s),
                                .object_begin, .array_begin => sc.skipUntilStackHeight(sc.stackHeight() - 1) catch return error.InvalidRegistry,
                                else => {},
                            }
                        }
                        if (!p.configured and env_buf.items.len > 0) {
                            p.env = try dupeStringListIfChanged(a, p.env, env_buf.items);
                        }
                    } else {
                        sc.skipValue() catch return error.InvalidRegistry;
                    }
                } else if (std.mem.eql(u8, field, "models")) {
                    if (p.base_url.len == 0) p.base_url = defaultBaseUrl(p.id);
                    if ((sc.peekNextTokenType() catch return error.InvalidRegistry) == .object_begin) {
                        _ = sc.next() catch return error.InvalidRegistry;
                        seen_models_start = p.models.count();
                        try parseModelsStream(&sc, a, ta, p);
                    } else {
                        sc.skipValue() catch return error.InvalidRegistry;
                    }
                } else {
                    sc.skipValue() catch return error.InvalidRegistry;
                }
            }
            if (p.base_url.len == 0) p.base_url = defaultBaseUrl(p.id);
            // If `api` or `base_url` appeared after `models`, fix up models that inherited defaults.
            if (seen_models_start < p.models.count() and (new_api != null or new_base_url.len > 0)) {
                for (p.models.values()[seen_models_start..]) |*m| {
                    if (new_api) |na| if (m.api == old_api) {
                        m.api = na;
                    };
                    if (new_base_url.len > 0 and std.mem.eql(u8, m.base_url, old_base)) {
                        m.base_url = new_base_url;
                    }
                }
            }
        }
        if ((sc.next() catch return error.InvalidRegistry) != .end_of_document) return error.InvalidRegistry;
    }

    /// User providers from config.json:
    ///   "providers": {"my-vllm": {"api": "openai-completions", "base_url": "http://gpu:8000/v1",
    ///      "api_key": {"env": "VLLM_KEY"}, "headers": {"X-Team": "a"},
    ///      "models": {"qwen3-coder": {"context": 262144, "max_output": 32768, "reasoning": true}}}}
    pub fn applyConfig(cat: *Catalog, a: Allocator, providers: json.Value, diag: *Kernel.Diagnostic) (Allocator.Error || error{InvalidConfig})!void {
        if (providers != .object) return;
        var it = providers.object.iterator();
        while (it.next()) |e| {
            const pid = e.key_ptr.*;
            const pv = e.value_ptr.*;
            const p = try cat.provider(a, pid);
            p.configured = true;
            if (json.str(pv, "name").len > 0) p.name = try a.dupe(u8, json.str(pv, "name"));
            var api_set = false;
            if (json.str(pv, "api").len > 0) {
                p.api = WireApi.fromName(json.str(pv, "api"));
                api_set = true;
                if (p.api == .unsupported) return diag.set("provider {s}: unknown api \"{s}\" (anthropic-messages, openai-responses, openai-completions, google-generative-ai)", .{ pid, json.str(pv, "api") });
            }
            if (p.api == .unsupported) p.api = .openai_completions;
            const old_url = p.base_url;
            if (json.str(pv, "base_url").len > 0) p.base_url = try a.dupe(u8, std.mem.trimEnd(u8, json.str(pv, "base_url"), "/"));
            if (p.base_url.len == 0) return diag.set("provider {s}: base_url is required", .{pid});
            if (json.arr(pv, "env").len > 0) p.env = try strings(a, json.arr(pv, "env"));
            if (json.get(pv, "api_key")) |key| switch (key) {
                .string => return diag.set("provider {s}: api_key must be {{\"env\": \"VAR\"}} or {{\"keychain\": \"name\"}}, not a plaintext value", .{pid}),
                .object => p.api_key = .{ .env = try a.dupe(u8, json.str(key, "env")), .keychain = try a.dupe(u8, json.str(key, "keychain")) },
                else => {},
            };
            if (json.boolean(pv, "cache_control")) p.cache_control = true;
            if (json.get(pv, "headers")) |hv| if (hv == .object) {
                var hit = hv.object.iterator();
                while (hit.next()) |h| if (json.asStr(h.value_ptr.*)) |s| try p.headers.put(a, try a.dupe(u8, h.key_ptr.*), try a.dupe(u8, s));
            };
            // Existing models follow the override. Gateway models routed to
            // their own endpoint/API (OpenCode Zen) keep it unless `api` is set.
            for (p.models.values()) |*m| {
                if (api_set) m.api = p.api;
                if (std.mem.eql(u8, m.base_url, old_url) or api_set) m.base_url = p.base_url;
            }
            try p.putModels(a, pv);
        }
    }

    /// SDK-style base URL overrides (ANTHROPIC_BASE_URL is given without /v1).
    pub fn applyBaseUrlEnv(cat: *Catalog, a: Allocator, env: *const std.process.Environ.Map) Allocator.Error!void {
        const overrides = .{
            .{ "anthropic", "ANTHROPIC_BASE_URL", "/v1" },
            .{ "openai", "OPENAI_BASE_URL", "" },
            .{ "google", "GOOGLE_GEMINI_BASE_URL", "" },
        };
        inline for (overrides) |o| {
            const v = util.getenv(env, o[1]);
            if (v.len > 0) {
                var url = std.mem.trimEnd(u8, v, "/");
                if (o[2].len > 0 and !std.mem.endsWith(u8, url, o[2])) url = try std.mem.concat(a, u8, &.{ url, o[2] });
                const p = try cat.provider(a, o[0]);
                p.configured = true;
                p.base_url = try a.dupe(u8, url);
                for (p.models.values()) |*m| m.base_url = p.base_url;
            }
        }
    }

    /// Merges oi's cached catalog if present (again, with `force`).
    pub fn loadCache(cat: *Catalog, a: Allocator, io: Io, env: *const std.process.Environ.Map, force: bool) void {
        if (cat.loaded and !force) return;
        var scratch: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
        defer scratch.deinit();
        const p = cachePath(scratch.allocator(), env) catch return;
        const data = util.readFile(scratch.allocator(), io, p, 64 << 20) orelse return;
        cat.mergeText(a, data) catch return;
        cat.loaded = true;
    }

    /// Exact lookup without unknown-model fallback (used to decide whether
    /// to lazily load the full catalog cache).
    pub fn resolveExact(cat: *const Catalog, ref_: []const u8) ?Model {
        if (std.mem.findScalar(u8, ref_, '/')) |i| if (i > 0) {
            const pid = ref_[0..i];
            const mid = ref_[i + 1 ..];
            const p = cat.providers.get(pid) orelse return null;
            return p.models.get(mid);
        };
        return cat.resolve(ref_);
    }

    /// "provider/model" or a bare model id. Bare ids prefer first-party providers.
    pub fn resolve(cat: *const Catalog, ref_: []const u8) ?Model {
        if (std.mem.findScalar(u8, ref_, '/')) |i| if (i > 0) {
            const pid = ref_[0..i];
            const mid = ref_[i + 1 ..];
            const p = cat.providers.get(pid) orelse return null;
            if (p.models.get(mid)) |m| return m;
            // Unknown model on a known provider (new release, local server):
            // usable with conservative defaults.
            if (p.api != .unsupported and p.base_url.len > 0) {
                return .{ .provider = p.id, .id = mid, .name = mid, .api = p.api, .base_url = p.base_url, .context_window = 128000, .max_output = 16384 };
            }
            return null;
        };
        for ([_][]const u8{ "anthropic", "openai", "google", "xai", "mistral", "deepseek" }) |pid| {
            if (cat.providers.get(pid)) |p| if (p.models.get(ref_)) |m| return m;
        }
        // then every other provider, in id order
        var best: ?Model = null;
        var best_pid: []const u8 = "";
        for (cat.providers.values()) |p| {
            const m = p.models.get(ref_) orelse continue;
            if (best == null or std.mem.lessThan(u8, p.id, best_pid)) {
                best = m;
                best_pid = p.id;
            }
        }
        return best;
    }

    /// Provider ids in sorted order (allocated in `a`).
    pub fn sortedIds(cat: *const Catalog, a: Allocator) Allocator.Error![][]const u8 {
        const ids = try a.dupe([]const u8, cat.providers.keys());
        std.mem.sort([]const u8, ids, {}, lessStr);
        return ids;
    }
};

pub fn lessStr(_: void, x: []const u8, y: []const u8) bool {
    return std.mem.lessThan(u8, x, y);
}

fn dupeIfChanged(a: Allocator, existing: []const u8, next: []const u8) Allocator.Error![]const u8 {
    if (std.mem.eql(u8, existing, next)) return existing;
    return a.dupe(u8, next);
}

fn dupeStringListIfChanged(a: Allocator, existing: []const []const u8, next: []const []const u8) Allocator.Error![]const []const u8 {
    if (existing.len == next.len) {
        var same = true;
        for (existing, next) |x, y| {
            if (!std.mem.eql(u8, x, y)) {
                same = false;
                break;
            }
        }
        if (same) return existing;
    }
    const out = try a.alloc([]const u8, next.len);
    for (next, 0..) |s, i| out[i] = try a.dupe(u8, s);
    return out;
}

fn internEffort(a: Allocator, s: []const u8) Allocator.Error![]const u8 {
    const known = [_][]const u8{ "none", "minimal", "low", "medium", "high", "xhigh", "max" };
    for (known) |k| if (std.mem.eql(u8, s, k)) return k;
    return a.dupe(u8, s);
}

const common_efforts = [_][]const []const u8{
    &.{ "low", "medium", "high" },
    &.{ "low", "medium", "high", "xhigh", "max" },
    &.{ "low", "medium", "high", "xhigh" },
    &.{ "none", "low", "medium", "high", "xhigh", "max" },
    &.{ "none", "low", "medium", "high", "xhigh" },
    &.{ "none", "low", "medium", "high" },
    &.{ "minimal", "low", "medium", "high" },
    &.{ "minimal", "low", "medium", "high", "xhigh" },
    &.{ "low", "high", "max" },
    &.{ "low", "high" },
};

fn internEfforts(a: Allocator, list: []const []const u8) Allocator.Error![]const []const u8 {
    if (list.len == 0) return &.{};
    for (common_efforts) |preset| {
        if (preset.len != list.len) continue;
        var match = true;
        for (preset, list) |x, y| {
            if (!std.mem.eql(u8, x, y)) {
                match = false;
                break;
            }
        }
        if (match) return preset;
    }
    const out = try a.alloc([]const u8, list.len);
    for (list, 0..) |s, i| out[i] = try internEffort(a, s);
    return out;
}

fn scanOptStr(sc: *std.json.Scanner, ta: Allocator) (Allocator.Error || error{InvalidRegistry})!?[]const u8 {
    const tt = sc.peekNextTokenType() catch return error.InvalidRegistry;
    if (tt != .string) {
        sc.skipValue() catch return error.InvalidRegistry;
        return null;
    }
    const tok = sc.nextAlloc(ta, .alloc_if_needed) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidRegistry,
    };
    return switch (tok) {
        .string, .allocated_string => |s| s,
        else => error.InvalidRegistry,
    };
}

fn scanIntOr(sc: *std.json.Scanner, ta: Allocator, default: i64) (Allocator.Error || error{InvalidRegistry})!i64 {
    const tt = sc.peekNextTokenType() catch return error.InvalidRegistry;
    if (tt != .number) {
        sc.skipValue() catch return error.InvalidRegistry;
        return default;
    }
    const tok = sc.nextAlloc(ta, .alloc_if_needed) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidRegistry,
    };
    const s = switch (tok) {
        .number, .allocated_number => |num| num,
        else => return error.InvalidRegistry,
    };
    if (std.fmt.parseInt(i64, s, 10)) |n| return n else |_| {}
    if (std.fmt.parseFloat(f64, s)) |f| return @intFromFloat(f) else |_| return default;
}

fn scanFloat(sc: *std.json.Scanner, ta: Allocator) (Allocator.Error || error{InvalidRegistry})!f64 {
    const tt = sc.peekNextTokenType() catch return error.InvalidRegistry;
    if (tt != .number) {
        sc.skipValue() catch return error.InvalidRegistry;
        return 0;
    }
    const tok = sc.nextAlloc(ta, .alloc_if_needed) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidRegistry,
    };
    const s = switch (tok) {
        .number, .allocated_number => |num| num,
        else => return error.InvalidRegistry,
    };
    return std.fmt.parseFloat(f64, s) catch 0;
}

fn scanBoolOr(sc: *std.json.Scanner, default: bool) error{InvalidRegistry}!bool {
    const tt = sc.peekNextTokenType() catch return error.InvalidRegistry;
    switch (tt) {
        .true => {
            _ = sc.next() catch return error.InvalidRegistry;
            return true;
        },
        .false => {
            _ = sc.next() catch return error.InvalidRegistry;
            return false;
        },
        else => {
            sc.skipValue() catch return error.InvalidRegistry;
            return default;
        },
    }
}

fn parseModelsStream(sc: *std.json.Scanner, a: Allocator, ta: Allocator, p: *Provider) (Allocator.Error || error{InvalidRegistry})!void {
    var efforts_buf: std.ArrayList([]const u8) = .empty;
    while (true) {
        const mtok = sc.nextAlloc(ta, .alloc_if_needed) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidRegistry,
        };
        const mid_in = switch (mtok) {
            .object_end => break,
            .string, .allocated_string => |s| s,
            else => return error.InvalidRegistry,
        };
        const existing = p.models.get(mid_in);
        const mid = if (existing) |em| em.id else try a.dupe(u8, mid_in);
        var m: Model = .{
            .provider = p.id,
            .id = mid,
            .name = mid,
            .api = p.api,
            .base_url = p.base_url,
            .context_window = 128000,
            .max_output = 16384,
            .temperature = true,
        };
        var has_pdf = false;
        var has_audio = false;
        var reasoning_flag = false;

        if ((sc.peekNextTokenType() catch return error.InvalidRegistry) == .object_begin) {
            _ = sc.next() catch return error.InvalidRegistry;
            while (true) {
                const ktok = sc.nextAlloc(ta, .alloc_if_needed) catch |e| switch (e) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.InvalidRegistry,
                };
                const key = switch (ktok) {
                    .object_end => break,
                    .string, .allocated_string => |s| s,
                    else => return error.InvalidRegistry,
                };
                if (std.mem.eql(u8, key, "name")) {
                    if (try scanOptStr(sc, ta)) |s| {
                        if (s.len == 0 or std.mem.eql(u8, s, mid)) {
                            m.name = mid;
                        } else if (existing) |em| {
                            m.name = try dupeIfChanged(a, em.name, s);
                        } else {
                            m.name = try a.dupe(u8, s);
                        }
                    }
                } else if (std.mem.eql(u8, key, "context")) {
                    const n = try scanIntOr(sc, ta, 128000);
                    m.context_window = @intCast(std.math.clamp(n, 0, std.math.maxInt(u32)));
                } else if (std.mem.eql(u8, key, "max_output")) {
                    const n = try scanIntOr(sc, ta, 16384);
                    m.max_output = @intCast(std.math.clamp(n, 0, std.math.maxInt(u32)));
                } else if (std.mem.eql(u8, key, "reasoning")) {
                    reasoning_flag = try scanBoolOr(sc, false);
                } else if (std.mem.eql(u8, key, "efforts")) {
                    if ((sc.peekNextTokenType() catch return error.InvalidRegistry) == .array_begin) {
                        _ = sc.next() catch return error.InvalidRegistry;
                        efforts_buf.clearRetainingCapacity();
                        while (true) {
                            const et = sc.nextAlloc(ta, .alloc_if_needed) catch |e| switch (e) {
                                error.OutOfMemory => return error.OutOfMemory,
                                else => return error.InvalidRegistry,
                            };
                            switch (et) {
                                .array_end => break,
                                .string, .allocated_string => |s| try efforts_buf.append(ta, s),
                                .object_begin, .array_begin => sc.skipUntilStackHeight(sc.stackHeight() - 1) catch return error.InvalidRegistry,
                                else => {},
                            }
                        }
                        m.efforts = try internEfforts(a, efforts_buf.items);
                    } else {
                        sc.skipValue() catch return error.InvalidRegistry;
                    }
                } else if (std.mem.eql(u8, key, "temperature")) {
                    m.temperature = try scanBoolOr(sc, true);
                } else if (std.mem.eql(u8, key, "images")) {
                    m.images = try scanBoolOr(sc, false);
                } else if (std.mem.eql(u8, key, "pdf")) {
                    has_pdf = true;
                    m.pdf = try scanBoolOr(sc, false);
                } else if (std.mem.eql(u8, key, "audio")) {
                    has_audio = true;
                    m.audio = try scanBoolOr(sc, false);
                } else if (std.mem.eql(u8, key, "cost")) {
                    if ((sc.peekNextTokenType() catch return error.InvalidRegistry) == .object_begin) {
                        _ = sc.next() catch return error.InvalidRegistry;
                        while (true) {
                            const ct = sc.nextAlloc(ta, .alloc_if_needed) catch |e| switch (e) {
                                error.OutOfMemory => return error.OutOfMemory,
                                else => return error.InvalidRegistry,
                            };
                            const ck = switch (ct) {
                                .object_end => break,
                                .string, .allocated_string => |s| s,
                                else => return error.InvalidRegistry,
                            };
                            if (std.mem.eql(u8, ck, "input")) {
                                m.cost.input = try scanFloat(sc, ta);
                            } else if (std.mem.eql(u8, ck, "output")) {
                                m.cost.output = try scanFloat(sc, ta);
                            } else if (std.mem.eql(u8, ck, "cache_read")) {
                                m.cost.cache_read = try scanFloat(sc, ta);
                            } else if (std.mem.eql(u8, ck, "cache_write")) {
                                m.cost.cache_write = try scanFloat(sc, ta);
                            } else {
                                sc.skipValue() catch return error.InvalidRegistry;
                            }
                        }
                    } else {
                        sc.skipValue() catch return error.InvalidRegistry;
                    }
                } else if (std.mem.eql(u8, key, "fast")) {
                    if ((sc.peekNextTokenType() catch return error.InvalidRegistry) == .object_begin) {
                        _ = sc.next() catch return error.InvalidRegistry;
                        while (true) {
                            const ft = sc.nextAlloc(ta, .alloc_if_needed) catch |e| switch (e) {
                                error.OutOfMemory => return error.OutOfMemory,
                                else => return error.InvalidRegistry,
                            };
                            const fk = switch (ft) {
                                .object_end => break,
                                .string, .allocated_string => |s| s,
                                else => return error.InvalidRegistry,
                            };
                            if (std.mem.eql(u8, fk, "tier")) {
                                if (try scanOptStr(sc, ta)) |s| m.fast_tier = pickFastTier(s);
                            } else if (std.mem.eql(u8, fk, "factor")) {
                                const f = try scanFloat(sc, ta);
                                if (f > 0) m.fast_factor = f;
                            } else {
                                sc.skipValue() catch return error.InvalidRegistry;
                            }
                        }
                    } else {
                        sc.skipValue() catch return error.InvalidRegistry;
                    }
                } else if (std.mem.eql(u8, key, "api")) {
                    if (try scanOptStr(sc, ta)) |s| if (s.len > 0) {
                        m.api = WireApi.fromName(s);
                    };
                } else if (std.mem.eql(u8, key, "base_url")) {
                    if (try scanOptStr(sc, ta)) |s| if (s.len > 0) {
                        const trimmed = std.mem.trimEnd(u8, s, "/");
                        if (std.mem.eql(u8, trimmed, p.base_url)) {
                            m.base_url = p.base_url;
                        } else if (existing) |em| {
                            m.base_url = try dupeIfChanged(a, em.base_url, trimmed);
                        } else {
                            m.base_url = try a.dupe(u8, trimmed);
                        }
                    };
                } else {
                    sc.skipValue() catch return error.InvalidRegistry;
                }
            }
        } else {
            sc.skipValue() catch return error.InvalidRegistry;
        }

        m.reasoning = reasoning_flag or m.efforts.len > 0;
        if (!has_pdf and m.images) {
            if (m.api == .anthropic_messages or m.api == .google_generative or
                (m.api == .openai_responses and (std.mem.eql(u8, p.id, "openai") or std.mem.eql(u8, p.id, "codex"))))
            {
                m.pdf = true;
            }
        }
        if (!has_audio and m.images and m.api == .google_generative) {
            m.audio = true;
        }
        try p.models.put(a, m.id, m);
    }
}

/// Validates that `text` is a non-empty JSON object without building a DOM tree.
fn isNonEmptyJsonObject(a: Allocator, text: []const u8) bool {
    var sc = std.json.Scanner.initCompleteInput(a, text);
    defer sc.deinit();
    if ((sc.next() catch return false) != .object_begin) return false;
    const second = sc.peekNextTokenType() catch return false;
    if (second == .object_end) return false;
    sc.skipUntilStackHeight(0) catch return false;
    return (sc.next() catch return false) == .end_of_document;
}

fn strings(a: Allocator, xs: []const json.Value) Allocator.Error![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    for (xs) |x| if (json.asStr(x)) |s| try out.append(a, try a.dupe(u8, s));
    return out.toOwnedSlice(a);
}

fn effortStrings(a: Allocator, xs: []const json.Value) Allocator.Error![]const []const u8 {
    if (xs.len == 0) return &.{};
    var buf: [16][]const u8 = undefined;
    if (xs.len <= buf.len) {
        var n: usize = 0;
        for (xs) |x| if (json.asStr(x)) |s| {
            buf[n] = s;
            n += 1;
        };
        return internEfforts(a, buf[0..n]);
    }
    var out: std.ArrayList([]const u8) = .empty;
    for (xs) |x| if (json.asStr(x)) |s| try out.append(a, try internEffort(a, s));
    return out.toOwnedSlice(a);
}

/// One model of a catalog or config provider. Unknown limits get
/// conservative defaults.
fn modelFromJson(a: Allocator, p: *Provider, mid_in: []const u8, mv: json.Value) Allocator.Error!Model {
    const existing = p.models.get(mid_in);
    const mid = if (existing) |em| em.id else try a.dupe(u8, mid_in);
    const u32Of = struct {
        fn f(v: json.Value, key: []const u8, default: i64) u32 {
            return @intCast(std.math.clamp(json.intOr(v, key, default), 0, std.math.maxInt(u32)));
        }
    }.f;
    const raw_name = json.strOr(mv, "name", mid);
    const mname = if (std.mem.eql(u8, raw_name, mid)) mid else if (existing) |em| try dupeIfChanged(a, em.name, raw_name) else try a.dupe(u8, raw_name);
    var m: Model = .{
        .provider = p.id,
        .id = mid,
        .name = mname,
        .api = p.api,
        .base_url = p.base_url,
        .context_window = u32Of(mv, "context", 128000),
        .max_output = u32Of(mv, "max_output", 16384),
        .efforts = try effortStrings(a, json.arr(mv, "efforts")),
        .temperature = json.boolOr(mv, "temperature", true),
        .images = json.boolean(mv, "images"),
        .pdf = json.boolean(mv, "pdf"),
        .audio = json.boolean(mv, "audio"),
        .cost = if (json.get(mv, "cost")) |c| Cost.fromJson(c) else .{},
    };
    m.reasoning = json.boolean(mv, "reasoning") or m.efforts.len > 0;
    if (json.get(mv, "fast")) |fast| if (fast == .object) {
        m.fast_tier = pickFastTier(json.str(fast, "tier"));
        const f = json.float(fast, "factor");
        if (f > 0) m.fast_factor = f;
    };
    // a gateway may serve a model over another API (OpenCode Zen)
    if (json.str(mv, "api").len > 0) m.api = WireApi.fromName(json.str(mv, "api"));
    if (json.str(mv, "base_url").len > 0) {
        const trimmed = std.mem.trimEnd(u8, json.str(mv, "base_url"), "/");
        m.base_url = if (std.mem.eql(u8, trimmed, p.base_url)) p.base_url else if (existing) |em| try dupeIfChanged(a, em.base_url, trimmed) else try a.dupe(u8, trimmed);
    }
    // Older cached catalogs only list `images`: infer PDF/audio for native multimodal APIs when omitted.
    if (json.get(mv, "pdf") == null and m.images) {
        if (m.api == .anthropic_messages or m.api == .google_generative or
            (m.api == .openai_responses and (std.mem.eql(u8, p.id, "openai") or std.mem.eql(u8, p.id, "codex"))))
        {
            m.pdf = true;
        }
    }
    if (json.get(mv, "audio") == null and m.images and m.api == .google_generative) {
        m.audio = true;
    }
    return m;
}

pub fn defaultBaseUrl(pid: []const u8) []const u8 {
    const map = std.StaticStringMap([]const u8).initComptime(.{
        .{ "anthropic", "https://api.anthropic.com/v1" },
        .{ "openai", "https://api.openai.com/v1" },
        .{ "google", "https://generativelanguage.googleapis.com/v1beta" },
        .{ "xai", "https://api.x.ai/v1" },
        .{ "groq", "https://api.groq.com/openai/v1" },
        .{ "mistral", "https://api.mistral.ai/v1" },
        .{ "deepseek", "https://api.deepseek.com" },
        .{ "cerebras", "https://api.cerebras.ai/v1" },
        .{ "codex", "https://chatgpt.com/backend-api/codex" },
        .{ "vercel", "https://ai-gateway.vercel.sh/v1" },
        .{ "grok", "https://cli-chat-proxy.grok.com/v1" },
    });
    return map.get(pid) orelse "";
}

/// oi's catalog (website/scripts/models.ts). Unreachable, oi keeps its
/// cache and the built-in snapshot.
pub const catalog_url = "https://oi.egoist.dev/v1/models.json";

pub fn cachePath(a: Allocator, env: *const std.process.Environ.Map) Allocator.Error![]u8 {
    return util.join(a, &.{ try util.cacheHome(a, env), "catalog.json" });
}

/// Age of the catalog cache in seconds, or null when there is none.
pub fn cacheAgeSeconds(a: Allocator, io: Io, env: *const std.process.Environ.Map) ?i64 {
    const p = cachePath(a, env) catch return null;
    const st = Io.Dir.cwd().statFile(io, p, .{}) catch return null;
    const now = Io.Clock.real.now(io);
    return @divTrunc(now.toSeconds() - st.mtime.toSeconds(), 1);
}

/// How long a downloaded catalog counts as current. Past that, a launch or
/// an opened model picker revalidates it in the background (oi's catalog
/// answers 304 when it hasn't changed).
pub const fresh_s: i64 = 60 * 60;

/// When and with which ETag the cache was last confirmed current.
fn metaPath(a: Allocator, env: *const std.process.Environ.Map) Allocator.Error![]u8 {
    return util.join(a, &.{ try util.cacheHome(a, env), "catalog.meta.json" });
}

pub const Meta = struct {
    etag: []const u8 = "",
    /// Unix seconds; 0 when the cache is missing.
    checked: i64 = 0,
};

/// The cache's metadata: a zero `checked` when there's no cached catalog.
pub fn readMeta(a: Allocator, io: Io, env: *const std.process.Environ.Map) Meta {
    const cache = cachePath(a, env) catch return .{};
    if (!util.exists(io, cache)) return .{};
    const mp = metaPath(a, env) catch return .{};
    const v = json.parseOrNull(a, util.readFile(a, io, mp, 64 << 10) orelse return .{}) orelse return .{};
    const checked = json.get(v, "checked") orelse return .{};
    return .{ .etag = json.str(v, "etag"), .checked = if (checked == .integer) checked.integer else 0 };
}

fn writeMeta(a: Allocator, io: Io, env: *const std.process.Environ.Map, m: Meta) void {
    const mp = metaPath(a, env) catch return;
    const text = std.fmt.allocPrint(a, "{{\"etag\":{f},\"checked\":{d}}}\n", .{ json.fmtString(m.etag), m.checked }) catch return;
    util.writeFile(io, mp, text) catch {};
}

/// Seconds until the cache wants revalidating; 0 when it's due now.
pub fn dueIn(a: Allocator, io: Io, env: *const std.process.Environ.Map) i64 {
    const m = readMeta(a, io, env);
    if (m.checked == 0) return 0;
    return @max(0, m.checked + fresh_s - Io.Clock.real.now(io).toSeconds());
}

pub const RefreshError = error{ Offline, FetchFailed, InvalidRegistry, WriteFailed, OutOfMemory };

pub const Downloaded = enum { updated, unchanged };

/// Downloads oi's catalog (OI_MODELS_URL overrides) into the cache when it
/// changed. With `revalidate`, a cached catalog's ETag goes along and a 304
/// keeps it. Touches nothing in the kernel but its HTTP client, so it runs
/// on a job; the caller merges the new cache on the main thread.
pub fn download(k: *Kernel, a: Allocator, revalidate: bool) RefreshError!Downloaded {
    if (util.getenv(k.env, "OI_OFFLINE").len > 0) return error.Offline;
    var url = util.getenv(k.env, "OI_MODELS_URL");
    if (url.len == 0) url = catalog_url;
    const cache = try cachePath(a, k.env);
    const meta = readMeta(a, k.io, k.env);
    const conditional = [_]transport.Header{.{ .name = "if-none-match", .value = meta.etag }};
    const headers: []const transport.Header = if (revalidate and meta.etag.len > 0) &conditional else &.{};
    var res: transport.Fetched = undefined;
    var hops: u8 = 0;
    while (true) : (hops += 1) {
        res = transport.fetch(k, a, .{ .url = url, .headers = headers, .max_bytes = 64 << 20 }) catch return error.FetchFailed;
        if (res.status < 300 or res.status >= 400 or res.status == 304) break;
        if (hops == 3 or !(std.mem.startsWith(u8, res.location, "https://") or std.mem.startsWith(u8, res.location, "http://"))) return error.FetchFailed;
        url = res.location;
    }
    const now = Io.Clock.real.now(k.io).toSeconds();
    if (res.status == 304 and headers.len > 0) {
        writeMeta(a, k.io, k.env, .{ .etag = meta.etag, .checked = now });
        return .unchanged;
    }
    if (res.status != 200 or res.truncated) return error.FetchFailed;
    if (!isNonEmptyJsonObject(a, res.body)) return error.InvalidRegistry;
    // written aside and renamed in, so a cancelled or concurrent download
    // never leaves half a catalog behind
    var rnd: [8]u8 = undefined;
    k.io.random(&rnd);
    const tmp = try std.fmt.allocPrint(a, "{s}.{x}.tmp", .{ cache, rnd });
    const cwd = Io.Dir.cwd();
    util.writeFile(k.io, tmp, res.body) catch return error.WriteFailed;
    cwd.rename(tmp, cwd, cache, k.io) catch {
        cwd.deleteFile(k.io, tmp) catch {};
        return error.WriteFailed;
    };
    writeMeta(a, k.io, k.env, .{ .etag = res.etag, .checked = now });
    // the models.dev registry oi cached before it had its own catalog
    if (util.cacheHome(a, k.env)) |home| {
        if (util.join(a, &.{ home, "models.json" })) |old| cwd.deleteFile(k.io, old) catch {} else |_| {}
    } else |_| {}
    return .updated;
}

/// Downloads oi's catalog now and merges it (`oi models --refresh`, an
/// unknown model). Blocking: the main thread.
pub fn refresh(k: *Kernel) RefreshError!void {
    var scratch: std.heap.ArenaAllocator = .init(k.gpa);
    defer scratch.deinit();
    _ = try download(k, scratch.allocator(), false);
    k.reloadCatalog();
}

const builtin_snapshot =
    \\{
    \\ "anthropic": {"name":"Anthropic","api":"anthropic-messages","base_url":"https://api.anthropic.com/v1","env":["ANTHROPIC_API_KEY"],"models":{
    \\   "claude-opus-5-5":   {"name":"Claude Opus 5.5","context":1000000,"max_output":128000,"efforts":["low","medium","high","xhigh","max"],"temperature":false,"images":true,"pdf":true,"cost":{"input":4,"output":20,"cache_read":0.2,"cache_write":5},"fast":{"tier":"fast","factor":2}},
    \\   "claude-fable-5-2":  {"name":"Claude Fable 5.2","context":1000000,"max_output":128000,"efforts":["low","medium","high","xhigh","max"],"temperature":false,"images":true,"pdf":true,"cost":{"input":8,"output":40,"cache_read":0.2,"cache_write":10},"fast":{"tier":"fast","factor":2}},
    \\   "claude-sonnet-5-5": {"name":"Claude Sonnet 5.5","context":1000000,"max_output":128000,"efforts":["low","medium","high","xhigh","max"],"temperature":false,"images":true,"pdf":true,"cost":{"input":2,"output":10,"cache_read":0.1,"cache_write":2.5}},
    \\   "claude-haiku-5-5":  {"name":"Claude Haiku 5.5","context":1000000,"max_output":128000,"efforts":["low","medium","high","xhigh","max"],"temperature":false,"images":true,"pdf":true,"cost":{"input":0.1,"output":0.5,"cache_read":0.01,"cache_write":0.125}}}},
    \\ "openai": {"name":"OpenAI","api":"openai-responses","base_url":"https://api.openai.com/v1","env":["OPENAI_API_KEY"],"models":{
    \\   "gpt-6.2-sol":   {"name":"GPT-6.2 Sol","context":1050000,"max_output":128000,"efforts":["none","low","medium","high","xhigh","max"],"images":true,"pdf":true,"fast":{"tier":"priority","factor":2}},
    \\   "gpt-6.1-terra": {"name":"GPT-6.1 Terra","context":400000,"max_output":128000,"efforts":["none","low","medium","high","xhigh"],"images":true,"pdf":true,"fast":{"tier":"priority","factor":2}}}},
    \\ "google": {"name":"Google","api":"google-generative-ai","base_url":"https://generativelanguage.googleapis.com/v1beta","env":["GEMINI_API_KEY","GOOGLE_API_KEY","GOOGLE_GENERATIVE_AI_API_KEY"],"models":{
    \\   "gemini-pro-latest":   {"name":"Gemini Pro (latest)","context":1048576,"max_output":65536,"efforts":["low","medium","high"],"images":true,"pdf":true,"audio":true},
    \\   "gemini-flash-latest": {"name":"Gemini Flash (latest)","context":1048576,"max_output":65536,"efforts":["minimal","low","medium","high"],"images":true,"pdf":true,"audio":true}}},
    \\ "opencode": {"name":"OpenCode Zen","api":"openai-responses","base_url":"https://opencode.ai/inference/openai/v1","env":["OPENCODE_API_KEY"],"models":{
    \\   "claude-opus-5-5": {"name":"Claude Opus 5.5","context":1000000,"max_output":128000,"efforts":["low","medium","high","xhigh","max"],"temperature":false,"images":true,"pdf":true,"cost":{"input":4,"output":20,"cache_read":0.2,"cache_write":5},"fast":{"tier":"fast","factor":2},"api":"anthropic-messages","base_url":"https://opencode.ai/inference/anthropic/v1"}}},
    \\ "deepseek": {"name":"DeepSeek","api":"openai-completions","base_url":"https://api.deepseek.com","env":["DEEPSEEK_API_KEY"],"models":{
    \\   "deepseek-flash":  {"name":"DeepSeek V4.1 Flash","context":1000000,"max_output":384000,"efforts":["low","high","max"],"temperature":false,"images":true,"cost":{"input":0.3,"output":1.2,"cache_read":0.006}},
    \\   "deepseek-v4-pro": {"name":"DeepSeek V4 Pro","context":1000000,"max_output":384000,"efforts":["low","high","max"],"temperature":false,"cost":{"input":1.32,"output":3.96,"cache_read":0.044}}}},
    \\ "codex": {"name":"ChatGPT subscription (Codex)","api":"openai-responses","base_url":"https://chatgpt.com/backend-api/codex","models":{
    \\   "gpt-6.2-sol":   {"name":"GPT-6.2-Sol","context":500000,"max_output":128000,"efforts":["low","medium","high","xhigh","max"],"temperature":false,"images":true},
    \\   "gpt-6.2-astra": {"name":"GPT-6.2-Astra","context":272000,"max_output":128000,"efforts":["low","medium","high","xhigh","max"],"temperature":false,"images":true},
    \\   "gpt-6.1-terra": {"name":"GPT-6.1 Terra","context":500000,"max_output":128000,"efforts":["low","medium","high","xhigh","max"],"temperature":false,"images":true}}},
    \\ "grok": {"name":"Grok subscription","api":"openai-responses","base_url":"https://cli-chat-proxy.grok.com/v1","models":{
    \\   "grok-build": {"name":"Grok Build","context":256000,"max_output":64000,"reasoning":true,"images":true}}},
    \\ "claude": {"name":"Claude subscription (Claude Code)","api":"claude-code","models":{
    \\   "claude-opus-5-5":   {"name":"Claude Opus 5.5","context":1000000,"max_output":128000,"efforts":["low","medium","high","xhigh","max"],"temperature":false,"images":true,"pdf":true},
    \\   "claude-fable-5-2":  {"name":"Claude Fable 5.2","context":1000000,"max_output":128000,"efforts":["low","medium","high","xhigh","max"],"temperature":false,"images":true,"pdf":true},
    \\   "claude-sonnet-5-5": {"name":"Claude Sonnet 5.5","context":1000000,"max_output":128000,"efforts":["low","medium","high","xhigh","max"],"temperature":false,"images":true,"pdf":true},
    \\   "claude-haiku-5-5":  {"name":"Claude Haiku 5.5","context":1000000,"max_output":128000,"efforts":["low","medium","high","xhigh","max"],"temperature":false,"images":true,"pdf":true}}},
    \\ "openrouter": {"name":"OpenRouter","api":"openai-completions","base_url":"https://openrouter.ai/api/v1","env":["OPENROUTER_API_KEY"],"models":{}},
    \\ "ollama": {"name":"Ollama (local)","api":"openai-completions","base_url":"http://127.0.0.1:11434/v1","env":["OLLAMA_API_KEY"],"models":{}},
    \\ "lmstudio": {"name":"LM Studio (local)","api":"openai-completions","base_url":"http://127.0.0.1:1234/v1","env":["LMSTUDIO_API_KEY"],"models":{}}
    \\}
;

test "resolve and effort" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    var cat: Catalog = .{};
    cat.init(arena.allocator());
    const m = cat.resolve("claude-opus-5-5").?;
    try std.testing.expectEqualStrings("anthropic", m.provider);
    try std.testing.expectEqual(WireApi.anthropic_messages, m.api);
    try std.testing.expectEqualStrings("https://api.anthropic.com/v1", m.base_url);
    const z = cat.resolve("opencode/claude-opus-5-5").?;
    try std.testing.expectEqual(WireApi.anthropic_messages, z.api);
    try std.testing.expectEqualStrings("https://opencode.ai/inference/anthropic/v1", z.base_url);
    try std.testing.expectEqualStrings("high", m.effort("high"));
    try std.testing.expectEqualStrings("medium", (Model{ .provider = "x", .id = "y", .reasoning = true, .efforts = &.{ "low", "medium" } }).effort("high"));
    try std.testing.expect(cat.resolve("ollama/qwen") != null);
    try std.testing.expect(cat.resolve("nope/x") == null);
}
