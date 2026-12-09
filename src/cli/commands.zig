//! `oi <command>` subcommands that need an open kernel.

const std = @import("std");
const oi = @import("oi");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Kernel = oi.Kernel;
const util = oi.util;

/// What a subcommand gets: the kernel, a process-lifetime arena, its
/// arguments, and the -s/--session flag.
pub const Ctx = struct {
    k: *Kernel,
    arena: Allocator,
    rest: []const []const u8,
    session: []const u8 = "",

    pub fn io(c: Ctx) Io {
        return c.k.io;
    }
};

/// Buffered stdout for command output.
pub const Stdout = struct {
    buf: [8192]u8 = undefined,
    fw: Io.File.Writer = undefined,

    pub fn init(s: *Stdout, io: Io) *Io.Writer {
        s.fw = Io.File.stdout().writer(io, &s.buf);
        return &s.fw.interface;
    }
};

fn err(comptime fmt: []const u8, args: anytype) u8 {
    std.debug.print("oi: " ++ fmt ++ "\n", args);
    return 1;
}

pub fn sessions(c: Ctx) !u8 {
    const list = try c.k.store.listSessions(c.arena, 30);
    if (list.len == 0) {
        std.debug.print("no sessions yet\n", .{});
        return 0;
    }
    var so: Stdout = .{};
    const w = so.init(c.io());
    for (list) |s| {
        var day: [10]u8 = undefined;
        try w.print("{s}  {s}  {d: >4} events  {s: <40}  {s}\n", .{ s.id, formatDate(&day, s.created_ns), s.n_events, util.firstLine(s.title, 40), s.cwd });
    }
    try w.flush();
    return 0;
}

/// YYYY-MM-DD of a Unix-epoch nanosecond timestamp (UTC).
pub fn formatDate(buf: *[10]u8, ns: i64) []const u8 {
    const secs: u64 = @intCast(@max(@divTrunc(ns, std.time.ns_per_s), 0));
    const day = (std.time.epoch.EpochSeconds{ .secs = secs }).getEpochDay();
    const yd = day.calculateYearDay();
    const md = yd.calculateMonthDay();
    return std.fmt.bufPrint(buf, "{d:0>4}-{d:0>2}-{d:0>2}", .{ yd.year, md.month.numeric(), md.day_index + 1 }) catch "????-??-??";
}

/// The given session (id or prefix), or the most recent one.
pub fn resolveSession(c: Ctx, arg: []const u8) !?[]const u8 {
    if (arg.len > 0) {
        const info = try c.k.store.getSession(c.arena, arg) orelse return null;
        return info.id;
    }
    const list = try c.k.store.listSessions(c.arena, 1);
    return if (list.len > 0) list[0].id else null;
}

pub fn log(c: Ctx) !u8 {
    const arg = if (c.rest.len > 0) c.rest[0] else c.session;
    const sid = try resolveSession(c, arg) orelse return err("no such session", .{});
    var so: Stdout = .{};
    const w = so.init(c.io());
    oi.checkpoint.renderTree(c.k, c.arena, sid, w) catch |e| return err("{s}", .{@errorName(e)});
    try w.flush();
    return 0;
}

pub fn rewind(c: Ctx) !u8 {
    var target: []const u8 = "";
    var opts: oi.rewind.Options = .{};
    for (c.rest) |arg| {
        if (std.mem.eql(u8, arg, "--no-files")) {
            opts.files = false;
        } else if (std.mem.eql(u8, arg, "--force")) {
            opts.force = true;
        } else target = arg;
    }
    if (target.len == 0) {
        std.debug.print("usage: oi rewind <event-id> [-s session] [--no-files] [--force]\n", .{});
        return 2;
    }
    const ev = try c.k.store.getEvent(c.arena, target) orelse return err("no event {s}", .{target});
    if (c.session.len > 0) {
        const info = try c.k.store.getSession(c.arena, c.session);
        if (info == null or !std.mem.eql(u8, info.?.id, ev.session_id)) return err("that event belongs to another session", .{});
    }
    const res = oi.rewind.rewind(c.k, c.arena, ev.session_id, ev.id, opts) catch |e| return err("{s}", .{@errorName(e)});
    var so: Stdout = .{};
    const w = so.init(c.io());
    try w.print("session {s} head → {s} ({s})\n", .{ ev.session_id, oi.checkpoint.shortId(ev.id), ev.kind });
    if (res.summary.len > 0) try w.print("{s}\n", .{res.summary});
    try w.flush();
    return if (res.outcome.conflicts.len > 0 or res.outcome.failed.len > 0) 1 else 0;
}

pub fn checkpoint(c: Ctx) !u8 {
    const eql = std.mem.eql;
    if (c.rest.len < 2) {
        std.debug.print("usage: oi checkpoint export <session> [file] | oi checkpoint import <file>\n", .{});
        return 2;
    }
    var so: Stdout = .{};
    const w = so.init(c.io());
    if (eql(u8, c.rest[0], "export")) {
        const sid = try resolveSession(c, c.rest[1]) orelse return err("no such session", .{});
        const data = oi.checkpoint.exportSession(c.k, c.arena, sid) catch |e| return err("{s}", .{@errorName(e)});
        if (c.rest.len >= 3) {
            util.writeFile(c.io(), c.rest[2], data) catch |e| return err("write failed: {s}", .{@errorName(e)});
            std.debug.print("exported {s} → {s} ({d} bytes)\n", .{ sid, c.rest[2], data.len });
        } else try w.writeAll(data);
    } else if (eql(u8, c.rest[0], "import")) {
        const data = util.readFile(c.arena, c.io(), c.rest[1], 1 << 30) orelse return err("read failed: {s}", .{c.rest[1]});
        const sid = oi.checkpoint.importSession(c.k, c.arena, data, c.k.cfg.cwd) catch |e| switch (e) {
            error.SessionExists => return err("that session already exists in this store", .{}),
            error.NotACheckpoint => return err("not an oi checkpoint", .{}),
            else => return err("{s}", .{@errorName(e)}),
        };
        try w.print("imported {s} — resume with: oi -s {s}\n", .{ sid, sid });
    } else {
        std.debug.print("usage: oi checkpoint export|import ...\n", .{});
        return 2;
    }
    try w.flush();
    return 0;
}

pub fn serve(c: Ctx) !u8 {
    var opts: oi.serve.Options = .{ .models = serveModels };
    var allow: std.ArrayList([]const u8) = .empty;
    var i: usize = 0;
    while (i < c.rest.len) : (i += 1) {
        if (std.mem.eql(u8, c.rest[i], "--port") and i + 1 < c.rest.len) {
            opts.port = std.fmt.parseInt(u16, c.rest[i + 1], 10) catch return err("--port needs a number", .{});
            i += 1;
        } else if (std.mem.eql(u8, c.rest[i], "--web")) {
            opts.web = true;
        } else if (std.mem.eql(u8, c.rest[i], "--token")) {
            opts.require_token = true;
        } else if (std.mem.eql(u8, c.rest[i], "--host")) {
            // bare --host: every interface, like vite
            if (i + 1 < c.rest.len and !std.mem.startsWith(u8, c.rest[i + 1], "-")) {
                opts.host = c.rest[i + 1];
                i += 1;
            } else opts.host = "0.0.0.0";
        } else if (std.mem.eql(u8, c.rest[i], "--allow-host") and i + 1 < c.rest.len) {
            try allow.append(c.arena, c.rest[i + 1]);
            i += 1;
        }
    }
    opts.allow_hosts = allow.items;
    var diag: Kernel.Diagnostic = .{};
    oi.plane.start(c.k, &diag) catch return err("{s}", .{diag.message()});
    return oi.serve.run(c.k, opts);
}

/// GET /models for `oi serve`: the rows `oi models` shows by default
/// (providers with credentials, plus the default model's provider).
fn serveModels(k: *Kernel, a: Allocator) Allocator.Error![]const u8 {
    const rows = try modelRows(k, a, "", false, oi.secrets.keychainAccounts(a, k.io));
    var b: std.ArrayList(u8) = .empty;
    try b.print(a, "{{\"current\":{f},\"effort\":{f},\"fast\":{},\"models\":[", .{ oi.json.fmtString(try k.model.ref(a)), oi.json.fmtString(k.cfg.effort), k.cfg.fast });
    for (rows, 0..) |r, n| {
        const pname = if (k.catalog.providers.get(r.m.provider)) |p| p.name else r.m.provider;
        try b.print(a, "{s}{{\"id\":{f},\"name\":{f},\"provider\":{f},\"provider_name\":{f},\"connected\":{},", .{
            if (n > 0) "," else "", oi.json.fmtString(r.ref), oi.json.fmtString(r.m.name), oi.json.fmtString(r.m.provider), oi.json.fmtString(pname), r.cred,
        });
        try oi.serve.modelCaps(&b, a, r.m);
        try b.append(a, '}');
    }
    try b.appendSlice(a, "]}");
    return b.items;
}

pub fn replay(c: Ctx) !u8 {
    if (c.rest.len < 1) {
        std.debug.print("usage: oi replay <session> [--plugin a.js ...] [--vs b.js ...] [--deep]\n", .{});
        return 2;
    }
    const sid = try resolveSession(c, c.rest[0]) orelse return err("no such session", .{});
    var a: std.ArrayList([]const u8) = .empty;
    var b: std.ArrayList([]const u8) = .empty;
    var has_vs = false;
    var deep = false;
    var i: usize = 1;
    while (i < c.rest.len) : (i += 1) {
        if (std.mem.eql(u8, c.rest[i], "--deep")) {
            deep = true;
        } else if (std.mem.eql(u8, c.rest[i], "--plugin")) {
            if (i + 1 < c.rest.len) try a.append(c.arena, c.rest[i + 1]);
            i += 1;
        } else if (std.mem.eql(u8, c.rest[i], "--vs")) {
            has_vs = true;
            if (i + 1 < c.rest.len) try b.append(c.arena, c.rest[i + 1]);
            i += 1;
        }
    }
    return oi.replay.main(c.k, c.arena, sid, a.items, b.items, has_vs, deep);
}

// ---- doctor -------------------------------------------------------------------------

extern "c" fn JS_GetVersion() [*:0]const u8;

/// "3h12m", "2d4h", "45s".
pub fn formatAge(buf: []u8, secs_in: i64) []const u8 {
    const secs: u64 = @intCast(@max(secs_in, 0));
    const d = secs / 86400;
    const h = secs % 86400 / 3600;
    const m = secs % 3600 / 60;
    return (if (d > 0)
        std.fmt.bufPrint(buf, "{d}d{d}h", .{ d, h })
    else if (h > 0)
        std.fmt.bufPrint(buf, "{d}h{d}m", .{ h, m })
    else if (m > 0)
        std.fmt.bufPrint(buf, "{d}m{d}s", .{ m, secs % 60 })
    else
        std.fmt.bufPrint(buf, "{d}s", .{secs})) catch "?";
}

pub fn doctor(c: Ctx) !u8 {
    const k = c.k;
    var so: Stdout = .{};
    const w = so.init(c.io());
    var sb: [128]u8 = undefined;
    try w.print("oi          {s}\n", .{oi.version});
    try w.print("binary      {s}\n", .{k.self_exe});
    try w.print("quickjs-ng  {s}\n", .{std.mem.span(JS_GetVersion())});
    try w.print("sqlite      {s}\n", .{oi.sqlite.version()});
    try w.print("store       {s}\n", .{k.cfg.db_path});
    try w.print("shell       {s}\n", .{try oi.platform.shellPath(c.arena, c.io(), k.env)});
    try w.print("sandbox     {s} (mode {s}, network {s})\n", .{ oi.sandbox.describe(&sb), @tagName(k.cfg.sandbox), if (k.cfg.network) "on" else "off" });
    try w.print("permission  {s}\n", .{k.cfg.mode.name()});
    const m = k.model;
    try w.print("model       {s} · {s} · effort {s}\n", .{ k.cfg.model, m.api.name(), if (m.reasoning) m.effort(k.cfg.effort) else "n/a" });
    try w.print("endpoint    {s}\n", .{m.base_url});
    var msg: []const u8 = "";
    if (oi.llm.credential(k, c.arena, m, &msg)) |cred| {
        try w.print("credential  {s}\n", .{cred.source});
    } else |_| try w.print("credential  missing: {s}\n", .{msg});
    var n: usize = 0;
    for (k.catalog.providers.values()) |p| n += p.models.count();
    var ab: [32]u8 = undefined;
    const where = if (oi.catalog.cacheAgeSeconds(c.arena, c.io(), k.env)) |age|
        try std.fmt.allocPrint(c.arena, "catalog cache, {s} old", .{formatAge(&ab, age)})
    else
        "built-in only; `oi models --refresh` for the full catalog";
    try w.print("catalog     {d} models in {d} providers ({s})\n", .{ n, k.catalog.providers.count(), where });
    try w.writeAll("keys found ");
    var any_key = false;
    for ([_][]const u8{ "anthropic", "openai", "google", "opencode", "openrouter", "xai", "groq", "deepseek", "mistral" }) |pid| {
        const p = k.catalog.get(pid) orelse continue;
        for (p.env) |e| {
            if (util.getenv(k.env, e).len > 0) {
                try w.print(" {s}({s})", .{ pid, e });
                any_key = true;
                break;
            }
        }
    }
    try w.writeAll(if (any_key) "\n" else " none in env\n");
    const accounts = oi.secrets.keychainAccounts(c.arena, c.io());
    try w.writeAll("logins     ");
    var any_login = false;
    for (oi.subscription.all) |kind| if (oi.subscription.signedIn(c.arena, c.io(), kind, accounts)) {
        try w.print(" {s}", .{kind.info().id});
        any_login = true;
    };
    try w.writeAll(if (any_login) "\n" else " none (`oi login codex|grok`)\n");
    try w.print("claude code {s}\n", .{oi.claude_code.executable(c.arena, c.io(), k.env) orelse "not found (claude/<model> needs it)"});
    try w.print("secrets     {d} value(s) tracked for redaction\n", .{k.secrets.items.items.len});
    try oi.skills.doctor(k, w);
    try oi.plane.doctor(k, w);
    try w.flush();
    return 0;
}

// ---- secret -------------------------------------------------------------------------

/// `oi secret set <name>`: the value comes from stdin. Needs no kernel.
pub fn secret(arena: Allocator, io: Io, rest: []const []const u8) u8 {
    if (rest.len != 2 or !std.mem.eql(u8, rest[0], "set")) {
        std.debug.print("usage: oi secret set <name>   (value is read from stdin)\n", .{});
        return 2;
    }
    var buf: [4096]u8 = undefined;
    var r = Io.File.stdin().readerStreaming(io, &buf);
    const data = r.interface.allocRemaining(arena, .limited(1 << 20)) catch return err("could not read stdin", .{});
    const v = std.mem.trimEnd(u8, data, "\r\n");
    if (v.len == 0) return err("empty secret", .{});
    if (!oi.secrets.keychainSet(arena, io, rest[1], v)) return err("could not store the secret: the OS keychain refused it and the fallback file is not writable", .{});
    std.debug.print("stored {s} in {s}\n", .{ rest[1], oi.secrets.storeOf(arena, io, rest[1]) });
    return 0;
}

// ---- models and providers -----------------------------------------------------------

pub const ProviderStatus = struct {
    connected: bool = false,
    /// Where the credential comes from, or why none is needed.
    how: []const u8 = "",
};

fn contains(list: []const []const u8, s: []const u8) bool {
    for (list) |x| if (std.mem.eql(u8, x, s)) return true;
    return false;
}

/// How a provider authenticates right now, in llm.credential's order.
/// `keyed` lists keychain accounts (secrets.keychainAccounts); on macOS it
/// is empty, so keychain keys show up only once checked by name.
pub fn providerStatus(a: Allocator, env: *const std.process.Environ.Map, p: *const oi.catalog.Provider, keyed: []const []const u8) ProviderStatus {
    if (p.api == .claude_code) {
        if (oi.claude_code.installed(env)) return .{ .connected = true, .how = "Claude Code's sign-in" };
        return .{ .how = "Claude plan · install Claude Code, then `oi login claude`" };
    }
    if (oi.subscription.Kind.of(p.id)) |kind| {
        if (contains(keyed, kind.item())) return .{ .connected = true, .how = std.fmt.allocPrint(a, "oi login {s}", .{kind.info().id}) catch "oi login" };
        return .{ .how = std.fmt.allocPrint(a, "{s} plan · enter to sign in", .{kind.info().plans}) catch "" };
    }
    if (p.api_key.env.len > 0) {
        if (util.getenv(env, p.api_key.env).len > 0) return .{ .connected = true, .how = p.api_key.env };
        return .{ .how = std.fmt.allocPrint(a, "config expects ${s}", .{p.api_key.env}) catch "" };
    }
    if (p.api_key.keychain.len > 0 and contains(keyed, p.api_key.keychain)) return .{ .connected = true, .how = "stored key" };
    if (std.mem.eql(u8, p.id, "anthropic") and util.getenv(env, "ANTHROPIC_AUTH_TOKEN").len > 0) return .{ .connected = true, .how = "ANTHROPIC_AUTH_TOKEN" };
    for (p.env) |e| if (util.getenv(env, e).len > 0) return .{ .connected = true, .how = e };
    if (contains(keyed, p.id)) return .{ .connected = true, .how = "stored key" };
    const opencode = std.mem.eql(u8, p.id, "opencode");
    if (!opencode and oi.llm.isLocalUrl(p.base_url)) return .{ .connected = true, .how = "local, no key needed" };
    if (opencode) return .{ .how = "free models work without a key" };
    return .{};
}

/// Non-allocating check of whether a provider currently has credentials.
pub fn isProviderConnected(env: *const std.process.Environ.Map, p: *const oi.catalog.Provider, keyed: []const []const u8) bool {
    if (p.api == .claude_code) return oi.claude_code.installed(env);
    if (oi.subscription.Kind.of(p.id)) |kind| return contains(keyed, kind.item());
    if (p.api_key.env.len > 0) return util.getenv(env, p.api_key.env).len > 0;
    if (p.api_key.keychain.len > 0 and contains(keyed, p.api_key.keychain)) return true;
    if (std.mem.eql(u8, p.id, "anthropic") and util.getenv(env, "ANTHROPIC_AUTH_TOKEN").len > 0) return true;
    for (p.env) |e| if (util.getenv(env, e).len > 0) return true;
    if (contains(keyed, p.id)) return true;
    const opencode = std.mem.eql(u8, p.id, "opencode");
    return !opencode and oi.llm.isLocalUrl(p.base_url);
}

/// First-party providers and the main gateways first, then everything else.
pub fn providerRank(pid: []const u8) u8 {
    const ranks = [_]struct { []const u8, u8 }{
        .{ "anthropic", 0 }, .{ "openai", 1 }, .{ "google", 2 }, .{ "opencode", 3 }, .{ "openrouter", 4 },
        .{ "codex", 3 },     .{ "grok", 3 },   .{ "claude", 3 }, .{ "xai", 5 },      .{ "mistral", 5 },
        .{ "deepseek", 5 },  .{ "groq", 5 },   .{ "ollama", 6 }, .{ "lmstudio", 6 },
    };
    for (ranks) |r| if (std.mem.eql(u8, r[0], pid)) return r[1];
    return 10;
}

pub const ModelRow = struct {
    ref: []const u8,
    m: oi.catalog.Model,
    cred: bool,
};

/// Catalog models matching `query` (lower case), first-party providers
/// first. With no query and !all, only providers with a credential (and
/// the current one) are listed.
pub fn modelRows(k: *Kernel, a: Allocator, query: []const u8, all: bool, keyed: []const []const u8) Allocator.Error![]ModelRow {
    var rows: std.ArrayList(ModelRow) = .empty;
    var ref_buf: [256]u8 = undefined;
    for (k.catalog.providers.values()) |p| {
        const has_cred = isProviderConnected(k.env, p, keyed);
        if (query.len == 0 and !all and !has_cred and !std.mem.eql(u8, p.id, k.model.provider)) continue;
        for (p.models.values()) |m| {
            if (m.api == .unsupported) continue;
            if (query.len > 0) {
                const ref_tmp = std.fmt.bufPrint(&ref_buf, "{s}/{s}", .{ p.id, m.id }) catch null;
                if (ref_tmp) |rt| {
                    if (std.ascii.findIgnoreCase(rt, query) == null and std.ascii.findIgnoreCase(m.name, query) == null) continue;
                } else {
                    const tmp = try std.fmt.allocPrint(a, "{s}/{s}", .{ p.id, m.id });
                    if (std.ascii.findIgnoreCase(tmp, query) == null and std.ascii.findIgnoreCase(m.name, query) == null) continue;
                    try rows.append(a, .{ .ref = tmp, .m = m, .cred = has_cred });
                    continue;
                }
            }
            const ref = try std.fmt.allocPrint(a, "{s}/{s}", .{ p.id, m.id });
            try rows.append(a, .{ .ref = ref, .m = m, .cred = has_cred });
        }
    }
    std.mem.sort(ModelRow, rows.items, {}, struct {
        fn less(_: void, x: ModelRow, y: ModelRow) bool {
            const rx = providerRank(x.m.provider);
            const ry = providerRank(y.m.provider);
            if (rx != ry) return rx < ry;
            return std.mem.order(u8, x.ref, y.ref) == .lt;
        }
    }.less);
    return rows.items;
}

fn refreshError(e: oi.catalog.RefreshError) []const u8 {
    return switch (e) {
        error.Offline => "OI_OFFLINE is set",
        error.FetchFailed => "download failed",
        error.InvalidRegistry => "the registry is not valid JSON",
        error.WriteFailed => "cannot write the cache",
        error.OutOfMemory => "out of memory",
    };
}

pub fn models(c: Ctx) !u8 {
    const k = c.k;
    var query: []const u8 = "";
    var refresh = false;
    var all = false;
    for (c.rest) |a| {
        if (std.mem.eql(u8, a, "--refresh")) {
            refresh = true;
        } else if (std.mem.eql(u8, a, "--all")) {
            all = true;
        } else query = try std.ascii.allocLowerString(c.arena, a);
    }
    // load cached catalog from disk before deciding whether a network refresh is needed
    if (!refresh) k.ensureCatalogLoaded();
    // no cache yet: the full list is what `oi models` is for
    if (refresh or !k.catalog.loaded) {
        if (oi.catalog.refresh(k)) |_| {
            if (refresh) std.debug.print("refreshed the model catalog → {s}\n", .{try oi.catalog.cachePath(c.arena, k.env)});
        } else |e| {
            std.debug.print("oi: could not refresh the model registry: {s}\n", .{refreshError(e)});
            if (refresh) return 1;
        }
    }
    // the model lists of signed-in subscriptions
    if (refresh and oi.util.getenv(k.env, "OI_OFFLINE").len == 0) oi.subscription.refreshModels(k, c.arena);
    const rows = try modelRows(k, c.arena, query, all, oi.secrets.keychainAccounts(c.arena, c.io()));
    if (rows.len == 0) {
        std.debug.print("no models match (providers with a key in the environment are shown by default; --all for everything)\n", .{});
        return 1;
    }
    var so: Stdout = .{};
    const w = so.init(c.io());
    try w.print("{s: <46} {s: <20} {s: >8} {s: >8} {s: >16}  {s}\n", .{ "MODEL", "API", "CONTEXT", "MAX OUT", "$/MTok in/out", "" });
    for (rows) |r| {
        var cb: [48]u8 = undefined;
        const cost = if (r.m.cost.input > 0 or r.m.cost.output > 0) std.fmt.bufPrint(&cb, "{d:.2}/{d:.2}", .{ r.m.cost.input, r.m.cost.output }) catch "-" else "-";
        var b1: [16]u8 = undefined;
        var b2: [16]u8 = undefined;
        try w.print("{s: <46} {s: <20} {s: >8} {s: >8} {s: >16}  {s}{s}{s}{s}\n", .{
            r.ref,
            r.m.api.name(),
            util.humanTokens(&b1, r.m.context_window),
            util.humanTokens(&b2, r.m.max_output),
            cost,
            if (r.m.reasoning) "reasoning " else "",
            if (r.m.images) "images " else "",
            if (r.cred) "" else if (r.m.api == .claude_code) "(Claude Code not found)" else if (oi.subscription.Kind.of(r.m.provider) != null) "(not signed in)" else "(no key)",
            if (std.mem.eql(u8, r.ref, k.cfg.model)) " ← current" else "",
        });
    }
    try w.flush();
    if (!all and query.len == 0) std.debug.print("\x1b[2m(showing providers with credentials; `oi models <query>` searches everything, --all lists all)\x1b[0m\n", .{});
    return 0;
}
