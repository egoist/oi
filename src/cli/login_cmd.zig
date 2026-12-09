//! `oi login`, `oi logout` and `oi usage`: subscription sign-ins.

const std = @import("std");
const oi = @import("oi");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Kernel = oi.Kernel;
const sub = oi.subscription;

const usage_text =
    \\usage:
    \\  oi login codex [--device] sign in with a ChatGPT plan (Plus, Pro, Business, Enterprise, Edu)
    \\  oi login grok [--device]  sign in with a SuperGrok or X Premium plan
    \\  oi login claude           sign in to Claude Code with a Claude plan (runs `claude auth login`)
    \\  oi login                  show which subscriptions are signed in
    \\  oi logout <codex|grok>    sign out and revoke the stored tokens
    \\  oi logout claude          sign out of Claude Code (runs `claude auth logout`)
    \\  oi usage [codex] [--json] show the plan's usage limits
    \\
    \\A browser opens to sign in (OI_NO_BROWSER=1 only prints the URL). Pass --device on
    \\headless or remote machines to print a code to enter on another device instead of
    \\using a loopback redirect. The tokens are stored in the OS keychain; models are then
    \\available as codex/<model> and grok/<model>. Claude models (claude/<model>) run through
    \\your installed Claude Code, which keeps its own sign-in: oi never reads it.
    \\
;

fn bad() u8 {
    std.debug.print("{s}", .{usage_text});
    return 2;
}

fn isHelp(s: []const u8) bool {
    return std.mem.eql(u8, s, "help") or std.mem.eql(u8, s, "-h") or std.mem.eql(u8, s, "--help");
}

pub fn login(k: *Kernel, a: Allocator, rest: []const []const u8) u8 {
    var buf: [4096]u8 = undefined;
    var out = Io.File.stdout().writer(k.io, &buf);
    const w = &out.interface;
    defer w.flush() catch {};
    var kind: ?sub.Kind = null;
    var device = false;
    for (rest) |arg| {
        if (isHelp(arg)) {
            w.writeAll(usage_text) catch {};
            return 0;
        } else if (std.mem.eql(u8, arg, "--device")) {
            device = true;
        } else if (std.mem.eql(u8, arg, "claude")) {
            return claudeLogin(k, a, w);
        } else if (sub.Kind.parse(arg)) |kd| {
            kind = kd;
        } else {
            std.debug.print("oi login: unknown subscription \"{s}\" (codex, grok or claude)\n", .{arg});
            return 2;
        }
    }
    const kd = kind orelse {
        if (device) {
            std.debug.print("oi login: --device requires a subscription (codex or grok)\n", .{});
            return 2;
        }
        status(k, a, w);
        return 0;
    };
    const inf = kd.info();
    const got = if (device) sub.loginDevice(k, a, kd, w) else browser(k, a, kd, w);
    const l = switch (got) {
        .ok => |l| l,
        .err => |e| {
            w.flush() catch {};
            std.debug.print("oi: {s} sign-in failed: {s}\n", .{ inf.name, e });
            return 1;
        },
    };
    const who = l.describe(a);
    w.print("Signed in to {s}{s}{s}{s}.\n", .{ inf.name, if (who.len > 0) " (" else "", who, if (who.len > 0) ")" else "" }) catch {};
    // the model list was fetched into the cache: merge it to show it
    sub.loadModels(&k.catalog, k.arena.allocator(), k.io, k.env);
    if (k.catalog.get(inf.id)) |p| if (p.models.count() > 0) {
        w.writeAll("Models:") catch {};
        for (p.models.keys()) |id| w.print(" {s}/{s}", .{ inf.id, id }) catch {};
        w.print("\nUse one with `oi -m {s}/{s}`, or /model {s}/ in the UI.\n", .{ inf.id, p.models.keys()[0], inf.id }) catch {};
    };
    return 0;
}

fn browser(k: *Kernel, a: Allocator, kind: sub.Kind, w: *Io.Writer) oi.oauth.Outcome(sub.Login) {
    const p = switch (sub.begin(k, kind)) {
        .ok => |p| p,
        .err => |e| return .{ .err = e },
    };
    defer p.destroy(k.io);
    w.print("Open this URL to sign in to {s}:\n\n  {s}\n\nWaiting for the browser to redirect to {s} ...\n", .{ kind.info().name, p.url, p.redirect_uri }) catch {};
    w.flush() catch {};
    if (oi.util.getenv(k.env, "OI_NO_BROWSER").len == 0) oi.oauth.openBrowser(k.io, p.url);
    return sub.finish(k, a, p);
}

/// `oi login claude`: Claude Code's own sign-in, which keeps the
/// credential to itself.
fn claudeLogin(k: *Kernel, a: Allocator, w: *Io.Writer) u8 {
    const exe = oi.claude_code.executable(a, k.io, k.env) orelse {
        std.debug.print("oi: {s}\n", .{oi.claude_code.not_installed});
        return 1;
    };
    w.print("Running `{s} auth login`; Claude Code keeps the sign-in, oi never reads it.\n", .{exe}) catch {};
    w.flush() catch {};
    const code = runClaude(k, exe, "login");
    if (code != 0) return code;
    if (k.catalog.get("claude")) |p| if (p.models.count() > 0) {
        w.writeAll("Models:") catch {};
        for (p.models.keys()) |id| w.print(" claude/{s}", .{id}) catch {};
        w.print("\nUse one with `oi -m claude/{s}`, or /model claude/ in the UI.\n", .{p.models.keys()[0]}) catch {};
    };
    return 0;
}

/// Runs `claude auth <cmd>` on this terminal; its exit code.
fn runClaude(k: *Kernel, exe: []const u8, cmd: []const u8) u8 {
    var child = std.process.spawn(k.io, .{
        .argv = &.{ exe, "auth", cmd },
        .environ_map = oi.platform.inherited_env,
        .stdin = .inherit,
        .stdout = .inherit,
        .stderr = .inherit,
    }) catch |e| {
        std.debug.print("oi: cannot run {s}: {s}\n", .{ exe, @errorName(e) });
        return 1;
    };
    const term = child.wait(k.io) catch return 1;
    return switch (term) {
        .exited => |c| c,
        else => 1,
    };
}

/// The claude line of `oi login`, from `claude auth status`.
fn claudeStatus(k: *Kernel, a: Allocator, w: *Io.Writer) void {
    const exe = oi.claude_code.executable(a, k.io, k.env) orelse {
        w.writeAll("claude not installed · Claude Code signs in to a Claude plan (https://claude.com/claude-code)\n") catch {};
        return;
    };
    const r = std.process.run(a, k.io, .{
        .argv = &.{ exe, "auth", "status" },
        .environ_map = oi.platform.inherited_env,
        .timeout = .{ .duration = .{ .raw = .fromMilliseconds(15_000), .clock = .awake } },
    }) catch {
        w.print("claude `{s} auth status` failed\n", .{exe}) catch {};
        return;
    };
    const v = oi.json.parseOrNull(a, r.stdout) orelse {
        w.print("claude {s}\n", .{oi.util.firstLine(oi.util.trimSpace(r.stdout), 200)}) catch {};
        return;
    };
    if (!oi.json.boolean(v, "loggedIn")) {
        w.writeAll("claude not signed in · `oi login claude` (Claude Code's own sign-in)\n") catch {};
        return;
    }
    w.writeAll("claude signed in to Claude Code") catch {};
    for ([_][]const u8{ "authMethod", "subscriptionType", "email" }) |key| {
        const s = oi.json.str(v, key);
        if (s.len > 0) w.print(" · {s}", .{s}) catch {};
    }
    w.writeAll("\n") catch {};
}

/// One line per subscription.
fn status(k: *Kernel, a: Allocator, w: *Io.Writer) void {
    const now = oi.oauth.nowS(k.io);
    for (sub.all) |kind| {
        const inf = kind.info();
        if (sub.load(a, k.io, kind)) |l| {
            const who = l.describe(a);
            var b: [32]u8 = undefined;
            const left = if (l.expires_at == 0) "" else if (l.expires_at <= now) " · token expired, refreshes on use" else std.fmt.allocPrint(a, " · token valid for {s}", .{@import("commands.zig").formatAge(&b, l.expires_at - now)}) catch "";
            w.print("{s: <6} signed in to {s}{s}{s}{s}\n", .{ inf.id, inf.name, if (who.len > 0) " · " else "", who, left }) catch {};
        } else w.print("{s: <6} not signed in · `oi login {s}` ({s})\n", .{ inf.id, inf.id, inf.plans }) catch {};
    }
    claudeStatus(k, a, w);
}

pub fn logout(k: *Kernel, a: Allocator, rest: []const []const u8) u8 {
    if (rest.len != 1 or isHelp(rest[0])) return bad();
    if (std.mem.eql(u8, rest[0], "claude")) {
        const exe = oi.claude_code.executable(a, k.io, k.env) orelse {
            std.debug.print("oi: {s}\n", .{oi.claude_code.not_installed});
            return 1;
        };
        return runClaude(k, exe, "logout");
    }
    const kind = sub.Kind.parse(rest[0]) orelse {
        std.debug.print("oi logout: unknown subscription \"{s}\" (codex, grok or claude)\n", .{rest[0]});
        return 2;
    };
    if (!sub.logout(k, a, kind)) {
        std.debug.print("not signed in to {s}\n", .{kind.info().name});
        return 1;
    }
    std.debug.print("signed out of {s}\n", .{kind.info().name});
    return 0;
}

pub fn usage(k: *Kernel, a: Allocator, rest: []const []const u8) u8 {
    var buf: [4096]u8 = undefined;
    var out = Io.File.stdout().writer(k.io, &buf);
    const w = &out.interface;
    defer w.flush() catch {};
    var raw = false;
    var kind: ?sub.Kind = null;
    for (rest) |arg| {
        if (isHelp(arg)) return bad();
        if (std.mem.eql(u8, arg, "--json")) {
            raw = true;
        } else kind = sub.Kind.parse(arg) orelse return bad();
    }
    // the current model's subscription, else the first one signed in
    if (kind == null) kind = sub.Kind.of(k.model.provider);
    if (kind == null) for (sub.all) |kd| if (sub.load(a, k.io, kd) != null) {
        kind = kd;
        break;
    };
    const kd = kind orelse {
        std.debug.print("oi: not signed in to a subscription (`oi login codex` or `oi login grok`)\n", .{});
        return 1;
    };
    if (sub.usage(k, a, kd, w, raw)) |e| {
        w.flush() catch {};
        std.debug.print("oi: {s}\n", .{e});
        return 1;
    }
    return 0;
}
