//! The interactive session shared by the line mode and the full-screen UI:
//! the slash-command registry with its argument pickers, fuzzy matching,
//! and running a command against the kernel.

const std = @import("std");
const builtin = @import("builtin");
const oi = @import("oi");
const commands = @import("commands.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Kernel = oi.Kernel;
const util = oi.util;
const json = oi.json;
const checkpoint = oi.checkpoint;
const PermissionMode = oi.config.PermissionMode;

/// The kernel whose turn Ctrl+C cancels, and whether one is running (read
/// by the signal handler).
pub var kernel: ?*Kernel = null;
pub var busy: std.atomic.Value(bool) = .init(false);

/// SIGINT: cancels a running turn; false means the process should exit.
pub fn sigintCancels() bool {
    if (kernel) |k| if (busy.load(.seq_cst)) {
        k.requestCancel();
        return true;
    };
    return false;
}

pub const Choice = struct {
    label: []const u8,
    desc: []const u8 = "",
    current: bool = false,
};

pub const ChoicesFn = *const fn (s: *Session, a: Allocator, query: []const u8) Allocator.Error![]Choice;

pub const Command = struct {
    name: []const u8,
    aliases: []const []const u8 = &.{},
    args: []const u8 = "",
    desc: []const u8,
    /// Header of the argument picker.
    noun: []const u8 = "",
    /// Argument picker entries. `query` is what follows the command, so
    /// sources that are large by default (the model catalog) can widen with it.
    choices: ?ChoicesFn = null,
};

pub const list = [_]Command{
    .{ .name = "help", .desc = "Show commands and keyboard shortcuts" },
    .{ .name = "new", .aliases = &.{"clear"}, .desc = "Start a fresh session" },
    .{ .name = "resume", .args = "[session]", .desc = "Resume a session from this directory", .noun = "Sessions", .choices = sessionChoices },
    .{ .name = "provider", .args = "[provider]", .desc = "Choose a provider and connect it with an API key", .noun = "Providers", .choices = providerChoices },
    .{ .name = "login", .args = "[codex|grok|claude]", .desc = "Sign in with a ChatGPT, SuperGrok or Claude subscription", .noun = "Subscriptions", .choices = loginChoices },
    .{ .name = "logout", .args = "[provider]", .desc = "Sign out of a subscription, or remove a provider's stored key", .noun = "Sign-ins and stored keys", .choices = logoutChoices },
    .{ .name = "usage", .args = "[codex]", .desc = "Show your subscription's usage limits" },
    .{ .name = "model", .args = "[provider/model]", .desc = "Choose a model, or pass provider/model", .noun = "Models", .choices = modelChoices },
    .{ .name = "effort", .args = "[level]", .desc = "Set the reasoning effort for the current model", .noun = "Effort levels", .choices = effortChoices },
    .{ .name = "fast", .args = "[on|off]", .desc = "Toggle fast mode: faster output at premium pricing, where the model has it" },
    .{ .name = "mode", .args = "[ask|auto|yolo|read-only]", .desc = "Set the permission mode", .noun = "Permission modes", .choices = modeChoices },
    .{ .name = "status", .aliases = &.{"session"}, .desc = "Show the session, model, permissions and sandbox" },
    .{ .name = "tree", .desc = "Show this session's event tree" },
    .{ .name = "rewind", .args = "<event>", .desc = "Move the head back; the next message branches from there", .noun = "Events", .choices = eventChoices },
    .{ .name = "tools", .desc = "List the tools the model can see right now" },
    .{ .name = "plugins", .desc = "List loaded plugins" },
    .{ .name = "agents", .args = "[stop <id|all>]", .desc = "List sub-agent types and this session's sub-agents, or stop running ones" },
    .{ .name = "reload", .desc = "Hot-reload plugins, agent profiles, commands and skills" },
    .{ .name = "shells", .args = "[kill <id>]", .desc = "List background shells, or stop one" },
    .{ .name = "skills", .desc = "List installed skills (run one with /<name>)" },
    .{ .name = "exit", .aliases = &.{"quit"}, .desc = "Exit oi" },
};

pub fn find(name: []const u8) ?*const Command {
    for (&list) |*c| {
        if (std.mem.eql(u8, c.name, name)) return c;
        for (c.aliases) |a| if (std.mem.eql(u8, a, name)) return c;
    }
    return null;
}

/// A slash command the kernel expands (custom commands, skills, /compact,
/// MCP prompts): sent to the agent as a prompt.
pub fn isKernelCommand(k: *Kernel, line: []const u8) bool {
    const sp = oi.commands.split(line);
    if (sp.name.len == 0) return false;
    return oi.commands.isBuiltin(sp.name) or k.commands.find(sp.name) != null or
        k.skills.find(sp.name) != null or (std.mem.startsWith(u8, sp.name, "mcp__") and k.ext != null);
}

pub fn is(c: ?*const Command, name: []const u8) bool {
    return if (c) |cc| std.mem.eql(u8, cc.name, name) else false;
}

pub const help_keys =
    \\
    \\  enter              send · alt+enter, ctrl+j, or \ then enter for a newline
    \\  /                  command menu: type to filter, ↑↓ move, tab complete, enter run
    \\  ↑ ↓                move between lines, then through earlier prompts
    \\  pgup pgdn, wheel   scroll the conversation          ctrl+o   full tool output and thinking
    \\  shift+tab          cycle the permission mode: ask → auto → read-only
    \\  ctrl+c             clear the draft · cancel a running turn · twice to exit
    \\  esc esc            clear the draft, or cancel a running turn
    \\  ctrl+d             exit             ctrl+l   redraw             ctrl+z   suspend
    \\  typing during a turn queues the prompt for when it ends
;

fn effortDesc(level: []const u8) []const u8 {
    const descs = [_]struct { []const u8, []const u8 }{
        .{ "none", "No reasoning" },           .{ "minimal", "Barely any reasoning" },
        .{ "low", "Fast, light reasoning" },   .{ "medium", "Balanced" },
        .{ "high", "Thorough (oi default)" },  .{ "xhigh", "More thorough, slower" },
        .{ "max", "Most reasoning, slowest" },
    };
    for (descs) |d| if (std.mem.eql(u8, d[0], level)) return d[1];
    return "";
}

/// `~/...` for paths under the home directory.
pub fn homePath(a: Allocator, env: *const std.process.Environ.Map, p: []const u8) []const u8 {
    const home = util.homeDir(env);
    if (home.len > 0 and std.mem.startsWith(u8, p, home)) return std.fmt.allocPrint(a, "~{s}", .{p[home.len..]}) catch p;
    return p;
}

// ---- the session ----------------------------------------------------------------------

/// State the commands share across a session.
pub const Session = struct {
    k: *Kernel,
    /// The current session ("" = created by the first message); kernel arena.
    sid: []const u8 = "",
    /// Set by /provider when a key must be entered.
    need_key: []const u8 = "",
    /// Set by a command to open the composer with this draft, e.g. /provider
    /// leaves "/model <provider>/" so the model picker shows that provider.
    next_draft: []const u8 = "",
    keyed: []const []const u8 = &.{},
    keyed_arena: ?std.heap.ArenaAllocator = null,
    keyed_at: i64 = 0,
    /// MCP prompts as menu entries (label = command name, `current` = takes
    /// arguments); kernel arena. Listed on demand.
    mcp_commands: []Choice = &.{},
    mcp_state: enum { idle, fetching, done } = .idle,
    /// A /login waiting for the browser.
    login_pending: ?*oi.subscription.Pending = null,

    /// Lists MCP prompts for the command menu (asynchronously).
    pub fn fetchMcpCommands(s: *Session) void {
        const e = s.k.ext orelse {
            s.mcp_state = .done;
            return;
        };
        s.mcp_state = .fetching;
        e.vtable.list_commands(e.ptr, .{ .cwd = s.k.cfg.cwd }, .init(s, struct {
            fn done(ss: *Session, k: *Kernel, r: Kernel.Result) void {
                ss.mcp_state = .done;
                const a = k.arena.allocator();
                const v = json.parseOrNull(a, r.text) orelse return;
                var out: std.ArrayList(Choice) = .empty;
                for (json.arr(v, "commands")) |c| {
                    const hint = json.str(c, "argument_hint");
                    const desc = if (hint.len > 0) std.fmt.allocPrint(a, "mcp · {s}  {s}", .{ util.firstLine(json.str(c, "description"), 100), hint }) catch "" else std.fmt.allocPrint(a, "mcp · {s}", .{util.firstLine(json.str(c, "description"), 100)}) catch "";
                    out.append(a, .{ .label = a.dupe(u8, json.str(c, "name")) catch continue, .desc = desc, .current = hint.len > 0 }) catch {};
                }
                ss.mcp_commands = out.items;
            }
        }.done));
    }

    pub fn deinit(s: *Session) void {
        if (s.keyed_arena) |*ar| ar.deinit();
    }

    fn keep(s: *Session, v: []const u8) []const u8 {
        return s.k.arena.allocator().dupe(u8, v) catch v;
    }

    pub fn setSid(s: *Session, sid: []const u8) void {
        s.sid = s.keep(sid);
    }

    /// Keychain accounts, refreshed at most every 10 s: menus rebuild per key press.
    pub fn keychainCached(s: *Session) []const []const u8 {
        const now = util.monoMs(s.k.io);
        if (s.keyed_at == 0 or now - s.keyed_at > 10_000) {
            if (s.keyed_arena) |*ar| ar.deinit();
            s.keyed_arena = .init(s.k.gpa);
            s.keyed = oi.secrets.keychainAccounts(s.keyed_arena.?.allocator(), s.k.io);
            s.keyed_at = now;
        }
        return s.keyed;
    }

    pub fn keychainInvalidate(s: *Session) void {
        s.keyed_at = 0;
    }

    pub fn takeNeedKey(s: *Session) []const u8 {
        defer s.need_key = "";
        return s.need_key;
    }

    pub fn takeNextDraft(s: *Session) []const u8 {
        defer s.next_draft = "";
        return s.next_draft;
    }

    /// Writes a setting the user just chose to their config so later runs
    /// start with it, and returns a note for the confirmation line.
    pub fn saveSetting(s: *Session, a: Allocator, key: []const u8, value: []const u8) []const u8 {
        const k = s.k;
        const path = oi.config.set(a, k.io, k.env, k.cfg.cwd, key, value) catch |e| {
            return std.fmt.allocPrint(a, " · not saved: {s}", .{switch (e) {
                error.NotAnObject => "the config file is not a JSON object",
                error.WriteFailed => "cannot write the config file",
                error.OutOfMemory => "out of memory",
            }}) catch "";
        };
        return std.fmt.allocPrint(a, " · saved to {s}", .{homePath(a, k.env, path)}) catch "";
    }

    /// Runs a slash command, writing its output to `w`. Returns true when
    /// the session should exit.
    pub fn run(s: *Session, a: Allocator, w: *Io.Writer, line: []const u8) bool {
        return s.runInner(a, w, line) catch false;
    }

    fn runInner(s: *Session, a: Allocator, w: *Io.Writer, line: []const u8) !bool {
        const k = s.k;
        const eql = std.mem.eql;
        var words = std.mem.tokenizeAny(u8, line, " \t\r\n");
        const first = words.next() orelse return false;
        const cmd = find(first[1..]) orelse {
            try w.print("unknown command {s} (/help lists them)\n", .{first});
            return false;
        };
        const arg = words.next() orelse "";
        const name = cmd.name;
        if (eql(u8, name, "exit")) return true;
        if (eql(u8, name, "help")) {
            try w.writeAll("\x1b[1mcommands\x1b[0m\n");
            for (list) |c| {
                const n = try std.fmt.allocPrint(a, "/{s} {s}", .{ c.name, c.args });
                try w.print("  \x1b[36m{s: <28}\x1b[0m {s}\n", .{ n, c.desc });
            }
            try w.writeAll("\x1b[1magent commands\x1b[0m\n");
            for (oi.commands.builtin) |c| {
                const n = try std.fmt.allocPrint(a, "/{s} {s}", .{ c.name, c.args });
                try w.print("  \x1b[36m{s: <28}\x1b[0m {s}\n", .{ n, c.description });
            }
            for (k.commands.list.items) |c| {
                const n = try std.fmt.allocPrint(a, "/{s} {s}", .{ c.name, c.argument_hint });
                try w.print("  \x1b[36m{s: <28}\x1b[0m {s}\n", .{ n, util.firstLine(c.description, 100) });
            }
            for (k.skills.list.items) |sk| {
                const n = try std.fmt.allocPrint(a, "/{s} [task]", .{sk.name});
                try w.print("  \x1b[36m{s: <28}\x1b[0m skill: {s}\n", .{ n, util.firstLine(sk.description, 90) });
            }
            try w.writeAll("  \x1b[2m@path attaches a file (@path:10-20 a range); ctrl+v pastes an image\x1b[0m\n");
            try w.print("\x1b[1mkeys\x1b[0m\x1b[2m{s}\x1b[0m\n", .{help_keys});
        } else if (eql(u8, name, "shells")) {
            const rest = util.trimSpace(line[first.len..]);
            if (std.mem.startsWith(u8, rest, "kill")) {
                const id = util.trimSpace(rest[4..]);
                const v = try json.object(a, .{ .id = id });
                const out = oi.shells.kill(k, a, "", v);
                try w.print("{s}\n", .{out.content});
                return false;
            }
            const list_text = oi.shells.describe(k, a);
            try w.writeAll(if (list_text.len > 0) list_text else "no background shells\n");
        } else if (eql(u8, name, "skills")) {
            if (k.skills.list.items.len == 0) {
                try w.writeAll("no skills installed (add folders with a SKILL.md to .oi/skills or ~/.config/oi/skills)\n");
                return false;
            }
            for (k.skills.list.items) |sk| try w.print("  \x1b[36m{s}\x1b[0m  {s}\n  \x1b[2m{s}\x1b[0m\n", .{ sk.name, util.firstLine(sk.description, 120), sk.path });
        } else if (eql(u8, name, "tree")) {
            if (s.sid.len == 0) {
                try w.writeAll("no session yet\n");
                return false;
            }
            checkpoint.renderTree(k, a, s.sid, w) catch |e| try w.print("{s}\n", .{@errorName(e)});
        } else if (eql(u8, name, "rewind")) {
            var target: []const u8 = "";
            var opts: oi.rewind.Options = .{};
            var rw = std.mem.tokenizeAny(u8, line[first.len..], " \t\r\n");
            while (rw.next()) |word| {
                if (eql(u8, word, "--no-files")) {
                    opts.files = false;
                } else if (eql(u8, word, "--force")) {
                    opts.force = true;
                } else target = word;
            }
            if (target.len == 0 or s.sid.len == 0) {
                try w.writeAll("usage: /rewind <event-id> [--no-files] [--force]\n");
                return false;
            }
            const ev = (k.store.getEvent(a, target) catch null) orelse {
                try w.print("no event {s} in this session\n", .{target});
                return false;
            };
            if (!eql(u8, ev.session_id, s.sid)) {
                try w.print("no event {s} in this session\n", .{target});
                return false;
            }
            const res = oi.rewind.rewind(k, a, s.sid, ev.id, opts) catch |e| {
                try w.print("{s}\n", .{@errorName(e)});
                return false;
            };
            try w.print("head → {s} ({s}). The next message starts a new branch.\n", .{ checkpoint.shortId(ev.id), ev.kind });
            if (res.summary.len > 0) try w.print("{s}\n", .{res.summary});
        } else if (eql(u8, name, "new")) {
            s.sid = "";
            try w.writeAll("new session\n");
        } else if (eql(u8, name, "resume")) {
            if (arg.len == 0) {
                try w.writeAll("usage: /resume <session>  (type /resume and a space to pick one)\n");
                return false;
            }
            const info = (k.store.getSession(a, arg) catch null) orelse {
                try w.print("no session {s}\n", .{arg});
                return false;
            };
            s.setSid(info.id);
            const ref = k.sessionLastModel(a, info.id);
            if (ref.len > 0 and !eql(u8, ref, k.cfg.model) and k.mock == null) {
                var d: Kernel.Diagnostic = .{};
                k.setModel(ref, &d) catch {};
            }
            try w.print("resumed {s} · {d} events · {s} · {s}\n", .{ info.id, info.n_events, util.firstLine(info.title, 60), k.cfg.model });
        } else if (eql(u8, name, "status")) {
            const m = k.model;
            var b1: [16]u8 = undefined;
            var b2: [16]u8 = undefined;
            var sb: [128]u8 = undefined;
            try w.print("session   {s}{s}\n", .{
                if (s.sid.len > 0) s.sid else "(new; created by the first message)",
                if (k.cfg.no_save) " (ephemeral)" else "",
            });
            try w.print("model     {s} · {s} · context {s} · max out {s}{s}\n", .{ k.cfg.model, m.api.name(), util.humanTokens(&b1, m.context_window), util.humanTokens(&b2, m.max_output), if (m.reasoning) " · reasoning" else "" });
            const eff = m.effort(k.cfg.effort);
            if (eff.len > 0) try w.print("effort    {s}\n", .{eff});
            if (k.cfg.fast) try w.print("fast      {s}\n", .{if (m.fastMode() != .none) "on" else "on (this model has no fast mode)"});
            try w.print("mode      {s}\n", .{k.cfg.mode.name()});
            try w.print("sandbox   {s}{s}\n", .{ if (k.cfg.sandbox == .off) "off" else oi.sandbox.describe(&sb), if (k.cfg.network) "" else " · no network" });
            try w.print("cwd       {s}\n", .{k.cfg.cwd});
        } else if (eql(u8, name, "provider")) {
            try s.provider(a, w, arg);
        } else if (eql(u8, name, "login")) {
            if (eql(u8, arg, "claude") or (arg.len == 0 and k.model.api == .claude_code)) {
                try w.writeAll(claude_login_hint);
                return false;
            }
            const kind = oi.subscription.Kind.parse(if (arg.len > 0) arg else k.model.provider) orelse {
                try w.writeAll("usage: /login codex|grok|claude  (ChatGPT, SuperGrok / X Premium or Claude subscription)\n");
                return false;
            };
            try s.login(w, kind);
        } else if (eql(u8, name, "usage")) {
            const kind = oi.subscription.Kind.parse(arg) orelse oi.subscription.Kind.of(k.model.provider) orelse .codex;
            if (oi.subscription.usage(k, a, kind, w, false)) |e| try w.print("{s}\n", .{e});
        } else if (eql(u8, name, "logout")) {
            const id = if (arg.len > 0) arg else k.model.provider;
            if (eql(u8, id, "claude")) {
                try w.writeAll("Claude Code keeps the Claude sign-in: run `oi logout claude` (or `claude auth logout`) in a terminal\n");
                return false;
            }
            if (oi.subscription.Kind.parse(id)) |kind| {
                if (oi.subscription.logout(k, a, kind)) {
                    s.keychainInvalidate();
                    try w.print("signed out of {s}\n", .{kind.info().name});
                } else try w.print("not signed in to {s}\n", .{kind.info().name});
                return false;
            }
            const store = oi.secrets.storeOf(a, k.io, id);
            if (oi.secrets.keychainDelete(a, k.io, id)) {
                s.keychainInvalidate();
                k.creds.clearRetainingCapacity();
                try w.print("removed the {s} key from {s}\n", .{ id, store });
            } else try w.print("no stored {s} key (keys from environment variables or config stay)\n", .{id});
        } else if (eql(u8, name, "model")) {
            if (arg.len == 0) {
                const m = k.model;
                try w.print("{s} · {s} · {s} · context {d} · max out {d}{s}\n", .{ k.cfg.model, m.api.name(), m.base_url, m.context_window, m.max_output, if (m.reasoning) " · reasoning" else "" });
                return false;
            }
            var d: Kernel.Diagnostic = .{};
            k.setModel(arg, &d) catch {
                try w.print("{s}\n", .{d.message()});
                return false;
            };
            try w.print("model → {s} ({s}){s}\n", .{ k.cfg.model, k.model.api.name(), s.saveSetting(a, "model", k.cfg.model) });
        } else if (eql(u8, name, "effort")) {
            if (arg.len == 0) {
                const eff = k.model.effort(k.cfg.effort);
                try w.print("effort: {s}\n", .{if (eff.len > 0) eff else "(this model does not reason)"});
                return false;
            }
            const known = for (oi.config.effort_levels) |l| {
                if (eql(u8, l, arg)) break true;
            } else false;
            if (!known) {
                try w.writeAll("usage: /effort none|minimal|low|medium|high|xhigh|max\n");
                return false;
            }
            k.cfg.effort = s.keep(arg);
            const eff = k.model.effort(k.cfg.effort);
            const saved = s.saveSetting(a, "effort", arg);
            if (eff.len == 0) {
                try w.print("effort → {s} ({s} does not reason; applies when you switch models){s}\n", .{ arg, k.cfg.model, saved });
            } else if (!eql(u8, eff, arg)) {
                try w.print("effort → {s} ({s} accepts {s}){s}\n", .{ arg, k.cfg.model, eff, saved });
            } else try w.print("effort → {s}{s}\n", .{ eff, saved });
        } else if (eql(u8, name, "fast")) {
            const on = if (arg.len == 0) !k.cfg.fast else if (eql(u8, arg, "on")) true else if (eql(u8, arg, "off")) false else {
                try w.writeAll("usage: /fast [on|off]\n");
                return false;
            };
            k.cfg.fast = on;
            const saved = s.saveSetting(a, "fast", if (on) "on" else "off");
            if (!on) {
                try w.print("fast mode off{s}\n", .{saved});
            } else if (k.model.fastMode() == .none) {
                try w.print("fast mode on ({s} has none; applies to models that do){s}\n", .{ k.cfg.model, saved });
            } else try w.print("fast mode on: faster output at premium pricing{s}\n", .{saved});
        } else if (eql(u8, name, "mode")) {
            if (arg.len == 0) {
                try w.print("permission mode: {s}\n", .{k.cfg.mode.name()});
                return false;
            }
            const m = PermissionMode.parse(arg) orelse {
                try w.writeAll("usage: /mode ask|auto|yolo|read-only\n");
                return false;
            };
            k.cfg.mode = m;
            k.cfg.mode_by_user = true;
            try w.print("permission mode → {s}\n", .{m.name()});
        } else if (eql(u8, name, "agents")) {
            if (std.mem.startsWith(u8, arg, "stop")) {
                const which = util.trimSpace(arg[4..]);
                var n: usize = 0;
                for (k.agents.children.items) |c| {
                    if (!std.mem.eql(u8, c.parent_sid, s.sid)) continue;
                    if (which.len > 0 and !std.mem.eql(u8, which, "all") and !std.mem.startsWith(u8, c.id, which)) continue;
                    c.scope.cancel.set();
                    n += 1;
                }
                try w.print("stopping {d} sub-agent{s}\n", .{ n, if (n == 1) "" else "s" });
                return false;
            }
            try listAgents(k, a, w, s.sid);
        } else if (eql(u8, name, "tools")) {
            const path = if (s.sid.len > 0) k.store.headPath(a, s.sid) catch &.{} else &.{};
            const scope = try oi.Scope.create(k, .{ .sid = s.sid });
            defer scope.release();
            const tools = try oi.agent.activeTools(k, a, scope, path);
            for (json.items(tools)) |t| {
                try w.print("  {s: <28} {s}\n", .{ json.str(t, "name"), util.firstLine(json.str(t, "description"), 70) });
            }
        } else if (eql(u8, name, "plugins")) {
            try oi.plane.listPlugins(k, w);
        } else if (eql(u8, name, "reload")) {
            var d: Kernel.Diagnostic = .{};
            oi.plane.reload(k, s.sid, &d) catch try w.print("reload failed: {s}\n", .{d.message()});
        }
        return false;
    }

    fn listAgents(k: *Kernel, a: Allocator, w: *Io.Writer, sid: []const u8) !void {
        try w.writeAll("agent types:\n");
        for (k.agents.profiles.items) |p| {
            try w.print("  {s: <12} {s}  \x1b[2m({s})\x1b[0m\n", .{ p.name, util.firstLine(p.description, 70), p.source });
        }
        if (sid.len == 0) return;
        const kids = k.store.children(a, sid) catch &.{};
        if (kids.len == 0) return w.writeAll("no sub-agents in this session yet\n");
        try w.writeAll("this session's sub-agents:\n");
        for (kids) |c| {
            var state: []const u8 = "done";
            for (k.agents.children.items) |live| if (std.mem.eql(u8, live.id, c.id)) {
                state = @tagName(live.state);
            };
            try w.print("  {s}  {s: <10} {s: <8} {s}\n", .{ c.id, c.agent, state, util.firstLine(c.title, 60) });
        }
    }

    fn provider(s: *Session, a: Allocator, w: *Io.Writer, id: []const u8) !void {
        const k = s.k;
        if (id.len == 0) {
            const st: commands.ProviderStatus = if (k.catalog.get(k.model.provider)) |p| commands.providerStatus(a, k.env, p, s.keychainCached()) else .{};
            if (st.connected) {
                try w.print("provider: {s} · connected via {s}\n", .{ k.model.provider, st.how });
            } else try w.print("provider: {s} · not connected\n", .{k.model.provider});
            try w.writeAll("type /provider and a space to pick another\n");
            return;
        }
        const p = k.catalog.get(id);
        if (p == null or p.?.api == .unsupported) {
            try w.print("unknown provider {s} (`oi models --refresh` updates the catalog)\n", .{id});
            return;
        }
        const pp = p.?;
        const name = if (pp.name.len > 0) pp.name else pp.id;
        if (pp.api == .claude_code) {
            // Claude Code signs in by itself
            if (!oi.claude_code.installed(k.env)) {
                try w.print("{s}\n", .{oi.claude_code.not_installed});
                return;
            }
            try w.print("{s} runs through Claude Code and its sign-in. ", .{name});
            try w.writeAll(claude_login_hint);
            s.next_draft = try std.fmt.allocPrint(k.arena.allocator(), "/model {s}/", .{pp.id});
            return;
        }
        if (oi.subscription.Kind.of(pp.id)) |kind| {
            // a subscription connects by signing in
            if (!oi.subscription.signedIn(a, k.io, kind, s.keychainCached())) return s.login(w, kind);
            try w.print("{s} is connected via oi login {s}\n", .{ name, kind.info().id });
            s.next_draft = try std.fmt.allocPrint(k.arena.allocator(), "/model {s}/", .{pp.id});
            return;
        }
        var st = commands.providerStatus(a, k.env, pp, s.keychainCached());
        if (!st.connected and builtin.os.tag.isDarwin()) {
            if (oi.secrets.keychainGet(a, k.io, pp.id) != null) st = .{ .connected = true, .how = "stored key" };
        }
        if (st.connected) {
            try w.print("{s} is connected via {s}\n", .{ name, st.how });
        } else if (pp.api_key.env.len > 0) {
            try w.print("{s}: your config reads the key from ${s}; set it and restart oi\n", .{ name, pp.api_key.env });
            return;
        } else {
            s.need_key = s.keep(pp.id); // the UI asks for the key, then calls saveKey
            return;
        }
        s.next_draft = try std.fmt.allocPrint(k.arena.allocator(), "/model {s}/", .{pp.id}); // open the model picker on this provider
    }

    /// Starts a browser sign-in: the URL is printed now, and a notice
    /// reports the outcome once the browser redirects back.
    fn login(s: *Session, w: *Io.Writer, kind: oi.subscription.Kind) !void {
        const k = s.k;
        if (s.login_pending != null) {
            try w.writeAll("a sign-in is already waiting for the browser (it gives up after 5 minutes)\n");
            return;
        }
        const p = switch (oi.subscription.begin(k, kind)) {
            .ok => |p| p,
            .err => |e| {
                try w.print("{s} sign-in failed: {s}\n", .{ kind.info().name, e });
                return;
            },
        };
        s.login_pending = p;
        try w.print("Sign in to {s} in the browser ({s} plan). If it did not open, visit:\n\n  {s}\n\n", .{ kind.info().name, kind.info().plans, p.url });
        if (util.getenv(k.env, "OI_NO_BROWSER").len == 0) oi.oauth.openBrowser(k.io, p.url);
        k.spawn(.init(s, loginDone), loginJob, LoginJob{ .k = k, .p = p });
    }

    const LoginJob = struct { k: *Kernel, p: *oi.subscription.Pending };

    fn loginJob(a: Allocator, j: LoginJob) Kernel.Result {
        return switch (oi.subscription.finish(j.k, a, j.p)) {
            .ok => |l| .success(l.describe(a)),
            .err => |e| .failure(e),
        };
    }

    fn loginDone(s: *Session, k: *Kernel, r: Kernel.Result) void {
        const p = s.login_pending orelse return;
        s.login_pending = null;
        const kind = p.kind;
        p.destroy(k.io);
        const name = kind.info().name;
        if (!r.ok) return k.notice("", "{s} sign-in failed: {s}", .{ name, r.text });
        s.keychainInvalidate();
        k.creds.clearRetainingCapacity();
        oi.subscription.loadModels(&k.catalog, k.arena.allocator(), k.io, k.env);
        k.notice("", "signed in to {s}{s}{s}{s} · /model {s}/ picks a model", .{ name, if (r.text.len > 0) " (" else "", r.text, if (r.text.len > 0) ")" else "", kind.info().id });
    }

    pub fn keyHint(s: *Session, a: Allocator, id: []const u8) []const u8 {
        const p = s.k.catalog.get(id) orelse return "";
        var hint = std.fmt.allocPrint(a, "stored in the OS keychain as \"{s}\" (or a private file without one)", .{p.id}) catch return "";
        if (p.env.len > 0) hint = std.fmt.allocPrint(a, "{s}; or set {s} instead", .{ hint, std.mem.join(a, " or ", p.env) catch "" }) catch hint;
        if (std.mem.eql(u8, p.id, "opencode")) hint = std.fmt.allocPrint(a, "{s} · free models work without one", .{hint}) catch hint;
        return hint;
    }

    pub fn providerName(s: *Session, id: []const u8) []const u8 {
        const p = s.k.catalog.get(id) orelse return id;
        return if (p.name.len > 0) p.name else p.id;
    }

    /// Stores an API key typed into the UI.
    pub fn saveKey(s: *Session, a: Allocator, w: *Io.Writer, id: []const u8, key: []const u8) void {
        const k = s.k;
        const p = k.catalog.get(id);
        const name = s.providerName(id);
        if (!oi.secrets.keychainSet(a, k.io, id, key)) {
            const alt = if (p != null and p.?.env.len > 0) std.fmt.allocPrint(a, "; set {s} instead", .{p.?.env[0]}) catch "" else "";
            w.print("could not store the key: the OS keychain refused it and the fallback file is not writable{s}\n", .{alt}) catch {};
            return;
        }
        s.keychainInvalidate();
        k.creds.clearRetainingCapacity();
        w.print("{s} connected · key stored in {s}\n", .{ name, oi.secrets.storeOf(a, k.io, id) }) catch {};
        s.next_draft = std.fmt.allocPrint(k.arena.allocator(), "/model {s}/", .{id}) catch "";
    }
};

// ---- pickers --------------------------------------------------------------------------

fn providerChoices(s: *Session, a: Allocator, query: []const u8) Allocator.Error![]Choice {
    _ = query;
    const k = s.k;
    k.refreshCatalogInBackground();
    const keyed = s.keychainCached();
    const Row = struct { p: *oi.catalog.Provider, st: commands.ProviderStatus };
    var rows: std.ArrayList(Row) = .empty;
    for (k.catalog.providers.values()) |p| {
        if (p.api == .unsupported or (p.models.count() == 0 and !oi.llm.isLocalUrl(p.base_url))) continue;
        try rows.append(a, .{ .p = p, .st = commands.providerStatus(a, k.env, p, keyed) });
    }
    std.mem.sort(Row, rows.items, {}, struct {
        fn less(_: void, x: Row, y: Row) bool {
            if (x.st.connected != y.st.connected) return x.st.connected;
            const rx = commands.providerRank(x.p.id);
            const ry = commands.providerRank(y.p.id);
            if (rx != ry) return rx < ry;
            return std.mem.order(u8, x.p.id, y.p.id) == .lt;
        }
    }.less);
    var out: std.ArrayList(Choice) = .empty;
    for (rows.items) |r| {
        var how = if (r.st.how.len > 0) r.st.how else "not connected · enter to add a key";
        if (r.st.connected) how = try std.fmt.allocPrint(a, "connected · {s}", .{r.st.how});
        const name = if (r.p.name.len > 0) r.p.name else r.p.id;
        const n = r.p.models.count();
        try out.append(a, .{
            .label = r.p.id,
            .desc = try std.fmt.allocPrint(a, "{s} · {d} model{s} · {s}", .{ name, n, if (n == 1) "" else "s", how }),
            .current = std.mem.eql(u8, r.p.id, k.model.provider),
        });
    }
    return out.items;
}

fn loginChoices(s: *Session, a: Allocator, query: []const u8) Allocator.Error![]Choice {
    _ = query;
    var out: std.ArrayList(Choice) = .empty;
    for (oi.subscription.all) |kind| {
        const in = oi.subscription.signedIn(a, s.k.io, kind, s.keychainCached());
        try out.append(a, .{
            .label = kind.info().id,
            .desc = try std.fmt.allocPrint(a, "{s} · {s}{s}", .{ kind.info().name, kind.info().plans, if (in) " · signed in" else "" }),
            .current = std.mem.eql(u8, kind.info().id, s.k.model.provider),
        });
    }
    try out.append(a, .{
        .label = "claude",
        .desc = "Claude · Pro, Max, Team or Enterprise · through Claude Code's own sign-in",
        .current = s.k.model.api == .claude_code,
    });
    return out.items;
}

const claude_login_hint = "Sign in from a terminal with `oi login claude` (it runs `claude auth login`); `claude auth status` shows the account.\n";

fn logoutChoices(s: *Session, a: Allocator, query: []const u8) Allocator.Error![]Choice {
    _ = query;
    var out: std.ArrayList(Choice) = .empty;
    for (oi.subscription.all) |kind| if (oi.subscription.signedIn(a, s.k.io, kind, s.keychainCached())) {
        try out.append(a, .{
            .label = kind.info().id,
            .desc = try std.fmt.allocPrint(a, "{s} · signed in with oi login", .{kind.info().name}),
            .current = std.mem.eql(u8, kind.info().id, s.k.model.provider),
        });
    };
    for (s.keychainCached()) |acct| {
        if (s.k.catalog.get(acct)) |p| {
            try out.append(a, .{
                .label = acct,
                .desc = try std.fmt.allocPrint(a, "{s} · stored key", .{if (p.name.len > 0) p.name else acct}),
                .current = std.mem.eql(u8, acct, s.k.model.provider),
            });
        }
    }
    return out.items;
}

fn modelChoices(s: *Session, a: Allocator, query: []const u8) Allocator.Error![]Choice {
    const k = s.k;
    k.refreshCatalogInBackground();
    const rows = try commands.modelRows(k, a, "", query.len > 0, s.keychainCached());
    var out: std.ArrayList(Choice) = .empty;
    var cur: ?usize = null;
    for (rows) |r| {
        var b: [16]u8 = undefined;
        const desc = try std.fmt.allocPrint(a, "{s} · {s} ctx{s}{s}", .{ if (r.m.name.len > 0) r.m.name else r.m.id, util.humanTokens(&b, r.m.context_window), if (r.m.reasoning) " · reasoning" else "", if (r.cred) "" else if (r.m.api == .claude_code) " · Claude Code not found" else if (oi.subscription.Kind.of(r.m.provider) != null) " · not signed in" else " · no key" });
        const is_cur = std.mem.eql(u8, r.ref, k.cfg.model);
        if (is_cur) cur = out.items.len;
        try out.append(a, .{ .label = r.ref, .desc = desc, .current = is_cur });
    }
    if (cur) |ci| {
        if (ci > 0) {
            const c = out.orderedRemove(ci);
            try out.insert(a, 0, c);
        }
    } else {
        // the current model may come from config or a local server and not be listed
        var b: [16]u8 = undefined;
        try out.insert(a, 0, .{ .label = k.cfg.model, .desc = try std.fmt.allocPrint(a, "{s} ctx", .{util.humanTokens(&b, k.model.context_window)}), .current = true });
    }
    return out.items;
}

fn effortChoices(s: *Session, a: Allocator, query: []const u8) Allocator.Error![]Choice {
    _ = query;
    const k = s.k;
    const default_levels = [_][]const u8{ "low", "medium", "high", "xhigh", "max" };
    const levels: []const []const u8 = if (k.model.efforts.len > 0) k.model.efforts else &default_levels;
    const cur = k.model.effort(k.cfg.effort);
    var out: std.ArrayList(Choice) = .empty;
    for (levels) |l| try out.append(a, .{ .label = l, .desc = effortDesc(l), .current = std.mem.eql(u8, l, cur) });
    return out.items;
}

fn modeChoices(s: *Session, a: Allocator, query: []const u8) Allocator.Error![]Choice {
    _ = query;
    const m = s.k.cfg.mode;
    return a.dupe(Choice, &.{
        .{ .label = "ask", .desc = "Reads run; writes, shell and MCP ask first", .current = m == .ask },
        .{ .label = "auto", .desc = "A reviewer model checks shell, MCP and web calls first", .current = m == .auto },
        .{ .label = "yolo", .desc = "Approve every call, unreviewed", .current = m == .yolo },
        .{ .label = "read-only", .desc = "Deny writes, shell and MCP", .current = m == .read_only },
    });
}

fn sessionChoices(s: *Session, a: Allocator, query: []const u8) Allocator.Error![]Choice {
    _ = query;
    const k = s.k;
    var out: std.ArrayList(Choice) = .empty;
    const sessions = k.store.listSessions(a, 50) catch return out.items;
    for (sessions) |info| {
        if (!std.mem.eql(u8, info.cwd, k.cfg.cwd)) continue;
        var day: [10]u8 = undefined;
        const title = if (info.title.len > 0) util.firstLine(info.title, 60) else "(untitled)";
        try out.append(a, .{
            .label = info.id,
            .desc = try std.fmt.allocPrint(a, "{s} · {s} · {d} events", .{ commands.formatDate(&day, info.created_ns), title, info.n_events }),
            .current = std.mem.eql(u8, info.id, s.sid),
        });
    }
    return out.items;
}

fn eventChoices(s: *Session, a: Allocator, query: []const u8) Allocator.Error![]Choice {
    _ = query;
    if (s.sid.len == 0) return &.{};
    const k = s.k;
    const info = (k.store.getSession(a, s.sid) catch null) orelse return &.{};
    const path = k.store.path(a, info.head) catch return &.{};
    var out: std.ArrayList(Choice) = .empty;
    var i = path.len;
    while (i > 0) {
        i -= 1;
        const ev = path[i];
        try out.append(a, .{
            .label = checkpoint.shortId(ev.id),
            .desc = try std.fmt.allocPrint(a, "{s: <11} {s}", .{ ev.kind, checkpoint.eventSummary(a, ev, 70) }),
            .current = std.mem.eql(u8, ev.id, info.head),
        });
    }
    return out.items;
}

// ---- matching -------------------------------------------------------------------------

/// 0 exact, 1 prefix, 2 substring, 3 letters in order; null no match.
/// `q` is lower case.
pub fn matchRank(s: []const u8, q: []const u8) ?u8 {
    if (q.len == 0) return 3;
    if (s.len == q.len and std.ascii.eqlIgnoreCase(s, q)) return 0;
    if (s.len >= q.len and std.ascii.eqlIgnoreCase(s[0..q.len], q)) return 1;
    if (std.ascii.findIgnoreCase(s, q) != null) return 2;
    var rest = q;
    for (s) |ch| {
        if (rest.len == 0) break;
        if (std.ascii.toLower(ch) == rest[0]) rest = rest[1..];
    }
    return if (rest.len == 0) 3 else null;
}

test matchRank {
    try std.testing.expectEqual(@as(?u8, 0), matchRank("model", "model"));
    try std.testing.expectEqual(@as(?u8, 1), matchRank("model", "mo"));
    try std.testing.expectEqual(@as(?u8, 2), matchRank("model", "ode"));
    try std.testing.expectEqual(@as(?u8, 3), matchRank("model", "mdl"));
    try std.testing.expectEqual(@as(?u8, null), matchRank("model", "x"));
}
