//! The `oi` command: argument parsing, one-shot (-p) and line modes, and
//! dispatch to subcommands.

const std = @import("std");
const builtin = @import("builtin");
const oi = @import("oi");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Kernel = oi.Kernel;
const json = oi.json;
const util = oi.util;
const commands = @import("cli/commands.zig");
const repl = @import("cli/repl.zig");
const tui = @import("cli/tui.zig");
const term = @import("cli/term.zig");
const update = @import("cli/update.zig");
const mcp_cmd = @import("cli/mcp_cmd.zig");
const login_cmd = @import("cli/login_cmd.zig");
const Md = @import("cli/markdown.zig");
const osc = @import("cli/osc.zig");

const usage =
    \\oi — a single-binary coding agent harness (Zig kernel + quickjs-ng plane)
    \\
    \\usage:
    \\  oi [flags]                      interactive session (full-screen terminal UI)
    \\  oi [flags] -p "prompt"          one-shot: run a turn, print the answer, exit
    \\  oi [flags] --prompt-file <path> one-shot: read the prompt from a file (or - for stdin)
    \\        [--output-format text|json|stream-json] [--file file ...] [--image file ...]
    \\  oi sessions                     list recent sessions
    \\  oi log [session]                show a session's event tree (● on head path, ◉ head)
    \\  oi rewind <event> [-s session] [--no-files] [--force]
    \\                                  move the head to an earlier event and restore the files
    \\                                  oi wrote since (next turn branches)
    \\  oi checkpoint export <session> [file]
    \\  oi checkpoint import <file>     restore a session exported elsewhere
    \\  oi replay <session> [--plugin a.js ...] [--vs b.js ...] [--deep]
    \\                                  re-run a recorded session against other plugins
    \\  oi rpc                          JSON-RPC 2.0 (ACP) agent over stdio
    \\  oi serve [--port N] [--web]     local HTTP daemon (OpenAPI 3.1 + SSE); --web adds the web UI
    \\           [--token] [--host [IP]] [--allow-host NAME]
    \\                                  --token: require a token on this machine too; --host: listen on
    \\                                  the network and Tailscale too (always needs the token)
    \\  oi secret set <name>            store a secret in the OS keychain (reads stdin)
    \\  oi mcp list|login|logout [server]
    \\                                  MCP servers and their status; OAuth login for HTTP servers
    \\  oi login [codex|grok|claude]    sign in with a ChatGPT, SuperGrok or Claude subscription
    \\  oi logout <codex|grok|claude>   sign out of a subscription
    \\  oi usage [codex] [--json]       a subscription's usage limits
    \\  oi models [query] [--refresh]   list models (built-in + oi's catalog); --refresh re-downloads
    \\  oi doctor                       report sandbox, runtime and config status
    \\  oi update [--check]             install the latest release (also automatic, daily)
    \\
    \\flags:
    \\  -s, --session <id>   resume a session          -c, --continue   resume the latest session
    \\      --no-save        ephemeral session: in-memory store, nothing saved to disk
    \\      --prompt-file <p> read one-shot prompt from a file (or - for stdin)
    \\  -y, --yes            auto mode: a reviewer model approves or blocks risky calls
    \\      --yolo           approve every call, unreviewed
    \\      --read-only      deny writes, shell and MCP
    \\  -m, --model <ref>    provider/model (default anthropic/claude-opus-5-5), e.g.
    \\                       openai/gpt-6.2-sol, google/gemini-pro-latest, opencode/claude-opus-5-5
    \\      --effort <lvl>   low|medium|high|xhigh|max (default high)
    \\      --fast           fast mode where the model has it (Claude Opus 5.5, OpenAI):
    \\                       faster output at premium pricing
    \\      --no-net         deny outbound network to shell / MCP children
    \\      --sandbox <m>    on|require|off (default off)
    \\      --write-root <d> extra writable root (repeatable)
    \\      --plugin <file>  load a plugin (repeatable); --no-plugins disables all
    \\      --db <path>      event store (default ~/.local/share/oi/oi.db)
    \\
;

pub fn main(init: std.process.Init) !u8 {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    // the terminal's resume token is for this process alone: no child,
    // helper or agent-run command inherits it
    var resume_token: []const u8 = "";
    if (init.environ_map.get(osc.token_var)) |v| {
        resume_token = osc.tokenFrom(try arena.dupe(u8, v));
        _ = init.environ_map.swapRemove(osc.token_var);
        oi.platform.inherited_env = init.environ_map;
    }
    if (args.len > 1 and std.mem.eql(u8, args[1], "__sandbox")) {
        return oi.sandbox.main(arena, init.io, args[2..]);
    }
    if (args.len > 1 and std.mem.eql(u8, args[1], "__update")) {
        return update.main(arena, init.io, init.environ_map, args[2..]);
    }
    term.consoleInit();
    oi.platform.ignoreSigpipe();
    return run(init, arena, args, resume_token);
}

/// Parsed command line.
const OutputFormat = enum { text, json, @"stream-json" };

const Cli = struct {
    prompt: []const u8 = "",
    prompt_flag: bool = false,
    prompt_file: ?[]const u8 = null,
    output: OutputFormat = .text,
    images: std.ArrayList([]const u8) = .empty,
    files: std.ArrayList([]const u8) = .empty,
    session: []const u8 = "",
    session_flag: bool = false,
    cont: bool = false,
    no_save: bool = false,
    db_flag: bool = false,
    model_flag: bool = false,
    help: bool = false,
    version: bool = false,
    cmd: []const u8 = "",
    rest: std.ArrayList([]const u8) = .empty,
    /// The flags that shape a session (mode, sandbox, plugins, store), kept
    /// for the command the terminal resumes; -s/-c/-m/-p/--prompt-file/--no-save are not.
    keep: std.ArrayList([]const u8) = .empty,

    fn keepFlag(cli: *Cli, a: Allocator, flag: []const u8, v: ?[]const u8) !void {
        try cli.keep.append(a, flag);
        if (v) |x| try cli.keep.append(a, x);
    }
};

const ParseError = error{ InvalidArgs, OutOfMemory };

const ArgDiag = struct {
    buf: [512]u8 = undefined,
    len: usize = 0,

    fn set(d: *ArgDiag, comptime fmt: []const u8, args: anytype) error{InvalidArgs} {
        d.len = if (std.fmt.bufPrint(&d.buf, fmt, args)) |s| s.len else |_| d.buf.len;
        return error.InvalidArgs;
    }

    fn message(d: *const ArgDiag) []const u8 {
        return d.buf[0..d.len];
    }
};

fn fail(comptime fmt: []const u8, args: anytype) u8 {
    std.debug.print("oi: " ++ fmt ++ "\n", args);
    return 2;
}

const command_names = [_][]const u8{ "sessions", "log", "rewind", "checkpoint", "doctor", "secret", "rpc", "serve", "replay", "models", "update", "mcp", "login", "logout", "usage" };

const max_prompt_file_bytes: usize = 16 << 20;

fn parseArgs(arena: Allocator, args: []const []const u8, cfg: *oi.config.Config, cli: *Cli, diag: *ArgDiag) ParseError!void {
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        const eql = std.mem.eql;
        const value = struct {
            fn value(xs: []const []const u8, j: *usize) ?[]const u8 {
                if (j.* + 1 >= xs.len) return null;
                j.* += 1;
                return xs[j.*];
            }
        }.value;
        if (eql(u8, a, "-h") or eql(u8, a, "--help")) {
            cli.help = true;
            return;
        } else if (eql(u8, a, "-v") or eql(u8, a, "--version")) {
            cli.version = true;
            return;
        } else if (eql(u8, a, "-p") or eql(u8, a, "--print")) {
            cli.prompt = value(args, &i) orelse return diag.set("{s} needs a value", .{a});
            cli.prompt_flag = true;
        } else if (eql(u8, a, "--prompt-file")) {
            cli.prompt_file = value(args, &i) orelse return diag.set("{s} needs a value", .{a});
        } else if (eql(u8, a, "--output-format")) {
            const v = value(args, &i) orelse return diag.set("{s} needs a value", .{a});
            cli.output = std.meta.stringToEnum(OutputFormat, v) orelse return diag.set("--output-format must be text, json or stream-json", .{});
        } else if (eql(u8, a, "--image")) {
            try cli.images.append(arena, value(args, &i) orelse return diag.set("{s} needs a value", .{a}));
        } else if (eql(u8, a, "--file")) {
            try cli.files.append(arena, value(args, &i) orelse return diag.set("{s} needs a value", .{a}));
        } else if (eql(u8, a, "-s") or eql(u8, a, "--session")) {
            cli.session = value(args, &i) orelse return diag.set("{s} needs a value", .{a});
            cli.session_flag = true;
        } else if (eql(u8, a, "-c") or eql(u8, a, "--continue")) {
            cli.cont = true;
        } else if (eql(u8, a, "--no-save")) {
            cli.no_save = true;
        } else if (eql(u8, a, "-y") or eql(u8, a, "--yes")) {
            cfg.mode = .auto;
            cfg.mode_by_user = true;
            try cli.keepFlag(arena, a, null);
        } else if (eql(u8, a, "--yolo")) {
            cfg.mode = .yolo;
            cfg.mode_by_user = true;
            try cli.keepFlag(arena, a, null);
        } else if (eql(u8, a, "--read-only")) {
            cfg.mode = .read_only;
            cfg.mode_by_user = true;
            try cli.keepFlag(arena, a, null);
        } else if (eql(u8, a, "-m") or eql(u8, a, "--model")) {
            cfg.model = value(args, &i) orelse return diag.set("{s} needs a value", .{a});
            cli.model_flag = true;
        } else if (eql(u8, a, "--effort")) {
            cfg.effort = value(args, &i) orelse return diag.set("{s} needs a value", .{a});
            try cli.keepFlag(arena, a, cfg.effort);
        } else if (eql(u8, a, "--fast")) {
            cfg.fast = true;
            try cli.keepFlag(arena, a, null);
        } else if (eql(u8, a, "--no-net")) {
            cfg.network = false;
            try cli.keepFlag(arena, a, null);
        } else if (eql(u8, a, "--db")) {
            cfg.db_path = value(args, &i) orelse return diag.set("{s} needs a value", .{a});
            cli.db_flag = true;
            try cli.keepFlag(arena, a, cfg.db_path);
        } else if (eql(u8, a, "--write-root")) {
            const v = value(args, &i) orelse return diag.set("{s} needs a value", .{a});
            try cfg.write_roots.append(arena, v);
            try cli.keepFlag(arena, a, v);
        } else if (eql(u8, a, "--plugin")) {
            const v = value(args, &i) orelse return diag.set("{s} needs a value", .{a});
            try cfg.plugin_files.append(arena, v);
            try cli.keepFlag(arena, a, v);
        } else if (eql(u8, a, "--no-plugins")) {
            cfg.no_plugins = true;
            try cli.keepFlag(arena, a, null);
        } else if (eql(u8, a, "--sandbox")) {
            const v = value(args, &i) orelse return diag.set("{s} needs a value", .{a});
            cfg.sandbox = oi.config.SandboxMode.parse(v) orelse return diag.set("--sandbox must be on|require|off", .{});
            try cli.keepFlag(arena, a, v);
        } else if (cli.cmd.len == 0 and !std.mem.startsWith(u8, a, "-") and !cli.prompt_flag and cli.prompt_file == null) {
            cli.cmd = a;
        } else {
            try cli.rest.append(arena, a);
        }
    }

    const known = for (command_names) |c| {
        if (std.mem.eql(u8, c, cli.cmd)) break true;
    } else cli.cmd.len == 0;
    var positional_prompt = false;
    if (!known) {
        // `oi fix the tests` is a one-shot prompt
        var words: std.ArrayList([]const u8) = .empty;
        try words.append(arena, cli.cmd);
        try words.appendSlice(arena, cli.rest.items);
        cli.prompt = try std.mem.join(arena, " ", words.items);
        cli.cmd = "";
        positional_prompt = true;
    }

    if (cli.no_save) {
        if (cli.cont) return diag.set("--no-save cannot be used with --continue (-c)", .{});
        if (cli.session_flag) return diag.set("--no-save cannot be used with --session (-s)", .{});
        if (cli.db_flag) return diag.set("--no-save cannot be used with --db", .{});
        cfg.no_save = true;
        cfg.db_path = ":memory:";
    }

    if (cli.prompt_file != null) {
        if (cli.prompt_flag) return diag.set("cannot use both -p and --prompt-file", .{});
        if (positional_prompt or cli.cmd.len > 0 or cli.rest.items.len > 0) {
            return diag.set("cannot combine --prompt-file with positional arguments", .{});
        }
    }
}

fn readPromptFile(arena: Allocator, io: Io, path: []const u8, diag: *ArgDiag) ParseError![]const u8 {
    if (path.len == 0) return diag.set("--prompt-file needs a path", .{});
    const is_stdin = std.mem.eql(u8, path, "-");
    const raw: []u8 = if (is_stdin) blk: {
        var buf: [4096]u8 = undefined;
        var r = Io.File.stdin().readerStreaming(io, &buf);
        break :blk r.interface.allocRemaining(arena, .limited(max_prompt_file_bytes)) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            error.StreamTooLong => return diag.set("prompt from stdin exceeds {d} MiB limit", .{max_prompt_file_bytes >> 20}),
            else => return diag.set("cannot read prompt from stdin", .{}),
        };
    } else Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(max_prompt_file_bytes)) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.StreamTooLong => return diag.set("prompt file {s} exceeds {d} MiB limit", .{ path, max_prompt_file_bytes >> 20 }),
        else => return diag.set("cannot read prompt file {s}: {s}", .{ path, @errorName(e) }),
    };
    if (util.trimSpace(raw).len == 0) {
        if (is_stdin) return diag.set("prompt from stdin is empty", .{});
        return diag.set("prompt file {s} is empty", .{path});
    }
    return std.mem.trimEnd(u8, raw, "\r\n");
}

fn run(init: std.process.Init, arena: Allocator, argv: []const []const u8, resume_token: []const u8) !u8 {
    const args = argv[1..];
    const io = init.io;
    const env = init.environ_map;
    // Fast-path --help / --version before reading config files from disk.
    if (args.len == 1) {
        if (std.mem.eql(u8, args[0], "-h") or std.mem.eql(u8, args[0], "--help")) {
            try writeStdout(io, usage);
            return 0;
        }
        if (std.mem.eql(u8, args[0], "-v") or std.mem.eql(u8, args[0], "--version")) {
            var buf: [64]u8 = undefined;
            try writeStdout(io, try std.fmt.bufPrint(&buf, "oi {s}\n", .{oi.version}));
            return 0;
        }
    }
    var cfg = try oi.config.defaults(arena, io, env);
    var diag: oi.config.Diagnostic = .{};
    oi.config.load(&cfg, arena, io, env, &diag) catch |e| switch (e) {
        error.InvalidConfig => return fail("{s}", .{diag.message()}),
        else => |x| return x,
    };

    var cli: Cli = .{ .model_flag = util.getenv(env, "OI_MODEL").len > 0 };
    var arg_diag: ArgDiag = .{};
    parseArgs(arena, args, &cfg, &cli, &arg_diag) catch |e| switch (e) {
        error.InvalidArgs => return fail("{s}", .{arg_diag.message()}),
        else => |x| return x,
    };
    if (cli.help) {
        try writeStdout(io, usage);
        return 0;
    }
    if (cli.version) {
        var buf: [64]u8 = undefined;
        try writeStdout(io, try std.fmt.bufPrint(&buf, "oi {s}\n", .{oi.version}));
        return 0;
    }
    if (cli.prompt_file) |path| {
        cli.prompt = readPromptFile(arena, io, path, &arg_diag) catch |e| switch (e) {
            error.InvalidArgs => return fail("{s}", .{arg_diag.message()}),
            else => |x| return x,
        };
    }

    const eql = std.mem.eql;
    if (eql(u8, cli.cmd, "secret")) return commands.secret(arena, io, cli.rest.items);
    update.cleanup(arena, io);
    if (eql(u8, cli.cmd, "update")) return update.command(arena, io, env, cli.rest.items);

    const store_only = eql(u8, cli.cmd, "sessions") or eql(u8, cli.cmd, "log") or eql(u8, cli.cmd, "rewind") or eql(u8, cli.cmd, "checkpoint");
    const light_cmd = store_only or eql(u8, cli.cmd, "mcp") or eql(u8, cli.cmd, "login") or eql(u8, cli.cmd, "logout") or eql(u8, cli.cmd, "usage");
    const open_opts: Kernel.OpenOptions = .{
        .load_catalog_cache = !light_cmd and !eql(u8, cli.cmd, "models"),
        .load_library = !light_cmd and !eql(u8, cli.cmd, "models"),
        .resolve_model = !store_only and !eql(u8, cli.cmd, "login") and !eql(u8, cli.cmd, "logout") and !eql(u8, cli.cmd, "usage") and !eql(u8, cli.cmd, "mcp"),
    };
    var kdiag: Kernel.Diagnostic = .{};
    const k = Kernel.openWith(init.gpa, io, env, cfg, open_opts, &kdiag) catch |e| switch (e) {
        error.OpenFailed => {
            std.debug.print("oi: {s}\n", .{kdiag.message()});
            return 1;
        },
        else => |x| return x,
    };
    defer k.close();
    repl.kernel = k;
    defer repl.kernel = null;

    const ctx: commands.Ctx = .{ .k = k, .arena = arena, .rest = cli.rest.items, .session = cli.session };
    if (eql(u8, cli.cmd, "sessions")) return commands.sessions(ctx);
    if (eql(u8, cli.cmd, "log")) return commands.log(ctx);
    if (eql(u8, cli.cmd, "rewind")) return commands.rewind(ctx);
    if (eql(u8, cli.cmd, "checkpoint")) return commands.checkpoint(ctx);
    if (eql(u8, cli.cmd, "doctor")) return commands.doctor(ctx);
    if (eql(u8, cli.cmd, "models")) return commands.models(ctx);
    if (eql(u8, cli.cmd, "rpc")) {
        if (cli.rest.items.len > 0 and eql(u8, cli.rest.items[0], "login")) {
            return login_cmd.login(k, arena, cli.rest.items[1..]);
        }
        return oi.rpc.serve(k);
    }
    if (eql(u8, cli.cmd, "serve")) return commands.serve(ctx);
    if (eql(u8, cli.cmd, "replay")) return commands.replay(ctx);
    if (eql(u8, cli.cmd, "mcp")) return mcp_cmd.run(k, arena, cli.rest.items);
    if (eql(u8, cli.cmd, "login")) return login_cmd.login(k, arena, cli.rest.items);
    if (eql(u8, cli.cmd, "logout")) return login_cmd.logout(k, arena, cli.rest.items);
    if (eql(u8, cli.cmd, "usage")) return login_cmd.usage(k, arena, cli.rest.items);

    var line: LineClient = .{ .io = io, .k = k, .tty = Io.File.stdout().isTty(io) catch false, .md = .init(init.gpa) };
    defer line.md.deinit();
    const line_sink = k.subscribe(.init(&line, LineClient.sink));
    var pdiag: Kernel.Diagnostic = .{};
    oi.plane.start(k, &pdiag) catch {
        std.debug.print("oi: {s}\n", .{pdiag.message()});
        return 1;
    };
    const stdin_tty = Io.File.stdin().isTty(io) catch false;
    if (stdin_tty or term.exists()) k.asker = .init(&line, LineClient.ask, null);
    term.installSigint(repl.sigintCancels);

    var sid: []const u8 = "";
    if (cli.session.len > 0) {
        const info = (try k.store.getSession(arena, cli.session)) orelse {
            std.debug.print("oi: no session {s}\n", .{cli.session});
            return 1;
        };
        sid = info.id;
    } else if (cli.cont) {
        for (try k.store.listSessions(arena, 50)) |s| {
            if (std.mem.eql(u8, s.cwd, k.cfg.cwd)) {
                sid = s.id;
                break;
            }
        }
    }
    // a resumed session continues on the model it last used, unless -m was given
    if (sid.len > 0 and !cli.model_flag and k.mock == null) {
        const ref = k.sessionLastModel(arena, sid);
        if (ref.len > 0 and !std.mem.eql(u8, ref, k.cfg.model)) {
            var d: Kernel.Diagnostic = .{};
            k.setModel(ref, &d) catch std.debug.print("\x1b[2m[session was on {s}, which is no longer available; using {s}]\x1b[0m\n", .{ ref, k.cfg.model });
        }
    }

    if ((cli.images.items.len > 0 or cli.files.items.len > 0) and cli.prompt.len == 0) {
        return fail("{s} needs a prompt (-p or --prompt-file)", .{if (cli.files.items.len > 0) "--file" else "--image"});
    }
    if (cli.prompt.len > 0) {
        if (sid.len == 0) sid = try k.newSession(arena);
        var blocks = json.emptyArray(arena);
        for (cli.images.items) |path| {
            const bytes = util.readFile(arena, io, path, oi.media.max_bytes + 1) orelse return fail("cannot read image {s}", .{path});
            const img = oi.media.fromBytes(arena, bytes) catch |e| return fail("{s}: {s}", .{ path, oi.media.describeError(e) });
            try json.push(&blocks, try oi.media.block(arena, img));
        }
        for (cli.files.items) |path| {
            const blk = oi.agent.attachLocalFile(arena, io, init.environ_map, cfg.cwd, path) catch |e| return fail("cannot attach {s}: {s}", .{ path, @errorName(e) });
            try json.push(&blocks, blk);
        }
        var jsink: JsonSink = .{ .io = io, .gpa = init.gpa, .stream = cli.output == .@"stream-json" };
        defer jsink.deinit();
        var jsink_id: u32 = 0;
        if (cli.output != .text) {
            // machine-readable output: no human rendering on stdout or stderr
            k.unsubscribe(line_sink);
            if (jsink.stream) jsink_id = k.subscribe(.init(&jsink, JsonSink.sink));
        }
        defer if (jsink_id != 0) k.unsubscribe(jsink_id);
        repl.busy.store(true, .seq_cst);
        const res = oi.agent.promptWith(k, arena, .{ .sid = sid, .text = cli.prompt, .blocks = if (json.items(blocks).len > 0) blocks else .null });
        // one-shot: background agents report back (and the session reacts) before we exit
        oi.agent.waitIdle(k, sid);
        repl.busy.store(false, .seq_cst);
        if (cli.output != .text) {
            const answer = oi.subagent.lastReport(k, arena, sid);
            const failed = res.err.len > 0;
            const out = try std.fmt.allocPrint(arena, "{{\"type\":\"result\",\"session_id\":{f},\"model\":{f},\"stop_reason\":{f},\"is_error\":{},\"error\":{f},\"result\":{f},\"steps\":{d},\"usage\":{{\"input_tokens\":{d},\"output_tokens\":{d},\"cache_read_input_tokens\":{d}}},\"cost_usd\":{d}}}\n", .{
                json.fmtString(sid),    json.fmtString(k.cfg.model), json.fmtString(res.stop_reason), failed,         json.fmtString(res.err),
                json.fmtString(answer), res.steps,                   res.tokens_in,                   res.tokens_out, res.cache_read,
                res.cost_usd,
            });
            try writeStdout(io, out);
            if (failed) return 1;
            return if (std.mem.eql(u8, res.stop_reason, "cancelled")) 130 else 0;
        }
        line.endLine();
        if (res.err.len > 0) {
            std.debug.print("oi: {s}\n", .{res.err});
            return 1;
        }
        var usage_buf: [160]u8 = undefined;
        if (k.cfg.no_save) {
            std.debug.print("\x1b[2m[{s} · ephemeral · {s} · {d} step{s}{s}]\x1b[0m\n", .{
                k.cfg.model, res.stop_reason, res.steps, if (res.steps == 1) "" else "s", tui.usageSuffix(&usage_buf, res),
            });
        } else {
            std.debug.print("\x1b[2m[{s} · session {s} · {s} · {d} step{s}{s}]\x1b[0m\n", .{
                k.cfg.model, sid, res.stop_reason, res.steps, if (res.steps == 1) "" else "s", tui.usageSuffix(&usage_buf, res),
            });
        }
        return if (std.mem.eql(u8, res.stop_reason, "cancelled")) 130 else 0;
    }

    update.inBackground(arena, io, env, &k.cfg);
    k.refreshCatalogInBackground();
    var session: repl.Session = .{ .k = k };
    defer session.deinit();
    session.setSid(sid);
    var code: u8 = 0;
    if (stdin_tty and (Io.File.stderr().isTty(io) catch false)) {
        const opts: tui.Options = if (resume_token.len > 0 and !k.cfg.no_save) .{
            .resume_token = resume_token,
            .resume_cmd = try resumeCommand(arena, io, argv[0], cli.keep.items),
        } else .{};
        if (tui.run(k, &session, line_sink, opts)) |c| {
            code = c;
        } else code = try lineLoop(k, arena, &line, &session);
    } else code = try lineLoop(k, arena, &line, &session);
    update.report(arena, io, &k.cfg);
    return code;
}

/// How a terminal starts this UI again: the program as invoked when that
/// was a bare name (found on PATH, so it survives a reinstall elsewhere),
/// else its absolute path, then the kept flags.
fn resumeCommand(arena: Allocator, io: Io, argv0: []const u8, flags: []const []const u8) ![]const []const u8 {
    const bare = argv0.len > 0 and argv0[0] != '-' and std.mem.findAny(u8, argv0, "/\\") == null;
    const exe = if (bare) argv0 else std.process.executablePathAlloc(io, arena) catch argv0;
    var out: std.ArrayList([]const u8) = .empty;
    try out.append(arena, exe);
    try out.appendSlice(arena, flags);
    return out.items;
}

fn writeStdout(io: Io, s: []const u8) !void {
    var buf: [4096]u8 = undefined;
    var w = Io.File.stdout().writer(io, &buf);
    try w.interface.writeAll(s);
    try w.interface.flush();
}

/// Line-mode rendering: replies on stdout (Markdown when it is a terminal),
/// activity on stderr.
const LineClient = struct {
    io: Io,
    k: *Kernel,
    tty: bool,
    md: Md,
    at_bol: bool = true,
    in_think: bool = false,
    last_call: [128]u8 = undefined,
    last_call_len: usize = 0,

    fn out(c: *LineClient, s: []const u8) void {
        var w = Io.File.stdout().writerStreaming(c.io, &.{});
        w.interface.writeAll(s) catch {};
    }

    fn print(c: *LineClient, s: []const u8) void {
        c.out(s);
        if (s.len > 0) c.at_bol = s[s.len - 1] == '\n';
    }

    /// Prints any reply text the Markdown renderer is holding back.
    fn mdFlush(c: *LineClient) void {
        if (!c.tty) return;
        const f = c.md.finish();
        if (f.text.len > 0) c.out(f.text);
        if (f.text.len > 0 or f.mid_line) c.at_bol = !f.mid_line;
    }

    fn endLine(c: *LineClient) void {
        c.endThink();
        if (!c.at_bol) c.print("\n");
    }

    fn endThink(c: *LineClient) void {
        c.mdFlush();
        c.stopThink();
    }

    fn stopThink(c: *LineClient) void {
        if (c.in_think) {
            std.debug.print("\x1b[0m\n", .{});
            c.in_think = false;
        }
    }

    fn sink(c: *LineClient, u: Kernel.Update) void {
        const dim = if (c.tty) "\x1b[2m" else "";
        const reset = if (c.tty) "\x1b[0m" else "";
        if (u.depth > 0) return c.agentLine(u, dim, reset);
        switch (u.kind) {
            .text => {
                c.stopThink();
                if (!c.tty) return c.print(u.text);
                c.out(c.md.feed(u.text));
                c.at_bol = !c.md.col;
            },
            .thinking => {
                if (!c.tty) return;
                if (!c.in_think) {
                    c.mdFlush();
                    std.debug.print("\x1b[2;3m", .{});
                    c.in_think = true;
                }
                std.debug.print("{s}", .{u.text});
            },
            .tool_call => {
                c.endThink();
                if (!c.at_bol) c.print("\n");
                std.debug.print("{s}●{s} {s}{s}{s} {s}{s}{s}\n", .{ if (c.tty) "\x1b[36m" else "", reset, if (c.tty) "\x1b[1m" else "", u.tool_name, reset, dim, util.firstLine(u.text, 120), reset });
                c.last_call_len = @min(u.tool_id.len, c.last_call.len);
                @memcpy(c.last_call[0..c.last_call_len], u.tool_id[0..c.last_call_len]);
            },
            .tool_result => {
                const body = util.trimSpace(oi.gate.stripTaint(u.text));
                const color = if (u.is_error) (if (c.tty) "\x1b[31m" else "") else dim;
                if (!std.mem.eql(u8, u.tool_id, c.last_call[0..c.last_call_len])) {
                    // output of a parallel call that is not the line right above
                    std.debug.print("{s}  ⎿ ({s}){s}\n", .{ dim, u.tool_name, reset });
                }
                const total = std.mem.countScalar(u8, body, '\n') + 1;
                var lines = std.mem.splitScalar(u8, body, '\n');
                var n: usize = 0;
                while (lines.next()) |l| : (n += 1) {
                    if (n >= 3) {
                        std.debug.print("{s}  ⎿ … {d} more lines{s}\n", .{ dim, total - 3, reset });
                        break;
                    }
                    std.debug.print("{s}  ⎿ {s}{s}\n", .{ color, util.firstLine(l, 140), reset });
                }
            },
            .notice => {
                c.endThink();
                std.debug.print("{s}[{s}]{s}\n", .{ if (c.tty) "\x1b[33m" else "", u.text, reset });
            },
            .@"error" => {
                c.endThink();
                std.debug.print("{s}error: {s}{s}\n", .{ if (c.tty) "\x1b[31m" else "", u.text, reset });
            },
            .turn_end => c.endThink(),
            .agent_start, .agent_end, .agent_status, .turn_start, .title => {},
        }
    }

    /// A sub-agent's activity: one dim line per start, tool call and end
    /// (its text stays out of the transcript; the parent gets the report).
    fn agentLine(c: *LineClient, u: Kernel.Update, dim: []const u8, reset: []const u8) void {
        const indent = "        ";
        const pad = indent[0..@min(indent.len, 2 * @as(usize, u.depth))];
        switch (u.kind) {
            .agent_start => {
                c.endThink();
                if (!c.at_bol) c.print("\n");
                std.debug.print("{s}{s}◆{s} {s}{s}{s} {s}{s} · {s}{s}\n", .{ pad, if (c.tty) "\x1b[35m" else "", reset, if (c.tty) "\x1b[1m" else "", u.agent, reset, dim, util.firstLine(u.text, 100), u.session_id, reset });
            },
            .tool_call => {
                c.endThink();
                if (!c.at_bol) c.print("\n");
                std.debug.print("{s}{s}  {s}: {s} {s}{s}\n", .{ pad, dim, u.agent, u.tool_name, util.firstLine(u.text, 100), reset });
            },
            .agent_end => {
                c.endThink();
                if (!c.at_bol) c.print("\n");
                var b: [32]u8 = undefined;
                std.debug.print("{s}{s}  {s} done: {s} · {s} tokens · ${d:.2}{s}\n", .{ pad, dim, u.agent, u.text, util.humanTokens(&b, u.tokens_in + u.tokens_out), u.cost_usd, reset });
            },
            .agent_status, .notice => std.debug.print("{s}{s}  {s}: {s}{s}\n", .{ pad, dim, u.agent, u.text, reset }),
            .@"error" => std.debug.print("{s}{s}  {s}: error: {s}{s}\n", .{ pad, if (c.tty) "\x1b[31m" else "", u.agent, u.text, reset }),
            .text, .thinking, .tool_result, .turn_end, .turn_start, .title => {},
        }
    }

    /// Approval on the controlling terminal (the line mode's Asker). It
    /// answers before returning: other agents wait while the user decides.
    fn ask(c: *LineClient, k: *Kernel, q: Kernel.Ask) void {
        var buf: [1024]u8 = undefined;
        const summary = if (q.label.len > 0) (std.fmt.bufPrint(&buf, "[{s}] {s}", .{ q.label, q.summary }) catch q.summary) else q.summary;
        if (q.diff.len > 0) {
            c.endThink();
            if (!c.at_bol) c.print("\n");
            var lines = std.mem.splitScalar(u8, std.mem.trimEnd(u8, q.diff, "\n"), '\n');
            while (lines.next()) |l| {
                const color: []const u8 = if (!c.tty) "" else if (std.mem.startsWith(u8, l, "+++") or std.mem.startsWith(u8, l, "---")) "\x1b[1m" else if (std.mem.startsWith(u8, l, "+")) "\x1b[32m" else if (std.mem.startsWith(u8, l, "-")) "\x1b[31m" else if (std.mem.startsWith(u8, l, "@@")) "\x1b[36m" else "\x1b[2m";
                std.debug.print("{s}{s}{s}\n", .{ color, l, if (c.tty) "\x1b[0m" else "" });
            }
        }
        if (q.rules.len > 0) {
            var rb: [512]u8 = undefined;
            var pos: usize = 0;
            for (q.rules, 0..) |rule, idx| {
                if (idx > 0 and pos + 2 <= rb.len) {
                    @memcpy(rb[pos..][0..2], ", ");
                    pos += 2;
                }
                const n = @min(rule.len, rb.len - pos);
                @memcpy(rb[pos..][0..n], rule[0..n]);
                pos += n;
            }
            std.debug.print("{s}(always saves: {s}){s}\n", .{ if (c.tty) "\x1b[2m" else "", rb[0..pos], if (c.tty) "\x1b[0m" else "" });
        }
        var ans = c.askTty(q.tool, summary);
        if (ans == .always and q.rules.len == 0) ans = .yes;
        k.answer(q.id, ans);
    }

    fn askTty(c: *LineClient, tool: []const u8, summary: []const u8) Kernel.AskAnswer {
        c.endThink();
        const tty = term.open() orelse return .no;
        defer term.close(tty);
        if (!c.at_bol) c.print("\n");
        if (tui.askRaw(c.k.gpa, c.k, tty, tool, summary)) |ans| return ans;
        var buf: [1024]u8 = undefined;
        term.write(tty, std.fmt.bufPrint(&buf, "\x1b[1;33m? allow\x1b[0m {s}  \x1b[2m[y]es / [n]o / [a]lways {s}\x1b[0m ", .{ util.firstLine(summary, 400), tool }) catch "? allow [y/n/a] ");
        var in: [64]u8 = undefined;
        const n = term.read(tty, &in);
        const ans = util.trimSpace(in[0..@intCast(@max(n, 0))]);
        const is = struct {
            fn is(s: []const u8, a: []const u8, b: []const u8) bool {
                return std.ascii.eqlIgnoreCase(s, a) or std.ascii.eqlIgnoreCase(s, b);
            }
        }.is;
        if (is(ans, "y", "yes")) return .yes;
        if (is(ans, "a", "always")) return .always;
        return .no;
    }
};

/// `--output-format stream-json`: one JSON object per line for every
/// kernel update (and a final `result` line).
const JsonSink = struct {
    io: Io,
    gpa: Allocator,
    stream: bool,
    buf: std.ArrayList(u8) = .empty,

    fn deinit(js: *JsonSink) void {
        js.buf.deinit(js.gpa);
    }

    fn sink(js: *JsonSink, u: Kernel.Update) void {
        if (!js.stream) return;
        if (js.buf.capacity > 256 * 1024) {
            js.buf.deinit(js.gpa);
            js.buf = .empty;
        } else {
            js.buf.clearRetainingCapacity();
        }
        const gpa = js.gpa;
        js.buf.print(gpa, "{{\"type\":\"{s}\",\"session_id\":{f}", .{ u.kind.name(), json.fmtString(u.session_id) }) catch return;
        if (u.text.len > 0) js.buf.print(gpa, ",\"text\":{f}", .{json.fmtString(u.text)}) catch return;
        if (u.tool_id.len > 0) js.buf.print(gpa, ",\"tool_id\":{f}", .{json.fmtString(u.tool_id)}) catch return;
        if (u.tool_name.len > 0) js.buf.print(gpa, ",\"tool_name\":{f}", .{json.fmtString(u.tool_name)}) catch return;
        if (u.raw.len > 0 and u.kind == .tool_call) {
            var sc = std.json.Scanner.initCompleteInput(gpa, u.raw);
            defer sc.deinit();
            const valid = (sc.skipValue() catch null) != null and ((sc.next() catch .end_of_document) == .end_of_document);
            js.buf.print(gpa, ",\"input\":{s}", .{if (valid) u.raw else "{}"}) catch {};
        }
        if (u.is_error) js.buf.appendSlice(gpa, ",\"is_error\":true") catch return;
        if (u.parent_session_id.len > 0) js.buf.print(gpa, ",\"parent_session_id\":{f},\"agent\":{f}", .{ json.fmtString(u.parent_session_id), json.fmtString(u.agent) }) catch return;
        if (u.message_id.len > 0) js.buf.print(gpa, ",\"message_id\":{f}", .{json.fmtString(u.message_id)}) catch return;
        if (u.kind == .turn_end or u.kind == .agent_end) js.buf.print(gpa, ",\"usage\":{{\"input_tokens\":{d},\"output_tokens\":{d}}},\"cost_usd\":{d}", .{ u.tokens_in, u.tokens_out, u.cost_usd }) catch return;
        js.buf.appendSlice(gpa, "}\n") catch return;
        var w = Io.File.stdout().writerStreaming(js.io, &.{});
        w.interface.writeAll(js.buf.items) catch {};
    }
};

fn printBanner(k: *Kernel, arena: Allocator, sid: []const u8) void {
    var sb: [128]u8 = undefined;
    const sandbox = if (k.cfg.sandbox == .off) "off" else oi.sandbox.describe(&sb);
    std.debug.print("\x1b[1;36m●\x1b[0m \x1b[1moi\x1b[0m {s}  \x1b[2m{s} · {s} · sandbox: {s}{s}\x1b[0m\n", .{
        oi.version, k.cfg.model, k.cfg.mode.name(), sandbox,
        if (k.cfg.no_save) " · ephemeral" else "",
    });
    if (sid.len > 0) {
        if (k.store.getSession(arena, sid) catch null) |info| {
            std.debug.print("  \x1b[2mresumed {s} · {d} events · {s}\x1b[0m\n", .{ info.id, info.n_events, util.firstLine(info.title, 60) });
        }
    }
    std.debug.print("\x1b[2m/help for commands · Ctrl-C cancels a turn · Ctrl-D exits\x1b[0m\n\n", .{});
}

/// Reads prompts line by line (stdin not a terminal).
fn lineLoop(k: *Kernel, arena: Allocator, line: *LineClient, s: *repl.Session) !u8 {
    printBanner(k, arena, s.sid);
    var buf: [64 * 1024]u8 = undefined;
    var r = Io.File.stdin().readerStreaming(k.io, &buf);
    while (true) {
        std.debug.print("\x1b[1;32m› \x1b[0m", .{});
        const raw = r.interface.takeDelimiter('\n') catch null orelse {
            std.debug.print("\n", .{});
            return 0;
        };
        const text = util.trimSpace(raw);
        if (text.len == 0) continue;
        var turn: std.heap.ArenaAllocator = .init(k.gpa);
        defer turn.deinit();
        const ta = turn.allocator();
        const kernel_cmd = text[0] == '/' and repl.find(oi.commands.split(text).name) == null and repl.isKernelCommand(k, text);
        if (text[0] == '/' and !kernel_cmd) {
            var ebuf: [4096]u8 = undefined;
            var ew = Io.File.stderr().writerStreaming(k.io, &ebuf);
            const quit = s.run(ta, &ew.interface, text);
            ew.interface.flush() catch {};
            if (quit) return 0;
            // /login: reading the next line would block the redirect's completion
            while (s.login_pending != null) k.pumpFor(100);
            const need = s.takeNeedKey();
            if (need.len > 0) std.debug.print("run `oi secret set {s}` to store its API key (reads stdin)\n", .{need});
            _ = s.takeNextDraft();
            continue;
        }
        if (s.sid.len == 0) s.setSid(k.newSession(ta) catch |e| {
            std.debug.print("oi: {s}\n", .{@errorName(e)});
            continue;
        });
        const start = util.monoMs(k.io);
        repl.busy.store(true, .seq_cst);
        const res = oi.agent.prompt(k, ta, s.sid, try ta.dupe(u8, text));
        // line mode reads stdin blocking: let background agents finish first
        oi.agent.waitIdle(k, s.sid);
        repl.busy.store(false, .seq_cst);
        line.endLine();
        if (res.err.len > 0) std.debug.print("\x1b[31merror: {s}\x1b[0m\n", .{res.err});
        if (std.mem.eql(u8, res.stop_reason, "cancelled")) std.debug.print("\x1b[33m[cancelled]\x1b[0m\n", .{});
        var db: [32]u8 = undefined;
        var ub: [160]u8 = undefined;
        std.debug.print("\x1b[2m{s} · {d} step{s} · {s}{s}\x1b[0m\n\n", .{ k.cfg.model, res.steps, if (res.steps == 1) "" else "s", tui.formatDuration(&db, util.monoMs(k.io) - start, true), tui.usageSuffix(&ub, res) });
    }
}

test "parseArgs: --no-save sets in-memory store and rejects conflicting flags" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    // --no-save overrides default/env db_path with :memory:
    {
        var cfg: oi.config.Config = .{ .cwd = "/w", .data_dir = "/d", .db_path = "/d/oi.db" };
        var cli: Cli = .{};
        var diag: ArgDiag = .{};
        try parseArgs(a, &.{ "--no-save", "-p", "hi" }, &cfg, &cli, &diag);
        try std.testing.expect(cli.no_save);
        try std.testing.expect(cfg.no_save);
        try std.testing.expectEqualStrings(":memory:", cfg.db_path);
        try std.testing.expectEqualStrings("hi", cli.prompt);
    }

    // conflicts: -c / --continue, -s / --session, --db
    const cases = [_]struct { args: []const []const u8, want: []const u8 }{
        .{ .args = &.{ "--no-save", "-c" }, .want = "--no-save cannot be used with --continue (-c)" },
        .{ .args = &.{ "--continue", "--no-save" }, .want = "--no-save cannot be used with --continue (-c)" },
        .{ .args = &.{ "--no-save", "-s", "s_1" }, .want = "--no-save cannot be used with --session (-s)" },
        .{ .args = &.{ "--session", "s_1", "--no-save" }, .want = "--no-save cannot be used with --session (-s)" },
        .{ .args = &.{ "--no-save", "--db", "/tmp/x.db" }, .want = "--no-save cannot be used with --db" },
        .{ .args = &.{ "--db", ":memory:", "--no-save" }, .want = "--no-save cannot be used with --db" },
    };
    for (cases) |c| {
        var cfg: oi.config.Config = .{ .cwd = "/w", .data_dir = "/d", .db_path = "/d/oi.db" };
        var cli: Cli = .{};
        var diag: ArgDiag = .{};
        try std.testing.expectError(error.InvalidArgs, parseArgs(a, c.args, &cfg, &cli, &diag));
        try std.testing.expectEqualStrings(c.want, diag.message());
    }
}

test "parseArgs: --prompt-file parsing and conflict checks" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    // file path + flags
    {
        var cfg: oi.config.Config = .{ .cwd = "/w", .data_dir = "/d", .db_path = "/d/oi.db" };
        var cli: Cli = .{};
        var diag: ArgDiag = .{};
        try parseArgs(a, &.{ "--no-save", "--prompt-file", "prompt.txt", "--output-format", "json", "--image", "a.png", "--file", "spec.pdf", "--file", "archive.zip" }, &cfg, &cli, &diag);
        try std.testing.expectEqualStrings("prompt.txt", cli.prompt_file.?);
        try std.testing.expect(cfg.no_save);
        try std.testing.expectEqual(OutputFormat.json, cli.output);
        try std.testing.expectEqual(@as(usize, 1), cli.images.items.len);
        try std.testing.expectEqualStrings("a.png", cli.images.items[0]);
        try std.testing.expectEqual(@as(usize, 2), cli.files.items.len);
        try std.testing.expectEqualStrings("spec.pdf", cli.files.items[0]);
        try std.testing.expectEqualStrings("archive.zip", cli.files.items[1]);
    }

    // stdin sentinel "-"
    {
        var cfg: oi.config.Config = .{ .cwd = "/w", .data_dir = "/d", .db_path = "/d/oi.db" };
        var cli: Cli = .{};
        var diag: ArgDiag = .{};
        try parseArgs(a, &.{ "--prompt-file", "-" }, &cfg, &cli, &diag);
        try std.testing.expectEqualStrings("-", cli.prompt_file.?);
    }

    // conflicts and missing value
    const cases = [_]struct { args: []const []const u8, want: []const u8 }{
        .{ .args = &.{"--prompt-file"}, .want = "--prompt-file needs a value" },
        .{ .args = &.{ "-p", "hi", "--prompt-file", "p.txt" }, .want = "cannot use both -p and --prompt-file" },
        .{ .args = &.{ "--prompt-file", "p.txt", "--print", "hi" }, .want = "cannot use both -p and --prompt-file" },
        .{ .args = &.{ "--prompt-file", "p.txt", "extra" }, .want = "cannot combine --prompt-file with positional arguments" },
        .{ .args = &.{ "extra", "--prompt-file", "p.txt" }, .want = "cannot combine --prompt-file with positional arguments" },
        .{ .args = &.{ "sessions", "--prompt-file", "p.txt" }, .want = "cannot combine --prompt-file with positional arguments" },
    };
    for (cases) |c| {
        var cfg: oi.config.Config = .{ .cwd = "/w", .data_dir = "/d", .db_path = "/d/oi.db" };
        var cli: Cli = .{};
        var diag: ArgDiag = .{};
        try std.testing.expectError(error.InvalidArgs, parseArgs(a, c.args, &cfg, &cli, &diag));
        try std.testing.expectEqualStrings(c.want, diag.message());
    }
}

test "readPromptFile reads multi-line files and rejects missing or empty files" {
    var threaded: Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const root = try tmp.dir.realPathFileAlloc(io, ".", a);
    try tmp.dir.writeFile(io, .{ .sub_path = "multi.txt", .data = "  line one\nline two\n\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "empty.txt", .data = "" });
    try tmp.dir.writeFile(io, .{ .sub_path = "blank.txt", .data = "   \t\r\n  \n" });

    var diag: ArgDiag = .{};
    const multi_path = try util.join(a, &.{ root, "multi.txt" });
    const got = try readPromptFile(a, io, multi_path, &diag);
    try std.testing.expectEqualStrings("  line one\nline two", got);

    const empty_path = try util.join(a, &.{ root, "empty.txt" });
    try std.testing.expectError(error.InvalidArgs, readPromptFile(a, io, empty_path, &diag));
    try std.testing.expect(std.mem.find(u8, diag.message(), "is empty") != null);

    const blank_path = try util.join(a, &.{ root, "blank.txt" });
    try std.testing.expectError(error.InvalidArgs, readPromptFile(a, io, blank_path, &diag));
    try std.testing.expect(std.mem.find(u8, diag.message(), "is empty") != null);

    const missing_path = try util.join(a, &.{ root, "nope.txt" });
    try std.testing.expectError(error.InvalidArgs, readPromptFile(a, io, missing_path, &diag));
    try std.testing.expect(std.mem.find(u8, diag.message(), "cannot read prompt file") != null);

    try std.testing.expectError(error.InvalidArgs, readPromptFile(a, io, "", &diag));
    try std.testing.expectEqualStrings("--prompt-file needs a path", diag.message());
}

test {
    _ = commands;
    _ = repl;
    _ = tui;
    _ = term;
    _ = update;
    _ = Md;
    _ = osc;
    _ = @import("cli/screen.zig");
}
