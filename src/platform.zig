//! The few process primitives that differ between POSIX and Windows.

const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const Io = std.Io;

const is_windows = builtin.os.tag == .windows;

/// The environment helper programs inherit (clipboard, keychain, browser,
/// updater): the process environment minus what no child may see, such as
/// the terminal's `OSC7577_TOKEN`. Null: the process environment as is.
/// Shell, MCP and hook children get `Kernel.child_env` instead.
pub var inherited_env: ?*const std.process.Environ.Map = null;

pub fn pid() i64 {
    if (is_windows) return std.os.windows.GetCurrentProcessId();
    return std.c.getpid();
}

const UnixFallbacks = struct {
    bash: ?[]const u8 = "/bin/bash",
    sh: ?[]const u8 = "/bin/sh",
};

const UnixShell = struct {
    path: []u8,
    kind: enum { custom, bash, sh },

    fn deinit(self: UnixShell, a: Allocator) void {
        a.free(self.path);
    }
};

/// The argv the bash tool runs `cmd` with. Honors `OI_SHELL` on all platforms.
/// On Unix: resolves `bash` via `PATH` (or `/bin/bash`), falling back to `sh`
/// (via `PATH` or `/bin/sh`). On Windows: Git for Windows' bash when installed
/// (models write bash), else PowerShell.
/// `argv` and `argv[0]` are allocated in `a`; `cmd` is borrowed.
pub fn shellArgv(a: Allocator, io: Io, env: *const std.process.Environ.Map, cmd: []const u8) Allocator.Error![]const []const u8 {
    if (env.get("OI_SHELL")) |v| if (v.len > 0) {
        const sh = try a.dupe(u8, v);
        errdefer a.free(sh);
        return a.dupe([]const u8, &.{ sh, "-c", cmd });
    };
    if (is_windows) {
        if (try findWindowsBash(a, io, env)) |bash| {
            errdefer a.free(bash);
            return a.dupe([]const u8, &.{ bash, "-c", cmd });
        }
        const ps = try a.dupe(u8, "powershell.exe");
        errdefer a.free(ps);
        return a.dupe([]const u8, &.{ ps, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", cmd });
    }
    const sh = try resolveUnixShell(a, io, env, .{});
    errdefer sh.deinit(a);
    return a.dupe([]const u8, &.{ sh.path, "-c", cmd });
}

/// Frees an argv slice returned by `shellArgv`.
pub fn freeShellArgv(a: Allocator, argv: []const []const u8) void {
    if (argv.len > 0) a.free(argv[0]);
    a.free(argv);
}

/// The resolved shell executable path (for `oi doctor`). Caller owns the returned slice.
pub fn shellPath(a: Allocator, io: Io, env: *const std.process.Environ.Map) Allocator.Error![]u8 {
    if (env.get("OI_SHELL")) |v| if (v.len > 0) return a.dupe(u8, v);
    if (is_windows) {
        if (try findWindowsBash(a, io, env)) |bash| return bash;
        return a.dupe(u8, "powershell.exe");
    }
    return (try resolveUnixShell(a, io, env, .{})).path;
}

/// Human-readable name of the resolved shell (for the system prompt).
/// Returns either a static string or a subslice of `OI_SHELL` in `env`;
/// any temporary allocations in `a` are freed before returning.
pub fn shellName(a: Allocator, io: Io, env: *const std.process.Environ.Map) []const u8 {
    if (env.get("OI_SHELL")) |v| if (v.len > 0) return shellDisplayName(v);
    if (is_windows) {
        const bash = findWindowsBash(a, io, env) catch return "powershell";
        if (bash) |p| {
            a.free(p);
            return "bash (Git for Windows)";
        }
        return "powershell";
    }
    return unixShellName(a, io, env, .{});
}

fn unixShellName(a: Allocator, io: Io, env: *const std.process.Environ.Map, fallbacks: UnixFallbacks) []const u8 {
    if (env.get("OI_SHELL")) |v| if (v.len > 0) return shellDisplayName(v);
    const sh = resolveUnixShell(a, io, env, fallbacks) catch return "sh";
    defer sh.deinit(a);
    return switch (sh.kind) {
        .bash => "bash",
        .sh => "sh",
        .custom => unreachable,
    };
}

fn shellDisplayName(p: []const u8) []const u8 {
    const trimmed = std.mem.trimEnd(u8, p, if (is_windows) "\\/" else "/");
    if (trimmed.len == 0) return p;
    const base = if (is_windows) blk: {
        const i = std.mem.findLastAny(u8, trimmed, "\\/");
        break :blk if (i) |pos| trimmed[pos + 1 ..] else trimmed;
    } else std.fs.path.basename(trimmed);
    if (is_windows and base.len > 4 and std.ascii.eqlIgnoreCase(base[base.len - 4 ..], ".exe")) {
        return base[0 .. base.len - 4];
    }
    return base;
}

fn resolveUnixShell(a: Allocator, io: Io, env: *const std.process.Environ.Map, fallbacks: UnixFallbacks) Allocator.Error!UnixShell {
    if (env.get("OI_SHELL")) |v| if (v.len > 0) {
        return .{ .path = try a.dupe(u8, v), .kind = .custom };
    };
    const path_env = env.get("PATH") orelse "";
    if (try findInPath(a, io, path_env, "bash")) |p| {
        return .{ .path = p, .kind = .bash };
    }
    if (fallbacks.bash) |fb| if (isExecutable(io, fb)) {
        return .{ .path = try a.dupe(u8, fb), .kind = .bash };
    };
    if (try findInPath(a, io, path_env, "sh")) |p| {
        return .{ .path = p, .kind = .sh };
    }
    if (fallbacks.sh) |fb| if (isExecutable(io, fb)) {
        return .{ .path = try a.dupe(u8, fb), .kind = .sh };
    };
    return .{ .path = try a.dupe(u8, "sh"), .kind = .sh };
}

fn findInPath(a: Allocator, io: Io, path_env: []const u8, name: []const u8) Allocator.Error!?[]u8 {
    var it = std.mem.splitScalar(u8, path_env, ':');
    while (it.next()) |dir| {
        if (dir.len == 0) continue;
        const candidate = try std.fs.path.join(a, &.{ dir, name });
        if (isExecutable(io, candidate)) return candidate;
        a.free(candidate);
    }
    return null;
}

/// `name` on PATH (on Windows, `name.exe`); null when it is not there.
/// Caller owns the result.
pub fn findExecutable(a: Allocator, io: Io, env: *const std.process.Environ.Map, name: []const u8) Allocator.Error!?[]u8 {
    const path_env = env.get("PATH") orelse return null;
    if (!is_windows) return findInPath(a, io, path_env, name);
    var it = std.mem.splitScalar(u8, path_env, ';');
    while (it.next()) |dir| {
        const trimmed = std.mem.trimEnd(u8, dir, "\\/");
        if (trimmed.len == 0) continue;
        const candidate = try std.mem.concat(a, u8, &.{ trimmed, "\\", name, ".exe" });
        if (isExecutable(io, candidate)) return candidate;
        a.free(candidate);
    }
    return null;
}

fn isExecutable(io: Io, p: []const u8) bool {
    const st = Io.Dir.cwd().statFile(io, p, .{}) catch return false;
    if (st.kind != .file) return false;
    if (Io.File.Permissions.has_executable_bit) {
        if (st.permissions.toMode() & 0o111 == 0) return false;
        Io.Dir.cwd().access(io, p, .{ .execute = true }) catch return false;
    }
    return true;
}

fn findWindowsBash(a: Allocator, io: Io, env: *const std.process.Environ.Map) Allocator.Error!?[]u8 {
    // System32\bash.exe is the WSL launcher, which runs in another filesystem.
    var it = std.mem.splitScalar(u8, env.get("PATH") orelse "", ';');
    while (it.next()) |dir| {
        if (dir.len == 0 or std.ascii.findIgnoreCase(dir, "system32") != null) continue;
        const trimmed = std.mem.trimEnd(u8, dir, "\\/");
        if (trimmed.len == 0) continue;
        const candidate = try std.mem.concat(a, u8, &.{ trimmed, "\\bash.exe" });
        if (isExecutable(io, candidate)) return candidate;
        a.free(candidate);
    }
    for ([_][]const u8{ "ProgramFiles", "ProgramW6432", "LOCALAPPDATA" }) |name| {
        const base = env.get(name) orelse continue;
        const trimmed = std.mem.trimEnd(u8, base, "\\/");
        if (trimmed.len == 0) continue;
        for ([_][]const u8{ "\\Git\\bin\\bash.exe", "\\Programs\\Git\\bin\\bash.exe" }) |suffix| {
            const candidate = try std.mem.concat(a, u8, &.{ trimmed, suffix });
            if (isExecutable(io, candidate)) return candidate;
            a.free(candidate);
        }
    }
    return null;
}

/// Stops `child` and its descendants. The sandbox helper makes each child a
/// session leader, so on POSIX the whole process group gets the signal;
/// Windows has no process groups to signal, so taskkill /T ends the tree.
pub fn killTree(a: Allocator, io: Io, child: *std.process.Child) void {
    const id = child.id orelse return;
    if (is_windows) {
        const child_pid = win32.GetProcessId(id);
        const pid_s = std.fmt.allocPrint(a, "{d}", .{child_pid}) catch return;
        if (std.process.run(a, io, .{ .argv = &.{ "taskkill", "/F", "/T", "/PID", pid_s }, .environ_map = inherited_env })) |_| {} else |_| {}
    } else {
        _ = std.c.kill(-id, .KILL);
        _ = std.c.kill(id, .KILL);
    }
}

/// Ignores SIGPIPE so a closed socket or pipe surfaces as an error.
pub fn ignoreSigpipe() void {
    if (is_windows) return;
    const act: std.posix.Sigaction = .{ .handler = .{ .handler = std.posix.SIG.IGN }, .mask = std.posix.sigemptyset(), .flags = 0 };
    std.posix.sigaction(.PIPE, &act, null);
}

/// An anonymous pipe: `[0]` reads, `[1]` writes. Both ends are inheritable
/// only when handed to a child.
pub fn pipe() ![2]Io.File {
    if (is_windows) {
        const windows = std.os.windows;
        var rd: windows.HANDLE = undefined;
        var wr: windows.HANDLE = undefined;
        var sa: windows.SECURITY_ATTRIBUTES = .{ .nLength = @sizeOf(windows.SECURITY_ATTRIBUTES), .lpSecurityDescriptor = null, .bInheritHandle = .TRUE };
        if (win32.CreatePipe(&rd, &wr, &sa, 0) == .FALSE) return error.PipeFailed;
        return .{ .{ .handle = rd, .flags = .{ .nonblocking = false } }, .{ .handle = wr, .flags = .{ .nonblocking = false } } };
    }
    var fds: [2]std.c.fd_t = undefined;
    if (builtin.os.tag.isDarwin()) {
        // no pipe2 on macOS
        if (std.c.pipe(&fds) != 0) return error.PipeFailed;
        for (fds) |fd| _ = std.c.fcntl(fd, std.c.F.SETFD, @as(c_int, std.c.FD_CLOEXEC));
    } else if (std.c.pipe2(&fds, .{ .CLOEXEC = true }) != 0) return error.PipeFailed;
    return .{ .{ .handle = fds[0], .flags = .{ .nonblocking = false } }, .{ .handle = fds[1], .flags = .{ .nonblocking = false } } };
}

/// kernel32 entry points std.os.windows does not declare.
const win32 = if (is_windows) struct {
    const windows = std.os.windows;
    extern "kernel32" fn GetProcessId(process: windows.HANDLE) callconv(.winapi) u32;
    extern "kernel32" fn CreatePipe(r: *windows.HANDLE, w: *windows.HANDLE, sa: ?*windows.SECURITY_ATTRIBUTES, size: u32) callconv(.winapi) windows.BOOL;
} else struct {};

test "OI_SHELL override" {
    const a = std.testing.allocator;
    var threaded: Io.Threaded = .init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var env: std.process.Environ.Map = .init(a);
    defer env.deinit();

    try env.put("OI_SHELL", "/custom/bin/zsh");
    const argv = try shellArgv(a, io, &env, "echo hi");
    defer freeShellArgv(a, argv);
    try std.testing.expectEqual(@as(usize, 3), argv.len);
    try std.testing.expectEqualStrings("/custom/bin/zsh", argv[0]);
    try std.testing.expectEqualStrings("-c", argv[1]);
    try std.testing.expectEqualStrings("echo hi", argv[2]);

    const p = try shellPath(a, io, &env);
    defer a.free(p);
    try std.testing.expectEqualStrings("/custom/bin/zsh", p);
    try std.testing.expectEqualStrings("zsh", shellName(a, io, &env));

    try env.put("OI_SHELL", "fish");
    try std.testing.expectEqualStrings("fish", shellName(a, io, &env));

    try env.put("OI_SHELL", "/run/current-system/sw/bin/bash/");
    try std.testing.expectEqualStrings("bash", shellName(a, io, &env));
}

test "Unix PATH resolution skips non-executable files and directories and follows symlinks" {
    if (is_windows) return error.SkipZigTest;
    const a = std.testing.allocator;
    var threaded: Io.Threaded = .init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(root);

    // dir_entry/bash is a directory; noexec_entry/bash is non-executable;
    // real_entry/bash is an executable file; link_entry/bash symlinks to it.
    try tmp.dir.createDirPath(io, "dir_entry/bash");
    try tmp.dir.createDirPath(io, "noexec_entry");
    try tmp.dir.writeFile(io, .{ .sub_path = "noexec_entry/bash", .data = "#!/bin/sh\n" });
    try tmp.dir.createDirPath(io, "real_entry");
    try tmp.dir.writeFile(io, .{
        .sub_path = "real_entry/bash",
        .data = "#!/bin/sh\n",
        .flags = .{ .permissions = .executable_file },
    });
    try tmp.dir.createDirPath(io, "link_entry");
    const real_bash = try std.fs.path.join(a, &.{ root, "real_entry", "bash" });
    defer a.free(real_bash);
    try tmp.dir.symLink(io, real_bash, "link_entry/bash", .{});

    const dir_entry = try std.fs.path.join(a, &.{ root, "dir_entry" });
    defer a.free(dir_entry);
    const noexec_entry = try std.fs.path.join(a, &.{ root, "noexec_entry" });
    defer a.free(noexec_entry);
    const real_entry = try std.fs.path.join(a, &.{ root, "real_entry" });
    defer a.free(real_entry);
    const link_entry = try std.fs.path.join(a, &.{ root, "link_entry" });
    defer a.free(link_entry);

    // Empty OI_SHELL should be ignored in favor of PATH lookup.
    const path_val = try std.fmt.allocPrint(a, ":{s}:{s}:{s}", .{ dir_entry, noexec_entry, real_entry });
    defer a.free(path_val);
    var env: std.process.Environ.Map = .init(a);
    defer env.deinit();
    try env.put("OI_SHELL", "");
    try env.put("PATH", path_val);

    const argv = try shellArgv(a, io, &env, "true");
    defer freeShellArgv(a, argv);
    try std.testing.expectEqual(@as(usize, 3), argv.len);
    try std.testing.expectEqualStrings(real_bash, argv[0]);
    try std.testing.expectEqualStrings("-c", argv[1]);
    try std.testing.expectEqualStrings("true", argv[2]);

    const p = try shellPath(a, io, &env);
    defer a.free(p);
    try std.testing.expectEqualStrings(real_bash, p);
    try std.testing.expectEqualStrings("bash", shellName(a, io, &env));

    // Symlinked bash (as on NixOS /run/current-system/sw/bin/bash) resolves cleanly.
    try env.put("PATH", link_entry);
    const expected_link = try std.fs.path.join(a, &.{ root, "link_entry", "bash" });
    defer a.free(expected_link);
    const link_p = try shellPath(a, io, &env);
    defer a.free(link_p);
    try std.testing.expectEqualStrings(expected_link, link_p);
    try std.testing.expectEqualStrings("bash", shellName(a, io, &env));
}

test "Unix fallback order when bash is unavailable" {
    if (is_windows) return error.SkipZigTest;
    const a = std.testing.allocator;
    var threaded: Io.Threaded = .init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(root);

    try tmp.dir.createDirPath(io, "empty_bin");
    try tmp.dir.createDirPath(io, "sh_bin");
    try tmp.dir.writeFile(io, .{
        .sub_path = "sh_bin/sh",
        .data = "#!/bin/sh\n",
        .flags = .{ .permissions = .executable_file },
    });
    try tmp.dir.createDirPath(io, "fb");
    try tmp.dir.writeFile(io, .{
        .sub_path = "fb/bash",
        .data = "#!/bin/sh\n",
        .flags = .{ .permissions = .executable_file },
    });
    try tmp.dir.writeFile(io, .{
        .sub_path = "fb/sh",
        .data = "#!/bin/sh\n",
        .flags = .{ .permissions = .executable_file },
    });

    const empty_bin = try std.fs.path.join(a, &.{ root, "empty_bin" });
    defer a.free(empty_bin);
    const sh_bin = try std.fs.path.join(a, &.{ root, "sh_bin" });
    defer a.free(sh_bin);
    const sh_in_path = try std.fs.path.join(a, &.{ sh_bin, "sh" });
    defer a.free(sh_in_path);
    const fb_bash = try std.fs.path.join(a, &.{ root, "fb", "bash" });
    defer a.free(fb_bash);
    const fb_sh = try std.fs.path.join(a, &.{ root, "fb", "sh" });
    defer a.free(fb_sh);

    var env: std.process.Environ.Map = .init(a);
    defer env.deinit();

    // 1. PATH has no bash, fallback /bin/bash exists -> uses fallback bash.
    try env.put("PATH", empty_bin);
    {
        const fb: UnixFallbacks = .{ .bash = fb_bash, .sh = fb_sh };
        const sh = try resolveUnixShell(a, io, &env, fb);
        defer sh.deinit(a);
        try std.testing.expectEqualStrings(fb_bash, sh.path);
        try std.testing.expectEqualStrings("bash", unixShellName(a, io, &env, fb));
    }

    // 2. No bash in PATH or fallback, sh exists in PATH -> uses sh from PATH.
    try env.put("PATH", sh_bin);
    {
        const fb: UnixFallbacks = .{ .bash = null, .sh = fb_sh };
        const sh = try resolveUnixShell(a, io, &env, fb);
        defer sh.deinit(a);
        try std.testing.expectEqualStrings(sh_in_path, sh.path);
        try std.testing.expectEqualStrings("sh", unixShellName(a, io, &env, fb));
    }

    // 3. No bash anywhere and no sh in PATH -> falls back to /bin/sh.
    try env.put("PATH", empty_bin);
    {
        const fb: UnixFallbacks = .{ .bash = null, .sh = fb_sh };
        const sh = try resolveUnixShell(a, io, &env, fb);
        defer sh.deinit(a);
        try std.testing.expectEqualStrings(fb_sh, sh.path);
        try std.testing.expectEqualStrings("sh", unixShellName(a, io, &env, fb));
    }

    // 4. Nothing exists anywhere -> falls back to bare "sh".
    try env.put("PATH", "");
    {
        const fb: UnixFallbacks = .{ .bash = null, .sh = null };
        const sh = try resolveUnixShell(a, io, &env, fb);
        defer sh.deinit(a);
        try std.testing.expectEqualStrings("sh", sh.path);
        try std.testing.expectEqualStrings("sh", unixShellName(a, io, &env, fb));
    }
}
