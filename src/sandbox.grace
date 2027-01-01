//! OS sandbox plane: Linux Landlock (ABI v1–v5) and macOS Seatbelt via `std.sandbox`.
//!
//! Shell commands and stdio MCP servers re-exec `oi __sandbox <policy> -- cmd...`
//! so confinement is inherited by every descendant while the kernel stays unconfined.

use std.str
use std.fs
use std.sys
use std.sandbox as os_sandbox
use std.collections.{Dict}
use util
use config

pub fn available() -> bool with fs.Read {
    os_sandbox.available()
}

pub fn describe() -> str with fs.Read {
    os_sandbox.describe()
}

/// True when commands run under the given sandbox mode & scope confinement go through `oi __sandbox`.
pub fn is_enabled(sandbox_mode: i64, self_exe: str, network: bool, roots_narrowed: bool) -> bool {
    if str.len(self_exe) == 0 { return false }
    let os = sys.os()
    if !str.eq(os, "linux") && !str.eq(os, "macos") && sandbox_mode != config.SANDBOX_REQUIRE {
        return false
    }
    sandbox_mode != config.SANDBOX_OFF || !network || roots_narrowed
}

/// Wraps `argv` with `<self_exe> __sandbox --write <root>... --net on|off [--require] -- <argv...>`.
pub fn wrap_argv(
    self_exe: str,
    sandbox_mode: i64,
    env: Dict,
    write_roots: StrVec,
    extra_roots: StrVec,
    network: bool,
    roots_narrowed: bool,
    argv: StrVec,
) -> StrVec with fs.Read {
    if !is_enabled(sandbox_mode, self_exe, network, roots_narrowed) {
        return clone_strvec(argv)
    }
    var out = StrVec.with_capacity(argv.len() + write_roots.len() * 2 + extra_roots.len() * 2 + 8)
    out.push(self_exe)
    out.push("__sandbox")
    var i: i64 = 0
    while i < write_roots.len() {
        out.push("--write")
        out.push(write_roots.get(i))
        i += 1
    }
    let tmp = util.canonical_path(env, "/", util.temp_dir(env))
    out.push("--write")
    out.push(tmp)
    var j: i64 = 0
    while j < extra_roots.len() {
        out.push("--write")
        out.push(extra_roots.get(j))
        j += 1
    }
    out.push("--net")
    out.push(if network { "on" } else { "off" })
    if sandbox_mode == config.SANDBOX_REQUIRE {
        out.push("--require")
    }
    out.push("--")
    var k: i64 = 0
    while k < argv.len() {
        out.push(argv.get(k))
        k += 1
    }
    out
}

fn clone_strvec(v: StrVec) -> StrVec {
    var out = StrVec.with_capacity(v.len())
    var i: i64 = 0
    while i < v.len() { out.push(v.get(i)); i += 1 }
    out
}

/// Entry point of the `oi __sandbox` helper.
/// Returns an exit code only on failure; on success the process image is replaced.
@cold
pub fn main_helper(args: StrVec) -> i64 with fs.Read {
    var roots = StrVec.new()
    var allow_net = false
    var req = false
    var i: i64 = 0
    while i < args.len() {
        let arg = args.get(i)
        if str.eq(arg, "--") {
            i += 1
            break
        }
        if str.eq(arg, "--write") {
            if i + 1 < args.len() { roots.push(args.get(i + 1)) }
            i += 2
        } else if str.eq(arg, "--net") {
            allow_net = i + 1 < args.len() && str.eq(args.get(i + 1), "on")
            i += 2
        } else if str.eq(arg, "--require") {
            req = true
            i += 1
        } else {
            eprintln("oi __sandbox: unknown flag " + arg)
            return 2
        }
    }
    var cmd = StrVec.new()
    while i < args.len() {
        cmd.push(args.get(i))
        i += 1
    }
    if cmd.len() == 0 {
        eprintln("oi __sandbox: missing command")
        return 2
    }
    let err = os_sandbox.confine_and_exec(roots, allow_net, req, cmd)
    eprintln("oi sandbox: " + err)
    126
}

test "sandbox describe and wrap" {
    let desc = describe()
    assert(str.len(desc) > 0)
    var roots = StrVec.new(); roots.push("/tmp")
    var argv = StrVec.new(); argv.push("echo"); argv.push("hi")
    let w = wrap_argv("/bin/oi", config.SANDBOX_ON, util.capture_env(), roots, StrVec.new(), false, false, argv)
    if !available() {
        assert(w.len() == 2 && str.eq(w.get(0), "echo")) // no sandbox here, as on Windows: run as is
        return
    }
    assert(w.len() >= 8)
    assert(str.eq(w.get(0), "/bin/oi") && str.eq(w.get(1), "__sandbox"))
}
