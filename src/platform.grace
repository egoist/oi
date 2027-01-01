//! OS-specific process and shell helpers.

use std.str
use std.fs
use std.sys
use std.collections.{Dict}
use util

pub fn pid() -> i64 {
    sys.pid()
}

pub fn ignore_sigpipe() {
    sys.ignore_sigpipe()
}

fn find_in_path(path_env: str, name: str) -> str with fs.Read {
    let dirs = str.split(path_env, ":")
    var i: i64 = 0
    while i < dirs.len() {
        let dir = dirs.get(i)
        if str.len(dir) > 0 {
            let cand = util.path_join(dir, name)
            if fs.is_executable(cand) { return cand }
        }
        i += 1
    }
    ""
}

fn find_windows_bash(env: Dict) -> str with fs.Read {
    // System32\bash.exe is the WSL launcher, which runs in another filesystem.
    let path_env = util.env_get(env, "PATH")
    let dirs = str.split(path_env, ";")
    var i: i64 = 0
    while i < dirs.len() {
        let dir = dirs.get(i)
        if str.len(dir) > 0 && !str.contains(str.to_lower(dir), "system32") {
            let trimmed = util.trim_end_chars(dir, "\\/")
            if str.len(trimmed) > 0 {
                let cand = trimmed + "\\bash.exe"
                if fs.is_executable(cand) { return cand }
            }
        }
        i += 1
    }
    var roots = StrVec.new()
    roots.push("ProgramFiles")
    roots.push("ProgramW6432")
    roots.push("LOCALAPPDATA")
    var ri: i64 = 0
    while ri < roots.len() {
        let base = util.env_get(env, roots.get(ri))
        if str.len(base) > 0 {
            let trimmed = util.trim_end_chars(base, "\\/")
            if str.len(trimmed) > 0 {
                let c1 = trimmed + "\\Git\\bin\\bash.exe"
                if fs.is_executable(c1) { return c1 }
                let c2 = trimmed + "\\Programs\\Git\\bin\\bash.exe"
                if fs.is_executable(c2) { return c2 }
            }
        }
        ri += 1
    }
    ""
}

pub fn shell_path(env: Dict) -> str with fs.Read {
    let custom = util.env_get(env, "OI_SHELL")
    if str.len(custom) > 0 { return custom }
    if str.eq(sys.os(), "windows") {
        let wb = find_windows_bash(env)
        if str.len(wb) > 0 { return wb }
        return "powershell.exe"
    }
    let path_env = util.env_get(env, "PATH")
    let b = find_in_path(path_env, "bash")
    if str.len(b) > 0 { return b }
    if fs.is_executable("/bin/bash") { return "/bin/bash" }
    let s = find_in_path(path_env, "sh")
    if str.len(s) > 0 { return s }
    if fs.is_executable("/bin/sh") { return "/bin/sh" }
    "sh"
}

pub fn shell_name(env: Dict) -> str with fs.Read {
    let custom = util.env_get(env, "OI_SHELL")
    if str.len(custom) > 0 {
        let trimmed = util.trim_end_chars(custom, "\\/")
        if str.len(trimmed) == 0 { return custom }
        let base = util.basename(trimmed)
        if str.eq(sys.os(), "windows") && str.len(base) > 4 && util.eq_ignore_ascii_case(str.slice(base, str.len(base) - 4, str.len(base)), ".exe") {
            return str.slice(base, 0, str.len(base) - 4)
        }
        return if str.len(base) > 0 { base } else { custom }
    }
    if str.eq(sys.os(), "windows") {
        let wb = find_windows_bash(env)
        if str.len(wb) > 0 { return "bash (Git for Windows)" }
        return "powershell"
    }
    let p = shell_path(env)
    let trimmed = util.trim_end_chars(p, "/")
    if str.len(trimmed) == 0 { return "sh" }
    let base = util.basename(trimmed)
    if str.len(base) > 0 { return base }
    "sh"
}

pub fn shell_argv(env: Dict, cmd: str) -> StrVec with fs.Read {
    var out = StrVec.new()
    let custom = util.env_get(env, "OI_SHELL")
    if str.len(custom) > 0 {
        out.push(custom)
        out.push("-c")
        out.push(cmd)
        return out
    }
    if str.eq(sys.os(), "windows") {
        let wb = find_windows_bash(env)
        if str.len(wb) > 0 {
            out.push(wb)
            out.push("-c")
            out.push(cmd)
            return out
        }
        out.push("powershell.exe")
        out.push("-NoLogo")
        out.push("-NoProfile")
        out.push("-NonInteractive")
        out.push("-Command")
        out.push(cmd)
        return out
    }
    out.push(shell_path(env))
    out.push("-c")
    out.push(cmd)
    out
}

test "platform shell_path" {
    var env = Dict.new()
    env.set("OI_SHELL", "/custom/bin/zsh")
    assert(str.eq(shell_path(env), "/custom/bin/zsh"))
    assert(str.eq(shell_name(env), "zsh"))
}
