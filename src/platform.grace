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

pub fn shell_path(env: Dict) -> str with fs.Read {
    let custom = util.env_get(env, "OI_SHELL")
    if str.len(custom) > 0 { return custom }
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
    let p = shell_path(env)
    let trimmed = util.trim_end_chars(p, "/")
    if str.len(trimmed) == 0 { return "sh" }
    let base = util.basename(trimmed)
    if str.len(base) > 0 { return base }
    "sh"
}

pub fn shell_argv(env: Dict, cmd: str) -> StrVec with fs.Read {
    var out = StrVec.new()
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
