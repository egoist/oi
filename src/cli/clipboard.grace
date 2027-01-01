//! Reading an image from the system clipboard (Ctrl+V in TUI) and
//! detecting dragged/copied local file paths from pasted text.

use std.str
use std.fs
use std.sys
use std.enc
use std.collections.{Dict}
use util
use media

fn run_capture(argv: StrVec) -> Bytes {
    if argv.len() == 0 { return Bytes.new() }
    var cmd = sys.Command.from_argv(argv)
    cmd.stdin(sys.STDIO_NULL)
    cmd.stdout(sys.STDIO_PIPE)
    cmd.stderr(sys.STDIO_NULL)
    cmd.new_session(str.eq(sys.os(), "windows")) // keeps PowerShell away from our console
    var ch = cmd.spawn()
    if !ch.is_valid() { return Bytes.new() }
    var out = Bytes.new()
    while true {
        let chunk = ch.read_stdout(65536)
        if chunk.len() == 0 { break }
        if out.len() + chunk.len() <= 64 * 1024 * 1024 {
            out.push_bytes(chunk)
        }
    }
    let code = ch.wait()
    ch.close_pipes()
    if code != 0 { return Bytes.new() }
    out
}

fn hex_val(c: i64) -> i64 {
    if c >= 48 && c <= 57 { return c - 48 }
    if c >= 97 && c <= 102 { return c - 97 + 10 }
    if c >= 65 && c <= 70 { return c - 65 + 10 }
    -1
}

fn decode_hex(s: str) -> Bytes {
    let n = str.len(s) / 2
    var out = Bytes.with_capacity(n)
    var i: i64 = 0
    while i < n {
        let hi = hex_val(str.byte_at(s, i * 2))
        let lo = hex_val(str.byte_at(s, i * 2 + 1))
        if hi < 0 || lo < 0 { return Bytes.new() }
        out.push((hi << 4) | lo)
        i += 1
    }
    out
}

fn powershell(script: str) -> StrVec {
    var argv = StrVec.new()
    argv.push("powershell.exe"); argv.push("-NoProfile"); argv.push("-NonInteractive"); argv.push("-STA"); argv.push("-Command"); argv.push(script)
    argv
}

/// Copies `text` in a Windows console that does not take it from an escape sequence.
pub fn write_windows(text: str) {
    var cmd = sys.Command.from_argv(powershell("[Console]::InputEncoding = New-Object Text.UTF8Encoding \$false; Set-Clipboard -Value ([Console]::In.ReadToEnd())"))
    cmd.stdin(sys.STDIO_PIPE)
    cmd.stdout(sys.STDIO_NULL)
    cmd.stderr(sys.STDIO_NULL)
    cmd.new_session(true) // it changes the code page of its console, which must not be ours
    var ch = cmd.spawn()
    if !ch.is_valid() { return }
    let _ = ch.write_stdin(text)
    ch.close_stdin()
    let _ = ch.wait()
    ch.close_pipes()
}

pub fn read_image(env: Dict) -> Bytes {
    let os = sys.os()
    if str.eq(os, "windows") {
        let b64 = run_capture(powershell("Add-Type -AssemblyName System.Windows.Forms, System.Drawing; \$i = [Windows.Forms.Clipboard]::GetImage(); if (\$i) { \$m = New-Object IO.MemoryStream; \$i.Save(\$m, [Drawing.Imaging.ImageFormat]::Png); [Convert]::ToBase64String(\$m.ToArray()) }")).to_str()
        let bytes = enc.base64_decode(util.trim_space(b64))
        if media.sniff_image(bytes) != media.FMT_NONE { return bytes }
        return Bytes.new()
    }
    if str.eq(os, "macos") {
        var argv = StrVec.new()
        argv.push("osascript"); argv.push("-e"); argv.push("the clipboard as \u{00AB}class PNGf\u{00BB}")
        let out = run_capture(argv).to_str()
        let start = str.find(out, "PNGf")
        if start < 0 { return Bytes.new() }
        let rest = str.slice(out, start + 4, str.len(out))
        let end = str.find(rest, "\u{00BB}")
        let hex = util.trim_space(if end >= 0 { str.slice(rest, 0, end) } else { rest })
        let bytes = decode_hex(hex)
        if media.sniff_image(bytes) != media.FMT_NONE { return bytes }
        return Bytes.new()
    }
    var preferred = StrVec.new()
    preferred.push("image/png")
    preferred.push("image/jpeg")
    preferred.push("image/webp")
    preferred.push("image/gif")

    if str.len(util.env_get(env, "WAYLAND_DISPLAY")) > 0 {
        var la = StrVec.new(); la.push("wl-paste"); la.push("--list-types")
        let types = run_capture(la).to_str()
        if str.len(types) > 0 {
            var i: i64 = 0
            while i < preferred.len() {
                let t = preferred.get(i)
                if str.find(types, t) >= 0 {
                    var ga = StrVec.new(); ga.push("wl-paste"); ga.push("--no-newline"); ga.push("--type"); ga.push(t)
                    let bytes = run_capture(ga)
                    if media.sniff_image(bytes) != media.FMT_NONE { return bytes }
                }
                i += 1
            }
        }
    }
    if str.len(util.env_get(env, "DISPLAY")) > 0 {
        var la = StrVec.new()
        la.push("xclip"); la.push("-selection"); la.push("clipboard"); la.push("-t"); la.push("TARGETS"); la.push("-o")
        let types = run_capture(la).to_str()
        if str.len(types) > 0 {
            var i: i64 = 0
            while i < preferred.len() {
                let t = preferred.get(i)
                if str.find(types, t) >= 0 {
                    var ga = StrVec.new()
                    ga.push("xclip"); ga.push("-selection"); ga.push("clipboard"); ga.push("-t"); ga.push(t); ga.push("-o")
                    let bytes = run_capture(ga)
                    if media.sniff_image(bytes) != media.FMT_NONE { return bytes }
                }
                i += 1
            }
        }
    }
    Bytes.new()
}

pub fn file_path(env: Dict, pasted: str) -> str with fs.Read {
    var p = util.trim_space(pasted)
    if str.len(p) == 0 || str.find(p, "\n") >= 0 { return "" }
    let n = str.len(p)
    if n >= 2 {
        let a = str.byte_at(p, 0)
        let b = str.byte_at(p, n - 1)
        if (a == 39 && b == 39) || (a == 34 && b == 34) {
            p = str.slice(p, 1, n - 1)
        }
    }
    let from_uri = str.starts_with(p, "file://")
    if from_uri { p = str.slice(p, 7, str.len(p)) }
    let tilde = str.starts_with(p, "~/")
    let looks_abs = from_uri || util.is_abs(p) || tilde
    if !looks_abs && !media.has_image_extension(p) { return "" }
    var unesc = util.replace_all(util.replace_all(p, "\\ ", " "), "%20", " ")
    if tilde {
        let home = util.home_dir(env)
        if str.len(home) == 0 { return "" }
        unesc = util.path_join(home, str.slice(unesc, 2, str.len(unesc)))
    }
    if !fs.exists(unesc) || fs.is_dir(unesc) { return "" }
    unesc
}

pub fn image_path(env: Dict, pasted: str) -> str with fs.Read {
    let p = file_path(env, pasted)
    if str.len(p) > 0 && media.has_image_extension(p) { return p }
    ""
}
