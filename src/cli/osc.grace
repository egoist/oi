//! Terminal emulator reporting: OSC 7501 (program status) and OSC 7577 (program resume).

use std.str
use std.enc
use std.crypto
use util

const INTRO_STATUS: str = "\x1b]7501;"
const INTRO_RESUME: str = "\x1b]7577;"
const BELL: str = "\x07"

pub const APP: str = "oi"
pub const TOKEN_VAR: str = "OSC7577_TOKEN"

pub const STATE_IDLE: i64    = 0
pub const STATE_WORKING: i64 = 1
pub const STATE_DONE: i64    = 2
pub const STATE_BLOCKED: i64 = 3
pub const STATE_ERROR: i64   = 4

pub const KIND_NONE: i64       = 0
pub const KIND_PERMISSION: i64 = 1
pub const KIND_QUESTION: i64   = 2
pub const KIND_AUTH: i64       = 3

const TITLE_MAX: i64  = 192
const MSG_MAX: i64    = 2048
const RESUME_MAX: i64 = 2048
const ARGV_MAX: i64   = 64

pub struct Status {
    pub state: i64,
    pub id: str,
    pub kind: i64,
    pub title: str,
    pub msg: str,
}

fn state_name(s: i64) -> str {
    if s == STATE_WORKING { return "working" }
    if s == STATE_DONE { return "done" }
    if s == STATE_BLOCKED { return "blocked" }
    if s == STATE_ERROR { return "error" }
    "idle"
}

fn kind_name(k: i64) -> str {
    if k == KIND_PERMISSION { return "permission" }
    if k == KIND_QUESTION { return "question" }
    if k == KIND_AUTH { return "auth" }
    ""
}

fn valid_id(id: str) -> bool {
    let n = str.len(id)
    if n == 0 || n > 128 { return false }
    let parts = str.split(id, "/")
    if parts.len() > 8 { return false }
    var i: i64 = 0
    while i < parts.len() {
        let seg = parts.get(i)
        let sn = str.len(seg)
        if sn == 0 || sn > 32 { return false }
        var j: i64 = 0
        while j < sn {
            let c = str.byte_at(seg, j)
            if !(util.is_ascii_alnum(c) || c == 95 || c == 46 || c == 43 || c == 45) { return false }
            j += 1
        }
        i += 1
    }
    true
}

fn utf8_seq_len(b0: i64) -> i64 {
    if b0 < 0x80 { return 1 }
    if (b0 & 0xE0) == 0xC0 { return 2 }
    if (b0 & 0xF0) == 0xE0 { return 3 }
    if (b0 & 0xF8) == 0xF0 { return 4 }
    0
}

fn sanitize(text: str, max_bytes: i64) -> str {
    let n = str.len(text)
    var out = Bytes.with_capacity(if n < max_bytes { n } else { max_bytes })
    var i: i64 = 0
    while i < n {
        let b0 = str.byte_at(text, i)
        let sl = utf8_seq_len(b0)
        var valid = sl > 0 && i + sl <= n
        if valid {
            var k: i64 = 1
            while k < sl {
                if !util.is_continuation(str.byte_at(text, i + k)) { valid = false; break }
                k += 1
            }
        }
        if !valid {
            if out.len() + 1 > max_bytes { break }
            out.push(63) // '?'
            i += 1
            continue
        }
        if sl == 1 {
            if b0 < 0x20 || b0 == 0x7F {
                if out.len() + 1 > max_bytes { break }
                out.push(32)
            } else {
                if out.len() + 1 > max_bytes { break }
                out.push(b0)
            }
            i += 1
            continue
        }
        // C1 controls U+0080..U+009F are 0xC2 0x80..0x9F
        if sl == 2 && b0 == 0xC2 && str.byte_at(text, i + 1) <= 0x9F {
            if out.len() + 1 > max_bytes { break }
            out.push(32)
            i += 2
            continue
        }
        if out.len() + sl > max_bytes { break }
        var k: i64 = 0
        while k < sl {
            out.push(str.byte_at(text, i + k))
            k += 1
        }
        i += sl
    }
    util.trim_chars(out.to_str(), " ")
}

pub fn status(s: Status) -> str {
    var sb = StringBuilder.with_capacity(256)
    sb.push_str(INTRO_STATUS)
    sb.push_str("state=" + state_name(s.state))
    if s.state == STATE_BLOCKED && s.kind != KIND_NONE {
        sb.push_str(":kind=" + kind_name(s.kind))
    }
    if str.len(s.id) > 0 {
        if !valid_id(s.id) { return "" }
        sb.push_str(":id=" + s.id)
    }
    sb.push_str(":app=" + APP)
    let t = sanitize(s.title, TITLE_MAX)
    if str.len(t) > 0 {
        sb.push_str(":title=" + enc.base64_encode_str(t))
    }
    let m = sanitize(s.msg, MSG_MAX)
    if str.len(m) > 0 {
        sb.push_str(":msg=" + enc.base64_encode_str(m))
    }
    sb.push_str(BELL)
    sb.finish()
}

pub fn clear_status(id: str) -> str {
    if str.len(id) == 0 || !valid_id(id) { return "" }
    INTRO_STATUS + "state=clear:id=" + id + BELL
}

pub fn token_from(value: str) -> str {
    let n = str.len(value)
    if n < 22 || n > 64 { return "" }
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(value, i)
        if !(util.is_ascii_alnum(c) || c == 95 || c == 45) { return "" }
        i += 1
    }
    util.str_clone(value)
}

fn plain_text(s: str) -> bool {
    if !str.is_valid_utf8(s) { return false }
    let n = str.len(s)
    var i: i64 = 0
    while i < n {
        let b0 = str.byte_at(s, i)
        if b0 < 0x20 || b0 == 0x7F { return false }
        if b0 == 0xC2 && i + 1 < n && str.byte_at(s, i + 1) <= 0x9F { return false }
        i += 1
    }
    true
}

fn resumable(argv: StrVec, cwd: str) -> bool {
    if argv.len() == 0 || argv.len() > ARGV_MAX { return false }
    let cmd = argv.get(0)
    if str.len(cmd) == 0 || str.byte_at(cmd, 0) == 45 { return false }
    if (str.find(cmd, "/") >= 0 || str.find(cmd, "\\") >= 0) && !util.is_abs(cmd) { return false }
    if str.len(cwd) > 0 && !util.is_abs(cwd) { return false }
    var i: i64 = 0
    while i < argv.len() {
        if !plain_text(argv.get(i)) { return false }
        i += 1
    }
    plain_text(cwd)
}

fn seal(token: str, body: str) -> str {
    let mac = crypto.sha256_str(body + ":" + token)
    INTRO_RESUME + body + ":mac=" + mac + BELL
}

pub fn resume_report(token: str, pid: i64, now_s: i64, argv: StrVec, cwd: str) -> str {
    if argv.len() > 0 && resumable(argv, cwd) {
        var sb = StringBuilder.new()
        sb.push_str("pid=" + str.from_i64(pid) + ":time=" + str.from_i64(now_s) + ":argv=")
        var i: i64 = 0
        while i < argv.len() {
            if i > 0 { sb.push_byte(44) }
            sb.push_str(enc.base64_encode_str(argv.get(i)))
            i += 1
        }
        if str.len(cwd) > 0 {
            sb.push_str(":cwd=" + enc.base64_encode_str(cwd))
        }
        let out = seal(token, sb.finish())
        if str.len(out) <= RESUME_MAX { return out }
    }
    seal(token, "pid=" + str.from_i64(pid) + ":time=" + str.from_i64(now_s) + ":clear=1")
}

test "osc status and resume seal test vector" {
    assert(str.eq(status(Status { state: STATE_IDLE, id: "", kind: KIND_NONE, title: "", msg: "" }), "\x1b]7501;state=idle:app=oi\x07"))
    assert(str.eq(
        status(Status { state: STATE_BLOCKED, id: "", kind: KIND_PERMISSION, title: "fix tests", msg: "Allow bash?" }),
        "\x1b]7501;state=blocked:kind=permission:app=oi:title=Zml4IHRlc3Rz:msg=QWxsb3cgYmFzaD8=\x07",
    ))
    assert(str.eq(clear_status("s_1"), "\x1b]7501;state=clear:id=s_1\x07"))
    let tok = "dummy-token-replace-me"
    assert(str.eq(token_from(tok), tok))
    assert(str.len(token_from("short")) == 0)
    assert(str.eq(
        resume_report(tok, 74877, 1795543200, StrVec.new(), ""),
        "\x1b]7577;pid=74877:time=1795543200:clear=1:mac=c30603369f98fef581a4098be889175b0c74f0641e49f8b25f4326cb38f97c93\x07",
    ))
    var a = StrVec.new(); a.push("oi"); a.push("-s"); a.push("s_1")
    let r = resume_report(tok, 7, 9, a, "/home/u/p")
    assert(str.starts_with(r, "\x1b]7577;pid=7:time=9:argv=b2k=,LXM=,c18x:cwd=L2hvbWUvdS9w:mac="))
}
