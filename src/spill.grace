//! Oversized tool output spilling to `<data_dir>/tool-output/<session>/`.
//!
//! Saves the full output to disk and returns a line-aligned head+tail preview plus
//! a pointer note so the model can page through the full output with `read`/`grep`.

use __atomic
use __mem
use std.str
use std.fs
use util

pub const SHELL_HEAD: i64 = 4096
pub const SHELL_TAIL: i64 = 12288
pub const DEFAULT_HEAD: i64 = 12288
pub const DEFAULT_TAIL: i64 = 4096
pub const MAX_AGE_DAYS: i64 = 14
pub const NS_PER_DAY: i64 = 86_400_000_000_000

static mut g_pruned: i64 = 0

pub struct Preview {
    pub text: str,
    pub total_lines: i64,
    pub shown_lines: i64,
}

pub struct Spilled {
    pub ok: bool,
    pub preview: str,
    pub note: str,
}

fn count_newlines(s: str) -> i64 {
    let n = str.len(s)
    var c: i64 = 0
    var i: i64 = 0
    while i < n {
        if str.byte_at(s, i) == 10 { c += 1 }
        i += 1
    }
    c
}

fn line_count(s: str) -> i64 {
    let n = str.len(s)
    if n == 0 { return 0 }
    count_newlines(s) + (if str.byte_at(s, n - 1) != 10 { 1 } else { 0 })
}

pub fn make_preview(s: str, head_max: i64, tail_max: i64) -> Preview {
    let n = str.len(s)
    var h = str.len(util.cut_utf8(s, head_max))
    let head_chunk = str.slice(s, 0, h)
    let h_nl = str.rfind(head_chunk, "\n")
    if h_nl > 0 { h = h_nl + 1 }

    var t = n - tail_max
    if t < h { t = h }
    while t < n && util.is_continuation(str.byte_at(s, t)) { t += 1 }
    let tail_scan = str.slice(s, t, n)
    let t_nl = str.find(tail_scan, "\n")
    if t_nl >= 0 && t + t_nl + 1 < n { t = t + t_nl + 1 }

    let head = str.slice(s, 0, h)
    let tail = str.slice(s, t, n)
    let omitted_bytes = if t > h { t - h } else { 0 }
    let total = line_count(s)
    let shown = count_newlines(head) + line_count(tail)
    let not_shown = if total > shown { total - shown } else { 0 }
    let sep = if str.len(head) > 0 && str.byte_at(head, str.len(head) - 1) != 10 { "\n" } else { "" }
    let text = head + sep + "[… " + str.from_i64(not_shown) + " lines (" + str.from_i64(omitted_bytes) + " bytes) not shown …]\n" + tail
    Preview { text: text, total_lines: total, shown_lines: shown }
}

fn sanitize_name(call_id: str) -> str {
    let n = str.len(call_id)
    let lim = if n < 80 { n } else { 80 }
    var sb = StringBuilder.with_capacity(lim + 4)
    var i: i64 = 0
    while i < lim {
        let c = str.byte_at(call_id, i)
        if util.is_ascii_alnum(c) || c == 95 || c == 45 { sb.push_byte(c) } else { sb.push_byte(95) }
        i += 1
    }
    let base = sb.finish()
    if str.len(base) == 0 { return "output.txt" }
    base + ".txt"
}

pub fn spill(data_dir: str, sid: str, call_id: str, tool: str, content: str) -> Spilled with fs.Read + fs.Write {
    prune_once(data_dir)
    let sdir = if str.len(sid) > 0 { sid } else { "none" }
    let dir = util.path_join3(data_dir, "tool-output", sdir)
    if !fs.mkdir_all(dir) { return Spilled { ok: false, preview: "", note: "" } }
    let name = if str.len(call_id) > 0 { sanitize_name(call_id) } else { util.new_id("out_") }
    let path = util.path_join(dir, name)
    if !fs.write_text(path, content) { return Spilled { ok: false, preview: "", note: "" } }
    let is_shell = str.eq(tool, "bash") || str.eq(tool, "bash_output")
    let p = make_preview(content, if is_shell { SHELL_HEAD } else { DEFAULT_HEAD }, if is_shell { SHELL_TAIL } else { DEFAULT_TAIL })
    let note = "[oi] The output above is " + str.from_i64(str.len(content)) + " bytes (" +
               str.from_i64(p.total_lines) + " lines), too long to show whole: only its beginning and end are shown. The full output is saved at " +
               path + "; page through it with read (offset/limit) or search it with grep (path)."
    Spilled { ok: true, preview: p.text, note: note }
}

fn prune_once(data_dir: str) with fs.Read + fs.Write {
    if __atomic.cas(__mem.addr_of(g_pruned), 0, 1) == 0 { return }
    let root = util.path_join(data_dir, "tool-output")
    prune(root, util.now_ns(), MAX_AGE_DAYS * NS_PER_DAY)
}

pub fn prune(root: str, now_ns: i64, max_age_ns: i64) with fs.Read + fs.Write {
    if !fs.is_dir(root) { return }
    let ents = fs.read_dir_entries(root)
    var to_del = StrVec.new()
    var i: i64 = 0
    while i < ents.len() && to_del.len() < 64 {
        if ents.kind(i) == fs.ENTRY_DIR {
            let p = util.path_join(root, ents.name(i))
            let mt = fs.mtime_ns(p)
            if mt > 0 && now_ns - mt >= max_age_ns {
                to_del.push(p)
            }
        }
        i += 1
    }
    var j: i64 = 0
    while j < to_del.len() {
        let _ = fs.remove_all(to_del.get(j))
        j += 1
    }
}

test "spill preview save and prune" {
    var sb = StringBuilder.new()
    var i: i64 = 0
    while i < 1000 {
        let s = str.from_i64(i)
        sb.push_str("line ")
        var pad = 4 - str.len(s)
        while pad > 0 { sb.push_byte(48); pad -= 1 }
        sb.push_str(s)
        sb.push_byte(10)
        i += 1
    }
    let big = sb.finish()
    let p = make_preview(big, 105, 205)
    assert(str.starts_with(p.text, "line 0000\n"))
    assert(str.ends_with(p.text, "line 0999\n"))
    assert(str.find(p.text, "line 0009\n[… 970 lines (9700 bytes) not shown …]\nline 0980\n") >= 0)
    assert(p.total_lines == 1000 && p.shown_lines == 30)

    let tmp = fs.make_temp_dir("oi_spill_test_")
    defer { let _ = fs.remove_all(tmp) }
    var sb2 = StringBuilder.new()
    var j: i64 = 0
    while j < 5000 { sb2.push_str("row "); sb2.push_str(str.from_i64(j)); sb2.push_byte(10); j += 1 }
    let big2 = sb2.finish()
    let sp = spill(tmp, "s_1", "toolu/01:x", "bash", big2)
    assert(sp.ok)
    let saved = util.path_join3(tmp, "tool-output", "s_1") + "/toolu_01_x.txt"
    assert(str.eq(fs.read_text(saved), big2))
    assert(str.find(sp.note, saved) >= 0)
    let root = util.path_join(tmp, "tool-output")
    prune(root, util.now_ns(), NS_PER_DAY)
    assert(fs.exists(saved))
    prune(root, util.now_ns() + 2 * NS_PER_DAY, NS_PER_DAY)
    assert(!fs.exists(saved))
}
