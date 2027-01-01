//! Unified line diffs (`diff -u`) for approval prompts and edit previews.
//! Uses linear-space Myers bisection on interned line IDs with a bounded work budget.

use std.str
use std.collections.{StrMap}

pub struct DiffOptions {
    pub context: i64,
    pub max_lines: i64,
    pub path: str,
    pub old_exists: bool,
    pub new_exists: bool,
}

pub struct UnifiedDiff {
    pub text: str,
    pub added: i64,
    pub removed: i64,
    pub truncated: bool,
}

const WORK_BUDGET: i64 = 40_000_000

fn split_lines_keep_nl(s: str) -> StrVec {
    var out = StrVec.new()
    let n = str.len(s)
    var start: i64 = 0
    while start < n {
        let nl = str.find_from(s, "\n", start)
        let end = if nl >= 0 { nl + 1 } else { n }
        out.push(str.slice(s, start, end))
        start = end
    }
    out
}

struct MyersState {
    a: Vec[i64],
    b: Vec[i64],
    del: Vec[i64],
    ins: Vec[i64],
    v1: Vec[i64],
    v2: Vec[i64],
    budget: i64,
}

fn myers_replace(mut m: MyersState, a_lo: i64, a_hi: i64, b_lo: i64, b_hi: i64) {
    var i = a_lo
    while i < a_hi { m.del[i] = 1; i += 1 }
    var j = b_lo
    while j < b_hi { m.ins[j] = 1; j += 1 }
}

fn myers_diff(mut m: MyersState, a_lo0: i64, a_hi0: i64, b_lo0: i64, b_hi0: i64) {
    var a_lo = a_lo0
    var a_hi = a_hi0
    var b_lo = b_lo0
    var b_hi = b_hi0
    while a_lo < a_hi && b_lo < b_hi && m.a[a_lo] == m.b[b_lo] {
        a_lo += 1
        b_lo += 1
    }
    while a_lo < a_hi && b_lo < b_hi && m.a[a_hi - 1] == m.b[b_hi - 1] {
        a_hi -= 1
        b_hi -= 1
    }
    if a_lo == a_hi || b_lo == b_hi {
        myers_replace(mut m, a_lo, a_hi, b_lo, b_hi)
        return
    }
    let n = a_hi - a_lo
    let mm = b_hi - b_lo
    let max_d = (n + mm + 1) / 2
    let off = max_d
    let v_len = 2 * max_d + 2
    var vi: i64 = 0
    while vi < v_len {
        m.v1[vi] = -1
        m.v2[vi] = -1
        vi += 1
    }
    m.v1[off + 1] = 0
    m.v2[off + 1] = 0
    let delta = n - mm
    let front = (delta % 2) != 0
    var k1start: i64 = 0
    var k1end: i64 = 0
    var k2start: i64 = 0
    var k2end: i64 = 0
    var split_x: i64 = -1
    var split_y: i64 = -1

    var d: i64 = 0
    while d <= max_d {
        if m.budget <= 0 { break }
        // Forward search
        var k1 = -d + k1start
        while k1 <= d - k1end {
            m.budget -= 1
            if m.budget <= 0 { break }
            let k1_off = off + k1
            var x1: i64 = 0
            if k1 == -d || (k1 != d && m.v1[k1_off - 1] < m.v1[k1_off + 1]) {
                x1 = m.v1[k1_off + 1]
            } else {
                x1 = m.v1[k1_off - 1] + 1
            }
            var y1 = x1 - k1
            while x1 < n && y1 < mm && m.a[a_lo + x1] == m.b[b_lo + y1] {
                x1 += 1
                y1 += 1
                m.budget -= 1
            }
            m.v1[k1_off] = x1
            if x1 > n { k1end += 2 }
            else if y1 > mm { k1start += 2 }
            else if front {
                let k2_off = off + delta - k1
                if k2_off >= 0 && k2_off < v_len && m.v2[k2_off] != -1 {
                    let x2 = n - m.v2[k2_off]
                    if x1 >= x2 {
                        split_x = a_lo + x1
                        split_y = b_lo + y1
                        break
                    }
                }
            }
            k1 += 2
        }
        if split_x >= 0 || m.budget <= 0 { break }

        // Backward search
        var k2 = -d + k2start
        while k2 <= d - k2end {
            m.budget -= 1
            if m.budget <= 0 { break }
            let k2_off = off + k2
            var x2: i64 = 0
            if k2 == -d || (k2 != d && m.v2[k2_off - 1] < m.v2[k2_off + 1]) {
                x2 = m.v2[k2_off + 1]
            } else {
                x2 = m.v2[k2_off - 1] + 1
            }
            var y2 = x2 - k2
            while x2 < n && y2 < mm && m.a[a_lo + n - 1 - x2] == m.b[b_lo + mm - 1 - y2] {
                x2 += 1
                y2 += 1
                m.budget -= 1
            }
            m.v2[k2_off] = x2
            if x2 > n { k2end += 2 }
            else if y2 > mm { k2start += 2 }
            else if !front {
                let k1_off = off + delta - k2
                if k1_off >= 0 && k1_off < v_len && m.v1[k1_off] != -1 {
                    let x1 = m.v1[k1_off]
                    let y1 = off + x1 - k1_off
                    let rx2 = n - x2
                    if x1 >= rx2 {
                        split_x = a_lo + x1
                        split_y = b_lo + y1
                        break
                    }
                }
            }
            k2 += 2
        }
        if split_x >= 0 { break }
        d += 1
    }

    if split_x < 0 || (split_x == a_lo && split_y == b_lo) || (split_x == a_hi && split_y == b_hi) {
        myers_replace(mut m, a_lo, a_hi, b_lo, b_hi)
        return
    }
    myers_diff(mut m, a_lo, split_x, b_lo, split_y)
    myers_diff(mut m, split_x, a_hi, split_y, b_hi)
}

fn push_diff_line(mut sb: StringBuilder, mut emitted: Vec[i64], max_lines: i64, text: str) {
    if max_lines > 0 && emitted[0] >= max_lines {
        emitted[1] = emitted[1] + 1
        return
    }
    sb.push_str(text)
    sb.push_byte(10)
    emitted[0] = emitted[0] + 1
}

fn push_content_line(mut sb: StringBuilder, mut emitted: Vec[i64], max_lines: i64, prefix: i64, line: str) {
    let has_nl = str.ends_with(line, "\n")
    let body = if has_nl { str.slice(line, 0, str.len(line) - 1) } else { line }
    if max_lines > 0 && emitted[0] >= max_lines {
        emitted[1] = emitted[1] + 1
    } else {
        sb.push_byte(prefix)
        sb.push_str(body)
        sb.push_byte(10)
        emitted[0] = emitted[0] + 1
    }
    if !has_nl {
        push_diff_line(mut sb, mut emitted, max_lines, "\\ No newline at end of file")
    }
}

fn format_range(start1: i64, count: i64) -> str {
    if count == 0 {
        let s = if start1 > 0 { start1 - 1 } else { 0 }
        return str.from_i64(s) + ",0"
    }
    if count == 1 { return str.from_i64(start1) }
    str.from_i64(start1) + "," + str.from_i64(count)
}

@cold
pub fn unified(old_text: str, new_text: str, opts: DiffOptions) -> UnifiedDiff {
    if str.eq(old_text, new_text) {
        return UnifiedDiff { text: "", added: 0, removed: 0, truncated: false }
    }
    let old_lines = split_lines_keep_nl(old_text)
    let new_lines = split_lines_keep_nl(new_text)
    let n_old = old_lines.len()
    let n_new = new_lines.len()

    var del = Vec.with_capacity(n_old)
    var i: i64 = 0
    while i < n_old { del.push(0); i += 1 }
    var ins = Vec.with_capacity(n_new)
    var j: i64 = 0
    while j < n_new { ins.push(0); j += 1 }

    // Common prefix & suffix
    var pre: i64 = 0
    let min_len = if n_old < n_new { n_old } else { n_new }
    while pre < min_len && str.eq(old_lines.get(pre), new_lines.get(pre)) { pre += 1 }
    var suf: i64 = 0
    while pre + suf < min_len && str.eq(old_lines.get(n_old - 1 - suf), new_lines.get(n_new - 1 - suf)) { suf += 1 }

    let old_mid_len = n_old - pre - suf
    let new_mid_len = n_new - pre - suf
    if old_mid_len == 0 && new_mid_len == 0 {
        return UnifiedDiff { text: "", added: 0, removed: 0, truncated: false }
    } else if old_mid_len == 0 {
        var k: i64 = 0
        while k < new_mid_len { ins[pre + k] = 1; k += 1 }
    } else if new_mid_len == 0 {
        var k: i64 = 0
        while k < old_mid_len { del[pre + k] = 1; k += 1 }
    } else {
        var ids = StrMap.new()
        var next_id: i64 = 1
        var a_ids = Vec.with_capacity(old_mid_len)
        var b_ids = Vec.with_capacity(new_mid_len)
        var k: i64 = 0
        while k < old_mid_len {
            let s = old_lines.get(pre + k)
            var id = ids.get_or(s, 0)
            if id == 0 { id = next_id; next_id += 1; ids.insert(s, id) }
            a_ids.push(id)
            k += 1
        }
        k = 0
        while k < new_mid_len {
            let s = new_lines.get(pre + k)
            var id = ids.get_or(s, 0)
            if id == 0 { id = next_id; next_id += 1; ids.insert(s, id) }
            b_ids.push(id)
            k += 1
        }
        var del_mid = Vec.with_capacity(old_mid_len)
        k = 0; while k < old_mid_len { del_mid.push(0); k += 1 }
        var ins_mid = Vec.with_capacity(new_mid_len)
        k = 0; while k < new_mid_len { ins_mid.push(0); k += 1 }
        let max_d = (old_mid_len + new_mid_len + 1) / 2 + 1
        let v_sz = 2 * max_d + 2
        var v1 = Vec.with_capacity(v_sz)
        var v2 = Vec.with_capacity(v_sz)
        k = 0; while k < v_sz { v1.push(-1); v2.push(-1); k += 1 }
        var ms = MyersState {
            a: a_ids, b: b_ids, del: del_mid, ins: ins_mid,
            v1: v1, v2: v2, budget: WORK_BUDGET,
        }
        myers_diff(mut ms, 0, old_mid_len, 0, new_mid_len)
        k = 0; while k < old_mid_len { del[pre + k] = ms.del[k]; k += 1 }
        k = 0; while k < new_mid_len { ins[pre + k] = ms.ins[k]; k += 1 }
    }

    // Build flat op list: 0 = eq, 1 = del, 2 = ins
    var op_kind = Vec.new()
    var op_old = Vec.new()
    var op_new = Vec.new()
    var added: i64 = 0
    var removed: i64 = 0
    var oi: i64 = 0
    var ni: i64 = 0
    while oi < n_old || ni < n_new {
        if oi < n_old && del[oi] != 0 {
            op_kind.push(1); op_old.push(oi); op_new.push(ni)
            oi += 1; removed += 1
        } else if ni < n_new && ins[ni] != 0 {
            op_kind.push(2); op_old.push(oi); op_new.push(ni)
            ni += 1; added += 1
        } else if oi < n_old && ni < n_new {
            op_kind.push(0); op_old.push(oi); op_new.push(ni)
            oi += 1; ni += 1
        } else {
            break
        }
    }
    if added == 0 && removed == 0 {
        return UnifiedDiff { text: "", added: 0, removed: 0, truncated: false }
    }

    var sb = StringBuilder.new()
    var emitted = Vec.with_capacity(2)
    emitted.push(0); emitted.push(0) // [count, dropped]
    if str.len(opts.path) > 0 {
        push_diff_line(mut sb, mut emitted, opts.max_lines, if opts.old_exists { "--- a/" + opts.path } else { "--- /dev/null" })
        push_diff_line(mut sb, mut emitted, opts.max_lines, if opts.new_exists { "+++ b/" + opts.path } else { "+++ /dev/null" })
    }

    // Emit unified hunks
    let nops = op_kind.len()
    let ctx = if opts.context < 0 { 0 } else { opts.context }
    var idx: i64 = 0
    while idx < nops {
        // Find next change
        while idx < nops && op_kind[idx] == 0 { idx += 1 }
        if idx >= nops { break }
        let h_start = if idx > ctx { idx - ctx } else { 0 }
        var h_end = idx
        while true {
            while h_end < nops && op_kind[h_end] != 0 { h_end += 1 }
            // Look ahead for another change within 2 * ctx equal lines
            var eq_run: i64 = 0
            while h_end + eq_run < nops && op_kind[h_end + eq_run] == 0 { eq_run += 1 }
            if h_end + eq_run < nops && eq_run <= 2 * ctx {
                h_end = h_end + eq_run
                continue
            }
            let tail = if eq_run < ctx { eq_run } else { ctx }
            h_end = h_end + tail
            break
        }
        // Compute hunk old/new counts
        var o_cnt: i64 = 0
        var n_cnt: i64 = 0
        var p = h_start
        while p < h_end {
            let k = op_kind[p]
            if k == 0 { o_cnt += 1; n_cnt += 1 }
            else if k == 1 { o_cnt += 1 }
            else { n_cnt += 1 }
            p += 1
        }
        let o_start1 = op_old[h_start] + 1
        let n_start1 = op_new[h_start] + 1
        let hdr = "@@ -" + format_range(o_start1, o_cnt) + " +" + format_range(n_start1, n_cnt) + " @@"
        push_diff_line(mut sb, mut emitted, opts.max_lines, hdr)
        p = h_start
        while p < h_end {
            let k = op_kind[p]
            if k == 0 {
                push_content_line(mut sb, mut emitted, opts.max_lines, 32, old_lines.get(op_old[p]))
            } else if k == 1 {
                push_content_line(mut sb, mut emitted, opts.max_lines, 45, old_lines.get(op_old[p]))
            } else {
                push_content_line(mut sb, mut emitted, opts.max_lines, 43, new_lines.get(op_new[p]))
            }
            p += 1
        }
        idx = h_end
    }

    let truncated = emitted[1] > 0
    if truncated {
        sb.push_str("… " + str.from_i64(emitted[1]) + " more lines\n")
    }
    UnifiedDiff { text: sb.finish(), added: added, removed: removed, truncated: truncated }
}

test "unified diff basic" {
    let d = unified("a\nb\nc\n", "a\nB\nc\n", DiffOptions {
        context: 3, max_lines: 400, path: "f.txt", old_exists: true, new_exists: true,
    })
    assert(d.added == 1 && d.removed == 1 && !d.truncated)
    assert(str.contains(d.text, "--- a/f.txt"))
    assert(str.contains(d.text, "+++ b/f.txt"))
    assert(str.contains(d.text, "-b\n+B\n"))
}
