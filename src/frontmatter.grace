//! Markdown files with a `---` YAML frontmatter block: custom slash commands,
//! skills, and sub-agent profiles.

use std.str
use std.collections.{Dict}
use util

pub struct FrontmatterDoc {
    pub fields: Dict,
    pub body: str,
    pub ok: bool,
}

impl FrontmatterDoc {
    pub fn get(self, key: str) -> str {
        if self.fields.contains(key) { return self.fields.get(key) }
        ""
    }

    pub fn has(self, key: str) -> bool {
        self.fields.contains(key)
    }

    pub fn get_or(self, key: str, default_val: str) -> str {
        if self.fields.contains(key) { return self.fields.get(key) }
        util.str_clone(default_val)
    }
}

pub fn unquote(v: str) -> str {
    let n = str.len(v)
    if n >= 2 {
        let first = str.byte_at(v, 0)
        let last = str.byte_at(v, n - 1)
        if (first == 34 && last == 34) || (first == 39 && last == 39) {
            return str.slice(v, 1, n - 1)
        }
    }
    util.str_clone(v)
}

/// Parses `[a, b]` or `a, b` (quotes optional).
pub fn parse_list(val: str) -> StrVec {
    var v = util.trim_space(val)
    let n = str.len(v)
    if n >= 2 && str.byte_at(v, 0) == 91 && str.byte_at(v, n - 1) == 93 {
        v = str.slice(v, 1, n - 1)
    }
    var out = StrVec.new()
    let parts = str.split(v, ",")
    var i: i64 = 0
    while i < parts.len() {
        let item = unquote(util.trim_space(parts.get(i)))
        if str.len(item) > 0 { out.push(item) }
        i += 1
    }
    out
}

/// Splits a markdown document into frontmatter fields and trimmed body.
/// Sets `ok = false` when frontmatter starts with `---` but is unterminated.
pub fn parse(text: str) -> FrontmatterDoc {
    var fields = Dict.new()
    // Strip leading BOM and whitespace
    var start: i64 = 0
    let n = str.len(text)
    if n >= 3 && str.byte_at(text, 0) == 0xEF && str.byte_at(text, 1) == 0xBB && str.byte_at(text, 2) == 0xBF {
        start = 3
    }
    while start < n && util.is_ascii_space(str.byte_at(text, start)) {
        start += 1
    }
    let t = str.slice(text, start, n)
    if !str.starts_with(t, "---") {
        return FrontmatterDoc { fields: fields, body: util.trim_space(text), ok: true }
    }
    let nl0 = str.find(t, "\n")
    if nl0 < 0 {
        return FrontmatterDoc { fields: fields, body: "", ok: false }
    }
    let rest = str.slice(t, nl0 + 1, str.len(t))
    let rlen = str.len(rest)
    var end_pos: i64 = -1
    var pos: i64 = 0
    while pos <= rlen {
        let nl = str.find_from(rest, "\n", pos)
        let line_end = if nl >= 0 { nl } else { rlen }
        let ln = util.trim_end_chars(str.slice(rest, pos, line_end), " \t\r")
        if str.eq(ln, "---") {
            end_pos = pos
            break
        }
        if nl < 0 { break }
        pos = nl + 1
    }
    if end_pos < 0 {
        return FrontmatterDoc { fields: fields, body: "", ok: false }
    }
    let front = str.slice(rest, 0, end_pos)
    let after_fence = str.find_from(rest, "\n", end_pos)
    let body = if after_fence >= 0 {
        util.trim_space(str.slice(rest, after_fence + 1, rlen))
    } else {
        ""
    }

    let raw_lines = str.split(front, "\n")
    var lines = StrVec.new()
    var li: i64 = 0
    while li < raw_lines.len() {
        lines.push(util.trim_end_chars(raw_lines.get(li), "\r"))
        li += 1
    }

    var i: i64 = 0
    while i < lines.len() {
        let line = lines.get(i)
        let trimmed = util.trim_space(line)
        if str.len(trimmed) == 0 || str.byte_at(trimmed, 0) == 35 {
            i += 1
            continue
        }
        let first = str.byte_at(line, 0)
        if first == 32 || first == 9 {
            i += 1
            continue
        }
        let colon = str.find(line, ":")
        if colon < 0 {
            i += 1
            continue
        }
        let key = util.trim_space(str.slice(line, 0, colon))
        var val = util.trim_space(str.slice(line, colon + 1, str.len(line)))
        if str.len(val) > 0 && (str.byte_at(val, 0) == 62 || str.byte_at(val, 0) == 124) {
            let folded = str.byte_at(val, 0) == 62
            var sb = StringBuilder.new()
            while i + 1 < lines.len() {
                let nxt = lines.get(i + 1)
                if str.len(nxt) > 0 && str.byte_at(nxt, 0) != 32 && str.byte_at(nxt, 0) != 9 {
                    break
                }
                i += 1
                let piece = util.trim_space(nxt)
                if sb.len() > 0 {
                    sb.push_byte(if folded { 32 } else { 10 })
                }
                sb.push_str(piece)
            }
            val = sb.finish()
        } else {
            val = unquote(val)
        }
        fields.set(key, val)
        i += 1
    }
    FrontmatterDoc { fields: fields, body: body, ok: true }
}

test "frontmatter parse" {
    let d = parse("---\nname: pdf\ndescription: >\n  Work with PDF files:\n  fill forms.\nargument-hint: \"[file]\"\n---\n\n# Body\ntext\n")
    assert(d.ok)
    assert(str.eq(d.get("name"), "pdf"))
    assert(str.eq(d.get("description"), "Work with PDF files: fill forms."))
    assert(str.eq(d.get("argument-hint"), "[file]"))
    assert(str.eq(d.body, "# Body\ntext"))
    let bad = parse("---\nname: x\n")
    assert(!bad.ok)
    let lst = parse_list("[read, 'bash', ]")
    assert(lst.len() == 2 && str.eq(lst.get(0), "read") && str.eq(lst.get(1), "bash"))
}
