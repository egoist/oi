//! Streaming Markdown -> ANSI renderer for assistant replies on a terminal.

use std.str
use std.term
use util

pub const ACCENT: str = "\x1b[36m"
pub const BOLD: str   = "\x1b[1m"
pub const DIM: str    = "\x1b[2m"
pub const RESET: str  = "\x1b[0m"

const BLK_PARA: i64        = 0
const BLK_HEADING: i64     = 1
const BLK_QUOTE: i64       = 2
const BLK_BULLET: i64      = 3
const BLK_CODE: i64        = 4
const BLK_FENCE_OPEN: i64  = 5
const BLK_FENCE_CLOSE: i64 = 6
const BLK_RULE: i64        = 7

pub struct CompleteResult {
    pub ansi: str,
    pub consumed: i64,
}

pub struct FinishResult {
    pub text: str,
    pub mid_line: bool,
}

struct ClassResult {
    decided: bool,
    block: i64,
    skip: i64,
}

pub struct Md {
    pub line: Bytes,
    pub done: i64,
    pub start: i64,
    pub block: i64,
    pub level: i64,
    pub decided: bool,
    pub col: bool,
    pub fence: bool,
    pub in_bold: bool,
    pub in_italic: bool,
    pub in_code: bool,
    pub width: i64,
}

pub fn new_md() -> Md {
    Md {
        line: Bytes.new(),
        done: 0,
        start: 0,
        block: BLK_PARA,
        level: 0,
        decided: false,
        col: false,
        fence: false,
        in_bold: false,
        in_italic: false,
        in_code: false,
        width: 0,
    }
}

fn is_word(ch: i64) -> bool {
    ch >= 0x80 || util.is_ascii_alnum(ch)
}

fn find_next_mark(s: str, from: i64) -> i64 {
    let n = str.len(s)
    var i = from
    while i < n {
        let c = str.byte_at(s, i)
        if c == 96 || c == 42 { return i } // '`' or '*'
        i += 1
    }
    n
}

impl Md {
    pub fn reset(mut self) {
        self.line = Bytes.new()
        self.done = 0
        self.start = 0
        self.block = BLK_PARA
        self.level = 0
        self.decided = false
        self.col = false
        self.fence = false
        self.in_bold = false
        self.in_italic = false
        self.in_code = false
    }

    pub fn feed(mut self, text: str) -> str {
        if str.len(text) == 0 { return "" }
        var out = StringBuilder.with_capacity(str.len(text) + 32)
        var rest = util.str_clone(text)
        if self.line.len() > 0 {
            let nl = str.find(rest, "\n")
            if nl >= 0 {
                self.line.push_str(str.slice(rest, 0, nl))
                let ls = self.line.to_str()
                self.render_slice(ls, true, mut out)
                self.end_line_slice(ls, mut out)
                self.line = Bytes.new()
                rest = str.slice(rest, nl + 1, str.len(rest))
            } else {
                self.line.push_str(rest)
                let ls = self.line.to_str()
                self.render_slice(ls, false, mut out)
                return out.finish()
            }
        }
        while true {
            let nl = str.find(rest, "\n")
            if nl < 0 { break }
            let cur = str.slice(rest, 0, nl)
            self.render_slice(cur, true, mut out)
            self.end_line_slice(cur, mut out)
            rest = str.slice(rest, nl + 1, str.len(rest))
        }
        if str.len(rest) > 0 {
            self.line.push_str(rest)
            let ls = self.line.to_str()
            self.render_slice(ls, false, mut out)
        }
        out.finish()
    }

    pub fn feed_complete_lines(mut self, text: str) -> CompleteResult {
        let last_nl = str.rfind(text, "\n")
        if last_nl < 0 { return CompleteResult { ansi: "", consumed: 0 } }
        var out = StringBuilder.with_capacity(last_nl + 64)
        var pos: i64 = 0
        let end = last_nl + 1
        while pos < end {
            let sub = str.slice(text, pos, end)
            let nl = str.find(sub, "\n")
            if nl < 0 { break }
            let cur = str.slice(sub, 0, nl)
            self.render_slice(cur, true, mut out)
            self.end_line_slice(cur, mut out)
            pos = pos + nl + 1
        }
        CompleteResult { ansi: out.finish(), consumed: end }
    }

    pub fn render_trailing_line(self, line: str) -> str {
        var tmp = new_md()
        tmp.fence = self.fence
        tmp.width = self.width
        var out = StringBuilder.with_capacity(str.len(line) + 32)
        tmp.render_slice(line, true, mut out)
        if tmp.col { out.push_str(RESET) }
        out.finish()
    }

    pub fn finish(mut self) -> FinishResult {
        var out = StringBuilder.new()
        if self.line.len() > 0 {
            let ls = self.line.to_str()
            self.render_slice(ls, true, mut out)
        }
        let mid = self.col
        if self.col { out.push_str(RESET) }
        self.reset()
        FinishResult { text: out.finish(), mid_line: mid }
    }

    fn render_slice(mut self, s: str, final: bool, mut out: StringBuilder) {
        if !self.decided {
            let c = self.classify(s, final)
            if !c.decided { return }
            self.decided = true
            self.block = c.block
            self.done = c.skip
            self.start = c.skip
            self.open_block(s, mut out)
        }
        if self.block == BLK_FENCE_OPEN || self.block == BLK_FENCE_CLOSE || self.block == BLK_RULE {
            return
        }
        if self.block == BLK_CODE {
            if self.done < str.len(s) {
                out.push_str(str.slice(s, self.done, str.len(s)))
                self.done = str.len(s)
            }
        } else {
            self.render_inline(s, final, mut out)
        }
        self.col = true
    }

    fn classify(mut self, s: str, final: bool) -> ClassResult {
        let t = util.trim_start_chars(s, " ")
        let indent = str.len(s) - str.len(t)
        let tn = str.len(t)
        if !final && tn == 0 { return ClassResult { decided: false, block: BLK_PARA, skip: 0 } }
        let could_be_fence = !final && tn < 3 && str.starts_with("```", t)
        if self.fence {
            if could_be_fence { return ClassResult { decided: false, block: BLK_PARA, skip: 0 } }
            return ClassResult {
                decided: true,
                block: if str.starts_with(t, "```") { BLK_FENCE_CLOSE } else { BLK_CODE },
                skip: 0,
            }
        }
        if could_be_fence { return ClassResult { decided: false, block: BLK_PARA, skip: 0 } }
        if str.starts_with(t, "```") { return ClassResult { decided: true, block: BLK_FENCE_OPEN, skip: 0 } }
        if tn == 0 { return ClassResult { decided: true, block: BLK_PARA, skip: 0 } }
        let c0 = str.byte_at(t, 0)
        if c0 == 35 { // '#'
            var n: i64 = 0
            while n < tn && str.byte_at(t, n) == 35 { n += 1 }
            if n == tn && !final { return ClassResult { decided: false, block: BLK_PARA, skip: 0 } }
            if n < tn && n <= 6 && str.byte_at(t, n) == 32 {
                self.level = n
                return ClassResult { decided: true, block: BLK_HEADING, skip: indent + n + 1 }
            }
        } else if c0 == 45 || c0 == 42 || c0 == 43 || c0 == 95 { // - * + _
            var rule = true
            var count: i64 = 0
            var i: i64 = 0
            while i < tn {
                let x = str.byte_at(t, i)
                if x == c0 { count += 1 }
                else if x != 32 { rule = false; break }
                i += 1
            }
            if rule && !final { return ClassResult { decided: false, block: BLK_PARA, skip: 0 } }
            if rule && count >= 3 && c0 != 43 { return ClassResult { decided: true, block: BLK_RULE, skip: 0 } }
            if c0 != 95 && tn >= 2 && str.byte_at(t, 1) == 32 {
                return ClassResult { decided: true, block: BLK_BULLET, skip: indent + 2 }
            }
        } else if c0 == 62 { // '>'
            if tn == 1 && !final { return ClassResult { decided: false, block: BLK_PARA, skip: 0 } }
            let sk = indent + (if tn > 1 && str.byte_at(t, 1) == 32 { 2 } else { 1 })
            return ClassResult { decided: true, block: BLK_QUOTE, skip: sk }
        }
        ClassResult { decided: true, block: BLK_PARA, skip: 0 }
    }

    fn open_block(self, s: str, mut out: StringBuilder) {
        if self.block == BLK_BULLET {
            let t = util.trim_start_chars(s, " ")
            let indent = str.len(s) - str.len(t)
            if indent > 0 { out.push_str(str.slice(s, 0, indent)) }
            out.push_str(ACCENT + "\u{2022}" + RESET + " ")
        } else if self.block == BLK_QUOTE || self.block == BLK_CODE {
            out.push_str(DIM + "\u{2502} " + RESET)
        }
        self.push_style(mut out)
    }

    fn push_style(self, mut out: StringBuilder) {
        out.push_str(RESET)
        if self.block == BLK_HEADING {
            out.push_str(if self.level == 1 { "\x1b[1;4m" } else { BOLD })
        } else if self.block == BLK_QUOTE {
            out.push_str("\x1b[2;3m")
        }
        if self.in_bold { out.push_str(BOLD) }
        if self.in_italic { out.push_str("\x1b[3m") }
        if self.in_code { out.push_str(ACCENT) }
    }

    fn render_inline(mut self, s: str, final: bool, mut out: StringBuilder) {
        let slen = str.len(s)
        var i = self.done
        while i < slen {
            if self.in_code {
                let rel = str.find(str.slice(s, i, slen), "`")
                if rel < 0 {
                    out.push_str(str.slice(s, i, slen))
                    i = slen
                    break
                }
                if rel > 0 { out.push_str(str.slice(s, i, i + rel)) }
                self.in_code = false
                self.push_style(mut out)
                i = i + rel + 1
                continue
            }
            let ch = str.byte_at(s, i)
            if ch == 96 { // '`'
                self.in_code = true
                self.push_style(mut out)
                i += 1
            } else if ch == 42 { // '*'
                if i + 1 >= slen && !final { break }
                if i + 1 < slen && str.byte_at(s, i + 1) == 42 {
                    if !self.in_bold {
                        if i + 2 >= slen && !final { break }
                        if i + 2 < slen && str.byte_at(s, i + 2) != 32 {
                            self.in_bold = true
                            self.push_style(mut out)
                            i += 2
                            continue
                        }
                    } else if i > self.start && str.byte_at(s, i - 1) != 32 {
                        self.in_bold = false
                        self.push_style(mut out)
                        i += 2
                        continue
                    }
                    out.push_str("**")
                    i += 2
                    continue
                }
                let opens = !self.in_italic && i + 1 < slen && str.byte_at(s, i + 1) != 32 &&
                            (i == self.start || !is_word(str.byte_at(s, i - 1)))
                let closes = self.in_italic && i > self.start && str.byte_at(s, i - 1) != 32
                if opens || closes {
                    self.in_italic = opens
                    self.push_style(mut out)
                } else {
                    out.push_byte(42)
                }
                i += 1
            } else {
                let nxt = find_next_mark(s, i + 1)
                out.push_str(str.slice(s, i, nxt))
                i = nxt
            }
        }
        self.done = i
    }

    fn end_line_slice(mut self, s: str, mut out: StringBuilder) {
        if self.block == BLK_FENCE_OPEN {
            self.fence = true
            let lang = util.trim_chars(util.trim_start_chars(util.trim_chars(s, " \t\r"), "`"), " \t\r")
            if str.len(lang) > 0 {
                out.push_str(DIM + lang + RESET + "\n")
            }
        } else if self.block == BLK_FENCE_CLOSE {
            self.fence = false
        } else if self.block == BLK_RULE {
            let cols = if self.width > 0 { self.width } else { term.size().cols }
            var n = cols - 6
            if n < 10 { n = 10 }
            if n > 80 { n = 80 }
            out.push_str(DIM)
            var i: i64 = 0
            while i < n { out.push_str("\u{2500}"); i += 1 }
            out.push_str(RESET + "\n")
        } else {
            out.push_str(RESET + "\n")
        }
        self.in_bold = false
        self.in_italic = false
        self.in_code = false
        self.done = 0
        self.decided = false
        self.col = false
    }
}

pub fn render_all(text: str, width: i64) -> str {
    var md = new_md()
    md.width = width
    var out = StringBuilder.with_capacity(str.len(text) + str.len(text) / 4 + 32)
    var pos: i64 = 0
    let n = str.len(text)
    while pos < n {
        let sub = str.slice(text, pos, n)
        let nl = str.find(sub, "\n")
        if nl < 0 { break }
        let cur = str.slice(sub, 0, nl)
        md.render_slice(cur, true, mut out)
        md.end_line_slice(cur, mut out)
        pos = pos + nl + 1
    }
    if pos < n {
        md.render_slice(str.slice(text, pos, n), true, mut out)
        if md.col { out.push_str(RESET) }
    }
    out.finish()
}

test "markdown streaming and incremental parity" {
    var md = new_md()
    var sb = StringBuilder.new()
    sb.push_str(md.feed("Got *"))
    sb.push_str(md.feed("*it**.\n- item\n# Head"))
    sb.push_str(md.feed("ing\n"))
    sb.push_str(md.finish().text)
    assert(str.eq(sb.finish(), "\x1b[0mGot \x1b[0m\x1b[1mit\x1b[0m.\x1b[0m\n\x1b[36m\u{2022}\x1b[0m \x1b[0mitem\x1b[0m\n\x1b[0m\x1b[1;4mHeading\x1b[0m\n"))

    let sample = "# Title\n\nSome **bold** and `code` text.\n- bullet one\n- bullet *two*\n```grace\nlet x = 1\n```\n---\nfinal partial **line"
    let want = render_all(sample, 80)
    var inc = new_md()
    inc.width = 80
    var got = StringBuilder.new()
    var pos: i64 = 0
    var end: i64 = 5
    while end <= str.len(sample) {
        let r = inc.feed_complete_lines(str.slice(sample, pos, end))
        if r.consumed > 0 {
            got.push_str(r.ansi)
            pos += r.consumed
        }
        if end == str.len(sample) { break }
        end += 7
        if end > str.len(sample) { end = str.len(sample) }
    }
    if pos < str.len(sample) {
        got.push_str(inc.render_trailing_line(str.slice(sample, pos, str.len(sample))))
    }
    assert(str.eq(got.finish(), want))
}
