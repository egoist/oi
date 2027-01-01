//! Cell-buffer drawing for the full-screen TUI: each frame renders widgets
//! into a `ScreenBuf`, and `flush` writes only the cells that changed since
//! the previous frame.

use std.str
use util

// ---- Style & Cell --------------------------------------------------------------

pub const ATTR_BOLD: i64      = 1
pub const ATTR_DIM: i64       = 2
pub const ATTR_ITALIC: i64    = 4
pub const ATTR_UNDERLINE: i64 = 8
pub const ATTR_REVERSE: i64   = 16

/// 0 = default, 1..256 = palette index + 1, or (1 << 24) | rgb.
pub fn pal(i: i64) -> i64 { i + 1 }

pub const RED: i64    = 2
pub const GREEN: i64  = 3
pub const YELLOW: i64 = 4
pub const BLUE: i64   = 5
pub const CYAN: i64   = 7
pub const GRAY: i64   = 246
pub const BORDER: i64 = 241
pub const SEL_BG: i64 = 237
pub const BAR_BG: i64 = 236

/// Never drawn; fills the previous frame to force a full repaint.
pub const RUNE_INVALID: i64 = 0x1FFFFF

/// A style in one integer: colours in bits 0-27 and 28-55, attributes above. Drawing builds
/// dozens per frame, and as structs Grace would never free them.
pub fn style(fg: i64, bg: i64, attrs: i64) -> i64 { fg | (bg << 28) | (attrs << 56) }
pub fn default_style() -> i64 { 0 }
pub fn style_fg(fg: i64) -> i64 { fg }
fn fg_of(st: i64) -> i64 { st & 0xFFFFFFF }
fn bg_of(st: i64) -> i64 { (st >> 28) & 0xFFFFFFF }
fn attrs_of(st: i64) -> i64 { st >> 56 }

pub struct Cell {
    /// Unicode scalar value; 0 = right half of a wide rune.
    pub r: i64,
    /// See `style`.
    pub st: i64,
}

// ---- UTF-8 & Text Width --------------------------------------------------------

/// Decodes one UTF-8 scalar value starting at `pos` in `s`.
/// Returns `(rune << 8) | byte_len`, or `(-1)` on invalid byte (caller advances by 1).
pub fn decode_utf8_at(s: str, pos: i64) -> i64 {
    let n = str.len(s)
    if pos < 0 || pos >= n { return -1 }
    let b0 = str.byte_at(s, pos) & 255
    if b0 < 0x80 { return (b0 << 8) | 1 }
    if b0 >= 0xC2 && b0 <= 0xDF {
        if pos + 1 >= n { return -1 }
        let b1 = str.byte_at(s, pos + 1) & 255
        if (b1 & 0xC0) != 0x80 { return -1 }
        let r = ((b0 & 0x1F) << 6) | (b1 & 0x3F)
        return (r << 8) | 2
    }
    if b0 >= 0xE0 && b0 <= 0xEF {
        if pos + 2 >= n { return -1 }
        let b1 = str.byte_at(s, pos + 1) & 255
        let b2 = str.byte_at(s, pos + 2) & 255
        if (b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 { return -1 }
        let r = ((b0 & 0x0F) << 12) | ((b1 & 0x3F) << 6) | (b2 & 0x3F)
        if r < 0x800 || (r >= 0xD800 && r <= 0xDFFF) { return -1 }
        return (r << 8) | 3
    }
    if b0 >= 0xF0 && b0 <= 0xF4 {
        if pos + 3 >= n { return -1 }
        let b1 = str.byte_at(s, pos + 1) & 255
        let b2 = str.byte_at(s, pos + 2) & 255
        let b3 = str.byte_at(s, pos + 3) & 255
        if (b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 || (b3 & 0xC0) != 0x80 { return -1 }
        let r = ((b0 & 0x07) << 18) | ((b1 & 0x3F) << 12) | ((b2 & 0x3F) << 6) | (b3 & 0x3F)
        if r < 0x10000 || r > 0x10FFFF { return -1 }
        return (r << 8) | 4
    }
    -1
}

/// UTF-8 sequence length expected from lead byte `b0`, or `-1` if invalid.
pub fn utf8_seq_len(b0: i64) -> i64 {
    let b = b0 & 255
    if b < 0x80 { return 1 }
    if b >= 0xC2 && b <= 0xDF { return 2 }
    if b >= 0xE0 && b <= 0xEF { return 3 }
    if b >= 0xF0 && b <= 0xF4 { return 4 }
    -1
}

pub fn push_rune(mut sb: StringBuilder, r: i64) {
    if r < 0 || r > 0x10FFFF { return }
    if r < 0x80 {
        sb.push_byte(r)
    } else if r < 0x800 {
        sb.push_byte(0xC0 | (r >> 6))
        sb.push_byte(0x80 | (r & 0x3F))
    } else if r < 0x10000 {
        sb.push_byte(0xE0 | (r >> 12))
        sb.push_byte(0x80 | ((r >> 6) & 0x3F))
        sb.push_byte(0x80 | (r & 0x3F))
    } else {
        sb.push_byte(0xF0 | (r >> 18))
        sb.push_byte(0x80 | ((r >> 12) & 0x3F))
        sb.push_byte(0x80 | ((r >> 6) & 0x3F))
        sb.push_byte(0x80 | (r & 0x3F))
    }
}

pub fn rune_to_str(r: i64) -> str {
    var sb = StringBuilder.with_capacity(4)
    push_rune(mut sb, r)
    sb.finish()
}

pub fn runes_to_str(runes: Vec[i64], from: i64, to: i64) -> str {
    var sb = StringBuilder.with_capacity((to - from) * 2)
    var i = from
    while i < to && i < runes.len() {
        push_rune(mut sb, runes[i])
        i += 1
    }
    sb.finish()
}

pub fn str_to_runes(s: str) -> Vec[i64] {
    var out: Vec[i64] = Vec.new()
    let n = str.len(s)
    var i: i64 = 0
    while i < n {
        let dec = decode_utf8_at(s, i)
        if dec < 0 { i += 1; continue }
        out.push(dec >> 8)
        i += dec & 0xFF
    }
    out
}

/// Terminal columns a rune occupies (East Asian wide and emoji count 2).
pub fn rune_width(r: i64) -> i64 {
    if r == 9 { return 4 }
    if (r >= 0x1100 && r <= 0x115F) ||
       (r >= 0x2E80 && r <= 0xA4CF) ||
       (r >= 0xAC00 && r <= 0xD7A3) ||
       (r >= 0xF900 && r <= 0xFAFF) ||
       (r >= 0xFE30 && r <= 0xFE4F) ||
       (r >= 0xFF00 && r <= 0xFF60) ||
       (r >= 0xFFE0 && r <= 0xFFE6) ||
       (r >= 0x1F300 && r <= 0x1FAFF) ||
       (r >= 0x20000 && r <= 0x3FFFD) {
        return 2
    }
    1
}

pub fn str_width(s: str) -> i64 {
    var total: i64 = 0
    let n = str.len(s)
    var i: i64 = 0
    while i < n {
        let dec = decode_utf8_at(s, i)
        if dec < 0 { i += 1; continue }
        total += rune_width(dec >> 8)
        i += dec & 0xFF
    }
    total
}

pub fn rune_count(s: str) -> i64 {
    var total: i64 = 0
    let n = str.len(s)
    var i: i64 = 0
    while i < n {
        let dec = decode_utf8_at(s, i)
        if dec < 0 { i += 1; continue }
        total += 1
        i += dec & 0xFF
    }
    total
}

/// Appends `s` clipped to `width` columns (with an ellipsis when cut);
/// returns the columns used.
pub fn write_fit(mut sb: StringBuilder, s: str, width: i64) -> i64 {
    if width <= 0 { return 0 }
    let sw = str_width(s)
    if sw <= width {
        sb.push_str(s)
        return sw
    }
    var used: i64 = 0
    let n = str.len(s)
    var i: i64 = 0
    while i < n {
        let dec = decode_utf8_at(s, i)
        if dec < 0 { i += 1; continue }
        let r = dec >> 8
        let rw = rune_width(r)
        if used + rw > width - 1 { break }
        push_rune(mut sb, r)
        used += rw
        i += dec & 0xFF
    }
    sb.push_str("\u{2026}")
    used + 1
}

// ---- SGR -----------------------------------------------------------------------

/// The style after applying the SGR `params` to `st_in`; a reset goes back to `base`.
fn sgr_apply(st_in: i64, params: str, base: i64) -> i64 {
    var fg = fg_of(st_in)
    var bg = bg_of(st_in)
    var attrs = attrs_of(st_in)
    let parts = str.split(params, ";")
    let n = parts.len()
    var i: i64 = 0
    while i < n {
        let v = str.parse_i64_or(parts.get(i), 0)
        if v == 0 {
            fg = fg_of(base)
            bg = bg_of(base)
            attrs = attrs_of(base)
        } else if v == 1 {
            attrs = attrs | ATTR_BOLD
        } else if v == 2 {
            attrs = attrs | ATTR_DIM
        } else if v == 3 {
            attrs = attrs | ATTR_ITALIC
        } else if v == 4 {
            attrs = attrs | ATTR_UNDERLINE
        } else if v == 7 {
            attrs = attrs | ATTR_REVERSE
        } else if v == 22 {
            attrs = attrs & ~(ATTR_BOLD | ATTR_DIM)
        } else if v == 23 {
            attrs = attrs & ~ATTR_ITALIC
        } else if v == 24 {
            attrs = attrs & ~ATTR_UNDERLINE
        } else if v == 27 {
            attrs = attrs & ~ATTR_REVERSE
        } else if v >= 30 && v <= 37 {
            fg = v - 30 + 1
        } else if v == 39 {
            fg = fg_of(base)
        } else if v >= 40 && v <= 47 {
            bg = v - 40 + 1
        } else if v == 49 {
            bg = bg_of(base)
        } else if v >= 90 && v <= 97 {
            fg = v - 90 + 9
        } else if v >= 100 && v <= 107 {
            bg = v - 100 + 9
        } else if v == 38 || v == 48 {
            var col: i64 = 0
            if i + 2 < n && str.eq(parts.get(i + 1), "5") {
                col = (str.parse_i64_or(parts.get(i + 2), 0) & 255) + 1
                i += 2
            } else if i + 4 < n && str.eq(parts.get(i + 1), "2") {
                let r = str.parse_i64_or(parts.get(i + 2), 0) & 255
                let g = str.parse_i64_or(parts.get(i + 3), 0) & 255
                let b = str.parse_i64_or(parts.get(i + 4), 0) & 255
                col = (1 << 24) | (r << 16) | (g << 8) | b
                i += 4
            } else {
                i += 1
                continue
            }
            if v == 38 { fg = col } else { bg = col }
        }
        i += 1
    }
    style(fg, bg, attrs)
}

fn push_sgr_color(mut sb: StringBuilder, v: i64, lo: i64, hi: i64, ext: i64) {
    if v == 0 { return }
    if (v & (1 << 24)) != 0 {
        sb.push_byte(59); sb.push_i64(ext)
        sb.push_str(";2;")
        sb.push_i64((v >> 16) & 255); sb.push_byte(59)
        sb.push_i64((v >> 8) & 255); sb.push_byte(59)
        sb.push_i64(v & 255)
        return
    }
    let idx = v - 1
    if idx < 8 {
        sb.push_byte(59); sb.push_i64(lo + idx)
    } else if idx < 16 {
        sb.push_byte(59); sb.push_i64(hi + idx - 8)
    } else {
        sb.push_byte(59); sb.push_i64(ext); sb.push_str(";5;"); sb.push_i64(idx)
    }
}

pub fn write_sgr(mut sb: StringBuilder, st: i64) {
    sb.push_str("\x1b[0")
    if (attrs_of(st) & ATTR_BOLD) != 0 { sb.push_str(";1") }
    if (attrs_of(st) & ATTR_DIM) != 0 { sb.push_str(";2") }
    if (attrs_of(st) & ATTR_ITALIC) != 0 { sb.push_str(";3") }
    if (attrs_of(st) & ATTR_UNDERLINE) != 0 { sb.push_str(";4") }
    if (attrs_of(st) & ATTR_REVERSE) != 0 { sb.push_str(";7") }
    push_sgr_color(mut sb, fg_of(st), 30, 90, 38)
    push_sgr_color(mut sb, bg_of(st), 40, 100, 48)
    sb.push_byte(109) // 'm'
}

// ---- ANSI Layout into Rows of Cells --------------------------------------------

const RUNE_BITS: i64  = 21
const RUNE_MASK: i64  = 0x1FFFFF
const MAX_STYLES: i64 = 2048

/// Laid-out rows, packed: a long conversation keeps one of these per message. A cell takes
/// 4 bytes, its rune and the index of its style; rows follow each other in `cells`.
pub struct LayoutRows {
    cells: Bytes,
    ends: Vec[i64],
    styles: Vec[i64],
}

impl LayoutRows {
    pub fn new() -> LayoutRows {
        LayoutRows { cells: Bytes.new(), ends: Vec.new(), styles: Vec.new() }
    }

    pub fn row_count(self) -> i64 { self.ends.len() }

    pub fn clear(mut self) {
        self.cells.clear()
        self.ends.clear()
        self.styles.clear()
    }

    fn row_start(self, ri: i64) -> i64 { if ri > 0 { self.ends[ri - 1] } else { 0 } }

    pub fn row_len(self, ri: i64) -> i64 { self.ends[ri] - self.row_start(ri) }

    pub fn rune_at(self, ri: i64, cx: i64) -> i64 {
        self.cells.read_u32_le((self.row_start(ri) + cx) * 4) & RUNE_MASK
    }

    pub fn style_at(self, ri: i64, cx: i64) -> i64 {
        self.styles[self.cells.read_u32_le((self.row_start(ri) + cx) * 4) >> RUNE_BITS]
    }

    /// The bits that mark a cell as having style `st`. A text with more styles than fit
    /// shows the rest in its first one.
    fn style_bits(mut self, st: i64) -> i64 {
        var i = self.styles.len()
        while i > 0 {
            i -= 1
            if self.styles[i] == st { return i << RUNE_BITS }
        }
        if self.styles.len() >= MAX_STYLES { return 0 }
        self.styles.push(st)
        (self.styles.len() - 1) << RUNE_BITS
    }

    fn push_row(mut self, row: Vec[i64], len: i64) {
        var i: i64 = 0
        while i < len {
            self.cells.push_u32_le(row[i])
            i += 1
        }
        self.ends.push(self.cells.len() / 4)
    }

    pub fn shrink_rows(mut self, new_rows: i64) {
        if new_rows < 0 || new_rows >= self.ends.len() { return }
        self.cells.truncate(self.row_start(new_rows) * 4)
        while self.ends.len() > new_rows { let _ = self.ends.pop() }
    }

    /// Gives back the room the cells had for growing.
    pub fn compact(mut self) {
        self.cells = self.cells.slice_copy(0, self.cells.len())
    }

    /// Number of rows excluding trailing blank rows (keeps at least 1 if non-empty).
    pub fn visible_count(self) -> i64 {
        var len = self.row_count()
        while len > 1 {
            let ln = self.row_len(len - 1)
            var is_blank = true
            var i: i64 = 0
            while i < ln {
                let r = self.rune_at(len - 1, i)
                if r != 32 && r != 0 { is_blank = false; break }
                i += 1
            }
            if !is_blank { break }
            len -= 1
        }
        len
    }
}

fn layout_put_rune(
    mut out: LayoutRows,
    mut row: Vec[i64],
    mut next_row: Vec[i64],
    r: i64,
    st_bits: i64,
    base_bits: i64,
    wid: i64,
    hg: i64,
) {
    let w = rune_width(r)
    if row.len() + w > wid {
        next_row.clear()
        var hi: i64 = 0
        while hi < hg {
            next_row.push(32 | base_bits)
            hi += 1
        }
        var brk: i64 = -1
        var k = row.len()
        while k > hg + 1 {
            k -= 1
            if (row[k] & RUNE_MASK) == 32 { brk = k; break }
        }
        var row_len = row.len()
        if brk >= 0 && r != 32 && (row_len - brk - 1 + hg) < wid - 8 {
            var ci = brk + 1
            while ci < row_len {
                next_row.push(row[ci])
                ci += 1
            }
            row_len = brk
        }
        out.push_row(row, row_len)
        row.clear()
        var ni: i64 = 0
        while ni < next_row.len() {
            row.push(next_row[ni])
            ni += 1
        }
        if r == 32 && row.len() == hg { return }
    }
    row.push(r | st_bits)
    if w == 2 { row.push(st_bits) }
}

/// Lays out text with SGR escapes into rows of at most `width` cells,
/// wrapping at spaces where possible. Continuation rows start with `hang_in` spaces.
pub fn layout_ansi(mut out: LayoutRows, text: str, width: i64, hang_in: i64, base: i64) {
    let s = util.trim_end_chars(text, "\n")
    let wid = if width > 1 { width } else { 1 }
    let hang = if wid > hang_in + 8 && hang_in > 0 { hang_in } else { 0 }
    let base_bits = out.style_bits(base)
    var st = base
    var st_bits = base_bits
    var row: Vec[i64] = Vec.new()
    var next_row: Vec[i64] = Vec.new()
    let n = str.len(s)
    var i: i64 = 0
    while i < n {
        let b = str.byte_at(s, i) & 255
        if b == 0x1B {
            if i + 1 < n && (str.byte_at(s, i + 1) & 255) == 91 { // '['
                var j = i + 2
                while j < n {
                    let cj = str.byte_at(s, j) & 255
                    if cj >= 0x40 && cj <= 0x7E { break }
                    j += 1
                }
                if j < n && (str.byte_at(s, j) & 255) == 109 { // 'm'
                    let params = str.slice(s, i + 2, j)
                    st = sgr_apply(st, params, base)
                    st_bits = out.style_bits(st)
                }
                i = j + 1
            } else {
                i += 2
            }
            continue
        }
        if b == 10 { // '\n'
            out.push_row(row, row.len())
            row.clear()
            i += 1
            continue
        }
        let dec = decode_utf8_at(s, i)
        if dec < 0 { i += 1; continue }
        let r = dec >> 8
        i += dec & 0xFF
        if r == 9 {
            var ti: i64 = 0
            while ti < 4 {
                layout_put_rune(mut out, mut row, mut next_row, 32, st_bits, base_bits, wid, hang)
                ti += 1
            }
            continue
        }
        if r < 0x20 || r == 0x7F { continue }
        layout_put_rune(mut out, mut row, mut next_row, r, st_bits, base_bits, wid, hang)
    }
    out.push_row(row, row.len())
}

// ---- Cell Buffer & Differential Flush ------------------------------------------

pub struct Cursor {
    pub valid: bool,
    pub x: i64,
    pub y: i64,
}

pub fn no_cursor() -> Cursor {
    Cursor { valid: false, x: 0, y: 0 }
}

pub fn cursor_at(x: i64, y: i64) -> Cursor {
    Cursor { valid: true, x: x, y: y }
}

fn cursor_eq(a: Cursor, b: Cursor) -> bool {
    if !a.valid && !b.valid { return true }
    if a.valid != b.valid { return false }
    a.x == b.x && a.y == b.y
}

pub struct ScreenBuf {
    pub w: i64,
    pub h: i64,
    runes: Bytes, // 4 bytes each
    styles: Vec[i64],
    pub last_cursor: Cursor,
    pub has_flushed: bool,
}

impl ScreenBuf {
    pub fn new() -> ScreenBuf {
        ScreenBuf { w: 0, h: 0, runes: Bytes.new(), styles: Vec.new(), last_cursor: no_cursor(), has_flushed: false }
    }

    /// Sets the size and fills every cell with the rune `r`.
    pub fn resize(mut self, w: i64, h: i64, r: i64) {
        self.w = if w > 0 { w } else { 0 }
        self.h = if h > 0 { h } else { 0 }
        self.has_flushed = false
        let total = self.w * self.h
        self.runes.clear()
        self.styles.clear()
        var i: i64 = 0
        while i < total {
            self.runes.push_u32_le(r)
            self.styles.push(0)
            i += 1
        }
    }

    pub fn clear(mut self) {
        var i: i64 = 0
        let n = self.styles.len()
        while i < n {
            self.put(i, 32, 0)
            i += 1
        }
    }

    fn put(mut self, i: i64, r: i64, st: i64) {
        self.runes.write_u32_le(i * 4, r)
        self.styles[i] = st
    }

    fn rune(self, i: i64) -> i64 { self.runes.read_u32_le(i * 4) }

    pub fn set_rune(mut self, x: i64, y: i64, r: i64, st: i64) {
        if x < 0 || x >= self.w || y < 0 || y >= self.h { return }
        self.put(y * self.w + x, r, st)
    }

    pub fn get_cell(self, x: i64, y: i64) -> Cell {
        if x < 0 || x >= self.w || y < 0 || y >= self.h { return Cell { r: 32, st: 0 } }
        let i = y * self.w + x
        Cell { r: self.rune(i), st: self.styles[i] }
    }

    pub fn toggle_reverse(mut self, x: i64, y: i64) {
        if x < 0 || x >= self.w || y < 0 || y >= self.h { return }
        let idx = y * self.w + x
        self.styles[idx] = self.styles[idx] ^ style(0, 0, ATTR_REVERSE)
    }

    pub fn text(mut self, x: i64, y: i64, s: str, st: i64) -> i64 {
        self.text_w(x, y, s, st, 1_000_000_000)
    }

    pub fn text_w(mut self, x: i64, y: i64, s: str, st: i64, width: i64) -> i64 {
        if y < 0 || y >= self.h { return x }
        let limit = if width >= self.w - x { self.w } else { x + (if width > 0 { width } else { 0 }) }
        let fits = x + str_width(s) <= limit
        var cx = x
        let n = str.len(s)
        var i: i64 = 0
        while i < n {
            let dec = decode_utf8_at(s, i)
            if dec < 0 { i += 1; continue }
            let r = dec >> 8
            i += dec & 0xFF
            let rw = rune_width(r)
            if !fits && cx + rw > limit - 1 {
                if cx < limit && cx >= 0 {
                    self.set_rune(cx, y, 0x2026, st)
                }
                return cx + 1
            }
            if cx + rw > limit { break }
            if cx >= 0 {
                let ch = if r == 9 { 32 } else { r }
                self.set_rune(cx, y, ch, st)
                if rw == 2 { self.set_rune(cx + 1, y, 0, st) }
            }
            cx += rw
        }
        cx
    }

    pub fn draw_layout_row(mut self, x: i64, y: i64, rows: LayoutRows, ri: i64, width: i64) {
        if y < 0 || y >= self.h || ri < 0 || ri >= rows.row_count() { return }
        let ln = rows.row_len(ri)
        var i: i64 = 0
        while i < ln {
            if i >= width || x + i >= self.w { break }
            let r = rows.rune_at(ri, i)
            if r != 0 && rune_width(r) == 2 && (i + 1 >= width || x + i + 1 >= self.w) { break }
            if x + i >= 0 { self.put(y * self.w + x + i, r, rows.style_at(ri, i)) }
            i += 1
        }
    }

    pub fn fill(mut self, x: i64, y: i64, w: i64, hh: i64, st: i64) {
        var yy = if y > 0 { y } else { 0 }
        let y_end = if y + hh < self.h { y + hh } else { self.h }
        let x0 = if x > 0 { x } else { 0 }
        let x_end = if x + w < self.w { x + w } else { self.w }
        while yy < y_end {
            var xx = x0
            while xx < x_end {
                self.set_rune(xx, yy, 32, st)
                xx += 1
            }
            yy += 1
        }
    }

    pub fn draw_box(mut self, x: i64, y: i64, w: i64, hh: i64, border_st: i64, title: str, title_st: i64, foot: str) {
        if w < 2 || hh < 2 { return }
        self.fill(x, y, w, hh, default_style())
        var xx = x + 1
        while xx < x + w - 1 {
            self.set_rune(xx, y, 0x2500, border_st)
            self.set_rune(xx, y + hh - 1, 0x2500, border_st)
            xx += 1
        }
        var yy = y + 1
        while yy < y + hh - 1 {
            self.set_rune(x, yy, 0x2502, border_st)
            self.set_rune(x + w - 1, yy, 0x2502, border_st)
            yy += 1
        }
        self.set_rune(x, y, 0x256D, border_st)
        self.set_rune(x + w - 1, y, 0x256E, border_st)
        self.set_rune(x, y + hh - 1, 0x2570, border_st)
        self.set_rune(x + w - 1, y + hh - 1, 0x256F, border_st)
        if str.len(title) > 0 {
            let t = " " + title + " "
            let _ = self.text_w(x + 2, y, t, title_st, w - 4)
        }
        if str.len(foot) > 0 {
            let f = " " + foot + " "
            var fx = x + w - 2 - str_width(f)
            if fx < x + 2 { fx = x + 2 }
            let _ = self.text_w(fx, y + hh - 1, f, style_fg(GRAY), w - 4)
        }
    }
}

/// Writes the cells of `cur` that differ from `prev` into `sb`, then copies them into `prev`.
pub fn flush(cur: ScreenBuf, mut prev: ScreenBuf, cursor: Cursor, mut sb: StringBuilder) {
    let W = cur.w
    let H = cur.h
    var any_diff = false
    var st: i64 = -1 // what the terminal is set to
    var y: i64 = 0
    while y < H {
        let base = y * W
        var first: i64 = -1
        var last: i64 = 0
        var x: i64 = 0
        while x < W {
            if cur.rune(base + x) != prev.rune(base + x) || cur.styles[base + x] != prev.styles[base + x] {
                if first < 0 { first = x }
                last = x
            }
            x += 1
        }
        if first >= 0 {
            if !any_diff {
                any_diff = true
                sb.push_str("\x1b[?2026h\x1b[?25l")
            }
            var f = first
            if f > 0 && cur.rune(base + f) == 0 { f -= 1 }
            sb.push_str("\x1b[")
            sb.push_i64(y + 1)
            sb.push_byte(59)
            sb.push_i64(f + 1)
            sb.push_byte(72) // 'H'
            var cx = f
            while cx <= last {
                let r = cur.rune(base + cx)
                let cst = cur.styles[base + cx]
                prev.put(base + cx, r, cst)
                if r != 0 {
                    if cst != st {
                        st = cst
                        write_sgr(mut sb, st)
                    }
                    push_rune(mut sb, r)
                }
                cx += 1
            }
        }
        y += 1
    }
    if !any_diff {
        if prev.has_flushed && cursor_eq(prev.last_cursor, cursor) { return }
        prev.has_flushed = true
        prev.last_cursor = Cursor { valid: cursor.valid, x: cursor.x, y: cursor.y }
        if cursor.valid {
            sb.push_str("\x1b["); sb.push_i64(cursor.y + 1); sb.push_byte(59); sb.push_i64(cursor.x + 1); sb.push_str("H\x1b[?25h")
        } else {
            sb.push_str("\x1b[?25l")
        }
        return
    }
    prev.has_flushed = true
    prev.last_cursor = Cursor { valid: cursor.valid, x: cursor.x, y: cursor.y }
    sb.push_str("\x1b[0m")
    if cursor.valid {
        sb.push_str("\x1b["); sb.push_i64(cursor.y + 1); sb.push_byte(59); sb.push_i64(cursor.x + 1); sb.push_str("H\x1b[?25h")
    }
    sb.push_str("\x1b[?2026l")
}

// ---- Tests ---------------------------------------------------------------------

fn row_text(rows: LayoutRows, ri: i64) -> str {
    var sb = StringBuilder.new()
    let ln = rows.row_len(ri)
    var i: i64 = 0
    while i < ln {
        let r = rows.rune_at(ri, i)
        if r != 0 { push_rune(mut sb, r) }
        i += 1
    }
    sb.finish()
}

test "screen layout_ansi, box, and clipping" {
    var rows = LayoutRows.new()
    layout_ansi(mut rows, "\x1b[1mhello\x1b[0m world, wrapping nicely at spaces", 20, 2, default_style())
    assert(str.eq(row_text(rows, 0), "hello world,"))
    assert((attrs_of(rows.style_at(0, 0)) & ATTR_BOLD) != 0)
    assert((attrs_of(rows.style_at(0, 6)) & ATTR_BOLD) == 0)
    assert(str.eq(row_text(rows, 1), "  wrapping nicely at"))

    let red = rows.row_count()
    layout_ansi(mut rows, "a\x1b[38;2;250;5;5mb\x1b[48;5;200mc", 20, 0, default_style())
    assert(rows.row_len(red) == 3)
    assert(rows.style_at(red, 0) == 0)
    assert(rows.style_at(red, 1) == style((1 << 24) | 0xFA0505, 0, 0))
    assert(rows.style_at(red, 2) == style((1 << 24) | 0xFA0505, 201, 0))
    rows.shrink_rows(red)
    rows.compact()
    assert(rows.row_count() == red && str.eq(row_text(rows, 1), "  wrapping nicely at"))

    rows.clear()
    layout_ansi(mut rows, "日本", 3, 0, default_style())
    assert(rows.row_count() == 2)

    var b = ScreenBuf.new()
    b.resize(10, 3, 32)
    assert(b.text_w(0, 0, "abcdefgh", default_style(), 6) == 6)
    assert(b.get_cell(5, 0).r == 0x2026)
    b.draw_box(0, 0, 10, 3, default_style(), "t", default_style(), "")
    assert(b.get_cell(0, 0).r == 0x256D)
}
