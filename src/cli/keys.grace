//! Terminal key, mouse, bracketed-paste, and Kitty CSI-u decoder over `std.term.Tty`.

use std.str
use std.term.{Tty}
use util
use cli.screen

// ---- Key Kinds -----------------------------------------------------------------

pub const KEY_NONE: i64           = 0
pub const KEY_EOF: i64            = 1
pub const KEY_RUNE: i64           = 2
pub const KEY_PASTE: i64          = 3
pub const KEY_ENTER: i64          = 4
pub const KEY_NEWLINE: i64        = 5
pub const KEY_TAB: i64            = 6
pub const KEY_SHIFT_TAB: i64      = 7
pub const KEY_BACKSPACE: i64      = 8
pub const KEY_DELETE: i64         = 9
pub const KEY_LEFT: i64           = 10
pub const KEY_RIGHT: i64          = 11
pub const KEY_UP: i64             = 12
pub const KEY_DOWN: i64           = 13
pub const KEY_HOME: i64           = 14
pub const KEY_END: i64            = 15
pub const KEY_WORD_LEFT: i64      = 16
pub const KEY_WORD_RIGHT: i64     = 17
pub const KEY_WORD_BACKSPACE: i64 = 18
pub const KEY_WORD_DELETE: i64    = 19
pub const KEY_ESC: i64            = 20
pub const KEY_CTRL_C: i64         = 21
pub const KEY_CTRL_D: i64         = 22
pub const KEY_CTRL_K: i64         = 23
pub const KEY_CTRL_U: i64         = 24
pub const KEY_CTRL_L: i64         = 25
pub const KEY_CTRL_Z: i64         = 26
pub const KEY_CTRL_P: i64         = 27
pub const KEY_CTRL_O: i64         = 28
pub const KEY_CTRL_V: i64         = 29
pub const KEY_PAGE_UP: i64        = 30
pub const KEY_PAGE_DOWN: i64      = 31
pub const KEY_WHEEL_UP: i64       = 32
pub const KEY_WHEEL_DOWN: i64     = 33
pub const KEY_MOUSE_DOWN: i64     = 34
pub const KEY_MOUSE_DRAG: i64     = 35
pub const KEY_MOUSE_UP: i64       = 36

pub struct KeyEvent {
    pub kind: i64,
    pub rune: i64,
    pub paste: str,
    pub x: i64,
    pub y: i64,
}

pub fn key_simple(kind: i64) -> KeyEvent {
    KeyEvent { kind: kind, rune: 0, paste: "", x: 0, y: 0 }
}

pub fn key_rune(r: i64) -> KeyEvent {
    KeyEvent { kind: KEY_RUNE, rune: r, paste: "", x: 0, y: 0 }
}

pub fn key_paste(text: str) -> KeyEvent {
    KeyEvent { kind: KEY_PASTE, rune: 0, paste: util.str_clone(text), x: 0, y: 0 }
}

pub fn key_mouse(kind: i64, x: i64, y: i64) -> KeyEvent {
    KeyEvent { kind: kind, rune: 0, paste: "", x: x, y: y }
}

// ---- KeyReader -----------------------------------------------------------------

const FILL_GOT: i64     = 0
const FILL_TIMEOUT: i64 = 1
const FILL_EOF: i64     = 2

pub struct KeyReader {
    pub buf: Bytes,
}

impl KeyReader {
    pub fn new() -> KeyReader {
        KeyReader { buf: Bytes.with_capacity(4096) }
    }

    pub fn feed(mut self, s: str) {
        if str.len(s) > 0 { self.buf.push_str(s) }
    }

    pub fn pending(self) -> bool { self.buf.len() > 0 }

    fn take_front(mut self, n: i64) {
        let m = if n < self.buf.len() { n } else { self.buf.len() }
        if m > 0 { self.buf.shift_front(m) }
    }

    fn fill(mut self, tty: Tty, has_tty: bool, timeout_ms: i64) -> i64 {
        if !has_tty || !tty.is_open() { return FILL_EOF }
        if timeout_ms >= 0 && !tty.wait(timeout_ms) {
            return FILL_TIMEOUT
        }
        let chunk = tty.read(4096)
        if chunk.len() <= 0 { return FILL_EOF }
        self.buf.push_bytes(chunk)
        FILL_GOT
    }

    /// Reads the next decoded key event from `tty`; returns `KEY_NONE` on timeout (`timeout_ms < 0` blocks).
    pub fn next(mut self, tty: Tty, timeout_ms: i64) -> KeyEvent {
        self.next_inner(tty, true, timeout_ms)
    }

    /// Decodes the next key event from already-fed bytes (used in tests).
    pub fn next_buffered(mut self) -> KeyEvent {
        let dummy = Tty.open()
        self.next_inner(dummy, false, 0)
    }

    fn next_inner(mut self, tty: Tty, has_tty: bool, timeout_ms: i64) -> KeyEvent {
        if self.buf.len() == 0 {
            let f = self.fill(tty, has_tty, timeout_ms)
            if f == FILL_EOF { return key_simple(KEY_EOF) }
            if f == FILL_TIMEOUT { return key_simple(KEY_NONE) }
        }
        let b = self.buf[0] & 255
        if b == 0x1B { return self.read_escape(tty, has_tty) }
        if b == 13 { self.take_front(1); return key_simple(KEY_ENTER) }
        if b == 10 { self.take_front(1); return key_simple(KEY_NEWLINE) }
        if b == 9  { self.take_front(1); return key_simple(KEY_TAB) }
        if b == 0x7F || b == 0x08 { self.take_front(1); return key_simple(KEY_BACKSPACE) }
        if b < 0x20 {
            self.take_front(1)
            if b == 0x01 { return key_simple(KEY_HOME) }
            if b == 0x05 { return key_simple(KEY_END) }
            if b == 0x02 { return key_simple(KEY_LEFT) }
            if b == 0x06 { return key_simple(KEY_RIGHT) }
            if b == 0x10 { return key_simple(KEY_CTRL_P) }
            if b == 0x0F { return key_simple(KEY_CTRL_O) }
            if b == 0x16 { return key_simple(KEY_CTRL_V) }
            if b == 0x0E { return key_simple(KEY_DOWN) }
            if b == 0x03 { return key_simple(KEY_CTRL_C) }
            if b == 0x04 { return key_simple(KEY_CTRL_D) }
            if b == 0x0B { return key_simple(KEY_CTRL_K) }
            if b == 0x15 { return key_simple(KEY_CTRL_U) }
            if b == 0x17 { return key_simple(KEY_WORD_BACKSPACE) }
            if b == 0x0C { return key_simple(KEY_CTRL_L) }
            if b == 0x1A { return key_simple(KEY_CTRL_Z) }
            return key_simple(KEY_NONE)
        }
        let need = screen.utf8_seq_len(b)
        if need < 0 {
            self.take_front(1)
            return key_simple(KEY_NONE)
        }
        while self.buf.len() < need {
            if self.fill(tty, has_tty, 30) != FILL_GOT { break }
        }
        if self.buf.len() < need {
            self.take_front(self.buf.len())
            return key_simple(KEY_NONE)
        }
        let s = self.buf.slice_str(0, need)
        let dec = screen.decode_utf8_at(s, 0)
        if dec < 0 {
            self.take_front(1)
            return key_simple(KEY_NONE)
        }
        self.take_front(need)
        key_rune(dec >> 8)
    }

    fn read_escape(mut self, tty: Tty, has_tty: bool) -> KeyEvent {
        if self.buf.len() == 1 { let _ = self.fill(tty, has_tty, 30) }
        if self.buf.len() == 1 {
            self.take_front(1)
            return key_simple(KEY_ESC)
        }
        let b1 = self.buf[1] & 255
        if b1 == 91 { return self.read_csi(tty, has_tty) } // '['
        if b1 == 79 { // 'O' (SS3)
            if self.buf.len() < 3 { let _ = self.fill(tty, has_tty, 30) }
            if self.buf.len() < 3 {
                self.take_front(2)
                return key_simple(KEY_NONE)
            }
            let f = self.buf[2] & 255
            self.take_front(3)
            if f == 65 { return key_simple(KEY_UP) }
            if f == 66 { return key_simple(KEY_DOWN) }
            if f == 67 { return key_simple(KEY_RIGHT) }
            if f == 68 { return key_simple(KEY_LEFT) }
            if f == 72 { return key_simple(KEY_HOME) }
            if f == 70 { return key_simple(KEY_END) }
            return key_simple(KEY_NONE)
        }
        if b1 == 13 || b1 == 10 { self.take_front(2); return key_simple(KEY_NEWLINE) }
        if b1 == 0x7F || b1 == 0x08 { self.take_front(2); return key_simple(KEY_WORD_BACKSPACE) }
        if b1 == 98 { self.take_front(2); return key_simple(KEY_WORD_LEFT) }   // 'b'
        if b1 == 102 { self.take_front(2); return key_simple(KEY_WORD_RIGHT) } // 'f'
        if b1 == 100 { self.take_front(2); return key_simple(KEY_WORD_DELETE) } // 'd'
        if b1 == 118 { self.take_front(2); return key_simple(KEY_CTRL_V) }     // 'v': Windows Terminal keeps ctrl+v
        self.take_front(1)
        key_simple(KEY_ESC)
    }

    fn read_csi(mut self, tty: Tty, has_tty: bool) -> KeyEvent {
        var i: i64 = 2
        while true {
            while i < self.buf.len() {
                let c = self.buf[i] & 255
                if c >= 0x40 && c <= 0x7E { break }
                i += 1
            }
            if i < self.buf.len() { break }
            if self.fill(tty, has_tty, 30) != FILL_GOT {
                self.take_front(self.buf.len())
                return key_simple(KEY_NONE)
            }
        }
        let plen = i - 2
        let final_b = self.buf[i] & 255
        if plen > 64 {
            self.take_front(i + 1)
            return key_simple(KEY_NONE)
        }
        let params = self.buf.slice_str(2, plen)
        self.take_front(i + 1)
        self.decode_csi(tty, has_tty, params, final_b)
    }

    fn decode_csi(mut self, tty: Tty, has_tty: bool, params: str, final_b: i64) -> KeyEvent {
        if final_b == 126 && str.eq(params, "200") { // '~' bracketed paste
            return self.read_paste(tty, has_tty)
        }
        // SGR mouse: ESC [ < btn ; mx ; my M/m
        if str.len(params) > 0 && str.byte_at(params, 0) == 60 && (final_b == 77 || final_b == 109) {
            let parts = str.split(str.slice(params, 1, str.len(params)), ";")
            if parts.len() != 3 { return key_simple(KEY_NONE) }
            let btn = str.parse_i64_or(parts.get(0), -1)
            let mx = str.parse_i64_or(parts.get(1), -1)
            let my = str.parse_i64_or(parts.get(2), -1)
            if btn < 0 || mx < 0 || my < 0 { return key_simple(KEY_NONE) }
            let px = mx - 1
            let py = my - 1
            let base_btn = btn & ~28
            if base_btn == 64 { return key_mouse(KEY_WHEEL_UP, px, py) }
            if base_btn == 65 { return key_mouse(KEY_WHEEL_DOWN, px, py) }
            if base_btn == 0  { return key_mouse(if final_b == 109 { KEY_MOUSE_UP } else { KEY_MOUSE_DOWN }, px, py) }
            if base_btn == 32 { return key_mouse(KEY_MOUSE_DRAG, px, py) }
            return key_simple(KEY_NONE)
        }
        if final_b == 117 { return decode_kitty_u(params) } // 'u'

        let semi = str.find(params, ";")
        let mod_ev = if semi >= 0 { str.slice(params, semi + 1, str.len(params)) } else { "" }
        let colon = str.find(mod_ev, ":")
        if colon >= 0 && str.eq(str.slice(mod_ev, colon + 1, str.len(mod_ev)), "3") {
            return key_simple(KEY_NONE) // Kitty release event
        }
        let mod_s = if colon >= 0 { str.slice(mod_ev, 0, colon) } else { mod_ev }
        let word = str.eq(mod_s, "5") || str.eq(mod_s, "3")
        if final_b == 65 { return key_simple(KEY_UP) }
        if final_b == 66 { return key_simple(KEY_DOWN) }
        if final_b == 67 { return key_simple(if word { KEY_WORD_RIGHT } else { KEY_RIGHT }) }
        if final_b == 68 { return key_simple(if word { KEY_WORD_LEFT } else { KEY_LEFT }) }
        if final_b == 72 { return key_simple(KEY_HOME) }
        if final_b == 70 { return key_simple(KEY_END) }
        if final_b == 90 { return key_simple(KEY_SHIFT_TAB) }
        if final_b == 126 {
            if str.eq(params, "1") || str.eq(params, "7") { return key_simple(KEY_HOME) }
            if str.eq(params, "4") || str.eq(params, "8") { return key_simple(KEY_END) }
            if str.eq(params, "3") { return key_simple(KEY_DELETE) }
            if str.eq(params, "5") { return key_simple(KEY_PAGE_UP) }
            if str.eq(params, "6") { return key_simple(KEY_PAGE_DOWN) }
            if str.eq(params, "3;5") || str.eq(params, "3;3") { return key_simple(KEY_WORD_DELETE) }
            if str.eq(params, "27;2;13") || str.eq(params, "27;5;13") || str.eq(params, "27;3;13") {
                return key_simple(KEY_NEWLINE)
            }
        }
        key_simple(KEY_NONE)
    }

    fn read_paste(mut self, tty: Tty, has_tty: bool) -> KeyEvent {
        let end_seq = "\x1b[201~"
        let elen = str.len(end_seq)
        var scan: i64 = 0
        while true {
            let cur = self.buf.to_str()
            let sub = if scan < str.len(cur) { str.slice(cur, scan, str.len(cur)) } else { "" }
            let pos = str.find(sub, end_seq)
            if pos >= 0 {
                let idx = scan + pos
                let text = self.buf.slice_str(0, idx)
                self.take_front(idx + elen)
                return key_paste(text)
            }
            scan = self.buf.len() - (elen - 1)
            if scan < 0 { scan = 0 }
            if self.fill(tty, has_tty, -1) == FILL_EOF {
                let text = self.buf.to_str()
                self.take_front(self.buf.len())
                return key_paste(text)
            }
        }
        key_simple(KEY_NONE)
    }
}

fn parse_u32_strict(s: str) -> i64 {
    let n = str.len(s)
    if n == 0 { return -1 }
    var v: i64 = 0
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(s, i) & 255
        if c < 48 || c > 57 { return -1 }
        v = v * 10 + (c - 48)
        if v > 0x7FFFFFFF { return -1 }
        i += 1
    }
    v
}

fn to_printable_rune(v: i64) -> i64 {
    if v < 0x20 || v == 0x7F || (v >= 0x80 && v <= 0x9F) { return -1 }
    if v >= 0xE000 && v <= 0xF8FF { return -1 }
    if v > 0x10FFFF || (v >= 0xD800 && v <= 0xDFFF) { return -1 }
    v
}

/// Decodes a Kitty keyboard protocol CSI-u sequence:
/// `codepoint[:shifted[:base]][;modifiers[:event_type]][;text]`
pub fn decode_kitty_u(params: str) -> KeyEvent {
    let mod_shift: i64     = 1
    let mod_alt: i64       = 2
    let mod_ctrl: i64      = 4
    let mod_caps_lock: i64 = 64
    let mod_num_lock: i64  = 128

    let fields = str.split(params, ";")
    if fields.len() == 0 || fields.len() > 3 { return key_simple(KEY_NONE) }

    let key_parts = str.split(fields.get(0), ":")
    if key_parts.len() == 0 || key_parts.len() > 3 { return key_simple(KEY_NONE) }
    let code = parse_u32_strict(key_parts.get(0))
    if code < 0 { return key_simple(KEY_NONE) }
    var shifted: i64 = -1
    if key_parts.len() >= 2 && str.len(key_parts.get(1)) > 0 {
        shifted = parse_u32_strict(key_parts.get(1))
        if shifted < 0 { return key_simple(KEY_NONE) }
    }
    var base: i64 = -1
    if key_parts.len() >= 3 && str.len(key_parts.get(2)) > 0 {
        base = parse_u32_strict(key_parts.get(2))
        if base < 0 { return key_simple(KEY_NONE) }
    }

    var mods: i64 = 0
    if fields.len() >= 2 && str.len(fields.get(1)) > 0 {
        let mod_parts = str.split(fields.get(1), ":")
        if mod_parts.len() > 2 { return key_simple(KEY_NONE) }
        if str.len(mod_parts.get(0)) > 0 {
            let mv = parse_u32_strict(mod_parts.get(0))
            if mv < 0 { return key_simple(KEY_NONE) }
            mods = if mv > 0 { mv - 1 } else { 0 }
        }
        if mod_parts.len() == 2 && str.len(mod_parts.get(1)) > 0 {
            let ev = parse_u32_strict(mod_parts.get(1))
            if ev != 1 && ev != 2 { return key_simple(KEY_NONE) }
        }
    }

    var text_cp: i64 = -1
    if fields.len() >= 3 && str.len(fields.get(2)) > 0 {
        let tp = str.split(fields.get(2), ":")
        var count: i64 = 0
        var first: i64 = -1
        var ti: i64 = 0
        while ti < tp.len() {
            if str.len(tp.get(ti)) == 0 { return key_simple(KEY_NONE) }
            let v = parse_u32_strict(tp.get(ti))
            if v < 0 { return key_simple(KEY_NONE) }
            if count == 0 { first = to_printable_rune(v) }
            count += 1
            ti += 1
        }
        if count == 1 { text_cp = first }
    }

    let shift = (mods & mod_shift) != 0
    let alt = (mods & mod_alt) != 0
    let ctrl = (mods & mod_ctrl) != 0
    let caps_lock = (mods & mod_caps_lock) != 0
    let active_mods = mods & ~(mod_caps_lock | mod_num_lock)
    let has_non_shift = (active_mods & ~mod_shift) != 0
    let has_super_etc = (active_mods & ~(mod_shift | mod_alt | mod_ctrl)) != 0

    // Kitty keypad functional keys (57399..57427) and standard control keys
    if code >= 57399 && code <= 57408 { return if has_non_shift { key_simple(KEY_NONE) } else { key_rune(48 + (code - 57399)) } }
    if code == 57409 { return if has_non_shift { key_simple(KEY_NONE) } else { key_rune(46) } }
    if code == 57410 { return if has_non_shift { key_simple(KEY_NONE) } else { key_rune(47) } }
    if code == 57411 { return if has_non_shift { key_simple(KEY_NONE) } else { key_rune(42) } }
    if code == 57412 { return if has_non_shift { key_simple(KEY_NONE) } else { key_rune(45) } }
    if code == 57413 { return if has_non_shift { key_simple(KEY_NONE) } else { key_rune(43) } }
    if code == 57414 { return if has_super_etc { key_simple(KEY_NONE) } else if shift || alt || ctrl { key_simple(KEY_NEWLINE) } else { key_simple(KEY_ENTER) } }
    if code == 57415 { return if has_non_shift { key_simple(KEY_NONE) } else { key_rune(61) } }
    if code == 57416 { return if has_non_shift { key_simple(KEY_NONE) } else { key_rune(44) } }
    if code == 57417 { return if has_super_etc { key_simple(KEY_NONE) } else if ctrl || alt { key_simple(KEY_WORD_LEFT) } else { key_simple(KEY_LEFT) } }
    if code == 57418 { return if has_super_etc { key_simple(KEY_NONE) } else if ctrl || alt { key_simple(KEY_WORD_RIGHT) } else { key_simple(KEY_RIGHT) } }
    if code == 57419 { return if has_super_etc { key_simple(KEY_NONE) } else { key_simple(KEY_UP) } }
    if code == 57420 { return if has_super_etc { key_simple(KEY_NONE) } else { key_simple(KEY_DOWN) } }
    if code == 57421 { return if has_super_etc { key_simple(KEY_NONE) } else { key_simple(KEY_PAGE_UP) } }
    if code == 57422 { return if has_super_etc { key_simple(KEY_NONE) } else { key_simple(KEY_PAGE_DOWN) } }
    if code == 57423 { return if has_super_etc { key_simple(KEY_NONE) } else { key_simple(KEY_HOME) } }
    if code == 57424 { return if has_super_etc { key_simple(KEY_NONE) } else { key_simple(KEY_END) } }
    if code == 57425 { return key_simple(KEY_NONE) }
    if code == 57426 { return if has_super_etc { key_simple(KEY_NONE) } else if ctrl || alt { key_simple(KEY_WORD_DELETE) } else { key_simple(KEY_DELETE) } }
    if code == 57427 { return key_simple(KEY_NONE) }
    if code == 13 { return if has_super_etc { key_simple(KEY_NONE) } else if shift || alt || ctrl { key_simple(KEY_NEWLINE) } else { key_simple(KEY_ENTER) } }
    if code == 10 { return if has_super_etc { key_simple(KEY_NONE) } else { key_simple(KEY_NEWLINE) } }
    if code == 9 {
        if active_mods == 0 { return key_simple(KEY_TAB) }
        if active_mods == mod_shift { return key_simple(KEY_SHIFT_TAB) }
        return key_simple(KEY_NONE)
    }
    if code == 27 { return if active_mods == 0 { key_simple(KEY_ESC) } else { key_simple(KEY_NONE) } }
    if code == 127 || code == 8 {
        if has_super_etc { return key_simple(KEY_NONE) }
        return if ctrl || alt { key_simple(KEY_WORD_BACKSPACE) } else { key_simple(KEY_BACKSPACE) }
    }

    if active_mods == mod_ctrl {
        let k = if code < 128 { code } else if base >= 0 { base } else { code }
        let low = if k >= 65 && k <= 90 { k + 32 } else { k }
        if low == 97  { return key_simple(KEY_HOME) }
        if low == 98  { return key_simple(KEY_LEFT) }
        if low == 99  { return key_simple(KEY_CTRL_C) }
        if low == 100 { return key_simple(KEY_CTRL_D) }
        if low == 101 { return key_simple(KEY_END) }
        if low == 102 { return key_simple(KEY_RIGHT) }
        if low == 104 { return key_simple(KEY_BACKSPACE) }
        if low == 105 { return key_simple(KEY_TAB) }
        if low == 106 { return key_simple(KEY_NEWLINE) }
        if low == 107 { return key_simple(KEY_CTRL_K) }
        if low == 108 { return key_simple(KEY_CTRL_L) }
        if low == 109 { return key_simple(KEY_ENTER) }
        if low == 110 { return key_simple(KEY_DOWN) }
        if low == 111 { return key_simple(KEY_CTRL_O) }
        if low == 112 { return key_simple(KEY_CTRL_P) }
        if low == 117 { return key_simple(KEY_CTRL_U) }
        if low == 118 { return key_simple(KEY_CTRL_V) }
        if low == 119 { return key_simple(KEY_WORD_BACKSPACE) }
        if low == 122 { return key_simple(KEY_CTRL_Z) }
        if low == 91  { return key_simple(KEY_ESC) }
        return key_simple(KEY_NONE)
    }
    if active_mods == mod_alt {
        let k = if code < 128 { code } else if base >= 0 { base } else { code }
        let low = if k >= 65 && k <= 90 { k + 32 } else { k }
        if low == 98  { return key_simple(KEY_WORD_LEFT) }
        if low == 102 { return key_simple(KEY_WORD_RIGHT) }
        if low == 100 { return key_simple(KEY_WORD_DELETE) }
        return key_simple(KEY_NONE)
    }
    if has_non_shift { return key_simple(KEY_NONE) }
    if text_cp >= 0 { return key_rune(text_cp) }
    if code >= 97 && code <= 122 {
        return key_rune(if shift != caps_lock { code - 32 } else { code })
    }
    if shift && shifted >= 0 {
        let pr = to_printable_rune(shifted)
        if pr >= 0 { return key_rune(pr) }
    }
    let pr = to_printable_rune(code)
    if pr >= 0 { return key_rune(pr) }
    key_simple(KEY_NONE)
}

test "keys csi, kitty u, mouse, and paste" {
    var kr = KeyReader.new()
    kr.feed("\x1b[A\x1b[Z\x1b[13;2u\x1b[99;5u\x1b[<64;10;5M\x1b[200~hello\nworld\x1b[201~")
    let k1 = kr.next_buffered()
    assert(k1.kind == KEY_UP)
    let k2 = kr.next_buffered()
    assert(k2.kind == KEY_SHIFT_TAB)
    let k3 = kr.next_buffered()
    assert(k3.kind == KEY_NEWLINE)
    let k4 = kr.next_buffered()
    assert(k4.kind == KEY_CTRL_C)
    let k5 = kr.next_buffered()
    assert(k5.kind == KEY_WHEEL_UP && k5.x == 9 && k5.y == 4)
    let k6 = kr.next_buffered()
    assert(k6.kind == KEY_PASTE && str.eq(k6.paste, "hello\nworld"))
    kr.feed("\x1bv")
    let k7 = kr.next_buffered()
    assert(k7.kind == KEY_CTRL_V)
}
