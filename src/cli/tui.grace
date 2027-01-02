//! Full-screen terminal UI on the alternate screen. Top to bottom: header,
//! conversation, input box, status bar. Command menu, @-mention picker,
//! approval modal, and API key entry pop up above the input box.
//!
//! Drives `Kernel` non-blockingly via `start_prompt` + `pump_smart`, keeping
//! key input, scrolling, approvals, and 30fps incremental Markdown rendering
//! responsive throughout long turns and background sub-agents.

use std.str
use std.fs
use std.sys
use std.enc
use std.json
use std.thread
use std.term.{Tty, StdioCapture}
use std.sync.{Mutex, Shared}
use std.collections.{Dict, StrMap}
use util
use json_util
use version
use config
use glob
use gate
use media
use sandbox
use checkpoint
use engine_types
use kernel
use cli.screen as scr
use cli.keys as keys
use cli.markdown as md
use cli.repl as repl
use cli.clipboard as clipboard
use cli.osc as osc

const MENU_ROWS: i64   = 8
const HISTORY_MAX: i64 = 500
const KERNEL_CMD: i64  = -1

fn armed(t: i64, ms: i64) -> bool {
    t != 0 && util.mono_ms() - t < ms
}

// ---- Formatting Helpers --------------------------------------------------------

fn format_whole_seconds(secs: i64) -> str {
    let d = secs / 86400
    let h = (secs % 86400) / 3600
    let m = (secs % 3600) / 60
    let s = secs % 60
    if d > 0 { return str.from_i64(d) + "d" + str.from_i64(h) + "h" }
    if h > 0 { return str.from_i64(h) + "h" + str.from_i64(m) + "m" + str.from_i64(s) + "s" }
    if m > 0 { return str.from_i64(m) + "m" + str.from_i64(s) + "s" }
    str.from_i64(s) + "s"
}

/// Human-readable elapsed duration: `"0s"`, `"45s"`, `"1m5s"`, `"1h2m3s"`, `"1d2h"`.
/// When `tenths` is true, sub-minute durations keep one decimal place (`"12.3s"`).
pub fn format_duration(ms_in: i64, tenths: bool) -> str {
    let ms = if ms_in > 0 { ms_in } else { 0 }
    if tenths {
        let t = (ms + 50) / 100
        if t < 600 {
            return str.from_i64(t / 10) + "." + str.from_i64(t % 10) + "s"
        }
        return format_whole_seconds(t / 10)
    }
    format_whole_seconds(ms / 1000)
}

/// `" · 4.0k in / 49 out · 40% cached · $0.0087"`
pub fn usage_suffix(r: engine_types.TurnResult) -> str {
    engine_types.usage_suffix(r)
}

// ---- Draft Layout & Line Editor ------------------------------------------------

pub const ACT_NONE: i64   = 0
pub const ACT_SUBMIT: i64 = 1
pub const ACT_EXIT: i64   = 2

pub struct DraftRow {
    pub start: i64,
    pub end: i64,
}

pub struct DraftLayout {
    pub rows: Vec[DraftRow],
    pub crow: i64,
    pub ccol: i64,
}

pub fn layout_draft(d: Vec[i64], cur: i64, w_in: i64) -> DraftLayout {
    let w = if w_in > 1 { w_in } else { 1 }
    var rows: Vec[DraftRow] = Vec.new()
    var start: i64 = 0
    var col: i64 = 0
    var crow: i64 = 0
    var ccol: i64 = 0
    let n = d.len()
    var i: i64 = 0
    while i < n {
        let r = d[i]
        if i == cur {
            crow = rows.len()
            ccol = col
        }
        if r == 10 {
            rows.push(DraftRow { start: start, end: i })
            start = i + 1
            col = 0
            i += 1
            continue
        }
        let rw = scr.rune_width(r)
        if col + rw > w {
            rows.push(DraftRow { start: start, end: i })
            start = i
            col = 0
            if i == cur {
                crow = rows.len()
                ccol = 0
            }
        }
        col += rw
        i += 1
    }
    if cur == n {
        if col >= w {
            rows.push(DraftRow { start: start, end: n })
            start = n
            col = 0
        }
        crow = rows.len()
        ccol = col
    }
    rows.push(DraftRow { start: start, end: n })
    DraftLayout { rows: rows, crow: crow, ccol: ccol }
}

fn index_at_col(d: Vec[i64], row: DraftRow, col: i64) -> i64 {
    var c: i64 = 0
    var i = row.start
    while i < row.end {
        if c >= col { return i }
        c += scr.rune_width(d[i])
        i += 1
    }
    row.end
}

fn is_word_rune(r: i64) -> bool {
    r != 32 && r != 10 && r != 9 && r != 47 && r != 45 && r != 46
}

struct MentionTok {
    found: bool,
    start: i64,
    query: str,
}

pub struct Editor {
    pub draft: Vec[i64],
    pub cur: i64,
    pub history: StrVec,
    pub hist_idx: i64,
    pub stash: Vec[i64],
    pub hist_path: str,
    pub sel: i64, // -1 = use menu default
    pub scroll: i64,
    pub dismissed: bool,
    pub ctrl_c_at: i64,
    pub esc_at: i64,
    pub files: StrVec,
    pub files_at: i64,
    pub files_root: str,
}

impl Editor {
    pub fn new() -> Editor {
        Editor {
            draft: Vec.new(),
            cur: 0,
            history: StrVec.new(),
            hist_idx: 0,
            stash: Vec.new(),
            hist_path: "",
            sel: -1,
            scroll: 0,
            dismissed: false,
            ctrl_c_at: 0,
            esc_at: 0,
            files: StrVec.new(),
            files_at: 0,
            files_root: "",
        }
    }

    pub fn init_history(mut self, db_path: str, no_save: bool) with fs.Read {
        if !no_save && !str.eq(db_path, ":memory:") {
            self.hist_path = util.path_join(util.dirname(db_path), "history")
            self.history_load()
        }
        self.hist_idx = self.history.len()
    }

    fn history_load(mut self) with fs.Read {
        if str.len(self.hist_path) == 0 || !fs.exists(self.hist_path) { return }
        let data = fs.read_text(self.hist_path)
        let lines = str.split(data, "\n")
        var from = lines.len() - HISTORY_MAX
        if from < 0 { from = 0 }
        var i = from
        while i < lines.len() {
            let l = lines.get(i)
            i += 1
            if str.len(l) == 0 { continue }
            var sb = StringBuilder.with_capacity(str.len(l))
            var esc = false
            var j: i64 = 0
            while j < str.len(l) {
                let ch = str.byte_at(l, j) & 255
                if esc {
                    sb.push_byte(if ch == 110 { 10 } else { ch })
                    esc = false
                } else if ch == 92 {
                    esc = true
                } else {
                    sb.push_byte(ch)
                }
                j += 1
            }
            self.history.push(sb.finish())
        }
    }

    pub fn history_add(mut self, line: str) with fs.Read + fs.Write {
        if self.history.len() > 0 && str.eq(self.history.get(self.history.len() - 1), line) { return }
        self.history.push(line)
        if self.history.len() > HISTORY_MAX {
            var trimmed = StrVec.new()
            var i: i64 = 1
            while i < self.history.len() { trimmed.push(self.history.get(i)); i += 1 }
            self.history = take trimmed
        }
        if str.len(self.hist_path) == 0 { return }
        var sb = StringBuilder.with_capacity(str.len(line) + 8)
        var i: i64 = 0
        while i < str.len(line) {
            let ch = str.byte_at(line, i) & 255
            if ch == 92 { sb.push_str("\\\\") }
            else if ch == 10 { sb.push_str("\\n") }
            else { sb.push_byte(ch) }
            i += 1
        }
        sb.push_byte(10)
        let entry = sb.finish()
        let dir = util.dirname(self.hist_path)
        var prev = ""
        if fs.exists(self.hist_path) { prev = fs.read_text(self.hist_path) }
        let _ = util.write_file_mkdir(self.hist_path, prev + entry)
    }

    pub fn text(self) -> str {
        scr.runes_to_str(self.draft, 0, self.draft.len())
    }

    fn edited(mut self) {
        self.sel = -1
        self.scroll = 0
        self.dismissed = false
    }

    pub fn set_draft(mut self, s: str) {
        self.draft = scr.str_to_runes(s)
        self.cur = self.draft.len()
        self.edited()
    }

    pub fn insert_text(mut self, s: str) {
        let incoming = scr.str_to_runes(s)
        var clean: Vec[i64] = Vec.new()
        var after_cr = false
        var i: i64 = 0
        while i < incoming.len() {
            var ch = incoming[i]
            i += 1
            if ch == 10 && after_cr {
                after_cr = false
                continue
            }
            after_cr = ch == 13
            if ch == 13 { ch = 10 }
            if ch < 0x20 && ch != 10 && ch != 9 { continue }
            clean.push(ch)
        }
        if clean.len() > 0 {
            var merged: Vec[i64] = Vec.with_capacity(self.draft.len() + clean.len())
            var j: i64 = 0
            while j < self.cur { merged.push(self.draft[j]); j += 1 }
            var k: i64 = 0
            while k < clean.len() { merged.push(clean[k]); k += 1 }
            while j < self.draft.len() { merged.push(self.draft[j]); j += 1 }
            self.draft = take merged
            self.cur += clean.len()
        }
        self.edited()
    }

    fn remove_range(mut self, from: i64, to: i64) {
        if to <= from { return }
        var out: Vec[i64] = Vec.with_capacity(self.draft.len() - (to - from))
        var i: i64 = 0
        while i < from { out.push(self.draft[i]); i += 1 }
        i = to
        while i < self.draft.len() { out.push(self.draft[i]); i += 1 }
        self.draft = take out
    }

    fn word_left(self) -> i64 {
        var i = self.cur
        while i > 0 && !is_word_rune(self.draft[i - 1]) { i -= 1 }
        while i > 0 && is_word_rune(self.draft[i - 1]) { i -= 1 }
        i
    }

    fn word_right(self) -> i64 {
        var i = self.cur
        let n = self.draft.len()
        while i < n && !is_word_rune(self.draft[i]) { i += 1 }
        while i < n && is_word_rune(self.draft[i]) { i += 1 }
        i
    }

    fn mention_token(self) -> MentionTok {
        var i = self.cur
        while i > 0 {
            let r = self.draft[i - 1]
            if r == 32 || r == 10 || r == 9 { break }
            i -= 1
        }
        if i >= self.draft.len() || self.draft[i] != 64 { // '@'
            return MentionTok { found: false, start: 0, query: "" }
        }
        if i > 0 {
            let prev = self.draft[i - 1]
            if prev != 32 && prev != 10 && prev != 9 && prev != 40 {
                return MentionTok { found: false, start: 0, query: "" }
            }
        }
        MentionTok { found: true, start: i, query: scr.runes_to_str(self.draft, i + 1, self.cur) }
    }

    fn ensure_files(mut self) with fs.Read {
        let now = util.mono_ms()
        if self.files.len() > 0 && now - self.files_at < 15_000 { return }
        self.files_at = now
        self.files.clear()
        if str.len(self.files_root) == 0 { return }
        let walked = glob.walk_files(self.files_root)
        var dirs = StrMap.new()
        var dir_list = StrVec.new()
        var i: i64 = 0
        let max_f = if walked.rels.len() < 20_000 { walked.rels.len() } else { 20_000 }
        while i < max_f {
            let rel = walked.rels.get(i)
            self.files.push(rel)
            var d = util.dirname(rel)
            while str.len(d) > 0 && !str.eq(d, ".") && !str.eq(d, "/") {
                if dirs.get_or(d, 0) != 0 { break }
                dirs.insert(d, 1)
                dir_list.push(d)
                d = util.dirname(d)
            }
            i += 1
        }
        i = 0
        while i < dir_list.len() {
            self.files.push(dir_list.get(i) + "/")
            i += 1
        }
    }

    fn complete_mention(mut self, start: i64, path: str) {
        let quoted = str.contains(path, " ")
        let suf = if str.ends_with(path, "/") { "" } else { " " }
        let ins = (if quoted { "@\"" } else { "@" }) + path + (if quoted { "\"" } else { "" }) + suf
        self.remove_range(start, self.cur)
        self.cur = start
        self.insert_text(ins)
    }

    pub fn handle_key(mut self, mut k: kernel.Kernel, menu: Menu, key: keys.KeyEvent, width: i64) -> i64 {
        let n = menu.items.len()
        if menu.visible {
            if self.sel < 0 { self.sel = menu_default_sel(menu) }
            if self.sel >= n { self.sel = n - 1 }
        }
        if key.kind == keys.KEY_NONE { return ACT_NONE }
        if key.kind != keys.KEY_CTRL_C { self.ctrl_c_at = 0 }
        if key.kind != keys.KEY_ESC { self.esc_at = 0 }

        let lay = layout_draft(self.draft, self.cur, width)
        let crow = lay.crow
        let ccol = lay.ccol

        if key.kind == keys.KEY_EOF { return ACT_EXIT }
        if key.kind == keys.KEY_RUNE {
            self.insert_text(scr.rune_to_str(key.rune))
            return ACT_NONE
        }
        if key.kind == keys.KEY_PASTE {
            self.insert_text(key.paste)
            return ACT_NONE
        }
        if key.kind == keys.KEY_ENTER {
            if menu.visible && menu.mention {
                self.complete_mention(menu.mention_start, menu.items[self.sel].label)
                return ACT_NONE
            }
            if menu.visible {
                let sel = self.sel
                let item = menu.items[sel]
                if menu.cmd_phase && menu.cmds[sel] == KERNEL_CMD {
                    if menu.takes_args[sel] != 0 {
                        self.set_draft(item.label + " ")
                        self.dismissed = true
                        return ACT_NONE
                    }
                    self.set_draft(item.label)
                    return ACT_SUBMIT
                }
                if menu.cmd_phase {
                    let cmds = repl.all_commands()
                    let c = cmds[menu.cmds[sel]]
                    if c.picker != repl.PICKER_NONE || str.starts_with(c.args, "<") {
                        self.set_draft("/" + c.name + " ")
                        return ACT_NONE
                    }
                    self.set_draft(item.label)
                } else {
                    self.set_draft("/" + menu.cmd_name + " " + item.label)
                }
                return ACT_SUBMIT
            }
            if self.cur > 0 && self.draft[self.cur - 1] == 92 { // '\'
                self.draft[self.cur - 1] = 10
                return ACT_NONE
            }
            var i: i64 = 0
            while i < self.draft.len() {
                let r = self.draft[i]
                if r != 32 && r != 10 && r != 9 { return ACT_SUBMIT }
                i += 1
            }
            return ACT_NONE
        }
        if key.kind == keys.KEY_NEWLINE {
            self.insert_text("\n")
            return ACT_NONE
        }
        if key.kind == keys.KEY_TAB {
            if menu.visible {
                let sel = self.sel
                if menu.mention {
                    self.complete_mention(menu.mention_start, menu.items[sel].label)
                } else if menu.cmd_phase && menu.cmds[sel] == KERNEL_CMD {
                    self.set_draft(menu.items[sel].label + " ")
                    self.dismissed = true
                } else if menu.cmd_phase {
                    let cmds = repl.all_commands()
                    let c = cmds[menu.cmds[sel]]
                    self.set_draft("/" + c.name + (if str.len(c.args) > 0 { " " } else { "" }))
                } else {
                    self.set_draft("/" + menu.cmd_name + " " + menu.items[sel].label)
                }
            }
            return ACT_NONE
        }
        if key.kind == keys.KEY_SHIFT_TAB {
            k.cfg.mode = config.mode_next(k.cfg.mode)
            k.cfg.mode_by_user = true
            return ACT_NONE
        }
        if key.kind == keys.KEY_UP {
            if menu.visible {
                self.sel = (self.sel + n - 1) % n
            } else if crow > 0 {
                self.cur = index_at_col(self.draft, lay.rows[crow - 1], ccol)
            } else if self.hist_idx > 0 {
                if self.hist_idx == self.history.len() {
                    self.stash = util.clone_i64_vec(self.draft)
                }
                self.hist_idx -= 1
                self.set_draft(self.history.get(self.hist_idx))
                self.dismissed = true
            }
            return ACT_NONE
        }
        if key.kind == keys.KEY_DOWN {
            if menu.visible {
                self.sel = (self.sel + 1) % n
            } else if crow + 1 < lay.rows.len() {
                self.cur = index_at_col(self.draft, lay.rows[crow + 1], ccol)
            } else if self.hist_idx < self.history.len() {
                self.hist_idx += 1
                if self.hist_idx == self.history.len() {
                    self.set_draft(scr.runes_to_str(self.stash, 0, self.stash.len()))
                } else {
                    self.set_draft(self.history.get(self.hist_idx))
                }
                self.dismissed = true
            }
            return ACT_NONE
        }
        if key.kind == keys.KEY_LEFT {
            if self.cur > 0 { self.cur -= 1 }
            return ACT_NONE
        }
        if key.kind == keys.KEY_RIGHT {
            if self.cur < self.draft.len() { self.cur += 1 }
            return ACT_NONE
        }
        if key.kind == keys.KEY_HOME { self.cur = lay.rows[crow].start; return ACT_NONE }
        if key.kind == keys.KEY_END  { self.cur = lay.rows[crow].end; return ACT_NONE }
        if key.kind == keys.KEY_WORD_LEFT  { self.cur = self.word_left(); return ACT_NONE }
        if key.kind == keys.KEY_WORD_RIGHT { self.cur = self.word_right(); return ACT_NONE }
        if key.kind == keys.KEY_BACKSPACE {
            if self.cur > 0 {
                self.cur -= 1
                self.remove_range(self.cur, self.cur + 1)
                self.edited()
            }
            return ACT_NONE
        }
        if key.kind == keys.KEY_DELETE {
            if self.cur < self.draft.len() {
                self.remove_range(self.cur, self.cur + 1)
                self.edited()
            }
            return ACT_NONE
        }
        if key.kind == keys.KEY_WORD_BACKSPACE {
            let i = self.word_left()
            self.remove_range(i, self.cur)
            self.cur = i
            self.edited()
            return ACT_NONE
        }
        if key.kind == keys.KEY_WORD_DELETE {
            self.remove_range(self.cur, self.word_right())
            self.edited()
            return ACT_NONE
        }
        if key.kind == keys.KEY_CTRL_U {
            var s = lay.rows[crow].start
            if s == self.cur && s > 0 { s -= 1 }
            self.remove_range(s, self.cur)
            self.cur = s
            self.edited()
            return ACT_NONE
        }
        if key.kind == keys.KEY_CTRL_K {
            var end = lay.rows[crow].end
            if end == self.cur && end < self.draft.len() { end += 1 }
            self.remove_range(self.cur, end)
            self.edited()
            return ACT_NONE
        }
        if key.kind == keys.KEY_ESC {
            if menu.visible {
                self.dismissed = true
            } else if self.draft.len() > 0 {
                if armed(self.esc_at, 1000) {
                    self.set_draft("")
                    self.esc_at = 0
                } else {
                    self.esc_at = util.mono_ms()
                }
            }
            return ACT_NONE
        }
        if key.kind == keys.KEY_CTRL_C {
            if self.draft.len() > 0 {
                self.set_draft("")
                self.hist_idx = self.history.len()
            } else if armed(self.ctrl_c_at, 2000) {
                return ACT_EXIT
            } else {
                self.ctrl_c_at = util.mono_ms()
            }
            return ACT_NONE
        }
        if key.kind == keys.KEY_CTRL_D {
            if self.draft.len() == 0 { return ACT_EXIT }
            if self.cur < self.draft.len() {
                self.remove_range(self.cur, self.cur + 1)
                self.edited()
            }
            return ACT_NONE
        }
        ACT_NONE
    }
}

// ---- Command & Mention Menu ----------------------------------------------------

pub struct Menu {
    pub visible: bool,
    pub cmd_phase: bool,
    pub mention: bool,
    pub mention_start: i64,
    pub cmd_name: str,
    pub noun: str,
    pub items: Vec[repl.Choice],
    pub cmds: Vec[i64],
    pub takes_args: Vec[i64],
}

fn empty_menu() -> Menu {
    Menu {
        visible: false, cmd_phase: false, mention: false, mention_start: 0,
        cmd_name: "", noun: "", items: Vec.new(), cmds: Vec.new(), takes_args: Vec.new(),
    }
}

fn menu_default_sel(m: Menu) -> i64 {
    var i: i64 = 0
    while i < m.items.len() {
        if m.items[i].current { return i }
        i += 1
    }
    0
}

fn sort_ranked(mut idxs: Vec[i64], mut ranks: Vec[i64]) {
    let n = idxs.len()
    var i: i64 = 1
    while i < n {
        let ki = idxs[i]
        let kr = ranks[i]
        var j = i
        while j > 0 && ranks[j - 1] > kr {
            idxs[j] = idxs[j - 1]
            ranks[j] = ranks[j - 1]
            j -= 1
        }
        idxs[j] = ki
        ranks[j] = kr
        i += 1
    }
}

fn build_mention_menu(mut ed: Editor, start: i64, query: str) -> Menu with fs.Read {
    var m = empty_menu()
    m.mention = true
    m.mention_start = start
    m.noun = "Files"
    ed.ensure_files()
    let q = str.to_lower(query)
    var idxs: Vec[i64] = Vec.new()
    var scores: Vec[i64] = Vec.new()
    var i: i64 = 0
    while i < ed.files.len() {
        let f = ed.files.get(i)
        let trimmed = util.trim_end_chars(f, "/")
        let base = util.basename(trimmed)
        let rb = repl.match_rank(base, q)
        let rf = if rb >= 0 { -1 } else { repl.match_rank(f, q) }
        if rb >= 0 || rf >= 0 {
            let tier = if rb >= 0 { rb } else { 4 + rf }
            let flen = if str.len(f) < 511 { str.len(f) } else { 511 }
            idxs.push(i)
            scores.push(tier * 512 + flen)
        }
        i += 1
    }
    sort_ranked(mut idxs, mut scores)
    let limit = if idxs.len() < 200 { idxs.len() } else { 200 }
    i = 0
    while i < limit {
        let f = ed.files.get(idxs[i])
        m.items.push(repl.Choice { label: f, desc: if str.ends_with(f, "/") { "folder" } else { "" }, current: false })
        i += 1
    }
    m.visible = m.items.len() > 0
    m
}

fn build_menu(mut ed: Editor, mut s: repl.Session, mut k: kernel.Kernel, busy: bool) -> Menu with fs.Read + fs.Write {
    var m = empty_menu()
    if ed.dismissed || ed.draft.len() == 0 { return m }
    let tok = ed.mention_token()
    if tok.found { return build_mention_menu(mut ed, tok.start, tok.query) }
    if ed.draft[0] != 47 { return m } // '/'
    let draft = ed.text()
    if str.contains(draft, "\n") { return m }

    let sp = str.find(draft, " ")
    let all_cmds = repl.all_commands()
    if sp >= 0 {
        let cname = str.slice(draft, 1, sp)
        let cidx = repl.find_command_idx(all_cmds, cname)
        if cidx < 0 { return m }
        let cmd = all_cmds[cidx]
        if cmd.picker == repl.PICKER_NONE || busy { return m }
        let q = str.to_lower(util.trim_start_chars(str.slice(draft, sp + 1, str.len(draft)), " \t"))
        let choices = repl.picker_choices(mut s, mut k, cmd.picker, q)
        var idxs: Vec[i64] = Vec.new()
        var ranks: Vec[i64] = Vec.new()
        var i: i64 = 0
        while i < choices.len() {
            var r = repl.match_rank(choices[i].label, q)
            if r < 0 && str.len(q) > 0 && str.contains(str.to_lower(choices[i].desc), q) { r = 4 }
            if r >= 0 { idxs.push(i); ranks.push(r) }
            i += 1
        }
        sort_ranked(mut idxs, mut ranks)
        i = 0
        while i < idxs.len() {
            m.items.push(repl.clone_choice(choices[idxs[i]]))
            i += 1
        }
        m.cmd_name = util.str_clone(cmd.name)
        m.noun = util.str_clone(cmd.noun)
        m.visible = m.items.len() > 0
        return m
    }

    let q = str.to_lower(str.slice(draft, 1, str.len(draft)))
    var idxs: Vec[i64] = Vec.new()
    var ranks: Vec[i64] = Vec.new()
    var i: i64 = 0
    while i < all_cmds.len() {
        let c = all_cmds[i]
        var r = repl.match_rank(c.name, q)
        if str.len(c.aliases) > 0 {
            let als = str.split(c.aliases, ",")
            var ai: i64 = 0
            while ai < als.len() {
                let ra = repl.match_rank(als.get(ai), q)
                if ra >= 0 && (r < 0 || ra < r) { r = ra }
                ai += 1
            }
        }
        if r >= 0 { idxs.push(i); ranks.push(r) }
        i += 1
    }
    sort_ranked(mut idxs, mut ranks)
    i = 0
    while i < idxs.len() {
        let c = all_cmds[idxs[i]]
        var desc = util.str_clone(c.desc)
        if str.len(c.aliases) > 0 {
            let als = str.split(c.aliases, ",")
            desc = c.desc + "  (/" + util.join_strvec(als, ", /") + ")"
        }
        m.items.push(repl.Choice { label: "/" + c.name, desc: desc, current: false })
        m.cmds.push(idxs[i])
        m.takes_args.push(if str.len(c.args) > 0 { 1 } else { 0 })
        i += 1
    }

    // Kernel-expanded commands: /compact, custom commands, skills, MCP prompts
    var k_names = StrVec.new()
    var k_descs = StrVec.new()
    var k_args: Vec[i64] = Vec.new()
    k_names.push("compact")
    k_descs.push("Summarize earlier messages to free context space")
    k_args.push(0)
    i = 0
    while i < k.commands.list.len() {
        let c = k.commands.list[i]
        k_names.push(c.name)
        k_descs.push(if str.len(c.argument_hint) > 0 { c.description + "  " + c.argument_hint } else { c.description })
        k_args.push(if str.len(c.argument_hint) > 0 { 1 } else { 0 })
        i += 1
    }
    i = 0
    while i < k.skills.list.len() {
        let sk = k.skills.list[i]
        k_names.push(sk.name)
        k_descs.push("skill \u{00b7} " + util.first_line(sk.description, 120))
        k_args.push(0)
        i += 1
    }
    i = 0
    while i < s.mcp_commands.len() {
        let mc = s.mcp_commands[i]
        k_names.push(mc.label)
        k_descs.push(mc.desc)
        k_args.push(if mc.current { 1 } else { 0 })
        i += 1
    }

    var kidxs: Vec[i64] = Vec.new()
    var kranks: Vec[i64] = Vec.new()
    i = 0
    while i < k_names.len() {
        let r = repl.match_rank(k_names.get(i), q)
        if r >= 0 { kidxs.push(i); kranks.push(r) }
        i += 1
    }
    sort_ranked(mut kidxs, mut kranks)
    i = 0
    while i < kidxs.len() {
        let ki = kidxs[i]
        let nm = k_names.get(ki)
        if repl.find_command_idx(all_cmds, nm) < 0 {
            m.items.push(repl.Choice { label: "/" + nm, desc: k_descs.get(ki), current: false })
            m.cmds.push(KERNEL_CMD)
            m.takes_args.push(k_args[ki])
        }
        i += 1
    }

    m.cmd_phase = true
    m.noun = "Commands"
    m.visible = m.items.len() > 0
    m
}

// ---- Conversation Entries ------------------------------------------------------

const ENTRY_USER: i64      = 0
const ENTRY_ASSISTANT: i64 = 1
const ENTRY_THINKING: i64  = 2
const ENTRY_TOOL: i64      = 3
const ENTRY_TEXT: i64      = 4

const TOOL_RUNNING: i64 = 0
const TOOL_OK: i64      = 1
const TOOL_FAILED: i64  = 2

struct Entry {
    kind: i64,
    text: Bytes,
    tool_id: str,
    tool_name: str,
    result: str,
    state: i64,
    status: str,
    agent_calls: i64,
    gap: bool,
    version: i64,
    cache: scr.LayoutRows,
    cache_w: i64,
    cache_ver: i64,
    cache_detail: i64,
    has_stream_md: bool,
    stream_md: md.Md,
    stream_pos: i64,
    stream_committed: i64,
    stream_width: i64,
    think_nls: i64,
    think_has_3: bool,
}

fn new_entry(kind: i64, gap: bool) -> Entry {
    Entry {
        kind: kind,
        text: Bytes.new(),
        tool_id: "",
        tool_name: "",
        result: "",
        state: TOOL_RUNNING,
        status: "",
        agent_calls: 0,
        gap: gap,
        version: 0,
        cache: scr.LayoutRows.new(),
        cache_w: -1,
        cache_ver: -1,
        cache_detail: -1,
        has_stream_md: false,
        stream_md: md.new_md(),
        stream_pos: 0,
        stream_committed: 0,
        stream_width: -1,
        think_nls: 0,
        think_has_3: false,
    }
}

struct PendingAskItem {
    id: i64,
    tool: str,
    text: str,
    rules: str,
}

struct PendingImage {
    n: i64,
    kind: i64,
    media_type: str,
    data: str,
    name: str,
}

struct TrLayout {
    x: i64,
    y: i64,
    w: i64,
    hh: i64,
    total: i64,
    start: i64,
    max_scroll: i64,
    thumb: i64,
    pos: i64,
}

struct FootSpan {
    x0: i64,
    x1: i64,
    cmd: str,
}

struct CaptureBuf {
    data: Bytes,
}

struct ReportState {
    last_status: str,
    outcome: i64,
    outcome_msg: str,
    token: str,
    cmd: StrVec,
    has_sid: bool,
    sid: str,
    tty_gone: bool,
}

// ---- TUI State & Rendering -----------------------------------------------------

pub struct Options {
    pub resume_token: str,
    pub resume_cmd: StrVec,
}

pub fn default_options() -> Options {
    Options { resume_token: "", resume_cmd: StrVec.new() }
}

struct Ui {
    tty: Tty,
    keys: keys.KeyReader,
    ed: Editor,
    title: str,
    entries: Vec[Entry],
    open_idx: i64,
    out_entry_idx: i64,
    scroll: i64,
    last_total: i64,
    detail: bool,
    tr: TrLayout,
    stream_dirty: bool,
    selecting: bool,
    sel_on: bool,
    sel_a_row: i64,
    sel_a_col: i64,
    sel_b_row: i64,
    sel_b_col: i64,
    drag_bar: bool,
    drag_grab: i64,
    foot_y: i64,
    foot: Vec[FootSpan],
    held: str,
    foot_pick: bool,
    cur: scr.ScreenBuf,
    prev: scr.ScreenBuf,
    first_rows: Vec[i64], // see layout_transcript
    redraw: bool,
    cursor: scr.Cursor,
    last_draw: i64,
    active_turn_id: i64,
    started: i64,
    turn_error: bool,
    queue: StrVec,
    quit: bool,
    hint: str,
    hint_at: i64,
    toast: str,
    toast_at: i64,
    asking: bool,
    ask_sel: i64,
    asks: Vec[PendingAskItem],
    images: Vec[PendingImage],
    next_image: i64,
    key_for: str,
    key_label: str,
    key_hint: str,
    key_buf: Vec[i64],
    mode_seen: i64,
    cap: StdioCapture,
    out_part: Bytes,
    report: ReportState,
}

fn count_newlines(s: str) -> i64 {
    var c: i64 = 0
    let n = str.len(s)
    var i: i64 = 0
    while i < n {
        if str.byte_at(s, i) == 10 { c += 1 }
        i += 1
    }
    c
}

fn kind_label(k: i64) -> str {
    if k == media.KIND_DOCUMENT { return "pdf" }
    if k == media.KIND_AUDIO { return "audio" }
    "image"
}

impl Ui {
    fn is_busy(self) -> bool { self.active_turn_id > 0 }

    fn input_width(self) -> i64 {
        let w = self.cur.w - 6
        if w > 10 { w } else { 10 }
    }

    fn set_hint(mut self, s: str) {
        self.hint = util.str_clone(s)
        self.hint_at = util.mono_ms()
    }

    fn set_toast(mut self, s: str) {
        self.toast = util.str_clone(s)
        self.toast_at = util.mono_ms()
    }

    fn entry_new(mut self, kind: i64, gap: bool) -> i64 {
        let idx = self.entries.len()
        self.entries.push(new_entry(kind, gap))
        self.out_entry_idx = -1
        idx
    }

    fn entry_add(mut self, idx: i64, s: str) {
        if idx < 0 || idx >= self.entries.len() { return }
        self.entries[idx].text.push_str(s)
        self.entries[idx].version += 1
    }

    fn add_text(mut self, ansi: str, gap: bool) {
        let idx = self.entry_new(ENTRY_TEXT, gap)
        self.entry_add(idx, ansi)
        self.open_idx = -1
    }

    fn add_output(mut self, out: str, gap: bool) {
        let t = util.trim_end_chars(out, "\n")
        if str.len(t) > 0 { self.add_text(t, gap) }
    }

    fn clear_entries(mut self) {
        self.entries.clear()
        self.open_idx = -1
        self.out_entry_idx = -1
        self.scroll = 0
        self.last_total = 0
    }

    fn find_tool(self, id: str) -> i64 {
        var i = self.entries.len()
        while i > 0 {
            i -= 1
            if self.entries[i].kind == ENTRY_TOOL && str.eq(self.entries[i].tool_id, id) {
                return i
            }
        }
        -1
    }

    fn add_tool(mut self, id: str, name: str, preview: str) {
        let n = self.entries.len()
        let prev_tool = n > 0 && self.entries[n - 1].kind == ENTRY_TOOL
        let idx = self.entry_new(ENTRY_TOOL, !prev_tool)
        self.entries[idx].tool_id = util.str_clone(id)
        self.entries[idx].tool_name = util.str_clone(name)
        self.entry_add(idx, preview)
        self.open_idx = -1
    }

    fn set_tool_result(mut self, idx: i64, content: str, is_error: bool) {
        if idx < 0 || idx >= self.entries.len() { return }
        self.entries[idx].result = util.str_clone(content)
        self.entries[idx].state = if is_error { TOOL_FAILED } else { TOOL_OK }
        self.entries[idx].version += 1
    }

    fn render_entry_rows(mut self, ei: i64, width: i64) {
        let detail_i = if self.detail { 1 } else { 0 }
        let ver = self.entries[ei].version
        if self.entries[ei].cache_w == width && self.entries[ei].cache_ver == ver &&
           self.entries[ei].cache_detail == detail_i && self.entries[ei].cache.row_count() > 0 {
            return
        }
        let kind = self.entries[ei].kind

        // Fast-path collapsed .thinking
        if kind == ENTRY_THINKING && !self.detail && self.entries[ei].cache.row_count() > 0 &&
           self.entries[ei].cache_w == width && self.entries[ei].cache_detail == 0 && self.entries[ei].think_has_3 {
            let trimmed = util.trim_space(self.entries[ei].text.to_str())
            if count_newlines(trimmed) == self.entries[ei].think_nls {
                self.entries[ei].cache_ver = ver
                return
            }
        }

        // Incremental O(N) streaming path for active .assistant entry
        if kind == ENTRY_ASSISTANT && self.open_idx == ei {
            let md_w = if self.cur.w > 0 { self.cur.w } else { width }
            if !self.entries[ei].has_stream_md || self.entries[ei].stream_width != width {
                self.entries[ei].cache.clear()
                self.entries[ei].stream_md = md.new_md()
                self.entries[ei].stream_md.width = md_w
                self.entries[ei].has_stream_md = true
                self.entries[ei].stream_pos = 0
                self.entries[ei].stream_committed = 0
                self.entries[ei].stream_width = width
            }
            let trimmed = util.trim_start_chars(self.entries[ei].text.to_str(), "\n ")
            self.entries[ei].cache.shrink_rows(self.entries[ei].stream_committed)
            self.entries[ei].stream_md.width = md_w
            if self.entries[ei].stream_pos < str.len(trimmed) {
                let slice = str.slice(trimmed, self.entries[ei].stream_pos, str.len(trimmed))
                let res = self.entries[ei].stream_md.feed_complete_lines(slice)
                if res.consumed > 0 {
                    if str.len(res.ansi) > 0 {
                        scr.layout_ansi(mut self.entries[ei].cache, res.ansi, width, 0, scr.default_style())
                    }
                    self.entries[ei].stream_pos += res.consumed
                    self.entries[ei].stream_committed = self.entries[ei].cache.row_count()
                }
            }
            if self.entries[ei].stream_pos < str.len(trimmed) {
                let tail = str.slice(trimmed, self.entries[ei].stream_pos, str.len(trimmed))
                let tail_ansi = self.entries[ei].stream_md.render_trailing_line(tail)
                if str.len(tail_ansi) > 0 {
                    scr.layout_ansi(mut self.entries[ei].cache, tail_ansi, width, 0, scr.default_style())
                }
            }
            self.entries[ei].cache_w = width
            self.entries[ei].cache_ver = ver
            self.entries[ei].cache_detail = detail_i
            return
        }

        // Commit finished streaming entry in O(1)
        if kind == ENTRY_ASSISTANT && self.entries[ei].has_stream_md && self.entries[ei].stream_width == width {
            let trimmed = util.trim_start_chars(self.entries[ei].text.to_str(), "\n ")
            self.entries[ei].cache.shrink_rows(self.entries[ei].stream_committed)
            if self.entries[ei].stream_pos <= str.len(trimmed) {
                let slice = str.slice(trimmed, self.entries[ei].stream_pos, str.len(trimmed))
                let res = self.entries[ei].stream_md.feed_complete_lines(slice)
                if str.len(res.ansi) > 0 {
                    scr.layout_ansi(mut self.entries[ei].cache, res.ansi, width, 0, scr.default_style())
                }
                let tail_off = self.entries[ei].stream_pos + res.consumed
                if tail_off < str.len(trimmed) {
                    let tail = str.slice(trimmed, tail_off, str.len(trimmed))
                    let tail_ansi = self.entries[ei].stream_md.render_trailing_line(tail)
                    if str.len(tail_ansi) > 0 {
                        scr.layout_ansi(mut self.entries[ei].cache, tail_ansi, width, 0, scr.default_style())
                    }
                }
            }
            self.entries[ei].has_stream_md = false
            self.entries[ei].stream_pos = 0
            self.entries[ei].stream_committed = 0
            self.entries[ei].stream_width = -1
            let vis = self.entries[ei].cache.visible_count()
            self.entries[ei].cache.shrink_rows(vis)
            self.entries[ei].cache.compact()
            self.entries[ei].cache_w = width
            self.entries[ei].cache_ver = ver
            self.entries[ei].cache_detail = detail_i
            return
        }
        self.entries[ei].has_stream_md = false

        self.entries[ei].cache.clear()
        let txt = self.entries[ei].text.to_str()
        if kind == ENTRY_USER {
            let body = util.replace_all(util.trim_space(txt), "\n", "\n  ")
            let piece = md.ACCENT + md.BOLD + "\u{203a} " + md.RESET + md.BOLD + body + md.RESET
            scr.layout_ansi(mut self.entries[ei].cache, piece, width, 2, scr.default_style())
        } else if kind == ENTRY_ASSISTANT {
            let md_w = if self.cur.w > 0 { self.cur.w } else { width }
            let rendered = md.render_all(util.trim_start_chars(txt, "\n "), md_w)
            scr.layout_ansi(mut self.entries[ei].cache, rendered, width, 0, scr.default_style())
        } else if kind == ENTRY_THINKING {
            let trimmed = util.trim_space(txt)
            let lines = str.split(trimmed, "\n")
            if !self.detail {
                let take_n = if lines.len() < 3 { lines.len() } else { 3 }
                var body = StringBuilder.new()
                var li: i64 = 0
                while li < take_n {
                    if li > 0 { body.push_str("\n  ") }
                    body.push_str(lines.get(li))
                    li += 1
                }
                let more = if lines.len() > 3 {
                    "\n  \u{2026} " + str.from_i64(lines.len() - 3) + " more lines \u{00b7} ctrl+o"
                } else { "" }
                let piece = "\x1b[2;3m\u{2234} " + body.finish() + more + md.RESET
                scr.layout_ansi(mut self.entries[ei].cache, piece, width, 2, scr.default_style())
                self.entries[ei].think_nls = count_newlines(trimmed)
                self.entries[ei].think_has_3 = self.entries[ei].think_nls >= 3
            } else {
                let body = util.join_strvec(lines, "\n  ")
                let piece = "\x1b[2;3m\u{2234} " + body + md.RESET
                scr.layout_ansi(mut self.entries[ei].cache, piece, width, 2, scr.default_style())
                self.entries[ei].think_has_3 = false
            }
        } else if kind == ENTRY_TOOL {
            let tstate = self.entries[ei].state
            let tname = self.entries[ei].tool_name
            let is_agent = str.eq(tname, "agent")
            let glyph = if is_agent {
                if tstate == TOOL_RUNNING { "\x1b[35m\u{25c6}" } else if tstate == TOOL_OK { "\x1b[32m\u{25c6}" } else { "\x1b[31m\u{25c6}" }
            } else {
                if tstate == TOOL_RUNNING { "\x1b[33m\u{25cf}" } else if tstate == TOOL_OK { "\x1b[32m\u{25cf}" } else { "\x1b[31m\u{25cf}" }
            }
            let head = glyph + md.RESET + " " + md.BOLD + tname + md.RESET + " " + md.DIM + util.first_line(txt, 300) + md.RESET
            scr.layout_ansi(mut self.entries[ei].cache, head, width, 2, scr.default_style())
            if str.len(self.entries[ei].status) > 0 {
                let st_line = "\x1b[35m  \u{250a} " + md.RESET + md.DIM + util.first_line(self.entries[ei].status, 300) + md.RESET
                scr.layout_ansi(mut self.entries[ei].cache, st_line, width, 4, scr.default_style())
            }
            if tstate == TOOL_RUNNING {
                if str.len(self.entries[ei].status) == 0 {
                    scr.layout_ansi(mut self.entries[ei].cache, md.DIM + "  \u{23bf} running\u{2026}" + md.RESET, width, 4, scr.default_style())
                }
            } else {
                let body = util.trim_space(gate.strip_taint(self.entries[ei].result))
                if str.len(body) > 0 {
                    let lines = str.split(body, "\n")
                    let cap = if self.detail { 200 } else { 3 }
                    let n = if lines.len() < cap { lines.len() } else { cap }
                    let color = if tstate == TOOL_FAILED { "\x1b[31m" } else { md.DIM }
                    var li: i64 = 0
                    while li < n {
                        let pfx = if li == 0 { "\u{23bf}" } else { " " }
                        scr.layout_ansi(mut self.entries[ei].cache, color + "  " + pfx + " " + lines.get(li) + md.RESET, width, 4, scr.default_style())
                        li += 1
                    }
                    if n < lines.len() {
                        scr.layout_ansi(mut self.entries[ei].cache, md.DIM + "    \u{2026} " + str.from_i64(lines.len() - n) + " more lines \u{00b7} ctrl+o" + md.RESET, width, 4, scr.default_style())
                    }
                }
            }
        } else {
            scr.layout_ansi(mut self.entries[ei].cache, txt, width, 0, scr.default_style())
        }

        let vis = self.entries[ei].cache.visible_count()
        self.entries[ei].cache.shrink_rows(vis)
        self.entries[ei].cache.compact()
        self.entries[ei].cache_w = width
        self.entries[ei].cache_ver = ver
        self.entries[ei].cache_detail = detail_i
    }

    /// Lays out every entry for width `w` and returns the number of rows they take;
    /// `first_rows` gets the row each entry starts at.
    fn layout_transcript(mut self, w: i64) -> i64 {
        self.first_rows.clear()
        var total: i64 = 0
        var i: i64 = 0
        while i < self.entries.len() {
            if self.entries[i].gap && i > 0 { total += 1 }
            self.render_entry_rows(i, w)
            self.first_rows.push(total)
            total += self.entries[i].cache.visible_count()
            i += 1
        }
        total
    }

    /// The entry that transcript row `ri` belongs to, or -1 for the blank row between two.
    fn entry_at_row(self, ri: i64) -> i64 {
        var lo: i64 = 0
        var hi = self.first_rows.len()
        while lo < hi {
            let mid = (lo + hi) / 2
            if self.first_rows[mid] <= ri { lo = mid + 1 } else { hi = mid }
        }
        if lo == 0 || ri - self.first_rows[lo - 1] >= self.entries[lo - 1].cache.visible_count() { return -1 }
        lo - 1
    }

    fn load_transcript(mut self, mut k: kernel.Kernel, sid: str) {
        self.clear_entries()
        if str.len(sid) == 0 { return }
        let info = k.store.get_session(sid)
        if !info.found { return }
        self.title = util.first_line(info.title, 60)
        let path = k.store.path(info.head)
        var i: i64 = 0
        while i < path.len() {
            let ev = path.get(i)
            i += 1
            let doc = json.parse(ev.payload)
            if !doc.is_valid() || doc.root_kind() != json_util.J_OBJECT { continue }
            if str.eq(ev.kind, "user") || str.eq(ev.kind, "steer") {
                let idx = self.entry_new(ENTRY_USER, true)
                self.entry_add(idx, json_util.obj_str_or(doc, 0, "text", ""))
            } else if str.eq(ev.kind, "assistant") {
                let ci = doc.obj_find(0, "content")
                if ci >= 0 && doc.node_kind(ci) == json_util.J_ARRAY {
                    let cend = doc.node_end(ci)
                    var cur = ci + 1
                    while cur < cend {
                        let bt = json_util.obj_str_or(doc, cur, "type", "")
                        if str.eq(bt, "text") {
                            let txt = util.trim_space(json_util.obj_str_or(doc, cur, "text", ""))
                            if str.len(txt) > 0 {
                                let idx = self.entry_new(ENTRY_ASSISTANT, true)
                                self.entry_add(idx, txt)
                            }
                        } else if str.eq(bt, "tool_use") {
                            let nm = json_util.obj_str_or(doc, cur, "name", "")
                            let tid = json_util.obj_str_or(doc, cur, "id", "")
                            let inp = doc.obj_find(cur, "input")
                            self.add_tool(tid, nm, checkpoint.tool_preview(nm, doc, inp))
                        }
                        cur = doc.node_next(cur)
                    }
                }
            } else if str.eq(ev.kind, "tool_result") {
                let ti = self.find_tool(json_util.obj_str_or(doc, 0, "tool_use_id", ""))
                if ti >= 0 {
                    self.set_tool_result(ti, json_util.obj_str_or(doc, 0, "content", ""), json_util.obj_bool_or(doc, 0, "is_error", false))
                }
            } else if str.eq(ev.kind, "compaction") {
                self.add_text(md.DIM + "\u{00b7} earlier context compacted (" + checkpoint.event_summary(ev, 80) + ")" + md.RESET, true)
            }
        }
        self.open_idx = -1
    }

    // ---- Kernel Updates & Approvals --------------------------------------------

    fn handle_agent_update(mut self, s: repl.Session, u: engine_types.Update) {
        if u.depth != 1 { return }
        if u.kind == engine_types.UPD_AGENT_END {
            self.tty.write(osc.clear_status(u.session_id))
        }
        if !str.eq(u.parent_session_id, s.sid) { return }
        let idx = self.find_tool(u.parent_tool_id)
        if idx < 0 { return }
        var line = ""
        if u.kind == engine_types.UPD_AGENT_START {
            line = u.agent + " \u{00b7} " + u.session_id + " \u{00b7} starting"
        } else if u.kind == engine_types.UPD_TOOL_CALL {
            self.entries[idx].agent_calls += 1
            let n = self.entries[idx].agent_calls
            line = u.agent + " \u{00b7} " + str.from_i64(n) + " call" + (if n == 1 { "" } else { "s" }) + " \u{00b7} " + u.tool_name + " " + util.first_line(u.text, 120)
        } else if u.kind == engine_types.UPD_AGENT_STATUS || u.kind == engine_types.UPD_NOTICE {
            line = u.agent + " \u{00b7} " + util.first_line(u.text, 160)
        } else if u.kind == engine_types.UPD_ERROR {
            line = u.agent + " \u{00b7} error: " + util.first_line(u.text, 160)
        } else if u.kind == engine_types.UPD_AGENT_END {
            let n = self.entries[idx].agent_calls
            line = u.agent + " \u{00b7} " + u.text + " \u{00b7} " + str.from_i64(n) + " call" + (if n == 1 { "" } else { "s" }) +
                " \u{00b7} " + util.human_tokens(u.tokens_in + u.tokens_out) + " tokens \u{00b7} $" + str.from_f64(u.cost_usd, 2)
        } else {
            return
        }
        self.entries[idx].status = util.str_clone(line)
        self.entries[idx].version += 1
        if u.kind != engine_types.UPD_AGENT_END {
            self.tty.write(osc.status(osc.Status {
                state: osc.STATE_WORKING, kind: osc.KIND_NONE,
                id: u.session_id, title: u.agent, msg: line,
            }))
        }
    }

    fn handle_update(mut self, s: repl.Session, u: engine_types.Update) {
        if u.depth > 0 {
            self.handle_agent_update(s, u)
            return
        }
        if u.kind == engine_types.UPD_TEXT || u.kind == engine_types.UPD_THINKING {
            let kind = if u.kind == engine_types.UPD_TEXT { ENTRY_ASSISTANT } else { ENTRY_THINKING }
            var text = util.str_clone(u.text)
            if self.open_idx < 0 || self.entries[self.open_idx].kind != kind {
                text = util.trim_start_chars(text, "\n")
                if str.len(text) == 0 { return }
                self.open_idx = self.entry_new(kind, true)
            }
            self.entry_add(self.open_idx, text)
            self.stream_dirty = true
            return
        }
        if u.kind == engine_types.UPD_TOOL_CALL {
            self.add_tool(u.tool_id, u.tool_name, u.text)
            return
        }
        if u.kind == engine_types.UPD_TOOL_RESULT {
            let ti = self.find_tool(u.tool_id)
            if ti >= 0 { self.set_tool_result(ti, u.text, u.is_error) }
            return
        }
        if u.kind == engine_types.UPD_NOTICE {
            self.add_text("\x1b[33m\u{00b7} " + u.text + md.RESET, true)
            return
        }
        if u.kind == engine_types.UPD_ERROR {
            self.add_text("\x1b[31m\u{2717} " + u.text + md.RESET, true)
            self.turn_error = true
            self.report.outcome = osc.STATE_ERROR
            self.report.outcome_msg = util.first_line(u.text, 400)
            return
        }
        if u.kind == engine_types.UPD_TURN_END {
            self.open_idx = -1
            return
        }
        if u.kind == engine_types.UPD_TITLE {
            if str.eq(u.session_id, s.sid) { self.title = util.first_line(u.text, 60) }
        }
    }

    fn enqueue_asks(mut self, mut k: kernel.Kernel) {
        let new_asks = k.take_new_asks()
        var i: i64 = 0
        while i < new_asks.len() {
            let q = new_asks[i]
            i += 1
            let pfx = q.tool + ": "
            let body = if str.starts_with(q.summary, pfx) { str.slice(q.summary, str.len(pfx), str.len(q.summary)) } else { util.str_clone(q.summary) }
            var sb = StringBuilder.new()
            if str.len(q.label) > 0 { sb.push_str("\x1b[35m" + q.label + "\x1b[0m\n") }
            sb.push_str(body)
            if str.len(q.diff) > 0 {
                sb.push_byte(10)
                let dlines = str.split(util.trim_end_chars(q.diff, "\n"), "\n")
                var di: i64 = 0
                while di < dlines.len() {
                    let l = dlines.get(di)
                    let col = if str.starts_with(l, "+++") || str.starts_with(l, "---") { "\x1b[1m" }
                              else if str.starts_with(l, "+") { "\x1b[32m" }
                              else if str.starts_with(l, "-") { "\x1b[31m" }
                              else if str.starts_with(l, "@@") { "\x1b[36m" }
                              else { "\x1b[2m" }
                    sb.push_str("\n" + col + l + "\x1b[0m")
                    di += 1
                }
            }
            self.asks.push(PendingAskItem {
                id: q.id,
                tool: util.str_clone(q.tool),
                text: sb.finish(),
                rules: util.join_strvec(q.rules, ", "),
            })
            self.open_idx = -1
            if !self.asking {
                self.asking = true
                self.ask_sel = 0
            }
        }
    }

    fn dismiss_asks(mut self, mut k: kernel.Kernel) {
        let ids = k.take_dismissed_asks()
        if ids.len() == 0 { return }
        var kept: Vec[PendingAskItem] = Vec.new()
        var head_removed = false
        var i: i64 = 0
        while i < self.asks.len() {
            var drop_it = false
            var j: i64 = 0
            while j < ids.len() {
                if self.asks[i].id == ids[j] { drop_it = true; break }
                j += 1
            }
            if drop_it {
                if i == 0 { head_removed = true }
            } else {
                kept.push(PendingAskItem {
                    id: self.asks[i].id,
                    tool: util.str_clone(self.asks[i].tool),
                    text: util.str_clone(self.asks[i].text),
                    rules: util.str_clone(self.asks[i].rules),
                })
            }
            i += 1
        }
        self.asks = take kept
        if self.asks.len() == 0 {
            self.asking = false
        } else if head_removed {
            self.ask_sel = 0
            self.asking = true
        }
    }

    fn drain_captured_output(mut self) {
        if !self.cap.is_active() { return }
        var chunk = Bytes.new()
        while self.cap.poll(0) {
            let b = self.cap.read(4096)
            if b.len() <= 0 { break }
            chunk.push_bytes(b)
            if chunk.len() >= 65536 { break }
        }
        if chunk.len() == 0 { return }
        self.out_part.push_bytes(chunk)
        let full = self.out_part.to_str()
        var pos: i64 = 0
        while pos < str.len(full) {
            let sub = str.slice(full, pos, str.len(full))
            let nl = str.find(sub, "\n")
            if nl < 0 { break }
            let line = str.slice(sub, 0, nl)
            let n = self.entries.len()
            if self.out_entry_idx < 0 || n == 0 || self.out_entry_idx != n - 1 {
                let after_text = n > 0 && self.entries[n - 1].kind == ENTRY_TEXT
                self.out_entry_idx = self.entry_new(ENTRY_TEXT, !after_text)
                self.open_idx = -1
            } else {
                self.entry_add(self.out_entry_idx, "\n")
            }
            self.entry_add(self.out_entry_idx, line)
            pos += nl + 1
        }
        if pos > 0 {
            let rem = str.slice(full, pos, str.len(full))
            self.out_part.clear()
            self.out_part.push_str(rem)
        }
    }

    // ---- Input Dispatch --------------------------------------------------------

    fn cancel_turn(mut self, mut k: kernel.Kernel, s: repl.Session) {
        if !k.cancel_session(s.sid) { k.request_cancel() }
        self.set_hint("cancelling\u{2026}")
    }

    fn on_key(mut self, mut k: kernel.Kernel, mut s: repl.Session, key: keys.KeyEvent) with fs.Read + fs.Write {
        if key.kind == keys.KEY_NONE { return }
        if self.asking { self.approval_key(mut k, s, key); return }
        if str.len(self.key_for) > 0 { self.secret_key(k, mut s, key); return }

        if key.kind == keys.KEY_MOUSE_DOWN || key.kind == keys.KEY_MOUSE_DRAG || key.kind == keys.KEY_MOUSE_UP {
            self.on_mouse(k, key)
            return
        }
        if key.kind != keys.KEY_WHEEL_UP && key.kind != keys.KEY_WHEEL_DOWN &&
           key.kind != keys.KEY_PAGE_UP && key.kind != keys.KEY_PAGE_DOWN {
            self.sel_on = false
        }

        let page = if self.cur.h - 8 > 3 { self.cur.h - 8 } else { 3 }
        if key.kind == keys.KEY_PAGE_UP   { self.scroll_by(page); return }
        if key.kind == keys.KEY_PAGE_DOWN { self.scroll_by(-page); return }
        if key.kind == keys.KEY_WHEEL_UP  { self.scroll_by(3); return }
        if key.kind == keys.KEY_WHEEL_DOWN { self.scroll_by(-3); return }
        if key.kind == keys.KEY_CTRL_O { self.detail = !self.detail; return }
        if key.kind == keys.KEY_CTRL_L { self.redraw = true; return }
        if key.kind == keys.KEY_CTRL_Z { self.suspend_ui(k, s); return }
        if key.kind == keys.KEY_CTRL_V { self.paste_image(k); return }
        if key.kind == keys.KEY_PASTE {
            let fp = clipboard.file_path(k.env, key.paste)
            if str.len(fp) > 0 { self.attach_path(k, fp); return }
        }

        let menu = build_menu(mut self.ed, mut s, mut k, self.is_busy())
        if self.is_busy() && self.ed.draft.len() == 0 && !menu.visible {
            if key.kind == keys.KEY_CTRL_C { self.cancel_turn(mut k, s); return }
            if key.kind == keys.KEY_ESC {
                if armed(self.ed.esc_at, 1000) {
                    self.ed.esc_at = 0
                    self.cancel_turn(mut k, s)
                } else {
                    self.ed.esc_at = util.mono_ms()
                }
                return
            }
        }

        let act = self.ed.handle_key(mut k, menu, key, self.input_width())
        if act == ACT_SUBMIT {
            self.submit(mut k, mut s)
        } else if act == ACT_EXIT {
            if self.is_busy() { self.cancel_turn(mut k, s) }
            if key.kind == keys.KEY_EOF { self.report.tty_gone = true }
            self.quit = true
        }

        if !self.is_busy() && s.mcp_state == repl.MCP_IDLE && self.ed.draft.len() >= 4 && str.starts_with(self.ed.text(), "/mcp") {
            s.fetch_mcp_commands(mut k)
        }
        if self.foot_pick && (self.ed.draft.len() == 0 || self.ed.dismissed) {
            self.ed.set_draft(self.held)
            self.ed.dismissed = true
            self.held = ""
            self.foot_pick = false
        }
    }

    fn paste_image(mut self, k: kernel.Kernel) with fs.Read {
        let bytes = clipboard.read_image(k.env)
        if bytes.len() == 0 {
            self.set_hint("no image on the clipboard")
            return
        }
        let img = media.from_image_bytes(bytes)
        if str.len(img.err) > 0 {
            self.set_hint("image not attached: " + img.err)
            return
        }
        self.attach_media(k, img, "clipboard")
    }

    fn attach_path(mut self, k: kernel.Kernel, path: str) with fs.Read {
        if !fs.exists(path) {
            self.set_hint("cannot read that file")
            return
        }
        let rel = util.rel_to_cwd(k.cfg.cwd, path)
        if !fs.is_dir(path) && fs.file_size(path) <= media.MAX_FILE_BYTES {
            let bytes = fs.read_bytes(path)
            let fmt = media.sniff(bytes)
            if fmt != media.FMT_NONE {
                let att = media.media_from_bytes(bytes, rel)
                if str.len(att.err) == 0 {
                    self.attach_media(k, att, util.basename(path))
                    return
                }
                if media.fmt_kind(fmt) == media.KIND_IMAGE {
                    self.set_hint("image not attached: " + att.err)
                    return
                }
            }
        }
        let needs_quote = str.contains(rel, " ") || str.contains(rel, "\t") || str.contains(rel, "\"")
        self.ed.insert_text(if needs_quote { "@\"" + rel + "\" " } else { "@" + rel + " " })
        self.set_toast("attached " + util.basename(path))
    }

    fn attach_media(mut self, k: kernel.Kernel, att: media.Attachment, from: str) {
        let mk = media.kind_of_media_type(att.media_type)
        if mk == media.KIND_IMAGE && !k.model.images {
            self.set_hint(k.cfg.model + " does not accept images; it will get a placeholder")
        } else if mk == media.KIND_DOCUMENT && !k.model.pdf {
            self.set_hint(k.cfg.model + " does not accept PDFs; it will get a placeholder")
        } else if mk == media.KIND_AUDIO && !k.model.audio {
            self.set_hint(k.cfg.model + " does not accept audio; it will get a placeholder")
        }
        self.next_image += 1
        let lbl = kind_label(mk)
        self.images.push(PendingImage {
            n: self.next_image,
            kind: mk,
            media_type: util.str_clone(att.media_type),
            data: util.str_clone(att.data),
            name: util.str_clone(att.name),
        })
        self.ed.insert_text("[" + lbl + " #" + str.from_i64(self.next_image) + "] ")
        self.set_toast("attached " + lbl + " #" + str.from_i64(self.next_image) + " from " + from)
    }

    fn take_images_json(mut self, text: str) -> str {
        var out = StrVec.new()
        var i: i64 = 0
        while i < self.images.len() {
            let img = self.images[i]
            let marker = "[" + kind_label(img.kind) + " #" + str.from_i64(img.n) + "]"
            if str.contains(text, marker) {
                out.push(media.block_json(media.Attachment {
                    media_type: util.str_clone(img.media_type),
                    data: util.str_clone(img.data),
                    name: util.str_clone(img.name),
                    err: "",
                }))
            }
            i += 1
        }
        self.images.clear()
        if out.len() == 0 { return "" }
        json_util.rawvec_to_json(out)
    }

    fn scroll_by(mut self, delta: i64) {
        self.scroll += delta
        if self.scroll < 0 { self.scroll = 0 }
    }

    fn open_picker(mut self, cmd: str) {
        if self.is_busy() {
            self.set_hint("/" + cmd + " opens when the turn ends")
            return
        }
        let draft = self.ed.text()
        if !self.foot_pick {
            self.held = if str.starts_with(draft, "/") { "" } else { draft }
            self.foot_pick = true
        }
        self.ed.set_draft("/" + cmd + " ")
    }

    fn approval_key(mut self, mut k: kernel.Kernel, s: repl.Session, key: keys.KeyEvent) {
        var pick: i64 = -1
        if key.kind == keys.KEY_RUNE {
            let r = key.rune
            if r == 49 || r == 121 || r == 89 { pick = 0 } // 1, y, Y
            else if r == 50 || r == 97 || r == 65 { pick = 1 } // 2, a, A
            else if r == 51 || r == 110 || r == 78 { pick = 2 } // 3, n, N
        } else if key.kind == keys.KEY_LEFT || key.kind == keys.KEY_UP || key.kind == keys.KEY_SHIFT_TAB {
            self.ask_sel = (self.ask_sel + 2) % 3
        } else if key.kind == keys.KEY_RIGHT || key.kind == keys.KEY_DOWN || key.kind == keys.KEY_TAB {
            self.ask_sel = (self.ask_sel + 1) % 3
        } else if key.kind == keys.KEY_ENTER {
            pick = self.ask_sel
        } else if key.kind == keys.KEY_ESC || key.kind == keys.KEY_EOF {
            pick = 2
        } else if key.kind == keys.KEY_CTRL_C {
            pick = 2
            self.cancel_turn(mut k, s)
        }
        if pick < 0 { return }
        if self.asks.len() == 0 { self.asking = false; return }

        let head_id = self.asks[0].id
        let head_tool = util.str_clone(self.asks[0].tool)
        let head_rules = util.str_clone(self.asks[0].rules)
        var rest: Vec[PendingAskItem] = Vec.new()
        var i: i64 = 1
        while i < self.asks.len() {
            rest.push(PendingAskItem {
                id: self.asks[i].id,
                tool: util.str_clone(self.asks[i].tool),
                text: util.str_clone(self.asks[i].text),
                rules: util.str_clone(self.asks[i].rules),
            })
            i += 1
        }
        self.asks = take rest
        let choice = if pick == 1 && str.len(head_rules) == 0 { 0 } else { pick }
        let ans = if choice == 0 { engine_types.ASK_YES } else if choice == 1 { engine_types.ASK_ALWAYS } else { engine_types.ASK_NO }
        let _ = k.answer(head_id, ans)
        if choice == 0 {
            self.add_text("\x1b[32m\u{2713}" + md.RESET + " allowed " + md.BOLD + head_tool + md.RESET, true)
        } else if choice == 1 {
            self.add_text("\x1b[32m\u{2713}" + md.RESET + " always allowing " + md.BOLD + head_rules + md.RESET + md.DIM + " (saved to projects.json)" + md.RESET, true)
        } else {
            self.add_text("\x1b[31m\u{2717}" + md.RESET + " denied " + md.BOLD + head_tool + md.RESET, true)
        }
        self.asking = self.asks.len() > 0
        self.ask_sel = 0
    }

    fn close_key_entry(mut self) {
        self.key_buf.clear()
        self.key_for = ""
        self.key_label = ""
        self.key_hint = ""
    }

    fn secret_key(mut self, k: kernel.Kernel, mut s: repl.Session, key: keys.KeyEvent) with fs.Read + fs.Write {
        if key.kind == keys.KEY_RUNE {
            self.key_buf.push(key.rune)
        } else if key.kind == keys.KEY_PASTE {
            let rs = scr.str_to_runes(util.trim_space(key.paste))
            var i: i64 = 0
            while i < rs.len() {
                if rs[i] >= 0x20 { self.key_buf.push(rs[i]) }
                i += 1
            }
        } else if key.kind == keys.KEY_BACKSPACE {
            if self.key_buf.len() > 0 { let _ = self.key_buf.pop() }
        } else if key.kind == keys.KEY_CTRL_U || key.kind == keys.KEY_WORD_BACKSPACE {
            self.key_buf.clear()
        } else if key.kind == keys.KEY_ENTER {
            if self.key_buf.len() == 0 { return }
            let val = scr.runes_to_str(self.key_buf, 0, self.key_buf.len())
            let out = s.save_key(k, self.key_for, val)
            self.add_output(out, true)
            self.close_key_entry()
            let nd = s.take_next_draft()
            if str.len(nd) > 0 { self.ed.set_draft(nd) }
        } else if key.kind == keys.KEY_ESC || key.kind == keys.KEY_CTRL_C || key.kind == keys.KEY_CTRL_D || key.kind == keys.KEY_EOF {
            self.add_text(md.DIM + "key entry cancelled" + md.RESET, false)
            if str.eq(self.key_for, "opencode") { self.ed.set_draft("/model opencode/") }
            self.close_key_entry()
        }
    }

    fn submit(mut self, mut k: kernel.Kernel, mut s: repl.Session) with fs.Read + fs.Write {
        let text = util.trim_space(self.ed.text())
        self.ed.set_draft("")
        if str.len(text) == 0 { return }
        self.ed.history_add(text)
        self.ed.hist_idx = self.ed.history.len()
        self.scroll = 0
        if str.starts_with(text, "/") {
            self.run_command(mut k, mut s, text)
            return
        }
        if self.is_busy() || (str.len(s.sid) > 0 && k.is_busy_session(s.sid)) {
            self.queue.push(text)
            self.set_hint("queued \u{00b7} runs when this turn ends")
            return
        }
        self.start_turn(mut k, mut s, text)
    }

    fn run_command(mut self, mut k: kernel.Kernel, mut s: repl.Session, line: str) with fs.Read + fs.Write {
        let words = str.split(util.trim_space(line), " ")
        let first = if words.len() > 0 { words.get(0) } else { "/" }
        let cname = if str.len(first) > 1 { repl.find_command_name(str.slice(first, 1, str.len(first))) } else { "" }
        if str.len(cname) == 0 && repl.is_kernel_command(k, line) {
            if self.is_busy() {
                self.queue.push(line)
                self.set_hint("queued \u{00b7} runs when this turn ends")
                return
            }
            self.start_turn(mut k, mut s, line)
            return
        }
        if self.is_busy() && str.eq(cname, "exit") {
            self.cancel_turn(mut k, s)
            self.quit = true
            return
        }
        if self.is_busy() && !str.eq(cname, "help") {
            self.set_hint("commands wait for the turn: ctrl+c cancels it")
            return
        }
        if str.eq(cname, "new") {
            self.clear_entries()
            self.title = ""
            s.sid = ""
            self.report.outcome = osc.STATE_IDLE
            self.report.outcome_msg = ""
            return
        }
        let echo = md.DIM + "\u{203a} " + line + md.RESET
        self.add_text(echo, true)
        let res = s.run(mut k, line)
        if res.quit { self.quit = true; return }
        if str.eq(cname, "resume") || str.eq(cname, "rewind") {
            self.report.outcome = osc.STATE_IDLE
            self.report.outcome_msg = ""
            self.load_transcript(mut k, s.sid)
            self.add_text(echo, true)
        }
        self.add_output(res.output, false)
        let nd = s.take_next_draft()
        if str.len(nd) > 0 { self.ed.set_draft(nd) }
        let need = s.take_need_key()
        if str.len(need) > 0 {
            self.key_for = util.str_clone(need)
            self.key_label = s.provider_name(k, need) + " API key"
            self.key_hint = s.key_hint(k, need)
        }
    }

    fn start_turn(mut self, mut k: kernel.Kernel, mut s: repl.Session, text: str) with fs.Read + fs.Write {
        if str.len(s.sid) == 0 {
            let sid = k.new_session()
            if str.len(sid) == 0 {
                self.add_text("\x1b[31m\u{2717} " + k.store.errmsg() + md.RESET, true)
                return
            }
            s.set_sid(sid)
        }
        if str.len(self.title) == 0 { self.title = util.first_line(text, 60) }
        let idx = self.entry_new(ENTRY_USER, true)
        self.entry_add(idx, text)
        self.open_idx = -1
        self.turn_error = false
        self.report.outcome = osc.STATE_IDLE
        self.report.outcome_msg = ""
        self.started = util.mono_ms()

        var opts = kernel.prompt_options(s.sid, text)
        opts.blocks_json = self.take_images_json(text)
        k.reset_cancel()
        let st = k.start_prompt(opts)
        if !st.ok {
            self.add_text("\x1b[31m\u{2717} " + st.err + md.RESET, true)
            self.report.outcome = osc.STATE_ERROR
            self.report.outcome_msg = util.first_line(st.err, 400)
            return
        }
        self.active_turn_id = st.turn_id
    }

    fn check_turn_finished(mut self, mut k: kernel.Kernel) {
        if self.active_turn_id <= 0 || !k.turn_done(self.active_turn_id) { return }
        let tid = self.active_turn_id
        self.active_turn_id = 0
        self.open_idx = -1
        let res = k.take_turn_result(tid)
        if str.len(res.err) > 0 && !self.turn_error {
            self.add_text("\x1b[31m\u{2717} " + res.err + md.RESET, true)
        }
        let cancelled = str.eq(res.stop_reason, "cancelled")
        if cancelled {
            self.add_text("\x1b[33m\u{00b7} cancelled" + md.RESET, true)
            self.report.outcome = osc.STATE_IDLE
            self.report.outcome_msg = ""
        } else if str.len(res.err) > 0 {
            self.report.outcome = osc.STATE_ERROR
            self.report.outcome_msg = util.first_line(res.err, 400)
        } else if !self.turn_error {
            self.report.outcome = osc.STATE_DONE
            self.report.outcome_msg = ""
        }
        let steps_s = str.from_i64(res.steps) + " step" + (if res.steps == 1 { "" } else { "s" })
        let dur_s = format_duration(util.mono_ms() - self.started, true)
        self.add_text(md.DIM + k.cfg.model + " \u{00b7} " + steps_s + " \u{00b7} " + dur_s + usage_suffix(res) + md.RESET, !cancelled)
    }

    fn suspend_ui(mut self, k: kernel.Kernel, s: repl.Session) {
        if str.eq(sys.os(), "windows") { self.set_hint("Windows cannot suspend programs"); return }
        self.screen_leave()
        self.tty.leave_raw()
        sys.suspend_self()
        let _ = self.tty.enter_raw()
        self.screen_enter()
        self.report.last_status = ""
        self.report_resume(k, s, true)
    }

    // ---- Terminal Reports (OSC 7501 & OSC 7577) --------------------------------

    fn running_tool_str(self) -> str {
        var i = self.entries.len()
        while i > 0 {
            i -= 1
            if self.entries[i].kind == ENTRY_USER { break }
            if self.entries[i].kind != ENTRY_TOOL { continue }
            if self.entries[i].state != TOOL_RUNNING { break }
            return self.entries[i].tool_name + " " + util.first_line(self.entries[i].text.to_str(), 200)
        }
        ""
    }

    fn report_status(mut self, k: kernel.Kernel, s: repl.Session) {
        let session_busy = str.len(s.sid) > 0 && k.is_busy_session(s.sid)
        var st = osc.Status { state: self.report.outcome, kind: osc.KIND_NONE, id: "", title: self.title, msg: self.report.outcome_msg }
        if self.asks.len() > 0 {
            st = osc.Status { state: osc.STATE_BLOCKED, kind: osc.KIND_PERMISSION, id: "", title: self.title, msg: "Allow " + self.asks[0].tool + "?" }
        } else if str.len(self.key_for) > 0 {
            st = osc.Status { state: osc.STATE_BLOCKED, kind: osc.KIND_AUTH, id: "", title: self.title, msg: self.key_label }
        } else if self.is_busy() || session_busy {
            st = osc.Status { state: osc.STATE_WORKING, kind: osc.KIND_NONE, id: "", title: self.title, msg: self.running_tool_str() }
        }
        let out = osc.status(st)
        if str.eq(out, self.report.last_status) { return }
        self.tty.write(out)
        self.report.last_status = out
    }

    fn send_resume(self, k: kernel.Kernel, argv: StrVec) {
        let out = osc.resume_report(self.report.token, sys.pid(), util.unix_sec(), argv, k.cfg.cwd)
        if str.len(out) > 0 { self.tty.write(out) }
    }

    fn report_resume(mut self, k: kernel.Kernel, s: repl.Session, force: bool) {
        if str.len(self.report.token) == 0 { return }
        if !force && self.report.has_sid && str.eq(self.report.sid, s.sid) { return }
        var argv = util.clone_strvec(self.report.cmd)
        if str.len(s.sid) > 0 {
            argv.push("-s")
            argv.push(s.sid)
        }
        self.send_resume(k, argv)
        self.report.has_sid = true
        self.report.sid = util.str_clone(s.sid)
    }

    fn report_quit(self, k: kernel.Kernel) {
        if self.report.tty_gone { return }
        self.tty.write(osc.status(osc.Status { state: osc.STATE_IDLE, kind: osc.KIND_NONE, id: "", title: "", msg: "" }))
        if str.len(self.report.token) > 0 {
            self.send_resume(k, StrVec.new())
        }
    }

    // ---- Mouse & Selection -----------------------------------------------------

    fn scroll_to_thumb(mut self, off: i64) {
        let span = if self.tr.hh - self.tr.thumb > 1 { self.tr.hh - self.tr.thumb } else { 1 }
        var pos = off - self.drag_grab
        if pos < 0 { pos = 0 }
        if pos > span { pos = span }
        self.scroll = self.tr.max_scroll - (pos * self.tr.max_scroll) / span
    }

    fn on_mouse(mut self, k: kernel.Kernel, key: keys.KeyEvent) {
        let px = key.x
        let py = key.y
        let in_rows = py >= self.tr.y && py < self.tr.y + self.tr.hh
        if key.kind == keys.KEY_MOUSE_DOWN {
            self.sel_on = false
            if py == self.foot_y {
                var fi: i64 = 0
                while fi < self.foot.len() {
                    let sp = self.foot[fi]
                    if str.len(sp.cmd) > 0 && px >= sp.x0 && px < sp.x1 {
                        self.open_picker(sp.cmd)
                    }
                    fi += 1
                }
                return
            }
            if self.tr.total > self.tr.hh && in_rows && px > self.tr.x + self.tr.w {
                let off = py - self.tr.y
                self.drag_bar = true
                self.drag_grab = if off >= self.tr.pos && off < self.tr.pos + self.tr.thumb { off - self.tr.pos } else { self.tr.thumb / 2 }
                self.scroll_to_thumb(off)
                return
            }
            if in_rows && px >= self.tr.x - 1 && px < self.tr.x + self.tr.w && self.entries.len() > 0 {
                self.selecting = true
                let r0 = self.tr.start + py - self.tr.y
                let c0 = if px - self.tr.x > 0 { px - self.tr.x } else { 0 }
                self.sel_a_row = r0; self.sel_a_col = c0
                self.sel_b_row = r0; self.sel_b_col = c0
            }
            return
        }
        if key.kind == keys.KEY_MOUSE_DRAG {
            if self.drag_bar { self.scroll_to_thumb(py - self.tr.y); return }
            if !self.selecting { return }
            var y = py
            if y < self.tr.y { self.scroll += 1; y = self.tr.y }
            else if y >= self.tr.y + self.tr.hh {
                if self.scroll > 0 { self.scroll -= 1 }
                y = self.tr.y + self.tr.hh - 1
            }
            var cx = px - self.tr.x
            if cx < 0 { cx = 0 }
            let max_c = if self.tr.w - 1 > 0 { self.tr.w - 1 } else { 0 }
            if cx > max_c { cx = max_c }
            self.sel_b_row = self.tr.start + y - self.tr.y
            self.sel_b_col = cx
            self.sel_on = self.sel_a_row != self.sel_b_row || self.sel_a_col != self.sel_b_col
            return
        }
        if key.kind == keys.KEY_MOUSE_UP {
            self.drag_bar = false
            if self.selecting {
                self.selecting = false
                if self.sel_on { self.copy_selection(k) }
            }
        }
    }

    fn copy_selection(mut self, k: kernel.Kernel) {
        let total = self.layout_transcript(self.tr.w)
        if total == 0 { return }
        var a_r = self.sel_a_row; var a_c = self.sel_a_col
        var b_r = self.sel_b_row; var b_c = self.sel_b_col
        if b_r < a_r || (b_r == a_r && b_c < a_c) {
            let tr = a_r; a_r = b_r; b_r = tr
            let tc = a_c; a_c = b_c; b_c = tc
        }
        var out = StringBuilder.new()
        var ri = if a_r > 0 { a_r } else { 0 }
        let last = if b_r < total - 1 { b_r } else { total - 1 }
        while ri <= last {
            let ei = self.entry_at_row(ri)
            let er = if ei >= 0 { ri - self.first_rows[ei] } else { 0 }
            let ln = if ei >= 0 { self.entries[ei].cache.row_len(er) } else { 0 }
            var c0 = if ri == a_r { a_c } else { 0 }
            if c0 < 0 { c0 = 0 }
            var c1 = if ri == b_r { b_c + 1 } else { ln }
            if c1 > ln { c1 = ln }
            var line = StringBuilder.new()
            var cx = c0
            while cx < c1 {
                let r = self.entries[ei].cache.rune_at(er, cx)
                if r != 0 { scr.push_rune(mut line, r) }
                cx += 1
            }
            if ri > a_r { out.push_byte(10) }
            out.push_str(util.trim_end_chars(line.finish(), " "))
            ri += 1
        }
        let text = out.finish()
        if str.len(text) == 0 { return }
        let b64 = enc.base64_encode_bytes(Bytes.from_str(text))
        self.tty.write("\x1b]52;c;" + b64 + "\x07")
        // Also try desktop clipboard tool
        if str.eq(sys.os(), "macos") {
            var argv = StrVec.new(); argv.push("pbcopy")
            let _ = sys.exec_capture_stdin(argv, text)
        } else if str.eq(sys.os(), "windows") {
            // Windows Terminal takes the sequence above, the older console does not
            if str.len(util.env_get(k.env, "WT_SESSION")) == 0 { clipboard.write_windows(text) }
        } else if str.len(util.env_get(k.env, "WAYLAND_DISPLAY")) > 0 {
            var argv = StrVec.new(); argv.push("wl-copy")
            let _ = sys.exec_capture_stdin(argv, text)
        } else if str.len(util.env_get(k.env, "DISPLAY")) > 0 {
            var argv = StrVec.new(); argv.push("xclip"); argv.push("-selection"); argv.push("clipboard")
            if sys.exec_capture_stdin(argv, text) != 0 {
                var a2 = StrVec.new(); a2.push("xsel"); a2.push("--clipboard"); a2.push("--input")
                let _ = sys.exec_capture_stdin(a2, text)
            }
        }
        let n = scr.rune_count(text)
        self.set_toast("Copied " + str.from_i64(n) + " character" + (if n == 1 { "" } else { "s" }) + " to the clipboard")
    }

    // ---- Drawing ---------------------------------------------------------------

    fn spinner_frame(self) -> str {
        let idx = ((util.mono_ms() - self.started) / 80) % 10
        if idx == 0 { return "\u{280b}" }
        if idx == 1 { return "\u{2819}" }
        if idx == 2 { return "\u{2839}" }
        if idx == 3 { return "\u{2838}" }
        if idx == 4 { return "\u{283c}" }
        if idx == 5 { return "\u{2834}" }
        if idx == 6 { return "\u{2826}" }
        if idx == 7 { return "\u{2827}" }
        if idx == 8 { return "\u{2807}" }
        "\u{280f}"
    }

    fn draw_frame(mut self, mut k: kernel.Kernel, mut s: repl.Session) with fs.Read + fs.Write {
        self.stream_dirty = false
        self.drain_captured_output()
        self.report_status(k, s)
        self.report_resume(k, s, false)

        if k.cfg.mode != self.mode_seen {
            self.mode_seen = k.cfg.mode
            let p = config.set_setting(k.env, k.cfg.cwd, "permission_mode", config.mode_name(k.cfg.mode))
            if str.len(p) > 0 { self.set_hint("mode saved to " + repl.home_path(k.env, p)) }
            else { self.set_hint("mode not saved") }
        }

        let sz = self.tty.size()
        let cols = if sz.cols > 0 { sz.cols } else { 80 }
        let rows = if sz.rows > 0 { sz.rows } else { 24 }
        if cols != self.cur.w || rows != self.cur.h || self.redraw {
            self.cur.resize(cols, rows, 32)
            self.prev.resize(cols, rows, scr.RUNE_INVALID)
            self.tty.write("\x1b[0m\x1b[2J")
            self.redraw = false
        } else {
            self.cur.clear()
        }

        let W = self.cur.w
        let H = self.cur.h
        self.cursor = scr.no_cursor()
        if W < 24 || H < 8 {
            let _ = self.cur.text(0, 0, "terminal too small", scr.style_fg(scr.YELLOW))
            self.flush_screen()
            return
        }

        let iw = self.input_width()
        let lay = layout_draft(self.ed.draft, self.ed.cur, iw)
        let nlines = lay.rows.len()
        let crow = lay.crow
        var max_in = H / 3
        if max_in > 8 { max_in = 8 }
        if max_in < 1 { max_in = 1 }
        var vs = crow - max_in + 1
        let max_vs = if nlines - max_in > 0 { nlines - max_in } else { 0 }
        if vs < 0 { vs = 0 }
        if vs > max_vs { vs = max_vs }
        let ve = if nlines < vs + max_in { nlines } else { vs + max_in }
        let box_h = ve - vs + 2
        let status_y = H - 1
        let box_y = status_y - box_h

        self.draw_header(k, W)
        self.draw_transcript(k, 2, 1, W - 4, box_y - 1)

        if str.len(self.toast) > 0 && armed(self.toast_at, 2000) {
            let msg = "\u{2713} " + self.toast
            let tw = scr.str_width(msg) + 4
            if tw < W - 4 && box_y > 4 {
                self.cur.draw_box(W - 3 - tw, 1, tw, 3, scr.style_fg(scr.GREEN), "", scr.default_style(), "")
                let _ = self.cur.text(W - 1 - tw, 2, msg, scr.style(scr.GREEN, 0, scr.ATTR_BOLD))
            }
        }

        let bdr = scr.style_fg(if self.is_busy() { scr.BORDER } else { scr.CYAN })
        let btitle = if self.is_busy() {
            self.spinner_frame() + " working " + format_duration(util.mono_ms() - self.started, false)
        } else { "" }
        let bfoot = if self.queue.len() > 0 { str.from_i64(self.queue.len()) + " queued" } else { "" }
        self.cur.draw_box(0, box_y, W, box_h, bdr, btitle, scr.style_fg(scr.YELLOW), bfoot)

        var ri = vs
        while ri < ve {
            let y = box_y + 1 + ri - vs
            if ri == 0 {
                let _ = self.cur.text(2, y, "\u{203a}", scr.style(scr.CYAN, 0, scr.ATTR_BOLD))
            }
            let dr = lay.rows[ri]
            var x: i64 = 4
            var di = dr.start
            while di < dr.end {
                let ch = self.ed.draft[di]
                let s_ch = if ch == 9 { "    " } else { scr.rune_to_str(ch) }
                x = self.cur.text_w(x, y, s_ch, scr.default_style(), W - 2 - x)
                di += 1
            }
            ri += 1
        }
        if self.ed.draft.len() == 0 {
            let ph = if self.is_busy() { "Type to queue a follow-up \u{00b7} ctrl+c cancels the turn" } else { "Ask anything, or type / for commands" }
            let _ = self.cur.text_w(4, box_y + 1, ph, scr.style_fg(scr.GRAY), W - 6)
        }
        self.cursor = scr.cursor_at(4 + lay.ccol, box_y + 1 + crow - vs)

        let menu = if self.is_busy() && self.ed.draft.len() == 0 { empty_menu() } else { build_menu(mut self.ed, mut s, mut k, self.is_busy()) }
        var right = ""
        if self.asking {
            self.draw_approval(box_y)
            self.cursor = scr.no_cursor()
            right = "1/y yes \u{00b7} 2/a always \u{00b7} 3/n no"
        } else if str.len(self.key_for) > 0 {
            self.draw_key_entry(box_y)
            right = "enter save \u{00b7} esc cancel"
        } else if menu.visible {
            self.draw_menu(menu, box_y)
            right = "\u{2191}\u{2193} move \u{00b7} tab complete \u{00b7} enter select \u{00b7} esc close"
        }
        self.draw_status(k, s, status_y, right)
        self.flush_screen()
    }

    fn flush_screen(mut self) {
        var sb = StringBuilder.with_capacity(2048)
        scr.flush(self.cur, mut self.prev, self.cursor, mut sb)
        let out = sb.finish()
        if str.len(out) > 0 { self.tty.write(out) }
        self.last_draw = util.mono_ms()
    }

    fn draw_header(mut self, k: kernel.Kernel, W: i64) {
        let bar = scr.style(0, scr.BAR_BG, 0)
        self.cur.fill(0, 0, W, 1, bar)
        var x = self.cur.text(1, 0, "\u{25cf}", scr.style(scr.CYAN, scr.BAR_BG, 0))
        x = self.cur.text(x + 1, 0, "oi", scr.style(0, scr.BAR_BG, scr.ATTR_BOLD))
        x = self.cur.text(x + 1, 0, version.VERSION, scr.style(scr.GRAY, scr.BAR_BG, 0))
        x = self.cur.text_w(x + 2, 0, repl.home_path(k.env, k.cfg.cwd), scr.style(scr.GRAY, scr.BAR_BG, 0), W / 2 - x)
        if str.len(self.title) > 0 {
            let tw0 = scr.str_width(self.title)
            let tw = if tw0 < W - x - 4 { tw0 } else { W - x - 4 }
            if tw > 8 { let _ = self.cur.text_w(W - 1 - tw, 0, self.title, bar, tw) }
        }
    }

    fn draw_transcript(mut self, k: kernel.Kernel, x: i64, y: i64, w: i64, hh: i64) with fs.Read {
        self.tr = TrLayout { x: x, y: y, w: w, hh: hh, total: 0, start: 0, max_scroll: 0, thumb: 0, pos: 0 }
        if hh <= 0 { return }
        if self.entries.len() == 0 {
            self.draw_welcome(k, x, y, w, hh)
            return
        }
        let total = self.layout_transcript(w)
        if self.scroll > 0 && total > self.last_total { self.scroll += total - self.last_total }
        self.last_total = total
        let max_scroll = if total - hh > 0 { total - hh } else { 0 }
        if self.scroll < 0 { self.scroll = 0 }
        if self.scroll > max_scroll { self.scroll = max_scroll }
        var start = total - hh - self.scroll
        if start < 0 { start = 0 }
        let shown = if hh < total - start { hh } else { total - start }
        var i: i64 = 0
        while i < shown {
            let ei = self.entry_at_row(start + i)
            if ei >= 0 { self.cur.draw_layout_row(x, y + i, self.entries[ei].cache, start + i - self.first_rows[ei], w) }
            i += 1
        }
        if self.sel_on {
            var a_r = self.sel_a_row; var a_c = self.sel_a_col
            var b_r = self.sel_b_row; var b_c = self.sel_b_col
            if b_r < a_r || (b_r == a_r && b_c < a_c) {
                let tr = a_r; a_r = b_r; b_r = tr
                let tc = a_c; a_c = b_c; b_c = tc
            }
            i = 0
            while i < shown {
                let ri = start + i
                if ri >= a_r && ri <= b_r {
                    let c0 = if ri == a_r { a_c } else { 0 }
                    let ei = self.entry_at_row(ri)
                    let rlen = if ei >= 0 { self.entries[ei].cache.row_len(ri - self.first_rows[ei]) } else { 0 }
                    let c1 = if ri == b_r { b_c + 1 } else if rlen > 1 { rlen } else { 1 }
                    var cx = if c0 > 0 { c0 } else { 0 }
                    let lim = if c1 < w { c1 } else { w }
                    while cx < lim {
                        self.cur.toggle_reverse(x + cx, y + i)
                        cx += 1
                    }
                }
                i += 1
            }
        }
        var thumb: i64 = 0
        var pos: i64 = 0
        if total > hh {
            thumb = (hh * hh) / total
            if thumb < 1 { thumb = 1 }
            let denom = if max_scroll > 1 { max_scroll } else { 1 }
            pos = (start * (hh - thumb)) / denom
            i = 0
            while i < hh {
                let on = i >= pos && i < pos + thumb
                let bg = if on { if self.drag_bar { scr.pal(250) } else { scr.pal(244) } } else { scr.BAR_BG }
                self.cur.fill(x + w + 1, y + i, 1, 1, scr.style(0, bg, 0))
                i += 1
            }
        }
        self.tr = TrLayout { x: x, y: y, w: w, hh: hh, total: total, start: start, max_scroll: max_scroll, thumb: thumb, pos: pos }
    }

    fn draw_welcome(mut self, k: kernel.Kernel, x: i64, y: i64, w: i64, hh: i64) with fs.Read {
        let eff = k.model.clamp_effort(k.cfg.effort)
        let mod_s = if str.len(eff) == 0 { util.str_clone(k.cfg.model) } else { k.cfg.model + " \u{00b7} " + eff }
        var info_k = StrVec.new(); var info_v = StrVec.new()
        info_k.push("model");   info_v.push(mod_s)
        info_k.push("mode");    info_v.push(config.mode_name(k.cfg.mode))
        info_k.push("sandbox"); info_v.push(if k.cfg.sandbox == config.SANDBOX_OFF { "off" } else { sandbox.describe() })
        info_k.push("cwd");     info_v.push(repl.home_path(k.env, k.cfg.cwd))
        if k.cfg.no_save { info_k.push("session"); info_v.push("ephemeral (not saved)") }

        var key_k = StrVec.new(); var key_v = StrVec.new()
        key_k.push("/");         key_v.push("browse commands")
        key_k.push("/provider"); key_v.push("connect a model provider")
        key_k.push("/resume");   key_v.push("pick up an earlier session")
        key_k.push("shift+tab"); key_v.push("change the permission mode")

        let n = 3 + info_k.len() + 1 + key_k.len()
        let bw = if w < 60 { w } else { 60 }
        let bx = x + (w - bw) / 2
        var by = y + (hh - n) / 2
        if by < y { by = y }
        var cx = self.cur.text(bx, by, "\u{25cf}", scr.style_fg(scr.CYAN))
        cx = self.cur.text(cx + 1, by, "oi", scr.style(0, 0, scr.ATTR_BOLD))
        let _ = self.cur.text(cx + 1, by, version.VERSION, scr.style_fg(scr.GRAY))
        let _ = self.cur.text_w(bx, by + 1, "a coding agent in one native binary", scr.style_fg(scr.GRAY), bw)
        var row = by + 3
        var i: i64 = 0
        while i < info_k.len() && row < y + hh {
            let _ = self.cur.text(bx, row, info_k.get(i), scr.style_fg(scr.GRAY))
            let _ = self.cur.text_w(bx + 11, row, info_v.get(i), scr.default_style(), bw - 11)
            row += 1; i += 1
        }
        row += 1
        i = 0
        while i < key_k.len() && row < y + hh {
            let _ = self.cur.text(bx, row, key_k.get(i), scr.style_fg(scr.CYAN))
            let _ = self.cur.text_w(bx + 11, row, key_v.get(i), scr.style_fg(scr.GRAY), bw - 11)
            row += 1; i += 1
        }
    }

    fn draw_menu(mut self, menu: Menu, box_y: i64) {
        let n = menu.items.len()
        var mrows = if MENU_ROWS < n { MENU_ROWS } else { n }
        let max_r = if box_y - 3 > 1 { box_y - 3 } else { 1 }
        if mrows > max_r { mrows = max_r }
        if self.ed.sel < 0 { self.ed.sel = menu_default_sel(menu) }
        if self.ed.sel < 0 { self.ed.sel = 0 }
        if self.ed.sel >= n { self.ed.sel = n - 1 }
        let sel = self.ed.sel
        var scroll = self.ed.scroll
        if sel < scroll { scroll = sel }
        if sel >= scroll + mrows { scroll = sel - mrows + 1 }
        if scroll < 0 { scroll = 0 }
        if scroll > n - mrows { scroll = n - mrows }
        self.ed.scroll = scroll

        let hh = mrows + 2
        let y = box_y - hh
        var title = menu.noun + " " + str.from_i64(n)
        if menu.cmd_phase && self.ed.draft.len() == 1 { title = title + " \u{00b7} type to filter" }
        let foot = if n > mrows { str.from_i64(scroll + 1) + "\u{2013}" + str.from_i64(scroll + mrows) + " of " + str.from_i64(n) } else { "" }
        self.cur.draw_box(0, y, self.cur.w, hh, scr.style_fg(scr.BORDER), title, scr.style(scr.CYAN, 0, scr.ATTR_BOLD), foot)

        var lw: i64 = 0
        var i = scroll
        while i < scroll + mrows {
            let w0 = scr.str_width(menu.items[i].label)
            if w0 > lw { lw = w0 }
            i += 1
        }
        let max_lw = if self.cur.w / 2 > 12 { self.cur.w / 2 } else { 12 }
        if lw > max_lw { lw = max_lw }

        i = scroll
        while i < scroll + mrows {
            let it = menu.items[i]
            let ry = y + 1 + i - scroll
            let is_sel = i == sel
            let bg = if is_sel { scr.SEL_BG } else { 0 }
            if is_sel { self.cur.fill(1, ry, self.cur.w - 2, 1, scr.style(0, bg, 0)) }
            let _ = self.cur.text(2, ry, if is_sel { "\u{203a}" } else { " " }, scr.style(scr.CYAN, bg, scr.ATTR_BOLD))
            let _ = self.cur.text_w(4, ry, it.label, scr.style(if is_sel { scr.CYAN } else { 0 }, bg, if is_sel { scr.ATTR_BOLD } else { 0 }), lw)
            var x = 4 + lw + 3
            if !menu.cmd_phase {
                if it.current { let _ = self.cur.text(x, ry, "\u{2713}", scr.style(scr.GREEN, bg, 0)) }
                x += 2
            }
            let _ = self.cur.text_w(x, ry, it.desc, scr.style(if is_sel { 0 } else { scr.GRAY }, bg, 0), self.cur.w - 2 - x)
            i += 1
        }
    }

    fn draw_approval(mut self, box_y: i64) {
        if self.asks.len() == 0 { return }
        let head = self.asks[0]
        let w = self.cur.w
        var rows = scr.LayoutRows.new()
        scr.layout_ansi(mut rows, head.text, w - 6, 2, scr.default_style())
        let room = if box_y - 6 > 8 { box_y - 6 } else { 8 }
        let cap = if str.contains(head.text, "\n") { room } else { 8 }
        let cut = rows.row_count() > cap
        if cut { rows.shrink_rows(cap) }
        let rcnt = rows.row_count()
        let hh = rcnt + 4
        var y = box_y - hh
        if y < 1 { y = 1 }
        self.cur.draw_box(0, y, w, hh, scr.style_fg(scr.YELLOW), "Allow " + head.tool + "?", scr.style(scr.YELLOW, 0, scr.ATTR_BOLD), "enter confirm \u{00b7} esc deny")
        var i: i64 = 0
        while i < rcnt {
            if cut && i == rcnt - 1 {
                let _ = self.cur.text(3, y + 1 + i, "\u{2026}", scr.style_fg(scr.GRAY))
            } else {
                self.cur.draw_layout_row(3, y + 1 + i, rows, i, w - 6)
            }
            i += 1
        }
        let always = if str.len(head.rules) > 0 { "Always allow " + util.cut_utf8(head.rules, 60) } else { "Yes (no reusable rule)" }
        var labels = StrVec.new()
        labels.push("Yes"); labels.push(always); labels.push("No")
        var x: i64 = 3
        let oy = y + hh - 2
        i = 0
        while i < 3 {
            let is_sel = i == self.ask_sel
            let st = scr.style(if is_sel { 0 } else { scr.GRAY }, if is_sel { scr.SEL_BG } else { 0 }, if is_sel { scr.ATTR_BOLD } else { 0 })
            x = self.cur.text_w(x, oy, " " + str.from_i64(i + 1) + " " + labels.get(i) + " ", st, w - 4 - x) + 2
            i += 1
        }
    }

    fn draw_key_entry(mut self, box_y: i64) {
        let w = self.cur.w
        let hh: i64 = 5
        var y = box_y - hh
        if y < 1 { y = 1 }
        self.cur.draw_box(0, y, w, hh, scr.style_fg(scr.CYAN), self.key_label, scr.style(scr.CYAN, 0, scr.ATTR_BOLD), "hidden \u{00b7} enter save \u{00b7} esc cancel")
        let _ = self.cur.text_w(3, y + 1, self.key_hint, scr.style_fg(scr.GRAY), w - 6)
        let _ = self.cur.text(3, y + 3, "\u{203a}", scr.style(scr.CYAN, 0, scr.ATTR_BOLD))
        let n = if self.key_buf.len() < w - 8 { self.key_buf.len() } else { w - 8 }
        var x: i64 = 5
        var i: i64 = 0
        while i < n { x = self.cur.text(x, y + 3, "\u{2022}", scr.default_style()); i += 1 }
        self.cursor = scr.cursor_at(x, y + 3)
    }

    fn draw_status(mut self, k: kernel.Kernel, s: repl.Session, y: i64, right_in: str) {
        let W = self.cur.w
        let m = k.cfg.mode
        let badge = if m == config.MODE_ASK { scr.style(scr.pal(255), scr.pal(240), 0) }
                    else if m == config.MODE_AUTO { scr.style(scr.pal(16), scr.YELLOW, 0) }
                    else if m == config.MODE_YOLO { scr.style(scr.pal(255), scr.RED, 0) }
                    else { scr.style(scr.pal(16), scr.BLUE, 0) }
        let x = self.cur.text(0, y, " " + config.mode_name(m) + " ", badge)
        var left = util.str_clone(k.cfg.model)
        let eff = k.model.clamp_effort(k.cfg.effort)
        if str.len(eff) > 0 { left = left + " \u{00b7} " + eff }

        self.foot_y = y
        self.foot.clear()
        self.foot.push(FootSpan { x0: 0, x1: x, cmd: "mode" })
        let mx = x + 1 + scr.str_width(k.cfg.model)
        self.foot.push(FootSpan { x0: x + 1, x1: mx, cmd: "model" })
        if str.len(eff) > 0 {
            self.foot.push(FootSpan { x0: mx + 3, x1: mx + 3 + scr.str_width(eff), cmd: "effort" })
        }

        let slbl = if k.cfg.no_save { "ephemeral" } else if str.len(s.sid) > 0 { checkpoint.short_id(s.sid) } else { "new session" }
        left = left + " \u{00b7} " + slbl

        var right = util.str_clone(right_in)
        if armed(self.ed.ctrl_c_at, 2000) {
            right = "press ctrl+c again to exit"
        } else if armed(self.ed.esc_at, 1000) {
            right = if self.is_busy() && self.ed.draft.len() == 0 { "press esc again to cancel" } else { "press esc again to clear" }
        } else if str.len(self.hint) > 0 && armed(self.hint_at, 3000) {
            right = util.str_clone(self.hint)
        } else if str.len(right) == 0 && self.scroll > 0 {
            right = "\u{2193} " + str.from_i64(self.scroll) + " more lines \u{00b7} pgdn"
        } else if str.len(right) == 0 && self.is_busy() {
            right = "ctrl+c cancel \u{00b7} ctrl+o detail"
        } else if str.len(right) == 0 {
            right = "/ commands \u{00b7} shift+tab mode \u{00b7} ctrl+o detail"
        }
        let rw = scr.str_width(right)
        let show_right = rw + 3 < (W * 2) / 3
        let left_end = self.cur.text_w(x + 1, y, left, scr.style_fg(scr.GRAY), W - x - 1 - (if show_right { rw + 3 } else { 0 }))
        if show_right && left_end + 2 + rw <= W - 1 {
            let _ = self.cur.text(W - 1 - rw, y, right, scr.style_fg(scr.GRAY))
        }
    }

    fn screen_enter(mut self) {
        self.tty.write("\x1b[?1049h\x1b[?7l\x1b[?25l\x1b[?2004h\x1b[?1002h\x1b[?1006h")
        self.redraw = true
    }

    fn screen_leave(self) {
        self.tty.write("\x1b[?1006l\x1b[?1002l\x1b[?2004l\x1b[0m\x1b[?7h\x1b[?25h\x1b[?1049l")
    }
}

// ---- Main TUI Entry Point ------------------------------------------------------

/// Runs the full-screen terminal UI; returns `-1` if no controlling TTY can be opened in raw mode.
pub fn run(mut k: kernel.Kernel, mut s: repl.Session, opts: Options) -> i64 with fs.Read + fs.Write {
    var tty = Tty.open()
    if !tty.is_open() { return -1 }
    if !tty.enter_raw() {
        tty.close()
        return -1
    }

    var cap = StdioCapture.start()

    var ed = Editor.new()
    ed.files_root = util.str_clone(k.cfg.cwd)
    ed.init_history(k.cfg.db_path, k.cfg.no_save)

    let rep = if k.cfg.no_save {
        ReportState { last_status: "", outcome: osc.STATE_IDLE, outcome_msg: "", token: "", cmd: StrVec.new(), has_sid: false, sid: "", tty_gone: false }
    } else {
        ReportState { last_status: "", outcome: osc.STATE_IDLE, outcome_msg: "", token: util.str_clone(opts.resume_token), cmd: util.clone_strvec(opts.resume_cmd), has_sid: false, sid: "", tty_gone: false }
    }

    var ui = Ui {
        tty: take tty,
        keys: keys.KeyReader.new(),
        ed: take ed,
        title: "",
        entries: Vec.new(),
        open_idx: -1,
        out_entry_idx: -1,
        scroll: 0,
        last_total: 0,
        detail: false,
        tr: TrLayout { x: 0, y: 0, w: 0, hh: 0, total: 0, start: 0, max_scroll: 0, thumb: 0, pos: 0 },
        stream_dirty: false,
        selecting: false,
        sel_on: false,
        sel_a_row: 0, sel_a_col: 0, sel_b_row: 0, sel_b_col: 0,
        drag_bar: false, drag_grab: 0,
        foot_y: -1,
        foot: Vec.new(),
        held: "",
        foot_pick: false,
        cur: scr.ScreenBuf.new(),
        prev: scr.ScreenBuf.new(),
        first_rows: Vec.new(),
        redraw: true,
        cursor: scr.no_cursor(),
        last_draw: 0,
        active_turn_id: 0,
        started: 0,
        turn_error: false,
        queue: StrVec.new(),
        quit: false,
        hint: "",
        hint_at: 0,
        toast: "",
        toast_at: 0,
        asking: false,
        ask_sel: 0,
        asks: Vec.new(),
        images: Vec.new(),
        next_image: 0,
        key_for: "",
        key_label: "",
        key_hint: "",
        key_buf: Vec.new(),
        mode_seen: k.cfg.mode,
        cap: take cap,
        out_part: Bytes.new(),
        report: rep,
    }

    let sub_id = k.subscribe()
    k.async_asker = true
    ui.screen_enter()
    if str.len(s.sid) > 0 { ui.load_transcript(mut k, s.sid) }

    var need_frame = true
    var was_armed = false

    while !ui.quit {
        // 1. Drain kernel updates, asks, background commands, and turn completions
        let upds = k.drain_updates(sub_id)
        if upds.len() > 0 {
            var ui_i: i64 = 0
            while ui_i < upds.len() {
                ui.handle_update(s, upds[ui_i])
                engine_types.release_update(upds[ui_i])
                ui_i += 1
            }
            if !ui.stream_dirty { need_frame = true }
        }
        ui.dismiss_asks(mut k)
        let prev_asks = ui.asks.len()
        ui.enqueue_asks(mut k)
        if ui.asks.len() != prev_asks { need_frame = true }
        let was_busy = ui.is_busy()
        ui.check_turn_finished(mut k)
        if was_busy && !ui.is_busy() { need_frame = true }
        s.poll_background(mut k)

        // 2. Pop queued prompt if session is now idle
        let session_busy = str.len(s.sid) > 0 && k.is_busy_session(s.sid)
        if ui.queue.len() > 0 && !ui.is_busy() && !session_busy {
            let next_text = ui.queue.get(0)
            var rest_q = StrVec.new()
            var qi: i64 = 1
            while qi < ui.queue.len() { rest_q.push(ui.queue.get(qi)); qi += 1 }
            ui.queue = take rest_q
            ui.start_turn(mut k, mut s, next_text)
            need_frame = true
        }

        // 3. Decide whether to redraw
        let sz_now = ui.tty.size()
        let resized = sz_now.cols != ui.cur.w || sz_now.rows != ui.cur.h || ui.redraw
        let has_captured = ui.cap.is_active() && ui.cap.poll(0)
        let any_armed = armed(ui.ed.ctrl_c_at, 2000) || armed(ui.ed.esc_at, 1000) || armed(ui.hint_at, 3000) || armed(ui.toast_at, 2000)
        let bg_active = ui.is_busy() || k.running_turns() > 0 || k.active_children_count() > 0 ||
                        k.ask_pending() || s.mcp_state == repl.MCP_FETCHING || s.login_active || k.catalog_refreshing
        let now_ms = util.mono_ms()
        let stream_due = ui.stream_dirty && now_ms - ui.last_draw >= 33
        let anim_due = bg_active && now_ms - ui.last_draw >= 80

        if need_frame || resized || has_captured || any_armed || was_armed || stream_due || anim_due {
            ui.draw_frame(mut k, mut s)
            need_frame = false
        }
        was_armed = any_armed

        // 4. Pump kernel and read terminal keys (zero-latency when work completes)
        var timeout: i64 = 250
        if any_armed { timeout = 100 }
        if bg_active {
            let did = k.pump_once()
            if did || k.has_pending_updates(sub_id) || k.queue.has_pending() || k.stream_sink.has_pending() {
                timeout = 0
            } else {
                k.pump_smart(2)
                if k.has_pending_updates(sub_id) || k.queue.has_pending() || k.stream_sink.has_pending() {
                    timeout = 0
                } else {
                    timeout = 2
                }
            }
        } else {
            let due = k.timer_due_in()
            if due >= 0 {
                if due == 0 {
                    let _ = k.pump_once()
                    need_frame = true
                }
                if due < timeout { timeout = if due > 10 { due } else { 10 } }
            }
        }
        // Drain all ready keys without waiting; wait up to `timeout` for the first key
        let first_key = ui.keys.next(ui.tty, timeout)
        if first_key.kind != keys.KEY_NONE {
            ui.on_key(mut k, mut s, first_key)
            need_frame = true
            while !ui.quit {
                let more = ui.keys.next(ui.tty, 0)
                if more.kind == keys.KEY_NONE && !ui.keys.pending() { break }
                ui.on_key(mut k, mut s, more)
            }
        }
    }

    k.unsubscribe(sub_id)
    ui.report_quit(k)
    ui.screen_leave()
    ui.tty.close()
    ui.cap.stop()
    if str.len(s.sid) > 0 {
        if k.cfg.no_save {
            eprintln("\x1b[2mephemeral session (not saved)\x1b[0m")
        } else {
            let short = checkpoint.short_id(s.sid)
            let resume_id = if str.eq(k.store.get_session_head(short).id, s.sid) { short } else { s.sid }
            eprintln("\x1b[2msession " + s.sid + " \u{00b7} resume with: oi -s " + resume_id + "\x1b[0m")
        }
    }
    0
}

// ---- Line-Mode One-Key Raw Approval --------------------------------------------

/// One-key approval on the controlling terminal: `1/y` yes, `2/a` always, `3/n/esc` no.
/// Returns `ASK_YES`/`ASK_ALWAYS`/`ASK_NO`, or `-1` when raw mode cannot be entered.
pub fn ask_raw(mut k: kernel.Kernel, mut tty: Tty, tool: str, summary: str) -> i64 {
    if !tty.enter_raw() { return -1 }
    defer { tty.leave_raw() }

    let cols = tty.size().cols
    var head = StringBuilder.new()
    head.push_str("\x1b[1;33m?\x1b[0m allow " + md.BOLD + tool + md.RESET + "  ")
    let pfx = tool + ": "
    let sum = if str.starts_with(summary, pfx) { str.slice(summary, str.len(pfx), str.len(summary)) } else { util.str_clone(summary) }
    let _ = scr.write_fit(mut head, util.first_line(sum, 400), cols - 10 - scr.str_width(tool))
    head.push_str("\r\n")
    tty.write(head.finish())

    var labels = StrVec.new()
    labels.push("yes")
    labels.push("always allow " + tool)
    labels.push("no")
    var sel: i64 = 0
    var kr = keys.KeyReader.new()
    while true {
        var lw = StringBuilder.new()
        lw.push_str("\r\x1b[K  ")
        var i: i64 = 0
        while i < 3 {
            if i == sel {
                lw.push_str(md.ACCENT + md.BOLD + "\u{203a} " + str.from_i64(i + 1) + " " + labels.get(i) + md.RESET + "   ")
            } else {
                lw.push_str(md.DIM + "  " + str.from_i64(i + 1) + " " + labels.get(i) + md.RESET + "   ")
            }
            i += 1
        }
        lw.push_str(md.DIM + "enter confirm \u{00b7} esc deny" + md.RESET)
        tty.write(lw.finish())

        var pick: i64 = -1
        let ev = kr.next(tty, -1)
        if ev.kind == keys.KEY_RUNE {
            let r = ev.rune
            if r == 49 || r == 121 || r == 89 { pick = 0 }
            else if r == 50 || r == 97 || r == 65 { pick = 1 }
            else if r == 51 || r == 110 || r == 78 { pick = 2 }
        } else if ev.kind == keys.KEY_LEFT || ev.kind == keys.KEY_UP || ev.kind == keys.KEY_SHIFT_TAB {
            sel = (sel + 2) % 3
        } else if ev.kind == keys.KEY_RIGHT || ev.kind == keys.KEY_DOWN || ev.kind == keys.KEY_TAB {
            sel = (sel + 1) % 3
        } else if ev.kind == keys.KEY_ENTER {
            pick = sel
        } else if ev.kind == keys.KEY_ESC || ev.kind == keys.KEY_EOF {
            pick = 2
        } else if ev.kind == keys.KEY_CTRL_C {
            pick = 2
            k.request_cancel()
        }
        if pick >= 0 {
            let msg = if pick == 0 { "\x1b[32m\u{2713} allowed" }
                      else if pick == 1 { "\x1b[32m\u{2713} always allowed " + tool }
                      else { "\x1b[31m\u{2717} denied" }
            tty.write("\r\x1b[K  " + msg + md.RESET + "\r\n")
            return if pick == 0 { engine_types.ASK_YES } else if pick == 1 { engine_types.ASK_ALWAYS } else { engine_types.ASK_NO }
        }
    }
    engine_types.ASK_NO
}

// ---- Unit Tests ----------------------------------------------------------------

test "tui draft layout, format_duration, and ephemeral history" {
    let d = scr.str_to_runes("abc\nde")
    let lay = layout_draft(d, 5, 10)
    assert(lay.rows.len() == 2 && lay.crow == 1 && lay.ccol == 1)
    let wrapped = layout_draft(d, 6, 2)
    assert(wrapped.rows.len() == 4 && wrapped.crow == 3)

    assert(str.eq(format_duration(-500, false), "0s"))
    assert(str.eq(format_duration(999, false), "0s"))
    assert(str.eq(format_duration(1000, false), "1s"))
    assert(str.eq(format_duration(59_999, false), "59s"))
    assert(str.eq(format_duration(60_000, false), "1m0s"))
    assert(str.eq(format_duration(125_400, false), "2m5s"))
    assert(str.eq(format_duration(3_599_000, false), "59m59s"))
    assert(str.eq(format_duration(3_600_000, false), "1h0m0s"))
    assert(str.eq(format_duration(3_723_000, false), "1h2m3s"))
    assert(str.eq(format_duration(93_600_000, false), "1d2h"))

    assert(str.eq(format_duration(0, true), "0.0s"))
    assert(str.eq(format_duration(1_240, true), "1.2s"))
    assert(str.eq(format_duration(59_940, true), "59.9s"))
    assert(str.eq(format_duration(59_950, true), "1m0s"))
    assert(str.eq(format_duration(135_400, true), "2m15s"))
    assert(str.eq(format_duration(3_723_000, true), "1h2m3s"))

    // Ephemeral history test
    let dir = util.path_join(sys.temp_dir(), "oi_tui_hist_" + util.new_id("t"))
    let _ = fs.mkdir_all(dir)
    let db_path = util.path_join(dir, "oi.db")
    let hist_path = util.path_join(dir, "history")

    var ed1 = Editor.new()
    ed1.init_history(db_path, true)
    assert(str.len(ed1.hist_path) == 0)
    ed1.history_add("ephemeral one")
    ed1.history_add("ephemeral\ntwo")
    ed1.history_add("ephemeral\ntwo")
    assert(ed1.history.len() == 2)
    assert(!fs.exists(hist_path))

    var ed2 = Editor.new()
    ed2.init_history(":memory:", false)
    assert(str.len(ed2.hist_path) == 0)
    ed2.history_add("in memory")
    assert(!fs.exists(hist_path))

    var ed3 = Editor.new()
    ed3.init_history(db_path, false)
    ed3.history_add("saved prompt")
    assert(fs.exists(hist_path))
    let before = fs.read_text(hist_path)

    var ed4 = Editor.new()
    ed4.init_history(db_path, true)
    assert(ed4.history.len() == 0)
    ed4.history_add("do not persist")
    assert(str.eq(fs.read_text(hist_path), before))
    let _ = fs.remove(hist_path)
    let _ = fs.remove(dir)
}
