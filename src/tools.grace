//! Built-in file and shell tools (`read`, `write`, `edit`, `bash`).
//!
//! Designed to run off the main thread on plain inputs with zero kernel-state coupling.

use std.str
use std.fs
use std.sys
use std.sys.{Command, Child}
use std.json
use std.json.{JsonDoc}
use std.collections.{Dict}
use util
use json_util
use media
use scope

pub const MAX_OUTPUT: i64 = 30000
pub const READ_DEFAULT_LIMIT: i64 = 2000
const READ_BUDGET: i64 = 28976 // 30000 - 1024
const MAX_SNAPSHOT: i64 = 16777216 // 16 MiB
const CAPTURE_HALF: i64 = 2097152 // 2 MiB

pub struct FileChange {
    pub valid: bool,
    pub path: str,
    pub had_before: bool,
    pub before: str,
    pub after: str,
}

pub struct ToolOutput {
    pub content: str,
    pub is_error: bool,
    pub images: Vec[media.Attachment],
    pub attachments: Vec[media.Attachment],
    pub change: FileChange,
}

pub struct ToolEnv {
    pub env: Dict,
    pub cwd: str,
}

pub fn no_change() -> FileChange {
    FileChange { valid: false, path: "", had_before: false, before: "", after: "" }
}

pub fn ok_out_owned(take content: str) -> ToolOutput {
    ToolOutput {
        content: content,
        is_error: false,
        images: Vec.new(),
        attachments: Vec.new(),
        change: no_change(),
    }
}

pub fn ok_out(content: str) -> ToolOutput {
    ToolOutput {
        content: util.str_clone(content),
        is_error: false,
        images: Vec.new(),
        attachments: Vec.new(),
        change: no_change(),
    }
}

pub fn err_out(content: str) -> ToolOutput {
    ToolOutput {
        content: util.str_clone(content),
        is_error: true,
        images: Vec.new(),
        attachments: Vec.new(),
        change: no_change(),
    }
}

/// Turn-1 core tools, in fixed order so the prompt cache prefix stays stable.
pub fn core_schemas_json(bash_timeout_ms: i64) -> str {
    let tm = str.from_i64(bash_timeout_ms)
    "[" +
    "{\"name\":\"read\",\"description\":\"Read a text file (returns numbered lines), view an image, PDF or audio file, or list a directory. Use offset/limit (1-based lines) for large files.\",\"input_schema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"offset\":{\"type\":\"integer\"},\"limit\":{\"type\":\"integer\"}},\"required\":[\"path\"]}}," +
    "{\"name\":\"write\",\"description\":\"Create or overwrite a file with the given content. Parent directories are created.\",\"input_schema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"content\":{\"type\":\"string\"}},\"required\":[\"path\",\"content\"]}}," +
    "{\"name\":\"edit\",\"description\":\"Replace an exact string in a file. old_string must match exactly once unless replace_all is true. Read the file first.\",\"input_schema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"old_string\":{\"type\":\"string\"},\"new_string\":{\"type\":\"string\"},\"replace_all\":{\"type\":\"boolean\"}},\"required\":[\"path\",\"old_string\",\"new_string\"]}}," +
    "{\"name\":\"bash\",\"description\":\"Run a shell command in the workspace. Returns combined stdout/stderr and the exit code. When the OS sandbox is on (see <env>), writes are limited to the workspace and temp dirs: list any other existing directory the command must write to in write_paths (the call is then reviewed like a write there). Set run_in_background for servers and watchers: it returns a shell id at once; read its output with bash_output and stop it with bash_kill.\",\"input_schema\":{\"type\":\"object\",\"properties\":{\"command\":{\"type\":\"string\"},\"timeout_ms\":{\"type\":\"integer\",\"description\":\"ms (default " + tm + ", max 1800000)\"},\"run_in_background\":{\"type\":\"boolean\"},\"write_paths\":{\"type\":\"array\",\"items\":{\"type\":\"string\"},\"description\":\"directories outside the workspace the command writes to\"}},\"required\":[\"command\"]}}" +
    "]"
}

fn push_pad6_i64(mut out: Bytes, n: i64) {
    if n < 0 {
        out.push_str(str.from_i64(n))
        return
    }
    var digits: i64 = 1
    var t = n
    while t >= 10 { t = t / 10; digits += 1 }
    var sp = 6 - digits
    while sp > 0 { out.push(32); sp -= 1 }
    if n < 10 {
        out.push(48 + n)
        return
    }
    var div: i64 = 1
    var k = digits - 1
    while k > 0 { div *= 10; k -= 1 }
    var v = n
    while div > 0 {
        out.push(48 + (v / div))
        v = v % div
        div = div / 10
    }
}

fn list_dir(p: str, abs: str) -> ToolOutput with fs.Read {
    let ents = fs.read_dir_entries(abs)
    var names = StrVec.with_capacity(ents.len())
    var i: i64 = 0
    while i < ents.len() {
        let nm = ents.name(i)
        if ents.kind(i) == fs.ENTRY_DIR {
            names.push(nm + "/")
        } else {
            names.push(nm)
        }
        i += 1
    }
    util.sort_strvec(mut names)
    var sb = StringBuilder.with_capacity(names.len() * 24)
    var j: i64 = 0
    while j < names.len() {
        sb.push_str(names.get(j))
        sb.push_byte(10)
        j += 1
    }
    ok_out(sb.finish())
}

pub fn read_tool(e: ToolEnv, input_json: str) -> ToolOutput with fs.Read {
    let doc = json.parse(input_json)
    if !doc.is_valid() { return err_out("invalid json") }
    let p = json_util.obj_str_or(doc, 0, "path", "")
    if str.len(p) == 0 { return err_out("path is required") }
    let abs = util.canonical_path(e.env, e.cwd, p)
    if !fs.exists(abs) { return err_out("cannot read " + p + ": FileNotFound") }
    if fs.is_dir(abs) { return list_dir(p, abs) }

    let fsize = fs.file_size(abs)
    if fsize < 0 { return err_out("cannot read " + p + ": AccessDenied") }
    if fsize > 268435456 {
        return err_out(p + " is too large to read (" + str.from_i64(fsize) + " bytes)")
    }
    let head = fs.read_head(abs, 8192)
    let fmt = media.sniff(head)
    if fmt != media.FMT_NONE {
        let kind = media.fmt_kind(fmt)
        let max_len = if kind == media.KIND_IMAGE { media.MAX_IMAGE_BYTES } else { media.MAX_FILE_BYTES }
        if fsize > max_len {
            return err_out("cannot show " + p + ": file too large")
        }
        let data = if head.len() < 8192 && head.len() == fsize { take head } else { fs.read_bytes(abs) }
        if data.len() > max_len {
            return err_out("cannot show " + p + ": file too large")
        }
        let att = media.media_from_bytes(data, util.basename(p))
        if str.len(att.err) > 0 { return err_out("cannot show " + p + ": " + att.err) }
        let mt = media.fmt_media_type(fmt)
        if kind == media.KIND_IMAGE {
            let d = media.dimensions(fmt, data)
            let dim_s = if d.ok { ", " + str.from_i64(d.width) + "x" + str.from_i64(d.height) } else { "" }
            var imgs = Vec.new()
            imgs.push(att)
            return ToolOutput {
                content: "[" + mt + " image " + p + ", " + str.from_i64(data.len()) + " bytes" + dim_s + "]",
                is_error: false,
                images: imgs,
                attachments: Vec.new(),
                change: no_change(),
            }
        }
        var atts = Vec.new()
        atts.push(att)
        let label = if kind == media.KIND_DOCUMENT { "document" } else { "audio" }
        return ToolOutput {
            content: "[" + mt + " " + label + " " + p + ", " + str.from_i64(data.len()) + " bytes]",
            is_error: false,
            images: Vec.new(),
            attachments: atts,
            change: no_change(),
        }
    }

    // Check for NUL byte in head before reading large files (SIMD find_byte)
    if head.find_byte(0, 0) >= 0 {
        return err_out(p + " looks like a binary file (" + str.from_i64(fsize) + " bytes); not shown")
    }

    var offset = json_util.obj_i64_or(doc, 0, "offset", 1)
    if offset < 1 { offset = 1 }
    var limit = json_util.obj_i64_or(doc, 0, "limit", READ_DEFAULT_LIMIT)
    if limit <= 0 { limit = READ_DEFAULT_LIMIT }

    if fsize == 0 { return ok_out("[empty file]\n") }

    // Stream large files (> 16 KiB) through a single 16 KiB slab buffer so reading
    // 200 lines of a large file never allocates a full-file buffer or 2 MiB medium chunk!
    if fsize > 16352 {
        let fd = fs.open_readonly(abs)
        if fd >= 0 {
            defer { fs.close_fd(fd) }
            var out = Bytes.with_capacity(4096)
            var chunk = Bytes.with_capacity(16352)
            var carry = Bytes.new()
            var carry_len: i64 = 0
            var carry_has_cr = false
            var line_no: i64 = 0
            var shown: i64 = 0
            var total: i64 = 0
            var collecting = true
            var file_off: i64 = 0
            var last_byte: i64 = 10

            while file_off < fsize {
                let want = if fsize - file_off < 16352 { fsize - file_off } else { 16352 }
                if !fs.read_at_into(fd, file_off, want, mut chunk) { break }
                let clen = chunk.len()
                if clen <= 0 { break }
                file_off += clen
                last_byte = chunk[clen - 1]
                var pos: i64 = 0
                if !collecting {
                    total += str.slice_from_bytes(chunk).count_byte(10)
                    continue
                }
                while pos < clen {
                    let nl = chunk.find_byte(10, pos)
                    if nl < 0 {
                        // Partial line continues into next chunk
                        if line_no + 1 >= offset && shown < limit {
                            let avail = clen - pos
                            let keep = if carry.len() < 2004 {
                                let room = 2004 - carry.len()
                                if avail < room { avail } else { room }
                            } else { 0 }
                            if keep > 0 { carry.push_bytes_slice(chunk, pos, keep) }
                            carry_len += avail
                            carry_has_cr = chunk[clen - 1] == 13
                        } else {
                            carry_len += clen - pos
                        }
                        break
                    }
                    total += 1
                    line_no += 1
                    if line_no >= offset {
                        if shown >= limit {
                            collecting = false
                            carry.clear()
                            carry_len = 0
                            carry_has_cr = false
                            if nl + 1 < clen {
                                total += str.slice_from_bytes(chunk).slice(nl + 1, clen).count_byte(10)
                            }
                            break
                        }
                        if carry_len > 0 {
                            let seg_len = nl - pos
                            if carry.len() < 2004 && seg_len > 0 {
                                let room = 2004 - carry.len()
                                let keep = if seg_len < room { seg_len } else { room }
                                carry.push_bytes_slice(chunk, pos, keep)
                            }
                            var raw_len = carry_len + seg_len
                            if seg_len > 0 && chunk[nl - 1] == 13 { raw_len -= 1 }
                            else if seg_len == 0 && carry_has_cr { raw_len -= 1 }
                            let cut = raw_len > 2000
                            var clen_use = if cut { 2000 } else { raw_len }
                            if clen_use > carry.len() { clen_use = carry.len() }
                            if cut {
                                while clen_use > 0 && util.is_continuation(carry[clen_use]) { clen_use -= 1 }
                            }
                            if shown > 0 && out.len() + clen_use + 32 > READ_BUDGET {
                                collecting = false
                                carry.clear()
                                carry_len = 0
                                carry_has_cr = false
                                if nl + 1 < clen {
                                    total += str.slice_from_bytes(chunk).slice(nl + 1, clen).count_byte(10)
                                }
                                break
                            }
                            push_pad6_i64(mut out, line_no)
                            out.push(9)
                            if clen_use > 0 { out.push_bytes_slice(carry, 0, clen_use) }
                            if cut { out.push_str("… [line truncated]") }
                            out.push(10)
                            shown += 1
                            carry.clear()
                            carry_len = 0
                            carry_has_cr = false
                        } else {
                            var lend = nl
                            if lend > pos && chunk[lend - 1] == 13 { lend -= 1 }
                            let raw_len = lend - pos
                            let cut = raw_len > 2000
                            var clen_use = raw_len
                            if cut {
                                clen_use = 2000
                                while clen_use > 0 && util.is_continuation(chunk[pos + clen_use]) { clen_use -= 1 }
                            }
                            if shown > 0 && out.len() + clen_use + 32 > READ_BUDGET {
                                collecting = false
                                if nl + 1 < clen {
                                    total += str.slice_from_bytes(chunk).slice(nl + 1, clen).count_byte(10)
                                }
                                break
                            }
                            push_pad6_i64(mut out, line_no)
                            out.push(9)
                            if clen_use > 0 { out.push_bytes_slice(chunk, pos, clen_use) }
                            if cut { out.push_str("… [line truncated]") }
                            out.push(10)
                            shown += 1
                        }
                    } else if carry_len > 0 {
                        carry.clear()
                        carry_len = 0
                        carry_has_cr = false
                    }
                    pos = nl + 1
                }
            }
            // Handle final line if file does not end with '\n'
            if last_byte != 10 {
                total += 1
                if collecting {
                    line_no += 1
                    if line_no >= offset && shown < limit {
                        var raw_len = carry_len
                        if carry_has_cr && raw_len > 0 { raw_len -= 1 }
                        let cut = raw_len > 2000
                        var clen_use = if cut { 2000 } else { raw_len }
                        if clen_use > carry.len() { clen_use = carry.len() }
                        if cut {
                            while clen_use > 0 && util.is_continuation(carry[clen_use]) { clen_use -= 1 }
                        }
                        if !(shown > 0 && out.len() + clen_use + 32 > READ_BUDGET) {
                            push_pad6_i64(mut out, line_no)
                            out.push(9)
                            if clen_use > 0 { out.push_bytes_slice(carry, 0, clen_use) }
                            if cut { out.push_str("… [line truncated]") }
                            out.push(10)
                            shown += 1
                        }
                    }
                }
            }
            if total > offset - 1 + shown {
                let last_shown = if offset + shown > 0 { offset + shown - 1 } else { 0 }
                out.push_str("[showing lines " + str.from_i64(offset) + "-" + str.from_i64(last_shown) +
                             " of " + str.from_i64(total) + "; continue with offset=" + str.from_i64(offset + shown) + "]\n")
            }
            let s = out.to_str()
            return ok_out_owned(take s)
        }
    }

    let data = if head.len() < 8192 && head.len() == fsize { take head } else { fs.read_bytes(abs) }
    let n = data.len()
    if n == 0 { return ok_out("[empty file]\n") }

    var out = Bytes.with_capacity(4096)
    var line_no: i64 = 0
    var shown: i64 = 0
    var total: i64 = 0
    var collecting = true
    var pos: i64 = 0

    while pos < n {
        let nl = data.find_byte(10, pos)
        let end = if nl >= 0 { nl } else { n }
        total += 1
        if collecting {
            line_no += 1
            if line_no >= offset {
                if shown >= limit {
                    collecting = false
                } else {
                    var lend = end
                    if lend > pos && data[lend - 1] == 13 { lend -= 1 }
                    let raw_len = lend - pos
                    let cut = raw_len > 2000
                    var clen = raw_len
                    if cut {
                        clen = 2000
                        while clen > 0 && util.is_continuation(data[pos + clen]) { clen -= 1 }
                    }
                    if shown > 0 && out.len() + clen + 32 > READ_BUDGET {
                        collecting = false
                    } else {
                        push_pad6_i64(mut out, line_no)
                        out.push(9) // \t
                        if clen > 0 { out.push_bytes_slice(data, pos, clen) }
                        if cut { out.push_str("… [line truncated]") }
                        out.push(10)
                        shown += 1
                    }
                }
            }
        }
        if nl < 0 { break }
        pos = nl + 1
    }

    if total > offset - 1 + shown {
        let last_shown = if offset + shown > 0 { offset + shown - 1 } else { 0 }
        out.push_str("[showing lines " + str.from_i64(offset) + "-" + str.from_i64(last_shown) +
                     " of " + str.from_i64(total) + "; continue with offset=" + str.from_i64(offset + shown) + "]\n")
    }
    let s = out.to_str()
    ok_out_owned(take s)
}

fn count_char(s: str, ch: i64) -> i64 {
    let n = str.len(s)
    var c: i64 = 0
    var i: i64 = 0
    while i < n {
        if str.byte_at(s, i) == ch { c += 1 }
        i += 1
    }
    c
}

pub fn write_tool(e: ToolEnv, input_json: str) -> ToolOutput with fs.Read + fs.Write {
    let doc = json.parse(input_json)
    if !doc.is_valid() { return err_out("invalid json") }
    let p = json_util.obj_str_or(doc, 0, "path", "")
    if str.len(p) == 0 { return err_out("path is required") }
    let cidx = doc.obj_find(0, "content")
    if cidx < 0 || doc.node_kind(cidx) != json_util.J_STRING {
        return err_out("content (string) is required")
    }
    let s = doc.node_str(cidx)
    let abs = util.canonical_path(e.env, e.cwd, p)
    let parent = util.dirname(abs)
    if str.len(parent) > 0 && !str.eq(parent, ".") && !str.eq(parent, "/") {
        if !fs.mkdir_all(parent) { return err_out("cannot create parent of " + p) }
    }
    let existed = fs.exists(abs) && !fs.is_dir(abs)
    var had_before = false
    var before = ""
    var can_snap = str.len(s) <= MAX_SNAPSHOT
    if existed {
        let fsz = fs.file_size(abs)
        if fsz > MAX_SNAPSHOT {
            can_snap = false
        } else if can_snap {
            before = fs.read_text(abs)
            had_before = true
        }
    }
    if !fs.write_text(abs, s) {
        return err_out("cannot write " + p)
    }
    let verb = if existed { "Overwrote " } else { "Created " }
    let msg = verb + p + " (" + str.from_i64(str.len(s)) + " bytes, " + str.from_i64(count_char(s, 10) + 1) + " lines)"
    let ch = if can_snap {
        FileChange { valid: true, path: abs, had_before: had_before, before: before, after: s }
    } else {
        no_change()
    }
    ToolOutput { content: msg, is_error: false, images: Vec.new(), attachments: Vec.new(), change: ch }
}

pub const EDIT_OK: i64        = 0
pub const EDIT_EMPTY: i64     = 1
pub const EDIT_IDENTICAL: i64 = 2
pub const EDIT_NOT_FOUND: i64 = 3
pub const EDIT_AMBIGUOUS: i64 = 4

pub struct EditResult {
    pub status: i64,
    pub text: str,
    pub count: i64,
    pub line: i64,
}

fn count_substr(hay: str, needle: str) -> i64 {
    let nlen = str.len(needle)
    if nlen == 0 { return 0 }
    var c: i64 = 0
    var pos: i64 = 0
    let hlen = str.len(hay)
    while pos + nlen <= hlen {
        let f = str.find_from(hay, needle, pos)
        if f < 0 { break }
        c += 1
        pos = f + nlen
    }
    c
}

/// Applies an exact string edit in memory (shared by `edit_tool` and approval diff rendering).
pub fn apply_edit(text: str, old: str, new_s: str, replace_all: bool) -> EditResult {
    if str.len(old) == 0 { return EditResult { status: EDIT_EMPTY, text: "", count: 0, line: 0 } }
    if str.eq(old, new_s) { return EditResult { status: EDIT_IDENTICAL, text: "", count: 0, line: 0 } }
    let first = str.find(text, old)
    if first < 0 { return EditResult { status: EDIT_NOT_FOUND, text: "", count: 0, line: 0 } }
    let after_first = first + str.len(old)
    let rest = str.slice(text, after_first, str.len(text))
    let line = count_char(str.slice(text, 0, first), 10) + 1
    if !replace_all {
        if str.find(rest, old) >= 0 {
            let n = 1 + count_substr(rest, old)
            return EditResult { status: EDIT_AMBIGUOUS, text: "", count: n, line: line }
        }
        let out = str.slice(text, 0, first) + new_s + rest
        return EditResult { status: EDIT_OK, text: out, count: 1, line: line }
    }
    let n = 1 + count_substr(rest, old)
    let out = util.replace_all(text, old, new_s)
    EditResult { status: EDIT_OK, text: out, count: n, line: line }
}

pub fn edit_tool(e: ToolEnv, input_json: str) -> ToolOutput with fs.Read + fs.Write {
    let doc = json.parse(input_json)
    if !doc.is_valid() { return err_out("invalid json") }
    let p = json_util.obj_str_or(doc, 0, "path", "")
    let old = json_util.obj_str_or(doc, 0, "old_string", "")
    let new_s = json_util.obj_str_or(doc, 0, "new_string", "")
    let all = json_util.obj_bool_or(doc, 0, "replace_all", false)
    if str.len(p) == 0 { return err_out("path is required") }
    let abs = util.canonical_path(e.env, e.cwd, p)
    if !fs.exists(abs) || fs.is_dir(abs) { return err_out("cannot read " + p + ": FileNotFound") }
    let text = fs.read_text(abs)
    let ed = apply_edit(text, old, new_s, all)
    if ed.status == EDIT_EMPTY { return err_out("old_string must not be empty (use write to create files)") }
    if ed.status == EDIT_IDENTICAL { return err_out("old_string and new_string are identical") }
    if ed.status == EDIT_NOT_FOUND {
        return err_out("old_string not found in " + p + ". Read the file and copy the exact text, including whitespace.")
    }
    if ed.status == EDIT_AMBIGUOUS {
        return err_out("old_string matches " + str.from_i64(ed.count) + " places in " + p + "; add surrounding context to make it unique or set replace_all")
    }
    if !fs.write_text(abs, ed.text) { return err_out("cannot write " + p) }
    let plur = if ed.count > 1 { "s" } else { "" }
    let msg = "Edited " + p + ": " + str.from_i64(ed.count) + " replacement" + plur + " (first at line " + str.from_i64(ed.line) + ")"
    ToolOutput {
        content: msg,
        is_error: false,
        images: Vec.new(),
        attachments: Vec.new(),
        change: FileChange { valid: true, path: abs, had_before: true, before: text, after: ed.text },
    }
}

/// Bounded head+tail output capture: keeps first 2 MiB and latest 2–4 MiB.
pub struct Capture {
    pub head: Bytes,
    pub tail: Bytes,
    pub skipped: i64,
}

impl Capture {
    pub fn new() -> Capture {
        Capture { head: Bytes.new(), tail: Bytes.new(), skipped: 0 }
    }

    pub fn add_bytes(mut self, chunk: Bytes) {
        let n = chunk.len()
        if n == 0 { return }
        var off: i64 = 0
        if self.head.len() < CAPTURE_HALF {
            let need = CAPTURE_HALF - self.head.len()
            let take_n = if n < need { n } else { need }
            var i: i64 = 0
            while i < take_n { self.head.push(chunk[i]); i += 1 }
            off = take_n
        }
        if off >= n { return }
        var j = off
        while j < n { self.tail.push(chunk[j]); j += 1 }
        if self.tail.len() > 2 * CAPTURE_HALF {
            let drop = self.tail.len() - CAPTURE_HALF
            self.skipped += drop
            var kept = Bytes.with_capacity(CAPTURE_HALF)
            var k = drop
            while k < self.tail.len() { kept.push(self.tail[k]); k += 1 }
            self.tail = take kept
        }
    }

    pub fn add_str(mut self, s: str) {
        self.add_bytes(Bytes.from_str(s))
    }

    pub fn to_str(self) -> str {
        if self.tail.len() == 0 { return self.head.to_str() }
        if self.skipped == 0 {
            return self.head.to_str() + self.tail.to_str()
        }
        let ts = self.tail.to_str()
        var start: i64 = 0
        while start < str.len(ts) && util.is_continuation(str.byte_at(ts, start)) { start += 1 }
        self.head.to_str() + "\n[… " + str.from_i64(self.skipped) + " bytes of output not kept …]\n" + str.slice(ts, start, str.len(ts))
    }
}

/// Frees a tool's output once it has been passed on.
pub fn release_output(out: ToolOutput) {
    util.release(out.content)
    util.release(out.change.path)
    util.release(out.change.before)
    util.release(out.change.after)
    var i: i64 = 0
    while i < out.images.len() {
        util.release(out.images[i].data)
        i += 1
    }
    i = 0
    while i < out.attachments.len() {
        util.release(out.attachments[i].data)
        util.release(out.attachments[i].name)
        i += 1
    }
}

pub fn env_dict_to_entries(env: Dict) -> StrVec {
    let ks = env.keys()
    var out = StrVec.with_capacity(ks.len())
    var i: i64 = 0
    while i < ks.len() {
        let k = ks.get(i)
        out.push(k + "=" + env.get(k))
        i += 1
    }
    out
}

/// Runs a sandbox-wrapped command with merged stdout/stderr, deadline, and cancel support.
pub fn bash_tool(
    cwd: str,
    argv: StrVec,
    env: Dict,
    timeout_ms: i64,
    cancel: scope.CancelToken,
) -> ToolOutput {
    if argv.len() == 0 { return err_out("command is required") }
    var cmd = Command.from_argv(argv)
    cmd.cwd(cwd)
    cmd.env_clear()
    cmd.env_entries(env_dict_to_entries(env))
    cmd.stdin(sys.STDIO_NULL)
    cmd.stdout(sys.STDIO_PIPE)
    cmd.stderr(sys.STDIO_MERGE)
    cmd.new_session(true)
    var child = cmd.spawn()
    if !child.is_valid() {
        return err_out("failed to start shell")
    }
    var cap = Capture.new()
    var timed_out = false
    var cancelled = false
    let start_ms = util.mono_ms()
    let deadline = start_ms + timeout_ms

    while true {
        let ready = child.poll_stdout(100)
        if ready {
            let chunk = child.read_stdout(8192)
            if chunk.len() == 0 { break }
            cap.add_bytes(chunk)
        }
        if util.mono_ms() > deadline {
            timed_out = true
            break
        }
        if cancel.requested() {
            cancelled = true
            break
        }
        if !ready {
            let st = child.try_wait()
            if st >= 0 {
                // Drain any remaining bytes buffered in pipe
                while true {
                    let rem = child.read_stdout(8192)
                    if rem.len() == 0 { break }
                    cap.add_bytes(rem)
                }
                break
            }
        }
    }
    if timed_out || cancelled {
        let _ = child.kill_group(15)
        let _ = child.kill_group(9)
    }
    let code = child.wait()
    child.close_pipes()

    let text = cap.to_str()
    if timed_out {
        return err_out(text + "\n[timed out after " + str.from_i64(timeout_ms) + " ms; process group killed]")
    }
    if cancelled {
        return err_out(text + "\n[cancelled]")
    }
    let sep = if str.len(text) > 0 && str.byte_at(text, str.len(text) - 1) != 10 { "\n" } else { "" }
    let elapsed_ms = util.mono_ms() - start_ms
    let content = if elapsed_ms >= 1000 {
        text + sep + "[exit code " + str.from_i64(code) + " · " + util.human_duration(elapsed_ms) + "]"
    } else {
        text + sep + "[exit code " + str.from_i64(code) + "]"
    }
    ToolOutput { content: content, is_error: code != 0, images: Vec.new(), attachments: Vec.new(), change: no_change() }
}

test "tools read write edit capture and core_schemas" {
    let tmp = fs.make_temp_dir("oi_tools_test_")
    defer { let _ = fs.remove_all(tmp) }
    let e = ToolEnv { env: Dict.new(), cwd: tmp }

    let w = write_tool(e, "{\"path\":\"d/f.txt\",\"content\":\"one\\ntwo\\n\"}")
    assert(!w.is_error && w.change.valid && !w.change.had_before)
    let r = read_tool(e, "{\"path\":\"d/f.txt\"}")
    assert(str.eq(r.content, "     1\tone\n     2\ttwo\n"))
    let ed = edit_tool(e, "{\"path\":\"d/f.txt\",\"old_string\":\"two\",\"new_string\":\"2\"}")
    assert(str.eq(ed.content, "Edited d/f.txt: 1 replacement (first at line 2)"))
    let miss = edit_tool(e, "{\"path\":\"d/f.txt\",\"old_string\":\"zzz\",\"new_string\":\"2\"}")
    assert(miss.is_error)
    let ls = read_tool(e, "{\"path\":\".\"}")
    assert(str.eq(ls.content, "d/\n"))

    let cs = core_schemas_json(45000)
    assert(str.find(cs, "default 45000, max 1800000") >= 0)

    var cap = Capture.new()
    cap.add_str("hello ")
    cap.add_str("world")
    assert(str.eq(cap.to_str(), "hello world"))
}
