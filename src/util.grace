//! Small helpers shared across the kernel: ids, time, text shaping, paths, sorting.

use __atomic
use __mem
use std.rt_alloc.{grace_free}
use std.str
use std.time
use std.crypto
use std.fs
use std.sys
use std.collections.{Dict}

static mut g_last_ts_ns: i64 = 0

/// Wall-clock nanoseconds since the Unix epoch (monotonically non-decreasing across calls).
pub fn now_ns() -> i64 {
    let wall_ms = time.unix_ms()
    let sub_ns = time.now_ns() % 1_000_000
    var candidate = wall_ms * 1_000_000 + (if sub_ns < 0 { 0 } else { sub_ns })
    while true {
        let prev = __atomic.load(__mem.addr_of(g_last_ts_ns))
        let next = if candidate > prev { candidate } else { prev + 1 }
        if __atomic.cas(__mem.addr_of(g_last_ts_ns), prev, next) != 0 {
            return next
        }
        candidate = next
    }
    candidate
}

/// Milliseconds on a monotonic clock (for deadlines and elapsed timing).
pub fn mono_ms() -> i64 {
    time.now_ns() / 1_000_000
}

/// Unix epoch seconds.
pub fn unix_sec() -> i64 {
    time.unix_sec()
}

/// Formats `v` as lowercase hex padded with leading zeros to `width` characters.
pub fn hex_u64(v: i64, width: i64) -> str {
    let digits = "0123456789abcdef"
    var sb = StringBuilder.with_capacity(width)
    var i: i64 = width - 1
    while i >= 0 {
        let shift = i * 4
        let nib = ((v >> shift) & 15)
        sb.push_byte(str.byte_at(digits, nib))
        i -= 1
    }
    sb.finish()
}

/// Encodes `b` as lowercase hex.
pub fn hex_bytes(b: Bytes) -> str {
    let digits = "0123456789abcdef"
    let n = b.len()
    var sb = StringBuilder.with_capacity(n * 2)
    var i: i64 = 0
    while i < n {
        let v = b[i] & 255
        sb.push_byte(str.byte_at(digits, (v >> 4) & 15))
        sb.push_byte(str.byte_at(digits, v & 15))
        i += 1
    }
    sb.finish()
}

/// Time-ordered id: prefix + 16 hex digits of ns timestamp + 8 hex digits of randomness.
/// Lexicographic order matches creation order.
pub fn new_id(prefix: str) -> str {
    let ts = now_ns()
    let rnd = crypto.random_bytes(4)
    prefix + hex_u64(ts, 16) + hex_bytes(rnd)
}

/// True when `b` is a UTF-8 continuation byte (10xxxxxx).
pub fn is_continuation(b: i64) -> bool {
    (b & 0xC0) == 0x80
}

pub fn str_clone(s: str) -> str {
    str.slice(s, 0, str.len(s))
}

/// Frees the text of `s`. Grace never frees a string kept in a struct field or returned on
/// one of several paths, so the large ones (a whole conversation per step) are released by
/// hand. Nothing else may still hold `s`, and it must not be a local that Grace frees itself
/// (one set from a call that always returns a new string): a second free traps on the first
/// run. Literals are left alone.
pub fn release(s: str) { release_box(__mem.ptr_of(s)) }

/// Like `release`, for a struct that Grace does not free because it holds literals.
/// `p` is its `__mem.ptr_of`.
pub fn release_box(p: i64) {
    if p == 0 { return }
    // Every heap block starts with "GRACESLB", "GRACEMED" or "GRACEMMP"
    let kind = __mem.load_i64(p, -16)
    if kind == 0x4752414345534C42 || kind == 0x47524143454D4544 || kind == 0x47524143454D4D50 || kind == 0x4752414345465245 {
        grace_free(p)
    }
}

/// Cuts `s` to at most `max_bytes` without splitting a UTF-8 sequence.
pub fn cut_utf8(s: str, max_bytes: i64) -> str {
    let n = str.len(s)
    if n <= max_bytes { return str_clone(s) }
    if max_bytes <= 0 { return "" }
    var cut = max_bytes
    while cut > 0 && is_continuation(str.byte_at(s, cut)) {
        cut -= 1
    }
    str.slice(s, 0, cut)
}

/// Length of the well-formed UTF-8 sequence starting at `i`, or `0` if there is none there.
fn utf8_len_at(s: str, i: i64) -> i64 {
    let n = str.len(s)
    let b0 = str.byte_at(s, i) & 255
    if b0 < 0x80 { return 1 }
    let need = if b0 >= 0xC2 && b0 <= 0xDF { 2 }
               else if b0 >= 0xE0 && b0 <= 0xEF { 3 }
               else if b0 >= 0xF0 && b0 <= 0xF4 { 4 }
               else { 0 }
    if need == 0 || i + need > n { return 0 }
    var k: i64 = 1
    while k < need {
        if !is_continuation(str.byte_at(s, i + k)) { return 0 }
        k += 1
    }
    // Overlong forms, UTF-16 surrogates, and code points past U+10FFFF
    let b1 = str.byte_at(s, i + 1) & 255
    if b0 == 0xE0 && b1 < 0xA0 { return 0 }
    if b0 == 0xED && b1 >= 0xA0 { return 0 }
    if b0 == 0xF0 && b1 < 0x90 { return 0 }
    if b0 == 0xF4 && b1 > 0x8F { return 0 }
    need
}

/// `s` with every byte that is not part of well-formed UTF-8 replaced by U+FFFD.
/// Command output can hold any bytes, but JSON (and so every provider API) must be UTF-8.
pub fn valid_utf8(s: str) -> str {
    if str.is_valid_utf8(s) { return str_clone(s) }
    let n = str.len(s)
    var sb = StringBuilder.with_capacity(n + 64)
    var start: i64 = 0
    var i: i64 = 0
    while i < n {
        let l = utf8_len_at(s, i)
        if l > 0 { i += l; continue }
        if i > start { sb.push_str(str.slice(s, start, i)) }
        sb.push_str("\u{FFFD}")
        i += 1
        start = i
    }
    if start < n { sb.push_str(str.slice(s, start, n)) }
    sb.finish()
}

/// Keeps head and tail of an oversized string so both echo and final error lines stay visible.
pub fn truncate_middle(s: str, max_bytes: i64) -> str {
    let n = str.len(s)
    if n <= max_bytes { return str_clone(s) }
    var head = (max_bytes * 2) / 3
    let tail = max_bytes - head
    while head > 0 && is_continuation(str.byte_at(s, head)) { head -= 1 }
    var start_tail = n - tail
    while start_tail < n && is_continuation(str.byte_at(s, start_tail)) { start_tail += 1 }
    let elided = start_tail - head
    str.slice(s, 0, head) + "\n\n[... " + str.from_i64(elided) + " bytes elided ...]\n\n" + str.slice(s, start_tail, n)
}

/// The first line of `s`, cut to at most `max_bytes` on a UTF-8 boundary.
pub fn first_line(s: str, max_bytes: i64) -> str {
    let nl = str.find(s, "\n")
    let line = if nl >= 0 { str.slice(s, 0, nl) } else { s }
    let clean = if str.ends_with(line, "\r") { str.slice(line, 0, str.len(line) - 1) } else { line }
    cut_utf8(clean, max_bytes)
}

pub fn trim_space(s: str) -> str {
    str.trim(s)
}

pub fn trim_end_chars(s: str, chars: str) -> str {
    var end = str.len(s)
    while end > 0 {
        let c = str.byte_at(s, end - 1)
        if str.find(chars, str.from_byte(c)) < 0 { break }
        end -= 1
    }
    str.slice(s, 0, end)
}

pub fn trim_start_chars(s: str, chars: str) -> str {
    let n = str.len(s)
    var start: i64 = 0
    while start < n {
        let c = str.byte_at(s, start)
        if str.find(chars, str.from_byte(c)) < 0 { break }
        start += 1
    }
    str.slice(s, start, n)
}

pub fn trim_chars(s: str, chars: str) -> str {
    trim_end_chars(trim_start_chars(s, chars), chars)
}

pub fn replace_all(s: str, needle: str, repl: str) -> str {
    if str.len(needle) == 0 || !str.contains(s, needle) { return str_clone(s) }
    str.replace_all(s, needle, repl)
}

pub fn eq_ignore_ascii_case(a: str, b: str) -> bool {
    let n = str.len(a)
    if n != str.len(b) { return false }
    var i: i64 = 0
    while i < n {
        var ca = str.byte_at(a, i)
        var cb = str.byte_at(b, i)
        if ca >= 65 && ca <= 90 { ca += 32 }
        if cb >= 65 && cb <= 90 { cb += 32 }
        if ca != cb { return false }
        i += 1
    }
    true
}

pub fn starts_with_ignore_ascii_case(s: str, prefix: str) -> bool {
    let pn = str.len(prefix)
    if str.len(s) < pn { return false }
    eq_ignore_ascii_case(str.slice(s, 0, pn), prefix)
}

pub fn is_ascii_alpha(c: i64) -> bool {
    (c >= 65 && c <= 90) || (c >= 97 && c <= 122)
}

pub fn is_ascii_digit(c: i64) -> bool {
    c >= 48 && c <= 57
}

pub fn is_ascii_alnum(c: i64) -> bool {
    is_ascii_alpha(c) || is_ascii_digit(c)
}

pub fn is_ascii_space(c: i64) -> bool {
    c == 32 || c == 9 || c == 10 || c == 13 || c == 11 || c == 12
}

pub fn approx_tokens(n_bytes: i64) -> i64 {
    n_bytes / 4
}

/// Human-readable token count: 950, 4.0k, 1.2M.
pub fn human_tokens(n: i64) -> str {
    if n >= 1_000_000 {
        let f = (n as f64) / 1_000_000.0
        return str.from_f64(f, 1) + "M"
    }
    if n >= 1000 {
        let f = (n as f64) / 1000.0
        return str.from_f64(f, 1) + "k"
    }
    str.from_i64(n)
}

/// Human-readable elapsed duration: 450ms, 1.2s, 14s, 2m 15s, 1h 5m.
pub fn human_duration(ms_in: i64) -> str {
    let ms = if ms_in < 0 { 0 } else { ms_in }
    if ms < 1000 { return str.from_i64(ms) + "ms" }
    if ms < 10_000 {
        let secs = (ms as f64) / 1000.0
        return str.from_f64(secs, 1) + "s"
    }
    if ms < 60_000 { return str.from_i64(ms / 1000) + "s" }
    if ms < 3_600_000 {
        let mins = ms / 60_000
        let secs = (ms % 60_000) / 1000
        if secs == 0 { return str.from_i64(mins) + "m" }
        return str.from_i64(mins) + "m " + str.from_i64(secs) + "s"
    }
    let hrs = ms / 3_600_000
    let mins = (ms % 3_600_000) / 60_000
    if mins == 0 { return str.from_i64(hrs) + "h" }
    str.from_i64(hrs) + "h " + str.from_i64(mins) + "m"
}

// ---- paths & environment ---------------------------------------------------

pub fn is_win_drive(p: str) -> bool {
    str.len(p) >= 2 && is_ascii_alpha(str.byte_at(p, 0)) && str.byte_at(p, 1) == 58
}

fn is_sep(c: i64) -> bool {
    c == 47 || (c == 92 && str.eq(sys.os(), "windows"))
}

pub fn is_abs(p: str) -> bool {
    let n = str.len(p)
    if n == 0 { return false }
    if str.byte_at(p, 0) == 47 { return true }
    if str.eq(sys.os(), "windows") {
        if str.byte_at(p, 0) == 92 { return true }
        if n >= 3 && is_win_drive(p) && (str.byte_at(p, 2) == 47 || str.byte_at(p, 2) == 92) { return true }
    }
    false
}

pub fn path_join(a: str, b: str) -> str {
    if str.len(a) == 0 { return str_clone(b) }
    if str.len(b) == 0 { return str_clone(a) }
    if is_abs(b) { return str_clone(b) }
    let seps = if str.eq(sys.os(), "windows") { "/\\" } else { "/" }
    let a_trim = trim_end_chars(a, seps)
    let b_trim = trim_start_chars(b, seps)
    if str.len(a_trim) == 0 { return "/" + b_trim }
    if str.len(b_trim) == 0 { return a_trim }
    a_trim + "/" + b_trim
}

pub fn path_join3(a: str, b: str, c: str) -> str {
    path_join(path_join(a, b), c)
}

pub fn dirname(p: str) -> str {
    let n = str.len(p)
    if n == 0 { return "." }
    let win = str.eq(sys.os(), "windows")
    var end = n
    while end > 1 && is_sep(str.byte_at(p, end - 1)) { end -= 1 }
    if end == 1 && is_sep(str.byte_at(p, 0)) { return "/" }
    if win && end == 2 && is_win_drive(p) { return str.slice(p, 0, 2) + "/" }
    let sub = str.slice(p, 0, end)
    var slash = str.rfind(sub, "/")
    if win {
        let bs = str.rfind(sub, "\\")
        if bs > slash { slash = bs }
    }
    if slash < 0 { return "." }
    if slash == 0 { return "/" }
    if win && slash == 2 && is_win_drive(sub) { return str.slice(sub, 0, 3) }
    str.slice(sub, 0, slash)
}

pub fn basename(p: str) -> str {
    let n = str.len(p)
    if n == 0 { return "" }
    let win = str.eq(sys.os(), "windows")
    var end = n
    while end > 1 && is_sep(str.byte_at(p, end - 1)) { end -= 1 }
    if end == 1 && is_sep(str.byte_at(p, 0)) { return "/" }
    if win && end == 2 && is_win_drive(p) { return "" }
    let sub = str.slice(p, 0, end)
    var slash = str.rfind(sub, "/")
    if win {
        let bs = str.rfind(sub, "\\")
        if bs > slash { slash = bs }
    }
    if slash < 0 { return sub }
    str.slice(sub, slash + 1, str.len(sub))
}

pub fn extension(p: str) -> str {
    let b = basename(p)
    let dot = str.rfind(b, ".")
    if dot <= 0 { return "" }
    str.slice(b, dot, str.len(b))
}

/// Pure lexical path normalization (resolves `.` and `..` without touching disk).
pub fn resolve_path(base: str, p: str) -> str {
    let win = str.eq(sys.os(), "windows")
    var full = if is_abs(p) { p } else { path_join(base, p) }
    if win { full = str.replace_all(full, "\\", "/") }
    var prefix = ""
    var rest = full
    var abs_flag = false
    if win && str.len(full) >= 3 && is_win_drive(full) && str.byte_at(full, 2) == 47 {
        prefix = str.slice(full, 0, 3)
        rest = str.slice(full, 3, str.len(full))
        abs_flag = true
    } else if win && str.starts_with(full, "//") {
        prefix = "//"
        rest = str.slice(full, 2, str.len(full))
        abs_flag = true
    } else if str.len(full) > 0 && str.byte_at(full, 0) == 47 {
        prefix = "/"
        rest = str.slice(full, 1, str.len(full))
        abs_flag = true
    }
    let parts = str.split(rest, "/")
    var stack = StrVec.new()
    var i: i64 = 0
    while i < parts.len() {
        let seg = parts.get(i)
        if str.len(seg) == 0 || str.eq(seg, ".") {
            i += 1
            continue
        }
        if str.eq(seg, "..") {
            if stack.len() > 0 && !str.eq(stack.get(stack.len() - 1), "..") {
                let _ = stack.pop()
            } else if !abs_flag {
                stack.push("..")
            }
            i += 1
            continue
        }
        stack.push(seg)
        i += 1
    }
    var sb = StringBuilder.new()
    sb.push_str(prefix)
    var j: i64 = 0
    while j < stack.len() {
        if j > 0 { sb.push_byte(47) }
        sb.push_str(stack.get(j))
        j += 1
    }
    let out = sb.finish()
    if str.len(out) == 0 {
        return if abs_flag { prefix } else { "." }
    }
    out
}

/// True when `p` is `root` or lies beneath it.
pub fn has_path_prefix(p_in: str, root_in: str) -> bool {
    let win = str.eq(sys.os(), "windows")
    let p = if win { str.replace_all(p_in, "\\", "/") } else { p_in }
    var root = if win { str.replace_all(root_in, "\\", "/") } else { root_in }
    if win {
        if eq_ignore_ascii_case(p, root) { return true }
    } else if str.eq(p, root) {
        return true
    }
    let rn = str.len(root)
    if rn == 1 && str.byte_at(root, 0) == 47 {
        return str.len(p) > 0 && str.byte_at(p, 0) == 47
    }
    if win && rn == 3 && is_win_drive(root) && str.byte_at(root, 2) == 47 {
        return starts_with_ignore_ascii_case(p, root)
    }
    if rn > 1 && str.byte_at(root, rn - 1) == 47 {
        root = str.slice(root, 0, rn - 1)
    }
    if win {
        if eq_ignore_ascii_case(p, root) { return true }
        let n = str.len(root)
        return str.len(p) > n && starts_with_ignore_ascii_case(p, root) && str.byte_at(p, n) == 47
    }
    if str.eq(p, root) { return true }
    let n = str.len(root)
    str.len(p) > n && str.starts_with(p, root) && str.byte_at(p, n) == 47
}

pub fn rel_to_cwd(cwd: str, abs: str) -> str {
    if has_path_prefix(abs, cwd) && str.len(abs) > str.len(cwd) + 1 {
        return str.slice(abs, str.len(cwd) + 1, str.len(abs))
    }
    str_clone(abs)
}

/// Absolute, cleaned path exactly as written: `~` expanded, symlinks left alone.
pub fn lexical_path(env: Dict, cwd: str, p_in: str) -> str {
    var p = if str.len(p_in) == 0 { "." } else { p_in }
    if str.starts_with(p, "~/") || (str.starts_with(p, "~\\") && str.eq(sys.os(), "windows")) {
        p = path_join(home_dir(env), str.slice(p, 2, str.len(p)))
    } else if str.eq(p, "~") {
        p = home_dir(env)
    }
    resolve_path(cwd, p)
}

/// The everyday name of a resolved path. macOS mounts `/Users`, `/private` and others a second
/// time under `/System/Volumes/Data`, and `realpath` keeps whichever name it was given, even
/// for a file that does not exist yet.
fn everyday_path(p: str) -> str with fs.Read {
    let data = "/System/Volumes/Data/"
    if !str.eq(sys.os(), "macos") || !starts_with_ignore_ascii_case(p, data) { return str_clone(p) }
    let short = str.slice(p, str.len(data) - 1, str.len(p))
    var dir = str_clone(short)
    while str.len(dir) > 1 {
        if fs.exists(dir) { return short }
        dir = dirname(dir)
    }
    str_clone(p) // only exists below the mount
}

/// Windows reaches its own files through network names too: `\\localhost\C$\Users` is `C:\Users`, and
/// any share, host name or address of this machine does the same. Finds the local name by comparing
/// the directories above `p` with those above the home and working directories.
fn local_name(env: Dict, cwd: str, p: str) -> str with fs.Read {
    if !str.eq(sys.os(), "windows") || !str.starts_with(p, "\\\\") { return str_clone(p) }
    var names = StrVec.new()
    var ids = StrVec.new()
    push_ancestors(mut names, mut ids, fs.realpath(home_dir(env)))
    push_ancestors(mut names, mut ids, fs.realpath(cwd))
    var end = str.len(p)
    while end > 2 {
        let id = fs.file_id(str.slice(p, 0, end))
        var i: i64 = 0
        while i < ids.len() && str.len(id) > 0 {
            if str.eq(ids.get(i), id) {
                if end >= str.len(p) { return names.get(i) }
                return path_join(names.get(i), str.slice(p, end + 1, str.len(p)))
            }
            i += 1
        }
        end -= 1
        while end > 2 && !is_sep(str.byte_at(p, end)) { end -= 1 }
    }
    str_clone(p)
}

fn push_ancestors(mut names: StrVec, mut ids: StrVec, p: str) with fs.Read {
    if str.starts_with(p, "\\\\") { return }
    var dir = str_clone(p)
    while str.len(dir) > 0 {
        let id = fs.file_id(dir)
        if str.len(id) > 0 { names.push(dir); ids.push(id) }
        let up = dirname(dir)
        if str.len(up) >= str.len(dir) || str.eq(up, ".") { return }
        dir = up
    }
}

/// macOS and Windows find `~/.SSH` and `~/.ssh` alike, and Windows accepts both slashes.
pub fn folds_paths() -> bool {
    let os = sys.os()
    str.eq(os, "macos") || str.eq(os, "windows")
}

pub fn fold_path(p: str) -> str {
    if !folds_paths() { return str_clone(p) }
    var out = str.to_lower(if str.eq(sys.os(), "windows") { str.replace_all(p, "\\", "/") } else { p })
    if has_non_ascii(out) {
        // The other characters that a case-insensitive disk treats as these letters
        let from = str.split("\u{17F} \u{212A} \u{DF} \u{1E9E} \u{FB00} \u{FB01} \u{FB02} \u{FB03} \u{FB04} \u{FB05} \u{FB06}", " ")
        let to = str.split("s k ss ss ff fi fl ffi ffl st st", " ")
        var i: i64 = 0
        while i < from.len() { out = str.replace_all(out, from.get(i), to.get(i)); i += 1 }
    }
    // See `everyday_path`; a search below /System meets files under this name
    if str.starts_with(out, "/system/volumes/data/") && str.eq(sys.os(), "macos") { return str.slice(out, 20, str.len(out)) }
    out
}

fn has_non_ascii(s: str) -> bool {
    var i: i64 = 0
    while i < str.len(s) {
        if (str.byte_at(s, i) & 255) >= 128 { return true }
        i += 1
    }
    false
}

/// Absolute, cleaned path with symlinks resolved for the longest existing prefix,
/// so `ln -s /etc x; write x/passwd` cannot escape write roots.
pub fn canonical_path(env: Dict, cwd: str, p_in: str) -> str with fs.Read {
    let clean = lexical_path(env, cwd, p_in)
    var head = clean
    var tail = ""
    while true {
        let found = fs.realpath(head)
        if str.len(found) > 0 {
            let resolved = local_name(env, cwd, everyday_path(found))
            if str.len(tail) == 0 { return resolved }
            return path_join(resolved, tail)
        }
        let parent = dirname(head)
        if str.len(parent) == 0 || str.eq(parent, head) { return clean }
        let base = basename(head)
        tail = if str.len(tail) == 0 { base } else { path_join(base, tail) }
        head = parent
    }
    clean
}

pub fn env_get(env: Dict, name: str) -> str {
    if env.contains(name) { return env.get(name) }
    if str.eq(sys.os(), "windows") {
        let keys = env.keys()
        var i: i64 = 0
        while i < keys.len() {
            let k = keys.get(i)
            if eq_ignore_ascii_case(k, name) { return env.get(k) }
            i += 1
        }
    }
    ""
}

pub fn home_dir(env: Dict) -> str {
    let h = env_get(env, "HOME")
    if str.len(h) > 0 { return h }
    env_get(env, "USERPROFILE")
}

pub fn config_home(env: Dict) -> str {
    let xdg = env_get(env, "XDG_CONFIG_HOME")
    if str.len(xdg) > 0 { return path_join(xdg, "oi") }
    path_join3(home_dir(env), ".config", "oi")
}

pub fn cache_home(env: Dict) -> str {
    let xdg = env_get(env, "XDG_CACHE_HOME")
    if str.len(xdg) > 0 { return path_join(xdg, "oi") }
    path_join3(home_dir(env), ".cache", "oi")
}

pub fn data_home(env: Dict) -> str {
    let xdg = env_get(env, "XDG_DATA_HOME")
    if str.len(xdg) > 0 { return path_join(xdg, "oi") }
    path_join(path_join3(home_dir(env), ".local", "share"), "oi")
}

pub fn temp_dir(env: Dict) -> str {
    let t = env_get(env, "TMPDIR")
    if str.len(t) > 0 { return t }
    if str.eq(sys.os(), "windows") {
        let wt = env_get(env, "TEMP")
        if str.len(wt) > 0 { return wt }
        let wt2 = env_get(env, "TMP")
        if str.len(wt2) > 0 { return wt2 }
        let st = sys.temp_dir()
        if str.len(st) > 0 { return st }
    }
    "/tmp"
}

/// Captures the current process environment into a `Dict` (key -> value).
pub fn capture_env() -> Dict {
    var d = Dict.new()
    let entries = sys.env_entries()
    var i: i64 = 0
    while i < entries.len() {
        let entry = entries.get(i)
        let eq = str.find(entry, "=")
        if eq > 0 {
            let k = str.slice(entry, 0, eq)
            let v = str.slice(entry, eq + 1, str.len(entry))
            d.set(k, v)
        }
        i += 1
    }
    d
}

/// Writes `data` to `path`, creating parent directories automatically.
pub fn write_file_mkdir(path: str, data: str) -> bool with fs.Write {
    if fs.write_text(path, data) { return true }
    let dir = dirname(path)
    if str.len(dir) > 0 && !str.eq(dir, ".") && !str.eq(dir, "/") {
        let _ = fs.mkdir_all(dir)
    }
    fs.write_text(path, data)
}

/// Writes `data` to `path` with explicit POSIX mode (e.g. 0o600), creating parents.
pub fn write_file_mode(path: str, data: str, mode: i64) -> bool with fs.Write {
    let dir = dirname(path)
    if str.len(dir) > 0 && !str.eq(dir, ".") && !str.eq(dir, "/") {
        let _ = fs.mkdir_all(dir)
    }
    fs.write_text_mode(path, data, mode)
}

/// Writes `bytes` to `path` with explicit POSIX mode (e.g. 0o600), creating parents.
pub fn write_bytes_mkdir_mode(path: str, data: Bytes, mode: i64) -> bool with fs.Write {
    let dir = dirname(path)
    if str.len(dir) > 0 && !str.eq(dir, ".") && !str.eq(dir, "/") {
        let _ = fs.mkdir_all(dir)
    }
    fs.write_bytes_mode(path, data, mode)
}

/// In-place quicksort for `StrVec` (lexicographic byte order).
pub fn sort_strvec(mut v: StrVec) {
    let n = v.len()
    if n <= 1 { return }
    sort_strvec_range(mut v, 0, n - 1)
}

fn sort_strvec_range(mut v: StrVec, lo: i64, hi: i64) {
    if lo >= hi { return }
    // Insertion sort for small partitions
    if hi - lo <= 16 {
        var i = lo + 1
        while i <= hi {
            let key = v.get(i)
            var j = i - 1
            while j >= lo && str.cmp(v.get(j), key) > 0 {
                v.set(j + 1, v.get(j))
                j -= 1
            }
            v.set(j + 1, key)
            i += 1
        }
        return
    }
    let mid = lo + (hi - lo) / 2
    let pivot = v.get(mid)
    var i = lo
    var j = hi
    while i <= j {
        while str.cmp(v.get(i), pivot) < 0 { i += 1 }
        while str.cmp(v.get(j), pivot) > 0 { j -= 1 }
        if i <= j {
            let tmp = v.get(i)
            v.set(i, v.get(j))
            v.set(j, tmp)
            i += 1
            j -= 1
        }
    }
    if lo < j { sort_strvec_range(mut v, lo, j) }
    if i < hi { sort_strvec_range(mut v, i, hi) }
}

/// Joins a `StrVec` with separator `sep`.
pub fn join_strvec(v: StrVec, sep: str) -> str {
    let n = v.len()
    if n == 0 { return "" }
    var sb = StringBuilder.new()
    var i: i64 = 0
    while i < n {
        if i > 0 { sb.push_str(sep) }
        sb.push_str(v.get(i))
        i += 1
    }
    sb.finish()
}

/// Clones a `StrVec`.
pub fn clone_strvec(v: StrVec) -> StrVec {
    var out = StrVec.new()
    var i: i64 = 0
    while i < v.len() {
        out.push(v.get(i))
        i += 1
    }
    out
}

/// Clones a `Vec[i64]`.
pub fn clone_i64_vec(v: Vec[i64]) -> Vec[i64] {
    var out = Vec[i64].with_capacity(v.len())
    var i: i64 = 0
    while i < v.len() {
        out.push(v[i])
        i += 1
    }
    out
}

/// Clones a `Dict`.
pub fn clone_dict(d: Dict) -> Dict {
    var out = Dict.new()
    let ks = d.keys()
    var i: i64 = 0
    while i < ks.len() {
        let k = ks.get(i)
        out.set(k, d.get(k))
        i += 1
    }
    out
}

/// True if `v` contains `needle`.
pub fn strvec_contains(v: StrVec, needle: str) -> bool {
    var i: i64 = 0
    while i < v.len() {
        if str.eq(v.get(i), needle) { return true }
        i += 1
    }
    false
}

/// Parses a non-negative or signed integer strictly (returns `default_val` if empty or invalid).
pub fn parse_i64_strict(s: str, default_val: i64) -> i64 {
    let t = trim_space(s)
    let n = str.len(t)
    if n == 0 { return default_val }
    var i: i64 = 0
    var neg = false
    if str.byte_at(t, 0) == 45 {
        neg = true
        i = 1
    } else if str.byte_at(t, 0) == 43 {
        i = 1
    }
    if i >= n { return default_val }
    var acc: i64 = 0
    while i < n {
        let c = str.byte_at(t, i)
        if c < 48 || c > 57 { return default_val }
        acc = acc * 10 + (c - 48)
        i += 1
    }
    if neg { 0 - acc } else { acc }
}

/// Formats a dollar amount with 2 decimal places (`1.50`), or 4 for tiny non-zero costs.
pub fn format_usd2(v: f64) -> str {
    str.from_f64(v, 2)
}

test "util helpers" {
    assert(str.eq(human_duration(-5), "0ms"))
    assert(str.eq(human_duration(450), "450ms"))
    assert(str.eq(human_duration(1200), "1.2s"))
    assert(str.eq(human_duration(14_900), "14s"))
    assert(str.eq(human_duration(120_000), "2m"))
    assert(str.eq(human_duration(135_000), "2m 15s"))
    assert(str.eq(human_duration(3_600_000), "1h"))
    assert(str.eq(human_duration(3_900_000), "1h 5m"))
    assert(str.eq(human_tokens(950), "950"))
    assert(str.eq(human_tokens(4000), "4.0k"))
    assert(str.eq(human_tokens(1_200_000), "1.2M"))
    assert(str.eq(first_line("héllo\nworld", 10), "héllo"))
    assert(str.eq(first_line("héllo", 2), "h"))
    let b7 = str.from_byte(0xB7)
    assert(str.eq(valid_utf8("h\u{E9}llo \u{1F600}"), "h\u{E9}llo \u{1F600}"))
    assert(str.eq(valid_utf8("model " + b7 + " capped \u{2014}" + b7), "model \u{FFFD} capped \u{2014}\u{FFFD}"))
    // a cut-off sequence, and a UTF-16 surrogate encoded as three bytes
    assert(str.eq(valid_utf8("a" + str.from_byte(0xE2) + str.from_byte(0x80)), "a\u{FFFD}\u{FFFD}"))
    assert(str.eq(valid_utf8(str.from_byte(0xED) + str.from_byte(0xA0) + str.from_byte(0x80) + "z"), "\u{FFFD}\u{FFFD}\u{FFFD}z"))
    assert(str.eq(resolve_path("/a/b", "../c/./d"), "/a/c/d"))
    assert(str.eq(dirname("/a/b/c"), "/a/b"))
    assert(str.eq(basename("/a/b/c/"), "c"))
    let id1 = new_id("e_")
    let id2 = new_id("e_")
    assert(str.starts_with(id1, "e_") && str.len(id1) == 26)
    assert(str.cmp(id1, id2) < 0)
    var sv = StrVec.new()
    sv.push("z"); sv.push("a"); sv.push("m")
    sort_strvec(mut sv)
    assert(str.eq(sv.get(0), "a") && str.eq(sv.get(1), "m") && str.eq(sv.get(2), "z"))
}
