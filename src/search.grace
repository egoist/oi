//! High-performance native `grep` and `glob` tools.
//!
//! Uses zero-stat `d_type` directory traversal (`glob.walk_files`), linear-time pure-Grace
//! `std.regex_pure.PureRegex` with SIMD literal-prefix whole-file rejection, `.gitignore`
//! pruning, and strict credential-store / permission-rule enforcement.

use std.str
use std.fs
use std.sys
use std.json
use std.thread
use std.sync.{AtomicI64, Mutex, Shared}
use std.regex_pure
use std.regex_pure.{PureRegex}
use std.collections.{Dict}
use util
use json_util
use glob
use rules
use gate
use scope
use tools

pub const GREP_SCHEMA: str = "{\"name\":\"grep\",\"description\":\"Search file contents with a regex (Rust syntax). Respects .gitignore, skips binary files.\",\"input_schema\":{\"type\":\"object\",\"properties\":{\"pattern\":{\"type\":\"string\"},\"path\":{\"type\":\"string\"},\"glob\":{\"type\":\"string\",\"description\":\"file filter, e.g. *.zig or src/**/*.ts\"},\"type\":{\"type\":\"string\",\"description\":\"file type: zig, c, rust, go, py, js, ts, md, ...\"},\"output_mode\":{\"type\":\"string\",\"enum\":[\"files_with_matches\",\"content\",\"count\"]},\"case_insensitive\":{\"type\":\"boolean\"},\"context\":{\"type\":\"integer\"},\"multiline\":{\"type\":\"boolean\"},\"head_limit\":{\"type\":\"integer\"},\"offset\":{\"type\":\"integer\"}},\"required\":[\"pattern\"]}}"

pub const GLOB_SCHEMA: str = "{\"name\":\"glob\",\"description\":\"Find files by glob, newest first: ** spans directories, {a,b} alternates (e.g. **/*.zig). Respects .gitignore.\",\"input_schema\":{\"type\":\"object\",\"properties\":{\"pattern\":{\"type\":\"string\"},\"path\":{\"type\":\"string\"}},\"required\":[\"pattern\"]}}"

const DEFAULT_LIMIT: i64 = 200
const MAX_LINE_BYTES: i64 = 500
const MAX_FILE_BYTES: i64 = 67108864 // 64 MiB

pub struct SearchEnv {
    pub env: Dict,
    pub cwd: str,
    pub real_cwd: str, // with symlinks resolved
    pub cancel: scope.CancelToken,
    pub perms: rules.RuleSet,
    pub tool: str,
}

pub fn type_glob(t_in: str) -> str {
    let t = str.to_lower(t_in)
    if str.eq(t, "zig") { return "*.{zig,zon}" }
    if str.eq(t, "grace") { return "*.grace" }
    if str.eq(t, "c") { return "*.{c,h}" }
    if str.eq(t, "cpp") { return "*.{cc,cpp,cxx,hh,hpp,hxx,h}" }
    if str.eq(t, "rust") || str.eq(t, "rs") { return "*.rs" }
    if str.eq(t, "go") { return "*.go" }
    if str.eq(t, "py") || str.eq(t, "python") { return "*.{py,pyi}" }
    if str.eq(t, "js") { return "*.{js,mjs,cjs,jsx}" }
    if str.eq(t, "ts") { return "*.{ts,mts,cts,tsx}" }
    if str.eq(t, "java") { return "*.java" }
    if str.eq(t, "kotlin") { return "*.{kt,kts}" }
    if str.eq(t, "swift") { return "*.swift" }
    if str.eq(t, "rb") || str.eq(t, "ruby") { return "*.rb" }
    if str.eq(t, "php") { return "*.php" }
    if str.eq(t, "cs") { return "*.cs" }
    if str.eq(t, "sh") { return "*.{sh,bash,zsh,fish}" }
    if str.eq(t, "md") { return "*.{md,markdown,mdx}" }
    if str.eq(t, "json") { return "*.{json,jsonc}" }
    if str.eq(t, "yaml") { return "*.{yaml,yml}" }
    if str.eq(t, "toml") { return "*.toml" }
    if str.eq(t, "html") { return "*.{html,htm}" }
    if str.eq(t, "css") { return "*.{css,scss,sass,less}" }
    if str.eq(t, "sql") { return "*.sql" }
    if str.eq(t, "lua") { return "*.lua" }
    if str.eq(t, "ex") { return "*.{ex,exs}" }
    if str.eq(t, "hs") { return "*.hs" }
    if str.eq(t, "ml") { return "*.{ml,mli}" }
    if str.eq(t, "scala") { return "*.scala" }
    if str.eq(t, "dart") { return "*.dart" }
    if str.eq(t, "vue") { return "*.vue" }
    if str.eq(t, "svelte") { return "*.svelte" }
    if str.eq(t, "proto") { return "*.proto" }
    ""
}

fn is_ci_fs() -> bool {
    let os = sys.os()
    str.eq(os, "macos") || str.eq(os, "windows")
}

/// `abs` relative to the working directory, which may be named through a symlink (`/tmp` on macOS).
fn shown_path(e: SearchEnv, abs: str) -> str {
    if util.has_path_prefix(abs, e.cwd) { return util.rel_to_cwd(e.cwd, abs) }
    util.rel_to_cwd(e.real_cwd, abs)
}

fn file_allowed_fast(e: SearchEnv, sm: gate.SensitiveMatcher, home: str, abs: str, real: str, kind: i64) -> bool with fs.Read {
    var target = real
    if kind == fs.ENTRY_LINK || (str.starts_with(abs, "/System/Volumes/") && str.eq(sys.os(), "macos")) {
        target = util.canonical_path(e.env, e.cwd, abs)
    }
    if gate.is_guarded(sm, target) || (!str.eq(target, abs) && gate.is_sensitive_fast(sm, abs)) {
        return false
    }
    if e.perms.len() > 0 {
        if e.perms.blocks_read(e.tool, abs, e.cwd, home) { return false }
        if !str.eq(target, abs) && e.perms.blocks_read(e.tool, target, e.cwd, home) { return false }
    }
    true
}

fn sort_files_newest(mut paths: StrVec, mut mtimes: Vec[i64]) {
    let n = paths.len()
    if n <= 1 { return }
    sort_files_range(mut paths, mut mtimes, 0, n - 1)
}

fn file_less(p1: str, m1: i64, p2: str, m2: i64) -> bool {
    if m1 != m2 { return m1 > m2 }
    str.cmp(p1, p2) < 0
}

fn sort_files_range(mut paths: StrVec, mut mtimes: Vec[i64], lo: i64, hi: i64) {
    if lo >= hi { return }
    if hi - lo <= 16 {
        var i = lo + 1
        while i <= hi {
            let kp = paths.get(i)
            let km = mtimes[i]
            var j = i - 1
            while j >= lo && (km > mtimes[j] || (km == mtimes[j] && str.cmp(kp, paths.get(j)) < 0)) {
                paths.set(j + 1, paths.get(j))
                mtimes[j + 1] = mtimes[j]
                j -= 1
            }
            paths.set(j + 1, kp)
            mtimes[j + 1] = km
            i += 1
        }
        return
    }
    let mid = lo + (hi - lo) / 2
    let piv_p = paths.get(mid)
    let piv_m = mtimes[mid]
    var i = lo
    var j = hi
    while i <= j {
        while mtimes[i] > piv_m || (mtimes[i] == piv_m && str.cmp(paths.get(i), piv_p) < 0) { i += 1 }
        while piv_m > mtimes[j] || (piv_m == mtimes[j] && str.cmp(piv_p, paths.get(j)) < 0) { j -= 1 }
        if i <= j {
            let tp = paths.get(i); paths.set(i, paths.get(j)); paths.set(j, tp)
            let tm = mtimes[i]; mtimes[i] = mtimes[j]; mtimes[j] = tm
            i += 1
            j -= 1
        }
    }
    if lo < j { sort_files_range(mut paths, mut mtimes, lo, j) }
    if i < hi { sort_files_range(mut paths, mut mtimes, i, hi) }
}

fn policy_note(skipped: i64) -> str {
    if skipped <= 0 { return "" }
    let s = if skipped == 1 { "" } else { "s" }
    "[" + str.from_i64(skipped) + " file" + s + " left out by policy (credential stores, permission rules)]\n"
}

// ---- glob -------------------------------------------------------------------------

struct GlobStatRange {
    pub abss: StrVec,
}

struct GlobStatOut {
    pub mtimes: Vec[i64],
}

fn glob_stat_worker(inp: Shared[GlobStatRange], lo: i64, hi: i64, out: Shared[Mutex[GlobStatOut]]) -> i64 with fs.Read {
    var local = Vec[i64].with_capacity(hi - lo)
    var i = lo
    while i < hi {
        local.push(fs.mtime_ns(inp.get().abss.get(i)))
        i += 1
    }
    var g = out.get().lock()
    var k: i64 = 0
    while k < local.len() {
        g.get_mut().mtimes[lo + k] = local[k]
        k += 1
    }
    g.unlock()
    0
}

pub fn glob_tool(e: SearchEnv, input_json: str) -> tools.ToolOutput with fs.Read {
    let doc = json.parse(input_json)
    if !doc.is_valid() { return tools.err_out("invalid json") }
    let pattern_in = json_util.obj_str_or(doc, 0, "pattern", "")
    if str.len(pattern_in) == 0 { return tools.err_out("pattern is required") }
    let path_arg = json_util.obj_str_or(doc, 0, "path", ".")
    let root = util.canonical_path(e.env, e.cwd, path_arg)
    var pattern = pattern_in
    if util.is_abs(pattern) && util.has_path_prefix(pattern, root) {
        pattern = util.trim_start_chars(str.slice(pattern, str.len(root), str.len(pattern)), "/")
    }
    if str.starts_with(pattern, "./") { pattern = str.slice(pattern, 2, str.len(pattern)) }

    // Walk only below literal leading directory segments
    var start = root
    var sub = pattern
    while true {
        let sl = str.find(sub, "/")
        if sl < 0 { break }
        let seg = str.slice(sub, 0, sl)
        if glob.has_meta(seg) || str.len(seg) == 0 || str.eq(seg, "..") { break }
        start = util.path_join(start, seg)
        sub = str.slice(sub, sl + 1, str.len(sub))
    }
    if !fs.is_dir(start) {
        if !fs.exists(root) { return tools.err_out("cannot search " + path_arg + ": FileNotFound") }
        return tools.ok_out("No files found")
    }

    let mopts = glob.MatchOptions { case_insensitive: is_ci_fs(), braces: true }
    let fast_suf = if !mopts.case_insensitive { glob.fast_any_suffix(sub) } else { "" }
    let use_fast_suf = str.len(fast_suf) > 0
    let walked = if use_fast_suf { glob.walk_files_unsorted_suffix(start, fast_suf) } else { glob.walk_files_unsorted(start) }
    let sm = gate.new_sensitive_matcher(e.env)
    let home = sm.home
    let start_is_cwd = str.eq(start, e.cwd)
    // The pattern's leading directories can go through a symlink
    let real_start = util.canonical_path(e.env, "/", start)
    let via_link = !str.eq(real_start, start)
    var matched_paths = StrVec.with_capacity(walked.rels.len())
    var matched_abss = StrVec.with_capacity(walked.rels.len())
    var skipped: i64 = 0
    var i: i64 = 0
    while i < walked.rels.len() {
        if (i & 511) == 0 && e.cancel.requested() { return tools.err_out("[cancelled]") }
        let rel = walked.rels.get(i)
        if !use_fast_suf && !glob.match_opts(sub, rel, mopts) { i += 1; continue }
        let abs = walked.abss.get(i)
        let real = if via_link { util.path_join(real_start, rel) } else { abs }
        if !file_allowed_fast(e, sm, home, abs, real, walked.kinds[i]) { skipped += 1; i += 1; continue }
        matched_paths.push(if start_is_cwd { rel } else { shown_path(e, abs) })
        matched_abss.push(abs)
        i += 1
    }
    let note = policy_note(skipped)
    let mlen = matched_paths.len()
    if mlen == 0 {
        return tools.ok_out(if str.len(note) > 0 { "No files found\n" + note } else { "No files found" })
    }
    var matched_mtimes = Vec[i64].zeroed(mlen)
    if mlen >= 64 {
        let shared = Shared.new(GlobStatRange { abss: take matched_abss })
        let sout = Shared.new(Mutex.new(GlobStatOut { mtimes: Vec[i64].zeroed(mlen) }))
        let q1 = mlen / 4
        let q2 = mlen / 2
        let q3 = (mlen * 3) / 4
        let s1 = shared.clone(); let o1 = sout.clone()
        let s2 = shared.clone(); let o2 = sout.clone()
        let s3 = shared.clone(); let o3 = sout.clone()
        var h1 = thread.spawn(move || glob_stat_worker(s1, q1, q2, o1))
        var h2 = thread.spawn(move || glob_stat_worker(s2, q2, q3, o2))
        var h3 = thread.spawn(move || glob_stat_worker(s3, q3, mlen, o3))
        let _ = glob_stat_worker(shared.clone(), 0, q1, sout.clone())
        let _ = h1.join()
        let _ = h2.join()
        let _ = h3.join()
        var g = sout.get().lock()
        var k: i64 = 0
        while k < mlen { matched_mtimes[k] = g.get().mtimes[k]; k += 1 }
        g.unlock()
    } else {
        var k: i64 = 0
        while k < mlen {
            matched_mtimes[k] = fs.mtime_ns(matched_abss.get(k))
            k += 1
        }
    }
    sort_files_newest(mut matched_paths, mut matched_mtimes)
    var sb = StringBuilder.with_capacity(matched_paths.len() * 32)
    var j: i64 = 0
    while j < matched_paths.len() {
        if j >= DEFAULT_LIMIT {
            sb.push_str("[" + str.from_i64(matched_paths.len() - j) + " more files; narrow the pattern]\n")
            break
        }
        sb.push_str(matched_paths.get(j))
        sb.push_byte(10)
        j += 1
    }
    if str.len(note) > 0 { sb.push_str(note) }
    tools.ok_out(sb.finish())
}

// ---- grep -------------------------------------------------------------------------

const MODE_FILES: i64   = 0
const MODE_CONTENT: i64 = 1
const MODE_COUNT: i64   = 2

fn filter_accepts(pats: StrVec, rel: str, ci: bool) -> bool {
    if pats.len() == 0 { return true }
    let mopts = glob.MatchOptions { case_insensitive: ci, braces: true }
    var i: i64 = 0
    while i < pats.len() {
        let p = pats.get(i)
        let subj = if str.find(p, "/") < 0 { util.basename(rel) } else { rel }
        if glob.match_opts(p, subj, mopts) { return true }
        i += 1
    }
    false
}

fn line_of(starts: Vec[i64], off: i64) -> i64 {
    var lo: i64 = 0
    var hi = starts.len()
    while hi - lo > 1 {
        let mid = (lo + hi) / 2
        if starts[mid] <= off { lo = mid } else { hi = mid }
    }
    lo
}

fn line_slice(text: str, starts: Vec[i64], li: i64) -> str {
    let s = starts[li]
    var e = if li + 1 < starts.len() { starts[li + 1] - 1 } else { str.len(text) }
    while e > s && (str.byte_at(text, e - 1) == 13 || str.byte_at(text, e - 1) == 10) { e -= 1 }
    str.slice(text, s, e)
}

fn clip_line(l: str) -> str {
    if str.len(l) > MAX_LINE_BYTES { util.cut_utf8(l, MAX_LINE_BYTES) } else { util.str_clone(l) }
}

fn clamp_int(v: i64) -> i64 {
    if v < 0 { return 0 }
    if v > 1000000 { return 1000000 }
    v
}

fn is_regex_meta(c: i64) -> bool {
    c == 46 || c == 42 || c == 43 || c == 63 || c == 91 || c == 93 ||
    c == 40 || c == 41 || c == 123 || c == 125 || c == 124 || c == 94 || c == 36 || c == 92
}

/// Returns `pattern` unchanged when it is a plain case-sensitive literal with zero regex syntax.
fn extract_exact_literal(pat: str, ci: bool) -> str {
    if ci { return "" }
    let n = str.len(pat)
    var i: i64 = 0
    while i < n {
        if is_regex_meta(str.byte_at(pat, i)) { return "" }
        i += 1
    }
    util.str_clone(pat)
}

/// Extracts a required case-sensitive literal prefix (e.g. `"pub fn "` from `"pub fn [a-z_]+\\("`)
/// when the regex has no top-level alternation `|`.
fn extract_literal_prefix(pat: str, ci: bool) -> str {
    if ci { return "" }
    let n = str.len(pat)
    // Reject top-level '|' (alternation means prefix is not guaranteed)
    var depth: i64 = 0
    var in_cls = false
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(pat, i)
        if c == 92 { i += 2; continue }
        if in_cls {
            if c == 93 { in_cls = false }
            i += 1
            continue
        }
        if c == 91 { in_cls = true }
        else if c == 40 { depth += 1 }
        else if c == 41 && depth > 0 { depth -= 1 }
        else if c == 124 && depth == 0 { return "" }
        i += 1
    }
    var start: i64 = 0
    if start < n && str.byte_at(pat, start) == 94 { start += 1 } // leading '^' still requires prefix
    var end = start
    while end < n {
        let c = str.byte_at(pat, end)
        if is_regex_meta(c) { break }
        end += 1
    }
    // If the last literal char is followed by '?', '*', or '{0', it is optional!
    if end > start && end < n {
        let nxt = str.byte_at(pat, end)
        if nxt == 63 || nxt == 42 || (nxt == 123 && end + 1 < n && str.byte_at(pat, end + 1) == 48) {
            end -= 1
        }
    }
    if end - start >= 2 { str.slice(pat, start, end) } else { "" }
}

fn count_newlines(data: Bytes, from: i64, to: i64) -> i64 {
    var cnt: i64 = 0
    var p = from
    while p < to {
        let nl = data.find_byte(10, p)
        if nl < 0 || nl >= to { break }
        cnt += 1
        p = nl + 1
    }
    cnt
}

const HEAD_READ_BYTES: i64 = 65536
const CONTENT_BATCH_SIZE: i64 = 48
const CONTENT_SEQ_WARMUP: i64 = 16

struct ParallelHit {
    pub files: StrVec,
    pub mtimes: Vec[i64],
}

struct ParallelInputs {
    pub abss: StrVec,
    pub showns: StrVec,
}

struct ContentFileOut {
    pub idx: i64,
    pub matches: i64,
    pub lines: StrVec,
}

struct ContentBatchHit {
    pub items: Vec[ContentFileOut],
}

fn grep_content_batch_worker(
    inp: Shared[ParallelInputs],
    next_idx: Shared[AtomicI64],
    mode: i64,
    pattern: str,
    line_pfx: str,
    exact_lit: str,
    lit_prefix: str,
    max_per_file: i64,
    cancel: scope.CancelToken,
    out: Shared[Mutex[ContentBatchHit]],
) -> i64 with fs.Read {
    let use_exact = str.len(exact_lit) > 0
    let needle = if use_exact { exact_lit } else { lit_prefix }
    let re_line = if use_exact { regex_pure.compile("a") } else { regex_pure.compile(line_pfx + pattern) }
    var local = Vec[ContentFileOut].new()
    let total = inp.get().abss.len()
    while true {
        let i = next_idx.get().fetch_add(1)
        if i >= total { break }
        if (i & 31) == 0 && cancel.requested() { break }
        let abs = inp.get().abss.get(i)
        let head = fs.read_head(abs, HEAD_READ_BYTES)
        let hlen = head.len()
        if hlen == 0 { continue }
        let probe_end = if hlen < 8192 { hlen } else { 8192 }
        let nul = head.find_byte(0, 0)
        if nul >= 0 && nul < probe_end { continue }
        let data = if hlen < HEAD_READ_BYTES {
            take head
        } else {
            let sz = fs.file_size(abs)
            if sz > MAX_FILE_BYTES { continue }
            fs.read_bytes(abs)
        }
        let dlen = data.len()
        if dlen == 0 || dlen > MAX_FILE_BYTES { continue }
        let text = data.to_str()
        var hit = str.find(text, needle)
        if hit < 0 { continue }
        let shown = inp.get().showns.get(i)
        if mode == MODE_COUNT {
            var n: i64 = 0
            var pos: i64 = hit
            while pos >= 0 && pos < dlen {
                let nl = data.find_byte(10, pos)
                if use_exact {
                    n += 1
                } else {
                    var ls = pos
                    while ls > 0 && data[ls - 1] != 10 { ls -= 1 }
                    var le = if nl >= 0 { nl } else { dlen }
                    if le > ls && data[le - 1] == 13 { le -= 1 }
                    if re_line.is_match(str.slice(text, ls, le)) { n += 1 }
                }
                if nl < 0 { break }
                pos = str.find_from(text, needle, nl + 1)
            }
            if n > 0 {
                var lines = StrVec.new()
                lines.push(shown + ":" + str.from_i64(n))
                local.push(ContentFileOut { idx: i, matches: n, lines: take lines })
            }
            continue
        }
        var lines = StrVec.new()
        var line_no: i64 = 1
        var prev_scan: i64 = 0
        var prev_match_line: i64 = 0
        var n: i64 = 0
        while hit >= 0 && lines.len() < max_per_file {
            var ls = hit
            while ls > prev_scan && data[ls - 1] != 10 { ls -= 1 }
            line_no += count_newlines(data, prev_scan, ls)
            let nl = data.find_byte(10, hit)
            var le = if nl >= 0 { nl } else { dlen }
            if le > ls && data[le - 1] == 13 { le -= 1 }
            let line_s = str.slice(text, ls, le)
            if use_exact || re_line.is_match(line_s) {
                if prev_match_line > 0 && line_no > prev_match_line + 1 {
                    lines.push("--")
                    if lines.len() >= max_per_file { break }
                }
                prev_match_line = line_no
                n += 1
                lines.push(shown + ":" + str.from_i64(line_no) + ":" + clip_line(line_s))
            }
            if nl < 0 { break }
            prev_scan = nl + 1
            line_no += 1
            hit = str.find_from(text, needle, prev_scan)
        }
        if n > 0 {
            local.push(ContentFileOut { idx: i, matches: n, lines: take lines })
        }
    }
    if local.len() > 0 {
        var g = out.get().lock()
        var j: i64 = 0
        while j < local.len() {
            let item = local[j]
            var cp = StrVec.with_capacity(item.lines.len())
            var k: i64 = 0
            while k < item.lines.len() { cp.push(item.lines.get(k)); k += 1 }
            g.get_mut().items.push(ContentFileOut { idx: item.idx, matches: item.matches, lines: take cp })
            j += 1
        }
        g.unlock()
    }
    0
}

fn flush_content_batch(
    e: SearchEnv,
    pattern: str,
    line_pfx: str,
    re_whole: PureRegex,
    re_line: PureRegex,
    has_dollar: bool,
    mut st: GrepState,
    mut batch_abss: StrVec,
    mut batch_showns: StrVec,
) with fs.Read {
    let blen = batch_abss.len()
    if blen == 0 || st.truncated {
        batch_abss.clear()
        batch_showns.clear()
        return
    }
    let use_fast_par = blen >= 16 && !st.multiline && (str.len(st.exact_lit) > 0 || str.len(st.lit_prefix) > 0) &&
                       ((st.mode == MODE_CONTENT && st.before == 0 && st.after == 0) || st.mode == MODE_COUNT)
    if !use_fast_par {
        var j: i64 = 0
        while j < blen && !st.truncated {
            st.search_file(re_whole, re_line, has_dollar, batch_abss.get(j), batch_showns.get(j))
            j += 1
        }
        batch_abss.clear()
        batch_showns.clear()
        return
    }
    let max_per_file = st.offset + st.limit + 1
    let shared_in = Shared.new(ParallelInputs { abss: util.clone_strvec(batch_abss), showns: util.clone_strvec(batch_showns) })
    batch_abss.clear()
    batch_showns.clear()
    let next_idx = Shared.new(AtomicI64.new(0))
    let bout = Shared.new(Mutex.new(ContentBatchHit { items: Vec.new() }))
    let mode = st.mode
    let i1 = shared_in.clone(); let n1 = next_idx.clone(); let o1 = bout.clone(); let c1 = e.cancel.clone_token()
    let p1 = util.str_clone(pattern); let lp1 = util.str_clone(line_pfx); let el1 = util.str_clone(st.exact_lit); let lpx1 = util.str_clone(st.lit_prefix)
    let i2 = shared_in.clone(); let n2 = next_idx.clone(); let o2 = bout.clone(); let c2 = e.cancel.clone_token()
    let p2 = util.str_clone(pattern); let lp2 = util.str_clone(line_pfx); let el2 = util.str_clone(st.exact_lit); let lpx2 = util.str_clone(st.lit_prefix)
    let i3 = shared_in.clone(); let n3 = next_idx.clone(); let o3 = bout.clone(); let c3 = e.cancel.clone_token()
    let p3 = util.str_clone(pattern); let lp3 = util.str_clone(line_pfx); let el3 = util.str_clone(st.exact_lit); let lpx3 = util.str_clone(st.lit_prefix)
    var h1 = thread.spawn(move || grep_content_batch_worker(i1, n1, mode, p1, lp1, el1, lpx1, max_per_file, c1, o1))
    var h2 = thread.spawn(move || grep_content_batch_worker(i2, n2, mode, p2, lp2, el2, lpx2, max_per_file, c2, o2))
    var h3 = thread.spawn(move || grep_content_batch_worker(i3, n3, mode, p3, lp3, el3, lpx3, max_per_file, c3, o3))
    let _ = grep_content_batch_worker(shared_in.clone(), next_idx.clone(), mode, pattern, line_pfx, st.exact_lit, st.lit_prefix, max_per_file, e.cancel.clone_token(), bout.clone())
    let _ = h1.join()
    let _ = h2.join()
    let _ = h3.join()
    if e.cancel.requested() { return }

    // Sort hit indices in ascending file order (preserves exact alphabetical output)
    var g = bout.get().lock()
    let n_hits = g.get().items.len()
    var order = Vec[i64].with_capacity(n_hits)
    var oi: i64 = 0
    while oi < n_hits { order.push(oi); oi += 1 }
    var si: i64 = 1
    while si < n_hits {
        let key = order[si]
        let key_idx = g.get().items[key].idx
        var sj = si - 1
        while sj >= 0 && g.get().items[order[sj]].idx > key_idx {
            order[sj + 1] = order[sj]
            sj -= 1
        }
        order[sj + 1] = key
        si += 1
    }
    var hi: i64 = 0
    while hi < n_hits && !st.truncated {
        let slot = order[hi]
        let item_matches = g.get().items[slot].matches
        let nlines = g.get().items[slot].lines.len()
        if mode == MODE_COUNT {
            st.matched_files += 1
            st.total_matches += item_matches
            st.emit_line(g.get().items[slot].lines.get(0))
        } else {
            var li: i64 = 0
            var any = false
            while li < nlines && !st.truncated {
                let ln = g.get().items[slot].lines.get(li)
                if !str.eq(ln, "--") {
                    if !any { any = true; st.matched_files += 1 }
                    st.total_matches += 1
                }
                st.emit_line(ln)
                li += 1
            }
        }
        hi += 1
    }
    g.unlock()
}

fn grep_files_parallel_worker(
    inp: Shared[ParallelInputs],
    next_idx: Shared[AtomicI64],
    pattern: str,
    whole_pfx: str,
    line_pfx: str,
    exact_lit: str,
    lit_prefix: str,
    multiline: bool,
    has_dollar: bool,
    cancel: scope.CancelToken,
    out: Shared[Mutex[ParallelHit]],
) -> i64 with fs.Read {
    let use_exact = str.len(exact_lit) > 0
    let has_pfx = str.len(lit_prefix) > 0
    let re_whole = if use_exact { regex_pure.compile("a") } else { regex_pure.compile(whole_pfx + pattern) }
    let re_line = if use_exact { regex_pure.compile("a") } else if multiline { regex_pure.compile(whole_pfx + pattern) } else { regex_pure.compile(line_pfx + pattern) }

    var local_files = StrVec.new()
    var local_mtimes = Vec[i64].new()
    let total = inp.get().abss.len()
    while true {
        let i = next_idx.get().fetch_add(1)
        if i >= total { break }
        if (i & 63) == 0 && cancel.requested() { break }
        let abs = inp.get().abss.get(i)
        let head = fs.read_head(abs, HEAD_READ_BYTES)
        let hlen = head.len()
        if hlen == 0 { continue }
        let probe_end = if hlen < 8192 { hlen } else { 8192 }
        let nul = head.find_byte(0, 0)
        if nul >= 0 && nul < probe_end { continue }
        let data = if hlen < HEAD_READ_BYTES {
            take head
        } else {
            let sz = fs.file_size(abs)
            if sz > MAX_FILE_BYTES { continue }
            fs.read_bytes(abs)
        }
        let dlen = data.len()
        if dlen == 0 || dlen > MAX_FILE_BYTES { continue }
        let text = data.to_str()
        if use_exact {
            if str.find(text, exact_lit) >= 0 {
                local_files.push(inp.get().showns.get(i))
                local_mtimes.push(fs.mtime_ns(abs))
            }
            continue
        }
        if has_pfx && str.find(text, lit_prefix) < 0 { continue }
        let has_cr = has_dollar && data.find_byte(13, 0) >= 0
        if !has_cr && !re_whole.is_match(text) { continue }
        if multiline || line_any_match(re_line, data, text) {
            local_files.push(inp.get().showns.get(i))
            local_mtimes.push(fs.mtime_ns(abs))
        }
    }
    if local_files.len() > 0 {
        var g = out.get().lock()
        var j: i64 = 0
        while j < local_files.len() {
            g.get_mut().files.push(local_files.get(j))
            g.get_mut().mtimes.push(local_mtimes[j])
            j += 1
        }
        g.unlock()
    }
    0
}

struct GrepState {
    mode: i64,
    multiline: bool,
    before: i64,
    after: i64,
    offset: i64,
    limit: i64,
    produced: i64,
    truncated: bool,
    matched_files: i64,
    total_matches: i64,
    skipped: i64,
    exact_lit: str,
    lit_prefix: str,
    out: Bytes,
    files: StrVec,
    file_mtimes: Vec[i64],
}

impl GrepState {
    fn emit_line(mut self, line: str) {
        let p = self.produced
        self.produced += 1
        if p < self.offset { return }
        if p >= self.offset + self.limit {
            self.truncated = true
            return
        }
        self.out.push_str(line)
        self.out.push(10)
    }

    fn search_file(mut self, re_whole: PureRegex, re_line: PureRegex, has_dollar: bool, abs: str, shown: str) with fs.Read {
        let head = fs.read_head(abs, HEAD_READ_BYTES)
        let hlen = head.len()
        if hlen == 0 { return }
        let probe_end = if hlen < 8192 { hlen } else { 8192 }
        let nul = head.find_byte(0, 0)
        if nul >= 0 && nul < probe_end { return }
        let data = if hlen < HEAD_READ_BYTES {
            take head
        } else {
            let sz = fs.file_size(abs)
            if sz > MAX_FILE_BYTES { return }
            fs.read_bytes(abs)
        }
        let dlen = data.len()
        if dlen == 0 || dlen > MAX_FILE_BYTES { return }

        let text = data.to_str()
        let use_exact = str.len(self.exact_lit) > 0
        let has_pfx = str.len(self.lit_prefix) > 0

        // Ultra-fast zero-context streaming content path (jumps match-to-match via SIMD str.find_from,
        // completely skipping whole-file regex VM scan!)
        if self.mode == MODE_CONTENT && !self.multiline && self.before == 0 && self.after == 0 && (use_exact || has_pfx) {
            let needle = if use_exact { self.exact_lit } else { self.lit_prefix }
            var hit = str.find(text, needle)
            if hit < 0 { return }
            var line_no: i64 = 1
            var prev_scan: i64 = 0
            var prev_match_line: i64 = 0
            var any = false
            while hit >= 0 && !self.truncated {
                var ls = hit
                while ls > prev_scan && data[ls - 1] != 10 { ls -= 1 }
                line_no += count_newlines(data, prev_scan, ls)
                let nl = data.find_byte(10, hit)
                var le = if nl >= 0 { nl } else { dlen }
                if le > ls && data[le - 1] == 13 { le -= 1 }
                let line_s = str.slice(text, ls, le)
                if use_exact || re_line.is_match(line_s) {
                    if prev_match_line > 0 && line_no > prev_match_line + 1 {
                        self.emit_line("--")
                        if self.truncated { break }
                    }
                    prev_match_line = line_no
                    if !any { any = true; self.matched_files += 1 }
                    self.total_matches += 1
                    self.emit_line(shown + ":" + str.from_i64(line_no) + ":" + clip_line(line_s))
                }
                if nl < 0 { break }
                prev_scan = nl + 1
                line_no += 1
                hit = str.find_from(text, needle, prev_scan)
            }
            return
        }

        if use_exact {
            let first_hit = str.find(text, self.exact_lit)
            if first_hit < 0 { return }
            if self.mode == MODE_FILES {
                self.matched_files += 1
                self.files.push(shown)
                self.file_mtimes.push(fs.mtime_ns(abs))
                return
            }
        } else {
            if has_pfx && str.find(text, self.lit_prefix) < 0 { return }
            // Fast whole-file SIMD prefilter: skips 99% of non-matching files without line splitting!
            let has_cr = has_dollar && data.find_byte(13, 0) >= 0
            if !has_cr && !re_whole.is_match(text) { return }
        }

        if self.mode == MODE_FILES {
            if self.multiline || line_any_match(re_line, data, text) {
                self.matched_files += 1
                self.files.push(shown)
                self.file_mtimes.push(fs.mtime_ns(abs))
            }
            return
        }

        if self.mode == MODE_COUNT {
            var n: i64 = 0
            if use_exact {
                var pos: i64 = 0
                while pos < dlen {
                    let hit = str.find_from(text, self.exact_lit, pos)
                    if hit < 0 { break }
                    n += 1
                    let nl = data.find_byte(10, hit)
                    if nl < 0 { break }
                    pos = nl + 1
                }
            } else if self.multiline {
                n = re_whole.find_all_starts(text).len()
            } else {
                var pos: i64 = 0
                while pos < dlen {
                    let nl = data.find_byte(10, pos)
                    var lend = if nl >= 0 { nl } else { dlen }
                    if lend > pos && data[lend - 1] == 13 { lend -= 1 }
                    if re_line.is_match(str.slice(text, pos, lend)) { n += 1 }
                    if nl < 0 { break }
                    pos = nl + 1
                }
            }
            if n == 0 { return }
            self.matched_files += 1
            self.total_matches += n
            self.emit_line(shown + ":" + str.from_i64(n))
            return
        }

        // Ultra-fast zero-context streaming content path (jumps match-to-match via SIMD str.find_from!)
        let needle = if use_exact { self.exact_lit } else { self.lit_prefix }
        if !self.multiline && self.before == 0 && self.after == 0 && str.len(needle) > 0 {
            var pos: i64 = 0
            var line_no: i64 = 1
            var prev_scan: i64 = 0
            var any = false
            while pos < dlen {
                if self.truncated { break }
                let hit = str.find_from(text, needle, pos)
                if hit < 0 { break }
                // Find line start & end surrounding `hit`
                var ls = hit
                while ls > prev_scan && data[ls - 1] != 10 { ls -= 1 }
                line_no += count_newlines(data, prev_scan, ls)
                let nl = data.find_byte(10, hit)
                var le = if nl >= 0 { nl } else { dlen }
                if le > ls && data[le - 1] == 13 { le -= 1 }
                let line_s = str.slice(text, ls, le)
                if use_exact || re_line.is_match(line_s) {
                    if !any { any = true; self.matched_files += 1 }
                    self.total_matches += 1
                    self.emit_line(shown + ":" + str.from_i64(line_no) + ":" + clip_line(line_s))
                }
                if nl < 0 { break }
                prev_scan = nl + 1
                line_no += 1
                pos = nl + 1
            }
            return
        }

        // General MODE_CONTENT (context lines / multiline / non-prefixed regex)
        var starts = Vec.new()
        starts.push(0)
        var scan: i64 = 0
        while scan < dlen {
            let nl = data.find_byte(10, scan)
            if nl < 0 { break }
            if nl + 1 < dlen { starts.push(nl + 1) }
            scan = nl + 1
        }
        let n_lines = starts.len()
        var hits = Vec.zeroed(n_lines)
        var any = false
        if self.multiline {
            let ms = re_whole.find_all_starts(text)
            let me = re_whole.find_all_ends(text)
            var mi: i64 = 0
            while mi < ms.len() {
                let st_off = ms[mi]
                let en_off = if me[mi] > st_off { me[mi] - 1 } else { me[mi] }
                let first = line_of(starts, st_off)
                let last = line_of(starts, en_off)
                var li = first
                while li <= last { hits[li] = 1; li += 1 }
                any = true
                self.total_matches += 1
                mi += 1
            }
        } else {
            var li: i64 = 0
            while li < n_lines {
                let ls = line_slice(text, starts, li)
                if (use_exact && str.find(ls, self.exact_lit) >= 0) || (!use_exact && re_line.is_match(ls)) {
                    hits[li] = 1
                    any = true
                    self.total_matches += 1
                }
                li += 1
            }
        }
        if !any { return }
        self.matched_files += 1
        var has_last = false
        var last_shown: i64 = 0
        var li: i64 = 0
        while li < n_lines {
            if self.truncated { break }
            if hits[li] == 0 { li += 1; continue }
            let from = if li > self.before { li - self.before } else { 0 }
            var to = li + self.after
            var k = li + 1
            while k < n_lines && k <= to + 1 {
                if hits[k] != 0 && k + self.after > to { to = k + self.after }
                k += 1
            }
            if to >= n_lines { to = n_lines - 1 }
            let begin = if has_last && last_shown + 1 > from { last_shown + 1 } else { from }
            if has_last && begin > last_shown + 1 { self.emit_line("--") }
            var x = begin
            while x <= to {
                if self.truncated { break }
                let lt = clip_line(line_slice(text, starts, x))
                let sep = if hits[x] != 0 { ":" } else { "-" }
                self.emit_line(shown + sep + str.from_i64(x + 1) + sep + lt)
                x += 1
            }
            has_last = true
            last_shown = to
            li = to + 1
        }
    }
}

fn stream_grep_dir(
    e: SearchEnv,
    sm: gate.SensitiveMatcher,
    home: str,
    root_is_cwd: bool,
    abs_dir: str,
    rel_dir: str,
    repo_rel_dir: str,
    mut ignores: glob.IgnoreStack,
    pats: StrVec,
    ci_fs: bool,
    pattern: str,
    line_pfx: str,
    re_whole: PureRegex,
    re_line: PureRegex,
    has_dollar: bool,
    mut st: GrepState,
    mut visited: Vec[i64],
    mut batch_abss: StrVec,
    mut batch_showns: StrVec,
) -> bool with fs.Read {
    if st.truncated { return false }
    let entries = fs.read_dir_entries(abs_dir)
    let n = entries.len()
    if n <= 0 { return true }

    var names = StrVec.with_capacity(n)
    var has_gi = false
    var i: i64 = 0
    while i < n {
        let nm = entries.name(i)
        if !has_gi && str.eq(nm, ".gitignore") { has_gi = true }
        names.push(nm)
        i += 1
    }
    if has_gi {
        ignores.push_file(repo_rel_dir, fs.read_text(util.path_join(abs_dir, ".gitignore")))
    }

    var idx_order = Vec[i64].with_capacity(n)
    i = 0
    while i < n { idx_order.push(i); i += 1 }
    glob.sort_name_indices(names, mut idx_order, 0, n - 1)

    i = 0
    while i < n {
        if st.truncated { break }
        let ei = idx_order[i]
        let name = names.get(ei)
        if str.eq(name, ".git") { i += 1; continue }
        var dt = entries.kind(ei)
        let child_abs = if str.len(abs_dir) == 0 { name } else { abs_dir + "/" + name }
        if dt == fs.ENTRY_OTHER {
            if fs.is_symlink(child_abs) { dt = fs.ENTRY_LINK }
            else if fs.is_dir(child_abs) { dt = fs.ENTRY_DIR }
            else { dt = fs.ENTRY_FILE }
        }
        let is_dir = dt == fs.ENTRY_DIR
        let child_rel = if str.len(rel_dir) == 0 { name } else { rel_dir + "/" + name }
        let child_repo_rel = if str.len(repo_rel_dir) == 0 { name } else { repo_rel_dir + "/" + name }
        if ignores.is_ignored(child_repo_rel, is_dir) { i += 1; continue }
        if is_dir {
            if !stream_grep_dir(e, sm, home, root_is_cwd, child_abs, child_rel, child_repo_rel, mut ignores, pats, ci_fs, pattern, line_pfx, re_whole, re_line, has_dollar, mut st, mut visited, mut batch_abss, mut batch_showns) {
                if has_gi { ignores.pop_file() }
                return false
            }
        } else {
            visited[0] = visited[0] + 1
            if (visited[0] & 255) == 0 && e.cancel.requested() {
                if has_gi { ignores.pop_file() }
                return false
            }
            if filter_accepts(pats, child_rel, ci_fs) {
                if !file_allowed_fast(e, sm, home, child_abs, child_abs, dt) {
                    st.skipped += 1
                } else {
                    let shown = if root_is_cwd { child_rel } else { shown_path(e, child_abs) }
                    if visited[0] <= CONTENT_SEQ_WARMUP {
                        st.search_file(re_whole, re_line, has_dollar, child_abs, shown)
                    } else {
                        batch_abss.push(child_abs)
                        batch_showns.push(shown)
                        if batch_abss.len() >= CONTENT_BATCH_SIZE {
                            flush_content_batch(e, pattern, line_pfx, re_whole, re_line, has_dollar, mut st, mut batch_abss, mut batch_showns)
                        }
                    }
                }
            }
        }
        i += 1
    }
    if has_gi { ignores.pop_file() }
    !e.cancel.requested()
}

fn line_any_match(re_line: PureRegex, data: Bytes, text: str) -> bool {
    var pos: i64 = 0
    let dlen = data.len()
    while pos < dlen {
        let nl = data.find_byte(10, pos)
        var lend = if nl >= 0 { nl } else { dlen }
        if lend > pos && data[lend - 1] == 13 { lend -= 1 }
        if re_line.is_match(str.slice(text, pos, lend)) { return true }
        if nl < 0 { break }
        pos = nl + 1
    }
    false
}

pub fn grep_tool(e: SearchEnv, input_json: str) -> tools.ToolOutput with fs.Read {
    let doc = json.parse(input_json)
    if !doc.is_valid() { return tools.err_out("invalid json") }
    let pattern = json_util.obj_str_or(doc, 0, "pattern", "")
    if str.len(pattern) == 0 { return tools.err_out("pattern is required") }
    let mode_s = json_util.obj_str_or(doc, 0, "output_mode", "files_with_matches")
    let mode = if str.eq(mode_s, "files_with_matches") { MODE_FILES }
               else if str.eq(mode_s, "content") { MODE_CONTENT }
               else if str.eq(mode_s, "count") { MODE_COUNT }
               else { return tools.err_out("output_mode must be files_with_matches, content or count") }
    let ci = json_util.obj_bool_or(doc, 0, "case_insensitive", false)
    let multiline = json_util.obj_bool_or(doc, 0, "multiline", false)

    let exact_lit = extract_exact_literal(pattern, ci)
    let lit_prefix = if str.len(exact_lit) > 0 { exact_lit } else { extract_literal_prefix(pattern, ci) }
    let use_exact = str.len(exact_lit) > 0

    let ctx = clamp_int(json_util.obj_i64_or(doc, 0, "context", 0))
    let before = clamp_int(json_util.obj_i64_or(doc, 0, "before", ctx))
    let after = clamp_int(json_util.obj_i64_or(doc, 0, "after", ctx))
    let offset = clamp_int(json_util.obj_i64_or(doc, 0, "offset", 0))
    var limit = clamp_int(json_util.obj_i64_or(doc, 0, "head_limit", DEFAULT_LIMIT))
    if limit < 1 { limit = 1 }

    // Compile pure-Grace linear-time regexes only when actually needed!
    var whole_pfx = "(?m"
    if ci { whole_pfx = whole_pfx + "i" }
    if multiline { whole_pfx = whole_pfx + "s" }
    whole_pfx = whole_pfx + ")"
    let line_pfx = if ci { "(?i)" } else { "" }
    let skip_whole = use_exact || (mode == MODE_CONTENT && !multiline && before == 0 && after == 0 && str.len(lit_prefix) > 0)
    let re_line = if use_exact { regex_pure.compile("a") } else if multiline { regex_pure.compile(whole_pfx + pattern) } else { regex_pure.compile(line_pfx + pattern) }
    if !use_exact && !re_line.is_valid() {
        return tools.err_out("invalid regular expression: " + re_line.error_msg())
    }
    let re_whole = if skip_whole { regex_pure.compile("a") } else { regex_pure.compile(whole_pfx + pattern) }
    if !skip_whole && !re_whole.is_valid() {
        return tools.err_out("invalid regular expression: " + re_whole.error_msg())
    }

    var pats = StrVec.new()
    let gp = json_util.obj_str_or(doc, 0, "glob", "")
    if str.len(gp) > 0 { pats.push(gp) }
    let tp = json_util.obj_str_or(doc, 0, "type", "")
    if str.len(tp) > 0 {
        let tg = type_glob(tp)
        if str.len(tg) == 0 { return tools.err_out("unknown file type \"" + tp + "\"; use glob instead") }
        pats.push(tg)
    }

    let path_arg = json_util.obj_str_or(doc, 0, "path", ".")
    let target = util.canonical_path(e.env, e.cwd, path_arg)
    if !fs.exists(target) { return tools.err_out("cannot search " + path_arg + ": FileNotFound") }

    let has_dollar = str.find(pattern, "$") >= 0
    var st = GrepState {
        mode: mode, multiline: multiline, before: before, after: after,
        offset: offset, limit: limit, produced: 0, truncated: false,
        matched_files: 0, total_matches: 0, skipped: 0,
        exact_lit: exact_lit, lit_prefix: lit_prefix,
        out: Bytes.with_capacity(1024), files: StrVec.new(), file_mtimes: Vec.new(),
    }

    let sm = gate.new_sensitive_matcher(e.env)
    let home = sm.home
    if !fs.is_dir(target) {
        st.search_file(re_whole, re_line, has_dollar, target, shown_path(e, target))
    } else if mode != MODE_FILES {
        // Streaming ordered-batch parallel walk: stops traversing as soon as head_limit is reached!
        var ir = glob.init_ignores(target)
        let root_is_cwd = str.eq(ir.root_norm, e.cwd)
        var visited = Vec[i64].zeroed(1)
        var batch_abss = StrVec.with_capacity(CONTENT_BATCH_SIZE)
        var batch_showns = StrVec.with_capacity(CONTENT_BATCH_SIZE)
        let ok = stream_grep_dir(e, sm, home, root_is_cwd, ir.root_norm, "", ir.root_prefix, mut ir.ignores, pats, is_ci_fs(), pattern, line_pfx, re_whole, re_line, has_dollar, mut st, mut visited, mut batch_abss, mut batch_showns)
        if !st.truncated && !e.cancel.requested() {
            flush_content_batch(e, pattern, line_pfx, re_whole, re_line, has_dollar, mut st, mut batch_abss, mut batch_showns)
        }
        if (!ok && !st.truncated && e.cancel.requested()) || e.cancel.requested() {
            return tools.err_out("[cancelled]")
        }
    } else {
        // MODE_FILES: unsorted walk + 6-worker zero-clone parallel scan for large repos!
        let walked = glob.walk_files_unsorted(target)
        let target_is_cwd = str.eq(util.trim_end_chars(target, "/"), e.cwd)
        let ci_fs = is_ci_fs()
        var filt_abss = StrVec.with_capacity(walked.abss.len())
        var filt_showns = StrVec.with_capacity(walked.abss.len())
        var i: i64 = 0
        while i < walked.rels.len() {
            if (i & 255) == 0 && e.cancel.requested() { return tools.err_out("[cancelled]") }
            let rel = walked.rels.get(i)
            if !filter_accepts(pats, rel, ci_fs) { i += 1; continue }
            let abs = walked.abss.get(i)
            if !file_allowed_fast(e, sm, home, abs, abs, walked.kinds[i]) { st.skipped += 1; i += 1; continue }
            filt_abss.push(abs)
            filt_showns.push(if target_is_cwd { rel } else { shown_path(e, abs) })
            i += 1
        }
        if filt_abss.len() >= 24 {
            let shared_in = Shared.new(ParallelInputs { abss: take filt_abss, showns: take filt_showns })
            let next_idx = Shared.new(AtomicI64.new(0))
            let phit = Shared.new(Mutex.new(ParallelHit { files: StrVec.new(), mtimes: Vec.new() }))
            let i1 = shared_in.clone(); let n1 = next_idx.clone(); let o1 = phit.clone(); let c1 = e.cancel.clone_token()
            let p1 = util.str_clone(pattern); let wp1 = util.str_clone(whole_pfx); let lp1 = util.str_clone(line_pfx); let el1 = util.str_clone(exact_lit); let lpx1 = util.str_clone(lit_prefix)
            let i2 = shared_in.clone(); let n2 = next_idx.clone(); let o2 = phit.clone(); let c2 = e.cancel.clone_token()
            let p2 = util.str_clone(pattern); let wp2 = util.str_clone(whole_pfx); let lp2 = util.str_clone(line_pfx); let el2 = util.str_clone(exact_lit); let lpx2 = util.str_clone(lit_prefix)
            let i3 = shared_in.clone(); let n3 = next_idx.clone(); let o3 = phit.clone(); let c3 = e.cancel.clone_token()
            let p3 = util.str_clone(pattern); let wp3 = util.str_clone(whole_pfx); let lp3 = util.str_clone(line_pfx); let el3 = util.str_clone(exact_lit); let lpx3 = util.str_clone(lit_prefix)
            let i4 = shared_in.clone(); let n4 = next_idx.clone(); let o4 = phit.clone(); let c4 = e.cancel.clone_token()
            let p4 = util.str_clone(pattern); let wp4 = util.str_clone(whole_pfx); let lp4 = util.str_clone(line_pfx); let el4 = util.str_clone(exact_lit); let lpx4 = util.str_clone(lit_prefix)
            let i5 = shared_in.clone(); let n5 = next_idx.clone(); let o5 = phit.clone(); let c5 = e.cancel.clone_token()
            let p5 = util.str_clone(pattern); let wp5 = util.str_clone(whole_pfx); let lp5 = util.str_clone(line_pfx); let el5 = util.str_clone(exact_lit); let lpx5 = util.str_clone(lit_prefix)
            var h1 = thread.spawn(move || grep_files_parallel_worker(i1, n1, p1, wp1, lp1, el1, lpx1, multiline, has_dollar, c1, o1))
            var h2 = thread.spawn(move || grep_files_parallel_worker(i2, n2, p2, wp2, lp2, el2, lpx2, multiline, has_dollar, c2, o2))
            var h3 = thread.spawn(move || grep_files_parallel_worker(i3, n3, p3, wp3, lp3, el3, lpx3, multiline, has_dollar, c3, o3))
            var h4 = thread.spawn(move || grep_files_parallel_worker(i4, n4, p4, wp4, lp4, el4, lpx4, multiline, has_dollar, c4, o4))
            var h5 = thread.spawn(move || grep_files_parallel_worker(i5, n5, p5, wp5, lp5, el5, lpx5, multiline, has_dollar, c5, o5))
            // Main thread works as worker #6!
            let _ = grep_files_parallel_worker(shared_in.clone(), next_idx.clone(), pattern, whole_pfx, line_pfx, exact_lit, lit_prefix, multiline, has_dollar, e.cancel.clone_token(), phit.clone())
            let _ = h1.join()
            let _ = h2.join()
            let _ = h3.join()
            let _ = h4.join()
            let _ = h5.join()
            if e.cancel.requested() { return tools.err_out("[cancelled]") }
            var g = phit.get().lock()
            var hi: i64 = 0
            while hi < g.get().files.len() {
                st.files.push(g.get().files.get(hi))
                st.file_mtimes.push(g.get().mtimes[hi])
                st.matched_files += 1
                hi += 1
            }
            g.unlock()
        } else {
            var j: i64 = 0
            while j < filt_abss.len() {
                st.search_file(re_whole, re_line, has_dollar, filt_abss.get(j), filt_showns.get(j))
                j += 1
            }
        }
    }

    if mode == MODE_FILES {
        sort_files_newest(mut st.files, mut st.file_mtimes)
        var fi: i64 = 0
        while fi < st.files.len() {
            st.emit_line(st.files.get(fi))
            fi += 1
        }
    }
    let note = policy_note(st.skipped)
    if st.matched_files == 0 {
        return tools.ok_out(if str.len(note) > 0 { "No matches found\n" + note } else { "No matches found" })
    }
    if st.truncated {
        let unit = if mode == MODE_CONTENT { "lines" } else { "entries" }
        st.out.push_str("[output truncated at " + str.from_i64(st.limit) + " " + unit + "; use offset/head_limit or narrow the search]\n")
    } else if mode == MODE_COUNT {
        st.out.push_str("[" + str.from_i64(st.total_matches) + " matching lines in " + str.from_i64(st.matched_files) + " files]\n")
    }
    if str.len(note) > 0 { st.out.push_str(note) }
    tools.ok_out(st.out.to_str())
}

test "search glob and grep tools" {
    let tmp = fs.make_temp_dir("oi_search_test_")
    defer { let _ = fs.remove_all(tmp) }
    let _ = fs.mkdir_all(tmp + "/src/sub")
    let _ = fs.mkdir_all(tmp + "/ignored")
    let _ = fs.write_text(tmp + "/src/a.zig", "const x = 1;\nfn foo() void {}\n// TODO: later\n")
    let _ = fs.write_text(tmp + "/src/sub/b.zig", "fn bar() void {}\nfn foo2() void {}\n")
    let _ = fs.write_text(tmp + "/notes.md", "foo in prose\n")
    var bin = Bytes.from_str("foo")
    bin.push(0)
    bin.push(1)
    let _ = fs.write_bytes(tmp + "/bin.dat", bin)
    let _ = fs.write_text(tmp + "/.gitignore", "ignored/\n")
    let _ = fs.write_text(tmp + "/ignored/c.zig", "fn foo() void {}\n")

    let pool = scope.ScopePool.new()
    let cancel = scope.CancelToken.new(pool.kernel_cancel.clone())
    let e = SearchEnv { env: Dict.new(), cwd: tmp, real_cwd: util.canonical_path(Dict.new(), "/", tmp), cancel: cancel, perms: rules.RuleSet.new(), tool: "glob" }

    let g = glob_tool(e, "{\"pattern\":\"**/*.zig\"}")
    assert(str.find(g.content, "src/a.zig") >= 0 && str.find(g.content, "src/sub/b.zig") >= 0 && str.find(g.content, "ignored") < 0)
    let g2 = glob_tool(e, "{\"pattern\":\"src/*.zig\"}")
    assert(str.eq(g2.content, "src/a.zig\n"))

    let e2 = SearchEnv { env: Dict.new(), cwd: tmp, real_cwd: util.canonical_path(Dict.new(), "/", tmp), cancel: e.cancel.clone_token(), perms: rules.RuleSet.new(), tool: "grep" }
    let files = grep_tool(e2, "{\"pattern\":\"fn foo\"}")
    assert(str.find(files.content, "src/a.zig") >= 0 && str.find(files.content, "src/sub/b.zig") >= 0)
    assert(str.find(files.content, "bin.dat") < 0 && str.find(files.content, "ignored") < 0)

    let content = grep_tool(e2, "{\"pattern\":\"TODO\",\"output_mode\":\"content\",\"context\":1}")
    assert(str.eq(content.content, "src/a.zig-2-fn foo() void {}\nsrc/a.zig:3:// TODO: later\n"))

    let counted = grep_tool(e2, "{\"pattern\":\"^fn \\\\w+\",\"output_mode\":\"count\",\"type\":\"zig\"}")
    assert(str.find(counted.content, "src/sub/b.zig:2") >= 0)

    let none = grep_tool(e2, "{\"pattern\":\"zzz_nothing\"}")
    assert(str.eq(none.content, "No matches found"))
    let bad = grep_tool(e2, "{\"pattern\":\"(\"}")
    assert(bad.is_error)
}
