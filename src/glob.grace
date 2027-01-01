//! Shell-style glob matching, gitignore(5) rule evaluation, and a high-speed
//! zero-stat (`d_type`) gitignore-aware directory walker.

use std.str
use std.fs
use util

pub struct MatchOptions {
    pub case_insensitive: bool,
    pub braces: bool,
}

pub fn default_opts() -> MatchOptions {
    MatchOptions { case_insensitive: false, braces: true }
}

/// Shell-style glob match on '/'-separated relative paths:
/// `*`, `?`, `**` (whole segments), `[abc]`/`[!a-z]`, `{a,b}` (nestable), `\` escapes.
pub fn glob_match(pattern: str, path: str) -> bool {
    match_opts(pattern, path, default_opts())
}

fn ends_with_ci(s: str, suffix: str) -> bool {
    let sl = str.len(s)
    let sufl = str.len(suffix)
    if sl < sufl { return false }
    let off = sl - sufl
    var i: i64 = 0
    while i < sufl {
        if !eq_byte(str.byte_at(s, off + i), str.byte_at(suffix, i), true) { return false }
        i += 1
    }
    true
}

/// Checks if `pattern` is `**/*<literal>` (no glob meta or `/` in `<literal>`).
/// Returns `<literal>` or `""`.
pub fn fast_any_suffix(pattern: str) -> str {
    if !str.starts_with(pattern, "**/*") { return "" }
    let tail = str.slice(pattern, 4, str.len(pattern))
    if str.len(tail) == 0 || str.find(tail, "/") >= 0 || has_meta(tail) { return "" }
    tail
}

pub fn match_opts(pattern: str, path: str, opts: MatchOptions) -> bool {
    // O(1) fast path for `**/*<literal>` (e.g. `**/*.grace`, `**/*.zig`)
    if str.starts_with(pattern, "**/*") {
        let tail = str.slice(pattern, 4, str.len(pattern))
        if str.len(tail) > 0 && str.find(tail, "/") < 0 && !has_meta(tail) {
            return if opts.case_insensitive { ends_with_ci(path, tail) } else { str.ends_with(path, tail) }
        }
    }
    match_from(pattern, 0, path, 0, opts)
}

/// True when `pattern` contains glob metacharacters.
pub fn has_meta(pattern: str) -> bool {
    let n = str.len(pattern)
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(pattern, i)
        if c == 42 || c == 63 || c == 92 { return true } // * ? \
        if c == 91 && class_end(pattern, i) >= 0 { return true } // [
        if c == 123 { // {
            let b = brace_end(pattern, i)
            if b >= 0 && brace_has_comma(pattern, i, b) { return true }
        }
        i += 1
    }
    false
}

fn eq_byte(a: i64, b: i64, ci: bool) -> bool {
    if a == b { return true }
    if !ci { return false }
    let la = if a >= 65 && a <= 90 { a + 32 } else { a }
    let lb = if b >= 65 && b <= 90 { b + 32 } else { b }
    la == lb
}

fn class_end(s: str, i: i64) -> i64 {
    let n = str.len(s)
    var j = i + 1
    if j < n && (str.byte_at(s, j) == 33 || str.byte_at(s, j) == 94) { j += 1 } // ! ^
    if j < n && str.byte_at(s, j) == 93 { j += 1 } // ]
    while j < n {
        let c = str.byte_at(s, j)
        if c == 92 { j += 2; continue }
        if c == 93 { return j }
        j += 1
    }
    -1
}

fn class_match(body: str, ch: i64, ci: bool) -> bool {
    let n = str.len(body)
    var k: i64 = 0
    var negated = false
    if n > 0 && (str.byte_at(body, 0) == 33 || str.byte_at(body, 0) == 94) {
        negated = true
        k = 1
    }
    let ch_lo = if ch >= 65 && ch <= 90 { ch + 32 } else { ch }
    let ch_hi = if ch >= 97 && ch <= 122 { ch - 32 } else { ch }
    var hit = false
    while k < n {
        var lo = str.byte_at(body, k)
        if lo == 92 && k + 1 < n { k += 1; lo = str.byte_at(body, k) }
        k += 1
        var hi = lo
        if k + 1 < n && str.byte_at(body, k) == 45 {
            k += 1
            hi = str.byte_at(body, k)
            if hi == 92 && k + 1 < n { k += 1; hi = str.byte_at(body, k) }
            k += 1
        }
        if (lo <= ch && ch <= hi) || (ci && ((lo <= ch_lo && ch_lo <= hi) || (lo <= ch_hi && ch_hi <= hi))) {
            hit = true
        }
    }
    hit != negated
}

fn brace_end(s: str, i: i64) -> i64 {
    let n = str.len(s)
    var depth: i64 = 1
    var j = i + 1
    while j < n {
        let c = str.byte_at(s, j)
        if c == 92 { j += 2; continue }
        if c == 91 {
            let e = class_end(s, j)
            if e >= 0 { j = e + 1; continue }
        }
        if c == 123 { depth += 1 }
        else if c == 125 {
            depth -= 1
            if depth == 0 { return j }
        }
        j += 1
    }
    -1
}

fn brace_has_comma(s: str, open: i64, close: i64) -> bool {
    var depth: i64 = 0
    var j = open + 1
    while j < close {
        let c = str.byte_at(s, j)
        if c == 92 { j += 2; continue }
        if c == 91 {
            let e = class_end(s, j)
            if e >= 0 { j = e + 1; continue }
        }
        if c == 123 { depth += 1 }
        else if c == 125 { if depth > 0 { depth -= 1 } }
        else if c == 44 && depth == 0 { return true }
        j += 1
    }
    false
}

fn split_brace_alts(body: str) -> StrVec {
    var out = StrVec.new()
    let n = str.len(body)
    var depth: i64 = 0
    var start: i64 = 0
    var j: i64 = 0
    while j < n {
        let c = str.byte_at(body, j)
        if c == 92 { j += 2; continue }
        if c == 91 {
            let e = class_end(body, j)
            if e >= 0 { j = e + 1; continue }
        }
        if c == 123 { depth += 1 }
        else if c == 125 { if depth > 0 { depth -= 1 } }
        else if c == 44 && depth == 0 {
            out.push(str.slice(body, start, j))
            start = j + 1
        }
        j += 1
    }
    out.push(str.slice(body, start, n))
    out
}

fn match_from(pat: str, pi0: i64, path: str, si0: i64, opts: MatchOptions) -> bool {
    let plen = str.len(pat)
    let slen = str.len(path)
    var pi = pi0
    var si = si0
    while true {
        if pi >= plen { return si == slen }
        let c = str.byte_at(pat, pi)
        if c == 42 { // *
            var j = pi
            while j < plen && str.byte_at(pat, j) == 42 { j += 1 }
            let seg_start = si == 0 || str.byte_at(path, si - 1) == 47
            if j - pi >= 2 && seg_start {
                if j >= plen { return true } // trailing **
                if str.byte_at(pat, j) == 47 {
                    let rest = j + 1
                    if match_from(pat, rest, path, si, opts) { return true }
                    var k = si
                    while k < slen {
                        if str.byte_at(path, k) == 47 && match_from(pat, rest, path, k + 1, opts) {
                            return true
                        }
                        k += 1
                    }
                    return false
                }
            }
            if j >= plen {
                var k = si
                while k < slen {
                    if str.byte_at(path, k) == 47 { return false }
                    k += 1
                }
                return true
            }
            var k = si
            while true {
                if match_from(pat, j, path, k, opts) { return true }
                if k == slen || str.byte_at(path, k) == 47 { return false }
                k += 1
            }
        } else if c == 63 { // ?
            if si == slen || str.byte_at(path, si) == 47 { return false }
            si += 1
            pi += 1
        } else if c == 91 { // [
            let end = class_end(pat, pi)
            if end >= 0 {
                if si == slen || str.byte_at(path, si) == 47 { return false }
                if !class_match(str.slice(pat, pi + 1, end), str.byte_at(path, si), opts.case_insensitive) {
                    return false
                }
                si += 1
                pi = end + 1
            } else {
                if si == slen || !eq_byte(91, str.byte_at(path, si), opts.case_insensitive) { return false }
                si += 1
                pi += 1
            }
        } else if c == 123 && opts.braces { // {
            let end = brace_end(pat, pi)
            if end >= 0 && brace_has_comma(pat, pi, end) {
                let tail = str.slice(pat, end + 1, plen)
                let alts = split_brace_alts(str.slice(pat, pi + 1, end))
                var ai: i64 = 0
                while ai < alts.len() {
                    let expanded = alts.get(ai) + tail
                    if match_from(expanded, 0, path, si, opts) { return true }
                    ai += 1
                }
                return false
            }
            if si == slen || !eq_byte(123, str.byte_at(path, si), opts.case_insensitive) { return false }
            si += 1
            pi += 1
        } else if c == 92 { // \
            let lit = if pi + 1 < plen { str.byte_at(pat, pi + 1) } else { 92 }
            let adv = if pi + 1 < plen { 2 } else { 1 }
            if si == slen || !eq_byte(lit, str.byte_at(path, si), opts.case_insensitive) { return false }
            si += 1
            pi += adv
        } else {
            if si == slen || !eq_byte(c, str.byte_at(path, si), opts.case_insensitive) { return false }
            si += 1
            pi += 1
        }
    }
    false
}

/// Simple `*`-only wildcard match (for tool allowlists like `mcp__github__*`).
pub fn star_match(pat: str, name: str) -> bool {
    let plen = str.len(pat)
    let slen = str.len(name)
    var pi: i64 = 0
    var si: i64 = 0
    var star_pi: i64 = -1
    var star_si: i64 = 0
    while si < slen {
        if pi < plen && str.byte_at(pat, pi) == 42 {
            while pi < plen && str.byte_at(pat, pi) == 42 { pi += 1 }
            star_pi = pi
            star_si = si
        } else if pi < plen && str.byte_at(pat, pi) == str.byte_at(name, si) {
            pi += 1
            si += 1
        } else if star_pi >= 0 {
            star_si += 1
            si = star_si
            pi = star_pi
        } else {
            return false
        }
    }
    while pi < plen && str.byte_at(pat, pi) == 42 { pi += 1 }
    pi == plen
}

// ---- gitignore(5) ----------------------------------------------------------

pub const VERDICT_NONE: i64    = 0
pub const VERDICT_IGNORE: i64  = 1
pub const VERDICT_INCLUDE: i64 = 2

const IGN_LITERAL: i64 = 0
const IGN_SUFFIX: i64  = 1
const IGN_GLOB: i64    = 2

pub struct IgnoreStack {
    pub bases: StrVec,
    pub patterns: StrVec,
    pub match_strs: StrVec,
    pub prefixes: StrVec,
    pub kinds: Vec[i64],
    // bit 0 = negate, bit 1 = dir_only, bit 2 = anchored
    pub flags: Vec[i64],
    pub file_starts: Vec[i64],
}

fn literal_prefix_before_meta(pat: str) -> str {
    let n = str.len(pat)
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(pat, i)
        if c == 42 || c == 63 || c == 91 || c == 92 { break } // * ? [ \
        i += 1
    }
    if i > 0 { str.slice(pat, 0, i) } else { "" }
}

impl IgnoreStack {
    pub fn new() -> IgnoreStack {
        IgnoreStack {
            bases: StrVec.new(),
            patterns: StrVec.new(),
            match_strs: StrVec.new(),
            prefixes: StrVec.new(),
            kinds: Vec.new(),
            flags: Vec.new(),
            file_starts: Vec.new(),
        }
    }

    pub fn push_file(mut self, base_rel_dir: str, text: str) {
        self.file_starts.push(self.patterns.len())
        var base = util.trim_start_chars(util.trim_end_chars(base_rel_dir, "/"), "/")
        if str.eq(base, ".") { base = "" }
        let lines = str.split(text, "\n")
        var i: i64 = 0
        while i < lines.len() {
            var line = util.trim_end_chars(lines.get(i), "\r")
            let n = str.len(line)
            if n == 0 || str.byte_at(line, 0) == 35 { i += 1; continue }
            // Strip unescaped trailing spaces
            var end = n
            while end > 0 && str.byte_at(line, end - 1) == 32 {
                var bs: i64 = 0
                while end - 2 - bs >= 0 && str.byte_at(line, end - 2 - bs) == 92 { bs += 1 }
                if (bs % 2) == 1 { break }
                end -= 1
            }
            line = str.slice(line, 0, end)
            if str.len(line) == 0 { i += 1; continue }
            var fl: i64 = 0
            if str.byte_at(line, 0) == 33 { // !
                fl = fl | 1
                line = str.slice(line, 1, str.len(line))
            }
            if str.len(line) > 0 && str.byte_at(line, str.len(line) - 1) == 47 { // /
                fl = fl | 2
                line = str.slice(line, 0, str.len(line) - 1)
            }
            if str.contains(line, "/") { fl = fl | 4 }
            if str.len(line) > 0 && str.byte_at(line, 0) == 47 {
                line = str.slice(line, 1, str.len(line))
            }
            if str.len(line) > 0 {
                var rk = IGN_GLOB
                var ms = line
                if !has_meta(line) {
                    rk = IGN_LITERAL
                } else if str.len(line) >= 2 && str.byte_at(line, 0) == 42 {
                    let rest = str.slice(line, 1, str.len(line))
                    if !has_meta(rest) && str.find(rest, "/") < 0 {
                        rk = IGN_SUFFIX
                        ms = rest
                    }
                }
                self.bases.push(base)
                self.patterns.push(line)
                self.match_strs.push(ms)
                self.prefixes.push(if rk == IGN_GLOB { literal_prefix_before_meta(line) } else { "" })
                self.kinds.push(rk)
                self.flags.push(fl)
            }
            i += 1
        }
    }

    pub fn pop_file(mut self) {
        if self.file_starts.len() == 0 { return }
        let start = self.file_starts.pop()
        while self.patterns.len() > start {
            let _ = self.bases.pop()
            let _ = self.patterns.pop()
            let _ = self.match_strs.pop()
            let _ = self.prefixes.pop()
            let _ = self.kinds.pop()
            let _ = self.flags.pop()
        }
    }

    pub fn check_single(self, path: str, is_dir: bool) -> i64 {
        let nrules = self.patterns.len()
        if nrules == 0 { return VERDICT_NONE }
        let opts = MatchOptions { case_insensitive: false, braces: false }
        let plen = str.len(path)
        let slash = str.rfind(path, "/")
        let base_off = if slash >= 0 { slash + 1 } else { 0 }
        var i = nrules - 1
        while i >= 0 {
            let fl = self.flags[i]
            if (fl & 2) != 0 && !is_dir { i -= 1; continue }
            let base = self.bases.get(i)
            let blen = str.len(base)
            let anchored = (fl & 4) != 0
            var subj_off = base_off
            if blen > 0 {
                if plen > blen && str.byte_at(path, blen) == 47 && str.starts_with(path, base) {
                    if anchored { subj_off = blen + 1 }
                } else {
                    i -= 1
                    continue
                }
            } else if anchored {
                subj_off = 0
            }
            let slen = plen - subj_off
            if slen <= 0 { i -= 1; continue }
            let rk = self.kinds[i]
            var hit = false
            if rk == IGN_LITERAL {
                let m = self.match_strs.get(i)
                hit = slen == str.len(m) && str.ends_with(path, m)
            } else if rk == IGN_SUFFIX {
                let m = self.match_strs.get(i)
                hit = slen >= str.len(m) && str.ends_with(path, m)
            } else {
                let pfx = self.prefixes.get(i)
                let pfx_len = str.len(pfx)
                var pfx_ok = pfx_len == 0
                if !pfx_ok && slen >= pfx_len {
                    pfx_ok = true
                    var pi: i64 = 0
                    while pi < pfx_len {
                        if str.byte_at(path, subj_off + pi) != str.byte_at(pfx, pi) {
                            pfx_ok = false
                            break
                        }
                        pi += 1
                    }
                }
                if pfx_ok {
                    hit = match_from(self.patterns.get(i), 0, path, subj_off, opts)
                }
            }
            if hit {
                return if (fl & 1) != 0 { VERDICT_INCLUDE } else { VERDICT_IGNORE }
            }
            i -= 1
        }
        VERDICT_NONE
    }

    pub fn is_ignored(self, path: str, is_dir: bool) -> bool {
        self.check_single(path, is_dir) == VERDICT_IGNORE
    }
}

// ---- Zero-stat gitignore-aware directory walker ----------------------------

pub struct WalkResult {
    pub rels: StrVec,
    pub abss: StrVec,
    pub kinds: Vec[i64], // fs.DT_REG, fs.DT_LNK, etc.
}

pub struct IgnoreRoot {
    pub root_norm: str,
    pub root_prefix: str,
    pub ignores: IgnoreStack,
}

pub fn init_ignores(root: str) -> IgnoreRoot with fs.Read {
    var ignores = IgnoreStack.new()
    var ancestors = StrVec.new()
    var cur = util.resolve_path(root, ".")
    var repo_root = ""
    while true {
        if fs.exists(util.path_join(cur, ".git")) {
            repo_root = cur
            break
        }
        let parent = util.dirname(cur)
        if str.eq(parent, cur) { break }
        ancestors.push(cur)
        cur = parent
    }
    if str.len(repo_root) > 0 {
        let exclude_path = util.path_join3(repo_root, ".git", "info/exclude")
        if fs.exists(exclude_path) {
            ignores.push_file("", fs.read_text(exclude_path))
        }
        let root_gi = util.path_join(repo_root, ".gitignore")
        if fs.exists(root_gi) {
            ignores.push_file("", fs.read_text(root_gi))
        }
    }
    var ai = ancestors.len() - 1
    while ai >= 0 {
        let dir = ancestors.get(ai)
        if !str.eq(dir, root) {
            let gi = util.path_join(dir, ".gitignore")
            if fs.exists(gi) {
                ignores.push_file("", fs.read_text(gi))
            }
        }
        ai -= 1
    }
    let root_norm = util.trim_end_chars(root, "/")
    let root_prefix = if str.len(repo_root) > 0 && str.starts_with(root_norm, repo_root) && str.len(root_norm) > str.len(repo_root) {
        str.slice(root_norm, str.len(repo_root) + 1, str.len(root_norm))
    } else {
        ""
    }
    IgnoreRoot { root_norm: root_norm, root_prefix: root_prefix, ignores: ignores }
}

/// Walks `root` collecting non-ignored files using zero-stat `fs.read_dir_entries`.
/// Always skips `.git` directories and honours `.git/info/exclude` + ancestor/local `.gitignore`.
pub fn walk_files(root: str) -> WalkResult with fs.Read {
    walk_files_ex(root, true)
}

/// Faster unsorted walk for callers that re-sort results (e.g. `glob`, `grep files_with_matches`).
pub fn walk_files_unsorted(root: str) -> WalkResult with fs.Read {
    walk_files_ex(root, false)
}

/// Ultra-fast unsorted walk that skips non-matching files before allocating paths or checking gitignore.
pub fn walk_files_unsorted_suffix(root: str, suffix: str) -> WalkResult with fs.Read {
    var rels = StrVec.new()
    var abss = StrVec.new()
    var kinds = Vec.new()
    var ir = init_ignores(root)
    walk_dir_rec_unsorted(ir.root_norm, "", ir.root_prefix, suffix, mut ir.ignores, mut rels, mut abss, mut kinds)
    WalkResult { rels: rels, abss: abss, kinds: kinds }
}

pub fn walk_files_ex(root: str, sorted: bool) -> WalkResult with fs.Read {
    var rels = StrVec.new()
    var abss = StrVec.new()
    var kinds = Vec.new()
    var ir = init_ignores(root)
    if !sorted {
        walk_dir_rec_unsorted(ir.root_norm, "", ir.root_prefix, "", mut ir.ignores, mut rels, mut abss, mut kinds)
    } else {
        walk_dir_rec(ir.root_norm, "", ir.root_prefix, true, mut ir.ignores, mut rels, mut abss, mut kinds)
    }
    WalkResult { rels: rels, abss: abss, kinds: kinds }
}

fn walk_dir_rec_unsorted(
    abs_dir: str,
    rel_dir: str,
    repo_rel_dir: str,
    suffix: str,
    mut ignores: IgnoreStack,
    mut rels: StrVec,
    mut abss: StrVec,
    mut kinds: Vec[i64],
) with fs.Read {
    let entries = fs.read_dir_entries(abs_dir)
    let n = entries.len()
    if n <= 0 { return }
    let has_suf = str.len(suffix) > 0

    var has_gi = false
    var i: i64 = 0
    while i < n {
        if str.eq(entries.name(i), ".gitignore") { has_gi = true; break }
        i += 1
    }
    if has_gi {
        let gi_path = abs_dir + "/.gitignore"
        ignores.push_file(repo_rel_dir, fs.read_text(gi_path))
    }

    let abs_pfx = if str.len(abs_dir) == 0 { str.slice("", 0, 0) } else { abs_dir + "/" }
    let rel_pfx = if str.len(rel_dir) == 0 { str.slice("", 0, 0) } else { rel_dir + "/" }
    let same_rel = str.eq(rel_dir, repo_rel_dir)
    let repo_pfx = if same_rel || str.len(repo_rel_dir) == 0 { str.slice("", 0, 0) } else { repo_rel_dir + "/" }

    i = 0
    while i < n {
        let name = entries.name(i)
        if str.eq(name, ".git") { i += 1; continue }
        var dt = entries.kind(i)
        if has_suf && dt != fs.ENTRY_DIR && dt != fs.ENTRY_OTHER && !str.ends_with(name, suffix) {
            i += 1
            continue
        }
        let child_abs = abs_pfx + name
        if dt == fs.ENTRY_OTHER {
            if fs.is_symlink(child_abs) { dt = fs.ENTRY_LINK }
            else if fs.is_dir(child_abs) { dt = fs.ENTRY_DIR }
            else { dt = fs.ENTRY_FILE }
            if has_suf && dt != fs.ENTRY_DIR && !str.ends_with(name, suffix) {
                i += 1
                continue
            }
        }
        let is_dir = dt == fs.ENTRY_DIR
        let child_rel = rel_pfx + name
        if same_rel {
            if ignores.is_ignored(child_rel, is_dir) { i += 1; continue }
            if is_dir {
                walk_dir_rec_unsorted(child_abs, child_rel, child_rel, suffix, mut ignores, mut rels, mut abss, mut kinds)
            } else {
                rels.push(child_rel)
                abss.push(child_abs)
                kinds.push(dt)
            }
        } else {
            let child_repo_rel = repo_pfx + name
            if ignores.is_ignored(child_repo_rel, is_dir) { i += 1; continue }
            if is_dir {
                walk_dir_rec_unsorted(child_abs, child_rel, child_repo_rel, suffix, mut ignores, mut rels, mut abss, mut kinds)
            } else {
                rels.push(child_rel)
                abss.push(child_abs)
                kinds.push(dt)
            }
        }
        i += 1
    }
    if has_gi { ignores.pop_file() }
}

fn walk_dir_rec(
    abs_dir: str,
    rel_dir: str,
    repo_rel_dir: str,
    sorted: bool,
    mut ignores: IgnoreStack,
    mut rels: StrVec,
    mut abss: StrVec,
    mut kinds: Vec[i64],
) with fs.Read {
    let entries = fs.read_dir_entries(abs_dir)
    let n = entries.len()
    if n <= 0 { return }

    // Fast unsorted path avoids allocating names/idx_order buffers per directory.
    var has_gi = false
    var i: i64 = 0
    while i < n {
        if str.eq(entries.name(i), ".gitignore") { has_gi = true; break }
        i += 1
    }
    if has_gi {
        let gi_path = abs_dir + "/.gitignore"
        ignores.push_file(repo_rel_dir, fs.read_text(gi_path))
    }

    let abs_pfx = if str.len(abs_dir) == 0 { str.slice("", 0, 0) } else { abs_dir + "/" }
    let rel_pfx = if str.len(rel_dir) == 0 { str.slice("", 0, 0) } else { rel_dir + "/" }
    let same_rel = str.eq(rel_dir, repo_rel_dir)
    let repo_pfx = if same_rel || str.len(repo_rel_dir) == 0 { str.slice("", 0, 0) } else { repo_rel_dir + "/" }

    if !sorted {
        i = 0
        while i < n {
            let name = entries.name(i)
            if str.eq(name, ".git") { i += 1; continue }
            var dt = entries.kind(i)
            let child_abs = abs_pfx + name
            if dt == fs.ENTRY_OTHER {
                if fs.is_symlink(child_abs) { dt = fs.ENTRY_LINK }
                else if fs.is_dir(child_abs) { dt = fs.ENTRY_DIR }
                else { dt = fs.ENTRY_FILE }
            }
            let is_dir = dt == fs.ENTRY_DIR
            let child_rel = rel_pfx + name
            if same_rel {
                if ignores.is_ignored(child_rel, is_dir) { i += 1; continue }
                if is_dir {
                    walk_dir_rec(child_abs, child_rel, child_rel, false, mut ignores, mut rels, mut abss, mut kinds)
                } else {
                    rels.push(child_rel)
                    abss.push(child_abs)
                    kinds.push(dt)
                }
            } else {
                let child_repo_rel = repo_pfx + name
                if ignores.is_ignored(child_repo_rel, is_dir) { i += 1; continue }
                if is_dir {
                    walk_dir_rec(child_abs, child_rel, child_repo_rel, false, mut ignores, mut rels, mut abss, mut kinds)
                } else {
                    rels.push(child_rel)
                    abss.push(child_abs)
                    kinds.push(dt)
                }
            }
            i += 1
        }
        if has_gi { ignores.pop_file() }
        return
    }

    var names = StrVec.with_capacity(n)
    var idx_order = Vec[i64].with_capacity(n)
    i = 0
    while i < n {
        names.push(entries.name(i))
        idx_order.push(i)
        i += 1
    }
    sort_name_indices(names, mut idx_order, 0, n - 1)

    i = 0
    while i < n {
        let ei = idx_order[i]
        let name = names.get(ei)
        if str.eq(name, ".git") { i += 1; continue }
        var dt = entries.kind(ei)
        let child_abs = abs_pfx + name
        if dt == fs.ENTRY_OTHER {
            if fs.is_symlink(child_abs) { dt = fs.ENTRY_LINK }
            else if fs.is_dir(child_abs) { dt = fs.ENTRY_DIR }
            else { dt = fs.ENTRY_FILE }
        }
        let is_dir = dt == fs.ENTRY_DIR
        let child_rel = rel_pfx + name
        if same_rel {
            if ignores.is_ignored(child_rel, is_dir) { i += 1; continue }
            if is_dir {
                walk_dir_rec(child_abs, child_rel, child_rel, sorted, mut ignores, mut rels, mut abss, mut kinds)
            } else {
                rels.push(child_rel)
                abss.push(child_abs)
                kinds.push(dt)
            }
        } else {
            let child_repo_rel = repo_pfx + name
            if ignores.is_ignored(child_repo_rel, is_dir) { i += 1; continue }
            if is_dir {
                walk_dir_rec(child_abs, child_rel, child_repo_rel, sorted, mut ignores, mut rels, mut abss, mut kinds)
            } else {
                rels.push(child_rel)
                abss.push(child_abs)
                kinds.push(dt)
            }
        }
        i += 1
    }

    if has_gi {
        ignores.pop_file()
    }
}

pub fn sort_name_indices(names: StrVec, mut order: Vec[i64], lo: i64, hi: i64) {
    if lo >= hi { return }
    if hi - lo <= 16 {
        var i = lo + 1
        while i <= hi {
            let key_idx = order[i]
            let key_name = names.get(key_idx)
            var j = i - 1
            while j >= lo && str.cmp(names.get(order[j]), key_name) > 0 {
                order[j + 1] = order[j]
                j -= 1
            }
            order[j + 1] = key_idx
            i += 1
        }
        return
    }
    let mid = lo + (hi - lo) / 2
    let pivot = names.get(order[mid])
    var i = lo
    var j = hi
    while i <= j {
        while str.cmp(names.get(order[i]), pivot) < 0 { i += 1 }
        while str.cmp(names.get(order[j]), pivot) > 0 { j -= 1 }
        if i <= j {
            let tmp = order[i]
            order[i] = order[j]
            order[j] = tmp
            i += 1
            j -= 1
        }
    }
    if lo < j { sort_name_indices(names, mut order, lo, j) }
    if i < hi { sort_name_indices(names, mut order, i, hi) }
}

test "glob and gitignore matching" {
    assert(glob_match("**/*.grace", "src/a.grace"))
    assert(glob_match("**/*.grace", "a.grace"))
    assert(glob_match("*.{zig,grace}", "foo.grace"))
    assert(!glob_match("*.{zig,grace}", "foo.rs"))
    assert(glob_match("src/[a-c]?.txt", "src/b1.txt"))
    assert(star_match("mcp__github__*", "mcp__github__issues"))
    assert(!star_match("mcp__github__*", "mcp__gitlab__x"))
    var ig = IgnoreStack.new()
    ig.push_file("", "ignored/\n*.log\n!keep.log\n")
    assert(ig.is_ignored("ignored", true))
    assert(!ig.is_ignored("ignored", false))
    assert(ig.is_ignored("a/b.log", false))
    assert(!ig.is_ignored("keep.log", false))
}
