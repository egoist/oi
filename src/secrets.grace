//! Secret discipline:
//! - Tracked secrets (thread-safe via `RawMutex`) + well-known token redaction.
//! - Scrubbing secret-looking environment variables from child processes.
//! - OS keychain (`secret-tool` on Linux, `security` on macOS) with atomic
//!   0600 fallback file (`<data_dir>/secrets.json`, or `OI_KEYCHAIN_FILE`).

use std.str
use std.fs
use std.sys
use std.json
use std.json.{JsonBuilder}
use std.sync.{Mutex, Shared}
use std.collections.{Dict}
use util
use json_util

struct SecretInner {
    names: StrVec,
    values: StrVec,
}

pub struct SecretSet {
    inner: Shared[Mutex[SecretInner]],
}

impl SecretSet {
    pub fn new() -> SecretSet {
        SecretSet {
            inner: Shared.new(Mutex.new(SecretInner {
                names: StrVec.new(),
                values: StrVec.new(),
            })),
        }
    }

    pub fn clone_handle(self) -> SecretSet {
        SecretSet { inner: self.inner.clone() }
    }

    pub fn count(self) -> i64 {
        var g = self.inner.get().lock()
        defer { g.unlock() }
        g.get().values.len()
    }

    /// Tracks a secret value (values shorter than 8 bytes are ignored).
    pub fn add(mut self, name: str, value: str) {
        if str.len(value) < 8 { return }
        var g = self.inner.get().lock()
        defer { g.unlock() }
        var i: i64 = 0
        while i < g.get().values.len() {
            if str.eq(g.get().values.get(i), value) { return }
            i += 1
        }
        g.get_mut().names.push(name)
        g.get_mut().values.push(value)
    }

    /// Copies tracked secret values once for lock-free bulk scanning.
    pub fn snapshot_values(self) -> StrVec {
        var g = self.inner.get().lock()
        defer { g.unlock() }
        util.clone_strvec(g.get().values)
    }

    /// Zero-allocation check whether `text` contains any known token prefix or tracked secret.
    pub fn contains_secret(self, text: str) -> bool {
        if has_secret_pattern(text) { return true }
        var g = self.inner.get().lock()
        defer { g.unlock() }
        var i: i64 = 0
        while i < g.get().values.len() {
            if str.contains(text, g.get().values.get(i)) { return true }
            i += 1
        }
        false
    }

    /// Replaces tracked secrets with `[REDACTED:NAME]` and scrubs known token prefixes.
    pub fn redact(mut self, text: str) -> str {
        var out = redact_patterns(text)
        var g = self.inner.get().lock()
        defer { g.unlock() }
        var i: i64 = 0
        while i < g.get().values.len() {
            let val = g.get().values.get(i)
            if str.contains(out, val) {
                let repl = "[REDACTED:" + g.get().names.get(i) + "]"
                out = str.replace_all(out, val, repl)
            }
            i += 1
        }
        out
    }
}

fn match_upper_at(s: str, pos: i64, n: i64, pat_up: str) -> bool {
    let plen = str.len(pat_up)
    if pos + plen > n { return false }
    var k: i64 = 1
    while k < plen {
        var c = str.byte_at(s, pos + k)
        if c >= 97 && c <= 122 { c -= 32 }
        if c != str.byte_at(pat_up, k) { return false }
        k += 1
    }
    true
}

pub fn is_secret_name(name: str) -> bool {
    let n = str.len(name)
    if n < 3 { return false }
    var i: i64 = 0
    while i <= n - 3 {
        var c = str.byte_at(name, i)
        if c >= 97 && c <= 122 { c -= 32 }
        if c == 75 { // K
            if match_upper_at(name, i, n, "KEY") { return true }
        } else if c == 84 { // T
            if match_upper_at(name, i, n, "TOKEN") { return true }
        } else if c == 83 { // S
            if match_upper_at(name, i, n, "SECRET") || match_upper_at(name, i, n, "SESSION") { return true }
        } else if c == 80 { // P
            if match_upper_at(name, i, n, "PASSWORD") || match_upper_at(name, i, n, "PASSWD") { return true }
        } else if c == 67 { // C
            if match_upper_at(name, i, n, "CREDENTIAL") || match_upper_at(name, i, n, "COOKIE") { return true }
        } else if c == 65 { // A
            if match_upper_at(name, i, n, "AUTH") { return true }
        }
        i += 1
    }
    false
}

pub fn looks_like_secret_value(v: str) -> bool {
    let n = str.len(v)
    if n >= 16 {
        if str.starts_with(v, "sk-") || str.starts_with(v, "sk_") || str.starts_with(v, "ghp_") ||
           str.starts_with(v, "gho_") || str.starts_with(v, "ghs_") || str.starts_with(v, "github_pat_") ||
           str.starts_with(v, "xox") || str.starts_with(v, "AKIA") || str.starts_with(v, "glpat-") ||
           str.starts_with(v, "AIza") || str.starts_with(v, "eyJ") {
            return true
        }
    }
    if n >= 32 && !str.contains(v, " ") && !str.contains(v, "/") && !str.contains(v, "\\") {
        var has_lower = false
        var has_upper = false
        var has_digit = false
        var i: i64 = 0
        while i < n {
            let c = str.byte_at(v, i)
            if c >= 97 && c <= 122 { has_lower = true }
            else if c >= 65 && c <= 90 { has_upper = true }
            else if c >= 48 && c <= 57 { has_digit = true }
            i += 1
        }
        return has_lower && has_upper && has_digit
    }
    false
}

pub fn add_from_env(mut set: SecretSet, env: Dict) {
    let keys = env.keys()
    var i: i64 = 0
    while i < keys.len() {
        let k = keys.get(i)
        let v = env.get(k)
        if is_secret_name(k) || looks_like_secret_value(v) {
            set.add(k, v)
        }
        i += 1
    }
}

/// Tracks secret env vars directly from `sys.env_entries()` without building a full `Dict`.
pub fn add_from_env_entries(mut set: SecretSet, entries: StrVec) {
    var i: i64 = 0
    while i < entries.len() {
        let e = entries.get(i)
        let eq = str.find(e, "=")
        if eq > 0 {
            let vlen = str.len(e) - (eq + 1)
            if vlen >= 8 {
                let k = str.slice(e, 0, eq)
                let v = str.slice(e, eq + 1, str.len(e))
                if is_secret_name(k) || looks_like_secret_value(v) {
                    set.add(k, v)
                }
            }
        }
        i += 1
    }
}

pub fn contains_secret_with(text: str, vals: StrVec) -> bool {
    if has_secret_pattern(text) { return true }
    var i: i64 = 0
    while i < vals.len() {
        if str.contains(text, vals.get(i)) { return true }
        i += 1
    }
    false
}

/// Single-pass env scrubbing + secret tracking (avoids scanning `env` twice at startup).
pub fn scrub_and_track_env(env: Dict, mut set: SecretSet) -> Dict {
    var out = Dict.new()
    let keys = env.keys()
    var i: i64 = 0
    while i < keys.len() {
        let k = keys.get(i)
        let v = env.get(k)
        if is_secret_name(k) || looks_like_secret_value(v) {
            set.add(k, v)
        } else {
            out.set(k, v)
        }
        i += 1
    }
    out
}

pub fn scrubbed_env(env: Dict) -> Dict {
    var out = Dict.new()
    let keys = env.keys()
    var i: i64 = 0
    while i < keys.len() {
        let k = keys.get(i)
        let v = env.get(k)
        if !is_secret_name(k) && !looks_like_secret_value(v) {
            out.set(k, v)
        }
        i += 1
    }
    out
}

fn is_token_char(c: i64) -> bool {
    util.is_ascii_alnum(c) || c == 95 || c == 45
}

fn matches_at(text: str, pos: i64, n: i64, pat: str) -> bool {
    let plen = str.len(pat)
    if pos + plen > n { return false }
    var k: i64 = 1
    while k < plen {
        if str.byte_at(text, pos + k) != str.byte_at(pat, k) { return false }
        k += 1
    }
    true
}

fn match_token_prefix_at(text: str, pos: i64, n: i64, c0: i64) -> str {
    if c0 == 115 { // 's'
        if matches_at(text, pos, n, "sk-ant-") { return "sk-ant-" }
        if matches_at(text, pos, n, "sk-proj-") { return "sk-proj-" }
        return ""
    }
    if c0 == 103 { // 'g'
        if matches_at(text, pos, n, "ghp_") { return "ghp_" }
        if matches_at(text, pos, n, "gho_") { return "gho_" }
        if matches_at(text, pos, n, "ghs_") { return "ghs_" }
        if matches_at(text, pos, n, "ghu_") { return "ghu_" }
        if matches_at(text, pos, n, "github_pat_") { return "github_pat_" }
        if matches_at(text, pos, n, "glpat-") { return "glpat-" }
        return ""
    }
    if c0 == 120 { // 'x'
        if matches_at(text, pos, n, "xoxb-") { return "xoxb-" }
        if matches_at(text, pos, n, "xoxp-") { return "xoxp-" }
        return ""
    }
    if c0 == 65 { // 'A'
        if matches_at(text, pos, n, "AKIA") { return "AKIA" }
        if matches_at(text, pos, n, "AIza") { return "AIza" }
        return ""
    }
    ""
}

fn has_token_prefix_match(text: str, pfx: str) -> bool {
    let n = str.len(text)
    let plen = str.len(pfx)
    var pos: i64 = 0
    while pos + plen + 12 <= n {
        let i = str.find_from(text, pfx, pos)
        if i < 0 || i + plen + 12 > n { return false }
        if i == 0 || !is_token_char(str.byte_at(text, i - 1)) {
            var j = i + plen
            while j < n && is_token_char(str.byte_at(text, j)) { j += 1 }
            if j - i - plen >= 12 { return true }
        }
        pos = i + 1
    }
    false
}

pub fn has_secret_pattern(text: str) -> bool {
    if str.len(text) < 16 { return false }
    if str.find(text, "sk-") >= 0 {
        if has_token_prefix_match(text, "sk-ant-") || has_token_prefix_match(text, "sk-proj-") { return true }
    }
    if str.find(text, "xox") >= 0 {
        if has_token_prefix_match(text, "xoxb-") || has_token_prefix_match(text, "xoxp-") { return true }
    }
    if has_token_prefix_match(text, "ghp_") || has_token_prefix_match(text, "gho_") ||
       has_token_prefix_match(text, "ghs_") || has_token_prefix_match(text, "ghu_") ||
       has_token_prefix_match(text, "github_pat_") || has_token_prefix_match(text, "glpat-") ||
       has_token_prefix_match(text, "AKIA") || has_token_prefix_match(text, "AIza") {
        return true
    }
    false
}

pub fn redact_patterns(text: str) -> str {
    let n = str.len(text)
    if n < 16 || !has_secret_pattern(text) { return util.str_clone(text) }
    var has_sb = false
    var sb = 0 as StringBuilder
    var i: i64 = 0
    var copied: i64 = 0
    let limit = n - 15
    while i < limit {
        let c0 = str.byte_at(text, i)
        if c0 == 115 || c0 == 103 || c0 == 120 || c0 == 65 {
            if i == 0 || !is_token_char(str.byte_at(text, i - 1)) {
                let p = match_token_prefix_at(text, i, n, c0)
                let plen = str.len(p)
                if plen > 0 {
                    var j = i + plen
                    while j < n && is_token_char(str.byte_at(text, j)) { j += 1 }
                    if j - i - plen >= 12 {
                        if !has_sb { sb = StringBuilder.with_capacity(n); has_sb = true }
                        sb.push_str(str.slice(text, copied, i))
                        let label = util.trim_end_chars(p, "-_")
                        sb.push_str("[REDACTED:" + label + "]")
                        i = j
                        copied = j
                        continue
                    }
                }
            }
        }
        i += 1
    }
    if !has_sb { return util.str_clone(text) }
    sb.push_str(str.slice(text, copied, n))
    sb.finish()
}

// ---- OS Keychain & 0600 Fallback File Store --------------------------------

pub fn fallback_path(env: Dict) -> str {
    let xdg = util.env_get(env, "XDG_DATA_HOME")
    if str.len(xdg) > 0 { return util.path_join3(xdg, "oi", "secrets.json") }
    let home = util.home_dir(env)
    if str.len(home) == 0 { return "" }
    util.path_join(util.path_join3(home, ".local", "share"), "oi/secrets.json")
}

pub fn store_files(env: Dict) -> StrVec {
    var out = StrVec.new()
    let ov = util.env_get(env, "OI_KEYCHAIN_FILE")
    if str.len(ov) > 0 { out.push(ov) }
    let fb = fallback_path(env)
    if str.len(fb) > 0 { out.push(fb) }
    out
}

fn file_store_get(path: str, name: str) -> str with fs.Read {
    if str.len(path) == 0 || !fs.exists(path) { return "" }
    let data = fs.read_text(path)
    let doc = json.parse(data)
    if !doc.is_valid() || doc.root_kind() != json_util.J_OBJECT { return "" }
    doc.get_str(name)
}

fn file_store_set(path: str, name: str, value: str, is_delete: bool) -> bool with fs.Read + fs.Write {
    if str.len(path) == 0 { return false }
    var d = Dict.new()
    if fs.exists(path) {
        let doc = json.parse(fs.read_text(path))
        if doc.is_valid() && doc.root_kind() == json_util.J_OBJECT {
            let ks = json_util.obj_keys(doc, 0)
            var i: i64 = 0
            while i < ks.len() {
                let k = ks.get(i)
                let vi = doc.obj_find(0, k)
                if vi >= 0 && doc.node_kind(vi) == json_util.J_STRING {
                    d.set(k, doc.node_str(vi))
                }
                i += 1
            }
        }
    }
    if is_delete {
        if !d.contains(name) { return false }
        let _ = d.remove(name)
    } else {
        d.set(name, value)
    }
    var jb = JsonBuilder.new()
    jb.begin_obj()
    let ks = d.keys()
    var i: i64 = 0
    while i < ks.len() {
        let k = ks.get(i)
        jb.kv_str(k, d.get(k))
        i += 1
    }
    jb.end_obj()
    let text = jb.finish()
    let dir = util.dirname(path)
    if str.len(dir) > 0 && !str.eq(dir, ".") && !str.eq(dir, "/") {
        let _ = fs.mkdir_all(dir)
    }
    let tmp = path + "." + str.from_i64(sys.pid()) + ".tmp"
    if !fs.write_text_mode(tmp, text, 0o600) { return false }
    let _ = fs.chmod(tmp, 0o600)
    if !fs.rename(tmp, path) {
        let _ = fs.remove(tmp)
        return false
    }
    true
}

fn file_store_accounts(path: str) -> StrVec with fs.Read {
    var out = StrVec.new()
    if str.len(path) == 0 || !fs.exists(path) { return out }
    let doc = json.parse(fs.read_text(path))
    if !doc.is_valid() || doc.root_kind() != json_util.J_OBJECT { return out }
    json_util.obj_keys(doc, 0)
}

fn os_keychain_get(name: str) -> str {
    var argv = StrVec.new()
    argv.push("secret-tool"); argv.push("lookup"); argv.push("service"); argv.push("oi"); argv.push("account"); argv.push(name)
    let rc = sys.exec_capture(argv)
    if rc != 0 { return "" }
    util.trim_end_chars(sys.last_stdout(), "\r\n")
}

fn os_keychain_set(name: str, value: str) -> bool {
    var argv = StrVec.new()
    argv.push("secret-tool"); argv.push("store"); argv.push("--label"); argv.push("oi: " + name)
    argv.push("service"); argv.push("oi"); argv.push("account"); argv.push(name)
    let rc = sys.exec_capture_stdin(argv, value)
    rc == 0
}

fn os_keychain_delete(name: str) -> bool {
    var argv = StrVec.new()
    argv.push("secret-tool"); argv.push("clear"); argv.push("service"); argv.push("oi"); argv.push("account"); argv.push(name)
    let rc = sys.exec_capture(argv)
    rc == 0
}

pub fn keychain_get(env: Dict, name: str) -> str with fs.Read {
    let ov = util.env_get(env, "OI_KEYCHAIN_FILE")
    if str.len(ov) > 0 { return file_store_get(ov, name) }
    let fb = fallback_path(env)
    if str.len(fb) > 0 {
        let v = file_store_get(fb, name)
        if str.len(v) > 0 { return v }
    }
    os_keychain_get(name)
}

pub fn keychain_set(env: Dict, name: str, value: str) -> bool with fs.Read + fs.Write {
    let ov = util.env_get(env, "OI_KEYCHAIN_FILE")
    if str.len(ov) > 0 { return file_store_set(ov, name, value, false) }
    let fb = fallback_path(env)
    if os_keychain_set(name, value) {
        if str.len(fb) > 0 { let _ = file_store_set(fb, name, "", true) }
        return true
    }
    if str.len(fb) > 0 { return file_store_set(fb, name, value, false) }
    false
}

pub fn keychain_delete(env: Dict, name: str) -> bool with fs.Read + fs.Write {
    let ov = util.env_get(env, "OI_KEYCHAIN_FILE")
    if str.len(ov) > 0 { return file_store_set(ov, name, "", true) }
    let fb = fallback_path(env)
    let in_file = if str.len(fb) > 0 { file_store_set(fb, name, "", true) } else { false }
    let in_os = os_keychain_delete(name)
    in_os || in_file
}

pub fn store_of(env: Dict, name: str) -> str with fs.Read {
    let ov = util.env_get(env, "OI_KEYCHAIN_FILE")
    if str.len(ov) > 0 { return ov }
    let fb = fallback_path(env)
    if str.len(fb) > 0 && str.len(file_store_get(fb, name)) > 0 { return fb }
    "the OS keychain"
}

pub fn keychain_accounts(env: Dict) -> StrVec with fs.Read {
    let ov = util.env_get(env, "OI_KEYCHAIN_FILE")
    if str.len(ov) > 0 { return file_store_accounts(ov) }
    let fb = fallback_path(env)
    if str.len(fb) > 0 { return file_store_accounts(fb) }
    StrVec.new()
}

test "secrets redaction" {
    assert(str.eq(redact_patterns("leak sk-ant-api03-abcdefghijklmnop ok"), "leak [REDACTED:sk-ant] ok"))
    assert(str.eq(redact_patterns("short sk-ant-abc"), "short sk-ant-abc"))
    assert(is_secret_name("GITHUB_TOKEN"))
    assert(!is_secret_name("PATH"))
    assert(looks_like_secret_value("ghp_0123456789abcdefABCD"))
    var ss = SecretSet.new()
    ss.add("MY_TOK", "supersecret-value-123")
    assert(str.eq(ss.redact("got supersecret-value-123 here"), "got [REDACTED:MY_TOK] here"))
}
