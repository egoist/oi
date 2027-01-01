//! Self-update from GitHub Releases (`oi update [--check]` and detached `oi __update`).

use std.str
use std.fs
use std.sys
use std.json
use std.toml
use std.crypto
use std.collections.{Dict}
use util
use version
use config
use scope
use transport
use html

const DEFAULT_RELEASES_URL: str = "https://github.com/egoist/oi/releases"
const INTERVAL_S: i64 = 24 * 3600
const MAX_REDIRECTS: i64 = 5

pub fn asset_name() -> str {
    let os = sys.os()
    let os_name = if str.eq(os, "windows") { "windows" } else if str.eq(os, "macos") { "darwin" } else { "linux" }
    let arch = if str.eq(sys.arch(), "arm64") || str.eq(sys.arch(), "aarch64") { "arm64" } else { "x64" }
    let ext = if str.eq(os, "windows") { ".exe" } else { "" }
    "oi-" + os_name + "-" + arch + ext
}

fn releases_url(env: Dict) -> str {
    let v = util.env_get(env, "OI_RELEASES_URL")
    if str.len(v) > 0 { return util.trim_end_chars(v, "/") }
    DEFAULT_RELEASES_URL
}

fn version_parts(v_in: str) -> Vec[i64] {
    var s = if str.starts_with(v_in, "v") { str.slice(v_in, 1, str.len(v_in)) } else { util.str_clone(v_in) }
    let d = str.find(s, "-")
    if d >= 0 { s = str.slice(s, 0, d) }
    let p = str.find(s, "+")
    if p >= 0 { s = str.slice(s, 0, p) }
    var out = Vec[i64].new()
    let parts = str.split(s, ".")
    var i: i64 = 0
    while i < 3 {
        let val = if i < parts.len() { str.parse_i64_or(parts.get(i), 0) } else { 0 }
        out.push(val)
        i += 1
    }
    out
}

pub fn version_newer(a: str, b: str) -> bool {
    let pa = version_parts(a)
    let pb = version_parts(b)
    var i: i64 = 0
    while i < 3 {
        if pa[i] != pb[i] { return pa[i] > pb[i] }
        i += 1
    }
    false
}

pub fn checksum_for(sums: str, name: str) -> str {
    var want = ""
    let lines = str.split(sums, "\n")
    var i: i64 = 0
    while i < lines.len() {
        let line = util.trim_space(lines.get(i))
        i += 1
        if str.len(line) == 0 { continue }
        var sp: i64 = -1
        var j: i64 = 0
        while j < str.len(line) {
            let c = str.byte_at(line, j)
            if c == 32 || c == 9 { sp = j; break }
            j += 1
        }
        if sp <= 0 { continue }
        let sum = str.slice(line, 0, sp)
        var file = util.trim_space(str.slice(line, sp, str.len(line)))
        if str.find(file, " ") >= 0 || str.find(file, "\t") >= 0 { continue }
        if str.starts_with(file, "*") { file = str.slice(file, 1, str.len(file)) }
        if str.eq(file, name) { want = sum }
    }
    want
}

struct FetchStr {
    ok: bool,
    err: str,
    body: str,
    raw: Bytes,
}

fn fetch_err(url: str, why: str) -> FetchStr {
    FetchStr { ok: false, err: url + ": " + why, body: "", raw: Bytes.new() }
}

fn is_https(url: str) -> bool { str.starts_with(str.to_lower(url), "https://") }

/// GETs `url`, following redirects: GitHub sends every release download to a CDN.
/// Errors name `url`, not the hop that failed, whose signed query is long and meaningless.
fn http_get(env: Dict, url: str) -> FetchStr with fs.Read {
    let pool = scope.ScopePool.new()
    let cancel = scope.CancelToken.new(pool.kernel_cancel.clone())
    var cur = util.str_clone(url)
    var hops: i64 = 0
    while true {
        let r = transport.fetch(env, "GET", cur, "", "", "User-Agent: oi/" + version.VERSION + "\n", 30000, 128 * 1024 * 1024, cancel)
        if !r.ok { return fetch_err(url, r.err) }
        if r.status == 200 { return FetchStr { ok: true, err: "", body: r.body_str, raw: r.body } }
        let redirect = r.status == 301 || r.status == 302 || r.status == 303 || r.status == 307 || r.status == 308
        if !redirect || str.len(r.location) == 0 { return fetch_err(url, "HTTP " + str.from_i64(r.status)) }
        if hops >= MAX_REDIRECTS { return fetch_err(url, "too many redirects") }
        let next = html.resolve_url(cur, r.location)
        // checksums.txt is only as trustworthy as the connection it came over
        if is_https(cur) && !is_https(next) { return fetch_err(url, "refusing a redirect from https to an insecure URL") }
        cur = next
        hops += 1
    }
    fetch_err(url, "too many redirects")
}

fn latest_version(env: Dict) -> FetchStr with fs.Read {
    let url = releases_url(env) + "/latest/download/latest.json"
    let r = http_get(env, url)
    if !r.ok { return r }
    let doc = json.parse(r.body)
    if !doc.is_valid() { return FetchStr { ok: false, err: "latest.json has no version", body: "", raw: Bytes.new() } }
    let ver = doc.obj_get_str(0, "version")
    if str.len(ver) == 0 { return FetchStr { ok: false, err: "latest.json has no version", body: "", raw: Bytes.new() } }
    let clean = if str.starts_with(ver, "v") { str.slice(ver, 1, str.len(ver)) } else { ver }
    FetchStr { ok: true, err: "", body: clean, raw: Bytes.new() }
}

fn install_version(env: Dict, ver: str) -> str with fs.Read + fs.Write {
    let exe = sys.self_exe()
    if str.len(exe) == 0 { return "cannot find the running binary" }
    let base = releases_url(env) + "/download/v" + ver
    let name = asset_name()
    let sums = http_get(env, base + "/checksums.txt")
    if !sums.ok { return sums.err }
    let want = checksum_for(sums.body, name)
    if str.len(want) == 0 { return "release v" + ver + " has no " + name }
    let bin = http_get(env, base + "/" + name)
    if !bin.ok { return bin.err }
    let got = crypto.sha256_bytes(bin.raw)
    if !util.eq_ignore_ascii_case(got, want) {
        return name + ": checksum mismatch, not installed"
    }
    let tmp = exe + ".new"
    if !fs.write_bytes(tmp, bin.raw) {
        return "cannot write " + tmp + "; reinstall with the install script, or with sudo if it lives in a system directory"
    }
    let _ = fs.chmod(tmp, 0o755)
    if !fs.rename(tmp, exe) {
        let _ = fs.remove(tmp)
        return "cannot replace " + exe
    }
    ""
}

/// The `key` of the mise receipt at `path`, or "". A receipt with a `dir` must name `dir`.
fn receipt_tool(path: str, key: str, dir: str) -> str with fs.Read {
    if !fs.is_file(path) { return "" }
    let doc = toml.parse(fs.read_text(path))
    if !doc.is_valid() { return "" }
    if str.len(dir) > 0 && !str.eq(doc.get_str("dir"), dir) { return "" }
    doc.get_str(key)
}

/// The name mise knows the binary at `exe` by, or "" when mise did not install it. Overwriting
/// a mise install leaves one version in another's directory, so those update through mise. The
/// lookup is https://mise.jdx.dev/dev-tools/self-updating-tools.html; not by environment
/// variables, which every program started under mise inherits.
fn mise_tool(exe: str) -> str with fs.Read {
    if str.len(exe) == 0 { return "" }
    var dir = util.dirname(exe)
    while true {
        let parent = util.dirname(dir)
        if str.eq(parent, dir) { return "" }
        let name = util.basename(dir)
        var tool = receipt_tool(util.path_join(dir, ".mise-install.toml"), "requested_as", name)
        if str.len(tool) == 0 { tool = receipt_tool(util.path_join3(parent, ".mise-receipts", name), "requested_as", name) }
        if str.len(tool) == 0 { tool = receipt_tool(util.path_join(dir, ".mise.backend.toml"), "short", "") }
        if str.len(tool) > 0 { return tool }
        dir = parent
    }
    ""
}

fn mise_command(verb: str, tool: str) -> sys.Command {
    var cmd = sys.Command.new("mise")
    cmd.arg(verb)
    cmd.arg("--global")
    cmd.arg(tool)
    cmd.stdin(sys.STDIO_NULL)
    cmd
}

fn mise_failed(verb: str, tool: str, code: i64) -> str {
    "`mise " + verb + " --global " + tool + "` failed (exit code " + str.from_i64(code) + ")"
}

/// The version mise would update `tool` to; "" when it has none to offer.
fn mise_latest(tool: str) -> FetchStr {
    if str.len(sys.find_in_path("mise")) == 0 {
        return FetchStr { ok: false, err: "mise installed this oi, but mise is not on PATH", body: "", raw: Bytes.new() }
    }
    var cmd = mise_command("outdated", tool)
    cmd.arg("--json")
    cmd.stdout(sys.STDIO_PIPE)
    var child = cmd.spawn()
    if !child.is_valid() { return FetchStr { ok: false, err: "cannot run mise", body: "", raw: Bytes.new() } }
    var out = Bytes.new()
    while true {
        let chunk = child.read_stdout(8192)
        if chunk.len() == 0 { break }
        out.push_bytes(chunk)
    }
    let code = child.wait()
    child.close_pipes()
    if code != 0 { return FetchStr { ok: false, err: mise_failed("outdated", tool, code), body: "", raw: Bytes.new() } }
    let doc = json.parse(out.to_str())
    if !doc.is_valid() { return FetchStr { ok: false, err: "cannot read the output of `mise outdated`", body: "", raw: Bytes.new() } }
    let keys: StrVec = doc.keys()
    let latest = if keys.len() > 0 { doc.obj_get_str(doc.obj_find(0, keys.get(0)), "latest") } else { "" }
    FetchStr { ok: true, err: "", body: latest, raw: Bytes.new() }
}

fn mise_upgrade(tool: str) -> str {
    var cmd = mise_command("upgrade", tool)
    var child = cmd.spawn()
    if !child.is_valid() { return "cannot run mise" }
    let code = child.wait()
    if code != 0 { return mise_failed("upgrade", tool, code) }
    ""
}

@cold
fn mise_update(env: Dict, tool: str, check_only: bool) -> i64 with fs.Read {
    let lat = mise_latest(tool)
    if !lat.ok {
        eprintln("oi update: " + lat.err)
        return 1
    }
    if str.len(lat.body) == 0 {
        // mise does not say why it has nothing to offer
        let released = latest_version(env)
        if released.ok && version_newer(released.body, version.VERSION) {
            println("oi " + released.body + " is released (this is " + version.VERSION + "), but mise does not offer it. Either it is installed already and this shell still runs the old one, your global mise config pins another version or does not list " + tool + ", or minimum_release_age holds it back.")
        } else {
            println("oi " + version.VERSION + " is up to date")
        }
        return 0
    }
    if check_only {
        println("oi " + lat.body + " is available (this is " + version.VERSION + "); run: oi update")
        return 0
    }
    eprintln("updating oi to " + lat.body + " with mise \u{2026}")
    let err = mise_upgrade(tool)
    if str.len(err) > 0 {
        eprintln("oi update: " + err)
        return 1
    }
    println("oi updated to " + lat.body)
    0
}

pub fn cleanup() with fs.Read + fs.Write {
    if !str.eq(sys.os(), "windows") { return }
    let exe = sys.self_exe()
    if str.len(exe) > 0 { let _ = fs.remove(exe + ".old") }
}

@cold
pub fn command(env: Dict, rest: StrVec) -> i64 with fs.Read + fs.Write {
    let check_only = rest.len() > 0 && str.eq(rest.get(0), "--check")
    let tool = mise_tool(sys.self_exe())
    if str.len(tool) > 0 { return mise_update(env, tool, check_only) }
    let lat = latest_version(env)
    if !lat.ok {
        eprintln("oi update: " + lat.err)
        return 1
    }
    let latest = lat.body
    if str.eq(version.VERSION, "dev") {
        println("oi " + version.VERSION + " is a local build; the latest release is " + latest + ". Install releases with the install script (see README).")
        return 0
    }
    if !version_newer(latest, version.VERSION) {
        println("oi " + version.VERSION + " is up to date")
        return 0
    }
    if check_only {
        println("oi " + latest + " is available (this is " + version.VERSION + "); run: oi update")
        return 0
    }
    eprintln("updating oi " + version.VERSION + " \u{2192} " + latest + " \u{2026}")
    let err = install_version(env, latest)
    if str.len(err) > 0 {
        eprintln("oi update: " + err)
        return 1
    }
    println("oi updated to " + latest)
    0
}

pub fn in_background(env: Dict, cfg: config.Config) with fs.Read + fs.Write {
    if str.eq(version.VERSION, "dev") || !cfg.auto_update || str.len(util.env_get(env, "OI_NO_UPDATE")) > 0 { return }
    let stamp = util.path_join(cfg.data_dir, "update-check")
    if fs.exists(stamp) {
        let age = (util.now_ns() - fs.mtime_ns(stamp)) / 1_000_000_000
        if age < INTERVAL_S { return }
    }
    let exe = sys.self_exe()
    if str.len(exe) == 0 { return }
    if !util.write_file_mkdir(stamp, version.VERSION) { return }
    var cmd = sys.Command.new(exe)
    cmd.arg("__update")
    cmd.arg(cfg.data_dir)
    cmd.stdin(sys.STDIO_NULL)
    cmd.stdout(sys.STDIO_NULL)
    cmd.stderr(sys.STDIO_NULL)
    cmd.new_session(true)
    let ch = cmd.spawn()
    if !ch.is_valid() { let _ = fs.remove(stamp) }
}

@cold
pub fn main_helper(env: Dict, args: StrVec) -> i64 with fs.Read + fs.Write {
    if args.len() != 1 { return 2 }
    let _ = sys.setsid()
    let data_dir = args.get(0)
    let tool = mise_tool(sys.self_exe())
    let mise = str.len(tool) > 0
    let lat = if mise { mise_latest(tool) } else { latest_version(env) }
    if !lat.ok {
        let _ = fs.remove(util.path_join(data_dir, "update-check"))
        return 1
    }
    let newer = if mise { str.len(lat.body) > 0 } else { version_newer(lat.body, version.VERSION) }
    if !newer { return 0 }
    let err = if mise { mise_upgrade(tool) } else { install_version(env, lat.body) }
    let note = if str.len(err) == 0 {
        "oi updated to " + lat.body + "; it takes effect next time you start oi"
    } else {
        "oi " + lat.body + " is available, but updating failed: " + err
    }
    let _ = util.write_file_mkdir(util.path_join(data_dir, "update-note"), note)
    0
}

pub fn report(cfg: config.Config) with fs.Read + fs.Write {
    let p = util.path_join(cfg.data_dir, "update-note")
    if !fs.exists(p) { return }
    let data = fs.read_text(p)
    let _ = fs.remove(p)
    if str.len(data) > 0 {
        eprintln("\x1b[2m" + data + "\x1b[0m")
    }
}

test "update version_newer and checksum_for" {
    assert(version_newer("1.2.10", "1.2.9"))
    assert(version_newer("v2.0.0", "1.9.9"))
    assert(!version_newer("1.2.3-rc1", "1.2.3"))
    assert(!version_newer("1.2.3", "1.2.3"))
    let sums = "abc123  oi-linux-x64\nDEF456 *oi-darwin-arm64\n"
    assert(str.eq(checksum_for(sums, "oi-darwin-arm64"), "DEF456"))
    assert(str.len(checksum_for(sums, "oi-windows-x64.exe")) == 0)
}

test "update mise_tool finds the receipt of a mise install" {
    let tmp = fs.make_temp_dir("oi_update_test_")
    let inst = util.path_join(tmp, "installs/github-egoist-oi")
    assert(fs.mkdir_all(util.path_join(inst, "0.2.0/bin")))
    let exe = util.path_join(inst, "0.2.0/oi")
    assert(str.len(mise_tool(exe)) == 0)
    assert(fs.write_text(util.path_join(inst, ".mise.backend.toml"), "short = \"github:egoist/oi\"\nfull = \"github:egoist/oi\"\n"))
    assert(str.eq(mise_tool(exe), "github:egoist/oi"))
    assert(str.eq(mise_tool(util.path_join(inst, "0.2.0/bin/oi")), "github:egoist/oi"))
    assert(str.len(mise_tool(util.path_join(tmp, "bin/oi"))) == 0)

    // the identity layout: a receipt inside the install, else beside it
    let store = util.path_join(tmp, "store")
    assert(fs.mkdir_all(util.path_join(store, "oi-abc")))
    assert(fs.mkdir_all(util.path_join(store, ".mise-receipts")))
    let exe2 = util.path_join(store, "oi-abc/oi")
    assert(fs.write_text(util.path_join(store, "oi-abc/.mise-install.toml"), "dir = \"other\"\nrequested_as = \"wrong\"\n"))
    assert(str.len(mise_tool(exe2)) == 0)
    assert(fs.write_text(util.path_join(store, ".mise-receipts/oi-abc"), "dir = \"oi-abc\"\nrequested_as = \"oi\"\n"))
    assert(str.eq(mise_tool(exe2), "oi"))
    let _ = fs.remove_all(tmp)
}
