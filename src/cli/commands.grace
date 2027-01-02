//! `oi <command>` subcommands that operate on a `Kernel` (sessions, log, rewind,
//! checkpoint, serve, replay, doctor, secret, models) plus shared provider/model helpers.

use std.str
use std.fs
use std.sys
use std.json
use std.collections.{Dict}
use util
use json_util
use version
use config
use store
use catalog
use secrets
use sandbox
use platform
use transport
use llm
use subscription
use checkpoint
use rewind
use replay
use serve
use kernel
use plane.js

// ---- Formatting Helpers --------------------------------------------------------

fn pad_right(s: str, width: i64) -> str {
    let n = str.len(s)
    if n >= width { return util.str_clone(s) }
    var sb = StringBuilder.with_capacity(width)
    sb.push_str(s)
    var i = n
    while i < width { sb.push_byte(32); i += 1 }
    sb.finish()
}

fn pad_left(s: str, width: i64) -> str {
    let n = str.len(s)
    if n >= width { return util.str_clone(s) }
    var sb = StringBuilder.with_capacity(width)
    var i = n
    while i < width { sb.push_byte(32); i += 1 }
    sb.push_str(s)
    sb.finish()
}

fn pad2(n: i64) -> str {
    if n < 10 { "0" + str.from_i64(n) } else { str.from_i64(n) }
}

fn pad4(n: i64) -> str {
    let s = str.from_i64(n)
    if str.len(s) == 1 { return "000" + s }
    if str.len(s) == 2 { return "00" + s }
    if str.len(s) == 3 { return "0" + s }
    s
}

/// `YYYY-MM-DD` of a Unix-epoch nanosecond timestamp (UTC).
pub fn format_date(ns: i64) -> str {
    var secs = ns / 1_000_000_000
    if secs < 0 { secs = 0 }
    let days = secs / 86400
    let z = days + 719468
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097
    let doe = z - era * 146097
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365
    let y = yoe + era * 400
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100)
    let mp = (5 * doy + 2) / 153
    let d = doy - (153 * mp + 2) / 5 + 1
    let m = mp + (if mp < 10 { 3 } else { -9 })
    let year = y + (if m <= 2 { 1 } else { 0 })
    pad4(year) + "-" + pad2(m) + "-" + pad2(d)
}

/// `"3h12m"`, `"2d4h"`, `"45s"`.
pub fn format_age(secs_in: i64) -> str {
    let secs = if secs_in > 0 { secs_in } else { 0 }
    let d = secs / 86400
    let h = (secs % 86400) / 3600
    let m = (secs % 3600) / 60
    if d > 0 { return str.from_i64(d) + "d" + str.from_i64(h) + "h" }
    if h > 0 { return str.from_i64(h) + "h" + str.from_i64(m) + "m" }
    if m > 0 { return str.from_i64(m) + "m" + str.from_i64(secs % 60) + "s" }
    str.from_i64(secs) + "s"
}

fn cli_err(msg: str) -> i64 {
    eprintln("oi: " + msg)
    1
}

pub fn resolve_session_meta_store(mut st: store.Store, arg: str) -> store.SessionInfo {
    if str.len(arg) > 0 {
        return st.get_session_meta(arg)
    }
    st.latest_session_meta()
}

pub fn resolve_session_store(mut st: store.Store, arg: str) -> str {
    let info = resolve_session_meta_store(mut st, arg)
    if info.found { info.id } else { "" }
}

/// Resolves `arg` (session id, prefix or short id), or returns the most recent session id.
pub fn resolve_session(mut k: kernel.Kernel, arg: str) -> str {
    resolve_session_store(mut k.store, arg)
}

// ---- Subcommands ---------------------------------------------------------------

pub fn cmd_sessions_store(mut st: store.Store) -> i64 {
    let list = st.list_sessions(30)
    if list.len() == 0 {
        eprintln("no sessions yet")
        return 0
    }
    var sb = StringBuilder.new()
    var i: i64 = 0
    while i < list.len() {
        let s = list.get(i)
        sb.push_str(s.id + "  " + format_date(s.created_ns) + "  " + pad_left(str.from_i64(s.n_events), 4) +
            " events  " + pad_right(util.first_line(s.title, 40), 40) + "  " + s.cwd + "\n")
        i += 1
    }
    print(sb.finish())
    0
}

pub fn cmd_sessions(mut k: kernel.Kernel) -> i64 {
    cmd_sessions_store(mut k.store)
}

pub fn cmd_log_store(mut st: store.Store, rest: StrVec, session_flag: str) -> i64 {
    let tx = if !st.db.snapshot { st.db.exec("BEGIN") } else { false }
    defer { if tx { let _ = st.db.exec("COMMIT") } }
    let arg = if rest.len() > 0 { rest.get(0) } else { session_flag }
    let info = resolve_session_meta_store(mut st, arg)
    if !info.found { return cli_err("no such session") }
    let tree = checkpoint.render_store_tree_info(mut st, info)
    print(tree)
    0
}

pub fn cmd_log(mut k: kernel.Kernel, rest: StrVec, session_flag: str) -> i64 {
    cmd_log_store(mut k.store, rest, session_flag)
}

@cold
pub fn cmd_rewind(mut k: kernel.Kernel, rest: StrVec, session_flag: str) -> i64 with fs.Read + fs.Write {
    var target = ""
    var files = true
    var force = false
    var i: i64 = 0
    while i < rest.len() {
        let a = rest.get(i)
        if str.eq(a, "--no-files") { files = false }
        else if str.eq(a, "--force") { force = true }
        else { target = a }
        i += 1
    }
    if str.len(target) == 0 {
        eprintln("usage: oi rewind <event-id> [-s session] [--no-files] [--force]")
        return 2
    }
    let ev = k.store.get_event(target)
    if !ev.found { return cli_err("no event " + target) }
    if str.len(session_flag) > 0 {
        let info = k.store.get_session(session_flag)
        if !info.found || !str.eq(info.id, ev.session_id) {
            return cli_err("that event belongs to another session")
        }
    }
    let res = rewind.rewind(mut k.store, k.cfg, k.env, ev.session_id, ev.id, files, force)
    if !res.ok { return cli_err(k.store.errmsg()) }
    println("session " + ev.session_id + " head \u{2192} " + checkpoint.short_id(ev.id) + " (" + ev.kind + ")")
    if str.len(res.summary) > 0 { println(res.summary) }
    if res.outcome.conflicts.len() > 0 || res.outcome.failed.len() > 0 { 1 } else { 0 }
}

pub fn cmd_checkpoint_export_store(mut st: store.Store, mut secs: secrets.SecretSet, rest: StrVec) -> i64 with fs.Read + fs.Write {
    let tx = if !st.db.snapshot { st.db.exec("BEGIN") } else { false }
    let info = resolve_session_meta_store(mut st, rest.get(1))
    if !info.found {
        if tx { let _ = st.db.exec("COMMIT") }
        return cli_err("no such session")
    }
    let sid = util.str_clone(info.id)
    let ex = checkpoint.export_session_info(mut st, mut secs, info)
    if tx { let _ = st.db.exec("COMMIT") }
    if !ex.ok { return cli_err(ex.err) }
    if rest.len() >= 3 {
        let dst = rest.get(2)
        if !util.write_file_mkdir(dst, ex.json) { return cli_err("write failed: " + dst) }
        eprintln("exported " + sid + " \u{2192} " + dst + " (" + str.from_i64(str.len(ex.json)) + " bytes)")
    } else {
        print(ex.json)
    }
    0
}

pub fn cmd_checkpoint(mut k: kernel.Kernel, rest: StrVec) -> i64 with fs.Read + fs.Write {
    if rest.len() < 2 {
        eprintln("usage: oi checkpoint export <session> [file] | oi checkpoint import <file>")
        return 2
    }
    let sub = rest.get(0)
    if str.eq(sub, "export") {
        return cmd_checkpoint_export_store(mut k.store, mut k.secrets, rest)
    }
    if str.eq(sub, "import") {
        let src = rest.get(1)
        if !fs.exists(src) { return cli_err("read failed: " + src) }
        let data = fs.read_text(src)
        let imp = checkpoint.import_session(mut k.store, data, k.cfg.cwd)
        if !imp.ok { return cli_err(imp.err) }
        println("imported " + imp.sid + " \u{2014} resume with: oi -s " + imp.sid)
        return 0
    }
    eprintln("usage: oi checkpoint export|import ...")
    2
}

pub fn serve_models_json(mut k: kernel.Kernel) -> str with fs.Read {
    let keyed = secrets.keychain_accounts(k.env)
    let rows = model_rows(k, "", false, keyed)
    var sb = StringBuilder.new()
    sb.push_str("{\"current\":")
    json_util.push_quoted(mut sb, k.model.ref_str())
    sb.push_str(",\"effort\":")
    json_util.push_quoted(mut sb, k.cfg.effort)
    sb.push_str(",\"fast\":")
    sb.push_str(if k.cfg.fast { "true" } else { "false" })
    sb.push_str(",\"models\":[")
    var i: i64 = 0
    while i < rows.len() {
        let r = rows[i]
        let pi = k.catalog.provider_index(r.m.provider)
        let pname = if pi >= 0 { k.catalog.prov_names.get(pi) } else { r.m.provider }
        if i > 0 { sb.push_byte(44) }
        sb.push_str("{\"id\":")
        json_util.push_quoted(mut sb, r.ref_s)
        sb.push_str(",\"name\":")
        json_util.push_quoted(mut sb, r.m.name)
        sb.push_str(",\"provider\":")
        json_util.push_quoted(mut sb, r.m.provider)
        sb.push_str(",\"provider_name\":")
        json_util.push_quoted(mut sb, pname)
        sb.push_str(",\"connected\":")
        sb.push_str(if r.cred { "true," } else { "false," })
        serve.model_caps(mut sb, r.m)
        sb.push_byte(125)
        i += 1
    }
    sb.push_str("]}")
    sb.finish()
}

@cold
pub fn cmd_serve(mut k: kernel.Kernel, rest: StrVec) -> i64 with fs.Read + fs.Write {
    var opts = serve.default_options()
    opts.has_models_fn = true
    opts.models_fn = serve_models_json
    var i: i64 = 0
    while i < rest.len() {
        let a = rest.get(i)
        if str.eq(a, "--port") && i + 1 < rest.len() {
            let p = str.parse_i64_or(rest.get(i + 1), -1)
            if p < 0 || p > 65535 { return cli_err("--port needs a number") }
            opts.port = p
            i += 2
            continue
        }
        if str.eq(a, "--web") { opts.web = true }
        else if str.eq(a, "--token") { opts.require_token = true }
        else if str.eq(a, "--host") {
            if i + 1 < rest.len() && !str.starts_with(rest.get(i + 1), "-") {
                opts.host = rest.get(i + 1)
                i += 2
                continue
            }
            opts.host = "0.0.0.0"
        } else if str.eq(a, "--allow-host") && i + 1 < rest.len() {
            opts.allow_hosts.push(rest.get(i + 1))
            i += 2
            continue
        }
        i += 1
    }
    let perr = k.start_plane()
    if str.len(perr) > 0 { return cli_err(perr) }
    serve.run(mut k, opts)
}

@cold
pub fn cmd_replay(mut k: kernel.Kernel, rest: StrVec) -> i64 with fs.Read + fs.Write {
    if rest.len() < 1 {
        eprintln("usage: oi replay <session> [--plugin a.js ...] [--vs b.js ...] [--deep]")
        return 2
    }
    let sid = resolve_session(mut k, rest.get(0))
    if str.len(sid) == 0 { return cli_err("no such session") }
    var plugins_a = StrVec.new()
    var plugins_b = StrVec.new()
    var has_vs = false
    var deep = false
    var i: i64 = 1
    while i < rest.len() {
        let arg = rest.get(i)
        if str.eq(arg, "--deep") {
            deep = true
        } else if str.eq(arg, "--plugin") {
            if i + 1 < rest.len() { plugins_a.push(rest.get(i + 1)) }
            i += 2
            continue
        } else if str.eq(arg, "--vs") {
            has_vs = true
            if i + 1 < rest.len() { plugins_b.push(rest.get(i + 1)) }
            i += 2
            continue
        }
        i += 1
    }
    replay.run(mut k, sid, plugins_a, plugins_b, has_vs, deep)
}

// ---- Doctor & Secret -----------------------------------------------------------

pub fn cmd_doctor(mut k: kernel.Kernel) -> i64 with fs.Read + fs.Write {
    var sb = StringBuilder.new()
    sb.push_str("oi          " + version.VERSION + "\n")
    sb.push_str("binary      " + k.self_exe + "\n")
    sb.push_str("quickjs-ng  " + js.quickjs_version() + "\n")
    sb.push_str("sqlite      3.50.0 (grace-sqlite)\n")
    sb.push_str("store       " + k.cfg.db_path + "\n")
    sb.push_str("shell       " + platform.shell_path(k.env) + "\n")
    sb.push_str("sandbox     " + sandbox.describe() + " (mode " + config.sandbox_name(k.cfg.sandbox) + ", network " + (if k.cfg.network { "on" } else { "off" }) + ")\n")
    sb.push_str("permission  " + config.mode_name(k.cfg.mode) + "\n")
    let eff = if k.model.reasoning { k.model.clamp_effort(k.cfg.effort) } else { "n/a" }
    sb.push_str("model       " + k.cfg.model + " \u{00b7} " + catalog.api_name(k.model.api) + " \u{00b7} effort " + eff + "\n")
    sb.push_str("endpoint    " + k.model.base_url + "\n")
    let cred = llm.resolve_credential(k.env, k.catalog, mut k.secrets, k.model)
    if str.len(cred.err) == 0 {
        sb.push_str("credential  " + cred.cred.source + "\n")
    } else {
        sb.push_str("credential  missing: " + cred.err + "\n")
    }
    let age = catalog.cache_age_seconds(k.env)
    let where_s = if age >= 0 {
        "catalog cache, " + format_age(age) + " old"
    } else {
        "built-in only; `oi models --refresh` for the full catalog"
    }
    sb.push_str("catalog     " + str.from_i64(k.catalog.m_id.len()) + " models in " + str.from_i64(k.catalog.prov_ids.len()) + " providers (" + where_s + ")\n")
    sb.push_str("keys found ")
    var check_pids = StrVec.new()
    check_pids.push("anthropic"); check_pids.push("openai"); check_pids.push("google")
    check_pids.push("opencode"); check_pids.push("openrouter"); check_pids.push("xai")
    check_pids.push("groq"); check_pids.push("deepseek"); check_pids.push("mistral")
    var any_key = false
    var ci: i64 = 0
    while ci < check_pids.len() {
        let pid = check_pids.get(ci)
        let pi = k.catalog.provider_index(pid)
        if pi >= 0 {
            let envs_s = k.catalog.prov_envs.get(pi)
            if str.len(envs_s) > 0 {
                let envs = str.split(envs_s, ",")
                var ei: i64 = 0
                while ei < envs.len() {
                    let ev = util.trim_space(envs.get(ei))
                    if str.len(ev) > 0 && str.len(util.env_get(k.env, ev)) > 0 {
                        sb.push_str(" " + pid + "(" + ev + ")")
                        any_key = true
                        break
                    }
                    ei += 1
                }
            }
        }
        ci += 1
    }
    sb.push_str(if any_key { "\n" } else { " none in env\n" })

    let accounts = secrets.keychain_accounts(k.env)
    sb.push_str("logins     ")
    var any_login = false
    var ki: i64 = 0
    while ki < 2 {
        let kind = if ki == 0 { subscription.KIND_CODEX } else { subscription.KIND_GROK }
        if subscription.signed_in(k.env, kind, accounts) {
            sb.push_str(" " + subscription.kind_id(kind))
            any_login = true
        }
        ki += 1
    }
    sb.push_str(if any_login { "\n" } else { " none (`oi login codex|grok`)\n" })
    sb.push_str("secrets     " + str.from_i64(k.secrets.count()) + " value(s) tracked for redaction\n")
    sb.push_str(k.skills.doctor_report(k.cfg.cwd, util.home_dir(k.env), k.cfg.skills_shared_roots))
    if k.plane_started { sb.push_str(k.plane.doctor()) }
    print(sb.finish())
    0
}

@cold
pub fn cmd_secret(env: Dict, rest: StrVec) -> i64 with fs.Read + fs.Write {
    if rest.len() != 2 || !str.eq(rest.get(0), "set") {
        eprintln("usage: oi secret set <name>   (value is read from stdin)")
        return 2
    }
    let raw = sys.read_stdin_all()
    let v = util.trim_end_chars(raw, "\r\n")
    if str.len(v) == 0 { return cli_err("empty secret") }
    let name = rest.get(1)
    if !secrets.keychain_set(env, name, v) {
        return cli_err("could not store the secret: the OS keychain refused it and the fallback file is not writable")
    }
    eprintln("stored " + name + " in " + secrets.store_of(env, name))
    0
}

// ---- Providers & Models --------------------------------------------------------

pub struct ProviderStatus {
    pub connected: bool,
    pub how: str,
}

pub fn provider_status(env: Dict, cat: catalog.Catalog, pi: i64, keyed: StrVec) -> ProviderStatus {
    let pid = cat.prov_ids.get(pi)
    let sub_k = subscription.kind_of_provider(pid)
    if sub_k != subscription.KIND_NONE {
        if util.strvec_contains(keyed, subscription.kind_item(sub_k)) {
            return ProviderStatus { connected: true, how: "oi login " + subscription.kind_id(sub_k) }
        }
        return ProviderStatus { connected: false, how: subscription.kind_plans(sub_k) + " plan \u{00b7} enter to sign in" }
    }
    let kenv = cat.prov_key_env.get(pi)
    if str.len(kenv) > 0 {
        if str.len(util.env_get(env, kenv)) > 0 { return ProviderStatus { connected: true, how: util.str_clone(kenv) } }
        return ProviderStatus { connected: false, how: "config expects $" + kenv }
    }
    let kkc = cat.prov_key_kc.get(pi)
    if str.len(kkc) > 0 && util.strvec_contains(keyed, kkc) {
        return ProviderStatus { connected: true, how: "stored key" }
    }
    if str.eq(pid, "anthropic") && str.len(util.env_get(env, "ANTHROPIC_AUTH_TOKEN")) > 0 {
        return ProviderStatus { connected: true, how: "ANTHROPIC_AUTH_TOKEN" }
    }
    let envs_s = cat.prov_envs.get(pi)
    if str.len(envs_s) > 0 {
        let envs = str.split(envs_s, ",")
        var i: i64 = 0
        while i < envs.len() {
            let e = util.trim_space(envs.get(i))
            if str.len(e) > 0 && str.len(util.env_get(env, e)) > 0 {
                return ProviderStatus { connected: true, how: e }
            }
            i += 1
        }
    }
    if util.strvec_contains(keyed, pid) {
        return ProviderStatus { connected: true, how: "stored key" }
    }
    let is_oc = str.eq(pid, "opencode")
    if !is_oc && llm.is_local_url(cat.prov_urls.get(pi)) {
        return ProviderStatus { connected: true, how: "local, no key needed" }
    }
    if is_oc { return ProviderStatus { connected: false, how: "free models work without a key" } }
    ProviderStatus { connected: false, how: "" }
}

pub fn is_provider_connected(env: Dict, cat: catalog.Catalog, pi: i64, keyed: StrVec) -> bool {
    provider_status(env, cat, pi, keyed).connected
}

pub fn provider_rank(pid: str) -> i64 {
    if str.eq(pid, "anthropic") { return 0 }
    if str.eq(pid, "openai") { return 1 }
    if str.eq(pid, "google") { return 2 }
    if str.eq(pid, "opencode") || str.eq(pid, "codex") || str.eq(pid, "grok") { return 3 }
    if str.eq(pid, "openrouter") { return 4 }
    if str.eq(pid, "xai") || str.eq(pid, "mistral") || str.eq(pid, "deepseek") || str.eq(pid, "groq") { return 5 }
    if str.eq(pid, "ollama") || str.eq(pid, "lmstudio") { return 6 }
    10
}

pub struct ModelRow {
    pub ref_s: str,
    pub m: catalog.Model,
    pub cred: bool,
}

fn clone_model_row(r: ModelRow) -> ModelRow {
    ModelRow { ref_s: util.str_clone(r.ref_s), m: catalog.clone_model(r.m), cred: r.cred }
}

fn row_less(a: ModelRow, b: ModelRow) -> bool {
    let ra = provider_rank(a.m.provider)
    let rb = provider_rank(b.m.provider)
    if ra != rb { return ra < rb }
    str.cmp(a.ref_s, b.ref_s) < 0
}

fn sort_model_rows(mut rows: Vec[ModelRow]) {
    let n = rows.len()
    var i: i64 = 1
    while i < n {
        let key = clone_model_row(rows[i])
        var j = i
        while j > 0 && row_less(key, rows[j - 1]) {
            rows[j] = clone_model_row(rows[j - 1])
            j -= 1
        }
        rows[j] = clone_model_row(key)
        i += 1
    }
}

pub fn model_rows(k: kernel.Kernel, query_lower: str, all: bool, keyed: StrVec) -> Vec[ModelRow] {
    var rows: Vec[ModelRow] = Vec.new()
    // Precompute per-provider connection state
    let np = k.catalog.prov_ids.len()
    var prov_cred: Vec[i64] = Vec.with_capacity(np)
    var pi: i64 = 0
    while pi < np {
        prov_cred.push(if is_provider_connected(k.env, k.catalog, pi, keyed) { 1 } else { 0 })
        pi += 1
    }

    let has_q = str.len(query_lower) > 0
    var mi: i64 = 0
    while mi < k.catalog.m_id.len() {
        let api = k.catalog.m_api[mi]
        if api == catalog.API_UNSUPPORTED { mi += 1; continue }
        let pid = k.catalog.m_provider.get(mi)
        let pidx = k.catalog.provider_index(pid)
        let has_cred = pidx >= 0 && prov_cred[pidx] != 0
        if !has_q && !all && !has_cred && !str.eq(pid, k.model.provider) {
            mi += 1
            continue
        }
        let mid = k.catalog.m_id.get(mi)
        let mname = k.catalog.m_name.get(mi)
        let ref_s = pid + "/" + mid
        if has_q {
            let in_ref = str.contains(str.to_lower(ref_s), query_lower)
            let in_name = str.contains(str.to_lower(mname), query_lower)
            if !in_ref && !in_name { mi += 1; continue }
        }
        rows.push(ModelRow { ref_s: ref_s, m: k.catalog.get_model_at(mi), cred: has_cred })
        mi += 1
    }
    sort_model_rows(mut rows)
    rows
}

@cold
pub fn cmd_models(mut k: kernel.Kernel, rest: StrVec) -> i64 with fs.Read + fs.Write {
    var query = ""
    var do_refresh = false
    var all = false
    var i: i64 = 0
    while i < rest.len() {
        let a = rest.get(i)
        if str.eq(a, "--refresh") { do_refresh = true }
        else if str.eq(a, "--all") { all = true }
        else { query = str.to_lower(a) }
        i += 1
    }
    if !do_refresh { k.ensure_catalog_loaded() }
    if do_refresh || !k.catalog.loaded {
        var rerr = ""
        if str.len(util.env_get(k.env, "OI_OFFLINE")) > 0 {
            rerr = "OI_OFFLINE is set"
        } else {
            let r = transport.fetch(k.env, "GET", catalog.CATALOG_URL, "", "", "Accept: application/json\n", 15000, 16 * 1024 * 1024, k.global_cancel())
            if !r.ok || r.status != 200 || str.len(r.body_str) <= 2 {
                rerr = "download failed"
            } else {
                let d = json.parse(r.body_str)
                if !d.is_valid() || d.root_kind() != json_util.J_OBJECT {
                    rerr = "the registry is not valid JSON"
                } else if !util.write_file_mkdir(catalog.cache_path(k.env), r.body_str) {
                    rerr = "cannot write the cache"
                }
            }
        }
        if str.len(rerr) == 0 {
            k.reload_catalog()
            if do_refresh { eprintln("refreshed the model catalog \u{2192} " + catalog.cache_path(k.env)) }
        } else {
            eprintln("oi: could not refresh the model registry: " + rerr)
            if do_refresh { return 1 }
        }
    }
    if do_refresh && str.len(util.env_get(k.env, "OI_OFFLINE")) == 0 {
        var sk_i: i64 = 0
        while sk_i < 2 {
            let sk = if sk_i == 0 { subscription.KIND_CODEX } else { subscription.KIND_GROK }
            let lg = subscription.load_login(k.env, sk)
            if lg.valid {
                let _ = subscription.fetch_models(k.env, k.catalog, sk, lg, k.global_cancel())
            }
            sk_i += 1
        }
        subscription.load_models_into(mut k.catalog, k.env)
    }
    let rows = model_rows(k, query, all, secrets.keychain_accounts(k.env))
    if rows.len() == 0 {
        eprintln("no models match (providers with a key in the environment are shown by default; --all for everything)")
        return 1
    }
    var sb = StringBuilder.new()
    sb.push_str(pad_right("MODEL", 46) + " " + pad_right("API", 20) + " " +
        pad_left("CONTEXT", 8) + " " + pad_left("MAX OUT", 8) + " " +
        pad_left("$/MTok in/out", 16) + "  \n")
    var ri: i64 = 0
    while ri < rows.len() {
        let r = rows[ri]
        let cost = if r.m.cost_input > 0.0 || r.m.cost_output > 0.0 {
            str.from_f64(r.m.cost_input, 2) + "/" + str.from_f64(r.m.cost_output, 2)
        } else { "-" }
        var tags = ""
        if r.m.reasoning { tags = tags + "reasoning " }
        if r.m.images { tags = tags + "images " }
        if r.m.pdf { tags = tags + "pdf " }
        if r.m.audio { tags = tags + "audio " }
        if !r.cred {
            if subscription.kind_of_provider(r.m.provider) != subscription.KIND_NONE { tags = tags + "(not signed in)" }
            else { tags = tags + "(no key)" }
        }
        if str.eq(r.ref_s, k.cfg.model) { tags = tags + " \u{2190} current" }
        sb.push_str(pad_right(r.ref_s, 46) + " " +
            pad_right(catalog.api_name(r.m.api), 20) + " " +
            pad_left(util.human_tokens(r.m.context_window), 8) + " " +
            pad_left(util.human_tokens(r.m.max_output), 8) + " " +
            pad_left(cost, 16) + "  " + tags + "\n")
        ri += 1
    }
    print(sb.finish())
    if !all && str.len(query) == 0 {
        eprintln("\x1b[2m(showing providers with credentials; `oi models <query>` searches everything, --all lists all)\x1b[0m")
    }
    0
}
