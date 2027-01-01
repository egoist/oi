//! Subscription logins (`oi login codex|grok`, `--device`, `oi logout`, `oi usage`)
//! with file-locked concurrent token refresh rotation and per-plan model list caching.

use std.str
use std.fs
use std.sys
use std.net.{TcpListener}
use std.enc
use std.json
use std.thread
use std.sync.{RawMutex}
use std.collections.{Dict}
use util
use json_util
use secrets
use catalog
use transport
use oauth
use scope

pub const KIND_NONE: i64  = 0
pub const KIND_CODEX: i64 = 1
pub const KIND_GROK: i64  = 2

const REFRESH_MARGIN_S: i64 = 120
const CODEX_CLIENT_VERSION: str = "0.172.0"

static mut g_refresh_mu_inited: i64 = 0

pub struct Login {
    pub valid: bool,
    pub access_token: str,
    pub refresh_token: str,
    pub expires_at: i64,
    pub account_id: str,
    pub email: str,
    pub plan: str,
}

pub struct LoginResult {
    pub ok: bool,
    pub login: Login,
    pub err: str,
}

pub fn empty_login() -> Login {
    Login { valid: false, access_token: "", refresh_token: "", expires_at: 0, account_id: "", email: "", plan: "" }
}

pub fn parse_kind(s: str) -> i64 {
    if str.eq(s, "codex") || str.eq(s, "chatgpt") { return KIND_CODEX }
    if str.eq(s, "grok") || str.eq(s, "supergrok") { return KIND_GROK }
    KIND_NONE
}

pub fn kind_of_provider(p: str) -> i64 {
    if str.eq(p, "codex") { return KIND_CODEX }
    if str.eq(p, "grok") { return KIND_GROK }
    KIND_NONE
}

pub fn kind_id(k: i64) -> str { if k == KIND_CODEX { "codex" } else { "grok" } }
pub fn kind_name(k: i64) -> str { if k == KIND_CODEX { "ChatGPT" } else { "Grok" } }
pub fn kind_plans(k: i64) -> str {
    if k == KIND_CODEX { "ChatGPT Plus, Pro, Business, Enterprise or Edu" } else { "SuperGrok or X Premium" }
}
pub fn kind_item(k: i64) -> str { if k == KIND_CODEX { "login:codex" } else { "login:grok" } }
pub fn kind_client_id(k: i64) -> str {
    if k == KIND_CODEX { "app_EMoamEEZ73f0CkXaXp7hrann" } else { "b1a00492-073a-47ea-816f-4c329264a828" }
}
pub fn kind_scope(k: i64) -> str {
    if k == KIND_CODEX { "openid profile email offline_access" } else { "openid profile email offline_access grok-cli:access api:access" }
}
pub fn kind_authorize_path(k: i64) -> str { if k == KIND_CODEX { "/oauth/authorize" } else { "/oauth2/authorize" } }
pub fn kind_token_path(k: i64) -> str { if k == KIND_CODEX { "/oauth/token" } else { "/oauth2/token" } }
pub fn kind_revoke_path(k: i64) -> str { if k == KIND_CODEX { "/oauth/revoke" } else { "/oauth2/revoke" } }
pub fn kind_device_path(k: i64) -> str { if k == KIND_CODEX { "/api/accounts/deviceauth/usercode" } else { "/oauth2/device/code" } }
pub fn kind_redirect_host(k: i64) -> str { if k == KIND_CODEX { "localhost" } else { "127.0.0.1" } }
pub fn kind_redirect_port(k: i64) -> i64 { if k == KIND_CODEX { 1455 } else { 0 } }
pub fn kind_redirect_path(k: i64) -> str { if k == KIND_CODEX { "/auth/callback" } else { "/callback" } }

pub fn issuer_for(env: Dict, k: i64) -> str {
    let ev = if k == KIND_CODEX { util.env_get(env, "OI_CODEX_ISSUER") } else { util.env_get(env, "OI_GROK_ISSUER") }
    let raw = if str.len(ev) > 0 { ev } else if k == KIND_CODEX { "https://auth.openai.com" } else { "https://auth.x.ai" }
    util.trim_end_chars(raw, "/")
}

pub fn stale_at(expires_at: i64, now_s: i64) -> bool {
    expires_at != 0 && now_s + REFRESH_MARGIN_S >= expires_at
}

pub fn is_stale(l: Login, now_s: i64) -> bool {
    str.len(l.access_token) == 0 || stale_at(l.expires_at, now_s)
}

pub fn describe_login(l: Login) -> str {
    if str.len(l.plan) > 0 && str.len(l.email) > 0 { return l.plan + " plan, " + l.email }
    if str.len(l.plan) > 0 { return l.plan + " plan" }
    util.str_clone(l.email)
}

pub fn parse_login(text: str) -> Login {
    let d = json.parse(text)
    if !d.is_valid() || d.node_kind(0) != json_util.J_OBJECT { return empty_login() }
    let l = Login {
        valid: true,
        access_token: json_util.obj_str_or(d, 0, "access_token", ""),
        refresh_token: json_util.obj_str_or(d, 0, "refresh_token", ""),
        expires_at: json_util.obj_i64_or(d, 0, "expires_at", 0),
        account_id: json_util.obj_str_or(d, 0, "account_id", ""),
        email: json_util.obj_str_or(d, 0, "email", ""),
        plan: json_util.obj_str_or(d, 0, "plan", ""),
    }
    if str.len(l.access_token) == 0 && str.len(l.refresh_token) == 0 { return empty_login() }
    l
}

pub fn login_to_json(l: Login) -> str {
    "{\"access_token\":" + json_util.quote(l.access_token) +
    ",\"refresh_token\":" + json_util.quote(l.refresh_token) +
    ",\"expires_at\":" + str.from_i64(l.expires_at) +
    ",\"account_id\":" + json_util.quote(l.account_id) +
    ",\"email\":" + json_util.quote(l.email) +
    ",\"plan\":" + json_util.quote(l.plan) + "}"
}

pub fn load_login(env: Dict, k: i64) -> Login with fs.Read {
    let text = secrets.keychain_get(env, kind_item(k))
    if str.len(text) == 0 { return empty_login() }
    parse_login(text)
}

pub fn save_login(env: Dict, k: i64, l: Login) -> bool with fs.Read + fs.Write {
    secrets.keychain_set(env, kind_item(k), login_to_json(l))
}

pub fn signed_in(env: Dict, k: i64, accounts: StrVec) -> bool with fs.Read {
    if util.strvec_contains(accounts, kind_item(k)) { return true }
    if str.eq(sys.os(), "macos") { return load_login(env, k).valid }
    false
}

pub fn not_signed_in_msg(k: i64) -> str {
    "not signed in to " + kind_name(k) + ": run `oi login " + kind_id(k) + "` (needs a " + kind_plans(k) + " subscription)"
}

pub fn expired_msg(k: i64) -> str {
    "the " + kind_name(k) + " sign-in has expired: run `oi login " + kind_id(k) + "`"
}

/// Decodes unverified JWT payload JSON string, or `""`.
pub fn jwt_claims_json(token: str) -> str {
    let p1 = str.find(token, ".")
    if p1 < 0 { return "" }
    let rest = str.slice(token, p1 + 1, str.len(token))
    let p2 = str.find(rest, ".")
    let payload = if p2 >= 0 { str.slice(rest, 0, p2) } else { rest }
    if str.len(payload) == 0 { return "" }
    let raw = enc.base64url_decode(payload).to_str()
    let d = json.parse(raw)
    if !d.is_valid() || d.node_kind(0) != json_util.J_OBJECT { return "" }
    raw
}

@cold
pub fn apply_tokens(k: i64, mut l: Login, resp_json: str, now_s: i64) -> str {
    let v = json.parse(resp_json)
    if !v.is_valid() || v.node_kind(0) != json_util.J_OBJECT { return "invalid token response" }
    let access = json_util.obj_str_or(v, 0, "access_token", "")
    if str.len(access) == 0 { return "the token endpoint returned no access_token" }
    l.valid = true
    l.access_token = access
    let rt = json_util.obj_str_or(v, 0, "refresh_token", "")
    if str.len(rt) > 0 { l.refresh_token = rt }
    let ttl = json_util.obj_i64_or(v, 0, "expires_in", 0)
    let at_raw = jwt_claims_json(access)
    let at_exp = if str.len(at_raw) > 0 { json_util.obj_i64_or(json.parse(at_raw), 0, "exp", 0) } else { 0 }
    l.expires_at = if ttl > 0 { now_s + ttl } else { at_exp }
    let id_tok = json_util.obj_str_or(v, 0, "id_token", "")
    let id_raw = if str.len(id_tok) > 0 { jwt_claims_json(id_tok) } else { "" }
    if str.len(id_raw) > 0 {
        let em = json_util.obj_str_or(json.parse(id_raw), 0, "email", "")
        if str.len(em) > 0 { l.email = em }
    }
    if k == KIND_CODEX {
        var pass: i64 = 0
        while pass < 2 {
            let craw = if pass == 0 { id_raw } else { at_raw }
            pass += 1
            if str.len(craw) == 0 { continue }
            let cd = json.parse(craw)
            let aidx = cd.obj_find(0, "https://api.openai.com/auth")
            if aidx >= 0 && cd.node_kind(aidx) == json_util.J_OBJECT {
                let aid = json_util.obj_str_or(cd, aidx, "chatgpt_account_id", "")
                if str.len(aid) > 0 { l.account_id = aid }
                let pl = json_util.obj_str_or(cd, aidx, "chatgpt_plan_type", "")
                if str.len(pl) > 0 { l.plan = pl }
            }
        }
        if str.len(l.account_id) == 0 {
            return "the ChatGPT token names no account (is this a ChatGPT plan login?)"
        }
    } else if k == KIND_GROK {
        let sub1 = if str.len(id_raw) > 0 { json_util.obj_str_or(json.parse(id_raw), 0, "sub", "") } else { "" }
        let sub2 = if str.len(at_raw) > 0 { json_util.obj_str_or(json.parse(at_raw), 0, "sub", "") } else { "" }
        if str.len(sub1) > 0 { l.account_id = sub1 }
        else if str.len(sub2) > 0 { l.account_id = sub2 }
    }
    ""
}

fn token_post(env: Dict, url: str, ks: StrVec, vs: StrVec, cancel: scope.CancelToken) -> transport.Fetched with fs.Read {
    let body = oauth.form_encode(ks, vs)
    transport.fetch(env, "POST", url, body, "application/x-www-form-urlencoded", "Accept: application/json\n", oauth.TOKEN_TIMEOUT_MS, 1048576, cancel)
}

fn format_endpoint_err(label: str, r: transport.Fetched) -> str {
    if !r.ok { return label + ": " + r.err }
    let d = json.parse(r.body_str)
    if d.is_valid() && d.node_kind(0) == json_util.J_OBJECT {
        var code = json_util.obj_str_or(d, 0, "error", "")
        var desc = json_util.obj_str_or(d, 0, "error_description", "")
        let eidx = d.obj_find(0, "error")
        if eidx >= 0 && d.node_kind(eidx) == json_util.J_OBJECT {
            if str.len(code) == 0 { code = json_util.obj_str_or(d, eidx, "code", "") }
            if str.len(desc) == 0 { desc = json_util.obj_str_or(d, eidx, "message", "") }
        }
        if str.len(desc) == 0 { desc = json_util.obj_str_or(d, 0, "detail", "") }
        if str.len(code) > 0 { return label + ": " + code + (if str.len(desc) > 0 { ": " + desc } else { "" }) }
        if str.len(desc) > 0 { return label + ": " + desc }
    }
    label + ": HTTP " + str.from_i64(r.status)
}

@cold
pub fn refresh_login(env: Dict, k: i64, mut l: Login, cancel: scope.CancelToken) -> str with fs.Read {
    if str.len(l.refresh_token) == 0 { return expired_msg(k) }
    let url = issuer_for(env, k) + kind_token_path(k)
    var ks = StrVec.new(); var vs = StrVec.new()
    ks.push("grant_type"); vs.push("refresh_token")
    ks.push("refresh_token"); vs.push(l.refresh_token)
    ks.push("client_id"); vs.push(kind_client_id(k))
    if k == KIND_CODEX { ks.push("scope"); vs.push("openid profile email") }
    let r = token_post(env, url, ks, vs, cancel)
    if !r.ok || r.status < 200 || r.status >= 300 {
        let e = format_endpoint_err("token endpoint", r)
        if str.find(e, "invalid_grant") >= 0 || str.find(e, "refresh_token_expired") >= 0 ||
           str.find(e, "refresh_token_reused") >= 0 || str.find(e, "refresh_token_invalidated") >= 0 ||
           str.find(e, "invalid_token") >= 0 {
            return expired_msg(k)
        }
        return e
    }
    apply_tokens(k, mut l, r.body_str, oauth.now_s())
}

/// File-locked shared refresh: prevents rotating refresh tokens from racing across threads or processes.
@cold
pub fn refresh_shared(env: Dict, k: i64, stale_token: str, cancel: scope.CancelToken) -> LoginResult with fs.Read + fs.Write {
    let cdir = util.cache_home(env)
    let _ = fs.mkdir_all(cdir)
    let lpath = util.path_join(cdir, "login-" + kind_id(k) + ".lock")
    var lfd: i64 = -1
    var tries: i64 = 0
    while lfd < 0 && tries < 1500 {
        lfd = fs.lock_file(lpath, true)
        if lfd < 0 {
            if cancel.requested() {
                return LoginResult { ok: false, login: empty_login(), err: "cancelled" }
            }
            thread.sleep_ns(10_000_000)
            tries += 1
        }
    }
    defer { if lfd >= 0 { fs.unlock_file(lfd) } }

    var l = load_login(env, k)
    if !l.valid { return LoginResult { ok: false, login: empty_login(), err: not_signed_in_msg(k) } }
    if !str.eq(l.access_token, stale_token) && !is_stale(l, oauth.now_s()) {
        return LoginResult { ok: true, login: l, err: "" }
    }
    let err = refresh_login(env, k, mut l, cancel)
    if str.len(err) > 0 { return LoginResult { ok: false, login: empty_login(), err: err } }
    if !save_login(env, k, l) {
        return LoginResult { ok: false, login: empty_login(), err: "cannot store the refreshed sign-in (the OS keychain refused it and the fallback file is not writable)" }
    }
    LoginResult { ok: true, login: l, err: "" }
}

pub fn subscription_headers(k: i64, model_id: str, account: str, session: str) -> str {
    var sb = StringBuilder.new()
    if k == KIND_CODEX {
        if str.len(account) > 0 { sb.push_str("chatgpt-account-id: " + account + "\n") }
        sb.push_str("originator: oi\nOpenAI-Beta: responses=experimental\n")
        if str.len(session) > 0 { sb.push_str("session_id: " + session + "\n") }
    } else if k == KIND_GROK {
        sb.push_str("X-XAI-Token-Auth: xai-grok-cli\n")
        sb.push_str("x-grok-model-override: " + model_id + "\n")
        if str.len(session) > 0 { sb.push_str("x-grok-conv-id: " + session + "\n") }
    }
    sb.finish()
}

pub fn is_usage_limit(err_body: str) -> bool {
    str.find(err_body, "usage_limit_reached") >= 0 || str.find(err_body, "usage_not_included") >= 0
}

pub fn cache_path(env: Dict, k: i64) -> str {
    util.path_join(util.cache_home(env), kind_id(k) + "-catalog.json")
}

/// Loads cached subscription model lists into `cat`.
pub fn load_models_into(mut cat: catalog.Catalog, env: Dict) with fs.Read {
    var idx: i64 = 1
    while idx <= 2 {
        let p = cache_path(env, idx)
        if fs.exists(p) {
            let txt = fs.read_text(p)
            if str.len(txt) > 0 {
                let _ = cat.merge_json(txt)
            }
        }
        idx += 1
    }
}

@cold
pub fn fetch_models(env: Dict, cat: catalog.Catalog, k: i64, l: Login, cancel: scope.CancelToken) -> str with fs.Read + fs.Write {
    let pidx = cat.provider_index(kind_id(k))
    let base = if pidx >= 0 && str.len(cat.prov_urls.get(pidx)) > 0 { cat.prov_urls.get(pidx) } else { catalog.default_base_url(kind_id(k)) }
    let url = if k == KIND_CODEX { base + "/models?client_version=" + CODEX_CLIENT_VERSION } else { base + "/models" }
    var hdrs = "Authorization: Bearer " + l.access_token + "\nAccept: application/json\n"
    if k == KIND_CODEX {
        if str.len(l.account_id) > 0 { hdrs = hdrs + "chatgpt-account-id: " + l.account_id + "\n" }
        hdrs = hdrs + "originator: oi\n"
    } else {
        hdrs = hdrs + "X-XAI-Token-Auth: xai-grok-cli\n"
    }
    let r = transport.fetch(env, "GET", url, "", "", hdrs, 20000, 4194304, cancel)
    if !r.ok || r.status < 200 || r.status >= 300 { return format_endpoint_err("models endpoint", r) }
    let doc = models_doc(k, r.body_str)
    if str.len(doc) == 0 { return "no models in the response" }
    if !util.write_file_mkdir(cache_path(env, k), doc) { return "cannot write the model cache" }
    ""
}

@cold
pub fn models_doc(k: i64, raw_json: str) -> str {
    let d = json.parse(raw_json)
    if !d.is_valid() || d.node_kind(0) != json_util.J_OBJECT { return "" }
    var mb = StringBuilder.new()
    var count: i64 = 0
    if k == KIND_CODEX {
        let arr = d.obj_find(0, "models")
        if arr < 0 || d.node_kind(arr) != json_util.J_ARRAY { return "" }
        let end = d.node_end(arr)
        var cur = arr + 1
        while cur < end {
            if d.node_kind(cur) == json_util.J_OBJECT {
                let slug = json_util.obj_str_or(d, cur, "slug", "")
                let vis = json_util.obj_str_or(d, cur, "visibility", "list")
                if str.len(slug) > 0 && str.eq(vis, "list") {
                    if count > 0 { mb.push_byte(44) }
                    count += 1
                    let name = json_util.obj_str_or(d, cur, "display_name", slug)
                    let ctx = json_util.obj_i64_or(d, cur, "context_window", 272000)
                    let inputs = json_util.arr_strings(d, d.obj_find(cur, "input_modalities"))
                    var imgs = false
                    var has_pdf = false
                    var aud = false
                    var ii: i64 = 0
                    while ii < inputs.len() {
                        let s = inputs.get(ii)
                        if str.starts_with(s, "image") { imgs = true }
                        if str.eq(s, "pdf") || str.eq(s, "application/pdf") { has_pdf = true }
                        if str.starts_with(s, "audio") { aud = true }
                        ii += 1
                    }
                    var effs = StrVec.new()
                    let srl = d.obj_find(cur, "supported_reasoning_levels")
                    if srl >= 0 && d.node_kind(srl) == json_util.J_ARRAY {
                        let se = d.node_end(srl)
                        var sc = srl + 1
                        while sc < se {
                            if d.node_kind(sc) == json_util.J_OBJECT {
                                let ef = json_util.obj_str_or(d, sc, "effort", "")
                                if str.eq(ef, "low") || str.eq(ef, "medium") || str.eq(ef, "high") || str.eq(ef, "xhigh") || str.eq(ef, "max") {
                                    effs.push(ef)
                                }
                            }
                            sc = d.node_next(sc)
                        }
                    }
                    mb.push_str(json_util.quote(slug) + ":{\"name\":" + json_util.quote(name) +
                                ",\"context\":" + str.from_i64(ctx) + ",\"max_output\":128000,\"efforts\":" +
                                json_util.strvec_to_json(effs) + ",\"temperature\":false,\"images\":" +
                                (if imgs { "true" } else { "false" }) + ",\"pdf\":" +
                                (if imgs || has_pdf { "true" } else { "false" }) +
                                ",\"audio\":" + (if aud { "true" } else { "false" }) + "}")
                }
            }
            cur = d.node_next(cur)
        }
    } else {
        let arr = d.obj_find(0, "data")
        if arr < 0 || d.node_kind(arr) != json_util.J_ARRAY { return "" }
        let end = d.node_end(arr)
        var cur = arr + 1
        while cur < end {
            if d.node_kind(cur) == json_util.J_OBJECT {
                let id = json_util.obj_str_or(d, cur, "id", "")
                if str.len(id) > 0 {
                    if count > 0 { mb.push_byte(44) }
                    count += 1
                    var ctx = json_util.obj_i64_or(d, cur, "context_window", 0)
                    if ctx == 0 { ctx = json_util.obj_i64_or(d, cur, "context_length", 0) }
                    if ctx == 0 { ctx = json_util.obj_i64_or(d, cur, "max_context_length", 256000) }
                    var out_n = json_util.obj_i64_or(d, cur, "max_output_tokens", 64000)
                    if out_n == 0 { out_n = 64000 }
                    let nm = json_util.obj_str_or(d, cur, "name", json_util.obj_str_or(d, cur, "display_name", id))
                    let inputs = json_util.arr_strings(d, d.obj_find(cur, "input_modalities"))
                    var imgs = false; var has_pdf = false; var aud = false
                    var ii: i64 = 0
                    while ii < inputs.len() {
                        let s = inputs.get(ii)
                        if str.starts_with(s, "image") { imgs = true }
                        if str.eq(s, "pdf") || str.eq(s, "application/pdf") { has_pdf = true }
                        if str.starts_with(s, "audio") { aud = true }
                        ii += 1
                    }
                    mb.push_str(json_util.quote(id) + ":{\"name\":" + json_util.quote(nm) +
                                ",\"context\":" + str.from_i64(ctx) + ",\"max_output\":" + str.from_i64(out_n) +
                                ",\"reasoning\":true,\"images\":" + (if imgs { "true" } else { "false" }) +
                                ",\"pdf\":" + (if has_pdf { "true" } else { "false" }) +
                                ",\"audio\":" + (if aud { "true" } else { "false" }) + "}")
                }
            }
            cur = d.node_next(cur)
        }
    }
    if count == 0 { return "" }
    "{" + json_util.quote(kind_id(k)) + ":{\"models\":{" + mb.finish() + "}}}"
}

@cold
pub fn login_browser(env: Dict, cat: catalog.Catalog, k: i64, cancel: scope.CancelToken) -> LoginResult with fs.Read + fs.Write {
    var listener = TcpListener.bind("127.0.0.1", kind_redirect_port(k))
    if !listener.is_valid() {
        let msg = if k == KIND_CODEX {
            "cannot listen on 127.0.0.1:1455 for the redirect: is another oi or Codex login running?"
        } else {
            "cannot listen on 127.0.0.1 for the redirect"
        }
        return LoginResult { ok: false, login: empty_login(), err: msg }
    }
    defer { listener.close() }
    let port = oauth.listener_port(listener)
    let redirect_uri = "http://" + kind_redirect_host(k) + ":" + str.from_i64(port) + kind_redirect_path(k)
    let verifier = oauth.random_token()
    let state = oauth.random_token()

    var ks = StrVec.new(); var vs = StrVec.new()
    ks.push("response_type"); vs.push("code")
    ks.push("client_id"); vs.push(kind_client_id(k))
    ks.push("redirect_uri"); vs.push(redirect_uri)
    ks.push("scope"); vs.push(kind_scope(k))
    ks.push("code_challenge"); vs.push(oauth.challenge_s256(verifier))
    ks.push("code_challenge_method"); vs.push("S256")
    ks.push("state"); vs.push(state)
    if k == KIND_CODEX {
        ks.push("id_token_add_organizations"); vs.push("true")
        ks.push("codex_cli_simplified_flow"); vs.push("true")
        ks.push("originator"); vs.push("oi")
    } else {
        ks.push("nonce"); vs.push(oauth.random_token())
    }
    let url = issuer_for(env, k) + kind_authorize_path(k) + "?" + oauth.form_encode(ks, vs)
    println("Open this URL to sign in to " + kind_name(k) + ":\n\n  " + url + "\n\nWaiting for the browser to redirect to " + redirect_uri + " ...")
    if str.len(util.env_get(env, "OI_NO_BROWSER")) == 0 { oauth.open_browser(url) }

    let cb = oauth.await_callback(listener, state, kind_redirect_path(k), "", false, oauth.CALLBACK_TIMEOUT_MS)
    if !cb.ok { return LoginResult { ok: false, login: empty_login(), err: cb.err } }

    var tks = StrVec.new(); var tvs = StrVec.new()
    tks.push("grant_type"); tvs.push("authorization_code")
    tks.push("code"); tvs.push(cb.code)
    tks.push("redirect_uri"); tvs.push(redirect_uri)
    tks.push("client_id"); tvs.push(kind_client_id(k))
    tks.push("code_verifier"); tvs.push(verifier)
    let tr = token_post(env, issuer_for(env, k) + kind_token_path(k), tks, tvs, cancel)
    if !tr.ok || tr.status < 200 || tr.status >= 300 {
        return LoginResult { ok: false, login: empty_login(), err: format_endpoint_err("token endpoint", tr) }
    }
    store_token_resp(env, cat, k, tr.body_str, cancel)
}

fn store_token_resp(env: Dict, cat: catalog.Catalog, k: i64, resp_json: str, cancel: scope.CancelToken) -> LoginResult with fs.Read + fs.Write {
    var l = empty_login()
    let err = apply_tokens(k, mut l, resp_json, oauth.now_s())
    if str.len(err) > 0 { return LoginResult { ok: false, login: empty_login(), err: err } }
    if !save_login(env, k, l) {
        return LoginResult { ok: false, login: empty_login(), err: "cannot store the sign-in (the OS keychain refused it and the fallback file is not writable)" }
    }
    let _ = fetch_models(env, cat, k, l, cancel)
    LoginResult { ok: true, login: l, err: "" }
}

@cold
pub fn login_device(env: Dict, cat: catalog.Catalog, k: i64, cancel: scope.CancelToken) -> LoginResult with fs.Read + fs.Write {
    let iss = issuer_for(env, k)
    if k == KIND_CODEX {
        let r = transport.fetch(env, "POST", iss + kind_device_path(k), "{\"client_id\":" + json_util.quote(kind_client_id(k)) + "}", "application/json", "", oauth.TOKEN_TIMEOUT_MS, 262144, cancel)
        if !r.ok { return LoginResult { ok: false, login: empty_login(), err: "device authorization endpoint: " + r.err } }
        if r.status == 404 {
            return LoginResult { ok: false, login: empty_login(), err: "device code login is not enabled for this ChatGPT server; run `oi login codex` or enable device code sign-in in ChatGPT security settings" }
        }
        if r.status < 200 || r.status >= 300 {
            return LoginResult { ok: false, login: empty_login(), err: format_endpoint_err("device authorization endpoint", r) }
        }
        let d = json.parse(r.body_str)
        let daid = json_util.obj_str_or(d, 0, "device_auth_id", "")
        let ucode = json_util.obj_str_or(d, 0, "user_code", json_util.obj_str_or(d, 0, "usercode", ""))
        if str.len(daid) == 0 || str.len(ucode) == 0 {
            return LoginResult { ok: false, login: empty_login(), err: "the device authorization endpoint returned no device_auth_id or user_code" }
        }
        var interval = parse_int_like(d, 0, "interval", 5)
        if interval < 1 { interval = 1 }
        var exp_in = parse_int_like(d, 0, "expires_in", 900)
        if exp_in < 60 { exp_in = 60 }
        println("To sign in to ChatGPT, open\n\n  " + iss + "/codex/device\n\nand enter the code " + ucode + "\n\nWaiting for the sign-in ...")
        let deadline = oauth.now_s() + exp_in
        let poll_body = "{\"device_auth_id\":" + json_util.quote(daid) + ",\"user_code\":" + json_util.quote(ucode) + "}"
        while true {
            let pr = transport.fetch(env, "POST", iss + "/api/accounts/deviceauth/token", poll_body, "application/json", "", oauth.TOKEN_TIMEOUT_MS, 262144, cancel)
            if !pr.ok { return LoginResult { ok: false, login: empty_login(), err: "device authorization endpoint: " + pr.err } }
            if pr.status >= 200 && pr.status < 300 {
                let pd = json.parse(pr.body_str)
                let code = json_util.obj_str_or(pd, 0, "authorization_code", "")
                let ver = json_util.obj_str_or(pd, 0, "code_verifier", "")
                if str.len(code) == 0 || str.len(ver) == 0 {
                    return LoginResult { ok: false, login: empty_login(), err: "the device authorization endpoint returned no authorization_code or code_verifier" }
                }
                var tks = StrVec.new(); var tvs = StrVec.new()
                tks.push("grant_type"); tvs.push("authorization_code")
                tks.push("code"); tvs.push(code)
                tks.push("redirect_uri"); tvs.push(iss + "/deviceauth/callback")
                tks.push("client_id"); tvs.push(kind_client_id(k))
                tks.push("code_verifier"); tvs.push(ver)
                let tr = token_post(env, iss + kind_token_path(k), tks, tvs, cancel)
                if !tr.ok || tr.status < 200 || tr.status >= 300 {
                    return LoginResult { ok: false, login: empty_login(), err: format_endpoint_err("token endpoint", tr) }
                }
                return store_token_resp(env, cat, k, tr.body_str, cancel)
            }
            if pr.status == 429 { interval += 5 }
            else if pr.status != 403 && pr.status != 404 {
                return LoginResult { ok: false, login: empty_login(), err: format_endpoint_err("device authorization endpoint", pr) }
            }
            let rem = deadline - oauth.now_s()
            if rem <= 0 { return LoginResult { ok: false, login: empty_login(), err: "the device code expired before the sign-in finished" } }
            let sl = if interval < rem { interval } else { rem }
            thread.sleep_ns(sl * 1_000_000_000)
        }
    }

    // Grok RFC 8628 device flow
    var sks = StrVec.new(); var svs = StrVec.new()
    sks.push("client_id"); svs.push(kind_client_id(k))
    sks.push("scope"); svs.push(kind_scope(k))
    let sr = token_post(env, iss + kind_device_path(k), sks, svs, cancel)
    if !sr.ok || sr.status < 200 || sr.status >= 300 {
        return LoginResult { ok: false, login: empty_login(), err: format_endpoint_err("device authorization endpoint", sr) }
    }
    let sd = json.parse(sr.body_str)
    let dcode = json_util.obj_str_or(sd, 0, "device_code", "")
    if str.len(dcode) == 0 { return LoginResult { ok: false, login: empty_login(), err: "the device authorization endpoint returned no device_code" } }
    var interval = parse_int_like(sd, 0, "interval", 5)
    if interval < 1 { interval = 1 }
    var exp_in = parse_int_like(sd, 0, "expires_in", 900)
    if exp_in < 60 { exp_in = 60 }
    let verify = json_util.obj_str_or(sd, 0, "verification_uri_complete", json_util.obj_str_or(sd, 0, "verification_uri", ""))
    let ucode = json_util.obj_str_or(sd, 0, "user_code", "")
    println("To sign in to Grok, open\n\n  " + verify + "\n\nand enter the code " + ucode + "\n\nWaiting for the sign-in ...")
    let deadline = oauth.now_s() + exp_in
    while oauth.now_s() < deadline {
        thread.sleep_ns(interval * 1_000_000_000)
        var tks = StrVec.new(); var tvs = StrVec.new()
        tks.push("grant_type"); tvs.push("urn:ietf:params:oauth:grant-type:device_code")
        tks.push("device_code"); tvs.push(dcode)
        tks.push("client_id"); tvs.push(kind_client_id(k))
        let tr = token_post(env, iss + kind_token_path(k), tks, tvs, cancel)
        if tr.ok && tr.status >= 200 && tr.status < 300 {
            return store_token_resp(env, cat, k, tr.body_str, cancel)
        }
        let err = format_endpoint_err("token endpoint", tr)
        if str.find(err, "authorization_pending") >= 0 { continue }
        if str.find(err, "slow_down") >= 0 { interval += 5; continue }
        return LoginResult { ok: false, login: empty_login(), err: err }
    }
    LoginResult { ok: false, login: empty_login(), err: "the device code expired before the sign-in finished" }
}

fn parse_int_like(d: json.JsonDoc, idx: i64, key: str, def: i64) -> i64 {
    let f = d.obj_find(idx, key)
    if f < 0 { return def }
    let k = d.node_kind(f)
    if k == json_util.J_INT { return d.node_i64(f) }
    if k == json_util.J_STRING { return str.parse_i64_or(util.trim_space(d.node_str(f)), def) }
    def
}

@cold
pub fn logout(env: Dict, k: i64, cancel: scope.CancelToken) -> bool with fs.Read + fs.Write {
    let l = load_login(env, k)
    if !l.valid { return false }
    if str.len(l.refresh_token) > 0 {
        var ks = StrVec.new(); var vs = StrVec.new()
        ks.push("token"); vs.push(l.refresh_token)
        ks.push("token_type_hint"); vs.push("refresh_token")
        ks.push("client_id"); vs.push(kind_client_id(k))
        let _ = token_post(env, issuer_for(env, k) + kind_revoke_path(k), ks, vs, cancel)
    }
    let _ = secrets.keychain_delete(env, kind_item(k))
    let _ = fs.remove(cache_path(env, k))
    true
}

pub fn human_span(secs_in: i64) -> str {
    let s = if secs_in < 0 { 0 } else { secs_in }
    let d = s / 86400
    let h = (s % 86400) / 3600
    let m = (s % 3600) / 60
    if d > 0 && h == 0 { return str.from_i64(d) + "d" }
    if d > 0 { return str.from_i64(d) + "d" + str.from_i64(h) + "h" }
    if h > 0 && m == 0 { return str.from_i64(h) + "h" }
    if h > 0 { return str.from_i64(h) + "h" + str.from_i64(m) + "m" }
    if m > 0 { return str.from_i64(m) + "m" }
    str.from_i64(s) + "s"
}

@cold
pub fn usage_report(env: Dict, cat: catalog.Catalog, k: i64, raw: bool, cancel: scope.CancelToken) -> str with fs.Read + fs.Write {
    var l = load_login(env, k)
    if !l.valid { return "ERROR:" + not_signed_in_msg(k) }
    if is_stale(l, oauth.now_s()) {
        let rr = refresh_shared(env, k, l.access_token, cancel)
        if !rr.ok { return "ERROR:" + rr.err }
        l = rr.login
    }
    if k == KIND_GROK { return "ERROR:Grok does not report plan usage to oi yet; see grok.com" }
    let pidx = cat.provider_index("codex")
    let base = if pidx >= 0 && str.len(cat.prov_urls.get(pidx)) > 0 { cat.prov_urls.get(pidx) } else { catalog.default_base_url("codex") }
    let root = if str.ends_with(base, "/codex") { str.slice(base, 0, str.len(base) - 6) } else { base }
    var hdrs = "Authorization: Bearer " + l.access_token + "\noriginator: oi\nAccept: application/json\n"
    if str.len(l.account_id) > 0 { hdrs = hdrs + "chatgpt-account-id: " + l.account_id + "\n" }
    let r = transport.fetch(env, "GET", root + "/wham/usage", "", "", hdrs, 20000, 1048576, cancel)
    if !r.ok || r.status < 200 || r.status >= 300 { return "ERROR:" + format_endpoint_err("usage endpoint", r) }
    if raw { return r.body_str + "\n" }
    let d = json.parse(r.body_str)
    if !d.is_valid() { return "ERROR:the response is not JSON" }
    let plan = json_util.obj_str_or(d, 0, "plan_type", l.plan)
    var sb = StringBuilder.new()
    sb.push_str("ChatGPT " + plan + " plan" + (if str.len(l.email) > 0 { " · " + l.email } else { "" }) + "\n")
    let rl = d.obj_find(0, "rate_limit")
    if rl >= 0 && d.node_kind(rl) == json_util.J_OBJECT {
        var wi: i64 = 0
        while wi < 2 {
            let wkey = if wi == 0 { "primary_window" } else { "secondary_window" }
            let wdef = if wi == 0 { "short window" } else { "weekly" }
            wi += 1
            let x = d.obj_find(rl, wkey)
            if x < 0 || d.node_kind(x) != json_util.J_OBJECT { continue }
            let span = json_util.obj_i64_or(d, x, "limit_window_seconds", 0)
            let label = if span > 0 { human_span(span) } else { wdef }
            var used = json_util.obj_i64_or(d, x, "used_percent", 0)
            if used < 0 { used = 0 }
            if used > 100 { used = 100 }
            let reset = human_span(json_util.obj_i64_or(d, x, "reset_after_seconds", 0))
            sb.push_str("  " + label + "  " + str.from_i64(used) + "% used · resets in " + reset + "\n")
        }
        if json_util.obj_bool_or(d, rl, "limit_reached", false) {
            sb.push_str("  the limit is reached\n")
        }
    }
    let cr = d.obj_find(0, "credits")
    if cr >= 0 && d.node_kind(cr) == json_util.J_OBJECT {
        if json_util.obj_bool_or(d, cr, "unlimited", false) {
            sb.push_str("  credits  unlimited\n")
        } else {
            let bal = json_util.obj_str_or(d, cr, "balance", "")
            if str.len(bal) > 0 { sb.push_str("  credits  " + bal + "\n") }
        }
    }
    sb.finish()
}

test "Codex catalog refresh retains audio support and fixed reasoning efforts" {
    let raw = "{\"models\":[{\"slug\":\"gpt-6.3-astra\",\"input_modalities\":[\"text\",\"image\",\"audio\"]," +
              "\"supported_reasoning_levels\":[{\"effort\":\"max\"},{\"effort\":\"persistent\"}]}]}"
    var cat = catalog.Catalog.new()
    assert(cat.merge_json(models_doc(KIND_CODEX, raw)))
    let m = cat.resolve_exact("codex/gpt-6.3-astra")
    assert(m.audio && m.images && m.reasoning && str.eq(m.efforts, "max"))
}

test "subscription jwt login roundtrip and human_span" {
    let payload = "{\"email\":\"u@e.com\",\"https://api.openai.com/auth\":{\"chatgpt_account_id\":\"acct_1\",\"chatgpt_plan_type\":\"plus\"}}"
    let tok = "eyJhbGciOiJub25lIn0." + util.trim_end_chars(enc.base64url_encode_str(payload), "=") + ".sig"
    var l = empty_login()
    let err = apply_tokens(KIND_CODEX, mut l, "{\"access_token\":" + json_util.quote(tok) + ",\"id_token\":" + json_util.quote(tok) + ",\"expires_in\":3600}", 1000)
    assert(str.len(err) == 0 && str.eq(l.account_id, "acct_1") && str.eq(l.plan, "plus") && str.eq(l.email, "u@e.com") && l.expires_at == 4600)
    let back = parse_login(login_to_json(l))
    assert(back.valid && str.eq(back.account_id, "acct_1"))
    assert(str.eq(human_span(18000), "5h") && str.eq(human_span(604800), "7d"))
}
