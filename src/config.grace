//! Configuration hierarchy:
//!   defaults -> ~/.config/oi/config.json (trusted)
//!            -> <cwd>/.oi/config.json (untrusted)
//!            -> ~/.config/oi/projects.json[cwd] (trusted)
//!            -> OI_* env vars -> CLI flags

use std.str
use std.fs
use std.sys
use std.json
use std.json.{JsonDoc}
use std.collections.{Dict}
use util
use json_util
use rules

pub const MODE_ASK: i64       = 0
pub const MODE_AUTO: i64      = 1
pub const MODE_YOLO: i64      = 2
pub const MODE_READ_ONLY: i64 = 3

pub const SANDBOX_OFF: i64     = 0
pub const SANDBOX_ON: i64      = 1
pub const SANDBOX_REQUIRE: i64 = 2

pub const CACHE_5M: i64  = 0
pub const CACHE_1H: i64  = 1
pub const CACHE_OFF: i64 = 2

pub const SUBAGENTS_ON: i64       = 0
pub const SUBAGENTS_EXPLICIT: i64 = 1
pub const SUBAGENTS_OFF: i64      = 2

pub const HOOK_SESSION_START: i64 = 0
pub const HOOK_USER_PROMPT: i64   = 1
pub const HOOK_BEFORE_TOOL: i64   = 2
pub const HOOK_AFTER_TOOL: i64    = 3
pub const HOOK_STOP: i64          = 4
pub const HOOK_NOTIFICATION: i64  = 5

pub const DEFAULT_MODEL: str = "anthropic/claude-opus-5-5"

pub fn parse_mode(s: str) -> i64 {
    if str.eq(s, "ask") { return MODE_ASK }
    if str.eq(s, "auto") { return MODE_AUTO }
    if str.eq(s, "yolo") { return MODE_YOLO }
    if str.eq(s, "read-only") || str.eq(s, "readonly") || str.eq(s, "read_only") { return MODE_READ_ONLY }
    -1
}

pub fn mode_name(m: i64) -> str {
    if m == MODE_ASK { return "ask" }
    if m == MODE_AUTO { return "auto" }
    if m == MODE_YOLO { return "yolo" }
    if m == MODE_READ_ONLY { return "read-only" }
    "auto"
}

pub fn mode_next(m: i64) -> i64 {
    if m == MODE_ASK { return MODE_AUTO }
    if m == MODE_AUTO { return MODE_YOLO }
    if m == MODE_YOLO { return MODE_READ_ONLY }
    MODE_ASK
}

pub fn sandbox_name(s: i64) -> str {
    if s == SANDBOX_OFF { return "off" }
    if s == SANDBOX_REQUIRE { return "require" }
    "on"
}

pub fn effort_levels() -> StrVec {
    var out = StrVec.new()
    out.push("none")
    out.push("minimal")
    out.push("low")
    out.push("medium")
    out.push("high")
    out.push("xhigh")
    out.push("max")
    out
}

pub fn is_valid_effort(s: str) -> bool {
    str.eq(s, "none") || str.eq(s, "minimal") || str.eq(s, "low") ||
    str.eq(s, "medium") || str.eq(s, "high") || str.eq(s, "xhigh") || str.eq(s, "max")
}

pub fn mode_rank(m: i64) -> i64 {
    if m == MODE_READ_ONLY { return 0 }
    if m == MODE_ASK { return 1 }
    if m == MODE_AUTO { return 2 }
    3 // MODE_YOLO
}

pub fn mode_stricter(a: i64, b: i64) -> i64 {
    if mode_rank(a) <= mode_rank(b) { a } else { b }
}

pub fn parse_sandbox(s: str) -> i64 {
    if str.eq(s, "off") { return SANDBOX_OFF }
    if str.eq(s, "on") || str.eq(s, "auto") { return SANDBOX_ON }
    if str.eq(s, "require") { return SANDBOX_REQUIRE }
    -1
}

pub fn parse_hook_event(s: str) -> i64 {
    if str.eq(s, "session_start") { return HOOK_SESSION_START }
    if str.eq(s, "user_prompt") { return HOOK_USER_PROMPT }
    if str.eq(s, "before_tool") { return HOOK_BEFORE_TOOL }
    if str.eq(s, "after_tool") { return HOOK_AFTER_TOOL }
    if str.eq(s, "stop") { return HOOK_STOP }
    if str.eq(s, "notification") { return HOOK_NOTIFICATION }
    -1
}

pub fn hook_event_name(ev: i64) -> str {
    if ev == HOOK_SESSION_START { return "session_start" }
    if ev == HOOK_USER_PROMPT { return "user_prompt" }
    if ev == HOOK_BEFORE_TOOL { return "before_tool" }
    if ev == HOOK_AFTER_TOOL { return "after_tool" }
    if ev == HOOK_STOP { return "stop" }
    "notification"
}

pub struct Config {
    pub cwd: str,
    pub data_dir: str,
    pub db_path: str,
    pub no_save: bool,
    pub provider: str,
    pub model: str,
    pub effort: str,
    pub fast: bool,
    pub max_tokens: i64,
    pub prompt_cache: i64,
    /// Merged `providers` JSON object string ("" if none).
    pub providers_json: str,
    pub mode: i64,
    pub sandbox: i64,
    pub network: bool,
    pub write_roots: StrVec,
    pub max_steps: i64,
    pub compact_threshold: i64,
    pub mock_script: str,
    pub bash_timeout_ms: i64,
    pub codemode_mem_mb: i64,
    pub codemode_ms: i64,
    pub plugin_mem_mb: i64,
    pub plugin_files: StrVec,
    pub no_plugins: bool,
    /// Parallel arrays for per-plugin settings (`plugins.<name>`).
    pub plugin_names: StrVec,
    pub plugin_enabled: Vec[i64],
    pub plugin_options: StrVec, // JSON object string
    pub plugin_nets: StrVec,    // newline-separated hosts
    pub plugin_secrets: StrVec, // JSON array of {name,env,keychain,prefix}
    pub auto_update: bool,
    pub titles: bool,
    pub title_model: str,
    pub subagents: i64,
    pub subagent_max_parallel: i64,
    pub subagent_max_depth: i64,
    pub budget_usd: f64,
    pub mode_by_user: bool,
    // Auto-mode reviewer
    pub auto_mode_model: str,
    pub auto_mode_env: StrVec,
    pub auto_mode_allow: StrVec,
    pub auto_mode_deny: StrVec,
    // Permission rules
    pub permissions: rules.RuleSet,
    // Shell hooks (parallel arrays)
    pub hook_events: Vec[i64],
    pub hook_cmds: StrVec,
    pub hook_matchers: StrVec,
    pub hook_timeouts: Vec[i64],
    pub hook_trusteds: Vec[i64],
    // Web fetch & search
    pub web_fetch_allow_private_dns: bool,
    pub web_search_provider: str,
    pub web_search_url: str,
    pub web_search_key_env: str,
    pub web_search_key_keychain: str,
    // Skills
    pub skills_shared_roots: bool,
    pub skills_exclude: StrVec,
    pub skills_root_paths: StrVec,
    pub skills_root_trusted: Vec[i64],
}

pub fn defaults(env: Dict) -> Config {
    let cwd = sys.cwd()
    let dd = util.data_home(env)
    Config {
        cwd: cwd,
        data_dir: util.str_clone(dd),
        db_path: util.path_join(dd, "oi.db"),
        no_save: false,
        provider: "",
        model: DEFAULT_MODEL,
        effort: "high",
        fast: false,
        max_tokens: 0,
        prompt_cache: CACHE_5M,
        providers_json: "",
        mode: MODE_AUTO,
        sandbox: SANDBOX_OFF,
        network: true,
        write_roots: StrVec.new(),
        max_steps: 200,
        compact_threshold: 400_000,
        mock_script: "",
        bash_timeout_ms: 120_000,
        codemode_mem_mb: 64,
        codemode_ms: 60_000,
        plugin_mem_mb: 128,
        plugin_files: StrVec.new(),
        no_plugins: false,
        plugin_names: StrVec.new(),
        plugin_enabled: Vec.new(),
        plugin_options: StrVec.new(),
        plugin_nets: StrVec.new(),
        plugin_secrets: StrVec.new(),
        auto_update: true,
        titles: true,
        title_model: "",
        subagents: SUBAGENTS_ON,
        subagent_max_parallel: 6,
        subagent_max_depth: 1,
        budget_usd: 0.0,
        mode_by_user: false,
        auto_mode_model: "",
        auto_mode_env: StrVec.new(),
        auto_mode_allow: StrVec.new(),
        auto_mode_deny: StrVec.new(),
        permissions: rules.RuleSet.new(),
        hook_events: Vec.new(),
        hook_cmds: StrVec.new(),
        hook_matchers: StrVec.new(),
        hook_timeouts: Vec.new(),
        hook_trusteds: Vec.new(),
        web_fetch_allow_private_dns: false,
        web_search_provider: "",
        web_search_url: "",
        web_search_key_env: "",
        web_search_key_keychain: "",
        skills_shared_roots: true,
        skills_exclude: StrVec.new(),
        skills_root_paths: StrVec.new(),
        skills_root_trusted: Vec.new(),
    }
}

pub fn projects_path(env: Dict) -> str {
    util.path_join(util.config_home(env), "projects.json")
}

pub fn clone_config(c: Config) -> Config {
    Config {
        cwd: util.str_clone(c.cwd),
        data_dir: util.str_clone(c.data_dir),
        db_path: util.str_clone(c.db_path),
        no_save: c.no_save,
        provider: util.str_clone(c.provider),
        model: util.str_clone(c.model),
        effort: util.str_clone(c.effort),
        fast: c.fast,
        max_tokens: c.max_tokens,
        prompt_cache: c.prompt_cache,
        providers_json: util.str_clone(c.providers_json),
        mode: c.mode,
        sandbox: c.sandbox,
        network: c.network,
        write_roots: util.clone_strvec(c.write_roots),
        max_steps: c.max_steps,
        compact_threshold: c.compact_threshold,
        mock_script: util.str_clone(c.mock_script),
        bash_timeout_ms: c.bash_timeout_ms,
        codemode_mem_mb: c.codemode_mem_mb,
        codemode_ms: c.codemode_ms,
        plugin_mem_mb: c.plugin_mem_mb,
        plugin_files: util.clone_strvec(c.plugin_files),
        no_plugins: c.no_plugins,
        plugin_names: util.clone_strvec(c.plugin_names),
        plugin_enabled: util.clone_i64_vec(c.plugin_enabled),
        plugin_options: util.clone_strvec(c.plugin_options),
        plugin_nets: util.clone_strvec(c.plugin_nets),
        plugin_secrets: util.clone_strvec(c.plugin_secrets),
        auto_update: c.auto_update,
        titles: c.titles,
        title_model: util.str_clone(c.title_model),
        subagents: c.subagents,
        subagent_max_parallel: c.subagent_max_parallel,
        subagent_max_depth: c.subagent_max_depth,
        budget_usd: c.budget_usd,
        mode_by_user: c.mode_by_user,
        auto_mode_model: util.str_clone(c.auto_mode_model),
        auto_mode_env: util.clone_strvec(c.auto_mode_env),
        auto_mode_allow: util.clone_strvec(c.auto_mode_allow),
        auto_mode_deny: util.clone_strvec(c.auto_mode_deny),
        permissions: rules.clone_ruleset(c.permissions),
        hook_events: util.clone_i64_vec(c.hook_events),
        hook_cmds: util.clone_strvec(c.hook_cmds),
        hook_matchers: util.clone_strvec(c.hook_matchers),
        hook_timeouts: util.clone_i64_vec(c.hook_timeouts),
        hook_trusteds: util.clone_i64_vec(c.hook_trusteds),
        web_fetch_allow_private_dns: c.web_fetch_allow_private_dns,
        web_search_provider: util.str_clone(c.web_search_provider),
        web_search_url: util.str_clone(c.web_search_url),
        web_search_key_env: util.str_clone(c.web_search_key_env),
        web_search_key_keychain: util.str_clone(c.web_search_key_keychain),
        skills_shared_roots: c.skills_shared_roots,
        skills_exclude: util.clone_strvec(c.skills_exclude),
        skills_root_paths: util.clone_strvec(c.skills_root_paths),
        skills_root_trusted: util.clone_i64_vec(c.skills_root_trusted),
    }
}

impl Config {
    pub fn find_plugin(self, name: str) -> i64 {
        var i: i64 = 0
        while i < self.plugin_names.len() {
            if str.eq(self.plugin_names.get(i), name) { return i }
            i += 1
        }
        -1
    }

    pub fn plugin_is_enabled(self, name: str) -> bool {
        let idx = self.find_plugin(name)
        if idx < 0 { return true }
        self.plugin_enabled[idx] != 0
    }

    pub fn plugin_options_json(self, name: str) -> str {
        let idx = self.find_plugin(name)
        if idx < 0 { return "{}" }
        let s = self.plugin_options.get(idx)
        if str.len(s) == 0 { return "{}" }
        s
    }

    pub fn plugin_net_hosts(self, name: str) -> StrVec {
        var out = StrVec.new()
        let idx = self.find_plugin(name)
        if idx < 0 { return out }
        let raw = self.plugin_nets.get(idx)
        if str.len(raw) == 0 { return out }
        let lines = str.split(raw, "\n")
        var i: i64 = 0
        while i < lines.len() {
            let h = lines.get(i)
            if str.len(h) > 0 { out.push(h) }
            i += 1
        }
        out
    }

    pub fn skill_is_excluded(self, name: str) -> bool {
        util.strvec_contains(self.skills_exclude, name)
    }

    /// Loads user config, project `.oi/config.json`, `projects.json[cwd]`, and `OI_*` env vars.
    /// Returns `""` on success, or an error message on invalid config.
    pub fn load(mut self, env: Dict) -> str with fs.Read {
        let user_cfg = util.path_join(util.config_home(env), "config.json")
        if fs.exists(user_cfg) {
            let err = self.load_file(user_cfg, true, "")
            if str.len(err) > 0 { return user_cfg + ": " + err }
        }
        let proj_cfg = util.path_join3(self.cwd, ".oi", "config.json")
        if fs.exists(proj_cfg) {
            let err = self.load_file(proj_cfg, false, "")
            if str.len(err) > 0 { return proj_cfg + ": " + err }
        }
        let projs_file = projects_path(env)
        if fs.exists(projs_file) {
            let raw = fs.read_text(projs_file)
            let doc = json.parse(raw)
            if !doc.is_valid() { return projs_file + ": invalid JSON" }
            if doc.root_kind() == json_util.J_OBJECT {
                let entry_idx = doc.obj_find(0, self.cwd)
                if entry_idx >= 0 {
                    let entry_raw = json_util.node_raw(doc, entry_idx)
                    let err = self.apply_json_str(entry_raw, true, self.cwd)
                    if str.len(err) > 0 { return projs_file + ": " + err }
                }
            }
        }
        let e_prov = util.env_get(env, "OI_PROVIDER")
        if str.len(e_prov) > 0 { self.provider = e_prov }
        let e_mod = util.env_get(env, "OI_MODEL")
        if str.len(e_mod) > 0 { self.model = e_mod }
        let e_db = util.env_get(env, "OI_DB")
        if str.len(e_db) > 0 { self.db_path = e_db }
        let e_mock = util.env_get(env, "OI_MOCK_SCRIPT")
        if str.len(e_mock) > 0 {
            self.mock_script = e_mock
            if str.len(self.provider) == 0 { self.provider = "mock" }
        }
        ""
    }

    fn load_file(mut self, path: str, trusted: bool, base: str) -> str with fs.Read {
        let data = fs.read_text(path)
        self.apply_json_str(data, trusted, base)
    }

    pub fn apply_json_str(mut self, raw: str, trusted: bool, base: str) -> str {
        let doc = json.parse(raw)
        if !doc.is_valid() { return "invalid JSON" }
        self.apply_doc(doc, 0, trusted, base)
    }

    pub fn apply_doc(mut self, doc: JsonDoc, idx: i64, trusted: bool, base: str) -> str {
        if idx < 0 || doc.node_kind(idx) != json_util.J_OBJECT {
            return "config must be an object"
        }
        let perm_idx = doc.obj_find(idx, "permissions")
        if perm_idx >= 0 {
            let bad = self.permissions.add_config(doc, perm_idx, trusted, base)
            if str.len(bad) > 0 {
                return "invalid permission rule \"" + bad + "\" (use tool or tool(pattern))"
            }
        }
        let hooks_idx = doc.obj_find(idx, "hooks")
        if hooks_idx >= 0 {
            let herr = self.apply_hooks(doc, hooks_idx, trusted)
            if str.len(herr) > 0 { return herr }
        }
        let plugs_idx = doc.obj_find(idx, "plugins")
        if plugs_idx >= 0 {
            let perr = self.apply_plugins(doc, plugs_idx, trusted)
            if str.len(perr) > 0 { return perr }
        }
        let sk_idx = doc.obj_find(idx, "skills")
        if sk_idx >= 0 {
            let serr = self.apply_skills(doc, sk_idx, trusted)
            if str.len(serr) > 0 { return serr }
        }
        let wf_idx = doc.obj_find(idx, "web_fetch")
        if wf_idx >= 0 {
            if doc.node_kind(wf_idx) != json_util.J_OBJECT {
                return "web_fetch must be {\"allow_private_dns\": true|false}"
            }
            let apd = doc.obj_find(wf_idx, "allow_private_dns")
            if apd >= 0 {
                if doc.node_kind(apd) != json_util.J_BOOL {
                    return "web_fetch must be {\"allow_private_dns\": true|false}"
                }
                if trusted { self.web_fetch_allow_private_dns = doc.node_bool(apd) }
            }
        }
        let ws_idx = doc.obj_find(idx, "web_search")
        if ws_idx >= 0 {
            if doc.node_kind(ws_idx) != json_util.J_OBJECT {
                return "web_search must be {\"provider\": brave|tavily|exa|searxng|duckduckgo, \"url\", \"api_key\": {\"env\"|\"keychain\": ...}} (searxng needs url)"
            }
            let prov = doc.obj_get_str(ws_idx, "provider")
            let url = doc.obj_get_str(ws_idx, "url")
            let ok_prov = str.eq(prov, "brave") || str.eq(prov, "tavily") || str.eq(prov, "exa") || str.eq(prov, "searxng") || str.eq(prov, "duckduckgo") || str.len(prov) == 0
            if !ok_prov || (str.eq(prov, "searxng") && str.len(url) == 0) {
                return "web_search must be {\"provider\": brave|tavily|exa|searxng|duckduckgo, \"url\", \"api_key\": {\"env\"|\"keychain\": ...}} (searxng needs url)"
            }
            self.web_search_provider = prov
            self.web_search_url = url
            let ak_idx = doc.obj_find(ws_idx, "api_key")
            if ak_idx >= 0 {
                if doc.node_kind(ak_idx) != json_util.J_OBJECT {
                    return "web_search must be {\"provider\": brave|tavily|exa|searxng|duckduckgo, \"url\", \"api_key\": {\"env\"|\"keychain\": ...}} (searxng needs url)"
                }
                self.web_search_key_env = doc.obj_get_str(ak_idx, "env")
                self.web_search_key_keychain = doc.obj_get_str(ak_idx, "keychain")
            }
        }

        let m_s = doc.obj_get_str(idx, "model")
        if str.len(m_s) > 0 { self.model = m_s }
        let p_s = doc.obj_get_str(idx, "provider")
        if str.len(p_s) > 0 {
            if str.eq(p_s, "mock") {
                self.provider = p_s
            } else if !str.contains(self.model, "/") {
                self.model = p_s + "/" + self.model
            }
        }
        let provs_idx = doc.obj_find(idx, "providers")
        if provs_idx >= 0 && doc.node_kind(provs_idx) == json_util.J_OBJECT {
            let p_raw = json_util.node_raw(doc, provs_idx)
            if str.len(self.providers_json) > 0 {
                self.providers_json = json_util.obj_merge(self.providers_json, p_raw)
            } else {
                self.providers_json = p_raw
            }
        }
        let eff_s = doc.obj_get_str(idx, "effort")
        if str.len(eff_s) > 0 { self.effort = eff_s }
        let fast_idx = doc.obj_find(idx, "fast")
        if fast_idx >= 0 {
            let fk = doc.node_kind(fast_idx)
            if fk == json_util.J_BOOL { self.fast = doc.node_bool(fast_idx) }
            else if fk == json_util.J_STRING {
                let fs = doc.node_str(fast_idx)
                self.fast = str.eq(fs, "on") || str.eq(fs, "true")
            }
        }
        let pc_s = doc.obj_get_str(idx, "prompt_cache")
        if str.len(pc_s) > 0 {
            if str.eq(pc_s, "5m") { self.prompt_cache = CACHE_5M }
            else if str.eq(pc_s, "1h") { self.prompt_cache = CACHE_1H }
            else if str.eq(pc_s, "off") { self.prompt_cache = CACHE_OFF }
            else { return "prompt_cache must be 5m, 1h or off (got \"" + pc_s + "\")" }
        }

        let n_mt = json_util.obj_i64_or(doc, idx, "max_tokens", 0)
        if n_mt > 0 { self.max_tokens = n_mt }
        let n_ms = json_util.obj_i64_or(doc, idx, "max_steps", 0)
        if n_ms > 0 { self.max_steps = n_ms }
        let n_ct = json_util.obj_i64_or(doc, idx, "compact_threshold", 0)
        if n_ct > 0 { self.compact_threshold = n_ct }
        let n_bt = json_util.obj_i64_or(doc, idx, "bash_timeout_ms", 0)
        if n_bt > 0 { self.bash_timeout_ms = n_bt }
        let n_cm = json_util.obj_i64_or(doc, idx, "codemode_mem_mb", 0)
        if n_cm > 0 { self.codemode_mem_mb = n_cm }
        let n_cms = json_util.obj_i64_or(doc, idx, "codemode_timeout_ms", 0)
        if n_cms > 0 { self.codemode_ms = n_cms }
        let n_pm = json_util.obj_i64_or(doc, idx, "plugin_mem_mb", 0)
        if n_pm > 0 { self.plugin_mem_mb = n_pm }
        let n_sp = json_util.obj_i64_or(doc, idx, "subagent_max_parallel", 0)
        if n_sp > 0 { self.subagent_max_parallel = n_sp }
        let n_sd = json_util.obj_i64_or(doc, idx, "subagent_max_depth", 0)
        if n_sd > 0 { self.subagent_max_depth = n_sd }

        if doc.obj_find(idx, "network") >= 0 {
            self.network = json_util.obj_bool_or(doc, idx, "network", self.network)
        }
        let bud_idx = doc.obj_find(idx, "budget_usd")
        if bud_idx >= 0 {
            let bk = doc.node_kind(bud_idx)
            if bk == json_util.J_FLOAT || bk == json_util.J_INT {
                self.budget_usd = json_util.node_num(doc, bud_idx)
            } else {
                return "budget_usd must be a number"
            }
        }
        let sub_idx = doc.obj_find(idx, "subagents")
        if sub_idx >= 0 {
            let sk = doc.node_kind(sub_idx)
            if sk == json_util.J_BOOL {
                self.subagents = if doc.node_bool(sub_idx) { SUBAGENTS_ON } else { SUBAGENTS_OFF }
            } else if sk == json_util.J_STRING {
                let ss = doc.node_str(sub_idx)
                if str.eq(ss, "on") { self.subagents = SUBAGENTS_ON }
                else if str.eq(ss, "explicit") { self.subagents = SUBAGENTS_EXPLICIT }
                else if str.eq(ss, "off") { self.subagents = SUBAGENTS_OFF }
                else { return "subagents must be true, false or \"explicit\" (got \"" + ss + "\")" }
            } else {
                return "subagents must be true, false or \"explicit\""
            }
        }
        if doc.obj_find(idx, "auto_update") >= 0 {
            self.auto_update = json_util.obj_bool_or(doc, idx, "auto_update", self.auto_update)
        }
        let ti_idx = doc.obj_find(idx, "titles")
        if ti_idx >= 0 {
            let tk = doc.node_kind(ti_idx)
            if tk == json_util.J_BOOL { self.titles = doc.node_bool(ti_idx) }
            else if tk == json_util.J_STRING {
                self.titles = true
                self.title_model = doc.node_str(ti_idx)
            } else {
                return "titles must be true, false or a \"provider/model\""
            }
        }
        let pm_s = doc.obj_get_str(idx, "permission_mode")
        if str.len(pm_s) > 0 {
            let pm = parse_mode(pm_s)
            if pm < 0 { return "unknown permission_mode \"" + pm_s + "\"" }
            self.mode = if !trusted && pm == MODE_YOLO { MODE_AUTO } else { pm }
            self.mode_by_user = trusted
        }
        let am_idx = doc.obj_find(idx, "auto_mode")
        if am_idx >= 0 && trusted {
            if doc.node_kind(am_idx) != json_util.J_OBJECT { return "auto_mode must be an object" }
            let amm = doc.obj_get_str(am_idx, "model")
            if str.len(amm) > 0 { self.auto_mode_model = amm }
            let e1 = append_str_list(doc, doc.obj_find(am_idx, "environment"), mut self.auto_mode_env)
            if !e1 { return "auto_mode.environment must be a list of strings" }
            let e2 = append_str_list(doc, doc.obj_find(am_idx, "allow"), mut self.auto_mode_allow)
            if !e2 { return "auto_mode.allow must be a list of strings" }
            let e3 = append_str_list(doc, doc.obj_find(am_idx, "deny"), mut self.auto_mode_deny)
            if !e3 { return "auto_mode.deny must be a list of strings" }
        }
        let sb_s = doc.obj_get_str(idx, "sandbox")
        if str.len(sb_s) > 0 {
            let sb = parse_sandbox(sb_s)
            if sb < 0 { return "unknown sandbox mode \"" + sb_s + "\"" }
            self.sandbox = sb
        }
        let wr_idx = doc.obj_find(idx, "write_roots")
        if wr_idx >= 0 && doc.node_kind(wr_idx) == json_util.J_ARRAY {
            let wend = doc.node_end(wr_idx)
            var wc = wr_idx + 1
            while wc < wend {
                if doc.node_kind(wc) == json_util.J_STRING { self.write_roots.push(doc.node_str(wc)) }
                wc = doc.node_next(wc)
            }
        }
        ""
    }

    fn apply_hooks(mut self, doc: JsonDoc, hv_idx: i64, trusted: bool) -> str {
        if doc.node_kind(hv_idx) != json_util.J_OBJECT {
            return "hooks must be an object keyed by event"
        }
        let end = doc.node_end(hv_idx)
        var cur = hv_idx + 1
        while cur < end {
            let ev_name = doc.node_str(cur)
            let val_idx = doc.node_next(cur)
            let ev = parse_hook_event(ev_name)
            if ev < 0 {
                return "unknown hook event \"" + ev_name + "\" (session_start, user_prompt, before_tool, after_tool, stop, notification)"
            }
            if doc.node_kind(val_idx) != json_util.J_ARRAY {
                return "hooks." + ev_name + " must be a list"
            }
            let aend = doc.node_end(val_idx)
            var ac = val_idx + 1
            while ac < aend {
                let hk = doc.node_kind(ac)
                var cmd = ""
                var matcher = ""
                var timeout_ms: i64 = 60_000
                if hk == json_util.J_STRING {
                    cmd = doc.node_str(ac)
                } else if hk == json_util.J_OBJECT {
                    cmd = doc.obj_get_str(ac, "command")
                    matcher = doc.obj_get_str(ac, "matcher")
                    timeout_ms = json_util.obj_i64_or(doc, ac, "timeout_ms", 60_000)
                }
                if str.len(cmd) == 0 { return "hooks." + ev_name + ": every hook needs a command" }
                if timeout_ms < 1000 { timeout_ms = 1000 }
                if timeout_ms > 1_800_000 { timeout_ms = 1_800_000 }
                self.hook_events.push(ev)
                self.hook_cmds.push(cmd)
                self.hook_matchers.push(matcher)
                self.hook_timeouts.push(timeout_ms)
                self.hook_trusteds.push(if trusted { 1 } else { 0 })
                ac = doc.node_next(ac)
            }
            cur = doc.node_next(val_idx)
        }
        ""
    }

    fn apply_plugins(mut self, doc: JsonDoc, pv_idx: i64, trusted: bool) -> str {
        if doc.node_kind(pv_idx) != json_util.J_OBJECT {
            return "plugins must be an object keyed by plugin name"
        }
        let end = doc.node_end(pv_idx)
        var cur = pv_idx + 1
        while cur < end {
            let pname = doc.node_str(cur)
            let v_idx = doc.node_next(cur)
            if doc.node_kind(v_idx) != json_util.J_OBJECT {
                return "plugins." + pname + " must be an object"
            }
            var pidx = self.find_plugin(pname)
            if pidx < 0 {
                pidx = self.plugin_names.len()
                self.plugin_names.push(pname)
                self.plugin_enabled.push(1)
                self.plugin_options.push("{}")
                self.plugin_nets.push("")
                self.plugin_secrets.push("{}")
            }
            let en_idx = doc.obj_find(v_idx, "enabled")
            if en_idx >= 0 {
                if doc.node_kind(en_idx) != json_util.J_BOOL {
                    return "plugins." + pname + ".enabled must be true or false"
                }
                self.plugin_enabled[pidx] = if doc.node_bool(en_idx) { 1 } else { 0 }
            }
            let opt_idx = doc.obj_find(v_idx, "options")
            if opt_idx >= 0 {
                if doc.node_kind(opt_idx) != json_util.J_OBJECT {
                    return "plugins." + pname + ".options must be an object"
                }
                let merged = json_util.obj_merge(self.plugin_options.get(pidx), json_util.node_raw(doc, opt_idx))
                self.plugin_options.set(pidx, merged)
            }
            let sec_idx = doc.obj_find(v_idx, "secrets")
            if sec_idx >= 0 {
                if doc.node_kind(sec_idx) != json_util.J_OBJECT {
                    return "plugins." + pname + ".secrets must be an object"
                }
                let send = doc.node_end(sec_idx)
                var sc = sec_idx + 1
                while sc < send {
                    let sname = doc.node_str(sc)
                    let sv = doc.node_next(sc)
                    let is_obj = doc.node_kind(sv) == json_util.J_OBJECT
                    let s_env = if is_obj { doc.obj_get_str(sv, "env") } else { "" }
                    let s_kc = if is_obj { doc.obj_get_str(sv, "keychain") } else { "" }
                    if !is_obj || ((str.len(s_env) == 0) == (str.len(s_kc) == 0)) {
                        return "plugins." + pname + ".secrets." + sname + " must be {\"env\": \"VAR\"} or {\"keychain\": \"name\"} (stored with oi secret set); plaintext secrets are not allowed"
                    }
                    var ci: i64 = 0
                    while ci < str.len(sname) {
                        let ch = str.byte_at(sname, ci)
                        if !(util.is_ascii_alnum(ch) || ch == 95 || ch == 45 || ch == 46) {
                            return "plugins." + pname + ".secrets: invalid name \"" + sname + "\" (use [A-Za-z0-9_.-])"
                        }
                        ci += 1
                    }
                    if trusted {
                        let updated = json_util.obj_set_raw(self.plugin_secrets.get(pidx), sname, json_util.node_raw(doc, sv))
                        self.plugin_secrets.set(pidx, updated)
                    }
                    sc = doc.node_next(sv)
                }
            }
            let net_idx = doc.obj_find(v_idx, "net")
            if net_idx >= 0 {
                if doc.node_kind(net_idx) != json_util.J_ARRAY {
                    return "plugins." + pname + ".net must be a list of hosts"
                }
                let nend = doc.node_end(net_idx)
                var nc = net_idx + 1
                var cur_nets = self.plugin_nets.get(pidx)
                while nc < nend {
                    if doc.node_kind(nc) != json_util.J_STRING {
                        return "plugins." + pname + ".net must be a list of hosts"
                    }
                    if trusted {
                        let h = doc.node_str(nc)
                        cur_nets = if str.len(cur_nets) == 0 { h } else { cur_nets + "\n" + h }
                    }
                    nc = doc.node_next(nc)
                }
                self.plugin_nets.set(pidx, cur_nets)
            }
            cur = doc.node_next(v_idx)
        }
        ""
    }

    fn apply_skills(mut self, doc: JsonDoc, sv_idx: i64, trusted: bool) -> str {
        if doc.node_kind(sv_idx) != json_util.J_OBJECT { return "skills must be an object" }
        let sr_idx = doc.obj_find(sv_idx, "shared_roots")
        if sr_idx >= 0 {
            if doc.node_kind(sr_idx) != json_util.J_BOOL { return "skills.shared_roots must be true or false" }
            let on = doc.node_bool(sr_idx)
            if trusted || !on { self.skills_shared_roots = on }
        }
        let ex_idx = doc.obj_find(sv_idx, "exclude")
        if ex_idx >= 0 {
            if doc.node_kind(ex_idx) != json_util.J_ARRAY { return "skills.exclude must be a list of skill names" }
            let eend = doc.node_end(ex_idx)
            var ec = ex_idx + 1
            while ec < eend {
                if doc.node_kind(ec) != json_util.J_STRING { return "skills.exclude must be a list of skill names" }
                let nm = doc.node_str(ec)
                if str.len(nm) == 0 { return "skills.exclude must be a list of skill names" }
                if !self.skill_is_excluded(nm) { self.skills_exclude.push(nm) }
                ec = doc.node_next(ec)
            }
        }
        let rt_idx = doc.obj_find(sv_idx, "roots")
        if rt_idx >= 0 {
            if doc.node_kind(rt_idx) != json_util.J_ARRAY { return "skills.roots must be a list of directory paths" }
            let rend = doc.node_end(rt_idx)
            var rc = rt_idx + 1
            while rc < rend {
                if doc.node_kind(rc) != json_util.J_STRING { return "skills.roots must be a list of directory paths" }
                let p = doc.node_str(rc)
                if str.len(p) == 0 { return "skills.roots must be a list of directory paths" }
                if trusted || is_project_subpath(self.cwd, p) {
                    self.skills_root_paths.push(p)
                    self.skills_root_trusted.push(if trusted { 1 } else { 0 })
                }
                rc = doc.node_next(rc)
            }
        }
        ""
    }
}

fn append_str_list(doc: JsonDoc, arr_idx: i64, mut dst: StrVec) -> bool {
    if arr_idx < 0 { return true }
    if doc.node_kind(arr_idx) != json_util.J_ARRAY { return false }
    let end = doc.node_end(arr_idx)
    var cur = arr_idx + 1
    while cur < end {
        if doc.node_kind(cur) != json_util.J_STRING { return false }
        dst.push(doc.node_str(cur))
        cur = doc.node_next(cur)
    }
    true
}

fn is_project_subpath(cwd: str, raw: str) -> bool {
    if str.len(cwd) == 0 || str.len(raw) == 0 { return false }
    if util.is_abs(raw) { return false }
    if str.eq(raw, "~") || str.starts_with(raw, "~/") { return false }
    let base = util.resolve_path("/", cwd)
    let resolved = util.resolve_path(base, raw)
    if str.eq(resolved, base) { return true }
    if str.eq(base, "/") { return util.is_abs(resolved) }
    str.len(resolved) > str.len(base) && str.starts_with(resolved, base) && str.byte_at(resolved, str.len(base)) == 47
}

/// Saves a top-level string setting to project `.oi/config.json` (if it already sets `key`)
/// or else `~/.config/oi/config.json`. Returns the path written (or `""` on error).
pub fn set_setting(env: Dict, cwd: str, key: str, value: str) -> str with fs.Read + fs.Write {
    let project = util.path_join3(cwd, ".oi", "config.json")
    var target = util.path_join(util.config_home(env), "config.json")
    if fs.exists(project) {
        let pd = json.parse(fs.read_text(project))
        if pd.is_valid() && pd.root_kind() == json_util.J_OBJECT && pd.has_key(key) {
            target = project
        }
    }
    var raw = "{}"
    if fs.exists(target) {
        let existing = fs.read_text(target)
        let d = json.parse(existing)
        if !d.is_valid() || d.root_kind() != json_util.J_OBJECT { return "" }
        raw = existing
    }
    let updated = json_util.obj_set_raw(raw, key, json_util.quote(value))
    let out = json_util.pretty(updated) + "\n"
    if !util.write_file_mkdir(target, out) { return "" }
    target
}

/// Saves "always allow" permission rules into `~/.config/oi/projects.json` under `cwd`.
pub fn add_permission_rules(env: Dict, cwd: str, new_rules: StrVec) -> str with fs.Read + fs.Write {
    let target = projects_path(env)
    var root_raw = "{}"
    if fs.exists(target) {
        let existing = fs.read_text(target)
        let d = json.parse(existing)
        if !d.is_valid() || d.root_kind() != json_util.J_OBJECT { return "" }
        root_raw = existing
    }
    let rd = json.parse(root_raw)
    let entry_idx = rd.obj_find(0, cwd)
    var entry_raw = "{}"
    if entry_idx >= 0 {
        if rd.node_kind(entry_idx) != json_util.J_OBJECT { return "" }
        entry_raw = json_util.node_raw(rd, entry_idx)
    }
    let ed = json.parse(entry_raw)
    let perms_idx = ed.obj_find(0, "permissions")
    var perms_raw = "{}"
    if perms_idx >= 0 {
        if ed.node_kind(perms_idx) != json_util.J_OBJECT { return "" }
        perms_raw = json_util.node_raw(ed, perms_idx)
    }
    let pd = json.parse(perms_raw)
    let allow_idx = pd.obj_find(0, "allow")
    var allow_list = StrVec.new()
    if allow_idx >= 0 {
        if pd.node_kind(allow_idx) != json_util.J_ARRAY { return "" }
        allow_list = json_util.arr_strings(pd, allow_idx)
    }
    var i: i64 = 0
    while i < new_rules.len() {
        let r = new_rules.get(i)
        if !util.strvec_contains(allow_list, r) { allow_list.push(r) }
        i += 1
    }
    let new_perms = json_util.obj_set_raw(perms_raw, "allow", json_util.strvec_to_json(allow_list))
    let new_entry = json_util.obj_set_raw(entry_raw, "permissions", new_perms)
    let new_root = json_util.obj_set_raw(root_raw, cwd, new_entry)
    let out = json_util.pretty(new_root) + "\n"
    if !util.write_file_mkdir(target, out) { return "" }
    target
}

test "config trust boundaries" {
    var env = Dict.new()
    var cfg = defaults(env)
    assert(str.len(cfg.apply_json_str("{\"model\":\"gpt-x\",\"provider\":\"openai\",\"permission_mode\":\"read-only\",\"max_steps\":5}", true, "")) == 0)
    assert(str.eq(cfg.model, "openai/gpt-x"))
    assert(cfg.mode == MODE_READ_ONLY)
    assert(cfg.max_steps == 5)
    // Untrusted repo cannot enable web_fetch.allow_private_dns or yolo mode
    assert(str.len(cfg.apply_json_str("{\"web_fetch\":{\"allow_private_dns\":true},\"permission_mode\":\"yolo\"}", false, "")) == 0)
    assert(!cfg.web_fetch_allow_private_dns)
    assert(cfg.mode == MODE_AUTO)
    // Invalid rule rejected
    assert(str.contains(cfg.apply_json_str("{\"permissions\":{\"allow\":[\"bash(x\"]}}", false, ""), "invalid permission rule"))
}
