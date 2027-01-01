//! Model catalog with zero-JSON-parsing compiled-in built-in snapshot!
//!
//! Layers (later wins):
//!   1. Compiled-in built-in snapshot (zero JSON parse on startup)
//!   2. Cached catalog (~/.cache/oi/catalog.json, loaded lazily when needed)
//!   3. User `providers` in config.json & SDK *_BASE_URL env vars

use std.str
use std.fs
use std.json
use std.json.{JsonDoc}
use std.collections.{Dict, StrMap}
use util
use json_util

pub const API_UNSUPPORTED: i64        = 0
pub const API_ANTHROPIC_MESSAGES: i64 = 1
pub const API_OPENAI_RESPONSES: i64   = 2
pub const API_OPENAI_COMPLETIONS: i64 = 3
pub const API_GOOGLE_GENERATIVE: i64  = 4

pub const FAST_NONE: i64         = 0
pub const FAST_SPEED: i64        = 1
pub const FAST_SERVICE_TIER: i64 = 2
pub const FAST_GATEWAY: i64      = 3

pub const CATALOG_URL: str = "https://oi.egoist.dev/v1/models.json"
pub const FRESH_SECONDS: i64 = 3600

pub fn api_name(api: i64) -> str {
    if api == API_ANTHROPIC_MESSAGES { return "anthropic-messages" }
    if api == API_OPENAI_RESPONSES { return "openai-responses" }
    if api == API_OPENAI_COMPLETIONS { return "openai-completions" }
    if api == API_GOOGLE_GENERATIVE { return "google-generative-ai" }
    "unsupported"
}

pub fn api_from_name(s: str) -> i64 {
    if str.eq(s, "anthropic-messages") || str.eq(s, "anthropic") { return API_ANTHROPIC_MESSAGES }
    if str.eq(s, "openai-responses") || str.eq(s, "openai") || str.eq(s, "responses") { return API_OPENAI_RESPONSES }
    if str.eq(s, "openai-completions") || str.eq(s, "openai-compatible") || str.eq(s, "chat") { return API_OPENAI_COMPLETIONS }
    if str.eq(s, "google-generative-ai") || str.eq(s, "google") || str.eq(s, "gemini") { return API_GOOGLE_GENERATIVE }
    API_UNSUPPORTED
}

pub fn default_base_url(pid: str) -> str {
    if str.eq(pid, "anthropic") { return "https://api.anthropic.com/v1" }
    if str.eq(pid, "openai") { return "https://api.openai.com/v1" }
    if str.eq(pid, "google") { return "https://generativelanguage.googleapis.com/v1beta" }
    if str.eq(pid, "xai") { return "https://api.x.ai/v1" }
    if str.eq(pid, "groq") { return "https://api.groq.com/openai/v1" }
    if str.eq(pid, "mistral") { return "https://api.mistral.ai/v1" }
    if str.eq(pid, "deepseek") { return "https://api.deepseek.com" }
    if str.eq(pid, "cerebras") { return "https://api.cerebras.ai/v1" }
    if str.eq(pid, "codex") { return "https://chatgpt.com/backend-api/codex" }
    if str.eq(pid, "vercel") { return "https://ai-gateway.vercel.sh/v1" }
    if str.eq(pid, "grok") { return "https://cli-chat-proxy.grok.com/v1" }
    ""
}

fn pick_fast_tier(tier: str) -> str {
    if str.eq(tier, "fast") { return "fast" }
    if str.eq(tier, "priority") { return "priority" }
    ""
}

pub struct Model {
    pub found: bool,
    pub provider: str,
    pub id: str,
    pub name: str,
    pub api: i64,
    pub base_url: str,
    pub context_window: i64,
    pub max_output: i64,
    pub reasoning: bool,
    /// Comma-separated accepted effort levels (e.g. "low,medium,high,xhigh,max").
    pub efforts: str,
    pub temperature: bool,
    pub images: bool,
    pub pdf: bool,
    pub audio: bool,
    pub cost_input: f64,
    pub cost_output: f64,
    pub cost_cache_read: f64,
    pub cost_cache_write: f64,
    pub fast_tier: str,
    pub fast_factor: f64,
}

pub fn empty_model() -> Model {
    Model {
        found: false, provider: "", id: "", name: "", api: API_UNSUPPORTED, base_url: "",
        context_window: 0, max_output: 0, reasoning: false, efforts: "", temperature: true,
        images: false, pdf: false, audio: false,
        cost_input: 0.0, cost_output: 0.0, cost_cache_read: 0.0, cost_cache_write: 0.0,
        fast_tier: "", fast_factor: 2.0,
    }
}

pub fn clone_model(m: Model) -> Model {
    Model {
        found: m.found,
        provider: util.str_clone(m.provider),
        id: util.str_clone(m.id),
        name: util.str_clone(m.name),
        api: m.api,
        base_url: util.str_clone(m.base_url),
        context_window: m.context_window,
        max_output: m.max_output,
        reasoning: m.reasoning,
        efforts: util.str_clone(m.efforts),
        temperature: m.temperature,
        images: m.images,
        pdf: m.pdf,
        audio: m.audio,
        cost_input: m.cost_input,
        cost_output: m.cost_output,
        cost_cache_read: m.cost_cache_read,
        cost_cache_write: m.cost_cache_write,
        fast_tier: util.str_clone(m.fast_tier),
        fast_factor: m.fast_factor,
    }
}

impl Model {
    pub fn ref_str(self) -> str {
        self.provider + "/" + self.id
    }

    pub fn src_str(self) -> str {
        api_name(self.api) + "|" + self.provider + "/" + self.id
    }

    pub fn cost_usd(self, input_uncached: i64, cache_read: i64, cache_write: i64, output: i64) -> f64 {
        let num = (input_uncached as f64) * self.cost_input +
                  (cache_read as f64) * self.cost_cache_read +
                  (cache_write as f64) * self.cost_cache_write +
                  (output as f64) * self.cost_output
        num / 1_000_000.0
    }

    pub fn fast_mode(self) -> i64 {
        if str.eq(self.provider, "codex") && self.api == API_OPENAI_RESPONSES { return FAST_SERVICE_TIER }
        if str.len(self.fast_tier) == 0 { return FAST_NONE }
        if str.eq(self.provider, "vercel") { return FAST_GATEWAY }
        if self.api == API_ANTHROPIC_MESSAGES {
            return if str.eq(self.fast_tier, "fast") { FAST_SPEED } else { FAST_NONE }
        }
        if self.api == API_OPENAI_RESPONSES || self.api == API_OPENAI_COMPLETIONS {
            return FAST_SERVICE_TIER
        }
        FAST_NONE
    }

    pub fn effective_fast_tier(self) -> str {
        if str.len(self.fast_tier) > 0 { return util.str_clone(self.fast_tier) }
        "priority"
    }

    pub fn clamp_effort(self, want: str) -> str {
        if !self.reasoning { return "" }
        if str.len(self.efforts) == 0 { return util.str_clone(want) }
        let list = str.split(self.efforts, ",")
        var i: i64 = 0
        while i < list.len() {
            if str.eq(list.get(i), want) { return util.str_clone(want) }
            i += 1
        }
        let w = effort_rank(want)
        var best = ""
        var best_r: i64 = -1
        i = 0
        while i < list.len() {
            let e = list.get(i)
            let r = effort_rank(e)
            if r <= w && r > best_r {
                best = e
                best_r = r
            }
            i += 1
        }
        if str.len(best) > 0 { return best }
        if list.len() > 0 { return list.get(0) }
        ""
    }
}

fn effort_rank(s: str) -> i64 {
    if str.eq(s, "none") { return 0 }
    if str.eq(s, "minimal") { return 1 }
    if str.eq(s, "low") { return 2 }
    if str.eq(s, "medium") { return 3 }
    if str.eq(s, "high") { return 4 }
    if str.eq(s, "xhigh") { return 5 }
    if str.eq(s, "max") { return 6 }
    -1
}

/// Structure-of-Arrays Catalog: O(1) SwissTable lookups by `provider` and `provider/model`.
pub struct Catalog {
    pub loaded: bool,
    // Providers table
    pub prov_idx: StrMap,
    pub prov_ids: StrVec,
    pub prov_names: StrVec,
    pub prov_apis: Vec[i64],
    pub prov_urls: StrVec,
    pub prov_envs: StrVec,        // comma-separated env var names
    pub prov_key_env: StrVec,
    pub prov_key_kc: StrVec,
    pub prov_headers: StrVec,     // JSON object string
    pub prov_cache_ctrl: Vec[i64],
    pub prov_configured: Vec[i64],
    // Models table (keyed by "provider/id" in model_idx)
    pub model_idx: StrMap,
    pub m_provider: StrVec,
    pub m_id: StrVec,
    pub m_name: StrVec,
    pub m_api: Vec[i64],
    pub m_url: StrVec,
    pub m_ctx: Vec[i64],
    pub m_max_out: Vec[i64],
    pub m_flags: Vec[i64], // bit0=reasoning, bit1=temperature, bit2=images, bit3=pdf, bit4=audio
    pub m_efforts: StrVec,
    pub m_cost_in: Vec[i64],       // f64 bits via math.f64_to_bits -> store micro-dollars (scaled 1e6) as i64!
    pub m_cost_out: Vec[i64],
    pub m_cost_cr: Vec[i64],
    pub m_cost_cw: Vec[i64],
    pub m_fast_tier: StrVec,
    pub m_fast_factor_milli: Vec[i64],
}

fn usd_to_scaled(v: f64) -> i64 { (v * 1_000_000.0) as i64 }
fn scaled_to_usd(s: i64) -> f64 { (s as f64) / 1_000_000.0 }

impl Catalog {
    /// Creates the catalog pre-populated with the compiled-in snapshot (zero JSON parsing!).
    pub fn new() -> Catalog {
        var cat = Catalog {
            loaded: false,
            prov_idx: StrMap.with_capacity(16),
            prov_ids: StrVec.new(),
            prov_names: StrVec.new(),
            prov_apis: Vec.new(),
            prov_urls: StrVec.new(),
            prov_envs: StrVec.new(),
            prov_key_env: StrVec.new(),
            prov_key_kc: StrVec.new(),
            prov_headers: StrVec.new(),
            prov_cache_ctrl: Vec.new(),
            prov_configured: Vec.new(),
            model_idx: StrMap.with_capacity(32),
            m_provider: StrVec.new(),
            m_id: StrVec.new(),
            m_name: StrVec.new(),
            m_api: Vec.new(),
            m_url: StrVec.new(),
            m_ctx: Vec.new(),
            m_max_out: Vec.new(),
            m_flags: Vec.new(),
            m_efforts: StrVec.new(),
            m_cost_in: Vec.new(),
            m_cost_out: Vec.new(),
            m_cost_cr: Vec.new(),
            m_cost_cw: Vec.new(),
            m_fast_tier: StrVec.new(),
            m_fast_factor_milli: Vec.new(),
        }
        cat.init_builtin()
        cat
    }

    fn ensure_provider(mut self, pid: str) -> i64 {
        let existing = self.prov_idx.get_or(pid, -1)
        if existing >= 0 { return existing }
        let idx = self.prov_ids.len()
        self.prov_idx.insert(pid, idx)
        self.prov_ids.push(pid)
        self.prov_names.push(pid)
        self.prov_apis.push(API_UNSUPPORTED)
        self.prov_urls.push(default_base_url(pid))
        self.prov_envs.push("")
        self.prov_key_env.push("")
        self.prov_key_kc.push("")
        self.prov_headers.push("{}")
        self.prov_cache_ctrl.push(0)
        self.prov_configured.push(0)
        idx
    }

    fn add_builtin_prov(mut self, pid: str, name: str, api: i64, url: str, envs: str) {
        let pi = self.ensure_provider(pid)
        self.prov_names.set(pi, name)
        self.prov_apis[pi] = api
        self.prov_urls.set(pi, url)
        self.prov_envs.set(pi, envs)
    }

    pub fn put_model(mut self, m: Model) {
        let key = m.provider + "/" + m.id
        var fl: i64 = 0
        if m.reasoning { fl = fl | 1 }
        if m.temperature { fl = fl | 2 }
        if m.images { fl = fl | 4 }
        if m.pdf { fl = fl | 8 }
        if m.audio { fl = fl | 16 }
        let existing = self.model_idx.get_or(key, -1)
        if existing >= 0 {
            self.m_name.set(existing, m.name)
            self.m_api[existing] = m.api
            self.m_url.set(existing, m.base_url)
            self.m_ctx[existing] = m.context_window
            self.m_max_out[existing] = m.max_output
            self.m_flags[existing] = fl
            self.m_efforts.set(existing, m.efforts)
            self.m_cost_in[existing] = usd_to_scaled(m.cost_input)
            self.m_cost_out[existing] = usd_to_scaled(m.cost_output)
            self.m_cost_cr[existing] = usd_to_scaled(m.cost_cache_read)
            self.m_cost_cw[existing] = usd_to_scaled(m.cost_cache_write)
            self.m_fast_tier.set(existing, m.fast_tier)
            self.m_fast_factor_milli[existing] = (m.fast_factor * 1000.0) as i64
            return
        }
        let idx = self.m_id.len()
        self.model_idx.insert(key, idx)
        self.m_provider.push(m.provider)
        self.m_id.push(m.id)
        self.m_name.push(m.name)
        self.m_api.push(m.api)
        self.m_url.push(m.base_url)
        self.m_ctx.push(m.context_window)
        self.m_max_out.push(m.max_output)
        self.m_flags.push(fl)
        self.m_efforts.push(m.efforts)
        self.m_cost_in.push(usd_to_scaled(m.cost_input))
        self.m_cost_out.push(usd_to_scaled(m.cost_output))
        self.m_cost_cr.push(usd_to_scaled(m.cost_cache_read))
        self.m_cost_cw.push(usd_to_scaled(m.cost_cache_write))
        self.m_fast_tier.push(m.fast_tier)
        self.m_fast_factor_milli.push((m.fast_factor * 1000.0) as i64)
    }

    pub fn get_model_at(self, idx: i64) -> Model {
        let fl = self.m_flags[idx]
        Model {
            found: true,
            provider: self.m_provider.get(idx),
            id: self.m_id.get(idx),
            name: self.m_name.get(idx),
            api: self.m_api[idx],
            base_url: self.m_url.get(idx),
            context_window: self.m_ctx[idx],
            max_output: self.m_max_out[idx],
            reasoning: (fl & 1) != 0,
            efforts: self.m_efforts.get(idx),
            temperature: (fl & 2) != 0,
            images: (fl & 4) != 0,
            pdf: (fl & 8) != 0,
            audio: (fl & 16) != 0,
            cost_input: scaled_to_usd(self.m_cost_in[idx]),
            cost_output: scaled_to_usd(self.m_cost_out[idx]),
            cost_cache_read: scaled_to_usd(self.m_cost_cr[idx]),
            cost_cache_write: scaled_to_usd(self.m_cost_cw[idx]),
            fast_tier: self.m_fast_tier.get(idx),
            fast_factor: (self.m_fast_factor_milli[idx] as f64) / 1000.0,
        }
    }

    fn init_builtin(mut self) {
        self.add_builtin_prov("anthropic", "Anthropic", API_ANTHROPIC_MESSAGES, "https://api.anthropic.com/v1", "ANTHROPIC_API_KEY")
        self.put_model(Model { found: true, provider: "anthropic", id: "claude-opus-5-6", name: "Claude Opus 5.6", api: API_ANTHROPIC_MESSAGES, base_url: "https://api.anthropic.com/v1", context_window: 1000000, max_output: 128000, reasoning: true, efforts: "low,medium,high,xhigh,max", temperature: false, images: true, pdf: true, audio: false, cost_input: 4.0, cost_output: 20.0, cost_cache_read: 0.2, cost_cache_write: 5.0, fast_tier: "", fast_factor: 2.0 })
        self.put_model(Model { found: true, provider: "anthropic", id: "claude-sonnet-5-6", name: "Claude Sonnet 5.6", api: API_ANTHROPIC_MESSAGES, base_url: "https://api.anthropic.com/v1", context_window: 1000000, max_output: 128000, reasoning: true, efforts: "low,medium,high,xhigh,max", temperature: false, images: true, pdf: true, audio: false, cost_input: 2.0, cost_output: 10.0, cost_cache_read: 0.1, cost_cache_write: 2.5, fast_tier: "", fast_factor: 2.0 })
        self.put_model(Model { found: true, provider: "anthropic", id: "claude-opus-5-5", name: "Claude Opus 5.5", api: API_ANTHROPIC_MESSAGES, base_url: "https://api.anthropic.com/v1", context_window: 1000000, max_output: 128000, reasoning: true, efforts: "low,medium,high,xhigh,max", temperature: false, images: true, pdf: true, audio: false, cost_input: 4.0, cost_output: 20.0, cost_cache_read: 0.2, cost_cache_write: 5.0, fast_tier: "fast", fast_factor: 2.0 })
        self.put_model(Model { found: true, provider: "anthropic", id: "claude-fable-5-2", name: "Claude Fable 5.2", api: API_ANTHROPIC_MESSAGES, base_url: "https://api.anthropic.com/v1", context_window: 1000000, max_output: 128000, reasoning: true, efforts: "low,medium,high,xhigh,max", temperature: false, images: true, pdf: true, audio: false, cost_input: 8.0, cost_output: 40.0, cost_cache_read: 0.2, cost_cache_write: 10.0, fast_tier: "fast", fast_factor: 2.0 })
        self.put_model(Model { found: true, provider: "anthropic", id: "claude-sonnet-5-5", name: "Claude Sonnet 5.5", api: API_ANTHROPIC_MESSAGES, base_url: "https://api.anthropic.com/v1", context_window: 1000000, max_output: 128000, reasoning: true, efforts: "low,medium,high,xhigh,max", temperature: false, images: true, pdf: true, audio: false, cost_input: 2.0, cost_output: 10.0, cost_cache_read: 0.1, cost_cache_write: 2.5, fast_tier: "", fast_factor: 2.0 })
        self.put_model(Model { found: true, provider: "anthropic", id: "claude-haiku-5-5", name: "Claude Haiku 5.5", api: API_ANTHROPIC_MESSAGES, base_url: "https://api.anthropic.com/v1", context_window: 1000000, max_output: 128000, reasoning: true, efforts: "low,medium,high,xhigh,max", temperature: false, images: true, pdf: true, audio: false, cost_input: 0.1, cost_output: 0.5, cost_cache_read: 0.01, cost_cache_write: 0.125, fast_tier: "", fast_factor: 2.0 })

        self.add_builtin_prov("openai", "OpenAI", API_OPENAI_RESPONSES, "https://api.openai.com/v1", "OPENAI_API_KEY")
        self.put_model(Model { found: true, provider: "openai", id: "gpt-6.3-astra", name: "GPT-6.3 Astra", api: API_OPENAI_RESPONSES, base_url: "https://api.openai.com/v1", context_window: 1050000, max_output: 128000, reasoning: true, efforts: "low,medium,high,xhigh,max", temperature: false, images: true, pdf: true, audio: true, cost_input: 8.0, cost_output: 40.0, cost_cache_read: 0.4, cost_cache_write: 10.0, fast_tier: "priority", fast_factor: 2.0 })
        self.put_model(Model { found: true, provider: "openai", id: "gpt-6.2-astra", name: "GPT-6.2 Astra", api: API_OPENAI_RESPONSES, base_url: "https://api.openai.com/v1", context_window: 1050000, max_output: 128000, reasoning: true, efforts: "low,medium,high,xhigh,max", temperature: false, images: true, pdf: true, audio: false, cost_input: 8.0, cost_output: 40.0, cost_cache_read: 0.4, cost_cache_write: 10.0, fast_tier: "priority", fast_factor: 2.0 })
        self.put_model(Model { found: true, provider: "openai", id: "gpt-6.2-sol", name: "GPT-6.2 Sol", api: API_OPENAI_RESPONSES, base_url: "https://api.openai.com/v1", context_window: 1050000, max_output: 128000, reasoning: true, efforts: "low,medium,high,xhigh,max", temperature: false, images: true, pdf: true, audio: false, cost_input: 2.0, cost_output: 10.0, cost_cache_read: 0.1, cost_cache_write: 2.5, fast_tier: "priority", fast_factor: 2.0 })
        self.put_model(Model { found: true, provider: "openai", id: "gpt-6.1-terra", name: "GPT-6.1 Terra", api: API_OPENAI_RESPONSES, base_url: "https://api.openai.com/v1", context_window: 1050000, max_output: 128000, reasoning: true, efforts: "none,low,medium,high,xhigh,max", temperature: true, images: true, pdf: true, audio: false, cost_input: 1.0, cost_output: 5.0, cost_cache_read: 0.05, cost_cache_write: 1.25, fast_tier: "priority", fast_factor: 2.0 })

        self.add_builtin_prov("google", "Google", API_GOOGLE_GENERATIVE, "https://generativelanguage.googleapis.com/v1beta", "GEMINI_API_KEY,GOOGLE_API_KEY,GOOGLE_GENERATIVE_AI_API_KEY")
        self.put_model(Model { found: true, provider: "google", id: "gemini-4-neon", name: "Gemini 4 Neon", api: API_GOOGLE_GENERATIVE, base_url: "https://generativelanguage.googleapis.com/v1beta", context_window: 1048576, max_output: 65536, reasoning: true, efforts: "low,medium,high,xhigh", temperature: true, images: true, pdf: true, audio: true, cost_input: 3.0, cost_output: 15.0, cost_cache_read: 0.15, cost_cache_write: 0.0, fast_tier: "priority", fast_factor: 1.8 })
        self.put_model(Model { found: true, provider: "google", id: "gemini-4-carbon", name: "Gemini 4 Carbon", api: API_GOOGLE_GENERATIVE, base_url: "https://generativelanguage.googleapis.com/v1beta", context_window: 1048576, max_output: 65536, reasoning: true, efforts: "low,medium,high", temperature: true, images: true, pdf: true, audio: true, cost_input: 4.0, cost_output: 20.0, cost_cache_read: 0.2, cost_cache_write: 0.0, fast_tier: "priority", fast_factor: 1.8 })
        self.put_model(Model { found: true, provider: "google", id: "gemini-4-hydrogen", name: "Gemini 4 Hydrogen", api: API_GOOGLE_GENERATIVE, base_url: "https://generativelanguage.googleapis.com/v1beta", context_window: 1048576, max_output: 65536, reasoning: true, efforts: "low,medium,high,xhigh", temperature: true, images: true, pdf: true, audio: true, cost_input: 1.5, cost_output: 7.5, cost_cache_read: 0.075, cost_cache_write: 0.0, fast_tier: "priority", fast_factor: 1.8 })
        self.put_model(Model { found: true, provider: "google", id: "gemini-pro-latest", name: "Gemini Pro Latest", api: API_GOOGLE_GENERATIVE, base_url: "https://generativelanguage.googleapis.com/v1beta", context_window: 1048576, max_output: 65536, reasoning: true, efforts: "low,medium,high", temperature: true, images: true, pdf: true, audio: true, cost_input: 2.0, cost_output: 12.0, cost_cache_read: 0.2, cost_cache_write: 0.0, fast_tier: "priority", fast_factor: 1.8 })
        self.put_model(Model { found: true, provider: "google", id: "gemini-flash-latest", name: "Gemini Flash Latest", api: API_GOOGLE_GENERATIVE, base_url: "https://generativelanguage.googleapis.com/v1beta", context_window: 1048576, max_output: 65536, reasoning: true, efforts: "low,medium,high", temperature: true, images: true, pdf: true, audio: true, cost_input: 1.5, cost_output: 7.5, cost_cache_read: 0.15, cost_cache_write: 0.0, fast_tier: "priority", fast_factor: 2.0 })

        self.add_builtin_prov("opencode", "OpenCode Zen", API_OPENAI_RESPONSES, "https://opencode.ai/inference/openai/v1", "OPENCODE_API_KEY")
        self.put_model(Model { found: true, provider: "opencode", id: "gpt-6.3-astra", name: "GPT-6.3 Astra", api: API_OPENAI_RESPONSES, base_url: "https://opencode.ai/inference/openai/v1", context_window: 1050000, max_output: 128000, reasoning: true, efforts: "low,medium,high,xhigh,max", temperature: false, images: true, pdf: true, audio: true, cost_input: 8.0, cost_output: 40.0, cost_cache_read: 0.4, cost_cache_write: 10.0, fast_tier: "priority", fast_factor: 2.0 })
        self.put_model(Model { found: true, provider: "opencode", id: "claude-opus-5-6", name: "Claude Opus 5.6", api: API_ANTHROPIC_MESSAGES, base_url: "https://opencode.ai/inference/anthropic/v1", context_window: 1000000, max_output: 128000, reasoning: true, efforts: "low,medium,high,xhigh,max", temperature: false, images: true, pdf: true, audio: false, cost_input: 4.0, cost_output: 20.0, cost_cache_read: 0.2, cost_cache_write: 5.0, fast_tier: "", fast_factor: 2.0 })
        self.put_model(Model { found: true, provider: "opencode", id: "claude-sonnet-5-6", name: "Claude Sonnet 5.6", api: API_ANTHROPIC_MESSAGES, base_url: "https://opencode.ai/inference/anthropic/v1", context_window: 1000000, max_output: 128000, reasoning: true, efforts: "low,medium,high,xhigh,max", temperature: false, images: true, pdf: true, audio: false, cost_input: 2.0, cost_output: 10.0, cost_cache_read: 0.1, cost_cache_write: 2.5, fast_tier: "", fast_factor: 2.0 })
        self.put_model(Model { found: true, provider: "opencode", id: "claude-opus-5-5", name: "Claude Opus 5.5", api: API_ANTHROPIC_MESSAGES, base_url: "https://opencode.ai/inference/anthropic/v1", context_window: 1000000, max_output: 128000, reasoning: true, efforts: "low,medium,high,xhigh,max", temperature: false, images: true, pdf: true, audio: false, cost_input: 4.0, cost_output: 20.0, cost_cache_read: 0.2, cost_cache_write: 5.0, fast_tier: "fast", fast_factor: 2.0 })

        self.add_builtin_prov("deepseek", "DeepSeek", API_OPENAI_COMPLETIONS, "https://api.deepseek.com", "DEEPSEEK_API_KEY")
        self.put_model(Model { found: true, provider: "deepseek", id: "deepseek-flash", name: "DeepSeek V4.1 Flash 1214", api: API_OPENAI_COMPLETIONS, base_url: "https://api.deepseek.com", context_window: 1048576, max_output: 393216, reasoning: true, efforts: "low,high,max", temperature: true, images: true, pdf: false, audio: false, cost_input: 0.15, cost_output: 0.6, cost_cache_read: 0.003, cost_cache_write: 0.0, fast_tier: "", fast_factor: 2.0 })
        self.put_model(Model { found: true, provider: "deepseek", id: "deepseek-v4-pro", name: "DeepSeek V4 Pro", api: API_OPENAI_COMPLETIONS, base_url: "https://api.deepseek.com", context_window: 1048576, max_output: 393216, reasoning: true, efforts: "low,high,max", temperature: true, images: false, pdf: false, audio: false, cost_input: 0.66, cost_output: 1.98, cost_cache_read: 0.022, cost_cache_write: 0.0, fast_tier: "", fast_factor: 2.0 })

        self.add_builtin_prov("codex", "ChatGPT subscription (Codex)", API_OPENAI_RESPONSES, "https://chatgpt.com/backend-api/codex", "")
        self.put_model(Model { found: true, provider: "codex", id: "gpt-6.2-sol", name: "GPT-6.2-Sol", api: API_OPENAI_RESPONSES, base_url: "https://chatgpt.com/backend-api/codex", context_window: 500000, max_output: 128000, reasoning: true, efforts: "low,medium,high,xhigh,max", temperature: false, images: true, pdf: true, audio: false, cost_input: 0.0, cost_output: 0.0, cost_cache_read: 0.0, cost_cache_write: 0.0, fast_tier: "", fast_factor: 2.0 })
        self.put_model(Model { found: true, provider: "codex", id: "gpt-6.3-astra", name: "GPT-6.3-Astra", api: API_OPENAI_RESPONSES, base_url: "https://chatgpt.com/backend-api/codex", context_window: 272000, max_output: 128000, reasoning: true, efforts: "low,medium,high,xhigh,max", temperature: false, images: true, pdf: true, audio: true, cost_input: 0.0, cost_output: 0.0, cost_cache_read: 0.0, cost_cache_write: 0.0, fast_tier: "", fast_factor: 2.0 })
        self.put_model(Model { found: true, provider: "codex", id: "gpt-6.2-astra", name: "GPT-6.2-Astra", api: API_OPENAI_RESPONSES, base_url: "https://chatgpt.com/backend-api/codex", context_window: 272000, max_output: 128000, reasoning: true, efforts: "low,medium,high,xhigh,max", temperature: false, images: true, pdf: true, audio: false, cost_input: 0.0, cost_output: 0.0, cost_cache_read: 0.0, cost_cache_write: 0.0, fast_tier: "", fast_factor: 2.0 })
        self.put_model(Model { found: true, provider: "codex", id: "gpt-6.1-terra", name: "GPT-6.1 Terra", api: API_OPENAI_RESPONSES, base_url: "https://chatgpt.com/backend-api/codex", context_window: 500000, max_output: 128000, reasoning: true, efforts: "low,medium,high,xhigh,max", temperature: false, images: true, pdf: true, audio: false, cost_input: 0.0, cost_output: 0.0, cost_cache_read: 0.0, cost_cache_write: 0.0, fast_tier: "", fast_factor: 2.0 })

        self.add_builtin_prov("grok", "Grok subscription", API_OPENAI_RESPONSES, "https://cli-chat-proxy.grok.com/v1", "")
        self.put_model(Model { found: true, provider: "grok", id: "grok-build", name: "Grok Build", api: API_OPENAI_RESPONSES, base_url: "https://cli-chat-proxy.grok.com/v1", context_window: 256000, max_output: 64000, reasoning: true, efforts: "", temperature: true, images: true, pdf: false, audio: false, cost_input: 0.0, cost_output: 0.0, cost_cache_read: 0.0, cost_cache_write: 0.0, fast_tier: "", fast_factor: 2.0 })

        self.add_builtin_prov("openrouter", "OpenRouter", API_OPENAI_COMPLETIONS, "https://openrouter.ai/api/v1", "OPENROUTER_API_KEY")
        self.add_builtin_prov("ollama", "Ollama (local)", API_OPENAI_COMPLETIONS, "http://127.0.0.1:11434/v1", "OLLAMA_API_KEY")
        self.add_builtin_prov("lmstudio", "LM Studio (local)", API_OPENAI_COMPLETIONS, "http://127.0.0.1:1234/v1", "LMSTUDIO_API_KEY")
    }

    pub fn merge_json(mut self, text: str) -> bool {
        let doc = json.parse(text)
        if !doc.is_valid() { return false }
        if doc.root_kind() != json_util.J_OBJECT { return true }
        let end = doc.node_end(0)
        var cur: i64 = 1
        while cur < end {
            let pid = doc.node_str(cur)
            let pv = doc.node_next(cur)
            if doc.node_kind(pv) == json_util.J_OBJECT {
                let pi = self.ensure_provider(pid)
                let nm = doc.obj_get_str(pv, "name")
                if str.len(nm) > 0 { self.prov_names.set(pi, nm) }
                if self.prov_configured[pi] == 0 {
                    let api_s = doc.obj_get_str(pv, "api")
                    if str.len(api_s) > 0 { self.prov_apis[pi] = api_from_name(api_s) }
                    let u_s = doc.obj_get_str(pv, "base_url")
                    if str.len(u_s) > 0 { self.prov_urls.set(pi, util.trim_end_chars(u_s, "/")) }
                    let env_idx = doc.obj_find(pv, "env")
                    if env_idx >= 0 && doc.node_kind(env_idx) == json_util.J_ARRAY {
                        let evs = json_util.arr_strings(doc, env_idx)
                        if evs.len() > 0 { self.prov_envs.set(pi, util.join_strvec(evs, ",")) }
                    }
                }
                if str.len(self.prov_urls.get(pi)) == 0 {
                    self.prov_urls.set(pi, default_base_url(pid))
                }
                let mods_idx = doc.obj_find(pv, "models")
                if mods_idx >= 0 && doc.node_kind(mods_idx) == json_util.J_OBJECT {
                    self.put_models_from_doc(doc, mods_idx, pi)
                }
            }
            cur = doc.node_next(pv)
        }
        true
    }

    fn put_models_from_doc(mut self, doc: JsonDoc, mods_idx: i64, pi: i64) {
        let pid = self.prov_ids.get(pi)
        let p_api = self.prov_apis[pi]
        let p_url = self.prov_urls.get(pi)
        let end = doc.node_end(mods_idx)
        var cur = mods_idx + 1
        while cur < end {
            let mid = doc.node_str(cur)
            let mv = doc.node_next(cur)
            if doc.node_kind(mv) == json_util.J_OBJECT {
                let nm = doc.obj_get_str(mv, "name")
                let mname = if str.len(nm) > 0 { nm } else { util.str_clone(mid) }
                let m_api_s = doc.obj_get_str(mv, "api")
                let m_api = if str.len(m_api_s) > 0 { api_from_name(m_api_s) } else { p_api }
                let m_url_s = doc.obj_get_str(mv, "base_url")
                let m_url = if str.len(m_url_s) > 0 { util.trim_end_chars(m_url_s, "/") } else { util.str_clone(p_url) }
                let ctx = json_util.obj_i64_or(doc, mv, "context", 128000)
                let max_out = json_util.obj_i64_or(doc, mv, "max_output", 16384)
                let eff_idx = doc.obj_find(mv, "efforts")
                let eff_list = if eff_idx >= 0 { json_util.arr_strings(doc, eff_idx) } else { StrVec.new() }
                let efforts_s = util.join_strvec(eff_list, ",")
                let reasoning = json_util.obj_bool_or(doc, mv, "reasoning", false) || str.len(efforts_s) > 0
                let temperature = json_util.obj_bool_or(doc, mv, "temperature", true)
                let images = json_util.obj_bool_or(doc, mv, "images", false)
                let has_pdf = doc.obj_find(mv, "pdf") >= 0
                var pdf = json_util.obj_bool_or(doc, mv, "pdf", false)
                if !has_pdf && images {
                    if m_api == API_ANTHROPIC_MESSAGES || m_api == API_GOOGLE_GENERATIVE ||
                       (m_api == API_OPENAI_RESPONSES && (str.eq(pid, "openai") || str.eq(pid, "codex"))) {
                        pdf = true
                    }
                }
                let has_audio = doc.obj_find(mv, "audio") >= 0
                var audio = json_util.obj_bool_or(doc, mv, "audio", false)
                if !has_audio && images && m_api == API_GOOGLE_GENERATIVE { audio = true }
                // Older Codex caches omitted audio even when the model accepted it.
                if !has_audio && str.eq(pid, "codex") {
                    audio = self.resolve_exact(pid + "/" + mid).audio
                }

                var c_in: f64 = 0.0
                var c_out: f64 = 0.0
                var c_cr: f64 = 0.0
                var c_cw: f64 = 0.0
                let cost_idx = doc.obj_find(mv, "cost")
                if cost_idx >= 0 && doc.node_kind(cost_idx) == json_util.J_OBJECT {
                    c_in = json_util.obj_f64_or(doc, cost_idx, "input", 0.0)
                    c_out = json_util.obj_f64_or(doc, cost_idx, "output", 0.0)
                    c_cr = json_util.obj_f64_or(doc, cost_idx, "cache_read", 0.0)
                    c_cw = json_util.obj_f64_or(doc, cost_idx, "cache_write", 0.0)
                }
                var fast_tier = ""
                var fast_factor: f64 = 2.0
                let fast_idx = doc.obj_find(mv, "fast")
                if fast_idx >= 0 && doc.node_kind(fast_idx) == json_util.J_OBJECT {
                    fast_tier = pick_fast_tier(doc.obj_get_str(fast_idx, "tier"))
                    let ff = json_util.obj_f64_or(doc, fast_idx, "factor", 0.0)
                    if ff > 0.0 { fast_factor = ff }
                }
                self.put_model(Model {
                    found: true, provider: pid, id: mid, name: mname, api: m_api, base_url: m_url,
                    context_window: ctx, max_output: max_out, reasoning: reasoning, efforts: efforts_s,
                    temperature: temperature, images: images, pdf: pdf, audio: audio,
                    cost_input: c_in, cost_output: c_out, cost_cache_read: c_cr, cost_cache_write: c_cw,
                    fast_tier: fast_tier, fast_factor: fast_factor,
                })
            }
            cur = doc.node_next(mv)
        }
    }

    pub fn load_cache(mut self, env: Dict, force: bool) with fs.Read {
        if self.loaded && !force { return }
        let p = util.path_join(util.cache_home(env), "catalog.json")
        if !fs.exists(p) { return }
        let data = fs.read_text(p)
        if self.merge_json(data) { self.loaded = true }
    }

    pub fn apply_base_url_env(mut self, env: Dict) {
        self.apply_one_base_url_env(env, "anthropic", "ANTHROPIC_BASE_URL", "/v1")
        self.apply_one_base_url_env(env, "openai", "OPENAI_BASE_URL", "")
        self.apply_one_base_url_env(env, "google", "GOOGLE_GEMINI_BASE_URL", "")
    }

    fn apply_one_base_url_env(mut self, env: Dict, pid: str, var_name: str, suffix: str) {
        let v = util.env_get(env, var_name)
        if str.len(v) == 0 { return }
        var url = util.trim_end_chars(v, "/")
        if str.len(suffix) > 0 && !str.ends_with(url, suffix) {
            url = url + suffix
        }
        let pi = self.ensure_provider(pid)
        self.prov_configured[pi] = 1
        self.prov_urls.set(pi, url)
        var i: i64 = 0
        while i < self.m_id.len() {
            if str.eq(self.m_provider.get(i), pid) { self.m_url.set(i, url) }
            i += 1
        }
    }

    /// Applies user `providers` JSON object from config. Returns `""` or error message.
    pub fn apply_config(mut self, providers_json: str) -> str {
        if str.len(providers_json) == 0 { return "" }
        let doc = json.parse(providers_json)
        if !doc.is_valid() || doc.root_kind() != json_util.J_OBJECT { return "" }
        let end = doc.node_end(0)
        var cur: i64 = 1
        while cur < end {
            let pid = doc.node_str(cur)
            let pv = doc.node_next(cur)
            if doc.node_kind(pv) == json_util.J_OBJECT {
                let pi = self.ensure_provider(pid)
                self.prov_configured[pi] = 1
                let nm = doc.obj_get_str(pv, "name")
                if str.len(nm) > 0 { self.prov_names.set(pi, nm) }
                var api_set = false
                let api_s = doc.obj_get_str(pv, "api")
                if str.len(api_s) > 0 {
                    let a = api_from_name(api_s)
                    if a == API_UNSUPPORTED {
                        return "provider " + pid + ": unknown api \"" + api_s + "\" (anthropic-messages, openai-responses, openai-completions, google-generative-ai)"
                    }
                    self.prov_apis[pi] = a
                    api_set = true
                }
                if self.prov_apis[pi] == API_UNSUPPORTED { self.prov_apis[pi] = API_OPENAI_COMPLETIONS }
                let old_url = self.prov_urls.get(pi)
                let u_s = doc.obj_get_str(pv, "base_url")
                if str.len(u_s) > 0 { self.prov_urls.set(pi, util.trim_end_chars(u_s, "/")) }
                if str.len(self.prov_urls.get(pi)) == 0 {
                    return "provider " + pid + ": base_url is required"
                }
                let env_idx = doc.obj_find(pv, "env")
                if env_idx >= 0 && doc.node_kind(env_idx) == json_util.J_ARRAY {
                    let evs = json_util.arr_strings(doc, env_idx)
                    if evs.len() > 0 { self.prov_envs.set(pi, util.join_strvec(evs, ",")) }
                }
                let ak_idx = doc.obj_find(pv, "api_key")
                if ak_idx >= 0 {
                    if doc.node_kind(ak_idx) == json_util.J_STRING {
                        return "provider " + pid + ": api_key must be {\"env\": \"VAR\"} or {\"keychain\": \"name\"}, not a plaintext value"
                    }
                    if doc.node_kind(ak_idx) == json_util.J_OBJECT {
                        self.prov_key_env.set(pi, doc.obj_get_str(ak_idx, "env"))
                        self.prov_key_kc.set(pi, doc.obj_get_str(ak_idx, "keychain"))
                    }
                }
                if json_util.obj_bool_or(doc, pv, "cache_control", false) {
                    self.prov_cache_ctrl[pi] = 1
                }
                let h_idx = doc.obj_find(pv, "headers")
                if h_idx >= 0 && doc.node_kind(h_idx) == json_util.J_OBJECT {
                    self.prov_headers.set(pi, json_util.obj_merge(self.prov_headers.get(pi), json_util.node_raw(doc, h_idx)))
                }
                // Update existing models on this provider
                let new_url = self.prov_urls.get(pi)
                let new_api = self.prov_apis[pi]
                var mi: i64 = 0
                while mi < self.m_id.len() {
                    if str.eq(self.m_provider.get(mi), pid) {
                        if api_set { self.m_api[mi] = new_api }
                        if str.eq(self.m_url.get(mi), old_url) || api_set { self.m_url.set(mi, new_url) }
                    }
                    mi += 1
                }
                let mods_idx = doc.obj_find(pv, "models")
                if mods_idx >= 0 && doc.node_kind(mods_idx) == json_util.J_OBJECT {
                    self.put_models_from_doc(doc, mods_idx, pi)
                }
            }
            cur = doc.node_next(pv)
        }
        ""
    }

    pub fn resolve_exact(self, ref_s: str) -> Model {
        let sl = str.find(ref_s, "/")
        if sl > 0 {
            let idx = self.model_idx.get_or(ref_s, -1)
            if idx >= 0 { return self.get_model_at(idx) }
            return empty_model()
        }
        self.resolve(ref_s)
    }

    pub fn resolve(self, ref_s: str) -> Model {
        let sl = str.find(ref_s, "/")
        if sl > 0 {
            let pid = str.slice(ref_s, 0, sl)
            let mid = str.slice(ref_s, sl + 1, str.len(ref_s))
            let pi = self.prov_idx.get_or(pid, -1)
            if pi < 0 { return empty_model() }
            let idx = self.model_idx.get_or(ref_s, -1)
            if idx >= 0 { return self.get_model_at(idx) }
            let papi = self.prov_apis[pi]
            let purl = self.prov_urls.get(pi)
            if papi != API_UNSUPPORTED && str.len(purl) > 0 {
                return Model {
                    found: true, provider: self.prov_ids.get(pi), id: util.str_clone(mid), name: util.str_clone(mid),
                    api: papi, base_url: purl, context_window: 128000, max_output: 16384,
                    reasoning: false, efforts: "", temperature: true, images: false, pdf: false, audio: false,
                    cost_input: 0.0, cost_output: 0.0, cost_cache_read: 0.0, cost_cache_write: 0.0,
                    fast_tier: "", fast_factor: 2.0,
                }
            }
            return empty_model()
        }
        let pref = "anthropic,openai,google,xai,mistral,deepseek"
        let plist = str.split(pref, ",")
        var i: i64 = 0
        while i < plist.len() {
            let k = plist.get(i) + "/" + ref_s
            let idx = self.model_idx.get_or(k, -1)
            if idx >= 0 { return self.get_model_at(idx) }
            i += 1
        }
        var best_idx: i64 = -1
        var best_pid = ""
        i = 0
        while i < self.m_id.len() {
            if str.eq(self.m_id.get(i), ref_s) {
                let p = self.m_provider.get(i)
                if best_idx < 0 || str.cmp(p, best_pid) < 0 {
                    best_idx = i
                    best_pid = p
                }
            }
            i += 1
        }
        if best_idx >= 0 { return self.get_model_at(best_idx) }
        empty_model()
    }

    pub fn provider_index(self, pid: str) -> i64 {
        self.prov_idx.get_or(pid, -1)
    }

    pub fn sorted_provider_ids(self) -> StrVec {
        var ids = util.clone_strvec(self.prov_ids)
        util.sort_strvec(mut ids)
        ids
    }
}

pub fn cache_path(env: Dict) -> str {
    util.path_join(util.cache_home(env), "catalog.json")
}

pub fn cache_is_fresh(env: Dict) -> bool with fs.Read {
    let age = cache_age_seconds(env)
    age >= 0 && age < FRESH_SECONDS
}

/// Returns age of `<cache_home>/catalog.json` in seconds, or `-1` if missing.
pub fn cache_age_seconds(env: Dict) -> i64 with fs.Read {
    let p = cache_path(env)
    if !fs.exists(p) { return -1 }
    let mt = fs.mtime_ns(p)
    if mt <= 0 { return -1 }
    let diff = (util.now_ns() - mt) / 1_000_000_000
    if diff < 0 { 0 } else { diff }
}

pub fn clone_catalog(c: Catalog) -> Catalog {
    var pi = StrMap.with_capacity(c.prov_ids.len() * 2 + 8)
    var i: i64 = 0
    while i < c.prov_ids.len() {
        pi.insert(c.prov_ids.get(i), i)
        i += 1
    }
    var mi = StrMap.with_capacity(c.m_id.len() * 2 + 16)
    i = 0
    while i < c.m_id.len() {
        mi.insert(c.m_provider.get(i) + "/" + c.m_id.get(i), i)
        i += 1
    }
    Catalog {
        loaded: c.loaded,
        prov_idx: pi,
        prov_ids: util.clone_strvec(c.prov_ids),
        prov_names: util.clone_strvec(c.prov_names),
        prov_apis: util.clone_i64_vec(c.prov_apis),
        prov_urls: util.clone_strvec(c.prov_urls),
        prov_envs: util.clone_strvec(c.prov_envs),
        prov_key_env: util.clone_strvec(c.prov_key_env),
        prov_key_kc: util.clone_strvec(c.prov_key_kc),
        prov_headers: util.clone_strvec(c.prov_headers),
        prov_cache_ctrl: util.clone_i64_vec(c.prov_cache_ctrl),
        prov_configured: util.clone_i64_vec(c.prov_configured),
        model_idx: mi,
        m_provider: util.clone_strvec(c.m_provider),
        m_id: util.clone_strvec(c.m_id),
        m_name: util.clone_strvec(c.m_name),
        m_api: util.clone_i64_vec(c.m_api),
        m_url: util.clone_strvec(c.m_url),
        m_ctx: util.clone_i64_vec(c.m_ctx),
        m_max_out: util.clone_i64_vec(c.m_max_out),
        m_flags: util.clone_i64_vec(c.m_flags),
        m_efforts: util.clone_strvec(c.m_efforts),
        m_cost_in: util.clone_i64_vec(c.m_cost_in),
        m_cost_out: util.clone_i64_vec(c.m_cost_out),
        m_cost_cr: util.clone_i64_vec(c.m_cost_cr),
        m_cost_cw: util.clone_i64_vec(c.m_cost_cw),
        m_fast_tier: util.clone_strvec(c.m_fast_tier),
        m_fast_factor_milli: util.clone_i64_vec(c.m_fast_factor_milli),
    }
}

test "catalog builtin resolve and effort" {
    var cat = Catalog.new()
    let m = cat.resolve("claude-opus-5-5")
    assert(m.found && str.eq(m.provider, "anthropic") && m.api == API_ANTHROPIC_MESSAGES)
    assert(str.eq(m.clamp_effort("high"), "high"))
    let z = cat.resolve("opencode/claude-opus-5-5")
    assert(z.found && z.api == API_ANTHROPIC_MESSAGES)
    assert(cat.resolve("ollama/qwen").found)
    assert(!cat.resolve("nope/x").found)
}

test "GPT-6.3 Astra resolves offline with provider-specific limits and pricing" {
    var cat = Catalog.new()
    let api = cat.resolve("gpt-6.3-astra")
    assert(api.found && str.eq(api.provider, "openai") && api.api == API_OPENAI_RESPONSES)
    assert(api.context_window == 1050000 && api.max_output == 128000)
    assert(api.images && api.pdf && api.audio && !api.temperature)
    assert(str.eq(api.clamp_effort("max"), "max") && api.fast_mode() == FAST_SERVICE_TIER)
    assert(api.cost_usd(1000000, 0, 0, 1000000) == 48.0)
    let plan = cat.resolve_exact("codex/gpt-6.3-astra")
    assert(plan.found && plan.context_window == 272000 && plan.cost_input == 0.0)
    assert(plan.audio && plan.reasoning && plan.fast_mode() == FAST_SERVICE_TIER)
    let zen = cat.resolve_exact("opencode/gpt-6.3-astra")
    assert(zen.found && zen.api == API_OPENAI_RESPONSES && str.eq(zen.base_url, "https://opencode.ai/inference/openai/v1"))
    assert(cat.merge_json("{\"codex\":{\"models\":{\"gpt-6.3-astra\":{\"images\":true}}}}"))
    assert(cat.resolve_exact("codex/gpt-6.3-astra").audio)
    assert(cat.merge_json("{\"codex\":{\"models\":{\"gpt-6.3-astra\":{\"audio\":false}}}}"))
    assert(!cat.resolve_exact("codex/gpt-6.3-astra").audio)
}
