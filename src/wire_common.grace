//! Shared wire-level types and helpers for all 4 LLM wire adapters and `llm.grace`.

use std.str
use std.json
use std.crypto
use std.sync.{Mutex, Semaphore, Shared}
use std.collections.{Dict}
use util
use json_util
use config
use catalog
use scope

pub const DELTA_TEXT: i64     = 0
pub const DELTA_THINKING: i64 = 1
pub const DELTA_NOTICE: i64   = 2

pub struct StreamDelta {
    pub kind: i64,
    pub turn_id: i64,
    pub text: str,
}

struct StreamSinkInner {
    items: Vec[StreamDelta],
}

fn take_deltas(mut s: StreamSinkInner) -> Vec[StreamDelta] {
    let out = take s.items
    s.items = Vec.new()
    out
}

pub struct StreamSink {
    pub active: bool,
    pub turn_id: i64,
    inner: Shared[Mutex[StreamSinkInner]],
    sem: Shared[Semaphore],
    has_sem: bool,
}

impl StreamSink {
    pub fn new() -> StreamSink {
        StreamSink {
            active: true,
            turn_id: 0,
            inner: Shared.new(Mutex.new(StreamSinkInner { items: Vec.new() })),
            sem: Shared.new(Semaphore.new(0)),
            has_sem: false,
        }
    }

    pub fn with_sem(sem: Shared[Semaphore]) -> StreamSink {
        StreamSink {
            active: true,
            turn_id: 0,
            inner: Shared.new(Mutex.new(StreamSinkInner { items: Vec.new() })),
            sem: sem.clone(),
            has_sem: true,
        }
    }

    pub fn noop() -> StreamSink {
        StreamSink {
            active: false,
            turn_id: 0,
            inner: Shared.new(Mutex.new(StreamSinkInner { items: Vec.new() })),
            sem: Shared.new(Semaphore.new(0)),
            has_sem: false,
        }
    }

    pub fn for_turn(self, turn_id: i64) -> StreamSink {
        StreamSink { active: self.active, turn_id: turn_id, inner: self.inner.clone(), sem: self.sem.clone(), has_sem: self.has_sem }
    }

    pub fn emit(self, kind: i64, text: str) {
        if !self.active || str.len(text) == 0 { return }
        var g = self.inner.get().lock()
        g.get_mut().items.push(StreamDelta { kind: kind, turn_id: self.turn_id, text: util.str_clone(text) })
        g.unlock()
        if self.has_sem { self.sem.get().release() }
    }

    pub fn has_pending(self) -> bool {
        if !self.active { return false }
        var g = self.inner.get().lock()
        defer { g.unlock() }
        g.get().items.len() > 0
    }

    pub fn drain(self) -> Vec[StreamDelta] {
        var g = self.inner.get().lock()
        defer { g.unlock() }
        take_deltas(mut g.get_mut())
    }
}

pub const PURPOSE_TURN: i64       = 0
pub const PURPOSE_COMPACTION: i64 = 1
pub const PURPOSE_REVIEW: i64     = 2
pub const PURPOSE_TITLE: i64      = 3
pub const PURPOSE_PLUGIN: i64     = 4

pub const DEFAULT_MAX_TOKENS: i64 = 64000
pub const MAX_ATTEMPTS: i64       = 8
const MAX_DELAY_MS: i64           = 60000
const MAX_RETRY_AFTER_MS: i64     = 300000

pub struct LlmRequest {
    pub purpose: i64,
    pub system: str,
    pub messages_json: str, // JSON array of canonical messages
    pub tools_json: str,    // JSON array of tool specs
    pub max_tokens: i64,
    pub model: catalog.Model,
    pub effort: str,
    pub has_fast: bool,
    pub fast: bool,
    pub cache_key: str,
    pub agent: str,
    pub session_id: str,
    pub cancel: scope.CancelToken,
    pub input_estimate: i64,
}

/// Frees the large texts of a finished request; its model and ids may live on in the result.
pub fn release_request(req: LlmRequest) {
    util.release(req.messages_json)
    util.release(req.system)
    util.release(req.tools_json)
}

/// Frees the text of a handled result.
pub fn release_result(r: LlmResult) {
    util.release(r.content_json)
    util.release(r.stop_reason)
    util.release(r.model)
    util.release(r.id)
    util.release(r.err)
}

pub struct LlmResult {
    pub content_json: str, // JSON array of canonical content blocks
    pub stop_reason: str,
    pub model: str,
    pub id: str,
    pub tokens_in: i64,
    pub tokens_out: i64,
    pub cache_read: i64,
    pub cache_write: i64,
    pub cost_usd: f64,
    pub fast: bool,
    pub invalid_inputs: Dict, // tool_use_id -> raw unparsable JSON
    pub err: str,
    pub retryable_err: bool,
    pub overflow: bool,
    pub request_bytes: i64,
    pub got_output: bool,
    pub done: bool,
}

pub struct Credential {
    pub valid: bool,
    pub value: str,
    pub bearer: bool,
    pub source: str,
    pub login_kind: i64, // subscription.KIND_*
    pub account: str,
    pub expires_at: i64,
}

pub struct WireRequest {
    pub url: str,
    pub headers: str, // "Name: Value\n" lines
    pub body: str,
}

pub fn empty_result() -> LlmResult {
    LlmResult {
        content_json: "[]", stop_reason: "", model: "", id: "",
        tokens_in: 0, tokens_out: 0, cache_read: 0, cache_write: 0,
        cost_usd: 0.0, fast: false, invalid_inputs: Dict.new(),
        err: "", retryable_err: false, overflow: false, request_bytes: 0,
        got_output: false, done: false,
    }
}

pub fn empty_cred() -> Credential {
    Credential { valid: false, value: "", bearer: false, source: "", login_kind: 0, account: "", expires_at: 0 }
}

pub fn eff_effort(req: LlmRequest, cfg: config.Config) -> str {
    if str.len(req.effort) > 0 { util.str_clone(req.effort) } else { util.str_clone(cfg.effort) }
}

pub fn eff_fast(req: LlmRequest, cfg: config.Config) -> bool {
    if req.has_fast { req.fast } else { cfg.fast }
}

pub fn output_limit(cfg: config.Config, m: catalog.Model, requested: i64) -> i64 {
    var n = if requested > 0 { requested }
            else if cfg.max_tokens > 0 { cfg.max_tokens }
            else if m.max_output > 0 { m.max_output }
            else { DEFAULT_MAX_TOKENS }
    if m.max_output > 0 && n > m.max_output { n = m.max_output }
    n
}

pub fn max_tokens(cfg: config.Config, m: catalog.Model, req: LlmRequest) -> i64 {
    var n = output_limit(cfg, m, req.max_tokens)
    if m.context_window > 0 && req.input_estimate > 0 {
        let room = m.context_window - req.input_estimate - 2048
        if room >= 4096 && room < n { n = room }
    }
    n
}

pub fn open_code_session_header(m: catalog.Model, req: LlmRequest) -> str {
    if str.find(m.base_url, "opencode.ai/inference") < 0 { return "" }
    let sess = if str.len(req.cache_key) > 0 { req.cache_key } else { req.session_id }
    if str.len(sess) > 0 { return "x-opencode-session: " + sess + "\n" }
    ""
}

pub fn is_local_url(u: str) -> bool {
    str.starts_with(u, "http://127.0.0.1") || str.starts_with(u, "http://localhost") || str.starts_with(u, "http://[::1]")
}

pub fn from_model(doc: json.JsonDoc, msg_idx: i64, src: str) -> bool {
    str.eq(json_util.obj_str_or(doc, msg_idx, "_src", ""), src)
}

/// Validates and parses streamed tool-call JSON arguments; records invalid raw JSON on `res`.
pub fn parse_tool_input(mut res: LlmResult, id: str, raw: str) -> str {
    let trimmed = util.trim_space(raw)
    if str.len(trimmed) == 0 { return "{}" }
    let doc = json.parse(trimmed)
    if doc.is_valid() {
        let k = doc.node_kind(0)
        if k == json_util.J_OBJECT { return trimmed }
        if k == json_util.J_STRING {
            let inner = doc.node_str(0)
            let d2 = json.parse(inner)
            if d2.is_valid() && d2.node_kind(0) == json_util.J_OBJECT { return inner }
        }
    }
    res.invalid_inputs.set(id, util.str_clone(raw))
    "{}"
}

pub fn is_context_overflow(status: i64, text: str) -> bool {
    if status == 413 { return true }
    if status != 0 && status != 400 && status != 422 { return false }
    let low = str.to_lower(util.cut_utf8(text, 4096))
    if str.find(low, "prompt is too long") >= 0 || str.find(low, "prompt too long") >= 0 ||
       str.find(low, "input is too long") >= 0 || str.find(low, "context_length_exceeded") >= 0 ||
       str.find(low, "maximum context length") >= 0 || str.find(low, "context length exceeded") >= 0 ||
       str.find(low, "exceeds the maximum number of tokens") >= 0 || str.find(low, "too many input tokens") >= 0 ||
       str.find(low, "reduce the length of the messages") >= 0 || str.find(low, "request_too_large") >= 0 {
        return true
    }
    if str.find(low, "exceed") >= 0 && (str.find(low, "context limit") >= 0 || str.find(low, "context window") >= 0 || str.find(low, "context length") >= 0) {
        return true
    }
    false
}

/// Returns delay in ms for 1-based retry attempt, or -1 when `retry_after_ms` exceeds 5 minutes.
pub fn retry_delay_ms(retry: i64, retry_after_ms: i64) -> i64 {
    if retry_after_ms > MAX_RETRY_AFTER_MS { return -1 }
    let rnd = crypto.random_bytes(2)
    let rval = ((rnd[0] & 255) | ((rnd[1] & 255) << 8)) % 21 // 0..20%
    if retry_after_ms > 0 { return retry_after_ms + (retry_after_ms * rval) / 100 }
    var shift = if retry > 1 { retry - 1 } else { 0 }
    if shift > 16 { shift = 16 }
    var base: i64 = 1000 << shift
    if base > MAX_DELAY_MS { base = MAX_DELAY_MS }
    base - (base * rval) / 100
}

pub fn parse_retry_after_ms(val: str) -> i64 {
    let t = util.trim_space(val)
    if str.len(t) == 0 { return 0 }
    let secs = str.parse_i64_or(t, -1)
    if secs >= 0 { return secs * 1000 }
    0
}

/// Deterministic tool call id sanitization (OpenAI / Anthropic `[a-zA-Z0-9_-]`, capped at `max_len`).
pub fn sanitize_tool_id(id: str, max_len: i64, fallback: str) -> str {
    let n = str.len(id)
    if n == 0 { return util.str_clone(fallback) }
    var clean = n <= max_len
    if clean {
        var i: i64 = 0
        while i < n {
            let c = str.byte_at(id, i)
            if !(util.is_ascii_alnum(c) || c == 95 || c == 45) { clean = false; break }
            i += 1
        }
    }
    if clean { return util.str_clone(id) }
    var sb = StringBuilder.with_capacity(n)
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(id, i)
        if util.is_ascii_alnum(c) || c == 95 || c == 45 { sb.push_byte(c) } else { sb.push_byte(95) }
        i += 1
    }
    let s = sb.finish()
    if str.len(s) <= max_len { return s }
    // FNV-1a 32-bit hash suffix
    var h: i64 = 2166136261
    var j: i64 = 0
    while j < str.len(s) {
        h = ((h ^ (str.byte_at(s, j) & 255)) * 16777619) & 0xFFFFFFFF
        j += 1
    }
    let prefix_len = if max_len > 9 { max_len - 9 } else { 0 }
    str.slice(s, 0, prefix_len) + "_" + util.hex_u64(h, 8)
}

test "wire_common overflow retry and sanitize_tool_id" {
    assert(is_context_overflow(400, "prompt is too long: 210012 tokens > 200000"))
    assert(is_context_overflow(413, "request_too_large"))
    assert(!is_context_overflow(429, "Rate limit reached: maximum context length unaffected"))
    assert(!is_context_overflow(500, "prompt is too long"))
    assert(retry_delay_ms(1, 7000) >= 7000 && retry_delay_ms(1, 7000) <= 8400)
    assert(retry_delay_ms(1, 600000) == -1)
    assert(str.eq(sanitize_tool_id("abc/123", 64, "call_empty"), "abc_123"))
}
