//! Wire adapter: Anthropic Messages API (also OpenCode Zen `/anthropic`).

use std.str
use std.json
use std.json.{JsonDoc}
use util
use json_util
use config
use catalog
use media
use wire_common

pub const API_VERSION: str       = "2026-10-21"
pub const FALLBACK_BETA: str     = "server-side-fallback-2026-07-01"
pub const INLINE_TOOLS_BETA: str = "inline-tools-2026-09-15"

pub fn supports_inline_tools(m: catalog.Model) -> bool {
    if !str.eq(m.provider, "anthropic") { return false }
    let id = m.id
    str.eq(id, "claude-opus-5") || str.eq(id, "claude-opus-5-5") || str.eq(id, "claude-opus-4-8") ||
    str.eq(id, "claude-fable-5") || str.eq(id, "claude-fable-5-1") || str.eq(id, "claude-fable-5-2") ||
    str.eq(id, "claude-mythos-5") || str.eq(id, "claude-mythos-5-1") || str.eq(id, "claude-mythos-5-2") ||
    str.eq(id, "claude-sonnet-5-5") || str.eq(id, "claude-haiku-5-5")
}

pub fn supports_server_fallbacks(m: catalog.Model) -> bool {
    if !str.eq(m.provider, "anthropic") { return false }
    let id = m.id
    str.eq(id, "claude-opus-5-5") || str.eq(id, "claude-fable-5-2") || str.eq(id, "claude-fable-5-1") ||
    str.eq(id, "claude-opus-5") || str.eq(id, "claude-sonnet-5-5") || str.eq(id, "claude-mythos-5-2") ||
    str.eq(id, "claude-mythos-5-1")
}

pub fn cache_marker_json(ttl: i64) -> str {
    if ttl == config.CACHE_1H { "{\"type\":\"ephemeral\",\"ttl\":\"1h\"}" } else { "{\"type\":\"ephemeral\"}" }
}

fn tool_with_eager(doc: JsonDoc, idx: i64) -> str {
    let clean = json_util.without_private(doc, idx)
    json_util.obj_set_raw(clean, "eager_input_streaming", "true")
}

fn is_opaque_block(t: str) -> bool {
    str.eq(t, "redacted_thinking") || str.eq(t, "fallback") ||
    str.eq(t, "server_tool_use") || str.eq(t, "web_search_tool_result") ||
    str.eq(t, "web_fetch_tool_result")
}

pub fn tool_id(id: str) -> str {
    let n = str.len(id)
    if n == 0 { return "toolu_empty" }
    let lim = if n < 64 { n } else { 64 }
    var sb = StringBuilder.with_capacity(lim)
    var i: i64 = 0
    while i < lim {
        let c = str.byte_at(id, i)
        if util.is_ascii_alnum(c) || c == 95 || c == 45 { sb.push_byte(c) } else { sb.push_byte(95) }
        i += 1
    }
    sb.finish()
}

pub fn build(cfg: config.Config, m: catalog.Model, cred: wire_common.Credential, req: wire_common.LlmRequest, is_mock: bool) -> wire_common.WireRequest {
    let caching = cfg.prompt_cache != config.CACHE_OFF
    let inline_tools = supports_inline_tools(m)
    let audio_cap = if is_mock { media.AUDIO_ALL } else { media.AUDIO_NONE }
    let filtered = media.filter_media_messages(req.messages_json, media.MediaCaps { images: m.images, pdf: m.pdf, audio: audio_cap })

    let tdoc = json.parse(req.tools_json)
    let has_tools = tdoc.is_valid() && tdoc.node_kind(0) == json_util.J_ARRAY && tdoc.node_end(0) > 1

    let mdoc = json.parse(filtered)
    let src = m.src_str()
    var out_msgs = StrVec.new()
    var has_additions = false
    if mdoc.is_valid() && mdoc.node_kind(0) == json_util.J_ARRAY {
        let mend = mdoc.node_end(0)
        var cur = 1
        while cur < mend {
            if mdoc.node_kind(cur) == json_util.J_OBJECT {
                let role = json_util.obj_str_or(mdoc, cur, "role", "")
                if str.eq(role, "system") {
                    if inline_tools && has_tools {
                        let adds = json_util.arr_strings(mdoc, mdoc.obj_find(cur, "_tool_additions"))
                        var blks = StrVec.new()
                        var ai: i64 = 0
                        while ai < adds.len() {
                            let want = adds.get(ai)
                            let tend = tdoc.node_end(0)
                            var tc = 1
                            while tc < tend {
                                if tdoc.node_kind(tc) == json_util.J_OBJECT && str.eq(json_util.obj_str_or(tdoc, tc, "name", ""), want) {
                                    blks.push("{\"type\":\"tool_addition\",\"tool\":{\"type\":\"tool_definition\",\"definition\":" + tool_with_eager(tdoc, tc) + "}}")
                                    break
                                }
                                tc = tdoc.node_next(tc)
                            }
                            ai += 1
                        }
                        if blks.len() > 0 {
                            has_additions = true
                            out_msgs.push("{\"role\":\"system\",\"content\":" + json_util.rawvec_to_json(blks) + "}")
                        }
                    }
                } else {
                    let same = wire_common.from_model(mdoc, cur, src)
                    let carr = mdoc.obj_find(cur, "content")
                    var blks = StrVec.new()
                    if carr >= 0 && mdoc.node_kind(carr) == json_util.J_ARRAY {
                        let cend = mdoc.node_end(carr)
                        var bc = carr + 1
                        while bc < cend {
                            if mdoc.node_kind(bc) == json_util.J_OBJECT {
                                let bt = json_util.obj_str_or(mdoc, bc, "type", "")
                                if str.eq(bt, "thinking") {
                                    if same && str.len(json_util.obj_str_or(mdoc, bc, "signature", "")) > 0 {
                                        blks.push(json_util.without_private(mdoc, bc))
                                    }
                                } else if is_opaque_block(bt) {
                                    if same { blks.push(json_util.without_private(mdoc, bc)) }
                                } else if str.eq(bt, "tool_use") {
                                    let clean = json_util.without_private(mdoc, bc)
                                    let raw_id = json_util.obj_str_or(mdoc, bc, "id", "")
                                    let tid = tool_id(raw_id)
                                    if str.eq(raw_id, tid) {
                                        blks.push(clean)
                                    } else {
                                        blks.push(json_util.obj_set_raw(clean, "id", json_util.quote(tid)))
                                    }
                                } else if str.eq(bt, "tool_result") {
                                    let tid = tool_id(json_util.obj_str_or(mdoc, bc, "tool_use_id", ""))
                                    let is_err = json_util.obj_bool_or(mdoc, bc, "is_error", false)
                                    let imgs = mdoc.obj_find(bc, "images")
                                    let atts = mdoc.obj_find(bc, "attachments")
                                    let has_media = (imgs >= 0 && mdoc.node_kind(imgs) == json_util.J_ARRAY && mdoc.node_end(imgs) > imgs + 1) ||
                                                    (atts >= 0 && mdoc.node_kind(atts) == json_util.J_ARRAY && mdoc.node_end(atts) > atts + 1)
                                    let txt = json_util.obj_str_or(mdoc, bc, "content", "")
                                    var content_raw = json_util.quote(txt)
                                    if has_media {
                                        var parts = StrVec.new()
                                        if str.len(txt) > 0 { parts.push("{\"type\":\"text\",\"text\":" + json_util.quote(txt) + "}") }
                                        append_media_blocks(mdoc, imgs, mut parts)
                                        append_media_blocks(mdoc, atts, mut parts)
                                        content_raw = json_util.rawvec_to_json(parts)
                                    }
                                    var obj = "{\"type\":\"tool_result\",\"tool_use_id\":" + json_util.quote(tid) + ",\"content\":" + content_raw
                                    if is_err { obj = obj + ",\"is_error\":true" }
                                    obj = obj + "}"
                                    blks.push(obj)
                                } else if str.eq(bt, "text") {
                                    if str.len(json_util.obj_str_or(mdoc, bc, "text", "")) > 0 {
                                        blks.push(json_util.without_private(mdoc, bc))
                                    }
                                } else {
                                    blks.push(json_util.without_private(mdoc, bc))
                                }
                            }
                            bc = mdoc.node_next(bc)
                        }
                    }
                    if blks.len() > 0 {
                        out_msgs.push("{\"role\":" + json_util.quote(role) + ",\"content\":" + json_util.rawvec_to_json(blks) + "}")
                    }
                }
            }
            cur = mdoc.node_next(cur)
        }
    }

    var sb = StringBuilder.with_capacity(4096)
    sb.push_str("{\"model\":")
    json_util.push_quoted(mut sb, m.id)
    sb.push_str(",\"max_tokens\":")
    sb.push_str(str.from_i64(wire_common.max_tokens(cfg, m, req)))
    sb.push_str(",\"stream\":true,\"system\":[{\"type\":\"text\",\"text\":")
    json_util.push_quoted(mut sb, req.system)
    if caching { sb.push_str(",\"cache_control\":" + cache_marker_json(cfg.prompt_cache)) }
    sb.push_str("}],\"messages\":")
    sb.push_str(json_util.rawvec_to_json(out_msgs))

    if has_tools {
        var tools_out = StrVec.new()
        let tend = tdoc.node_end(0)
        var tc = 1
        while tc < tend {
            if tdoc.node_kind(tc) == json_util.J_OBJECT {
                if !(inline_tools && json_util.obj_bool_or(tdoc, tc, "_deferred", false)) {
                    tools_out.push(tool_with_eager(tdoc, tc))
                }
            }
            tc = tdoc.node_next(tc)
        }
        if tools_out.len() > 0 {
            sb.push_str(",\"tools\":")
            sb.push_str(json_util.rawvec_to_json(tools_out))
        }
    }
    if m.reasoning {
        sb.push_str(",\"thinking\":{\"type\":\"adaptive\",\"display\":\"summarized\"}")
        let eff = m.clamp_effort(wire_common.eff_effort(req, cfg))
        if str.len(eff) > 0 {
            sb.push_str(",\"output_config\":{\"effort\":" + json_util.quote(eff) + "}")
        }
    }
    if wire_common.eff_fast(req, cfg) && m.fast_mode() == catalog.FAST_SPEED {
        sb.push_str(",\"speed\":\"fast\"")
    }
    if caching {
        sb.push_str(",\"cache_control\":" + cache_marker_json(cfg.prompt_cache))
    }
    var betas = StrVec.new()
    if inline_tools && has_additions { betas.push(INLINE_TOOLS_BETA) }
    if supports_server_fallbacks(m) {
        sb.push_str(",\"fallbacks\":\"default\"")
        betas.push(FALLBACK_BETA)
    }
    sb.push_byte(125)

    var hdrs = "Content-Type: application/json\nAccept: text/event-stream\nanthropic-version: " + API_VERSION + "\n"
    if cred.bearer {
        hdrs = hdrs + "Authorization: Bearer " + cred.value + "\n"
        if str.eq(m.provider, "anthropic") { betas.push("oauth-2025-04-20") }
    } else {
        hdrs = hdrs + "x-api-key: " + cred.value + "\n"
    }
    if betas.len() > 0 {
        var bsb = StringBuilder.new()
        var bi = 0
        while bi < betas.len() {
            if bi > 0 { bsb.push_byte(44) }
            bsb.push_str(betas[bi])
            bi += 1
        }
        hdrs = hdrs + "anthropic-beta: " + bsb.finish() + "\n"
    }
    hdrs = hdrs + wire_common.open_code_session_header(m, req)

    wire_common.WireRequest {
        url: m.base_url + "/messages",
        headers: hdrs,
        body: sb.finish(),
    }
}

fn append_media_blocks(doc: JsonDoc, arr_idx: i64, mut parts: StrVec) {
    if arr_idx < 0 || doc.node_kind(arr_idx) != json_util.J_ARRAY { return }
    let end = doc.node_end(arr_idx)
    var cur = arr_idx + 1
    while cur < end {
        if doc.node_kind(cur) == json_util.J_OBJECT {
            let mt = json_util.obj_str_or(doc, cur, "media_type", "")
            let dt = json_util.obj_str_or(doc, cur, "data", "")
            let nm = json_util.obj_str_or(doc, cur, "name", "")
            if str.len(mt) > 0 && str.len(dt) > 0 {
                parts.push(media.block_json(media.Attachment { media_type: mt, data: dt, name: nm, err: "" }))
            }
        }
        cur = doc.node_next(cur)
    }
}

// ---- SSE stream parser ---------------------------------------------------------

pub struct AnthropicBlock {
    pub active: bool,
    pub raw_obj: str,
    pub kind: str,
    pub id: str,
    pub name: str,
    pub text: Bytes,
    pub sig: Bytes,
    pub partial: Bytes,
    pub finalized: str,
}

pub struct AnthropicStream {
    pub blocks: Vec[AnthropicBlock],
}

impl AnthropicStream {
    pub fn new() -> AnthropicStream {
        AnthropicStream { blocks: Vec.new() }
    }

    pub fn on_event(
        mut self,
        data: str,
        mut res: wire_common.LlmResult,
        sink: wire_common.StreamSink,
    ) {
        let v = json.parse(data)
        if !v.is_valid() || v.node_kind(0) != json_util.J_OBJECT { return }
        let typ = json_util.obj_str_or(v, 0, "type", "")
        if str.eq(typ, "message_start") {
            let msg = v.obj_find(0, "message")
            if msg < 0 { return }
            res.id = json_util.obj_str_or(v, msg, "id", "")
            res.model = json_util.obj_str_or(v, msg, "model", "")
            let u = v.obj_find(msg, "usage")
            if u >= 0 && v.node_kind(u) == json_util.J_OBJECT {
                res.cache_read = json_util.obj_i64_or(v, u, "cache_read_input_tokens", 0)
                res.cache_write = json_util.obj_i64_or(v, u, "cache_creation_input_tokens", 0)
                res.tokens_in = json_util.obj_i64_or(v, u, "input_tokens", 0) + res.cache_read + res.cache_write
                res.tokens_out = json_util.obj_i64_or(v, u, "output_tokens", 0)
                res.fast = str.eq(json_util.obj_str_or(v, u, "speed", ""), "fast")
            }
        } else if str.eq(typ, "content_block_start") {
            var idx = json_util.obj_i64_or(v, 0, "index", 0)
            if idx < 0 { idx = 0 }
            let cb = v.obj_find(0, "content_block")
            if cb < 0 || v.node_kind(cb) != json_util.J_OBJECT { return }
            while self.blocks.len() <= idx {
                self.blocks.push(AnthropicBlock {
                    active: false, raw_obj: "", kind: "", id: "", name: "",
                    text: Bytes.new(), sig: Bytes.new(), partial: Bytes.new(), finalized: "",
                })
            }
            let kind = json_util.obj_str_or(v, cb, "type", "")
            let init_txt = if str.eq(kind, "text") { json_util.obj_str_or(v, cb, "text", "") } else { "" }
            self.blocks[idx] = AnthropicBlock {
                active: true,
                raw_obj: json_util.node_raw(v, cb),
                kind: kind,
                id: json_util.obj_str_or(v, cb, "id", ""),
                name: json_util.obj_str_or(v, cb, "name", ""),
                text: Bytes.from_str(init_txt),
                sig: Bytes.new(),
                partial: Bytes.new(),
                finalized: "",
            }
            res.got_output = true
        } else if str.eq(typ, "content_block_delta") {
            let idx = json_util.obj_i64_or(v, 0, "index", 0)
            if idx < 0 || idx >= self.blocks.len() { return }
            let d = v.obj_find(0, "delta")
            if d < 0 || v.node_kind(d) != json_util.J_OBJECT { return }
            let dt = json_util.obj_str_or(v, d, "type", "")
            if str.eq(dt, "text_delta") {
                let s = json_util.obj_str_or(v, d, "text", "")
                if str.len(s) > 0 {
                    self.blocks[idx].text.push_str(s)
                    res.got_output = true
                    sink.emit(wire_common.DELTA_TEXT, s)
                }
            } else if str.eq(dt, "thinking_delta") {
                let s = json_util.obj_str_or(v, d, "thinking", "")
                if str.len(s) > 0 {
                    self.blocks[idx].text.push_str(s)
                    res.got_output = true
                    sink.emit(wire_common.DELTA_THINKING, s)
                }
            } else if str.eq(dt, "signature_delta") {
                self.blocks[idx].sig.push_str(json_util.obj_str_or(v, d, "signature", ""))
            } else if str.eq(dt, "input_json_delta") {
                self.blocks[idx].partial.push_str(json_util.obj_str_or(v, d, "partial_json", ""))
            }
        } else if str.eq(typ, "content_block_stop") {
            let idx = json_util.obj_i64_or(v, 0, "index", 0)
            if idx < 0 || idx >= self.blocks.len() { return }
            let k = self.blocks[idx].kind
            if str.eq(k, "text") {
                self.blocks[idx].finalized = json_util.obj_set_raw(self.blocks[idx].raw_obj, "text", json_util.quote(self.blocks[idx].text.to_str()))
            } else if str.eq(k, "thinking") {
                var o = json_util.obj_set_raw(self.blocks[idx].raw_obj, "thinking", json_util.quote(self.blocks[idx].text.to_str()))
                if self.blocks[idx].sig.len() > 0 {
                    o = json_util.obj_set_raw(o, "signature", json_util.quote(self.blocks[idx].sig.to_str()))
                }
                self.blocks[idx].finalized = o
            } else if str.eq(k, "tool_use") || str.eq(k, "server_tool_use") {
                let inp = wire_common.parse_tool_input(mut res, self.blocks[idx].id, self.blocks[idx].partial.to_str())
                self.blocks[idx].finalized = json_util.obj_set_raw(self.blocks[idx].raw_obj, "input", inp)
            } else {
                self.blocks[idx].finalized = util.str_clone(self.blocks[idx].raw_obj)
            }
        } else if str.eq(typ, "message_delta") {
            let d = v.obj_find(0, "delta")
            if d >= 0 && v.node_kind(d) == json_util.J_OBJECT {
                let sr = json_util.obj_str_or(v, d, "stop_reason", "")
                if str.len(sr) > 0 { res.stop_reason = sr }
            }
            let u = v.obj_find(0, "usage")
            if u >= 0 && v.node_kind(u) == json_util.J_OBJECT {
                let sp = json_util.obj_str_or(v, u, "speed", "")
                if str.len(sp) > 0 { res.fast = str.eq(sp, "fast") }
                let out_n = json_util.obj_i64_or(v, u, "output_tokens", 0)
                if out_n > 0 { res.tokens_out = out_n }
                let in_n = json_util.obj_i64_or(v, u, "input_tokens", 0)
                if in_n > 0 {
                    res.cache_read = json_util.obj_i64_or(v, u, "cache_read_input_tokens", res.cache_read)
                    res.cache_write = json_util.obj_i64_or(v, u, "cache_creation_input_tokens", res.cache_write)
                    res.tokens_in = in_n + res.cache_read + res.cache_write
                }
            }
        } else if str.eq(typ, "message_stop") {
            res.done = true
        } else if str.eq(typ, "error") {
            let e = v.obj_find(0, "error")
            let et = if e >= 0 { json_util.obj_str_or(v, e, "type", "error") } else { "error" }
            let em = if e >= 0 { json_util.obj_str_or(v, e, "message", "") } else { "" }
            res.err = et + ": " + em
            res.retryable_err = str.eq(et, "overloaded_error")
        }
    }

    pub fn finish(self, mut res: wire_common.LlmResult) {
        var out = StrVec.new()
        var i: i64 = 0
        while i < self.blocks.len() {
            if self.blocks[i].active {
                let fin = if str.len(self.blocks[i].finalized) > 0 { self.blocks[i].finalized } else { self.blocks[i].raw_obj }
                if str.len(fin) > 0 { out.push(fin) }
            }
            i += 1
        }
        res.content_json = json_util.rawvec_to_json(out)
    }
}
