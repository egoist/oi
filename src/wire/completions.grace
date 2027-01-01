//! Wire adapter: OpenAI Chat Completions (OpenRouter, Groq, xAI, DeepSeek, Mistral,
//! Together, OpenCode Zen `/openai`, Ollama, LM Studio, vLLM, and OpenAI-compatible servers).

use std.str
use std.json
use std.json.{JsonDoc}
use util
use json_util
use config
use catalog
use media
use wire_common
use wire.anthropic

const REASON_NONE: i64       = 0
const REASON_EFFORT: i64     = 1
const REASON_OPENROUTER: i64 = 2

struct Compat {
    max_tokens_field: str,
    developer_role: bool,
    reasoning: i64,
    send_store: bool,
    cache_key: bool,
    cache_markers: bool,
    tool_id_max: i64,
}

fn compat_for(m: catalog.Model, prov_cache_ctrl: bool, prompt_cache: i64) -> Compat {
    var c = Compat {
        max_tokens_field: "max_tokens",
        developer_role: false,
        reasoning: REASON_EFFORT,
        send_store: false,
        cache_key: false,
        cache_markers: prov_cache_ctrl,
        tool_id_max: 64,
    }
    let u = m.base_url
    if str.find(u, "api.openai.com") >= 0 {
        c.max_tokens_field = "max_completion_tokens"
        c.developer_role = m.reasoning
        c.send_store = true
        c.cache_key = true
        c.tool_id_max = 40
        c.reasoning = REASON_EFFORT
    } else if str.find(u, "openrouter.ai") >= 0 {
        c.reasoning = REASON_OPENROUTER
        if str.starts_with(m.id, "anthropic/") { c.cache_markers = true }
    } else if str.find(u, "x.ai") >= 0 || str.find(u, "together") >= 0 || str.find(u, "moonshot") >= 0 ||
              str.find(u, "z.ai") >= 0 || str.find(u, "bigmodel") >= 0 {
        c.reasoning = REASON_NONE
    }
    if !m.reasoning { c.reasoning = REASON_NONE }
    if prompt_cache == config.CACHE_OFF {
        c.cache_markers = false
        c.cache_key = false
    }
    c
}

fn media_part_json(mt: str, dt: str, name: str) -> str {
    let kind = media.kind_of_media_type(mt)
    if kind == media.KIND_IMAGE {
        return "{\"type\":\"image_url\",\"image_url\":{\"url\":" + json_util.quote(media.data_url(mt, dt)) + "}}"
    }
    if kind == media.KIND_DOCUMENT {
        let fnm = if str.len(name) > 0 { util.basename(name) } else { "document.pdf" }
        return "{\"type\":\"file\",\"file\":{\"filename\":" + json_util.quote(fnm) + ",\"file_data\":" + json_util.quote(media.data_url(mt, dt)) + "}}"
    }
    if kind == media.KIND_AUDIO {
        let fmt = media.fmt_openai_audio(media.fmt_from_media_type(mt))
        if str.len(fmt) > 0 {
            return "{\"type\":\"input_audio\",\"input_audio\":{\"data\":" + json_util.quote(dt) + ",\"format\":" + json_util.quote(fmt) + "}}"
        }
    }
    ""
}

fn append_media_parts(doc: JsonDoc, arr_idx: i64, mut parts: StrVec) {
    if arr_idx < 0 || doc.node_kind(arr_idx) != json_util.J_ARRAY { return }
    let end = doc.node_end(arr_idx)
    var cur = arr_idx + 1
    while cur < end {
        if doc.node_kind(cur) == json_util.J_OBJECT {
            let p = media_part_json(
                json_util.obj_str_or(doc, cur, "media_type", ""),
                json_util.obj_str_or(doc, cur, "data", ""),
                json_util.obj_str_or(doc, cur, "name", ""),
            )
            if str.len(p) > 0 { parts.push(p) }
        }
        cur = doc.node_next(cur)
    }
}

pub fn build(cfg: config.Config, cat: catalog.Catalog, m: catalog.Model, cred: wire_common.Credential, req: wire_common.LlmRequest) -> wire_common.WireRequest {
    let pidx = cat.provider_index(m.provider)
    let prov_cc = pidx >= 0 && cat.prov_cache_ctrl[pidx] != 0
    let c = compat_for(m, prov_cc, cfg.prompt_cache)
    let marker = anthropic.cache_marker_json(cfg.prompt_cache)

    var out_msgs = StrVec.new()
    let sys_role = if c.developer_role { "developer" } else { "system" }
    if c.cache_markers {
        out_msgs.push("{\"role\":" + json_util.quote(sys_role) + ",\"content\":[{\"type\":\"text\",\"text\":" + json_util.quote(req.system) + ",\"cache_control\":" + marker + "}]}")
    } else {
        out_msgs.push("{\"role\":" + json_util.quote(sys_role) + ",\"content\":" + json_util.quote(req.system) + "}")
    }

    let src = m.src_str()
    let filtered = media.filter_media_messages(req.messages_json, media.MediaCaps {
        images: m.images, pdf: m.pdf, audio: if m.audio { media.AUDIO_WAV_MP3 } else { media.AUDIO_NONE },
    })
    let doc = json.parse(filtered)
    var last_user_idx: i64 = -1
    if doc.is_valid() && doc.node_kind(0) == json_util.J_ARRAY {
        let end = doc.node_end(0)
        var cur = 1
        while cur < end {
            if doc.node_kind(cur) == json_util.J_OBJECT {
                let role = json_util.obj_str_or(doc, cur, "role", "")
                if !str.eq(role, "system") {
                    let same = wire_common.from_model(doc, cur, src)
                    let carr = doc.obj_find(cur, "content")
                    if carr >= 0 && doc.node_kind(carr) == json_util.J_ARRAY {
                        let cend = doc.node_end(carr)
                        if str.eq(role, "user") {
                            var text_sb = StringBuilder.new()
                            var parts_media = StrVec.new()
                            var tool_media = StrVec.new()
                            var bc = carr + 1
                            while bc < cend {
                                if doc.node_kind(bc) == json_util.J_OBJECT {
                                    let t = json_util.obj_str_or(doc, bc, "type", "")
                                    if str.eq(t, "tool_result") {
                                        var content = json_util.obj_str_or(doc, bc, "content", "")
                                        if json_util.obj_bool_or(doc, bc, "is_error", false) { content = "[tool error]\n" + content }
                                        let id = wire_common.sanitize_tool_id(json_util.obj_str_or(doc, bc, "tool_use_id", ""), c.tool_id_max, "call_empty")
                                        let imgs = doc.obj_find(bc, "images")
                                        let atts = doc.obj_find(bc, "attachments")
                                        var mparts = StrVec.new()
                                        append_media_parts(doc, imgs, mut mparts)
                                        let n_img = mparts.len()
                                        append_media_parts(doc, atts, mut mparts)
                                        let total = mparts.len()
                                        if total > 0 {
                                            let noun = if total == n_img { if total == 1 { "image" } else { "images" } } else { if total == 1 { "attachment" } else { "attachments" } }
                                            content = content + "\n[" + str.from_i64(total) + " " + noun + " attached in the next message]"
                                            tool_media.push("{\"type\":\"text\",\"text\":" + json_util.quote("Media returned by tool call " + id + ":") + "}")
                                            var mi: i64 = 0
                                            while mi < mparts.len() { tool_media.push(mparts.get(mi)); mi += 1 }
                                        }
                                        out_msgs.push("{\"role\":\"tool\",\"tool_call_id\":" + json_util.quote(id) + ",\"content\":" + json_util.quote(content) + "}")
                                    } else if str.eq(t, "text") {
                                        if text_sb.len() > 0 { text_sb.push_str("\n\n") }
                                        text_sb.push_str(json_util.obj_str_or(doc, bc, "text", ""))
                                    } else if str.eq(t, "image") || str.eq(t, "document") || str.eq(t, "audio") {
                                        let src_idx = doc.obj_find(bc, "source")
                                        if src_idx >= 0 {
                                            let p = media_part_json(
                                                json_util.obj_str_or(doc, src_idx, "media_type", ""),
                                                json_util.obj_str_or(doc, src_idx, "data", ""),
                                                json_util.obj_str_or(doc, bc, "title", ""),
                                            )
                                            if str.len(p) > 0 { parts_media.push(p) }
                                        }
                                    }
                                }
                                bc = doc.node_next(bc)
                            }
                            if tool_media.len() > 0 {
                                out_msgs.push("{\"role\":\"user\",\"content\":" + json_util.rawvec_to_json(tool_media) + "}")
                            }
                            let txt = text_sb.finish()
                            if parts_media.len() > 0 {
                                var parts = StrVec.new()
                                if str.len(txt) > 0 { parts.push("{\"type\":\"text\",\"text\":" + json_util.quote(txt) + "}") }
                                var mi: i64 = 0
                                while mi < parts_media.len() { parts.push(parts_media.get(mi)); mi += 1 }
                                out_msgs.push("{\"role\":\"user\",\"content\":" + json_util.rawvec_to_json(parts) + "}")
                            } else if str.len(txt) > 0 {
                                last_user_idx = out_msgs.len()
                                out_msgs.push("{\"role\":\"user\",\"content\":" + json_util.quote(txt) + "}")
                            }
                        } else {
                            var text_sb = StringBuilder.new()
                            var calls = StrVec.new()
                            var r_field = ""
                            var r_val = ""
                            var bc = carr + 1
                            while bc < cend {
                                if doc.node_kind(bc) == json_util.J_OBJECT {
                                    let t = json_util.obj_str_or(doc, bc, "type", "")
                                    if str.eq(t, "text") {
                                        text_sb.push_str(json_util.obj_str_or(doc, bc, "text", ""))
                                    } else if str.eq(t, "thinking") {
                                        let rf = json_util.obj_str_or(doc, bc, "_reasoning_field", "")
                                        if same && str.len(rf) > 0 {
                                            r_field = rf
                                            r_val = json_util.obj_str_or(doc, bc, "thinking", "")
                                        }
                                    } else if str.eq(t, "tool_use") {
                                        let cid = wire_common.sanitize_tool_id(json_util.obj_str_or(doc, bc, "id", ""), c.tool_id_max, "call_empty")
                                        let nm = json_util.obj_str_or(doc, bc, "name", "")
                                        let iidx = doc.obj_find(bc, "input")
                                        let args_s = if iidx >= 0 { json_util.node_raw(doc, iidx) } else { "{}" }
                                        calls.push("{\"id\":" + json_util.quote(cid) + ",\"type\":\"function\",\"function\":{\"name\":" + json_util.quote(nm) + ",\"arguments\":" + json_util.quote(args_s) + "}}")
                                    }
                                }
                                bc = doc.node_next(bc)
                            }
                            let txt = text_sb.finish()
                            if str.len(txt) > 0 || calls.len() > 0 {
                                var o = "{\"role\":\"assistant\",\"content\":" + (if str.len(txt) > 0 { json_util.quote(txt) } else { "null" })
                                if str.len(r_field) > 0 { o = o + "," + json_util.quote(r_field) + ":" + json_util.quote(r_val) }
                                if calls.len() > 0 { o = o + ",\"tool_calls\":" + json_util.rawvec_to_json(calls) }
                                o = o + "}"
                                out_msgs.push(o)
                            }
                        }
                    }
                }
            }
            cur = doc.node_next(cur)
        }
    }

    // Apply Anthropic-style cache_control marker on last plain-text user message
    if c.cache_markers && last_user_idx > 0 {
        let udoc = json.parse(out_msgs.get(last_user_idx))
        if udoc.is_valid() {
            let txt = json_util.obj_str_or(udoc, 0, "content", "")
            out_msgs.set(last_user_idx, "{\"role\":\"user\",\"content\":[{\"type\":\"text\",\"text\":" + json_util.quote(txt) + ",\"cache_control\":" + marker + "}]}")
        }
    }

    var sb = StringBuilder.with_capacity(4096)
    sb.push_str("{\"model\":")
    json_util.push_quoted(mut sb, m.id)
    sb.push_str(",\"stream\":true,\"stream_options\":{\"include_usage\":true},")
    json_util.push_quoted(mut sb, c.max_tokens_field)
    sb.push_byte(58)
    sb.push_str(str.from_i64(wire_common.max_tokens(cfg, m, req)))
    if c.send_store { sb.push_str(",\"store\":false") }
    sb.push_str(",\"messages\":")
    sb.push_str(json_util.rawvec_to_json(out_msgs))
    if c.cache_key && str.len(req.cache_key) > 0 {
        sb.push_str(",\"prompt_cache_key\":")
        json_util.push_quoted(mut sb, util.first_line(req.cache_key, 64))
        if cfg.prompt_cache == config.CACHE_1H { sb.push_str(",\"prompt_cache_retention\":\"24h\"") }
    }

    let tdoc = json.parse(req.tools_json)
    if tdoc.is_valid() && tdoc.node_kind(0) == json_util.J_ARRAY && tdoc.node_end(0) > 1 {
        var tools_out = StrVec.new()
        let tend = tdoc.node_end(0)
        var tc = 1
        while tc < tend {
            if tdoc.node_kind(tc) == json_util.J_OBJECT {
                let nm = json_util.obj_str_or(tdoc, tc, "name", "")
                let desc = json_util.obj_str_or(tdoc, tc, "description", "")
                let sch = tdoc.obj_find(tc, "input_schema")
                let sch_raw = if sch >= 0 { json_util.node_raw(tdoc, sch) } else { "null" }
                tools_out.push("{\"type\":\"function\",\"function\":{\"name\":" + json_util.quote(nm) +
                               ",\"description\":" + json_util.quote(desc) +
                               ",\"parameters\":" + sch_raw + "}}")
            }
            tc = tdoc.node_next(tc)
        }
        if tools_out.len() > 0 {
            sb.push_str(",\"tools\":")
            sb.push_str(json_util.rawvec_to_json(tools_out))
        }
    }

    let eff = m.clamp_effort(wire_common.eff_effort(req, cfg))
    if str.len(eff) > 0 {
        if c.reasoning == REASON_EFFORT { sb.push_str(",\"reasoning_effort\":" + json_util.quote(eff)) }
        else if c.reasoning == REASON_OPENROUTER { sb.push_str(",\"reasoning\":{\"effort\":" + json_util.quote(eff) + "}") }
    }
    if wire_common.eff_fast(req, cfg) {
        let fm = m.fast_mode()
        if fm == catalog.FAST_SERVICE_TIER {
            sb.push_str(",\"service_tier\":" + json_util.quote(m.effective_fast_tier()))
        } else if fm == catalog.FAST_GATEWAY {
            sb.push_str(",\"providerOptions\":{\"gateway\":{\"serviceTier\":" + json_util.quote(m.effective_fast_tier()) + "}}")
        }
    }
    sb.push_byte(125)

    var hdrs = "Content-Type: application/json\nAccept: text/event-stream\nAuthorization: Bearer " + cred.value + "\n"
    if str.len(req.cache_key) > 0 && str.find(m.base_url, "openrouter.ai") >= 0 {
        hdrs = hdrs + "x-session-id: " + req.cache_key + "\n"
    }
    hdrs = hdrs + wire_common.open_code_session_header(m, req)

    wire_common.WireRequest {
        url: m.base_url + "/chat/completions",
        headers: hdrs,
        body: sb.finish(),
    }
}

// ---- SSE stream parser ---------------------------------------------------------

pub struct PendingCall {
    pub id: str,
    pub name: str,
    pub args: Bytes,
}

pub struct CompletionsStream {
    pub text: Bytes,
    pub reasoning: Bytes,
    pub rfield: str,
    pub calls: Vec[PendingCall],
    pub finish_reason: str,
}

impl CompletionsStream {
    pub fn new() -> CompletionsStream {
        CompletionsStream {
            text: Bytes.new(), reasoning: Bytes.new(), rfield: "",
            calls: Vec.new(), finish_reason: "",
        }
    }

    pub fn on_event(
        mut self,
        data: str,
        mut res: wire_common.LlmResult,
        sink: wire_common.StreamSink,
    ) {
        if str.eq(util.trim_space(data), "[DONE]") {
            res.done = true
            return
        }
        let v = json.parse(data)
        if !v.is_valid() || v.node_kind(0) != json_util.J_OBJECT { return }
        let eidx = v.obj_find(0, "error")
        if eidx >= 0 && v.node_kind(eidx) != json_util.J_NULL {
            let msg = if v.node_kind(eidx) == json_util.J_OBJECT { json_util.obj_str_or(v, eidx, "message", "") } else { "" }
            res.err = "provider error: " + (if str.len(msg) > 0 { msg } else { json_util.node_raw(v, eidx) })
            return
        }
        if str.len(res.id) == 0 {
            let id = json_util.obj_str_or(v, 0, "id", "")
            if str.len(id) > 0 { res.id = id }
        }
        if str.len(res.model) == 0 {
            let mod = json_util.obj_str_or(v, 0, "model", "")
            if str.len(mod) > 0 { res.model = mod }
        }
        let uidx = v.obj_find(0, "usage")
        if uidx >= 0 && v.node_kind(uidx) == json_util.J_OBJECT { apply_usage(v, uidx, mut res) }
        check_served_fast(v, mut res)

        let choices = v.obj_find(0, "choices")
        if choices >= 0 && v.node_kind(choices) == json_util.J_ARRAY {
            let cend = v.node_end(choices)
            var cc = choices + 1
            while cc < cend {
                if v.node_kind(cc) == json_util.J_OBJECT {
                    let cu = v.obj_find(cc, "usage")
                    if cu >= 0 && v.node_kind(cu) == json_util.J_OBJECT { apply_usage(v, cu, mut res) }
                    let d = v.obj_find(cc, "delta")
                    if d >= 0 && v.node_kind(d) == json_util.J_OBJECT {
                        var r_got = ""
                        let r1 = json_util.obj_str_or(v, d, "reasoning_content", "")
                        if str.len(r1) > 0 { r_got = r1; self.rfield = "reasoning_content" }
                        else {
                            let r2 = json_util.obj_str_or(v, d, "reasoning", "")
                            if str.len(r2) > 0 { r_got = r2; self.rfield = "reasoning" }
                            else {
                                let r3 = json_util.obj_str_or(v, d, "reasoning_text", "")
                                if str.len(r3) > 0 { r_got = r3; self.rfield = "reasoning_text" }
                            }
                        }
                        if str.len(r_got) > 0 {
                            self.reasoning.push_str(r_got)
                            res.got_output = true
                            sink.emit(wire_common.DELTA_THINKING, r_got)
                        }
                        let txt = json_util.obj_str_or(v, d, "content", "")
                        if str.len(txt) > 0 {
                            self.text.push_str(txt)
                            res.got_output = true
                            sink.emit(wire_common.DELTA_TEXT, txt)
                        }
                        let tcs = v.obj_find(d, "tool_calls")
                        if tcs >= 0 && v.node_kind(tcs) == json_util.J_ARRAY {
                            let tend = v.node_end(tcs)
                            var tc = tcs + 1
                            while tc < tend {
                                if v.node_kind(tc) == json_util.J_OBJECT {
                                    var idx = json_util.obj_i64_or(v, tc, "index", self.calls.len())
                                    if idx < 0 { idx = 0 }
                                    if idx > 10000 { idx = 10000 }
                                    while self.calls.len() <= idx {
                                        self.calls.push(PendingCall { id: "", name: "", args: Bytes.new() })
                                    }
                                    let tid = json_util.obj_str_or(v, tc, "id", "")
                                    if str.len(tid) > 0 && str.len(self.calls[idx].id) == 0 { self.calls[idx].id = tid }
                                    let fn_idx = v.obj_find(tc, "function")
                                    if fn_idx >= 0 && v.node_kind(fn_idx) == json_util.J_OBJECT {
                                        let nm = json_util.obj_str_or(v, fn_idx, "name", "")
                                        if str.len(nm) > 0 && str.len(self.calls[idx].name) == 0 {
                                            self.calls[idx].name = nm
                                            res.got_output = true
                                        }
                                        let arg_s = json_util.obj_str_or(v, fn_idx, "arguments", "")
                                        if str.len(arg_s) > 0 { self.calls[idx].args.push_str(arg_s) }
                                    }
                                }
                                tc = v.node_next(tc)
                            }
                        }
                    }
                    let fr = json_util.obj_str_or(v, cc, "finish_reason", "")
                    if str.len(fr) > 0 { self.finish_reason = fr }
                }
                cc = v.node_next(cc)
            }
        }
        if str.len(self.finish_reason) > 0 && str.len(res.stop_reason) == 0 { res.done = true }
    }

    pub fn finish(self, mut res: wire_common.LlmResult) {
        var out = StrVec.new()
        if self.reasoning.len() > 0 {
            out.push("{\"type\":\"thinking\",\"thinking\":" + json_util.quote(self.reasoning.to_str()) +
                     ",\"_reasoning_field\":" + json_util.quote(self.rfield) + "}")
        }
        if self.text.len() > 0 {
            out.push("{\"type\":\"text\",\"text\":" + json_util.quote(self.text.to_str()) + "}")
        }
        var i: i64 = 0
        while i < self.calls.len() {
            if str.len(self.calls[i].name) > 0 {
                let id = if str.len(self.calls[i].id) > 0 { self.calls[i].id } else { "call_" + str.from_i64(i) }
                let inp = wire_common.parse_tool_input(mut res, id, self.calls[i].args.to_str())
                out.push("{\"type\":\"tool_use\",\"id\":" + json_util.quote(id) +
                         ",\"name\":" + json_util.quote(self.calls[i].name) +
                         ",\"input\":" + inp + "}")
            }
            i += 1
        }
        res.content_json = json_util.rawvec_to_json(out)
        let fr = self.finish_reason
        res.stop_reason = if str.eq(fr, "tool_calls") || str.eq(fr, "function_call") { "tool_use" }
                          else if str.eq(fr, "length") { "max_tokens" }
                          else if str.eq(fr, "content_filter") { "refusal" }
                          else { "end_turn" }
        if str.eq(res.stop_reason, "end_turn") && self.calls.len() > 0 { res.stop_reason = "tool_use" }
    }
}

fn check_served_fast(v: JsonDoc, mut res: wire_common.LlmResult) {
    let tier = json_util.obj_str_or(v, 0, "service_tier", "")
    if str.len(tier) > 0 {
        res.fast = str.eq(tier, "priority") || str.eq(tier, "fast") || str.eq(tier, "ultrafast")
        return
    }
    let meta = v.obj_find(0, "provider_metadata")
    if meta < 0 { return }
    let gw = v.obj_find(meta, "gateway")
    if gw < 0 { return }
    let rt = v.obj_find(gw, "routing")
    if rt >= 0 {
        let sp = json_util.obj_str_or(v, rt, "speed", "")
        if str.len(sp) > 0 { res.fast = str.eq(sp, "fast"); return }
    }
    let st = json_util.obj_str_or(v, gw, "serviceTier", "")
    if str.len(st) > 0 { res.fast = str.eq(st, "priority") }
}

fn apply_usage(v: JsonDoc, u: i64, mut res: wire_common.LlmResult) {
    let prompt = json_util.obj_i64_or(v, u, "prompt_tokens", 0)
    let comp = json_util.obj_i64_or(v, u, "completion_tokens", 0)
    if prompt == 0 && comp == 0 { return }
    var cached: i64 = 0
    let det = v.obj_find(u, "prompt_tokens_details")
    if det >= 0 && v.node_kind(det) == json_util.J_OBJECT {
        cached = json_util.obj_i64_or(v, det, "cached_tokens", 0)
        res.cache_write = json_util.obj_i64_or(v, det, "cache_write_tokens", 0)
    }
    if cached == 0 { cached = json_util.obj_i64_or(v, u, "prompt_cache_hit_tokens", 0) }
    res.cache_read = cached
    res.tokens_in = prompt
    res.tokens_out = comp
    let cidx = v.obj_find(u, "cost")
    if cidx >= 0 {
        let ck = v.node_kind(cidx)
        if ck == json_util.J_FLOAT || ck == json_util.J_INT { res.cost_usd = json_util.node_num(v, cidx) }
    }
}
