//! Wire adapter: OpenAI Responses API (OpenAI, OpenCode Zen `/openai`, Codex, Grok).

use std.str
use std.json
use std.json.{JsonDoc}
use util
use json_util
use config
use catalog
use media
use subscription
use wire_common

fn media_part_json(mt: str, dt: str, name: str) -> str {
    let kind = media.kind_of_media_type(mt)
    if kind == media.KIND_IMAGE {
        return "{\"type\":\"input_image\",\"image_url\":" + json_util.quote(media.data_url(mt, dt)) + "}"
    }
    if kind == media.KIND_AUDIO {
        let mime = media.fmt_media_type(media.fmt_from_media_type(mt))
        return "{\"type\":\"input_audio\",\"audio_url\":" + json_util.quote(media.data_url(mime, dt)) + "}"
    }
    if kind == media.KIND_DOCUMENT {
        let fnm = if str.len(name) > 0 { util.basename(name) } else { "document.pdf" }
        return "{\"type\":\"input_file\",\"filename\":" + json_util.quote(fnm) + ",\"file_data\":" + json_util.quote(media.data_url(mt, dt)) + "}"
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

pub fn build_input_json(msgs_json: str, m: catalog.Model) -> str {
    let src = m.src_str()
    let filtered = media.filter_media_messages(msgs_json, media.MediaCaps {
        images: m.images, pdf: m.pdf, audio: if m.audio { media.AUDIO_RESPONSES } else { media.AUDIO_NONE },
    })
    let doc = json.parse(filtered)
    var out = StrVec.new()
    if !doc.is_valid() || doc.node_kind(0) != json_util.J_ARRAY { return "[]" }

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
                        var parts = StrVec.new()
                        var bc = carr + 1
                        while bc < cend {
                            if doc.node_kind(bc) == json_util.J_OBJECT {
                                let t = json_util.obj_str_or(doc, bc, "type", "")
                                if str.eq(t, "tool_result") {
                                    var content = json_util.obj_str_or(doc, bc, "content", "")
                                    if json_util.obj_bool_or(doc, bc, "is_error", false) {
                                        content = "[tool error]\n" + content
                                    }
                                    let imgs = doc.obj_find(bc, "images")
                                    let atts = doc.obj_find(bc, "attachments")
                                    let has_m = (imgs >= 0 && doc.node_kind(imgs) == json_util.J_ARRAY && doc.node_end(imgs) > imgs + 1) ||
                                                (atts >= 0 && doc.node_kind(atts) == json_util.J_ARRAY && doc.node_end(atts) > atts + 1)
                                    var out_raw = json_util.quote(content)
                                    if has_m {
                                        var op = StrVec.new()
                                        if str.len(content) > 0 { op.push("{\"type\":\"input_text\",\"text\":" + json_util.quote(content) + "}") }
                                        append_media_parts(doc, imgs, mut op)
                                        append_media_parts(doc, atts, mut op)
                                        out_raw = json_util.rawvec_to_json(op)
                                    }
                                    let cid = wire_common.sanitize_tool_id(json_util.obj_str_or(doc, bc, "tool_use_id", ""), 64, "call_empty")
                                    out.push("{\"type\":\"function_call_output\",\"call_id\":" + json_util.quote(cid) + ",\"output\":" + out_raw + "}")
                                } else if str.eq(t, "text") {
                                    parts.push("{\"type\":\"input_text\",\"text\":" + json_util.quote(json_util.obj_str_or(doc, bc, "text", "")) + "}")
                                } else if str.eq(t, "image") || str.eq(t, "document") || str.eq(t, "audio") {
                                    let src_idx = doc.obj_find(bc, "source")
                                    if src_idx >= 0 {
                                        let p = media_part_json(
                                            json_util.obj_str_or(doc, src_idx, "media_type", ""),
                                            json_util.obj_str_or(doc, src_idx, "data", ""),
                                            json_util.obj_str_or(doc, bc, "title", ""),
                                        )
                                        if str.len(p) > 0 { parts.push(p) }
                                    }
                                }
                            }
                            bc = doc.node_next(bc)
                        }
                        if parts.len() > 0 {
                            out.push("{\"role\":\"user\",\"content\":" + json_util.rawvec_to_json(parts) + "}")
                        }
                    } else {
                        var bc = carr + 1
                        while bc < cend {
                            if doc.node_kind(bc) == json_util.J_OBJECT {
                                let t = json_util.obj_str_or(doc, bc, "type", "")
                                let oid = json_util.obj_str_or(doc, bc, "_openai_id", "")
                                let id_frag = if same && str.len(oid) > 0 { ",\"id\":" + json_util.quote(oid) } else { "" }
                                if str.eq(t, "thinking") {
                                    if same {
                                        let oitem = doc.obj_find(bc, "_openai_item")
                                        if oitem >= 0 { out.push(json_util.node_raw(doc, oitem)) }
                                    }
                                } else if str.eq(t, "text") {
                                    let txt = json_util.obj_str_or(doc, bc, "text", "")
                                    if str.len(txt) > 0 {
                                        out.push("{\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":" + json_util.quote(txt) + "}],\"status\":\"completed\"" + id_frag + "}")
                                    }
                                } else if str.eq(t, "tool_use") {
                                    let cid = wire_common.sanitize_tool_id(json_util.obj_str_or(doc, bc, "id", ""), 64, "call_empty")
                                    let nm = json_util.obj_str_or(doc, bc, "name", "")
                                    let iidx = doc.obj_find(bc, "input")
                                    let args_s = if iidx >= 0 { json_util.node_raw(doc, iidx) } else { "{}" }
                                    out.push("{\"type\":\"function_call\",\"call_id\":" + json_util.quote(cid) +
                                             ",\"name\":" + json_util.quote(nm) +
                                             ",\"arguments\":" + json_util.quote(args_s) + id_frag + "}")
                                }
                            }
                            bc = doc.node_next(bc)
                        }
                    }
                }
            }
        }
        cur = doc.node_next(cur)
    }
    json_util.rawvec_to_json(out)
}

test "Responses sends supported audio and substitutes text on incompatible models" {
    let cat = catalog.Catalog.new()
    let msgs = "[{\"role\":\"user\",\"content\":[{\"type\":\"audio\",\"source\":{\"media_type\":\"audio/wav\",\"data\":\"UklGRg==\"}}]}]"
    let input = build_input_json(msgs, cat.resolve("gpt-6.3-astra"))
    assert(str.contains(input, "\"type\":\"input_audio\",\"audio_url\":\"data:audio/wav;base64,UklGRg==\""))
    let other = build_input_json(msgs, cat.resolve("gpt-6.2-sol"))
    assert(str.contains(other, "audio omitted") && !str.contains(other, "UklGRg=="))
}

pub fn build(cfg: config.Config, m: catalog.Model, cred: wire_common.Credential, req: wire_common.LlmRequest) -> wire_common.WireRequest {
    let login = subscription.kind_of_provider(m.provider)
    var sb = StringBuilder.with_capacity(4096)
    sb.push_str("{\"model\":")
    json_util.push_quoted(mut sb, m.id)
    sb.push_str(",\"stream\":true,\"store\":false,\"instructions\":")
    json_util.push_quoted(mut sb, req.system)
    sb.push_str(",\"max_output_tokens\":")
    sb.push_str(str.from_i64(wire_common.max_tokens(cfg, m, req)))
    sb.push_str(",\"input\":")
    sb.push_str(build_input_json(req.messages_json, m))
    sb.push_str(",\"parallel_tool_calls\":true")

    if str.len(req.cache_key) > 0 && login != subscription.KIND_GROK {
        sb.push_str(",\"prompt_cache_key\":")
        json_util.push_quoted(mut sb, util.first_line(req.cache_key, 64))
    }
    if cfg.prompt_cache == config.CACHE_1H && str.eq(m.provider, "openai") {
        sb.push_str(",\"prompt_cache_retention\":\"24h\"")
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
                tools_out.push("{\"type\":\"function\",\"name\":" + json_util.quote(nm) +
                               ",\"description\":" + json_util.quote(desc) +
                               ",\"parameters\":" + sch_raw + ",\"strict\":false}")
            }
            tc = tdoc.node_next(tc)
        }
        if tools_out.len() > 0 {
            sb.push_str(",\"tools\":")
            sb.push_str(json_util.rawvec_to_json(tools_out))
            sb.push_str(",\"tool_choice\":\"auto\"")
        }
    }

    if m.reasoning {
        if login != subscription.KIND_GROK || str.len(m.efforts) > 0 {
            let eff = m.clamp_effort(wire_common.eff_effort(req, cfg))
            if str.len(eff) > 0 {
                sb.push_str(",\"reasoning\":{\"effort\":" + json_util.quote(eff) + ",\"summary\":\"auto\"}")
            } else {
                sb.push_str(",\"reasoning\":{\"summary\":\"auto\"}")
            }
        }
        sb.push_str(",\"include\":[\"reasoning.encrypted_content\"]")
    }
    if wire_common.eff_fast(req, cfg) && m.fast_mode() == catalog.FAST_SERVICE_TIER {
        sb.push_str(",\"service_tier\":")
        json_util.push_quoted(mut sb, m.effective_fast_tier())
    }
    sb.push_byte(125)

    var hdrs = "Content-Type: application/json\nAccept: text/event-stream\nAuthorization: Bearer " + cred.value + "\n"
    if login != subscription.KIND_NONE {
        hdrs = hdrs + subscription.subscription_headers(login, m.id, cred.account, util.first_line(req.cache_key, 64))
    }
    hdrs = hdrs + wire_common.open_code_session_header(m, req)

    wire_common.WireRequest {
        url: m.base_url + "/responses",
        headers: hdrs,
        body: sb.finish(),
    }
}

// ---- SSE stream parser ---------------------------------------------------------

pub struct RespItem {
    pub kind: str,
    pub call_id: str,
    pub name: str,
    pub text: Bytes,
    pub args: Bytes,
    pub block_json: str,
}

pub struct ResponsesStream {
    pub items: Vec[RespItem],
    pub status: str,
    pub reason: str,
    pub refusal: bool,
}

impl ResponsesStream {
    pub fn new() -> ResponsesStream {
        ResponsesStream { items: Vec.new(), status: "", reason: "", refusal: false }
    }

    fn ensure_idx(mut self, idx: i64) {
        while self.items.len() <= idx {
            self.items.push(RespItem {
                kind: "", call_id: "", name: "", text: Bytes.new(), args: Bytes.new(), block_json: "",
            })
        }
    }

    pub fn on_event(
        mut self,
        event: str,
        data: str,
        mut res: wire_common.LlmResult,
        sink: wire_common.StreamSink,
    ) {
        let v = json.parse(data)
        if !v.is_valid() || v.node_kind(0) != json_util.J_OBJECT { return }
        var typ = json_util.obj_str_or(v, 0, "type", "")
        if str.len(typ) == 0 { typ = util.str_clone(event) }
        var idx = json_util.obj_i64_or(v, 0, "output_index", 0)
        if idx < 0 { idx = 0 }
        if idx > 10000 { idx = 10000 }

        if str.eq(typ, "response.created") || str.eq(typ, "response.in_progress") {
            let r = v.obj_find(0, "response")
            if r >= 0 {
                let id = json_util.obj_str_or(v, r, "id", "")
                if str.len(id) > 0 { res.id = id }
                let mod = json_util.obj_str_or(v, r, "model", "")
                if str.len(mod) > 0 { res.model = mod }
            }
        } else if str.eq(typ, "response.output_item.added") {
            let item = v.obj_find(0, "item")
            if item >= 0 {
                self.ensure_idx(idx)
                self.items[idx].kind = json_util.obj_str_or(v, item, "type", "")
                self.items[idx].call_id = json_util.obj_str_or(v, item, "call_id", "")
                self.items[idx].name = json_util.obj_str_or(v, item, "name", "")
                if str.eq(self.items[idx].kind, "function_call") { res.got_output = true }
            }
        } else if str.eq(typ, "response.reasoning_summary_text.delta") || str.eq(typ, "response.reasoning_text.delta") {
            let s = json_util.obj_str_or(v, 0, "delta", "")
            if str.len(s) > 0 {
                self.ensure_idx(idx)
                self.items[idx].text.push_str(s)
                res.got_output = true
                sink.emit(wire_common.DELTA_THINKING, s)
            }
        } else if str.eq(typ, "response.reasoning_summary_part.done") {
            self.ensure_idx(idx)
            self.items[idx].text.push_str("\n\n")
        } else if str.eq(typ, "response.output_text.delta") {
            let s = json_util.obj_str_or(v, 0, "delta", "")
            if str.len(s) > 0 {
                self.ensure_idx(idx)
                self.items[idx].text.push_str(s)
                res.got_output = true
                sink.emit(wire_common.DELTA_TEXT, s)
            }
        } else if str.eq(typ, "response.refusal.delta") {
            let s = json_util.obj_str_or(v, 0, "delta", "")
            if str.len(s) > 0 {
                self.ensure_idx(idx)
                self.items[idx].text.push_str(s)
                self.refusal = true
                res.got_output = true
                sink.emit(wire_common.DELTA_TEXT, s)
            }
        } else if str.eq(typ, "response.function_call_arguments.delta") {
            self.ensure_idx(idx)
            self.items[idx].args.push_str(json_util.obj_str_or(v, 0, "delta", ""))
        } else if str.eq(typ, "response.output_item.done") {
            let item = v.obj_find(0, "item")
            if item < 0 { return }
            self.ensure_idx(idx)
            if str.len(self.items[idx].kind) == 0 {
                self.items[idx].kind = json_util.obj_str_or(v, item, "type", "")
            }
            let k = self.items[idx].kind
            let oid = json_util.obj_str_or(v, item, "id", "")
            let oid_frag = if str.len(oid) > 0 { ",\"_openai_id\":" + json_util.quote(oid) } else { "" }
            if str.eq(k, "reasoning") {
                self.items[idx].block_json = "{\"type\":\"thinking\",\"thinking\":" + json_util.quote(util.trim_space(self.items[idx].text.to_str())) +
                                             ",\"_openai_item\":" + json_util.node_raw(v, item) + "}"
            } else if str.eq(k, "message") {
                var txt = self.items[idx].text.to_str()
                if str.len(txt) == 0 {
                    let carr = v.obj_find(item, "content")
                    if carr >= 0 && v.node_kind(carr) == json_util.J_ARRAY {
                        var sb = StringBuilder.new()
                        let ce = v.node_end(carr)
                        var c = carr + 1
                        while c < ce {
                            if v.node_kind(c) == json_util.J_OBJECT {
                                sb.push_str(json_util.obj_str_or(v, c, "text", ""))
                                sb.push_str(json_util.obj_str_or(v, c, "refusal", ""))
                            }
                            c = v.node_next(c)
                        }
                        txt = sb.finish()
                    }
                }
                self.items[idx].block_json = "{\"type\":\"text\",\"text\":" + json_util.quote(txt) + oid_frag + "}"
            } else if str.eq(k, "function_call") {
                let item_args = json_util.obj_str_or(v, item, "arguments", "")
                let args = if str.len(item_args) > 0 { item_args } else { self.items[idx].args.to_str() }
                let item_cid = json_util.obj_str_or(v, item, "call_id", "")
                let cid = if str.len(item_cid) > 0 { item_cid } else { self.items[idx].call_id }
                let item_nm = json_util.obj_str_or(v, item, "name", "")
                let nm = if str.len(item_nm) > 0 { item_nm } else { self.items[idx].name }
                let inp = wire_common.parse_tool_input(mut res, cid, args)
                self.items[idx].block_json = "{\"type\":\"tool_use\",\"id\":" + json_util.quote(cid) +
                                             ",\"name\":" + json_util.quote(nm) +
                                             ",\"input\":" + inp + oid_frag + "}"
            }
        } else if str.eq(typ, "response.completed") || str.eq(typ, "response.incomplete") || str.eq(typ, "response.done") {
            let r = v.obj_find(0, "response")
            if r >= 0 {
                self.status = json_util.obj_str_or(v, r, "status", "")
                let inc = v.obj_find(r, "incomplete_details")
                if inc >= 0 { self.reason = json_util.obj_str_or(v, inc, "reason", "") }
                res.fast = str.eq(json_util.obj_str_or(v, r, "service_tier", ""), "priority")
                let u = v.obj_find(r, "usage")
                if u >= 0 && v.node_kind(u) == json_util.J_OBJECT {
                    res.tokens_in = json_util.obj_i64_or(v, u, "input_tokens", 0)
                    res.tokens_out = json_util.obj_i64_or(v, u, "output_tokens", 0)
                    let det = v.obj_find(u, "input_tokens_details")
                    if det >= 0 { res.cache_read = json_util.obj_i64_or(v, det, "cached_tokens", 0) }
                }
            }
            res.done = true
        } else if str.eq(typ, "response.failed") {
            let r = v.obj_find(0, "response")
            let e = if r >= 0 { v.obj_find(r, "error") } else { -1 }
            let msg = if e >= 0 { json_util.obj_str_or(v, e, "message", "unknown error") } else { "unknown error" }
            res.err = "response failed: " + msg
            res.retryable_err = e >= 0 && str.eq(json_util.obj_str_or(v, e, "code", ""), "server_error")
        } else if str.eq(typ, "error") {
            res.err = json_util.obj_str_or(v, 0, "code", "error") + ": " + json_util.obj_str_or(v, 0, "message", "")
        }
    }

    pub fn finish(self, mut res: wire_common.LlmResult) {
        var out = StrVec.new()
        var has_calls = false
        var i: i64 = 0
        while i < self.items.len() {
            if str.len(self.items[i].block_json) > 0 {
                out.push(self.items[i].block_json)
                if str.eq(self.items[i].kind, "function_call") { has_calls = true }
            }
            i += 1
        }
        res.content_json = json_util.rawvec_to_json(out)
        let incomplete = str.eq(self.status, "incomplete")
        res.stop_reason = if self.refusal { "refusal" }
                          else if has_calls { "tool_use" }
                          else if incomplete && str.eq(self.reason, "max_output_tokens") { "max_tokens" }
                          else if incomplete && str.eq(self.reason, "content_filter") { "refusal" }
                          else { "end_turn" }
    }
}
