//! Wire adapter: Google Gemini API (`streamGenerateContent?alt=sse`).

use std.str
use std.json
use std.json.{JsonDoc}
use std.collections.{Dict}
use util
use json_util
use config
use catalog
use media
use wire_common

pub const SKIP_SIGNATURE: str = "skip_thought_signature_validator"

fn inline_data_json(mt: str, dt: str) -> str {
    "{\"inlineData\":{\"mimeType\":" + json_util.quote(mt) + ",\"data\":" + json_util.quote(dt) + "}}"
}

fn append_inline_media(doc: JsonDoc, arr_idx: i64, mut parts: StrVec) {
    if arr_idx < 0 || doc.node_kind(arr_idx) != json_util.J_ARRAY { return }
    let end = doc.node_end(arr_idx)
    var cur = arr_idx + 1
    while cur < end {
        if doc.node_kind(cur) == json_util.J_OBJECT {
            let mt = json_util.obj_str_or(doc, cur, "media_type", "")
            let dt = json_util.obj_str_or(doc, cur, "data", "")
            if str.len(mt) > 0 && str.len(dt) > 0 { parts.push(inline_data_json(mt, dt)) }
        }
        cur = doc.node_next(cur)
    }
}

/// Strips JSON Schema meta keywords (`$schema`, `$id`, `$comment`) and filters `required` to declared properties.
pub fn clean_schema_json(doc: JsonDoc, idx: i64) -> str {
    if idx < 0 { return "null" }
    let k = doc.node_kind(idx)
    if k == json_util.J_OBJECT {
        let props_idx = doc.obj_find(idx, "properties")
        var sb = StringBuilder.new()
        sb.push_byte(123)
        var first = true
        let end = doc.node_end(idx)
        var cur = idx + 1
        while cur < end {
            let key = doc.node_str(cur)
            let vidx = doc.node_next(cur)
            if !str.eq(key, "\$schema") && !str.eq(key, "\$id") && !str.eq(key, "\$comment") {
                if str.eq(key, "required") && vidx < end && doc.node_kind(vidx) == json_util.J_ARRAY {
                    let reqs = json_util.arr_strings(doc, vidx)
                    var kept = StrVec.new()
                    var ri: i64 = 0
                    while ri < reqs.len() {
                        let rname = reqs.get(ri)
                        if props_idx >= 0 && doc.node_kind(props_idx) == json_util.J_OBJECT && doc.obj_find(props_idx, rname) >= 0 {
                            kept.push(rname)
                        }
                        ri += 1
                    }
                    if kept.len() > 0 {
                        if !first { sb.push_byte(44) }
                        first = false
                        sb.push_str("\"required\":" + json_util.strvec_to_json(kept))
                    }
                } else {
                    if !first { sb.push_byte(44) }
                    first = false
                    json_util.push_quoted(mut sb, key)
                    sb.push_byte(58)
                    sb.push_str(clean_schema_json(doc, vidx))
                }
            }
            cur = if vidx < end { doc.node_next(vidx) } else { end }
        }
        sb.push_byte(125)
        return sb.finish()
    }
    if k == json_util.J_ARRAY {
        var items = StrVec.new()
        let end = doc.node_end(idx)
        var cur = idx + 1
        while cur < end {
            items.push(clean_schema_json(doc, cur))
            cur = doc.node_next(cur)
        }
        return json_util.rawvec_to_json(items)
    }
    json_util.node_raw(doc, idx)
}

pub fn build_contents_json(msgs_json: str, m: catalog.Model) -> str {
    let src = m.src_str()
    let filtered = media.filter_media_messages(msgs_json, media.MediaCaps {
        images: m.images, pdf: m.pdf, audio: if m.audio { media.AUDIO_ALL } else { media.AUDIO_NONE },
    })
    let doc = json.parse(filtered)
    var out = StrVec.new()
    if !doc.is_valid() || doc.node_kind(0) != json_util.J_ARRAY { return "[]" }

    var names = Dict.new()
    var gem_ids = Dict.new()
    let end = doc.node_end(0)
    var cur = 1
    while cur < end {
        if doc.node_kind(cur) == json_util.J_OBJECT {
            let role = json_util.obj_str_or(doc, cur, "role", "")
            if !str.eq(role, "system") {
                let same = wire_common.from_model(doc, cur, src)
                let carr = doc.obj_find(cur, "content")
                var parts = StrVec.new()
                if carr >= 0 && doc.node_kind(carr) == json_util.J_ARRAY {
                    let cend = doc.node_end(carr)
                    var bc = carr + 1
                    while bc < cend {
                        if doc.node_kind(bc) == json_util.J_OBJECT {
                            let t = json_util.obj_str_or(doc, bc, "type", "")
                            let sig = json_util.obj_str_or(doc, bc, "_gemini_sig", "")
                            if str.eq(t, "thinking") {
                                if same && str.len(sig) > 0 {
                                    parts.push("{\"thought\":true,\"text\":" + json_util.quote(json_util.obj_str_or(doc, bc, "thinking", "")) +
                                               ",\"thoughtSignature\":" + json_util.quote(sig) + "}")
                                }
                            } else if str.eq(t, "text") {
                                let txt = json_util.obj_str_or(doc, bc, "text", "")
                                if str.len(txt) > 0 {
                                    var o = "{\"text\":" + json_util.quote(txt)
                                    if same && str.len(sig) > 0 { o = o + ",\"thoughtSignature\":" + json_util.quote(sig) }
                                    o = o + "}"
                                    parts.push(o)
                                }
                            } else if str.eq(t, "tool_use") {
                                let id = json_util.obj_str_or(doc, bc, "id", "")
                                let nm = json_util.obj_str_or(doc, bc, "name", "")
                                names.set(id, nm)
                                let gid = json_util.obj_str_or(doc, bc, "_gemini_id", "")
                                let fid = if same && str.len(gid) > 0 { gid } else { "" }
                                if str.len(fid) > 0 { gem_ids.set(id, fid) }
                                let iidx = doc.obj_find(bc, "input")
                                let args_raw = if iidx >= 0 { json_util.node_raw(doc, iidx) } else { "{}" }
                                let use_sig = if same && str.len(sig) > 0 { sig } else { SKIP_SIGNATURE }
                                var fc = "{\"name\":" + json_util.quote(nm) + ",\"args\":" + args_raw
                                if str.len(fid) > 0 { fc = fc + ",\"id\":" + json_util.quote(fid) }
                                fc = fc + "}"
                                parts.push("{\"functionCall\":" + fc + ",\"thoughtSignature\":" + json_util.quote(use_sig) + "}")
                            } else if str.eq(t, "tool_result") {
                                let id = json_util.obj_str_or(doc, bc, "tool_use_id", "")
                                let fnm = if names.contains(id) { names.get(id) } else { "tool" }
                                let resp_k = if json_util.obj_bool_or(doc, bc, "is_error", false) { "error" } else { "output" }
                                let content = json_util.obj_str_or(doc, bc, "content", "")
                                var fr = "{\"name\":" + json_util.quote(fnm)
                                if gem_ids.contains(id) { fr = fr + ",\"id\":" + json_util.quote(gem_ids.get(id)) }
                                fr = fr + ",\"response\":{" + json_util.quote(resp_k) + ":" + json_util.quote(content) + "}}"
                                parts.push("{\"functionResponse\":" + fr + "}")
                                append_inline_media(doc, doc.obj_find(bc, "images"), mut parts)
                                append_inline_media(doc, doc.obj_find(bc, "attachments"), mut parts)
                            } else if str.eq(t, "image") || str.eq(t, "document") || str.eq(t, "audio") {
                                let src_idx = doc.obj_find(bc, "source")
                                if src_idx >= 0 {
                                    let mt = json_util.obj_str_or(doc, src_idx, "media_type", "")
                                    let dt = json_util.obj_str_or(doc, src_idx, "data", "")
                                    if str.len(mt) > 0 && str.len(dt) > 0 { parts.push(inline_data_json(mt, dt)) }
                                }
                            }
                        }
                        bc = doc.node_next(bc)
                    }
                }
                if parts.len() > 0 {
                    let grole = if str.eq(role, "assistant") { "model" } else { "user" }
                    out.push("{\"role\":" + json_util.quote(grole) + ",\"parts\":" + json_util.rawvec_to_json(parts) + "}")
                }
            }
        }
        cur = doc.node_next(cur)
    }
    json_util.rawvec_to_json(out)
}

pub fn build(cfg: config.Config, m: catalog.Model, cred: wire_common.Credential, req: wire_common.LlmRequest) -> wire_common.WireRequest {
    var sb = StringBuilder.with_capacity(4096)
    sb.push_str("{\"systemInstruction\":{\"parts\":[{\"text\":")
    json_util.push_quoted(mut sb, req.system)
    sb.push_str("}]},\"contents\":")
    sb.push_str(build_contents_json(req.messages_json, m))

    let tdoc = json.parse(req.tools_json)
    if tdoc.is_valid() && tdoc.node_kind(0) == json_util.J_ARRAY && tdoc.node_end(0) > 1 {
        var decls = StrVec.new()
        let tend = tdoc.node_end(0)
        var tc = 1
        while tc < tend {
            if tdoc.node_kind(tc) == json_util.J_OBJECT {
                let nm = json_util.obj_str_or(tdoc, tc, "name", "")
                let desc = json_util.obj_str_or(tdoc, tc, "description", "")
                let sch = tdoc.obj_find(tc, "input_schema")
                decls.push("{\"name\":" + json_util.quote(nm) +
                           ",\"description\":" + json_util.quote(desc) +
                           ",\"parametersJsonSchema\":" + clean_schema_json(tdoc, sch) + "}")
            }
            tc = tdoc.node_next(tc)
        }
        if decls.len() > 0 {
            sb.push_str(",\"tools\":[{\"functionDeclarations\":")
            sb.push_str(json_util.rawvec_to_json(decls))
            sb.push_str("}]")
        }
    }

    sb.push_str(",\"generationConfig\":{\"maxOutputTokens\":")
    sb.push_str(str.from_i64(wire_common.max_tokens(cfg, m, req)))
    if m.reasoning {
        sb.push_str(",\"thinkingConfig\":{\"includeThoughts\":true")
        if str.len(m.efforts) > 0 {
            let eff = str.to_upper(m.clamp_effort(wire_common.eff_effort(req, cfg)))
            if str.len(eff) > 0 { sb.push_str(",\"thinkingLevel\":" + json_util.quote(eff)) }
        } else {
            sb.push_str(",\"thinkingBudget\":-1")
        }
        sb.push_byte(125)
    }
    sb.push_str("}}")

    var hdrs = "Content-Type: application/json\nAccept: text/event-stream\n"
    if cred.bearer { hdrs = hdrs + "Authorization: Bearer " + cred.value + "\n" }
    else { hdrs = hdrs + "x-goog-api-key: " + cred.value + "\n" }
    hdrs = hdrs + wire_common.open_code_session_header(m, req)

    wire_common.WireRequest {
        url: m.base_url + "/models/" + m.id + ":streamGenerateContent?alt=sse",
        headers: hdrs,
        body: sb.finish(),
    }
}

// ---- SSE stream parser ---------------------------------------------------------

pub struct GeminiStream {
    pub blocks: StrVec,
    pub cur: Bytes,
    pub cur_typ: str,
    pub cur_sig: str,
    pub n_calls: i64,
    pub finish_reason: str,
    pub blocked: bool,
}

impl GeminiStream {
    pub fn new() -> GeminiStream {
        GeminiStream {
            blocks: StrVec.new(), cur: Bytes.new(), cur_typ: "", cur_sig: "",
            n_calls: 0, finish_reason: "", blocked: false,
        }
    }

    fn close_block(mut self) {
        if str.len(self.cur_typ) == 0 { return }
        let txt = self.cur.to_str()
        if str.len(txt) > 0 || str.len(self.cur_sig) > 0 {
            let fld = if str.eq(self.cur_typ, "thinking") { "thinking" } else { "text" }
            var o = "{\"type\":" + json_util.quote(self.cur_typ) + "," + json_util.quote(fld) + ":" + json_util.quote(txt)
            if str.len(self.cur_sig) > 0 { o = o + ",\"_gemini_sig\":" + json_util.quote(self.cur_sig) }
            o = o + "}"
            self.blocks.push(o)
        }
        self.cur = Bytes.new()
        self.cur_typ = ""
        self.cur_sig = ""
    }

    pub fn on_event(
        mut self,
        data: str,
        mut res: wire_common.LlmResult,
        sink: wire_common.StreamSink,
    ) {
        let v = json.parse(data)
        if !v.is_valid() || v.node_kind(0) != json_util.J_OBJECT { return }
        let eidx = v.obj_find(0, "error")
        if eidx >= 0 && v.node_kind(eidx) == json_util.J_OBJECT {
            res.err = json_util.obj_str_or(v, eidx, "status", "error") + ": " + json_util.obj_str_or(v, eidx, "message", "")
            return
        }
        if str.len(res.id) == 0 {
            let rid = json_util.obj_str_or(v, 0, "responseId", "")
            if str.len(rid) > 0 { res.id = rid }
        }
        if str.len(res.model) == 0 {
            let mv = json_util.obj_str_or(v, 0, "modelVersion", "")
            if str.len(mv) > 0 { res.model = mv }
        }
        let pf = v.obj_find(0, "promptFeedback")
        if pf >= 0 && str.len(json_util.obj_str_or(v, pf, "blockReason", "")) > 0 {
            self.blocked = true
            res.done = true
        }
        let u = v.obj_find(0, "usageMetadata")
        if u >= 0 && v.node_kind(u) == json_util.J_OBJECT {
            res.tokens_in = json_util.obj_i64_or(v, u, "promptTokenCount", 0)
            res.cache_read = json_util.obj_i64_or(v, u, "cachedContentTokenCount", 0)
            res.tokens_out = json_util.obj_i64_or(v, u, "candidatesTokenCount", 0) + json_util.obj_i64_or(v, u, "thoughtsTokenCount", 0)
        }
        let cands = v.obj_find(0, "candidates")
        if cands >= 0 && v.node_kind(cands) == json_util.J_ARRAY {
            let cend = v.node_end(cands)
            var cc = cands + 1
            while cc < cend {
                if v.node_kind(cc) == json_util.J_OBJECT {
                    let cont = v.obj_find(cc, "content")
                    let parts = if cont >= 0 { v.obj_find(cont, "parts") } else { -1 }
                    if parts >= 0 && v.node_kind(parts) == json_util.J_ARRAY {
                        let pend = v.node_end(parts)
                        var pc = parts + 1
                        while pc < pend {
                            if v.node_kind(pc) == json_util.J_OBJECT {
                                let sig = json_util.obj_str_or(v, pc, "thoughtSignature", "")
                                let fc = v.obj_find(pc, "functionCall")
                                if fc >= 0 && v.node_kind(fc) == json_util.J_OBJECT {
                                    self.close_block()
                                    self.n_calls += 1
                                    let gid = json_util.obj_str_or(v, fc, "id", "")
                                    let nm = json_util.obj_str_or(v, fc, "name", "")
                                    let id = if str.len(gid) > 0 { gid } else { "call_" + nm + "_" + str.from_i64(self.n_calls) }
                                    let aidx = v.obj_find(fc, "args")
                                    let args_raw = if aidx >= 0 && v.node_kind(aidx) == json_util.J_OBJECT { json_util.node_raw(v, aidx) } else { "{}" }
                                    var o = "{\"type\":\"tool_use\",\"id\":" + json_util.quote(id) + ",\"name\":" + json_util.quote(nm) + ",\"input\":" + args_raw
                                    if str.len(gid) > 0 { o = o + ",\"_gemini_id\":" + json_util.quote(gid) }
                                    if str.len(sig) > 0 { o = o + ",\"_gemini_sig\":" + json_util.quote(sig) }
                                    o = o + "}"
                                    self.blocks.push(o)
                                    res.got_output = true
                                } else {
                                    let tidx = v.obj_find(pc, "text")
                                    let typ = if json_util.obj_bool_or(v, pc, "thought", false) { "thinking" } else { "text" }
                                    if !str.eq(typ, self.cur_typ) {
                                        self.close_block()
                                        self.cur_typ = typ
                                    }
                                    if tidx >= 0 && v.node_kind(tidx) == json_util.J_STRING {
                                        let s = v.node_str(tidx)
                                        if str.len(s) > 0 {
                                            self.cur.push_str(s)
                                            res.got_output = true
                                            if str.eq(typ, "thinking") { sink.emit(wire_common.DELTA_THINKING, s) } else { sink.emit(wire_common.DELTA_TEXT, s) }
                                        }
                                    }
                                    if str.len(sig) > 0 { self.cur_sig = sig }
                                }
                            }
                            pc = v.node_next(pc)
                        }
                    }
                    let fr = json_util.obj_str_or(v, cc, "finishReason", "")
                    if str.len(fr) > 0 { self.finish_reason = fr; res.done = true }
                }
                cc = v.node_next(cc)
            }
        }
    }

    pub fn finish(mut self, mut res: wire_common.LlmResult) {
        self.close_block()
        res.content_json = json_util.rawvec_to_json(self.blocks)
        let fr = self.finish_reason
        let refused = str.eq(fr, "SAFETY") || str.eq(fr, "RECITATION") || str.eq(fr, "PROHIBITED_CONTENT") ||
                      str.eq(fr, "BLOCKLIST") || str.eq(fr, "SPII")
        if self.blocked { res.stop_reason = "refusal" }
        else if str.eq(fr, "MAX_TOKENS") { res.stop_reason = "max_tokens" }
        else if refused { res.stop_reason = "refusal" }
        else if str.eq(fr, "MALFORMED_FUNCTION_CALL") { res.err = "the model produced a malformed function call" }
        else if self.n_calls > 0 { res.stop_reason = "tool_use" }
        else { res.stop_reason = "end_turn" }
    }
}
