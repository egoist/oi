//! Portable checkpoints (version 3 with sub-agent trees and redacted file blobs)
//! and `oi log` session tree rendering.

use std.str
use std.json
use std.json.{JsonDoc}
use std.enc
use std.collections.{StrMap}
use util
use json_util
use gate
use secrets
use store

pub const FORMAT: str = "oi-checkpoint"

pub struct ExportResult {
    pub ok: bool,
    pub json: str,
    pub err: str,
}

pub struct ImportResult {
    pub ok: bool,
    pub sid: str,
    pub err: str,
}

/// Short preview of a tool call's main argument for `oi log` and UI summaries.
pub fn tool_preview(name: str, doc: JsonDoc, input_idx: i64) -> str {
    if input_idx < 0 || doc.node_kind(input_idx) != json_util.J_OBJECT { return "" }
    if str.eq(name, "bash") { return json_util.obj_str_or(doc, input_idx, "command", "") }
    if str.eq(name, "read") || str.eq(name, "write") || str.eq(name, "edit") {
        return json_util.obj_str_or(doc, input_idx, "path", "")
    }
    if str.eq(name, "glob") || str.eq(name, "grep") {
        let pat = json_util.obj_str_or(doc, input_idx, "pattern", "")
        let p = json_util.obj_str_or(doc, input_idx, "path", "")
        return if str.len(p) > 0 { pat + " " + p } else { pat }
    }
    if str.eq(name, "web_fetch") { return json_util.obj_str_or(doc, input_idx, "url", "") }
    if str.eq(name, "web_search") || str.eq(name, "tool_search") {
        return json_util.obj_str_or(doc, input_idx, "query", "")
    }
    if str.eq(name, "agent") { return json_util.obj_str_or(doc, input_idx, "description", "") }
    if str.eq(name, "bash_output") || str.eq(name, "bash_kill") {
        return json_util.obj_str_or(doc, input_idx, "id", "")
    }
    json_util.node_raw(doc, input_idx)
}

fn collect_event_hashes(payload: str, mut hashes: StrVec, mut seen: StrMap) {
    let fp = str.find(payload, "\"files\":")
    if fp < 0 { return }
    // Fast-path: parse only the trailing `{"files":...}` suffix when `"files"` is the last key
    let tail = "{" + str.slice(payload, fp, str.len(payload))
    var doc = json.parse(tail)
    if !doc.is_valid() || doc.node_kind(0) != json_util.J_OBJECT {
        doc = json.parse(payload)
    }
    if !doc.is_valid() || doc.node_kind(0) != json_util.J_OBJECT { return }
    let farr = doc.obj_find(0, "files")
    if farr < 0 || doc.node_kind(farr) != json_util.J_ARRAY { return }
    let end = doc.node_end(farr)
    var cur = farr + 1
    while cur < end {
        if doc.node_kind(cur) == json_util.J_OBJECT {
            let bh = json_util.obj_str_or(doc, cur, "before", "")
            if str.len(bh) > 0 && !seen.contains(bh) { seen.insert(bh, 1); hashes.push(bh) }
            let ah = json_util.obj_str_or(doc, cur, "after", "")
            if str.len(ah) > 0 && !seen.contains(ah) { seen.insert(ah, 1); hashes.push(ah) }
        }
        cur = doc.node_next(cur)
    }
}

fn write_session_json(
    mut st: store.Store,
    mut secs: secrets.SecretSet,
    sec_vals: StrVec,
    info: store.SessionInfo,
    mut sb: StringBuilder,
    mut hashes: StrVec,
    mut seen: StrMap,
) {
    let evs = st.all_events(info.id)
    var i: i64 = 0
    while i < evs.len() {
        let pay_text = evs.payloads.get(i) // named, so that Grace frees it
        collect_event_hashes(pay_text, mut hashes, mut seen)
        i += 1
    }
    sb.push_str("{\"id\":")
    json_util.push_quoted(mut sb, info.id)
    sb.push_str(",\"cwd\":")
    json_util.push_quoted(mut sb, info.cwd)
    sb.push_str(",\"head\":")
    json_util.push_quoted(mut sb, info.head)
    sb.push_str(",\"title\":")
    json_util.push_quoted(mut sb, info.title)
    sb.push_str(",\"created_ns\":")
    sb.push_i64(info.created_ns)
    sb.push_str(",\"parent_session\":")
    json_util.push_quoted(mut sb, info.parent_session)
    sb.push_str(",\"spawn_event\":")
    json_util.push_quoted(mut sb, info.spawn_event)
    sb.push_str(",\"agent\":")
    json_util.push_quoted(mut sb, info.agent)
    sb.push_str("},\"events\":[")

    // Fast path when no secrets need redaction: stream straight into `sb` with zero duplicate copy!
    if sec_vals.len() == 0 {
        var j: i64 = 0
        while j < evs.len() {
            if j > 0 { sb.push_byte(44) }
            let raw_p = evs.payloads.get(j)
            let payload = if str.len(raw_p) == 0 { "{}" } else { raw_p }
            sb.push_str("\n{\"id\":")
            json_util.push_quoted(mut sb, evs.ids.get(j))
            sb.push_str(",\"parent_id\":")
            json_util.push_quoted(mut sb, evs.parent_ids.get(j))
            sb.push_str(",\"ts_ns\":")
            sb.push_i64(evs.ts_nss[j])
            sb.push_str(",\"kind\":")
            json_util.push_quoted(mut sb, evs.kinds.get(j))
            sb.push_str(",\"plugin_id\":")
            json_util.push_quoted(mut sb, evs.plugin_ids.get(j))
            sb.push_str(",\"tokens_in\":")
            sb.push_i64(evs.tokens_ins[j])
            sb.push_str(",\"tokens_out\":")
            sb.push_i64(evs.tokens_outs[j])
            sb.push_str(",\"tainted\":")
            sb.push_str(if evs.tainteds[j] != 0 { "true" } else { "false" })
            sb.push_str(",\"payload\":")
            sb.push_str(payload)
            sb.push_byte(125)
            j += 1
        }
    } else {
        // Fast bulk pass: serialize all events and scan once via SIMD; only redo
        // per-event redaction in the rare case where a secret actually appears.
        var ev_sb = StringBuilder.with_capacity(evs.len() * 512 + 64)
        var j: i64 = 0
        while j < evs.len() {
            if j > 0 { ev_sb.push_byte(44) }
            let raw_p = evs.payloads.get(j)
            let payload = if str.len(raw_p) == 0 { "{}" } else { raw_p }
            ev_sb.push_str("\n{\"id\":")
            json_util.push_quoted(mut ev_sb, evs.ids.get(j))
            ev_sb.push_str(",\"parent_id\":")
            json_util.push_quoted(mut ev_sb, evs.parent_ids.get(j))
            ev_sb.push_str(",\"ts_ns\":")
            ev_sb.push_i64(evs.ts_nss[j])
            ev_sb.push_str(",\"kind\":")
            json_util.push_quoted(mut ev_sb, evs.kinds.get(j))
            ev_sb.push_str(",\"plugin_id\":")
            json_util.push_quoted(mut ev_sb, evs.plugin_ids.get(j))
            ev_sb.push_str(",\"tokens_in\":")
            ev_sb.push_i64(evs.tokens_ins[j])
            ev_sb.push_str(",\"tokens_out\":")
            ev_sb.push_i64(evs.tokens_outs[j])
            ev_sb.push_str(",\"tainted\":")
            ev_sb.push_str(if evs.tainteds[j] != 0 { "true" } else { "false" })
            ev_sb.push_str(",\"payload\":")
            ev_sb.push_str(payload)
            ev_sb.push_byte(125)
            j += 1
        }
        let bulk_ev = ev_sb.finish()
        if !secrets.contains_secret_with(bulk_ev, sec_vals) {
            sb.push_str(bulk_ev)
        } else {
            j = 0
            while j < evs.len() {
                if j > 0 { sb.push_byte(44) }
                let raw_p = evs.payloads.get(j)
                var payload = raw_p
                if secrets.contains_secret_with(raw_p, sec_vals) {
                    let red = secs.redact(raw_p)
                    let chk = json.parse(red)
                    payload = if chk.is_valid() { red } else { "{}" }
                }
                if str.len(payload) == 0 { payload = "{}" }
                sb.push_str("\n{\"id\":")
                json_util.push_quoted(mut sb, evs.ids.get(j))
                sb.push_str(",\"parent_id\":")
                json_util.push_quoted(mut sb, evs.parent_ids.get(j))
                sb.push_str(",\"ts_ns\":")
                sb.push_i64(evs.ts_nss[j])
                sb.push_str(",\"kind\":")
                json_util.push_quoted(mut sb, evs.kinds.get(j))
                sb.push_str(",\"plugin_id\":")
                json_util.push_quoted(mut sb, evs.plugin_ids.get(j))
                sb.push_str(",\"tokens_in\":")
                sb.push_i64(evs.tokens_ins[j])
                sb.push_str(",\"tokens_out\":")
                sb.push_i64(evs.tokens_outs[j])
                sb.push_str(",\"tainted\":")
                sb.push_str(if evs.tainteds[j] != 0 { "true" } else { "false" })
                sb.push_str(",\"payload\":")
                sb.push_str(payload)
                sb.push_byte(125)
                j += 1
            }
        }
    }
    sb.push_str("\n]")
}

pub fn export_session(mut st: store.Store, mut secs: secrets.SecretSet, sid: str) -> ExportResult {
    let info = st.get_session_meta(sid)
    if !info.found { return ExportResult { ok: false, json: "", err: "no such session" } }
    export_session_info(mut st, mut secs, info)
}

pub fn export_session_info(mut st: store.Store, mut secs: secrets.SecretSet, info: store.SessionInfo) -> ExportResult {
    if !info.found { return ExportResult { ok: false, json: "", err: "no such session" } }
    let sec_vals = secs.snapshot_values()
    var sb = StringBuilder.with_capacity(65536)
    var hashes = StrVec.new()
    var seen = StrMap.new()
    sb.push_str("{\"format\":\"" + FORMAT + "\",\"version\":3,\"session\":")
    write_session_json(mut st, mut secs, sec_vals, info, mut sb, mut hashes, mut seen)
    sb.push_str(",\"children\":[")
    let kids = st.descendants_meta(info.id)
    var i: i64 = 0
    while i < kids.len() {
        if i > 0 { sb.push_byte(44) }
        sb.push_str("\n{\"session\":")
        write_session_json(mut st, mut secs, sec_vals, kids.get(i), mut sb, mut hashes, mut seen)
        sb.push_byte(125)
        i += 1
    }
    sb.push_str("],\"blobs\":{")
    if hashes.len() > 0 {
        // Single query over blobs table + O(1) hash->row index map preserves exact hash order
        let all_b = st.db.query("SELECT hash, data FROM blobs")
        var bmap = StrMap.with_capacity(all_b.len() * 2 + 8)
        var ri: i64 = 0
        while ri < all_b.len() {
            let bh = all_b.str(ri, 0)
            if seen.contains(bh) { bmap.insert(bh, ri) }
            ri += 1
        }
        var n_blobs: i64 = 0
        var bi: i64 = 0
        while bi < hashes.len() {
            let h = hashes.get(bi)
            bi += 1
            let row_idx = bmap.get_or(h, -1)
            if row_idx < 0 { continue }
            let data_s = all_b.str(row_idx, 1)
            if secrets.contains_secret_with(data_s, sec_vals) { continue }
            if n_blobs > 0 { sb.push_byte(44) }
            n_blobs += 1
            sb.push_byte(10)
            json_util.push_quoted(mut sb, h)
            sb.push_str(":\"")
            sb.push_str(enc.base64_encode_bytes(all_b.bytes(row_idx, 1)))
            sb.push_byte(34)
        }
    }
    sb.push_str("}}\n")
    ExportResult { ok: true, json: sb.finish(), err: "" }
}

pub fn import_session(mut st: store.Store, data: str, cwd_override: str) -> ImportResult {
    let doc = json.parse(data)
    if !doc.is_valid() || doc.node_kind(0) != json_util.J_OBJECT {
        return ImportResult { ok: false, sid: "", err: "not a checkpoint" }
    }
    if !str.eq(json_util.obj_str_or(doc, 0, "format", ""), FORMAT) {
        return ImportResult { ok: false, sid: "", err: "not a checkpoint" }
    }
    let sidx = doc.obj_find(0, "session")
    if sidx < 0 || doc.node_kind(sidx) != json_util.J_OBJECT {
        return ImportResult { ok: false, sid: "", err: "no session id" }
    }
    let sid = json_util.obj_str_or(doc, sidx, "id", "")
    if str.len(sid) == 0 { return ImportResult { ok: false, sid: "", err: "no session id" } }
    let existing = st.get_session_head(sid)
    if existing.found && str.eq(existing.id, sid) {
        return ImportResult { ok: false, sid: "", err: "session already exists" }
    }
    let cwd = if str.len(cwd_override) > 0 { util.str_clone(cwd_override) } else { json_util.obj_str_or(doc, sidx, "cwd", "") }

    if !st.db.exec("BEGIN IMMEDIATE") {
        return ImportResult { ok: false, sid: "", err: st.errmsg() }
    }

    // Version 3 content-addressed file blobs
    let bidx = doc.obj_find(0, "blobs")
    if bidx >= 0 && doc.node_kind(bidx) == json_util.J_OBJECT {
        let bend = doc.node_end(bidx)
        var cur = bidx + 1
        while cur < bend {
            let hkey = doc.node_str(cur)
            let vidx = doc.node_next(cur)
            if vidx < bend && doc.node_kind(vidx) == json_util.J_STRING {
                let raw = enc.base64_decode(doc.node_str(vidx))
                if str.eq(store.hash_of_bytes(raw), hkey) {
                    let _ = st.put_blob(raw)
                }
            }
            cur = if vidx < bend { doc.node_next(vidx) } else { bend }
        }
    }

    let root_evs = doc.obj_find(0, "events")
    let sess_evs = if root_evs >= 0 { root_evs } else { doc.obj_find(sidx, "events") }
    if !import_one(mut st, doc, sidx, sess_evs, cwd, "") {
        let _ = st.db.exec("ROLLBACK")
        return ImportResult { ok: false, sid: "", err: st.errmsg() }
    }

    let carr = doc.obj_find(0, "children")
    if carr >= 0 && doc.node_kind(carr) == json_util.J_ARRAY {
        let cend = doc.node_end(carr)
        var cur = carr + 1
        while cur < cend {
            if doc.node_kind(cur) == json_util.J_OBJECT {
                let csidx = doc.obj_find(cur, "session")
                if csidx >= 0 && doc.node_kind(csidx) == json_util.J_OBJECT {
                    let csid = json_util.obj_str_or(doc, csidx, "id", "")
                    let cex = st.get_session_head(csid)
                    if !(cex.found && str.eq(cex.id, csid)) {
                        let ccwd = if str.len(cwd_override) > 0 { util.str_clone(cwd_override) } else { json_util.obj_str_or(doc, csidx, "cwd", "") }
                        let cevs = doc.obj_find(cur, "events")
                        let cevs2 = if cevs >= 0 { cevs } else { doc.obj_find(csidx, "events") }
                        let parent = json_util.obj_str_or(doc, csidx, "parent_session", "")
                        if !import_one(mut st, doc, csidx, cevs2, ccwd, parent) {
                            let _ = st.db.exec("ROLLBACK")
                            return ImportResult { ok: false, sid: "", err: st.errmsg() }
                        }
                    }
                }
            }
            cur = doc.node_next(cur)
        }
    }

    if !st.db.exec("COMMIT") {
        let _ = st.db.exec("ROLLBACK")
        return ImportResult { ok: false, sid: "", err: st.errmsg() }
    }
    ImportResult { ok: true, sid: sid, err: "" }
}

fn import_one(mut st: store.Store, doc: JsonDoc, sidx: i64, evs_idx: i64, cwd: str, parent: str) -> bool {
    let sid = json_util.obj_str_or(doc, sidx, "id", "")
    let created = st.create_session(
        cwd, sid, parent,
        json_util.obj_str_or(doc, sidx, "spawn_event", ""),
        json_util.obj_str_or(doc, sidx, "agent", ""),
        json_util.obj_str_or(doc, sidx, "head", ""),
        json_util.obj_str_or(doc, sidx, "title", ""),
    )
    if str.len(created) == 0 { return false }
    if evs_idx < 0 || doc.node_kind(evs_idx) != json_util.J_ARRAY { return true }
    let end = doc.node_end(evs_idx)
    var cur = evs_idx + 1
    while cur < end {
        if doc.node_kind(cur) == json_util.J_OBJECT {
            let pidx = doc.obj_find(cur, "payload")
            let p_raw = if pidx >= 0 { json_util.node_raw(doc, pidx) } else { "null" }
            let ev = store.Event {
                found: true,
                id: json_util.obj_str_or(doc, cur, "id", ""),
                parent_id: json_util.obj_str_or(doc, cur, "parent_id", ""),
                session_id: sid,
                ts_ns: json_util.obj_i64_or(doc, cur, "ts_ns", 0),
                kind: json_util.obj_str_or(doc, cur, "kind", ""),
                plugin_id: json_util.obj_str_or(doc, cur, "plugin_id", ""),
                tokens_in: json_util.obj_i64_or(doc, cur, "tokens_in", 0),
                tokens_out: json_util.obj_i64_or(doc, cur, "tokens_out", 0),
                tainted: json_util.obj_bool_or(doc, cur, "tainted", false),
                payload: p_raw,
            }
            if !st.insert_raw(ev) { return false }
        }
        cur = doc.node_next(cur)
    }
    true
}

// ---- Tree rendering (`oi log`) -------------------------------------------------

pub fn short_id(id: str) -> str {
    let n = str.len(id)
    if n <= store.SHORT_ID_LEN { return util.str_clone(id) }
    str.slice(id, n - store.SHORT_ID_LEN, n)
}

pub fn event_summary(ev: store.Event, max_len: i64) -> str {
    event_summary_fields(ev.kind, ev.payload, max_len)
}

fn event_summary_fields(k: str, payload: str, max_len: i64) -> str {
    let doc = json.parse(payload)
    if !doc.is_valid() || doc.node_kind(0) != json_util.J_OBJECT {
        return util.first_line(payload, max_len)
    }
    if str.eq(k, "user") || str.eq(k, "steer") {
        return util.first_line(json_util.obj_str_or(doc, 0, "text", ""), max_len)
    }
    if str.eq(k, "assistant") {
        let carr = doc.obj_find(0, "content")
        if carr < 0 || doc.node_kind(carr) != json_util.J_ARRAY { return "" }
        var sb = StringBuilder.new()
        var wrote = false
        let end = doc.node_end(carr)
        var cur = carr + 1
        while cur < end {
            if doc.node_kind(cur) == json_util.J_OBJECT {
                let t = json_util.obj_str_or(doc, cur, "type", "")
                if str.eq(t, "text") {
                    let txt = util.trim_space(json_util.obj_str_or(doc, cur, "text", ""))
                    if str.len(txt) > 0 && !wrote {
                        sb.push_str(util.first_line(txt, max_len))
                        wrote = true
                    }
                } else if str.eq(t, "tool_use") {
                    let nm = json_util.obj_str_or(doc, cur, "name", "")
                    let prev = tool_preview(nm, doc, doc.obj_find(cur, "input"))
                    sb.push_str(" [")
                    sb.push_str(nm)
                    sb.push_byte(32)
                    sb.push_str(util.first_line(prev, 40))
                    sb.push_byte(93)
                    wrote = true
                }
            }
            cur = doc.node_next(cur)
        }
        return util.first_line(sb.finish(), max_len)
    }
    if str.eq(k, "tool_result") {
        let nm = json_util.obj_str_or(doc, 0, "name", "")
        let is_err = json_util.obj_bool_or(doc, 0, "is_error", false)
        let body = gate.strip_taint(json_util.obj_str_or(doc, 0, "content", ""))
        let lim = if max_len > 20 { max_len - 20 } else { 0 }
        return nm + (if is_err { " (error)" } else { "" }) + " → " + util.first_line(body, lim)
    }
    if str.eq(k, "compaction") {
        return "summary of " + str.from_i64(json_util.obj_i64_or(doc, 0, "replaced_tokens", 0)) + " tokens"
    }
    if str.eq(k, "inner_tool_call") {
        return json_util.obj_str_or(doc, 0, "name", "") + " via " + json_util.obj_str_or(doc, 0, "origin", "")
    }
    if str.eq(k, "plugin_load") || str.eq(k, "plugin_unload") {
        return json_util.obj_str_or(doc, 0, "name", "")
    }
    if str.eq(k, "agent_spawn") {
        let ag = json_util.obj_str_or(doc, 0, "agent", "")
        let bg = if json_util.obj_bool_or(doc, 0, "background", false) { " (background)" } else { "" }
        let desc = util.first_line(json_util.obj_str_or(doc, 0, "description", ""), 50)
        let ch = json_util.obj_str_or(doc, 0, "child", "")
        return ag + bg + " · " + desc + " → " + ch
    }
    if str.eq(k, "agent_report") {
        let ag = json_util.obj_str_or(doc, 0, "agent", "")
        let aid = json_util.obj_str_or(doc, 0, "agent_id", "")
        let st = json_util.obj_str_or(doc, 0, "status", "")
        let lim = if max_len > 50 { max_len - 50 } else { 0 }
        let rep = util.first_line(json_util.obj_str_or(doc, 0, "report", ""), lim)
        return ag + " " + aid + " (" + st + "): " + rep
    }
    util.first_line(payload, max_len)
}

fn pad_right(s: str, width: i64) -> str {
    let n = str.len(s)
    if n >= width { return util.str_clone(s) }
    var sb = StringBuilder.with_capacity(width)
    sb.push_str(s)
    var i: i64 = n
    while i < width { sb.push_byte(32); i += 1 }
    sb.finish()
}

fn pad_left_i64(v: i64, width: i64) -> str {
    let s = str.from_i64(v)
    let n = str.len(s)
    if n >= width { return s }
    var sb = StringBuilder.with_capacity(width)
    var i: i64 = n
    while i < width { sb.push_byte(32); i += 1 }
    sb.push_str(s)
    sb.finish()
}

pub fn render_store_tree(mut st: store.Store, sid: str) -> str {
    let info = st.get_session_meta(sid)
    if !info.found { return "" }
    render_store_tree_info(mut st, info)
}

pub fn render_store_tree_info(mut st: store.Store, info: store.SessionInfo) -> str {
    if !info.found { return "" }
    let evs = st.all_events(info.id)
    let n = evs.len()

    var own = StrMap.new()
    var i: i64 = 0
    while i < n { own.insert(evs.ids.get(i), i); i += 1 }

    // Build parent -> children adjacency list using parallel child_head / child_next arrays
    var child_head = Vec.with_capacity(n)
    var child_tail = Vec.with_capacity(n)
    var child_next = Vec.with_capacity(n)
    var k: i64 = 0
    while k < n { child_head.push(-1); child_tail.push(-1); child_next.push(-1); k += 1 }

    var roots: Vec[i64] = Vec.new()
    i = 0
    while i < n {
        let pid = evs.parent_ids.get(i)
        if str.len(pid) == 0 || !own.contains(pid) {
            roots.push(i)
        } else {
            let pidx = own.get_or(pid, -1)
            if pidx >= 0 {
                if child_head[pidx] < 0 {
                    child_head[pidx] = i
                    child_tail[pidx] = i
                } else {
                    child_next[child_tail[pidx]] = i
                    child_tail[pidx] = i
                }
            } else {
                roots.push(i)
            }
        }
        i += 1
    }

    // Compute on_head in memory by walking parent links (avoids SQLite recursive CTE)
    var on_head = StrMap.new()
    var hcur = info.head
    var guard: i64 = 0
    while str.len(hcur) > 0 && guard < n + 1 {
        guard += 1
        let hidx = own.get_or(hcur, -1)
        if hidx < 0 { break }
        on_head.insert(hcur, 1)
        hcur = evs.parent_ids.get(hidx)
    }

    var sb = StringBuilder.with_capacity(n * 96 + 128)
    sb.push_str("session ")
    sb.push_str(info.id)
    sb.push_str("  ")
    sb.push_str(info.title)
    sb.push_byte(10)

    var ri: i64 = 0
    while ri < roots.len() {
        walk_tree(evs, child_head, child_next, on_head, info.head, roots[ri], 0, mut sb)
        ri += 1
    }

    let kids = st.children(info.id)
    if kids.len() > 0 {
        sb.push_str("sub-agents (oi log <id>):\n")
        var ci: i64 = 0
        while ci < kids.len() {
            let c = kids.get(ci)
            sb.push_str("  " + c.id + "  " + pad_right(c.agent, 10) + " " + pad_left_i64(c.n_events, 3) + " events  " + util.first_line(c.title, 60) + "\n")
            ci += 1
        }
    }
    sb.finish()
}

fn walk_tree(
    evs: store.EventList,
    child_head: Vec[i64],
    child_next: Vec[i64],
    on_head: StrMap,
    head: str,
    start_idx: i64,
    depth: i64,
    mut sb: StringBuilder,
) {
    var cur = start_idx
    while cur >= 0 {
        let ev_id = evs.ids.get(cur)
        let ev_kind = evs.kinds.get(cur)
        let marker = if str.eq(ev_id, head) { "◉" } else if on_head.contains(ev_id) { "●" } else { "○" }
        var d: i64 = 0
        while d < depth { sb.push_str("  "); d += 1 }
        sb.push_str(marker)
        sb.push_byte(32)
        let id_len = str.len(ev_id)
        if id_len <= 8 { sb.push_str(ev_id) } else { sb.push_str(str.slice(ev_id, id_len - 8, id_len)) }
        sb.push_byte(32)
        sb.push_str(ev_kind)
        var kp = str.len(ev_kind)
        while kp < 11 { sb.push_byte(32); kp += 1 }
        sb.push_byte(32)
        let pay_text = evs.payloads.get(cur) // named, so that Grace frees it
        sb.push_str(event_summary_fields(ev_kind, pay_text, 90))
        sb.push_byte(10)

        let first_kid = child_head[cur]
        if first_kid < 0 { return }
        if child_next[first_kid] < 0 {
            cur = first_kid
            continue
        }
        var kid = first_kid
        while kid >= 0 {
            walk_tree(evs, child_head, child_next, on_head, head, kid, depth + 1, mut sb)
            kid = child_next[kid]
        }
        return
    }
}

test "checkpoint export import and tree render" {
    var s1 = store.open(":memory:")
    assert(s1.ok)
    defer { s1.close() }
    let sid = s1.create_session("/w", "", "", "", "", "", "demo")
    let h = s1.put_blob(Bytes.from_str("hello file"))
    let e1 = s1.append(sid, "user", "{\"text\":\"hi\"}", "", 0, 0, false)
    let _ = s1.append(sid, "tool_result", "{\"name\":\"write\",\"content\":\"ok\",\"files\":[{\"path\":\"/w/a.txt\",\"after\":\"" + h + "\"}]}", "", 0, 0, false)

    var secs = secrets.SecretSet.new()
    let exp = export_session(mut s1, mut secs, sid)
    assert(exp.ok && str.find(exp.json, "\"version\":3") >= 0 && str.find(exp.json, h) >= 0)

    let tree = render_store_tree(mut s1, sid)
    assert(str.find(tree, "session " + sid) >= 0 && str.find(tree, short_id(e1.id)) >= 0)

    var s2 = store.open(":memory:")
    assert(s2.ok)
    defer { s2.close() }
    let imp = import_session(mut s2, exp.json, "/w2")
    assert(imp.ok && str.eq(imp.sid, sid))
    assert(str.eq(s2.get_blob(h).to_str(), "hello file"))
    assert(s2.all_events(sid).len() == 2)
}
