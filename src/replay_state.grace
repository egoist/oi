//! Open-loop replay recording state (`Track` and `ReplayState`).
//! Used by `kernel.grace` to feed recorded model turns and tool results without
//! touching the network or filesystem, and driven by `replay.grace`.

use std.str
use std.crypto
use std.json
use std.collections.{Dict}
use util
use json_util
use config
use catalog
use store
use wire_common
use llm

pub struct RecordedReport {
    pub after_calls: i64,
    pub payload: str,
}

pub struct Track {
    pub assistants: StrVec,       // recorded assistant payload JSON strings
    pub results: Dict,            // tool_use_id -> recorded tool_result payload JSON
    pub next: i64,
    pub report_after: Vec[i64],
    pub report_payloads: StrVec,
    pub delivered: i64,
}

pub fn empty_track() -> Track {
    Track {
        assistants: StrVec.new(),
        results: Dict.new(),
        next: 0,
        report_after: Vec.new(),
        report_payloads: StrVec.new(),
        delivered: 0,
    }
}

pub fn track_of(path: store.EventList, sid: str) -> Track {
    var t = empty_track()
    var i: i64 = 0
    while i < path.len() {
        if !str.eq(path.session_ids.get(i), sid) { i += 1; continue }
        let k = path.kinds.get(i)
        let pay = path.payloads.get(i)
        if str.eq(k, "assistant") {
            t.assistants.push(pay)
        } else if str.eq(k, "tool_result") {
            let doc = json.parse(pay)
            if doc.is_valid() && doc.root_kind() == json_util.J_OBJECT {
                let id = doc.obj_get_str(0, "tool_use_id")
                if str.len(id) > 0 { t.results.set(id, pay) }
            }
        } else if str.eq(k, "agent_report") {
            t.report_after.push(t.assistants.len())
            t.report_payloads.push(pay)
        }
        i += 1
    }
    t
}

pub struct ReplayState {
    pub active: bool,
    pub deep: bool,
    /// Index 0 is the root track; indices 1..N are recorded child tracks.
    pub tracks: Vec[Track],
    /// recorded child session_id -> index in `tracks` (as decimal string).
    pub recorded_idx: Dict,
    /// `agent` tool_use_id -> recorded child session_id.
    pub child_of_call: Dict,
    /// variant child session_id -> index in `tracks` (as decimal string).
    pub bound_idx: Dict,
    // Metrics
    pub calls: i64,
    pub req_bytes: i64,
    pub max_bytes: i64,
    pub system_bytes: i64,
    pub blocked: i64,
    pub compactions: i64,
    pub hashes: StrVec,
}

impl ReplayState {
    pub fn inactive() -> ReplayState {
        ReplayState {
            active: false,
            deep: false,
            tracks: Vec.new(),
            recorded_idx: Dict.new(),
            child_of_call: Dict.new(),
            bound_idx: Dict.new(),
            calls: 0,
            req_bytes: 0,
            max_bytes: 0,
            system_bytes: 0,
            blocked: 0,
            compactions: 0,
            hashes: StrVec.new(),
        }
    }

    pub fn new(take root: Track, deep: bool) -> ReplayState {
        var ts: Vec[Track] = Vec.new()
        ts.push(take root)
        ReplayState {
            active: true,
            deep: deep,
            tracks: ts,
            recorded_idx: Dict.new(),
            child_of_call: Dict.new(),
            bound_idx: Dict.new(),
            calls: 0,
            req_bytes: 0,
            max_bytes: 0,
            system_bytes: 0,
            blocked: 0,
            compactions: 0,
            hashes: StrVec.new(),
        }
    }

    pub fn add_recorded_child(mut self, rec_sid: str, call_id: str, take track: Track) {
        let idx = self.tracks.len()
        self.tracks.push(take track)
        self.recorded_idx.set(rec_sid, str.from_i64(idx))
        if str.len(call_id) > 0 { self.child_of_call.set(call_id, rec_sid) }
    }

    pub fn track_index(self, sid: str) -> i64 {
        if self.bound_idx.contains(sid) {
            return str.parse_i64_or(self.bound_idx.get(sid), 0)
        }
        0
    }

    pub fn bind_child(mut self, call_id: str, child_sid: str) -> bool {
        if !self.active { return false }
        if !self.child_of_call.contains(call_id) { return false }
        let rec = self.child_of_call.get(call_id)
        if !self.recorded_idx.contains(rec) { return false }
        self.bound_idx.set(child_sid, self.recorded_idx.get(rec))
        true
    }

    pub fn due_reports(mut self, sid: str) -> StrVec {
        var out = StrVec.new()
        if !self.active || self.deep { return out }
        let ti = self.track_index(sid)
        var n = self.tracks[ti].delivered
        let tot = self.tracks[ti].report_after.len()
        while n < tot && self.tracks[ti].report_after[n] <= self.tracks[ti].next {
            out.push(self.tracks[ti].report_payloads.get(n))
            n += 1
        }
        self.tracks[ti].delivered = n
        out
    }

    /// Model side of replay: records metrics + message hash and returns next recorded assistant turn.
    pub fn complete(mut self, cfg: config.Config, cat: catalog.Catalog, model_in: catalog.Model, req: wire_common.LlmRequest) -> wire_common.LlmResult {
        var res = wire_common.empty_result()
        var m = model_in
        if m.api == catalog.API_UNSUPPORTED { m.api = catalog.API_ANTHROPIC_MESSAGES }
        var cred = wire_common.empty_cred()
        cred.valid = true
        cred.value = "replay"
        let wr = llm.build_wire_request(cfg, cat, m, cred, req, false)
        let body_len = str.len(wr.body)
        res.request_bytes = body_len
        if req.purpose == wire_common.PURPOSE_PLUGIN {
            res.content_json = "[{\"type\":\"text\",\"text\":\"[replay: plugin model call]\"}]"
            res.stop_reason = "end_turn"
            res.done = true
            return res
        }
        if req.purpose == wire_common.PURPOSE_COMPACTION {
            self.compactions += 1
            res.content_json = "[{\"type\":\"text\",\"text\":\"[replay: synthetic compaction summary]\"}]"
            res.stop_reason = "end_turn"
            res.done = true
            return res
        }
        self.calls += 1
        self.req_bytes += body_len
        if body_len > self.max_bytes { self.max_bytes = body_len }
        let slen = str.len(req.system)
        if slen > self.system_bytes { self.system_bytes = slen }
        let full_hex = crypto.sha256_str(req.messages_json)
        self.hashes.push(str.slice(full_hex, 0, 16))
        let ti = self.track_index(req.session_id)
        let nxt = self.tracks[ti].next
        if nxt >= self.tracks[ti].assistants.len() {
            res.err = "replay: the variant made more model calls than were recorded"
            return res
        }
        let pay = self.tracks[ti].assistants.get(nxt)
        self.tracks[ti].next = nxt + 1
        let doc = json.parse(pay)
        if doc.is_valid() && doc.root_kind() == json_util.J_OBJECT {
            let ci = doc.obj_find(0, "content")
            res.content_json = if ci >= 0 { json_util.node_raw(doc, ci) } else { "[]" }
            res.stop_reason = doc.obj_get_str(0, "stop_reason")
            res.model = doc.obj_get_str(0, "model")
        }
        res.tokens_in = util.approx_tokens(body_len)
        res.done = true
        res
    }

    /// Tool side of replay: recorded results only. Returns `ok` + `text`.
    pub fn tool_result(mut self, sid: str, is_loop: bool, call_id: str, deny_reason: str) -> ReplayToolOut {
        if str.len(deny_reason) > 0 {
            self.blocked += 1
            return ReplayToolOut { ok: false, text: "permission denied: " + deny_reason }
        }
        if !is_loop {
            return ReplayToolOut { ok: false, text: "replay: inner tool calls are not re-executed" }
        }
        let ti = self.track_index(sid)
        if !self.tracks[ti].results.contains(call_id) {
            return ReplayToolOut { ok: false, text: "replay: no recorded result for this call" }
        }
        let pay = self.tracks[ti].results.get(call_id)
        let doc = json.parse(pay)
        if !doc.is_valid() || doc.root_kind() != json_util.J_OBJECT {
            return ReplayToolOut { ok: false, text: "replay: unreadable recorded result" }
        }
        let is_err = json_util.obj_bool_or(doc, 0, "is_error", false)
        ReplayToolOut { ok: !is_err, text: doc.obj_get_str(0, "content") }
    }
}

pub struct ReplayToolOut {
    pub ok: bool,
    pub text: str,
}

/// Index of first model call whose context hash differs, or -1 if identical.
pub fn first_divergence(ha: StrVec, hb: StrVec) -> i64 {
    let n = if ha.len() < hb.len() { ha.len() } else { hb.len() }
    var i: i64 = 0
    while i < n {
        if !str.eq(ha.get(i), hb.get(i)) { return i }
        i += 1
    }
    if ha.len() != hb.len() { return n }
    -1
}

test "replay_state first_divergence" {
    var x = StrVec.new(); x.push("a"); x.push("b"); x.push("c")
    var y = StrVec.new(); y.push("a"); y.push("b"); y.push("d")
    assert(first_divergence(x, y) == 2)
    var z = StrVec.new(); z.push("a"); z.push("b")
    assert(first_divergence(x, z) == 2)
    assert(first_divergence(x, x) == -1)
}
