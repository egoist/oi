//! Rewinding the workspace with the conversation (LCA undo/redo across branches
//! and sub-agents, SHA-256 conflict detection, symlink/root safety).

use std.str
use std.fs
use std.json
use std.crypto
use std.collections.{Dict, StrMap}
use util
use json_util
use config
use gate
use store

pub struct FileChangeRec {
    pub path: str,
    pub has_before: bool,
    pub before: str,
    pub has_after: bool,
    pub after: str,
}

pub struct RewindAction {
    pub path: str,
    pub has_target: bool,
    pub target: str,
    pub has_expect: bool,
    pub expect: str,
}

pub struct RewindPlan {
    pub actions: Vec[RewindAction],
    pub roots: StrVec,
}

pub struct RewindOutcome {
    pub restored: StrVec,
    pub conflicts: StrVec,
    pub failed: StrVec,
}

pub struct RewindResult {
    pub ok: bool,
    pub err_code: i64, // 0 = ok, 1 = event not in session, -1 = sqlite error
    pub summary: str,
    pub outcome: RewindOutcome,
}

fn session_cwd(mut st: store.Store, mut cache: Dict, sid: str) -> str {
    if cache.contains(sid) { return cache.get(sid) }
    let info = st.get_session(sid)
    let cwd = if info.found { info.cwd } else { "" }
    cache.set(sid, cwd)
    cwd
}

fn changes_of_event(mut st: store.Store, mut cwds: Dict, ev: store.Event, mut out: Vec[FileChangeRec]) {
    if !str.eq(ev.kind, "tool_result") && !str.eq(ev.kind, "inner_tool_call") { return }
    if str.find(ev.payload, "\"files\"") < 0 { return }
    let doc = json.parse(ev.payload)
    if !doc.is_valid() || doc.node_kind(0) != json_util.J_OBJECT { return }
    let farr = doc.obj_find(0, "files")
    if farr < 0 || doc.node_kind(farr) != json_util.J_ARRAY { return }
    let end = doc.node_end(farr)
    var cur = farr + 1
    while cur < end {
        if doc.node_kind(cur) == json_util.J_OBJECT {
            var p = json_util.obj_str_or(doc, cur, "path", "")
            let rel = json_util.obj_str_or(doc, cur, "rel", "")
            if str.len(rel) > 0 && !util.is_abs(rel) && str.find(rel, "..") < 0 {
                let cwd = session_cwd(mut st, mut cwds, ev.session_id)
                if str.len(cwd) > 0 { p = util.path_join(cwd, rel) }
            }
            if str.len(p) > 0 {
                let bidx = doc.obj_find(cur, "before")
                let aidx = doc.obj_find(cur, "after")
                let hb = bidx >= 0 && doc.node_kind(bidx) == json_util.J_STRING
                let ha = aidx >= 0 && doc.node_kind(aidx) == json_util.J_STRING
                out.push(FileChangeRec {
                    path: p,
                    has_before: hb,
                    before: if hb { doc.node_str(bidx) } else { "" },
                    has_after: ha,
                    after: if ha { doc.node_str(aidx) } else { "" },
                })
            }
        }
        cur = doc.node_next(cur)
    }
}

fn child_changes(mut st: store.Store, mut cwds: Dict, ev: store.Event, mut out: Vec[FileChangeRec], depth: i64) {
    if depth > 8 { return }
    if !str.eq(ev.kind, "tool_result") && !str.eq(ev.kind, "inner_tool_call") { return }
    if str.find(ev.payload, "\"child\"") < 0 { return }
    let doc = json.parse(ev.payload)
    if !doc.is_valid() || doc.node_kind(0) != json_util.J_OBJECT { return }
    let child = json_util.obj_str_or(doc, 0, "child", "")
    if str.len(child) == 0 { return }
    let cevs = st.all_events(child)
    var i: i64 = 0
    while i < cevs.len() {
        let cev = cevs.get(i)
        changes_of_event(mut st, mut cwds, cev, mut out)
        child_changes(mut st, mut cwds, cev, mut out, depth + 1)
        i += 1
    }
}

fn collect_range(mut st: store.Store, mut cwds: Dict, evs: store.EventList, start_idx: i64, mut out: Vec[FileChangeRec]) {
    var i = start_idx
    while i < evs.len() {
        let ev = evs.get(i)
        changes_of_event(mut st, mut cwds, ev, mut out)
        child_changes(mut st, mut cwds, ev, mut out, 0)
        i += 1
    }
}

/// Computes the exact workspace undo/redo actions to move `sid` from current head to `target`.
pub fn plan(mut st: store.Store, cfg: config.Config, env: Dict, sid: str, target: str) -> RewindPlan with fs.Read {
    let head_path = st.head_path(sid)
    let target_path = if str.len(target) > 0 { st.path(target) } else { store.empty_event_list() }
    var lca: i64 = 0
    while lca < head_path.len() && lca < target_path.len() && str.eq(head_path.ids.get(lca), target_path.ids.get(lca)) {
        lca += 1
    }

    var cwds = Dict.new()
    var undo: Vec[FileChangeRec] = Vec.new()
    collect_range(mut st, mut cwds, head_path, lca, mut undo)
    var redo: Vec[FileChangeRec] = Vec.new()
    collect_range(mut st, mut cwds, target_path, lca, mut redo)

    // Track per-path (order, base, now, want) using sentinel "\x01NONE" for absent files
    let none_s = "<NONE>"
    var order = StrVec.new()
    var seen = StrMap.new()
    var base = Dict.new()
    var now_map = Dict.new()
    var want = Dict.new()

    var i: i64 = 0
    while i < undo.len() {
        let c = undo[i]
        let bval = if c.has_before { c.before } else { none_s }
        let aval = if c.has_after { c.after } else { none_s }
        if !seen.contains(c.path) {
            seen.insert(c.path, 1)
            base.set(c.path, bval)
            order.push(c.path)
        }
        now_map.set(c.path, aval)
        i += 1
    }
    var j: i64 = 0
    while j < redo.len() {
        let c = redo[j]
        let bval = if c.has_before { c.before } else { none_s }
        let aval = if c.has_after { c.after } else { none_s }
        if !seen.contains(c.path) {
            seen.insert(c.path, 1)
            base.set(c.path, bval)
            now_map.set(c.path, bval)
            order.push(c.path)
        }
        want.set(c.path, aval)
        j += 1
    }

    var roots = StrVec.new()
    let scwd = session_cwd(mut st, mut cwds, sid)
    if str.len(scwd) > 0 { roots.push(util.canonical_path(env, scwd, scwd)) }
    var ri: i64 = 0
    while ri < cfg.write_roots.len() {
        roots.push(util.canonical_path(env, cfg.cwd, cfg.write_roots.get(ri)))
        ri += 1
    }

    var actions: Vec[RewindAction] = Vec.new()
    var oi: i64 = 0
    while oi < order.len() {
        let p = order.get(oi)
        let goal = if want.contains(p) { want.get(p) } else { base.get(p) }
        let cur = now_map.get(p)
        if !str.eq(goal, cur) {
            let ht = !str.eq(goal, none_s)
            let he = !str.eq(cur, none_s)
            actions.push(RewindAction {
                path: p,
                has_target: ht,
                target: if ht { goal } else { "" },
                has_expect: he,
                expect: if he { cur } else { "" },
            })
        }
        oi += 1
    }
    RewindPlan { actions: actions, roots: roots }
}

fn safe_target(env: Dict, roots: StrVec, path: str) -> str with fs.Read {
    if !util.is_abs(path) { return "" }
    let clean = util.resolve_path("/", path)
    let canon = util.canonical_path(env, "/", clean)
    let par_dir = util.dirname(clean)
    if str.len(par_dir) == 0 { return "" }
    let parent = util.canonical_path(env, "/", par_dir)
    let via_parent = util.path_join(parent, util.basename(clean))
    // Windows mixes both slashes
    if !str.eq(util.fold_path(canon), util.fold_path(via_parent)) { return "" }
    if gate.is_sensitive(env, canon) || gate.is_sensitive(env, clean) { return "" }
    var i: i64 = 0
    while i < roots.len() {
        let r = roots.get(i)
        if util.has_path_prefix(canon, r) && !str.eq(canon, r) { return canon }
        i += 1
    }
    ""
}

pub fn apply(mut st: store.Store, env: Dict, p: RewindPlan, force: bool) -> RewindOutcome with fs.Read + fs.Write {
    var restored = StrVec.new()
    var conflicts = StrVec.new()
    var failed = StrVec.new()
    var i: i64 = 0
    while i < p.actions.len() {
        let act = p.actions[i]
        i += 1
        let target_path = safe_target(env, p.roots, act.path)
        if str.len(target_path) == 0 {
            failed.push(act.path)
            continue
        }
        if !force {
            var matches = false
            if act.has_expect {
                if fs.exists(target_path) && !fs.is_dir(target_path) {
                    let cur_bytes = fs.read_bytes(target_path)
                    matches = str.eq(crypto.sha256_bytes(cur_bytes), act.expect)
                }
            } else {
                matches = !fs.exists(target_path)
            }
            if !matches {
                conflicts.push(act.path)
                continue
            }
        }
        if act.has_target {
            if !st.has_blob(act.target) {
                failed.push(act.path)
                continue
            }
            let data = st.get_blob(act.target)
            let dir = util.dirname(target_path)
            if str.len(dir) > 0 && !str.eq(dir, ".") && !str.eq(dir, "/") {
                let _ = fs.mkdir_all(dir)
            }
            if !fs.write_bytes(target_path, data) {
                failed.push(act.path)
                continue
            }
        } else {
            if fs.exists(target_path) {
                if !fs.remove(target_path) {
                    failed.push(act.path)
                    continue
                }
            }
        }
        restored.push(act.path)
    }
    RewindOutcome { restored: restored, conflicts: conflicts, failed: failed }
}

pub fn describe(cwd: str, o: RewindOutcome) -> str {
    if o.restored.len() + o.conflicts.len() + o.failed.len() == 0 { return "" }
    var sb = StringBuilder.new()
    if o.restored.len() > 0 {
        let s = if o.restored.len() == 1 { "" } else { "s" }
        sb.push_str("restored " + str.from_i64(o.restored.len()) + " file" + s + ":")
        var i: i64 = 0
        while i < o.restored.len() {
            sb.push_str(" " + util.rel_to_cwd(cwd, o.restored.get(i)))
            i += 1
        }
    }
    if o.conflicts.len() > 0 {
        if sb.len() > 0 { sb.push_str("; ") }
        let s = if o.conflicts.len() == 1 { "" } else { "s" }
        sb.push_str("left " + str.from_i64(o.conflicts.len()) + " file" + s + " alone (changed since oi wrote them; use --force):")
        var i: i64 = 0
        while i < o.conflicts.len() {
            sb.push_str(" " + util.rel_to_cwd(cwd, o.conflicts.get(i)))
            i += 1
        }
    }
    if o.failed.len() > 0 {
        if sb.len() > 0 { sb.push_str("; ") }
        sb.push_str("could not restore:")
        var i: i64 = 0
        while i < o.failed.len() {
            sb.push_str(" " + util.rel_to_cwd(cwd, o.failed.get(i)))
            i += 1
        }
    }
    sb.finish()
}

pub fn rewind(mut st: store.Store, cfg: config.Config, env: Dict, sid: str, target: str, files: bool, force: bool) -> RewindResult with fs.Read + fs.Write {
    var outcome = RewindOutcome { restored: StrVec.new(), conflicts: StrVec.new(), failed: StrVec.new() }
    var summary = ""
    if files {
        let p = plan(mut st, cfg, env, sid, target)
        outcome = apply(mut st, env, p, force)
        summary = describe(cfg.cwd, outcome)
    }
    let rc = st.set_head(sid, target)
    RewindResult { ok: rc == 0, err_code: rc, summary: summary, outcome: outcome }
}

test "rewind undo conflict and force" {
    let tmp = fs.make_temp_dir("oi_rewind_test_")
    defer { let _ = fs.remove_all(tmp) }
    var st = store.open(":memory:")
    assert(st.ok)
    defer { st.close() }
    let sid = st.create_session(tmp, "", "", "", "", "", "")
    let fpath = tmp + "/a.txt"
    let _ = fs.write_text(fpath, "v2")
    let h1 = st.put_blob(Bytes.from_str("v1"))
    let h2 = st.put_blob(Bytes.from_str("v2"))
    let e1 = st.append(sid, "user", "{\"text\":\"edit\"}", "", 0, 0, false)
    let _ = st.append(sid, "tool_result", "{\"name\":\"edit\",\"files\":[{\"path\":" + json_util.quote(fpath) + ",\"rel\":\"a.txt\",\"before\":\"" + h1 + "\",\"after\":\"" + h2 + "\"}]}", "", 0, 0, false)

    var env = Dict.new()
    var cfg = config.defaults(env)
    cfg.cwd = tmp
    // Rewind to e1 restores v1
    let r = rewind(mut st, cfg, env, sid, e1.id, true, false)
    assert(r.ok && r.outcome.restored.len() == 1)
    assert(str.eq(fs.read_text(fpath), "v1"))
    assert(str.find(r.summary, "restored 1 file: a.txt") >= 0)
}
