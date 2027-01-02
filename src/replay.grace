//! `oi replay`: open-loop re-execution of a recorded session against
//! different plugin sets, comparing harness-controlled behavior (system prompt,
//! `before_model`, `before_tool`, compaction, and `--deep` sub-agents) without
//! touching the network or filesystem.

use std.str
use std.fs
use std.json
use std.collections.{Dict}
use util
use json_util
use config
use store
use engine_types
use replay_state
use kernel

struct Variant {
    label: str,
    calls: i64,
    req_bytes: i64,
    max_bytes: i64,
    system_bytes: i64,
    blocked: i64,
    compactions: i64,
    hashes: StrVec,
    err: str,
    turns: i64,
}

fn pad_cols(s: str, width: i64) -> str {
    var sb = StringBuilder.new()
    sb.push_str(s)
    // Count UTF-8 codepoints (non-continuation bytes)
    var cols: i64 = 0
    let n = str.len(s)
    var i: i64 = 0
    while i < n {
        if !util.is_continuation(str.byte_at(s, i)) { cols += 1 }
        i += 1
    }
    while cols < width {
        sb.push_byte(32)
        cols += 1
    }
    sb.finish()
}

fn label_for(files: StrVec) -> str {
    if files.len() == 0 { return "no plugins" }
    var names = StrVec.new()
    var i: i64 = 0
    while i < files.len() {
        names.push(util.basename(files.get(i)))
        i += 1
    }
    util.join_strvec(names, "+")
}

fn run_variant(
    mut base: kernel.Kernel,
    sid_in: str,
    path: store.EventList,
    plugins: StrVec,
    label: str,
    deep: bool,
) -> Variant with fs.Read + fs.Write {
    var cfg = config.clone_config(base.cfg)
    cfg.db_path = ":memory:"
    cfg.no_save = true
    cfg.provider = ""
    cfg.mock_script = ""
    cfg.mode = config.MODE_AUTO
    cfg.plugin_files = util.clone_strvec(plugins)

    let root_track = replay_state.track_of(path, sid_in)
    var rst = replay_state.ReplayState.new(take root_track, deep)
    if deep {
        let kids = base.store.descendants(sid_in)
        var ki: i64 = 0
        while ki < kids.len() {
            let cid = kids.ids.get(ki)
            let cpath = base.store.head_path(cid)
            let ctrack = replay_state.track_of(cpath, cid)
            var call_id = ""
            let sev_id = kids.spawn_events.get(ki)
            if str.len(sev_id) > 0 {
                let sev = base.store.get_event(sev_id)
                if sev.found {
                    let sdoc = json.parse(sev.payload)
                    if sdoc.is_valid() { call_id = sdoc.obj_get_str(0, "call_id") }
                }
            }
            rst.add_recorded_child(cid, call_id, take ctrack)
            ki += 1
        }
    }

    var opts = kernel.default_open_options()
    opts.for_replay = true
    opts.cli_exe = base.self_exe
    var res_open = kernel.open_with(base.env, cfg, opts)
    if !res_open.ok {
        return Variant {
            label: util.str_clone(label), calls: 0, req_bytes: 0, max_bytes: 0,
            system_bytes: 0, blocked: 0, compactions: 0, hashes: StrVec.new(),
            err: res_open.err, turns: 0,
        }
    }
    var k = res_open.kernel
    defer { k.close() }
    k.replay = take rst
    let perr = k.start_plane()
    if str.len(perr) > 0 {
        return Variant {
            label: util.str_clone(label), calls: 0, req_bytes: 0, max_bytes: 0,
            system_bytes: 0, blocked: 0, compactions: 0, hashes: StrVec.new(),
            err: perr, turns: 0,
        }
    }
    let sid = k.new_session()
    if str.len(sid) == 0 {
        return Variant {
            label: util.str_clone(label), calls: 0, req_bytes: 0, max_bytes: 0,
            system_bytes: 0, blocked: 0, compactions: 0, hashes: StrVec.new(),
            err: k.store.errmsg(), turns: 0,
        }
    }

    var err = ""
    var turns: i64 = 0
    var i: i64 = 0
    while i < path.len() {
        let kind = path.kinds.get(i)
        let is_user = str.eq(kind, "user")
        let is_wake = !deep && str.eq(kind, "agent_report") && i + 1 < path.len() &&
                      str.eq(path.kinds.get(i + 1), "assistant") && k.scope_of(sid) < 0
        if !is_user && !is_wake { i += 1; continue }
        turns += 1
        var r = engine_types.empty_turn_result()
        if is_user {
            let pay_text = path.payloads.get(i) // named, so that Grace frees it
            let doc = json.parse(pay_text)
            if !doc.is_valid() { i += 1; continue }
            var po = kernel.prompt_options(sid, doc.obj_get_str(0, "text"))
            po.expand = false
            r = k.prompt_with(po)
        } else {
            r = k.resume_turn(sid)
        }
        if str.len(r.err) > 0 {
            err = r.err
            break
        }
        k.wait_idle(sid)
        i += 1
    }

    Variant {
        label: util.str_clone(label),
        calls: k.replay.calls,
        req_bytes: k.replay.req_bytes,
        max_bytes: k.replay.max_bytes,
        system_bytes: k.replay.system_bytes,
        blocked: k.replay.blocked,
        compactions: k.replay.compactions,
        hashes: util.clone_strvec(k.replay.hashes),
        err: err,
        turns: turns,
    }
}

pub fn run(
    mut k: kernel.Kernel,
    sid: str,
    plugins_a_in: StrVec,
    plugins_b: StrVec,
    has_vs: bool,
    deep: bool,
) -> i64 with fs.Read + fs.Write {
    let info = k.store.get_session(sid)
    if !info.found {
        eprintln("oi replay: no such session")
        return 1
    }
    let path = k.store.path(info.head)
    var n_users: i64 = 0
    var n_assist: i64 = 0
    var recorded_in: i64 = 0
    var i: i64 = 0
    while i < path.len() {
        let kd = path.kinds.get(i)
        if str.eq(kd, "user") { n_users += 1 }
        if str.eq(kd, "assistant") {
            n_assist += 1
            recorded_in += path.tokens_ins[i]
        }
        i += 1
    }
    if n_users == 0 {
        eprintln("oi replay: the session has no user turns on its current branch")
        return 1
    }

    let plugins_a = if plugins_a_in.len() > 0 { util.clone_strvec(plugins_a_in) } else { util.clone_strvec(k.cfg.plugin_files) }
    let s_pl = if n_users == 1 { "" } else { "s" }
    println("replaying " + info.id + ": " + str.from_i64(n_users) + " user turn" + s_pl + ", " + str.from_i64(n_assist) + " model calls on the recorded branch")
    if deep {
        let desc = k.store.descendants(info.id)
        let d_pl = if desc.len() == 1 { "" } else { "s" }
        println("deep: sub-agents re-run from their " + str.from_i64(desc.len()) + " recorded session" + d_pl)
    }

    let label_a = if plugins_a.len() == 0 && !has_vs { "configured plugins" } else { label_for(plugins_a) }
    var results: Vec[Variant] = Vec.new()
    results.push(run_variant(mut k, info.id, path, plugins_a, label_a, deep))
    if has_vs {
        results.push(run_variant(mut k, info.id, path, plugins_b, label_for(plugins_b), deep))
    }

    var out = StringBuilder.new()
    out.push_str("\n" + pad_cols("", 26))
    i = 0
    while i < results.len() {
        out.push_str("  " + pad_cols(util.first_line(results[i].label, 24), 24))
        i += 1
    }
    out.push_byte(10)

    var labels = StrVec.new()
    labels.push("model calls")
    labels.push("context sent (\u{2248}tokens)")
    labels.push("largest request (\u{2248}tok)")
    labels.push("system prompt (\u{2248}tokens)")
    labels.push("tool calls blocked")
    labels.push("compactions")
    labels.push("status")

    var row: i64 = 0
    while row < labels.len() {
        out.push_str(pad_cols(labels.get(row), 26))
        var ci: i64 = 0
        while ci < results.len() {
            let v = results[ci]
            var cell = ""
            if row == 0 { cell = str.from_i64(v.calls) }
            else if row == 1 { cell = str.from_i64(util.approx_tokens(v.req_bytes)) }
            else if row == 2 { cell = str.from_i64(util.approx_tokens(v.max_bytes)) }
            else if row == 3 { cell = str.from_i64(util.approx_tokens(v.system_bytes)) }
            else if row == 4 { cell = str.from_i64(v.blocked) }
            else if row == 5 { cell = str.from_i64(v.compactions) }
            else { cell = if str.len(v.err) == 0 { "ok" } else { util.first_line(v.err, 24) } }
            out.push_str("  " + pad_cols(cell, 24))
            ci += 1
        }
        out.push_byte(10)
        row += 1
    }
    if recorded_in > 0 {
        out.push_str(pad_cols("recorded input tokens", 26) + "  " + str.from_i64(recorded_in) + " (from usage on the recorded branch)\n")
    }
    if has_vs && results.len() >= 2 {
        let div = replay_state.first_divergence(results[0].hashes, results[1].hashes)
        if div >= 0 {
            out.push_str("\nfirst divergence: model call #" + str.from_i64(div + 1) + " (the two variants sent different context from there on)\n")
        } else {
            out.push_str("\ncontexts identical at every model call\n")
        }
    }
    print(out.finish())

    var status: i64 = 0
    i = 0
    while i < results.len() {
        if str.len(results[i].err) > 0 {
            status = 1
            if !str.eq(util.first_line(results[i].err, 24), results[i].err) {
                eprintln(results[i].label + ": " + results[i].err)
            }
        }
        i += 1
    }
    status
}

test "replay compares baseline vs plugin policy without running tools" {
    let tmp = fs.make_temp_dir("oi_replay_test_")
    defer { let _ = fs.remove_all(tmp) }
    let mock_path = tmp + "/mock.jsonl"
    let plug_path = tmp + "/blocker.js"
    let _ = fs.write_text(plug_path, "oi.on('before_tool', () => ({deny: 'replay block'}));\n")
    let _ = fs.write_text(
        mock_path,
        "{\"tool\":\"read\",\"input\":{\"path\":\"hello.txt\"}}\n{\"text\":\"done\"}\n",
    )
    let _ = fs.write_text(tmp + "/hello.txt", "world\n")

    var env = Dict.new()
    env.set("HOME", tmp)
    env.set("XDG_CONFIG_HOME", tmp + "/cfg")
    env.set("XDG_DATA_HOME", tmp + "/data")
    var cfg = config.defaults(env)
    cfg.cwd = tmp
    cfg.no_save = true
    cfg.mode = config.MODE_YOLO
    cfg.provider = "mock"
    cfg.mock_script = mock_path

    var res = kernel.open(env, cfg)
    assert(res.ok)
    var k = res.kernel
    defer { k.close() }
    let sid = k.new_session()
    let tr = k.prompt(sid, "read hello.txt")
    assert(str.len(tr.err) == 0)

    var p_none = StrVec.new()
    var p_blk = StrVec.new()
    p_blk.push(plug_path)
    let rc = run(mut k, sid, p_none, p_blk, true, false)
    assert(rc == 0)
}
