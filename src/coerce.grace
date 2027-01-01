//! Tool dispatch helpers: schema-guided input coercion, one-line previews,
//! approval unified diffs, envelope serialization, parallel access ordering,
//! and repeated-failure call hashing.

use std.str
use std.fs
use std.enc
use std.crypto
use std.json
use std.json.{JsonDoc}
use std.collections.{Dict}
use util
use json_util
use tools
use search
use web
use shells
use profiles
use diff
use media

const MAX_COERCE_DEPTH: i64 = 16
const MAX_SNAPSHOT: i64 = 16 * 1024 * 1024

pub fn is_deferred_core(name: str) -> bool {
    str.eq(name, "web_fetch") || str.eq(name, "web_search") || str.eq(name, "bash_output") || str.eq(name, "bash_kill")
}

pub fn deferred_core_schema(name: str) -> str {
    if str.eq(name, "web_fetch") { return web.FETCH_SCHEMA }
    if str.eq(name, "web_search") { return web.SEARCH_SCHEMA }
    if str.eq(name, "bash_output") { return shells.OUTPUT_SCHEMA }
    if str.eq(name, "bash_kill") { return shells.KILL_SCHEMA }
    ""
}

/// Fast-path check for built-in tools: skips schema JSON parsing and full input
/// re-serialization whenever no non-string field could possibly hold a stringified value.
pub fn needs_builtin_coerce(name: str, input_json: str) -> bool {
    // write and glob only accept string properties — coercion is always a no-op.
    if str.eq(name, "write") || str.eq(name, "glob") || str.eq(name, "bash_output") || str.eq(name, "bash_kill") {
        return false
    }
    if str.eq(name, "read") {
        return str.find(input_json, "\"offset\"") >= 0 || str.find(input_json, "\"limit\"") >= 0
    }
    if str.eq(name, "edit") {
        return str.find(input_json, "\"replace_all\":\"") >= 0 || str.find(input_json, "\"replace_all\": \"") >= 0
    }
    true
}

pub fn builtin_input_schema(name: str, profs: profiles.ProfileRegistry, subagents_mode: i64, bash_timeout_ms: i64) -> str {
    if str.eq(name, "read") || str.eq(name, "write") || str.eq(name, "edit") || str.eq(name, "bash") {
        let doc = json.parse(tools.core_schemas_json(bash_timeout_ms))
        if doc.is_valid() && doc.root_kind() == json_util.J_ARRAY {
            let end = doc.node_end(0)
            var cur: i64 = 1
            while cur < end {
                if doc.node_kind(cur) == json_util.J_OBJECT && str.eq(doc.obj_get_str(cur, "name"), name) {
                    let si = doc.obj_find(cur, "input_schema")
                    if si >= 0 { return json_util.node_raw(doc, si) }
                }
                cur = doc.node_next(cur)
            }
        }
        return ""
    }
    var def = ""
    if str.eq(name, "grep") { def = search.GREP_SCHEMA }
    else if str.eq(name, "glob") { def = search.GLOB_SCHEMA }
    else if is_deferred_core(name) { def = deferred_core_schema(name) }
    else if str.eq(name, profiles.TOOL_NAME) { def = profs.tool_schema_json(subagents_mode) }
    if str.len(def) == 0 { return "" }
    let doc = json.parse(def)
    if !doc.is_valid() || doc.root_kind() != json_util.J_OBJECT { return "" }
    let si = doc.obj_find(0, "input_schema")
    if si >= 0 && doc.node_kind(si) == json_util.J_OBJECT { return json_util.node_raw(doc, si) }
    ""
}

// ---- Schema-guided input coercion ----------------------------------------------

struct Expected {
    s: bool,
    obj: bool,
    arr: bool,
    bl: bool,
    integer: bool,
    num: bool,
    any: bool,
}

fn empty_exp() -> Expected {
    Expected { s: false, obj: false, arr: false, bl: false, integer: false, num: false, any: false }
}

fn merge_exp(a: Expected, b: Expected) -> Expected {
    Expected {
        s: a.s || b.s,
        obj: a.obj || b.obj,
        arr: a.arr || b.arr,
        bl: a.bl || b.bl,
        integer: a.integer || b.integer,
        num: a.num || b.num,
        any: a.any || b.any,
    }
}

fn add_type_name(mut e: Expected, name: str) -> bool {
    if str.eq(name, "string") { e.s = true }
    else if str.eq(name, "object") { e.obj = true }
    else if str.eq(name, "array") { e.arr = true }
    else if str.eq(name, "boolean") { e.bl = true }
    else if str.eq(name, "integer") { e.integer = true }
    else if str.eq(name, "number") { e.num = true }
    else if str.eq(name, "null") { }
    else { return false }
    true
}

fn can_coerce_str(e: Expected) -> bool {
    if e.s || e.any { return false }
    e.obj || e.arr || e.bl || e.integer || e.num
}

fn matches_kind(e: Expected, k: i64) -> bool {
    if k == json_util.J_OBJECT { return e.obj }
    if k == json_util.J_ARRAY { return e.arr }
    if k == json_util.J_BOOL { return e.bl }
    if k == json_util.J_INT { return e.integer || e.num }
    if k == json_util.J_FLOAT { return e.num }
    false
}

fn unescape_ptr(seg: str) -> str {
    if str.find(seg, "~") < 0 { return util.str_clone(seg) }
    var sb = StringBuilder.with_capacity(str.len(seg))
    let n = str.len(seg)
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(seg, i)
        if c == 126 && i + 1 < n {
            let nxt = str.byte_at(seg, i + 1)
            if nxt == 49 { sb.push_byte(47); i += 2; continue } // ~1 -> /
            if nxt == 48 { sb.push_byte(126); i += 2; continue } // ~0 -> ~
        }
        sb.push_byte(c)
        i += 1
    }
    sb.finish()
}

fn resolve_ref(sdoc: JsonDoc, ref_s: str) -> i64 {
    if !str.starts_with(ref_s, "#/") { return -1 }
    var cur: i64 = 0
    let parts = str.split(str.slice(ref_s, 2, str.len(ref_s)), "/")
    var pi: i64 = 0
    while pi < parts.len() {
        let key = unescape_ptr(parts.get(pi))
        let k = sdoc.node_kind(cur)
        if k == json_util.J_OBJECT {
            cur = sdoc.obj_find(cur, key)
            if cur < 0 { return -1 }
        } else if k == json_util.J_ARRAY {
            let idx = str.parse_i64_or(key, -1)
            if idx < 0 { return -1 }
            let end = sdoc.node_end(cur)
            var el = cur + 1
            var pos: i64 = 0
            var found: i64 = -1
            while el < end {
                if pos == idx { found = el; break }
                pos += 1
                el = sdoc.node_next(el)
            }
            if found < 0 { return -1 }
            cur = found
        } else {
            return -1
        }
        pi += 1
    }
    cur
}

fn deref_schema(sdoc: JsonDoc, idx_in: i64) -> i64 {
    var cur = idx_in
    var hops: i64 = 0
    while hops < 8 {
        if cur < 0 || sdoc.node_kind(cur) != json_util.J_OBJECT { return cur }
        let r = sdoc.obj_get_str(cur, "\$ref")
        if str.len(r) == 0 { return cur }
        cur = resolve_ref(sdoc, r)
        if cur < 0 { return -1 }
        hops += 1
    }
    -1
}

fn expected_types(sdoc: JsonDoc, idx_in: i64, depth: i64) -> Expected {
    if depth >= MAX_COERCE_DEPTH { var e = empty_exp(); e.any = true; return e }
    let idx = deref_schema(sdoc, idx_in)
    if idx < 0 || sdoc.node_kind(idx) != json_util.J_OBJECT {
        var e = empty_exp(); e.any = true; return e
    }
    var exp = empty_exp()
    let ti = sdoc.obj_find(idx, "type")
    if ti >= 0 {
        let tk = sdoc.node_kind(ti)
        if tk == json_util.J_STRING {
            if !add_type_name(mut exp, sdoc.node_str(ti)) { exp.any = true }
            return exp
        }
        if tk == json_util.J_ARRAY {
            if sdoc.node_len(ti) == 0 { exp.any = true; return exp }
            let end = sdoc.node_end(ti)
            var cur = ti + 1
            while cur < end {
                if sdoc.node_kind(cur) == json_util.J_STRING {
                    if !add_type_name(mut exp, sdoc.node_str(cur)) { exp.any = true }
                } else {
                    exp.any = true
                }
                cur = sdoc.node_next(cur)
            }
            return exp
        }
        exp.any = true
        return exp
    }

    var constrained = false
    let ci = sdoc.obj_find(idx, "const")
    if ci >= 0 {
        constrained = true
        if sdoc.node_kind(ci) == json_util.J_STRING { exp.s = true }
    }
    let ei = sdoc.obj_find(idx, "enum")
    if ei >= 0 && sdoc.node_kind(ei) == json_util.J_ARRAY && sdoc.node_len(ei) > 0 {
        constrained = true
        let end = sdoc.node_end(ei)
        var cur = ei + 1
        while cur < end {
            if sdoc.node_kind(cur) == json_util.J_STRING { exp.s = true }
            cur = sdoc.node_next(cur)
        }
    }
    let ukeys = str.split("anyOf,oneOf", ",")
    var ui: i64 = 0
    while ui < ukeys.len() {
        let bi = sdoc.obj_find(idx, ukeys.get(ui))
        if bi >= 0 && sdoc.node_kind(bi) == json_util.J_ARRAY && sdoc.node_len(bi) > 0 {
            constrained = true
            let end = sdoc.node_end(bi)
            var cur = bi + 1
            while cur < end {
                exp = merge_exp(exp, expected_types(sdoc, cur, depth + 1))
                cur = sdoc.node_next(cur)
            }
        }
        ui += 1
    }
    let ai = sdoc.obj_find(idx, "allOf")
    if ai >= 0 && sdoc.node_kind(ai) == json_util.J_ARRAY && sdoc.node_len(ai) > 0 {
        var any_c = false
        let end = sdoc.node_end(ai)
        var cur = ai + 1
        while cur < end {
            let b = expected_types(sdoc, cur, depth + 1)
            if !b.any { any_c = true; exp = merge_exp(exp, b) }
            else if b.s { exp.s = true }
            cur = sdoc.node_next(cur)
        }
        if any_c { constrained = true }
    }
    if !constrained {
        let pi = sdoc.obj_find(idx, "properties")
        if pi >= 0 && sdoc.node_kind(pi) == json_util.J_OBJECT { exp.obj = true; constrained = true }
        let api = sdoc.obj_find(idx, "additionalProperties")
        if api >= 0 && sdoc.node_kind(api) == json_util.J_OBJECT { exp.obj = true; constrained = true }
        let iti = sdoc.obj_find(idx, "items")
        if iti >= 0 && (sdoc.node_kind(iti) == json_util.J_OBJECT || sdoc.node_kind(iti) == json_util.J_ARRAY) { exp.arr = true; constrained = true }
        let pfi = sdoc.obj_find(idx, "prefixItems")
        if pfi >= 0 && sdoc.node_kind(pfi) == json_util.J_ARRAY { exp.arr = true; constrained = true }
    }
    if !constrained { exp.any = true }
    exp
}

pub struct CoerceResult {
    pub json_str: str,
    pub changed: bool,
}

fn try_parse_coerced(raw: str, exp: Expected) -> CoerceResult {
    let s = util.trim_space(raw)
    let n = str.len(s)
    if n == 0 { return CoerceResult { json_str: "", changed: false } }
    if exp.bl {
        if str.eq(s, "true") { return CoerceResult { json_str: "true", changed: true } }
        if str.eq(s, "false") { return CoerceResult { json_str: "false", changed: true } }
    }
    let b0 = str.byte_at(s, 0)
    let bl = str.byte_at(s, n - 1)
    let plausible = (exp.obj && n >= 2 && b0 == 123 && bl == 125) ||
                    (exp.arr && n >= 2 && b0 == 91 && bl == 93) ||
                    ((exp.integer || exp.num) && (b0 == 45 || util.is_ascii_digit(b0)))
    if !plausible { return CoerceResult { json_str: "", changed: false } }
    let pdoc = json.parse(s)
    if !pdoc.is_valid() { return CoerceResult { json_str: "", changed: false } }
    if matches_kind(exp, pdoc.root_kind()) {
        return CoerceResult { json_str: json_util.node_raw(pdoc, 0), changed: true }
    }
    CoerceResult { json_str: "", changed: false }
}

fn coerce_value(sdoc: JsonDoc, s_idx: i64, vdoc: JsonDoc, v_idx: i64, depth: i64) -> CoerceResult {
    if depth >= MAX_COERCE_DEPTH {
        return CoerceResult { json_str: json_util.node_raw(vdoc, v_idx), changed: false }
    }
    let vk = vdoc.node_kind(v_idx)
    if vk == json_util.J_STRING {
        let exp = expected_types(sdoc, s_idx, depth)
        if can_coerce_str(exp) {
            let parsed = try_parse_coerced(vdoc.node_str(v_idx), exp)
            if parsed.changed {
                // Recurse into newly parsed object/array to coerce nested stringified fields
                let ndoc = json.parse(parsed.json_str)
                if ndoc.is_valid() && (ndoc.root_kind() == json_util.J_OBJECT || ndoc.root_kind() == json_util.J_ARRAY) {
                    let sub = coerce_children(sdoc, s_idx, ndoc, 0, depth)
                    return CoerceResult { json_str: sub.json_str, changed: true }
                }
                return parsed
            }
        }
        return CoerceResult { json_str: json_util.node_raw(vdoc, v_idx), changed: false }
    }
    if vk == json_util.J_OBJECT || vk == json_util.J_ARRAY {
        return coerce_children(sdoc, s_idx, vdoc, v_idx, depth)
    }
    CoerceResult { json_str: json_util.node_raw(vdoc, v_idx), changed: false }
}

fn coerce_children(sdoc: JsonDoc, s_idx_in: i64, vdoc: JsonDoc, v_idx: i64, depth: i64) -> CoerceResult {
    if depth >= MAX_COERCE_DEPTH {
        return CoerceResult { json_str: json_util.node_raw(vdoc, v_idx), changed: false }
    }
    let s_idx = deref_schema(sdoc, s_idx_in)
    if s_idx < 0 || sdoc.node_kind(s_idx) != json_util.J_OBJECT {
        return CoerceResult { json_str: json_util.node_raw(vdoc, v_idx), changed: false }
    }
    var cur_json = json_util.node_raw(vdoc, v_idx)
    var changed = false
    let vk = vdoc.node_kind(v_idx)

    if vk == json_util.J_OBJECT {
        let props_i = sdoc.obj_find(s_idx, "properties")
        let has_props = props_i >= 0 && sdoc.node_kind(props_i) == json_util.J_OBJECT
        let add_i = sdoc.obj_find(s_idx, "additionalProperties")
        let has_add = add_i >= 0 && sdoc.node_kind(add_i) == json_util.J_OBJECT
        if has_props || has_add {
            var sb = StringBuilder.new()
            sb.push_byte(123)
            let end = vdoc.node_end(v_idx)
            var cur = v_idx + 1
            var first = true
            while cur < end {
                let key = vdoc.node_str(cur)
                let vi = vdoc.node_next(cur)
                if !first { sb.push_byte(44) }
                first = false
                json_util.push_quoted(mut sb, key)
                sb.push_byte(58)
                var ps: i64 = -1
                if has_props { ps = sdoc.obj_find(props_i, key) }
                if ps < 0 && has_add { ps = add_i }
                if ps >= 0 {
                    let sub = coerce_value(sdoc, ps, vdoc, vi, depth + 1)
                    if sub.changed { changed = true }
                    sb.push_str(sub.json_str)
                } else {
                    json_util.write_node(vdoc, vi, mut sb)
                }
                cur = vdoc.node_next(vi)
            }
            sb.push_byte(125)
            if changed { cur_json = sb.finish() }
        }
    } else if vk == json_util.J_ARRAY {
        let pf_i = sdoc.obj_find(s_idx, "prefixItems")
        let has_pf = pf_i >= 0 && sdoc.node_kind(pf_i) == json_util.J_ARRAY
        let it_i = sdoc.obj_find(s_idx, "items")
        if has_pf || it_i >= 0 {
            var sb = StringBuilder.new()
            sb.push_byte(91)
            let end = vdoc.node_end(v_idx)
            var cur = v_idx + 1
            var idx: i64 = 0
            while cur < end {
                if idx > 0 { sb.push_byte(44) }
                var is_idx: i64 = -1
                if has_pf {
                    let pe = sdoc.node_end(pf_i)
                    var pc = pf_i + 1
                    var pp: i64 = 0
                    while pc < pe {
                        if pp == idx { is_idx = pc; break }
                        pp += 1
                        pc = sdoc.node_next(pc)
                    }
                }
                if is_idx < 0 && it_i >= 0 {
                    let ik = sdoc.node_kind(it_i)
                    if ik == json_util.J_OBJECT {
                        is_idx = it_i
                    } else if ik == json_util.J_ARRAY {
                        let ie = sdoc.node_end(it_i)
                        var ic = it_i + 1
                        var ip: i64 = 0
                        while ic < ie {
                            if ip == idx { is_idx = ic; break }
                            ip += 1
                            ic = sdoc.node_next(ic)
                        }
                    }
                }
                if is_idx >= 0 {
                    let sub = coerce_value(sdoc, is_idx, vdoc, cur, depth + 1)
                    if sub.changed { changed = true }
                    sb.push_str(sub.json_str)
                } else {
                    json_util.write_node(vdoc, cur, mut sb)
                }
                idx += 1
                cur = vdoc.node_next(cur)
            }
            sb.push_byte(93)
            if changed { cur_json = sb.finish() }
        }
    } else {
        return CoerceResult { json_str: cur_json, changed: false }
    }

    // allOf
    let all_i = sdoc.obj_find(s_idx, "allOf")
    if all_i >= 0 && sdoc.node_kind(all_i) == json_util.J_ARRAY {
        let end = sdoc.node_end(all_i)
        var cur = all_i + 1
        while cur < end {
            let cdoc = json.parse(cur_json)
            if cdoc.is_valid() {
                let sub = coerce_children(sdoc, cur, cdoc, 0, depth + 1)
                if sub.changed { cur_json = sub.json_str; changed = true }
            }
            cur = sdoc.node_next(cur)
        }
    }

    // anyOf / oneOf
    let ukeys = str.split("anyOf,oneOf", ",")
    var ui: i64 = 0
    while ui < ukeys.len() {
        let bi = sdoc.obj_find(s_idx, ukeys.get(ui))
        if bi >= 0 && sdoc.node_kind(bi) == json_util.J_ARRAY {
            var match_idx: i64 = -1
            var count: i64 = 0
            let end = sdoc.node_end(bi)
            var cur = bi + 1
            while cur < end {
                let exp = expected_types(sdoc, cur, depth + 1)
                let compat = (vk == json_util.J_OBJECT && exp.obj) || (vk == json_util.J_ARRAY && exp.arr)
                if compat { match_idx = cur; count += 1 }
                cur = sdoc.node_next(cur)
            }
            if count == 1 && match_idx >= 0 {
                let cdoc = json.parse(cur_json)
                if cdoc.is_valid() {
                    let sub = coerce_children(sdoc, match_idx, cdoc, 0, depth + 1)
                    if sub.changed { cur_json = sub.json_str; changed = true }
                }
            }
        }
        ui += 1
    }

    CoerceResult { json_str: cur_json, changed: changed }
}

pub fn coerce_input(schema_json: str, input_json: str) -> CoerceResult {
    if str.len(schema_json) == 0 || str.len(input_json) == 0 {
        return CoerceResult { json_str: util.str_clone(input_json), changed: false }
    }
    let sdoc = json.parse(schema_json)
    let vdoc = json.parse(input_json)
    if !sdoc.is_valid() || sdoc.root_kind() != json_util.J_OBJECT || !vdoc.is_valid() || vdoc.root_kind() != json_util.J_OBJECT {
        return CoerceResult { json_str: util.str_clone(input_json), changed: false }
    }
    coerce_children(sdoc, 0, vdoc, 0, 0)
}

// ---- Tool preview, approval diff, envelope, access ordering --------------------

pub fn preview(name: str, input_json: str) -> str {
    let doc = json.parse(input_json)
    let ok = doc.is_valid() && doc.root_kind() == json_util.J_OBJECT
    if str.eq(name, "read") || str.eq(name, "write") || str.eq(name, "edit") {
        return if ok { doc.obj_get_str(0, "path") } else { "" }
    }
    if str.eq(name, "bash") {
        return if ok { util.first_line(doc.obj_get_str(0, "command"), 200) } else { "" }
    }
    if str.eq(name, "grep") {
        if !ok { return "" }
        let pat = doc.obj_get_str(0, "pattern")
        let p = doc.obj_get_str(0, "path")
        return if str.len(p) > 0 { pat + " in " + p } else { pat }
    }
    if str.eq(name, "glob") { return if ok { doc.obj_get_str(0, "pattern") } else { "" } }
    if str.eq(name, "web_fetch") { return if ok { doc.obj_get_str(0, "url") } else { "" } }
    if str.eq(name, "web_search") { return if ok { doc.obj_get_str(0, "query") } else { "" } }
    if str.eq(name, "bash_output") || str.eq(name, "bash_kill") { return if ok { doc.obj_get_str(0, "id") } else { "" } }
    if str.eq(name, "codemode") { return if ok { util.first_line(doc.obj_get_str(0, "code"), 200) } else { "" } }
    if str.eq(name, "tool_search") { return if ok { doc.obj_get_str(0, "query") } else { "" } }
    if str.eq(name, profiles.TOOL_NAME) {
        if !ok { return "" }
        let to = doc.obj_get_str(0, "to")
        if str.len(to) > 0 {
            let stop = json_util.obj_bool_or(doc, 0, "stop", false)
            return "\u{2192} " + to + (if stop { " (stop)" } else { "" })
        }
        let ty = json_util.obj_str_or(doc, 0, "type", "general")
        let bg = if json_util.obj_bool_or(doc, 0, "background", false) { " (background)" } else { "" }
        let d0 = doc.obj_get_str(0, "description")
        let d = if str.len(d0) > 0 { d0 } else { util.first_line(doc.obj_get_str(0, "task"), 80) }
        return ty + bg + " \u{00B7} " + d
    }
    util.first_line(input_json, 200)
}

pub fn approval_diff(env: Dict, cwd: str, name: str, input_json: str) -> str with fs.Read {
    let doc = json.parse(input_json)
    if !doc.is_valid() || doc.root_kind() != json_util.J_OBJECT { return "" }
    let p = doc.obj_get_str(0, "path")
    if str.len(p) == 0 { return "" }
    let abs = util.canonical_path(env, cwd, p)
    let existed = fs.exists(abs) && !fs.is_dir(abs)
    if existed && fs.file_size(abs) > (8 << 20) { return "" }
    let old = if existed { fs.read_text(abs) } else { "" }
    var new_s = ""
    if str.eq(name, "write") {
        new_s = doc.obj_get_str(0, "content")
    } else {
        if !existed { return "" }
        let ed = tools.apply_edit(old, doc.obj_get_str(0, "old_string"), doc.obj_get_str(0, "new_string"), json_util.obj_bool_or(doc, 0, "replace_all", false))
        if ed.status != tools.EDIT_OK { return "" }
        new_s = ed.text
    }
    let u = diff.unified(old, new_s, diff.DiffOptions { context: 3, max_lines: 400, path: util.rel_to_cwd(cwd, abs), old_exists: existed, new_exists: true })
    // Strip control sequences so file content can't inject terminal escapes
    let n = str.len(u.text)
    var sb = StringBuilder.with_capacity(n)
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(u.text, i)
        if (c < 0x20 && c != 10 && c != 9) || c == 0x7F { sb.push_byte(63) } else { sb.push_byte(c) }
        i += 1
    }
    sb.finish()
}

/// Serializes a `tools.ToolOutput` into the dispatch JSON envelope (`{"content","images"?,"attachments"?,"change"?}`).
pub fn envelope_result(out: tools.ToolOutput) -> str {
    var sb = StringBuilder.with_capacity(str.len(out.content) + 64)
    sb.push_str("{\"content\":")
    json_util.push_quoted(mut sb, out.content)
    if out.images.len() > 0 {
        sb.push_str(",\"images\":[")
        var i: i64 = 0
        while i < out.images.len() {
            if i > 0 { sb.push_byte(44) }
            sb.push_str("{\"media_type\":")
            json_util.push_quoted(mut sb, out.images[i].media_type)
            sb.push_str(",\"data\":")
            json_util.push_quoted(mut sb, out.images[i].data)
            sb.push_byte(125)
            i += 1
        }
        sb.push_byte(93)
    }
    if out.attachments.len() > 0 {
        sb.push_str(",\"attachments\":[")
        var i: i64 = 0
        while i < out.attachments.len() {
            if i > 0 { sb.push_byte(44) }
            sb.push_str("{\"media_type\":")
            json_util.push_quoted(mut sb, out.attachments[i].media_type)
            sb.push_str(",\"data\":")
            json_util.push_quoted(mut sb, out.attachments[i].data)
            if str.len(out.attachments[i].name) > 0 {
                sb.push_str(",\"name\":")
                json_util.push_quoted(mut sb, out.attachments[i].name)
            }
            sb.push_byte(125)
            i += 1
        }
        sb.push_byte(93)
    }
    if out.change.valid {
        let small = str.len(out.change.after) <= MAX_SNAPSHOT && (!out.change.had_before || str.len(out.change.before) <= MAX_SNAPSHOT)
        sb.push_str(",\"change\":{\"path\":")
        json_util.push_quoted(mut sb, out.change.path)
        if small {
            if out.change.had_before {
                sb.push_str(",\"before\":")
                json_util.push_quoted(mut sb, enc.base64_encode_str(out.change.before))
            }
            sb.push_str(",\"after\":")
            json_util.push_quoted(mut sb, enc.base64_encode_str(out.change.after))
        } else {
            sb.push_str(",\"too_large\":true")
        }
        sb.push_byte(125)
    }
    sb.push_byte(125)
    sb.finish()
}

// ---- Parallel tool call access ordering ----------------------------------------

pub const ACC_NONE: i64  = 0
pub const ACC_READ: i64  = 1
pub const ACC_WRITE: i64 = 2
pub const ACC_SCAN: i64  = 3
pub const ACC_SHELL: i64 = 4

pub struct Access {
    pub kind: i64,
    pub path: str,
}

fn acc_touches(a: Access, p: str) -> bool {
    if a.kind == ACC_NONE { return false }
    if a.kind == ACC_READ || a.kind == ACC_WRITE { return str.eq(a.path, p) }
    true
}

pub fn access_conflicts(x: Access, y: Access) -> bool {
    if x.kind == ACC_WRITE { return acc_touches(y, x.path) }
    if y.kind == ACC_WRITE { return acc_touches(x, y.path) }
    false
}

pub fn access_of(env: Dict, cwd: str, name: str, input_json: str) -> Access with fs.Read {
    if str.eq(name, "read") || str.eq(name, "write") || str.eq(name, "edit") {
        let doc = json.parse(input_json)
        let p = if doc.is_valid() && doc.root_kind() == json_util.J_OBJECT { doc.obj_get_str(0, "path") } else { "" }
        let canon = if str.len(p) > 0 { util.canonical_path(env, cwd, p) } else { "" }
        return Access { kind: if str.eq(name, "read") { ACC_READ } else { ACC_WRITE }, path: canon }
    }
    if str.eq(name, "grep") || str.eq(name, "glob") { return Access { kind: ACC_SCAN, path: "" } }
    if str.eq(name, "bash") || str.eq(name, "codemode") || str.eq(name, profiles.TOOL_NAME) {
        return Access { kind: ACC_SHELL, path: "" }
    }
    Access { kind: ACC_NONE, path: "" }
}

/// Deterministic signature for repeated-failure tracking (name + canonicalized JSON).
pub fn tool_call_key(name: str, input_json: str) -> str {
    let norm = json_util.pretty(input_json)
    crypto.sha256_str(name + "\n" + norm)
}

test "coerce_input bash, nested \$ref, unions, malformed, and access conflicts" {
    let profs = profiles.ProfileRegistry.new()
    let bash_s = builtin_input_schema("bash", profs, 0, 120000)
    let r1 = coerce_input(bash_s, "{\"command\":\"echo '[\\\"/tmp/not-touched\\\"]'\",\"write_paths\":\"[\\\"/tmp/out\\\",\\\"/var/tmp\\\"]\",\"run_in_background\":\"true\",\"timeout_ms\":\"5000\"}")
    assert(r1.changed)
    let d1 = json.parse(r1.json_str)
    assert(str.eq(d1.obj_get_str(0, "command"), "echo '[\"/tmp/not-touched\"]'"))
    assert(json_util.obj_bool_or(d1, 0, "run_in_background", false))
    assert(json_util.obj_i64_or(d1, 0, "timeout_ms", 0) == 5000)
    let wp = json_util.arr_strings(d1, d1.obj_find(0, "write_paths"))
    assert(wp.len() == 2 && str.eq(wp.get(0), "/tmp/out"))

    // Write schema keeps stringified JSON in content untouched
    let write_s = builtin_input_schema("write", profs, 0, 120000)
    let r2 = coerce_input(write_s, "{\"path\":\"cfg.json\",\"content\":\"{\\\"a\\\":[1,2],\\\"ok\\\":true}\"}")
    assert(!r2.changed)

    // Nested $ref + additionalProperties + union
    let nested_s = "{\"type\":\"object\",\"\$defs\":{\"Filter\":{\"type\":\"object\",\"properties\":{\"status\":{\"type\":\"string\"},\"tags\":{\"type\":\"array\",\"items\":{\"type\":\"string\"}},\"limit\":{\"type\":\"integer\"}}},\"Loop\":{\"\$ref\":\"#/\$defs/Loop\"}},\"properties\":{\"filter\":{\"\$ref\":\"#/\$defs/Filter\"},\"str_or_obj\":{\"type\":[\"object\",\"string\"]},\"cycle\":{\"\$ref\":\"#/\$defs/Loop\"}}}"
    let r3 = coerce_input(nested_s, "{\"filter\":\"{\\\"status\\\":\\\"open\\\",\\\"tags\\\":\\\"[\\\\\\\"bug\\\\\\\"]\\\",\\\"limit\\\":\\\"25\\\"}\",\"str_or_obj\":\"{\\\"keep\\\":\\\"s\\\"}\",\"cycle\":\"{\\\"a\\\":1}\"}")
    assert(r3.changed)
    let d3 = json.parse(r3.json_str)
    let fi = d3.obj_find(0, "filter")
    assert(d3.node_kind(fi) == json_util.J_OBJECT && json_util.obj_i64_or(d3, fi, "limit", 0) == 25)
    assert(d3.node_kind(d3.obj_find(0, "str_or_obj")) == json_util.J_STRING)
    assert(d3.node_kind(d3.obj_find(0, "cycle")) == json_util.J_STRING)

    // Access ordering conflicts
    let w = Access { kind: ACC_WRITE, path: "/w/a.txt" }
    assert(access_conflicts(w, Access { kind: ACC_READ, path: "/w/a.txt" }))
    assert(access_conflicts(w, Access { kind: ACC_SCAN, path: "" }))
    assert(!access_conflicts(w, Access { kind: ACC_WRITE, path: "/w/b.txt" }))
    assert(!access_conflicts(Access { kind: ACC_SHELL, path: "" }, Access { kind: ACC_SHELL, path: "" }))
}
