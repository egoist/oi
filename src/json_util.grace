//! High-performance JSON helpers built on Grace's flat-tape `std.json`.
//!
//! Instead of heap-allocating a DOM hash map per JSON object, `oi` carries
//! canonical compact JSON strings (`str`) and navigates them directly via
//! flat-tape `JsonDoc` + streaming `JsonBuilder`.

use std.str
use std.json
use std.json.{JsonDoc, JsonBuilder}
use std.collections.{Dict}

pub const J_NULL: i64   = 0
pub const J_BOOL: i64   = 1
pub const J_INT: i64    = 2
pub const J_FLOAT: i64  = 3
pub const J_STRING: i64 = 4
pub const J_ARRAY: i64  = 5
pub const J_OBJECT: i64 = 6

/// Escapes `s` as an RFC 8259 JSON string literal including surrounding `"..."`.
pub fn quote(s: str) -> str {
    var sb = StringBuilder.with_capacity(str.len(s) + 8)
    push_quoted(mut sb, s)
    sb.finish()
}

/// Appends RFC 8259 JSON-escaped string `"..."` into `sb` using chunked clean-span copies.
pub fn push_quoted(mut sb: StringBuilder, s: str) {
    sb.push_byte(34)
    let n = str.len(s)
    var i: i64 = 0
    var start: i64 = 0
    while i < n {
        let c = str.byte_at(s, i)
        if c >= 32 && c != 34 && c != 92 {
            i += 1
            continue
        }
        if i > start { sb.push_str(str.slice(s, start, i)) }
        if c == 34 { sb.push_str("\\\"") }
        else if c == 92 { sb.push_str("\\\\") }
        else if c == 10 { sb.push_str("\\n") }
        else if c == 13 { sb.push_str("\\r") }
        else if c == 9 { sb.push_str("\\t") }
        else if c == 8 { sb.push_str("\\b") }
        else if c == 12 { sb.push_str("\\f") }
        else {
            let hex = "0123456789abcdef"
            sb.push_str("\\u00")
            sb.push_byte(str.byte_at(hex, (c >> 4) & 15))
            sb.push_byte(str.byte_at(hex, c & 15))
        }
        i += 1
        start = i
    }
    if start == 0 {
        if n > 0 { sb.push_str(s) }
    } else if start < n {
        sb.push_str(str.slice(s, start, n))
    }
    sb.push_byte(34)
}

/// Serializes any tape node `idx` of `doc` back to canonical compact JSON.
pub fn write_node(doc: JsonDoc, idx: i64, mut sb: StringBuilder) {
    if idx < 0 {
        sb.push_str("null")
        return
    }
    let k = doc.node_kind(idx)
    if k == J_NULL {
        sb.push_str("null")
    } else if k == J_BOOL {
        sb.push_str(if doc.node_bool(idx) { "true" } else { "false" })
    } else if k == J_INT {
        sb.push_i64(doc.node_i64(idx))
    } else if k == J_FLOAT {
        json.write_f64(mut sb, doc.node_f64(idx))
    } else if k == J_STRING {
        push_quoted(mut sb, doc.node_str(idx))
    } else if k == J_ARRAY {
        sb.push_byte(91) // [
        let end = doc.node_end(idx)
        var cur = idx + 1
        var first = true
        while cur < end {
            if !first { sb.push_byte(44) }
            first = false
            write_node(doc, cur, mut sb)
            cur = doc.node_next(cur)
        }
        sb.push_byte(93) // ]
    } else if k == J_OBJECT {
        sb.push_byte(123) // {
        let end = doc.node_end(idx)
        var cur = idx + 1
        var first = true
        while cur < end {
            if !first { sb.push_byte(44) }
            first = false
            push_quoted(mut sb, doc.node_str(cur))
            sb.push_byte(58) // :
            let val_idx = doc.node_next(cur)
            write_node(doc, val_idx, mut sb)
            cur = doc.node_next(val_idx)
        }
        sb.push_byte(125) // }
    } else {
        sb.push_str("null")
    }
}

/// Serializes any tape node `idx` of `doc` as a compact JSON string.
pub fn node_raw(doc: JsonDoc, idx: i64) -> str {
    var sb = StringBuilder.new()
    write_node(doc, idx, mut sb)
    sb.finish()
}

/// Returns numeric value (both int and float) of tape node `idx` as `f64`.
pub fn node_num(doc: JsonDoc, idx: i64) -> f64 {
    if idx < 0 { return 0.0 }
    let k = doc.node_kind(idx)
    if k == J_FLOAT { return doc.node_f64(idx) }
    if k == J_INT { return doc.node_i64(idx) as f64 }
    0.0
}

/// Returns string value for `key` in object at `obj_idx`, or `default_val` if absent/not string.
pub fn obj_str_or(doc: JsonDoc, obj_idx: i64, key: str, default_val: str) -> str {
    let idx = doc.obj_find(obj_idx, key)
    if idx < 0 || doc.node_kind(idx) != J_STRING { return str.slice(default_val, 0, str.len(default_val)) }
    doc.node_str(idx)
}

/// Returns i64 value for `key` in object at `obj_idx`, or `default_val` if absent/not int.
pub fn obj_i64_or(doc: JsonDoc, obj_idx: i64, key: str, default_val: i64) -> i64 {
    let idx = doc.obj_find(obj_idx, key)
    if idx < 0 { return default_val }
    let k = doc.node_kind(idx)
    if k == J_INT { return doc.node_i64(idx) }
    if k == J_FLOAT { return doc.node_f64(idx) as i64 }
    default_val
}

/// Returns f64 value for `key` in object at `obj_idx`, or `default_val` if absent/not numeric.
pub fn obj_f64_or(doc: JsonDoc, obj_idx: i64, key: str, default_val: f64) -> f64 {
    let idx = doc.obj_find(obj_idx, key)
    if idx < 0 { return default_val }
    let k = doc.node_kind(idx)
    if k == J_FLOAT { return doc.node_f64(idx) }
    if k == J_INT { return doc.node_i64(idx) as f64 }
    default_val
}

/// Returns bool value for `key` in object at `obj_idx`, or `default_val` if absent/not bool.
pub fn obj_bool_or(doc: JsonDoc, obj_idx: i64, key: str, default_val: bool) -> bool {
    let idx = doc.obj_find(obj_idx, key)
    if idx < 0 || doc.node_kind(idx) != J_BOOL { return default_val }
    doc.node_bool(idx)
}

/// Returns all keys of the JSON object at `obj_idx` in tape order.
pub fn obj_keys(doc: JsonDoc, obj_idx: i64) -> StrVec {
    var out = StrVec.new()
    if obj_idx < 0 || doc.node_kind(obj_idx) != J_OBJECT { return out }
    let end = doc.node_end(obj_idx)
    var cur = obj_idx + 1
    while cur < end {
        out.push(doc.node_str(cur))
        let val_idx = doc.node_next(cur)
        cur = doc.node_next(val_idx)
    }
    out
}

/// Returns all string elements of the JSON array at `arr_idx`.
pub fn arr_strings(doc: JsonDoc, arr_idx: i64) -> StrVec {
    var out = StrVec.new()
    if arr_idx < 0 || doc.node_kind(arr_idx) != J_ARRAY { return out }
    let end = doc.node_end(arr_idx)
    var cur = arr_idx + 1
    while cur < end {
        if doc.node_kind(cur) == J_STRING {
            out.push(doc.node_str(cur))
        }
        cur = doc.node_next(cur)
    }
    out
}

/// Returns raw JSON elements of the JSON array at `arr_idx`.
pub fn arr_raw_items(doc: JsonDoc, arr_idx: i64) -> StrVec {
    var out = StrVec.new()
    if arr_idx < 0 || doc.node_kind(arr_idx) != J_ARRAY { return out }
    let end = doc.node_end(arr_idx)
    var cur = arr_idx + 1
    while cur < end {
        out.push(node_raw(doc, cur))
        cur = doc.node_next(cur)
    }
    out
}

/// True if the object at `obj_idx` has any top-level key starting with `_`.
pub fn has_private(doc: JsonDoc, obj_idx: i64) -> bool {
    if obj_idx < 0 || doc.node_kind(obj_idx) != J_OBJECT { return false }
    let end = doc.node_end(obj_idx)
    var cur = obj_idx + 1
    while cur < end {
        let k = doc.node_str(cur)
        if str.starts_with(k, "_") { return true }
        let val_idx = doc.node_next(cur)
        cur = doc.node_next(val_idx)
    }
    false
}

/// Serializes object at `obj_idx` omitting top-level keys starting with `_`.
pub fn without_private(doc: JsonDoc, obj_idx: i64) -> str {
    if obj_idx < 0 || doc.node_kind(obj_idx) != J_OBJECT { return node_raw(doc, obj_idx) }
    var sb = StringBuilder.new()
    sb.push_byte(123)
    let end = doc.node_end(obj_idx)
    var cur = obj_idx + 1
    var first = true
    while cur < end {
        let k = doc.node_str(cur)
        let val_idx = doc.node_next(cur)
        if !str.starts_with(k, "_") {
            if !first { sb.push_byte(44) }
            first = false
            push_quoted(mut sb, k)
            sb.push_byte(58)
            write_node(doc, val_idx, mut sb)
        }
        cur = doc.node_next(val_idx)
    }
    sb.push_byte(125)
    sb.finish()
}

/// Shallow-merges two JSON objects (`overlay` keys overwrite `base` keys).
pub fn obj_merge(base_json: str, overlay_json: str) -> str {
    var keys = StrVec.new()
    var vals = Dict.new()
    let d1 = json.parse(base_json)
    if d1.is_valid() && d1.root_kind() == J_OBJECT {
        let end = d1.node_end(0)
        var cur: i64 = 1
        while cur < end {
            let k = d1.node_str(cur)
            let vi = d1.node_next(cur)
            if !vals.contains(k) { keys.push(k) }
            vals.set(k, node_raw(d1, vi))
            cur = d1.node_next(vi)
        }
    }
    let d2 = json.parse(overlay_json)
    if d2.is_valid() && d2.root_kind() == J_OBJECT {
        let end = d2.node_end(0)
        var cur: i64 = 1
        while cur < end {
            let k = d2.node_str(cur)
            let vi = d2.node_next(cur)
            if !vals.contains(k) { keys.push(k) }
            vals.set(k, node_raw(d2, vi))
            cur = d2.node_next(vi)
        }
    }
    var sb = StringBuilder.new()
    sb.push_byte(123)
    var i: i64 = 0
    while i < keys.len() {
        let k = keys.get(i)
        if i > 0 { sb.push_byte(44) }
        push_quoted(mut sb, k)
        sb.push_byte(58)
        sb.push_str(vals.get(k))
        i += 1
    }
    sb.push_byte(125)
    sb.finish()
}

/// Sets or replaces a single top-level key `key` in a JSON object string with `val_raw`.
pub fn obj_set_raw(obj_json: str, key: str, val_raw: str) -> str {
    var keys = StrVec.new()
    var vals = Dict.new()
    let d = json.parse(obj_json)
    if d.is_valid() && d.root_kind() == J_OBJECT {
        let end = d.node_end(0)
        var cur: i64 = 1
        while cur < end {
            let k = d.node_str(cur)
            let vi = d.node_next(cur)
            if !vals.contains(k) { keys.push(k) }
            vals.set(k, node_raw(d, vi))
            cur = d.node_next(vi)
        }
    }
    if !vals.contains(key) { keys.push(key) }
    vals.set(key, val_raw)
    var sb = StringBuilder.new()
    sb.push_byte(123)
    var i: i64 = 0
    while i < keys.len() {
        let k = keys.get(i)
        if i > 0 { sb.push_byte(44) }
        push_quoted(mut sb, k)
        sb.push_byte(58)
        sb.push_str(vals.get(k))
        i += 1
    }
    sb.push_byte(125)
    sb.finish()
}

/// Pretty-prints a JSON document with 2-space indentation and sorted object keys.
pub fn pretty(raw_json: str) -> str {
    let doc = json.parse(raw_json)
    if !doc.is_valid() { return str.slice(raw_json, 0, str.len(raw_json)) }
    var sb = StringBuilder.new()
    write_pretty(doc, 0, 0, mut sb)
    sb.finish()
}

fn push_indent(mut sb: StringBuilder, depth: i64) {
    var i: i64 = 0
    while i < depth {
        sb.push_str("  ")
        i += 1
    }
}

fn write_pretty(doc: JsonDoc, idx: i64, depth: i64, mut sb: StringBuilder) {
    let k = doc.node_kind(idx)
    if k == J_OBJECT {
        let cnt = doc.node_len(idx)
        if cnt == 0 { sb.push_str("{}"); return }
        var keys = StrVec.new()
        var map = Dict.new()
        let end = doc.node_end(idx)
        var cur = idx + 1
        while cur < end {
            let kn = doc.node_str(cur)
            let vi = doc.node_next(cur)
            if !map.contains(kn) { keys.push(kn) }
            map.set(kn, str.from_i64(vi))
            cur = doc.node_next(vi)
        }
        // Sort keys lexicographically
        let n = keys.len()
        var a: i64 = 1
        while a < n {
            let key = keys.get(a)
            var b = a - 1
            while b >= 0 && str.cmp(keys.get(b), key) > 0 {
                keys.set(b + 1, keys.get(b))
                b -= 1
            }
            keys.set(b + 1, key)
            a += 1
        }
        sb.push_str("{\n")
        var i: i64 = 0
        while i < n {
            if i > 0 { sb.push_str(",\n") }
            push_indent(mut sb, depth + 1)
            let kn = keys.get(i)
            push_quoted(mut sb, kn)
            sb.push_str(": ")
            let vi = str.parse_i64_or(map.get(kn), -1)
            write_pretty(doc, vi, depth + 1, mut sb)
            i += 1
        }
        sb.push_byte(10)
        push_indent(mut sb, depth)
        sb.push_byte(125)
    } else if k == J_ARRAY {
        let cnt = doc.node_len(idx)
        if cnt == 0 { sb.push_str("[]"); return }
        sb.push_str("[\n")
        let end = doc.node_end(idx)
        var cur = idx + 1
        var first = true
        while cur < end {
            if !first { sb.push_str(",\n") }
            first = false
            push_indent(mut sb, depth + 1)
            write_pretty(doc, cur, depth + 1, mut sb)
            cur = doc.node_next(cur)
        }
        sb.push_byte(10)
        push_indent(mut sb, depth)
        sb.push_byte(93)
    } else {
        write_node(doc, idx, mut sb)
    }
}

/// Builds a JSON array string from a `StrVec` of string elements.
pub fn strvec_to_json(v: StrVec) -> str {
    var jb = JsonBuilder.new()
    jb.begin_arr()
    var i: i64 = 0
    while i < v.len() {
        jb.push_str(v.get(i))
        i += 1
    }
    jb.end_arr()
    jb.finish()
}

/// Builds a JSON array string from a `StrVec` of already-serialized raw JSON elements.
pub fn rawvec_to_json(v: StrVec) -> str {
    var sb = StringBuilder.new()
    sb.push_byte(91)
    var i: i64 = 0
    while i < v.len() {
        if i > 0 { sb.push_byte(44) }
        sb.push_str(v.get(i))
        i += 1
    }
    sb.push_byte(93)
    sb.finish()
}

test "json_util roundtrip and merge" {
    let doc = json.parse("{\"a\":1,\"_priv\":2,\"b\":[true,\"hi\\n\",{\"k\":3.5}]}")
    assert(doc.is_valid())
    assert(has_private(doc, 0))
    let clean = without_private(doc, 0)
    assert(!str.contains(clean, "_priv"))
    assert(str.contains(clean, "\"a\":1"))
    let merged = obj_merge("{\"a\":1,\"b\":2}", "{\"b\":3,\"c\":\"x\"}")
    let dm = json.parse(merged)
    assert(dm.get_i64("a") == 1 && dm.get_i64("b") == 3 && str.eq(dm.get_str("c"), "x"))
    let p = pretty("{\"z\":1,\"a\":2}")
    assert(str.find(p, "\"a\": 2") < str.find(p, "\"z\": 1"))
}
