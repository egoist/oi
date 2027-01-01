//! Prompt expansion: `/compact`, `/cmd`, `/skill`, `/mcp__server__prompt`, and `@path` mentions.

use std.str
use std.fs
use std.enc
use std.json
use std.json.{JsonDoc, JsonBuilder}
use std.collections.{Dict}
use util
use json_util
use config
use rules
use gate
use media
use tools
use commands
use skills

pub const MAX_MENTIONS: i64 = 20
pub const MAX_MENTION_BYTES: i64 = 1048576

pub struct Mention {
    pub path: str,
    pub from: i64, // 1-based inclusive (0 = whole file)
    pub to: i64,
}

pub struct Expanded {
    pub text: str,
    pub blocks_json: str, // JSON array string ("" if none)
    pub command: str,
    pub model: str,
    pub is_compact: bool,
    pub compact_args: str,
    pub has_mcp_prompt: bool,
    pub mcp_name: str,
    pub mcp_args: str,
    pub notes: str,
}

fn is_ws(c: i64) -> bool {
    c == 32 || c == 9 || c == 13 || c == 10
}

fn parse_range(s_in: str) -> Vec[i64] {
    let t = util.trim_end_chars(s_in, ".,;:!?)]}")
    var out: Vec[i64] = Vec.new()
    if str.len(t) == 0 { return out }
    let dash = str.find(t, "-")
    let from_s = if dash >= 0 { str.slice(t, 0, dash) } else { t }
    let to_s = if dash >= 0 { str.slice(t, dash + 1, str.len(t)) } else { t }
    if !is_all_digits(from_s) || !is_all_digits(to_s) { return out }
    let from = str.parse_i64_or(from_s, 0)
    let to = str.parse_i64_or(to_s, 0)
    if from <= 0 || to < from { return out }
    out.push(from)
    out.push(to)
    out
}

fn is_all_digits(s: str) -> bool {
    let n = str.len(s)
    if n == 0 { return false }
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(s, i)
        if c < 48 || c > 57 { return false }
        i += 1
    }
    true
}

pub fn parse_mentions(text: str) -> Vec[Mention] {
    var out: Vec[Mention] = Vec.new()
    let n = str.len(text)
    var i: i64 = 0
    while i < n {
        let rel = str.find(str.slice(text, i, n), "@")
        if rel < 0 { break }
        let at = i + rel
        i = at + 1
        if at > 0 {
            let prev = str.byte_at(text, at - 1)
            if !(is_ws(prev) || prev == 40 || prev == 91 || prev == 34 || prev == 39) { continue }
        }
        if at + 1 >= n { break }
        var raw = ""
        if str.byte_at(text, at + 1) == 34 {
            let rel_q = str.find(str.slice(text, at + 2, n), "\"")
            if rel_q < 0 { continue }
            raw = str.slice(text, at + 2, at + 2 + rel_q)
            i = at + 2 + rel_q + 1
        } else {
            var end = at + 1
            while end < n && !is_ws(str.byte_at(text, end)) { end += 1 }
            raw = str.slice(text, at + 1, end)
            i = end
        }
        if str.len(raw) == 0 { continue }
        var m = Mention { path: raw, from: 0, to: 0 }
        let hl = str.find(raw, "#L")
        if hl >= 0 {
            let rng = parse_range(str.slice(raw, hl + 2, str.len(raw)))
            if rng.len() == 2 {
                m = Mention { path: str.slice(raw, 0, hl), from: rng[0], to: rng[1] }
            }
        } else {
            let col = str.rfind(raw, ":")
            if col > 0 {
                let rng = parse_range(str.slice(raw, col + 1, str.len(raw)))
                if rng.len() == 2 {
                    m = Mention { path: str.slice(raw, 0, col), from: rng[0], to: rng[1] }
                }
            }
        }
        var dup = false
        var k: i64 = 0
        while k < out.len() {
            if str.eq(out[k].path, m.path) && out[k].from == m.from && out[k].to == m.to { dup = true; break }
            k += 1
        }
        if !dup { out.push(m) }
    }
    out
}

pub fn expand(
    env: Dict,
    cfg: config.Config,
    cwd: str,
    cmds: commands.CommandRegistry,
    sks: skills.SkillRegistry,
    has_ext: bool,
    text: str,
    client_blocks_json: str,
) -> Expanded with fs.Read {
    var out = Expanded {
        text: util.str_clone(text),
        blocks_json: "",
        command: "",
        model: "",
        is_compact: false,
        compact_args: "",
        has_mcp_prompt: false,
        mcp_name: "",
        mcp_args: "",
        notes: "",
    }
    let trimmed = util.trim_space(text)
    if str.len(trimmed) > 1 && str.byte_at(trimmed, 0) == 47 && str.byte_at(trimmed, 1) != 47 && str.byte_at(trimmed, 1) != 32 {
        let sp = commands.split(trimmed)
        if str.eq(sp.name, "compact") {
            out.is_compact = true
            out.compact_args = sp.args
            return out
        }
        let cidx = cmds.find_idx(sp.name)
        if cidx >= 0 {
            out.text = commands.render(cmds.list[cidx].template, sp.args)
            out.command = trimmed
            out.model = cmds.list[cidx].model
        } else {
            let sidx = sks.find_idx(sp.name)
            if sidx >= 0 {
                let body = skills.render_skill(sks.list[sidx])
                out.text = if str.len(sp.args) > 0 {
                    body + "\n\nUse this skill for: " + sp.args
                } else {
                    body + "\n\nUse this skill now."
                }
                out.command = trimmed
            } else if str.starts_with(sp.name, "mcp__") && has_ext {
                out.has_mcp_prompt = true
                out.mcp_name = sp.name
                out.mcp_args = sp.args
                out.command = trimmed
            }
        }
    }

    var blocks = StrVec.new()
    var notes_sb = StringBuilder.new()
    var has_notes = false
    expand_mentions(env, cfg, cwd, out.text, mut blocks, mut notes_sb, mut has_notes)

    if str.len(client_blocks_json) > 0 {
        let cdoc = json.parse(client_blocks_json)
        if cdoc.is_valid() && cdoc.node_kind(0) == json_util.J_ARRAY {
            let raw_items = json_util.arr_raw_items(cdoc, 0)
            var i: i64 = 0
            while i < raw_items.len() { blocks.push(raw_items.get(i)); i += 1 }
        }
    }
    if blocks.len() > 0 {
        out.blocks_json = json_util.rawvec_to_json(blocks)
    }
    out.notes = notes_sb.finish()
    out
}

fn add_note(mut sb: StringBuilder, mut has_notes: bool, msg: str) {
    if has_notes { sb.push_str("; ") }
    sb.push_str(msg)
    has_notes = true
}

fn expand_mentions(
    env: Dict,
    cfg: config.Config,
    cwd: str,
    text: str,
    mut blocks: StrVec,
    mut notes: StringBuilder,
    mut has_notes: bool,
) with fs.Read {
    if str.find(text, "@") < 0 { return }
    let found = parse_mentions(text)
    var used: i64 = 0
    var count: i64 = 0
    let home = util.home_dir(env)
    var i: i64 = 0
    while i < found.len() {
        var mpath = found[i].path
        let mfrom = found[i].from
        let mto = found[i].to
        i += 1

        var abs = util.canonical_path(env, cwd, mpath)
        while !fs.exists(abs) && str.len(mpath) > 1 {
            let last = str.byte_at(mpath, str.len(mpath) - 1)
            if str.find(".,;:!?)]}'\"", str.from_byte(last)) < 0 { break }
            mpath = str.slice(mpath, 0, str.len(mpath) - 1)
            abs = util.canonical_path(env, cwd, mpath)
        }
        if !fs.exists(abs) { continue }
        if count >= MAX_MENTIONS {
            add_note(mut notes, mut has_notes, "@" + mpath + " not attached (at most " + str.from_i64(MAX_MENTIONS) + " files)")
            continue
        }
        let lex = util.lexical_path(env, cwd, mpath)
        if gate.is_sensitive(env, abs) || gate.is_sensitive(env, lex) {
            add_note(mut notes, mut has_notes, "@" + mpath + " not attached (credential store)")
            continue
        }
        let dec = gate.path_rule(cfg, env, cwd, "read", abs, lex, gate.DEC_ALLOW)
        if dec.matched && dec.action == rules.EFF_DENY {
            add_note(mut notes, mut has_notes, "@" + mpath + " not attached (denied by " + dec.text + ")")
            continue
        }

        let rel = util.rel_to_cwd(cwd, abs)
        let is_d = fs.is_dir(abs)
        let fsz = if is_d { 0 } else { fs.file_size(abs) }
        if !is_d && fsz > media.MAX_FILE_BYTES {
            count += 1
            blocks.push(media.binary_ref_block_json(rel, util.basename(abs), media.mime_from_path(abs), fsz))
            continue
        }
        var inp = "{\"path\":" + json_util.quote(abs)
        if mfrom > 0 {
            inp = inp + ",\"offset\":" + str.from_i64(mfrom) + ",\"limit\":" + str.from_i64(mto - mfrom + 1)
        }
        inp = inp + "}"
        let r = tools.read_tool(tools.ToolEnv { env: env, cwd: cwd }, inp)
        if r.is_error {
            if !is_d && !str.starts_with(r.content, "cannot read ") {
                count += 1
                blocks.push(media.binary_ref_block_json(rel, util.basename(abs), media.mime_from_path(abs), fsz))
                continue
            }
            add_note(mut notes, mut has_notes, "@" + mpath + " not attached (" + util.first_line(r.content, 120) + ")")
            continue
        }
        if r.images.len() > 0 || r.attachments.len() > 0 {
            count += 1
            var ii: i64 = 0
            while ii < r.images.len() { blocks.push(media.block_json(r.images[ii])); ii += 1 }
            var ai: i64 = 0
            while ai < r.attachments.len() {
                var a = r.attachments[ai]
                a.name = rel
                blocks.push(media.block_json(a))
                ai += 1
            }
            continue
        }
        if used + str.len(r.content) > MAX_MENTION_BYTES {
            add_note(mut notes, mut has_notes, "@" + mpath + " not attached (attachments are limited to 1 MB)")
            continue
        }
        used += str.len(r.content)
        count += 1
        let rng_attr = if mfrom > 0 { " lines=\"" + str.from_i64(mfrom) + "-" + str.from_i64(mto) + "\"" } else { "" }
        let framed = gate.taint_wrap("file:" + rel, r.content)
        let txt = "<attached-file path=\"" + rel + "\"" + rng_attr + ">\n" + framed + "\n</attached-file>"
        blocks.push("{\"type\":\"text\",\"text\":" + json_util.quote(txt) + "}")
    }
}

// ---- Client Attachment Helpers (HTTP, ACP, CLI --image/--file) -----------------

pub struct BlockResult {
    pub ok: bool,
    pub json: str,
    pub err: str,
}

pub struct BlocksResult {
    pub ok: bool,
    pub blocks: StrVec,
    pub err: str,
}

pub fn attach_bytes(
    data_dir: str,
    raw_name: str,
    declared_mt: str,
    raw: Bytes,
    b64_in: str,
) -> BlockResult with fs.Write {
    let name = if str.len(raw_name) > 0 { util.basename(raw_name) } else { "file" }
    let f = media.sniff(raw)
    if f != media.FMT_NONE {
        let k = media.fmt_kind(f)
        var fits = false
        if k == media.KIND_IMAGE {
            if raw.len() <= media.MAX_IMAGE_BYTES {
                let sz = media.dimensions(f, raw)
                fits = !sz.ok || (sz.width <= media.MAX_SIDE && sz.height <= media.MAX_SIDE)
            }
        } else {
            fits = raw.len() <= media.MAX_FILE_BYTES
        }
        if fits {
            let b64 = if str.len(b64_in) > 0 { util.str_clone(b64_in) } else { enc.base64_encode_bytes(raw) }
            let att = media.Attachment {
                media_type: media.fmt_media_type(f),
                data: b64,
                name: if str.len(raw_name) > 0 { util.str_clone(raw_name) } else { "" },
                err: "",
            }
            return BlockResult { ok: true, json: media.block_json(att), err: "" }
        }
    }
    if media.is_text_bytes(raw) && raw.len() <= (1024 * 1024) {
        let framed = gate.taint_wrap("file:" + name, raw.to_str())
        var jb = JsonBuilder.new()
        jb.begin_obj()
        jb.kv_str("type", "text")
        jb.kv_str("text", "<attached-file name=\"" + name + "\">\n" + framed + "\n</attached-file>")
        jb.end_obj()
        return BlockResult { ok: true, json: jb.finish(), err: "" }
    }
    let saved = media.save_upload(data_dir, name, raw)
    if !saved.ok {
        return BlockResult { ok: false, json: "", err: "cannot save upload" }
    }
    let mt = if f != media.FMT_NONE {
        media.fmt_media_type(f)
    } else if str.len(declared_mt) > 0 {
        media.essence(declared_mt)
    } else {
        media.mime_from_path(saved.name)
    }
    BlockResult { ok: true, json: media.binary_ref_block_json(saved.path, saved.name, mt, raw.len()), err: "" }
}

pub fn image_blocks(doc: JsonDoc, arr_idx: i64) -> BlocksResult {
    var out = StrVec.new()
    if arr_idx < 0 || doc.node_kind(arr_idx) != json_util.J_ARRAY {
        return BlocksResult { ok: true, blocks: out, err: "" }
    }
    let end = doc.node_end(arr_idx)
    var cur = arr_idx + 1
    var n: i64 = 0
    while cur < end {
        n += 1
        var mt = json_util.obj_str_or(doc, cur, "media_type", "")
        if str.len(mt) == 0 { mt = json_util.obj_str_or(doc, cur, "mimeType", "") }
        let data = json_util.obj_str_or(doc, cur, "data", "")
        let img = media.from_base64_image(mt, data)
        if str.len(img.err) > 0 {
            return BlocksResult { ok: false, blocks: StrVec.new(), err: "image " + str.from_i64(n) + ": " + img.err }
        }
        out.push(media.block_json(img))
        cur = doc.node_next(cur)
    }
    BlocksResult { ok: true, blocks: out, err: "" }
}

pub fn file_blocks(data_dir: str, doc: JsonDoc, arr_idx: i64) -> BlocksResult with fs.Write {
    var out = StrVec.new()
    if arr_idx < 0 || doc.node_kind(arr_idx) != json_util.J_ARRAY {
        return BlocksResult { ok: true, blocks: out, err: "" }
    }
    let end = doc.node_end(arr_idx)
    var cur = arr_idx + 1
    var n: i64 = 0
    while cur < end {
        n += 1
        let b64 = util.trim_space(json_util.obj_str_or(doc, cur, "data", ""))
        if str.len(b64) == 0 {
            return BlocksResult { ok: false, blocks: StrVec.new(), err: "file " + str.from_i64(n) + ": data (base64) is required" }
        }
        if ((str.len(b64) * 3) / 4) > media.MAX_UPLOAD_BYTES + 4 {
            return BlocksResult { ok: false, blocks: StrVec.new(), err: "file " + str.from_i64(n) + ": file is larger than 32 MB" }
        }
        let raw = enc.base64_decode(b64)
        if raw.len() == 0 && str.len(b64) > 0 {
            return BlocksResult { ok: false, blocks: StrVec.new(), err: "file " + str.from_i64(n) + ": invalid base64 data" }
        }
        if raw.len() > media.MAX_UPLOAD_BYTES {
            return BlocksResult { ok: false, blocks: StrVec.new(), err: "file " + str.from_i64(n) + ": file is larger than 32 MB" }
        }
        var name = json_util.obj_str_or(doc, cur, "name", "")
        if str.len(name) == 0 { name = json_util.obj_str_or(doc, cur, "filename", "") }
        var mt = json_util.obj_str_or(doc, cur, "media_type", "")
        if str.len(mt) == 0 { mt = json_util.obj_str_or(doc, cur, "mimeType", "") }
        let br = attach_bytes(data_dir, name, mt, raw, b64)
        if !br.ok {
            return BlocksResult { ok: false, blocks: StrVec.new(), err: "file " + str.from_i64(n) + ": " + br.err }
        }
        out.push(br.json)
        cur = doc.node_next(cur)
    }
    BlocksResult { ok: true, blocks: out, err: "" }
}

pub fn attach_local_file(env: Dict, cwd: str, path_in: str) -> BlockResult with fs.Read {
    let abs = util.canonical_path(env, cwd, path_in)
    if !fs.exists(abs) {
        return BlockResult { ok: false, json: "", err: "cannot read " + path_in }
    }
    let rel = util.rel_to_cwd(cwd, abs)
    if fs.is_dir(abs) {
        let inp = "{\"path\":" + json_util.quote(abs) + "}"
        let r = tools.read_tool(tools.ToolEnv { env: env, cwd: cwd }, inp)
        if r.is_error {
            return BlockResult { ok: false, json: "", err: r.content }
        }
        let framed = gate.taint_wrap("file:" + rel, r.content)
        var jb = JsonBuilder.new()
        jb.begin_obj(); jb.kv_str("type", "text"); jb.kv_str("text", "<attached-file path=\"" + rel + "\">\n" + framed + "\n</attached-file>"); jb.end_obj()
        return BlockResult { ok: true, json: jb.finish(), err: "" }
    }
    let sz = fs.file_size(abs)
    if sz > media.MAX_FILE_BYTES {
        return BlockResult { ok: true, json: media.binary_ref_block_json(rel, util.basename(abs), media.mime_from_path(abs), sz), err: "" }
    }
    let data = fs.read_bytes(abs)
    let f = media.sniff(data)
    if f != media.FMT_NONE {
        let att = media.media_from_bytes(data, rel)
        if str.len(att.err) == 0 {
            return BlockResult { ok: true, json: media.block_json(att), err: "" }
        }
        return BlockResult { ok: true, json: media.binary_ref_block_json(rel, util.basename(abs), media.fmt_media_type(f), data.len()), err: "" }
    }
    if media.is_text_bytes(data) && data.len() <= (1024 * 1024) {
        let inp = "{\"path\":" + json_util.quote(abs) + "}"
        let r = tools.read_tool(tools.ToolEnv { env: env, cwd: cwd }, inp)
        if !r.is_error && str.len(r.content) <= (1024 * 1024) {
            let framed = gate.taint_wrap("file:" + rel, r.content)
            var jb = JsonBuilder.new()
            jb.begin_obj(); jb.kv_str("type", "text"); jb.kv_str("text", "<attached-file path=\"" + rel + "\">\n" + framed + "\n</attached-file>"); jb.end_obj()
            return BlockResult { ok: true, json: jb.finish(), err: "" }
        }
    }
    BlockResult { ok: true, json: media.binary_ref_block_json(rel, util.basename(abs), media.mime_from_path(abs), data.len()), err: "" }
}

test "expand parse_mentions" {
    let ms = parse_mentions("look at @src/a.zig, @src/b.zig:10-20 and @\"my file.md\" (also @docs#L3-4) mail me@x.com @src/a.zig,")
    assert(ms.len() == 4)
    assert(str.eq(ms[0].path, "src/a.zig,"))
    assert(str.eq(ms[1].path, "src/b.zig") && ms[1].from == 10 && ms[1].to == 20)
    assert(str.eq(ms[2].path, "my file.md"))
    assert(str.eq(ms[3].path, "docs") && ms[3].from == 3 && ms[3].to == 4)
}
