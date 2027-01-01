//! Fast HTML-to-Markdown converter for `web_fetch`.
//! Strips `<script>`, `<style>`, `<noscript>`, `<svg>`, `<nav>` boilerplate,
//! extracts `<title>`, converts headings, emphasis, code/pre, lists, links,
//! and decodes common HTML entities.

use std.str
use util

pub struct Page {
    pub title: str,
    pub markdown: str,
}

pub fn decode_entities(s: str) -> str {
    if !str.contains(s, "&") { return util.str_clone(s) }
    let n = str.len(s)
    var sb = StringBuilder.with_capacity(n)
    var i: i64 = 0
    while i < n {
        if str.byte_at(s, i) == 38 { // &
            let semi = str.find_from(s, ";", i + 1)
            if semi > i + 1 && semi - i <= 12 {
                let ent = str.slice(s, i + 1, semi)
                if str.eq(ent, "amp") { sb.push_byte(38); i = semi + 1; continue }
                if str.eq(ent, "lt") { sb.push_byte(60); i = semi + 1; continue }
                if str.eq(ent, "gt") { sb.push_byte(62); i = semi + 1; continue }
                if str.eq(ent, "quot") { sb.push_byte(34); i = semi + 1; continue }
                if str.eq(ent, "apos") || str.eq(ent, "#39") || str.eq(ent, "#x27") { sb.push_byte(39); i = semi + 1; continue }
                if str.eq(ent, "nbsp") { sb.push_byte(32); i = semi + 1; continue }
                if str.eq(ent, "mdash") { sb.push_str("—"); i = semi + 1; continue }
                if str.eq(ent, "ndash") { sb.push_str("–"); i = semi + 1; continue }
                if str.eq(ent, "hellip") { sb.push_str("…"); i = semi + 1; continue }
                if str.starts_with(ent, "#x") || str.starts_with(ent, "#X") {
                    let cp = parse_hex(str.slice(ent, 2, str.len(ent)))
                    if cp > 0 && cp < 128 { sb.push_byte(cp); i = semi + 1; continue }
                } else if str.starts_with(ent, "#") {
                    let cp = util.parse_i64_strict(str.slice(ent, 1, str.len(ent)), -1)
                    if cp > 0 && cp < 128 { sb.push_byte(cp); i = semi + 1; continue }
                }
            }
        }
        sb.push_byte(str.byte_at(s, i))
        i += 1
    }
    sb.finish()
}

fn parse_hex(s: str) -> i64 {
    var acc: i64 = 0
    var i: i64 = 0
    while i < str.len(s) {
        let c = str.byte_at(s, i)
        var d: i64 = -1
        if c >= 48 && c <= 57 { d = c - 48 }
        else if c >= 65 && c <= 70 { d = c - 55 }
        else if c >= 97 && c <= 102 { d = c - 87 }
        else { return -1 }
        acc = acc * 16 + d
        i += 1
    }
    acc
}

fn extract_attr(tag_body: str, attr_name: str) -> str {
    let low = str.to_lower(tag_body)
    let needle = attr_name + "="
    let pos = str.find(low, needle)
    if pos < 0 { return "" }
    var vstart = pos + str.len(needle)
    let n = str.len(tag_body)
    if vstart >= n { return "" }
    let q = str.byte_at(tag_body, vstart)
    if q == 34 || q == 39 {
        vstart += 1
        var vend = vstart
        while vend < n && str.byte_at(tag_body, vend) != q { vend += 1 }
        return str.slice(tag_body, vstart, vend)
    }
    var vend = vstart
    while vend < n && !util.is_ascii_space(str.byte_at(tag_body, vend)) { vend += 1 }
    str.slice(tag_body, vstart, vend)
}

fn code_lang_from_class(cls: str) -> str {
    let parts = str.split(cls, " ")
    var i: i64 = 0
    while i < parts.len() {
        let p = util.trim_space(parts.get(i))
        if str.starts_with(p, "language-") { return str.slice(p, 9, str.len(p)) }
        if str.starts_with(p, "lang-") { return str.slice(p, 5, str.len(p)) }
        i += 1
    }
    ""
}

fn push_nl_sep(mut sb: Bytes, count: i64) {
    let n = sb.len()
    if n == 0 { return }
    var trailing: i64 = 0
    var idx = n - 1
    while idx >= 0 && (sb[idx] & 255) == 10 {
        trailing += 1
        idx -= 1
    }
    var need = count - trailing
    while need > 0 {
        sb.push(10)
        need -= 1
    }
}

pub fn looks_like_html(s: str) -> bool {
    let t = str.to_lower(util.trim_space(util.cut_utf8(s, 512)))
    str.starts_with(t, "<!doctype html") || str.starts_with(t, "<html") ||
        str.starts_with(t, "<head") || str.starts_with(t, "<body") ||
        str.find(t, "<html") >= 0 || str.find(t, "<body") >= 0
}

pub fn resolve_url(base: str, ref_in: str) -> str {
    let r = util.trim_space(ref_in)
    if str.len(r) == 0 { return util.str_clone(base) }
    if str.starts_with(r, "http://") || str.starts_with(r, "https://") { return r }
    let sep = str.find(base, "://")
    if sep < 0 { return r }
    let scheme = str.slice(base, 0, sep + 1)
    if str.starts_with(r, "//") { return scheme + r }
    let rest = str.slice(base, sep + 3, str.len(base))
    let slash = str.find(rest, "/")
    let origin = if slash >= 0 { str.slice(base, 0, sep + 3 + slash) } else { util.str_clone(base) }
    if str.starts_with(r, "/") { return origin + r }
    let path_part = if slash >= 0 { str.slice(rest, slash, str.len(rest)) } else { "/" }
    let q = str.find(path_part, "?")
    let clean_path = if q >= 0 { str.slice(path_part, 0, q) } else { path_part }
    let last_sl = str.rfind(clean_path, "/")
    let dir = if last_sl >= 0 { str.slice(clean_path, 0, last_sl + 1) } else { "/" }
    origin + util.resolve_path(dir, r)
}

pub fn to_markdown(html_in: str) -> Page {
    let n = str.len(html_in)
    var sb = Bytes.with_capacity(n / 2 + 64)
    var title_sb = StringBuilder.new()
    var in_title = false
    var skip_tag = ""
    var skip_depth: i64 = 0
    var in_pre = false
    var pre_lang = ""
    var pre_opened = false
    var link_href = ""
    var link_sb = StringBuilder.new()
    var in_link = false
    var i: i64 = 0

    while i < n {
        let c = str.byte_at(html_in, i)
        if c == 60 { // <
            // Comment <!-- ... -->
            if i + 3 < n && str.eq(str.slice(html_in, i, i + 4), "<!--") {
                let end_c = str.find_from(html_in, "-->", i + 4)
                i = if end_c >= 0 { end_c + 3 } else { n }
                continue
            }
            let close_gt = str.find_from(html_in, ">", i + 1)
            if close_gt < 0 { break }
            let raw_tag = util.trim_space(str.slice(html_in, i + 1, close_gt))
            i = close_gt + 1
            if str.len(raw_tag) == 0 { continue }
            if str.byte_at(raw_tag, 0) == 33 || str.byte_at(raw_tag, 0) == 63 { continue } // <!DOCTYPE / <?

            let closing = str.byte_at(raw_tag, 0) == 47
            let tag_rest = if closing { util.trim_space(str.slice(raw_tag, 1, str.len(raw_tag))) } else { raw_tag }
            var name_end: i64 = 0
            while name_end < str.len(tag_rest) {
                let tc = str.byte_at(tag_rest, name_end)
                if util.is_ascii_space(tc) || tc == 47 { break }
                name_end += 1
            }
            let tag = str.to_lower(str.slice(tag_rest, 0, name_end))

            // Handle skipped subtrees: script, style, noscript, svg, template, nav, header, footer
            if str.len(skip_tag) > 0 {
                if str.eq(tag, skip_tag) {
                    if closing {
                        skip_depth -= 1
                        if skip_depth <= 0 { skip_tag = ""; skip_depth = 0 }
                    } else {
                        skip_depth += 1
                    }
                }
                continue
            }
            if !closing && (str.eq(tag, "script") || str.eq(tag, "style") || str.eq(tag, "noscript") ||
                            str.eq(tag, "svg") || str.eq(tag, "template") || str.eq(tag, "nav")) {
                skip_tag = tag
                skip_depth = 1
                continue
            }

            if str.eq(tag, "title") {
                in_title = !closing
                continue
            }

            if str.eq(tag, "h1") || str.eq(tag, "h2") || str.eq(tag, "h3") || str.eq(tag, "h4") || str.eq(tag, "h5") || str.eq(tag, "h6") {
                if !closing {
                    push_nl_sep(mut sb, 2)
                    let lvl = str.byte_at(tag, 1) - 48
                    var h: i64 = 0
                    while h < lvl { sb.push(35); h += 1 }
                    sb.push(32)
                } else {
                    push_nl_sep(mut sb, 2)
                }
            } else if str.eq(tag, "p") || str.eq(tag, "div") || str.eq(tag, "section") || str.eq(tag, "article") || str.eq(tag, "blockquote") {
                push_nl_sep(mut sb, 2)
            } else if str.eq(tag, "br") {
                sb.push(10)
            } else if str.eq(tag, "hr") {
                push_nl_sep(mut sb, 2)
                sb.push_str("---\n\n")
            } else if str.eq(tag, "ul") || str.eq(tag, "ol") {
                push_nl_sep(mut sb, 2)
            } else if str.eq(tag, "li") {
                if !closing {
                    push_nl_sep(mut sb, 1)
                    sb.push_str("- ")
                } else {
                    push_nl_sep(mut sb, 1)
                }
            } else if str.eq(tag, "b") || str.eq(tag, "strong") {
                if in_link { link_sb.push_str("**") } else { sb.push_str("**") }
            } else if str.eq(tag, "i") || str.eq(tag, "em") {
                if in_link { link_sb.push_str("*") } else { sb.push_str("*") }
            } else if str.eq(tag, "pre") {
                if !closing {
                    push_nl_sep(mut sb, 2)
                    in_pre = true
                    pre_lang = ""
                    pre_opened = false
                } else {
                    if pre_opened {
                        if sb.len() > 0 && (sb[sb.len() - 1] & 255) != 10 { sb.push(10) }
                        sb.push_str("```\n\n")
                    }
                    in_pre = false
                    pre_opened = false
                    pre_lang = ""
                }
            } else if str.eq(tag, "code") {
                if in_pre {
                    if !closing {
                        let cls = extract_attr(tag_rest, "class")
                        pre_lang = code_lang_from_class(cls)
                        if !pre_opened {
                            sb.push_str("```" + pre_lang + "\n")
                            pre_opened = true
                        }
                    }
                } else {
                    if in_link { link_sb.push_byte(96) } else { sb.push(96) }
                }
            } else if str.eq(tag, "a") {
                if !closing {
                    link_href = extract_attr(tag_rest, "href")
                    in_link = true
                    link_sb = StringBuilder.new()
                } else if in_link {
                    let ltxt = util.trim_space(link_sb.finish())
                    if str.len(ltxt) > 0 && str.len(link_href) > 0 {
                        sb.push_str("[" + ltxt + "](" + link_href + ")")
                    } else if str.len(ltxt) > 0 {
                        sb.push_str(ltxt)
                    }
                    in_link = false
                    link_href = ""
                }
            }
            continue
        }

        // Collect text until next '<'
        let next_lt = str.find_from(html_in, "<", i)
        let text_end = if next_lt >= 0 { next_lt } else { n }
        let chunk = str.slice(html_in, i, text_end)
        i = text_end

        if str.len(skip_tag) > 0 { continue }
        let decoded = decode_entities(chunk)
        if in_title {
            title_sb.push_str(decoded)
            continue
        }
        if in_pre {
            if !pre_opened {
                sb.push_str("```" + pre_lang + "\n")
                pre_opened = true
            }
            sb.push_str(decoded)
            continue
        }
        // Collapse HTML whitespace
        var collapsed = StringBuilder.with_capacity(str.len(decoded))
        var prev_sp = false
        var j: i64 = 0
        while j < str.len(decoded) {
            let ch = str.byte_at(decoded, j)
            if util.is_ascii_space(ch) {
                if !prev_sp { collapsed.push_byte(32); prev_sp = true }
            } else {
                collapsed.push_byte(ch)
                prev_sp = false
            }
            j += 1
        }
        let s = collapsed.finish()
        if str.len(s) == 0 { continue }
        if in_link {
            link_sb.push_str(s)
        } else {
            // Avoid leading space right after newline or heading/list marker
            let cur_len = sb.len()
            let last_b = if cur_len > 0 { sb[cur_len - 1] & 255 } else { 0 }
            if str.eq(s, " ") && (cur_len == 0 || last_b == 10 || last_b == 32) {
                continue
            }
            if str.byte_at(s, 0) == 32 && (cur_len == 0 || last_b == 10 || last_b == 32) {
                sb.push_str(str.slice(s, 1, str.len(s)))
            } else {
                sb.push_str(s)
            }
        }
    }

    let title = util.trim_space(title_sb.finish())
    let md = util.trim_space(sb.to_str())
    Page { title: title, markdown: md }
}

test "html to markdown fixture" {
    let html_src = "<!doctype html><html><head><title>Fixture Page</title><style>.x{}</style><script>var leaked=1</script></head><body><nav><a href=\"/other\">Other</a></nav><h1>Main Heading</h1><p>Hello <b>web</b> &amp; friends.</p><ul><li>first</li><li>second</li></ul><pre><code class=\"language-zig\">const x = 1;</code></pre></body></html>"
    let page = to_markdown(html_src)
    assert(str.eq(page.title, "Fixture Page"))
    assert(str.contains(page.markdown, "# Main Heading"))
    assert(str.contains(page.markdown, "Hello **web** & friends."))
    assert(str.contains(page.markdown, "- first"))
    assert(str.contains(page.markdown, "```zig"))
    assert(!str.contains(page.markdown, "leaked"))
}
