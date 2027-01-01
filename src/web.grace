//! `web_fetch` and `web_search` tools with full SSRF defense across redirect hops,
//! HTML-to-Markdown conversion, image/media return, paging, and 5 search backends.

use std.str
use std.fs
use std.net
use std.json
use std.collections.{Dict}
use util
use json_util
use html
use media
use secrets
use scope
use tools
use transport

pub const FETCH_SCHEMA: str = "{\"name\":\"web_fetch\",\"description\":\"Fetch a URL (http/https) and return its content: HTML as Markdown, text and JSON as-is, images as images. Long pages are paged: pass start to continue.\",\"input_schema\":{\"type\":\"object\",\"properties\":{\"url\":{\"type\":\"string\"},\"start\":{\"type\":\"integer\",\"description\":\"character offset to continue from\"},\"max_chars\":{\"type\":\"integer\",\"description\":\"default 40000\"},\"raw\":{\"type\":\"boolean\",\"description\":\"return HTML source instead of Markdown\"}},\"required\":[\"url\"]}}"

pub const SEARCH_SCHEMA: str = "{\"name\":\"web_search\",\"description\":\"Search the web. Returns titles, URLs and snippets; use web_fetch to read a result.\",\"input_schema\":{\"type\":\"object\",\"properties\":{\"query\":{\"type\":\"string\"},\"max_results\":{\"type\":\"integer\",\"description\":\"default 8, at most 20\"},\"allowed_domains\":{\"type\":\"array\",\"items\":{\"type\":\"string\"}},\"blocked_domains\":{\"type\":\"array\",\"items\":{\"type\":\"string\"}}},\"required\":[\"query\"]}}"

const DEFAULT_CHARS: i64 = 40000
const MAX_REDIRECTS: i64 = 5

pub const BLOCK_NONE: i64    = 0
pub const BLOCK_LITERAL: i64 = 1
pub const BLOCK_DNS: i64     = 2

pub const BACKEND_AUTO: i64       = 0
pub const BACKEND_BRAVE: i64      = 1
pub const BACKEND_TAVILY: i64     = 2
pub const BACKEND_EXA: i64        = 3
pub const BACKEND_SEARXNG: i64    = 4
pub const BACKEND_DUCKDUCKGO: i64 = 5

pub struct WebEnv {
    pub env: Dict,
    pub network_enabled: bool,
    pub cancel: scope.CancelToken,
    pub trusted_hosts: StrVec,
    pub allow_private_dns: bool,
    pub search_backend: i64,
    pub search_url: str,
    pub search_key_env: str,
    pub search_key_keychain: str,
}

// ---- Address policy (SSRF protection) ------------------------------------------

pub fn host_of(url_s: str) -> str {
    let pu = transport.parse_url(url_s)
    if !pu.valid { return "" }
    str.to_lower(pu.host)
}

fn is_special_local_host(host: str) -> bool {
    let h = str.to_lower(util.trim_end_chars(host, "."))
    if str.len(h) == 0 { return true }
    str.eq(h, "localhost") ||
        str.ends_with(h, ".localhost") ||
        str.ends_with(h, ".local") ||
        str.ends_with(h, ".internal") ||
        str.eq(h, "metadata.google.internal") ||
        str.eq(h, "metadata.goog")
}

fn parse_ip4_part(part: str) -> i64 {
    let n = str.len(part)
    if n == 0 { return -1 }
    var base: i64 = 10
    var start: i64 = 0
    if n >= 2 && str.byte_at(part, 0) == 48 && (str.byte_at(part, 1) == 120 || str.byte_at(part, 1) == 88) {
        base = 16
        start = 2
        if start >= n { return -1 }
    } else if n >= 2 && str.byte_at(part, 0) == 48 {
        base = 8
        start = 1
    }
    var val: i64 = 0
    var i = start
    while i < n {
        let c = str.byte_at(part, i)
        var d: i64 = -1
        if c >= 48 && c <= 57 { d = c - 48 }
        else if c >= 97 && c <= 102 { d = c - 97 + 10 }
        else if c >= 65 && c <= 70 { d = c - 65 + 10 }
        if d < 0 || d >= base { return -1 }
        val = val * base + d
        if val > 4294967295 { return -1 }
        i += 1
    }
    val
}

/// Parses inet_aton-style obfuscated IPv4 literals (`127.1`, `0177.0.0.1`, `0x7f000001`, `2130706433`).
/// Returns canonical `a.b.c.d` string, or `""` if not a legacy IPv4 literal.
fn parse_legacy_ip4(s_in: str) -> str {
    let s = util.trim_end_chars(s_in, ".")
    if str.len(s) == 0 { return "" }
    let parts = str.split(s, ".")
    let np = parts.len()
    if np < 1 || np > 4 { return "" }
    var vals = Vec.new()
    var i: i64 = 0
    while i < np {
        let v = parse_ip4_part(parts.get(i))
        if v < 0 { return "" }
        vals.push(v)
        i += 1
    }
    var b0: i64 = 0
    var b1: i64 = 0
    var b2: i64 = 0
    var b3: i64 = 0
    if np == 1 {
        let v = vals[0]
        b0 = (v >> 24) & 255; b1 = (v >> 16) & 255; b2 = (v >> 8) & 255; b3 = v & 255
    } else if np == 2 {
        if vals[0] > 255 || vals[1] > 16777215 { return "" }
        b0 = vals[0]; b1 = (vals[1] >> 16) & 255; b2 = (vals[1] >> 8) & 255; b3 = vals[1] & 255
    } else if np == 3 {
        if vals[0] > 255 || vals[1] > 255 || vals[2] > 65535 { return "" }
        b0 = vals[0]; b1 = vals[1]; b2 = (vals[2] >> 8) & 255; b3 = vals[2] & 255
    } else {
        if vals[0] > 255 || vals[1] > 255 || vals[2] > 255 || vals[3] > 255 { return "" }
        b0 = vals[0]; b1 = vals[1]; b2 = vals[2]; b3 = vals[3]
    }
    str.from_i64(b0) + "." + str.from_i64(b1) + "." + str.from_i64(b2) + "." + str.from_i64(b3)
}

fn valid_hostname(h_in: str) -> bool {
    let h = util.trim_end_chars(h_in, ".")
    let n = str.len(h)
    if n == 0 || n > 253 { return false }
    let labels = str.split(h, ".")
    var i: i64 = 0
    while i < labels.len() {
        let lab = labels.get(i)
        let ln = str.len(lab)
        if ln == 0 || ln > 63 { return false }
        if str.byte_at(lab, 0) == 45 || str.byte_at(lab, ln - 1) == 45 { return false }
        var j: i64 = 0
        while j < ln {
            let c = str.byte_at(lab, j)
            if !(util.is_ascii_alnum(c) || c == 45) { return false }
            j += 1
        }
        i += 1
    }
    true
}

pub fn check_host(host: str, allow_private_dns: bool) -> i64 {
    if is_special_local_host(host) { return BLOCK_LITERAL }
    if net.is_ipv6_literal(host) {
        return if net.is_private_ip(host) { BLOCK_LITERAL } else { BLOCK_NONE }
    }
    let ip4 = parse_legacy_ip4(host)
    if str.len(ip4) > 0 {
        return if net.is_private_ip(ip4) { BLOCK_LITERAL } else { BLOCK_NONE }
    }
    if !valid_hostname(host) { return BLOCK_LITERAL }
    if allow_private_dns { return BLOCK_NONE }
    let ips = net.dns_lookup(host)
    var i: i64 = 0
    while i < ips.len() {
        if net.is_private_ip(ips.get(i)) { return BLOCK_DNS }
        i += 1
    }
    let ips6 = net.dns_lookup_v6(host)
    var j: i64 = 0
    while j < ips6.len() {
        if net.is_private_ip(ips6.get(j)) { return BLOCK_DNS }
        j += 1
    }
    BLOCK_NONE
}

pub fn is_private_host(host: str) -> bool {
    check_host(host, false) != BLOCK_NONE
}

pub fn host_matches(pat_in: str, host: str) -> bool {
    var pat = str.to_lower(pat_in)
    let h = str.to_lower(host)
    if str.starts_with(pat, "*.") { pat = str.slice(pat, 2, str.len(pat)) }
    if str.eq(pat, h) { return true }
    let dot_p = "." + pat
    str.len(h) > str.len(dot_p) && str.ends_with(h, dot_p)
}

fn is_trusted_host(trusted: StrVec, host: str) -> bool {
    var i: i64 = 0
    while i < trusted.len() {
        if host_matches(trusted.get(i), host) { return true }
        i += 1
    }
    false
}

// ---- web_fetch -----------------------------------------------------------------

@cold
pub fn fetch_tool(e: WebEnv, input_json: str) -> tools.ToolOutput with fs.Read {
    let doc = json.parse(input_json)
    if !doc.is_valid() { return tools.err_out("invalid json") }
    var url = util.trim_space(json_util.obj_str_or(doc, 0, "url", ""))
    if str.len(url) == 0 { return tools.err_out("url is required") }
    if str.find(url, ":") < 0 { url = "https://" + url }
    if !e.network_enabled {
        return tools.err_out("network access is off (network: false / --no-net)")
    }

    var hops: i64 = 0
    while true {
        let host = host_of(url)
        if str.len(host) == 0 { return tools.err_out("not an http(s) URL: " + url) }
        if !is_trusted_host(e.trusted_hosts, host) {
            let blk = check_host(host, e.allow_private_dns)
            if blk == BLOCK_LITERAL {
                return tools.err_out("refusing to fetch " + url + ": " + host + " is a local or private address (allow it with a permission rule web_fetch(domain:" + host + "))")
            }
            if blk == BLOCK_DNS {
                return tools.err_out("refusing to fetch " + url + ": " + host + " resolves to a private address (allow it with a permission rule web_fetch(domain:" + host + "), or set web_fetch.allow_private_dns in ~/.config/oi/config.json if using a fake-IP / TUN proxy)")
            }
        }
        let hdrs = "Accept: text/html,application/xhtml+xml,text/markdown,text/plain,application/json;q=0.9,image/*;q=0.8,*/*;q=0.5\nUser-Agent: Mozilla/5.0 (compatible; oi-agent; +https://github.com/egoist/oi)\n"
        let res = transport.fetch(e.env, "GET", url, "", "", hdrs, transport.DEFAULT_FETCH_TIMEOUT_MS, 10485760, e.cancel)
        if !res.ok {
            if e.cancel.requested() { return tools.err_out("[cancelled]") }
            return tools.err_out("fetching " + url + " failed: " + res.err)
        }
        if res.status >= 300 && res.status < 400 && str.len(res.location) > 0 {
            if hops >= MAX_REDIRECTS { return tools.err_out("too many redirects (last: " + url + ")") }
            url = html.resolve_url(url, res.location)
            hops += 1
            continue
        }
        if res.status >= 400 {
            let md = html.to_markdown(res.body_str)
            let snip = util.first_line(util.trim_space(md.markdown), 300)
            let sep = if str.len(snip) > 0 { ": " } else { "" }
            return tools.err_out("HTTP " + str.from_i64(res.status) + " from " + url + sep + snip)
        }
        return render_fetch(url, res, doc)
    }
    tools.err_out("unexpected redirect exit")
}

fn render_fetch(url: str, res: transport.Fetched, doc: json.JsonDoc) -> tools.ToolOutput {
    let ct = res.content_type
    let sniffed = media.sniff(res.body)
    if str.starts_with(ct, "image/") || str.eq(ct, "application/pdf") || str.starts_with(ct, "audio/") || sniffed != media.FMT_NONE {
        if sniffed != media.FMT_NONE {
            let att = media.media_from_bytes(res.body, util.basename(url))
            if str.len(att.err) > 0 { return tools.err_out(url + ": " + att.err) }
            let kind = media.fmt_kind(sniffed)
            if kind == media.KIND_IMAGE {
                var imgs = Vec.new(); imgs.push(att)
                return tools.ToolOutput {
                    content: "URL: " + url + "\n[" + att.media_type + " image, " + str.from_i64(res.body.len()) + " bytes]",
                    is_error: false, images: imgs, attachments: Vec.new(), change: tools.no_change(),
                }
            }
            var atts = Vec.new(); atts.push(att)
            let label = if kind == media.KIND_DOCUMENT { "document" } else { "audio" }
            return tools.ToolOutput {
                content: "URL: " + url + "\n[" + att.media_type + " " + label + ", " + str.from_i64(res.body.len()) + " bytes]",
                is_error: false, images: Vec.new(), attachments: atts, change: tools.no_change(),
            }
        }
        if str.starts_with(ct, "image/") {
            return tools.err_out(url + ": not a supported image format")
        }
    }
    let is_html = str.eq(ct, "text/html") || str.eq(ct, "application/xhtml+xml") ||
                  (str.len(ct) == 0 && html.looks_like_html(res.body_str))
    let probe_end = if res.body.len() < 8192 { res.body.len() } else { 8192 }
    let has_nul = res.body.find_byte(0, 0) >= 0 && res.body.find_byte(0, 0) < probe_end
    let textual = is_html || str.starts_with(ct, "text/") || str.ends_with(ct, "json") ||
                  str.ends_with(ct, "xml") || str.ends_with(ct, "javascript") || str.ends_with(ct, "yaml") ||
                  (str.len(ct) == 0 && !has_nul)
    if !textual {
        let show_ct = if str.len(ct) > 0 { ct } else { "unknown type" }
        return tools.err_out("URL: " + url + "\n[binary content (" + show_ct + ", " + str.from_i64(res.body.len()) + " bytes) not shown]")
    }

    var title = ""
    var text = res.body_str
    if is_html && !json_util.obj_bool_or(doc, 0, "raw", false) {
        let md = html.to_markdown(res.body_str)
        title = md.title
        text = md.markdown
    }
    let tlen = str.len(text)
    var start = json_util.obj_i64_or(doc, 0, "start", 0)
    if start < 0 { start = 0 }
    if start > tlen { start = tlen }
    var max_c = json_util.obj_i64_or(doc, 0, "max_chars", DEFAULT_CHARS)
    if max_c < 1000 { max_c = 1000 }
    if max_c > 200000 { max_c = 200000 }

    var s = start
    while s < tlen && util.is_continuation(str.byte_at(text, s)) { s += 1 }
    var end = if s + max_c < tlen { s + max_c } else { tlen }
    while end < tlen && util.is_continuation(str.byte_at(text, end)) { end -= 1 }

    var sb = StringBuilder.with_capacity(end - s + 256)
    sb.push_str("URL: " + url + "\n")
    if str.len(title) > 0 { sb.push_str("Title: " + title + "\n") }
    sb.push_byte(10)
    sb.push_str(str.slice(text, s, end))
    if end < tlen || s > 0 {
        let more = if end < tlen { "; call web_fetch again with start to read on" } else { "" }
        sb.push_str("\n\n[characters " + str.from_i64(s) + "-" + str.from_i64(end) + " of " + str.from_i64(tlen) + more + "]")
    }
    if res.truncated {
        sb.push_str("\n[the response was larger than 10 MB and was cut off]")
    }
    tools.ok_out(sb.finish())
}

// ---- web_search ----------------------------------------------------------------

struct Hit {
    title: str,
    url: str,
    snippet: str,
}

fn backend_name(b: i64) -> str {
    if b == BACKEND_BRAVE { return "brave" }
    if b == BACKEND_TAVILY { return "tavily" }
    if b == BACKEND_EXA { return "exa" }
    if b == BACKEND_SEARXNG { return "searxng" }
    if b == BACKEND_DUCKDUCKGO { return "duckduckgo" }
    "auto"
}

fn collapse_ws(s: str) -> str {
    let n = str.len(s)
    var sb = StringBuilder.with_capacity(n)
    var space = false
    var wrote = false
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(s, i)
        if c == 32 || c == 9 || c == 10 || c == 13 {
            space = true
        } else {
            if space && wrote { sb.push_byte(32) }
            space = false
            sb.push_byte(c)
            wrote = true
        }
        i += 1
    }
    sb.finish()
}

pub fn percent_encode(s: str) -> str {
    let digits = "0123456789ABCDEF"
    let n = str.len(s)
    var sb = StringBuilder.with_capacity(n * 2)
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(s, i)
        if util.is_ascii_alnum(c) || c == 45 || c == 95 || c == 46 || c == 126 {
            sb.push_byte(c)
        } else {
            sb.push_byte(37)
            sb.push_byte(str.byte_at(digits, (c >> 4) & 15))
            sb.push_byte(str.byte_at(digits, c & 15))
        }
        i += 1
    }
    sb.finish()
}

fn hex_nibble(c: i64) -> i64 {
    if c >= 48 && c <= 57 { return c - 48 }
    if c >= 97 && c <= 102 { return c - 97 + 10 }
    if c >= 65 && c <= 70 { return c - 65 + 10 }
    -1
}

pub fn percent_decode(s: str) -> str {
    let n = str.len(s)
    var out = Bytes.with_capacity(n)
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(s, i)
        if c == 37 && i + 2 < n {
            let hi = hex_nibble(str.byte_at(s, i + 1))
            let lo = hex_nibble(str.byte_at(s, i + 2))
            if hi >= 0 && lo >= 0 {
                out.push((hi << 4) | lo)
                i += 3
                continue
            }
        }
        if c == 43 { out.push(32) } else { out.push(c) }
        i += 1
    }
    out.to_str()
}

fn strip_tags(s: str) -> str {
    if str.find(s, "<") < 0 { return util.str_clone(s) }
    let d = html.to_markdown(s)
    util.replace_all(util.replace_all(d.markdown, "**", ""), "\n", " ")
}

pub fn parse_duckduckgo(page: str, mut hits: Vec[Hit]) {
    var pos: i64 = 0
    let plen = str.len(page)
    while pos < plen {
        let sub = str.slice(page, pos, plen)
        let rel_i = str.find(sub, "class=\"result__a\"")
        if rel_i < 0 { break }
        let i = pos + rel_i
        let tag_start = str.rfind(str.slice(page, 0, i), "<a")
        if tag_start < 0 { break }
        let rel_gt = str.find(str.slice(page, i, plen), ">")
        if rel_gt < 0 { break }
        let tag_end = i + rel_gt
        let rel_close = str.find(str.slice(page, tag_end, plen), "</a>")
        if rel_close < 0 { break }
        let close = tag_end + rel_close
        pos = close
        let tag = str.slice(page, tag_start, tag_end)
        let ha = str.find(tag, "href=\"")
        if ha < 0 { continue }
        let rel_he = str.find(str.slice(tag, ha + 6, str.len(tag)), "\"")
        if rel_he < 0 { continue }
        var href = html.decode_entities(str.slice(tag, ha + 6, ha + 6 + rel_he))
        let uddg = str.find(href, "uddg=")
        if uddg >= 0 {
            let rest = str.slice(href, uddg + 5, str.len(href))
            let amp = str.find(rest, "&")
            href = percent_decode(if amp >= 0 { str.slice(rest, 0, amp) } else { rest })
        }
        if str.starts_with(href, "//") { href = "https:" + href }
        if !str.starts_with(href, "http") { continue }
        if str.find(href, "duckduckgo.com/y.js") >= 0 { continue }
        let title = html.decode_entities(strip_tags(str.slice(page, tag_end + 1, close)))
        var snippet = ""
        let rel_next = str.find(str.slice(page, close, plen), "class=\"result__a\"")
        let next = if rel_next >= 0 { close + rel_next } else { plen }
        let region = str.slice(page, close, next)
        let si = str.find(region, "result__snippet")
        if si >= 0 {
            let gt = str.find(str.slice(region, si, str.len(region)), ">")
            if gt >= 0 {
                let s_body_start = si + gt + 1
                let s_end = str.find(str.slice(region, s_body_start, str.len(region)), "</a>")
                if s_end >= 0 {
                    snippet = html.decode_entities(strip_tags(str.slice(region, s_body_start, s_body_start + s_end)))
                }
            }
        }
        hits.push(Hit { title: title, url: href, snippet: snippet })
    }
}

@cold
pub fn search_tool(e: WebEnv, input_json: str) -> tools.ToolOutput with fs.Read {
    let doc = json.parse(input_json)
    if !doc.is_valid() { return tools.err_out("invalid json") }
    let query = util.trim_space(json_util.obj_str_or(doc, 0, "query", ""))
    if str.len(query) == 0 { return tools.err_out("query is required") }
    if !e.network_enabled {
        return tools.err_out("network access is off (network: false / --no-net)")
    }
    var max_r = json_util.obj_i64_or(doc, 0, "max_results", 8)
    if max_r < 1 { max_r = 1 }
    if max_r > 20 { max_r = 20 }
    let allowed = json_util.arr_strings(doc, doc.obj_find(0, "allowed_domains"))
    let blocked = json_util.arr_strings(doc, doc.obj_find(0, "blocked_domains"))

    var q = query
    var ai: i64 = 0
    while ai < allowed.len() {
        q = q + (if ai == 0 { " " } else { " OR " }) + "site:" + allowed.get(ai)
        ai += 1
    }

    var backend = e.search_backend
    var key = ""
    if str.len(e.search_key_env) > 0 { key = util.env_get(e.env, e.search_key_env) }
    if str.len(e.search_key_keychain) > 0 { key = secrets.keychain_get(e.env, e.search_key_keychain) }
    if backend == BACKEND_AUTO {
        if str.len(util.env_get(e.env, "BRAVE_API_KEY")) > 0 {
            backend = BACKEND_BRAVE; key = util.env_get(e.env, "BRAVE_API_KEY")
        } else if str.len(util.env_get(e.env, "TAVILY_API_KEY")) > 0 {
            backend = BACKEND_TAVILY; key = util.env_get(e.env, "TAVILY_API_KEY")
        } else if str.len(util.env_get(e.env, "EXA_API_KEY")) > 0 {
            backend = BACKEND_EXA; key = util.env_get(e.env, "EXA_API_KEY")
        } else {
            backend = BACKEND_DUCKDUCKGO
        }
    } else if str.len(key) == 0 {
        if backend == BACKEND_BRAVE { key = util.env_get(e.env, "BRAVE_API_KEY") }
        else if backend == BACKEND_TAVILY { key = util.env_get(e.env, "TAVILY_API_KEY") }
        else if backend == BACKEND_EXA { key = util.env_get(e.env, "EXA_API_KEY") }
    }
    let needs_key = backend == BACKEND_BRAVE || backend == BACKEND_TAVILY || backend == BACKEND_EXA
    if needs_key && str.len(key) == 0 {
        return tools.err_out("web_search provider " + backend_name(backend) + " needs an API key (set web_search.api_key in config, or its env var)")
    }

    var hits: Vec[Hit] = Vec.new()
    let err = run_backend(e, backend, key, q, max_r * 2, mut hits)
    if str.len(err) > 0 {
        return tools.err_out("web_search (" + backend_name(backend) + ") failed: " + err)
    }

    var sb = StringBuilder.new()
    sb.push_str("Results for \"" + query + "\" (via " + backend_name(backend) + "):\n")
    var n: i64 = 0
    var hi: i64 = 0
    while hi < hits.len() {
        let h = hits[hi]
        hi += 1
        let host = host_of(h.url)
        if str.len(host) == 0 { continue }
        if allowed.len() > 0 && !is_trusted_host(allowed, host) { continue }
        if blocked.len() > 0 && is_trusted_host(blocked, host) { continue }
        n += 1
        sb.push_str("\n" + str.from_i64(n) + ". " + util.first_line(h.title, 200) + "\n   " + h.url + "\n")
        let snip = util.trim_space(h.snippet)
        if str.len(snip) > 0 {
            sb.push_str("   " + util.cut_utf8(collapse_ws(snip), 400) + "\n")
        }
        if n >= max_r { break }
    }
    if n == 0 {
        return tools.ok_out("No results for \"" + query + "\" (via " + backend_name(backend) + ")")
    }
    tools.ok_out(sb.finish())
}

fn run_backend(e: WebEnv, backend: i64, key: str, q: str, n_in: i64, mut hits: Vec[Hit]) -> str with fs.Read {
    let n = if n_in < 20 { n_in } else { 20 }
    let qe = percent_encode(q)
    if backend == BACKEND_BRAVE {
        let url = "https://api.search.brave.com/res/v1/web/search?q=" + qe + "&count=" + str.from_i64(n)
        let res = transport.fetch(e.env, "GET", url, "", "", "X-Subscription-Token: " + key + "\nAccept: application/json\n", transport.DEFAULT_FETCH_TIMEOUT_MS, 2097152, e.cancel)
        if !res.ok { return res.err }
        if res.status != 200 { return "HTTP " + str.from_i64(res.status) + " " + util.first_line(util.trim_space(res.body_str), 200) }
        let d = json.parse(res.body_str)
        if !d.is_valid() { return "the response is not JSON" }
        let web_idx = d.obj_find(0, "web")
        if web_idx >= 0 {
            let arr = d.obj_find(web_idx, "results")
            collect_json_hits(d, arr, "title", "url", "description", true, mut hits)
        }
        return ""
    }
    if backend == BACKEND_TAVILY {
        let body = "{\"query\":" + json_util.quote(q) + ",\"max_results\":" + str.from_i64(n) + "}"
        let res = transport.fetch(e.env, "POST", "https://api.tavily.com/search", body, "application/json", "Authorization: Bearer " + key + "\n", transport.DEFAULT_FETCH_TIMEOUT_MS, 2097152, e.cancel)
        if !res.ok { return res.err }
        if res.status != 200 { return "HTTP " + str.from_i64(res.status) + " " + util.first_line(util.trim_space(res.body_str), 200) }
        let d = json.parse(res.body_str)
        if !d.is_valid() { return "the response is not JSON" }
        collect_json_hits(d, d.obj_find(0, "results"), "title", "url", "content", false, mut hits)
        return ""
    }
    if backend == BACKEND_EXA {
        let body = "{\"query\":" + json_util.quote(q) + ",\"numResults\":" + str.from_i64(n) + ",\"contents\":{\"text\":{\"maxCharacters\":400}}}"
        let res = transport.fetch(e.env, "POST", "https://api.exa.ai/search", body, "application/json", "x-api-key: " + key + "\n", transport.DEFAULT_FETCH_TIMEOUT_MS, 2097152, e.cancel)
        if !res.ok { return res.err }
        if res.status != 200 { return "HTTP " + str.from_i64(res.status) + " " + util.first_line(util.trim_space(res.body_str), 200) }
        let d = json.parse(res.body_str)
        if !d.is_valid() { return "the response is not JSON" }
        collect_json_hits(d, d.obj_find(0, "results"), "title", "url", "text", false, mut hits)
        return ""
    }
    if backend == BACKEND_SEARXNG {
        let base = util.trim_end_chars(e.search_url, "/")
        let url = base + "/search?q=" + qe + "&format=json"
        let res = transport.fetch(e.env, "GET", url, "", "", "", transport.DEFAULT_FETCH_TIMEOUT_MS, 2097152, e.cancel)
        if !res.ok { return res.err }
        if res.status != 200 { return "HTTP " + str.from_i64(res.status) + " " + util.first_line(util.trim_space(res.body_str), 200) }
        let d = json.parse(res.body_str)
        if !d.is_valid() { return "the response is not JSON" }
        collect_json_hits(d, d.obj_find(0, "results"), "title", "url", "content", false, mut hits)
        return ""
    }
    // DuckDuckGo keyless HTML fallback
    let body = "q=" + qe + "&kl=wt-wt"
    let hdrs = "User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36\n"
    let res = transport.fetch(e.env, "POST", "https://html.duckduckgo.com/html/", body, "application/x-www-form-urlencoded", hdrs, transport.DEFAULT_FETCH_TIMEOUT_MS, 2097152, e.cancel)
    if !res.ok { return res.err }
    if res.status != 200 { return "HTTP " + str.from_i64(res.status) }
    parse_duckduckgo(res.body_str, mut hits)
    ""
}

fn collect_json_hits(d: json.JsonDoc, arr: i64, k_title: str, k_url: str, k_snip: str, strip: bool, mut hits: Vec[Hit]) {
    if arr < 0 || d.node_kind(arr) != json_util.J_ARRAY { return }
    let end = d.node_end(arr)
    var cur = arr + 1
    while cur < end {
        if d.node_kind(cur) == json_util.J_OBJECT {
            let t = json_util.obj_str_or(d, cur, k_title, "")
            let u = json_util.obj_str_or(d, cur, k_url, "")
            let sn = json_util.obj_str_or(d, cur, k_snip, "")
            hits.push(Hit { title: t, url: u, snippet: if strip { strip_tags(sn) } else { sn } })
        }
        cur = d.node_next(cur)
    }
}

test "web address policy and duckduckgo parser" {
    assert(check_host("localhost", false) == BLOCK_LITERAL)
    assert(check_host("localhost", true) == BLOCK_LITERAL)
    assert(check_host("127.0.0.1", true) == BLOCK_LITERAL)
    assert(check_host("127.1", true) == BLOCK_LITERAL)
    assert(check_host("0177.0.0.1", true) == BLOCK_LITERAL)
    assert(check_host("0x7f000001", true) == BLOCK_LITERAL)
    assert(check_host("2130706433", true) == BLOCK_LITERAL)
    assert(check_host("169.254.169.254", true) == BLOCK_LITERAL)
    assert(check_host("metadata.google.internal", true) == BLOCK_LITERAL)
    assert(check_host("::1", true) == BLOCK_LITERAL)
    assert(check_host("fd00::1", true) == BLOCK_LITERAL)
    assert(check_host("93.184.216.34", true) == BLOCK_NONE)
    assert(check_host("2606:4700::1111", true) == BLOCK_NONE)
    assert(str.eq(host_of("https://Example.com/x?y"), "example.com"))
    assert(str.eq(host_of("http://[::1]:8080/"), "::1"))
    assert(str.len(host_of("file:///etc/passwd")) == 0)
    assert(host_matches("example.com", "docs.example.com"))
    assert(!host_matches("example.com", "badexample.com"))

    let page = "<div class=\"result\"><h2><a rel=\"nofollow\" class=\"result__a\" href=\"//duckduckgo.com/l/?uddg=https%3A%2F%2Fziglang.org%2Fdocs%2F&amp;rut=x\">Zig <b>Docs</b></a></h2><a class=\"result__snippet\" href=\"x\">The <b>Zig</b> language &amp; std.</a></div><div class=\"result\"><a class=\"result__a\" href=\"https://example.com/\">Example</a></div>"
    var hits: Vec[Hit] = Vec.new()
    parse_duckduckgo(page, mut hits)
    assert(hits.len() == 2)
    assert(str.eq(hits[0].url, "https://ziglang.org/docs/"))
    assert(str.eq(hits[0].title, "Zig Docs"))
    assert(str.eq(hits[0].snippet, "The Zig language & std."))
    assert(str.eq(hits[1].url, "https://example.com/"))
}
