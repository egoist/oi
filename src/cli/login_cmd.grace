//! `oi login`, `oi logout`, and `oi usage`: subscription sign-ins.

use std.str
use std.fs
use util
use oauth
use subscription
use kernel

const USAGE_TEXT: str =
    "usage:\n" +
    "  oi login codex [--device] sign in with a ChatGPT plan (Plus, Pro, Business, Enterprise, Edu)\n" +
    "  oi login grok [--device]  sign in with a SuperGrok or X Premium plan\n" +
    "  oi login                  show which subscriptions are signed in\n" +
    "  oi logout <codex|grok>    sign out and revoke the stored tokens\n" +
    "  oi usage [codex] [--json] show the plan's usage limits\n\n" +
    "A browser opens to sign in (OI_NO_BROWSER=1 only prints the URL). Pass --device on\n" +
    "headless or remote machines to print a code to enter on another device instead of\n" +
    "using a loopback redirect. The tokens are stored in the OS keychain; models are then\n" +
    "available as codex/<model> and grok/<model>.\n"

fn is_help(s: str) -> bool {
    str.eq(s, "help") || str.eq(s, "-h") || str.eq(s, "--help")
}

fn format_age(secs_in: i64) -> str {
    let secs = if secs_in < 0 { 0 } else { secs_in }
    let d = secs / 86400
    let h = (secs % 86400) / 3600
    let m = (secs % 3600) / 60
    if d > 0 { return str.from_i64(d) + "d" + str.from_i64(h) + "h" }
    if h > 0 { return str.from_i64(h) + "h" + str.from_i64(m) + "m" }
    if m > 0 { return str.from_i64(m) + "m" + str.from_i64(secs % 60) + "s" }
    str.from_i64(secs) + "s"
}

fn pad_right(s: str, width: i64) -> str {
    var sb = StringBuilder.new()
    sb.push_str(s)
    var n = str.len(s)
    while n < width { sb.push_byte(32); n += 1 }
    sb.finish()
}

fn print_status(k: kernel.Kernel) with fs.Read {
    let now = oauth.now_s()
    var kind: i64 = subscription.KIND_CODEX
    while kind <= subscription.KIND_GROK {
        let id = subscription.kind_id(kind)
        let name = subscription.kind_name(kind)
        let plans = subscription.kind_plans(kind)
        let l = subscription.load_login(k.env, kind)
        if l.valid {
            let who = subscription.describe_login(l)
            let left = if l.expires_at == 0 { "" }
                       else if l.expires_at <= now { " \u{00B7} token expired, refreshes on use" }
                       else { " \u{00B7} token valid for " + format_age(l.expires_at - now) }
            let sep = if str.len(who) > 0 { " \u{00B7} " } else { "" }
            println(pad_right(id, 6) + " signed in to " + name + sep + who + left)
        } else {
            println(pad_right(id, 6) + " not signed in \u{00B7} `oi login " + id + "` (" + plans + ")")
        }
        kind += 1
    }
}

@cold
pub fn login(mut k: kernel.Kernel, rest: StrVec) -> i64 with fs.Read + fs.Write {
    var kind: i64 = subscription.KIND_NONE
    var device = false
    var i: i64 = 0
    while i < rest.len() {
        let arg = rest.get(i)
        if is_help(arg) {
            print(USAGE_TEXT)
            return 0
        } else if str.eq(arg, "--device") {
            device = true
        } else {
            let kd = subscription.parse_kind(arg)
            if kd == subscription.KIND_NONE {
                eprintln("oi login: unknown subscription \"" + arg + "\" (codex or grok)")
                return 2
            }
            kind = kd
        }
        i += 1
    }
    if kind == subscription.KIND_NONE {
        if device {
            eprintln("oi login: --device requires a subscription (codex or grok)")
            return 2
        }
        print_status(k)
        return 0
    }
    let name = subscription.kind_name(kind)
    let id = subscription.kind_id(kind)
    let res = if device {
        subscription.login_device(k.env, k.catalog, kind, k.global_cancel())
    } else {
        subscription.login_browser(k.env, k.catalog, kind, k.global_cancel())
    }
    if !res.ok {
        eprintln("oi: " + name + " sign-in failed: " + res.err)
        return 1
    }
    let who = subscription.describe_login(res.login)
    let wrap = if str.len(who) > 0 { " (" + who + ")" } else { "" }
    println("Signed in to " + name + wrap + ".")
    subscription.load_models_into(mut k.catalog, k.env)
    var found = StrVec.new()
    var mi: i64 = 0
    while mi < k.catalog.m_id.len() {
        if str.eq(k.catalog.m_provider.get(mi), id) {
            found.push(k.catalog.m_id.get(mi))
        }
        mi += 1
    }
    if found.len() > 0 {
        var sb = StringBuilder.new()
        sb.push_str("Models:")
        var fi: i64 = 0
        while fi < found.len() {
            sb.push_str(" " + id + "/" + found.get(fi))
            fi += 1
        }
        println(sb.finish())
        println("Use one with `oi -m " + id + "/" + found.get(0) + "`, or /model " + id + "/ in the UI.")
    }
    0
}

@cold
pub fn logout(k: kernel.Kernel, rest: StrVec) -> i64 with fs.Read + fs.Write {
    if rest.len() != 1 || is_help(rest.get(0)) {
        eprint(USAGE_TEXT)
        return 2
    }
    let kind = subscription.parse_kind(rest.get(0))
    if kind == subscription.KIND_NONE {
        eprintln("oi logout: unknown subscription \"" + rest.get(0) + "\" (codex or grok)")
        return 2
    }
    if !subscription.logout(k.env, kind, k.global_cancel()) {
        eprintln("not signed in to " + subscription.kind_name(kind))
        return 1
    }
    eprintln("signed out of " + subscription.kind_name(kind))
    0
}

@cold
pub fn usage(k: kernel.Kernel, rest: StrVec) -> i64 with fs.Read + fs.Write {
    var raw = false
    var kind: i64 = subscription.KIND_NONE
    var i: i64 = 0
    while i < rest.len() {
        let arg = rest.get(i)
        if is_help(arg) { eprint(USAGE_TEXT); return 2 }
        if str.eq(arg, "--json") {
            raw = true
        } else {
            let kd = subscription.parse_kind(arg)
            if kd == subscription.KIND_NONE { eprint(USAGE_TEXT); return 2 }
            kind = kd
        }
        i += 1
    }
    if kind == subscription.KIND_NONE {
        kind = subscription.kind_of_provider(k.model.provider)
    }
    if kind == subscription.KIND_NONE {
        if subscription.load_login(k.env, subscription.KIND_CODEX).valid {
            kind = subscription.KIND_CODEX
        } else if subscription.load_login(k.env, subscription.KIND_GROK).valid {
            kind = subscription.KIND_GROK
        }
    }
    if kind == subscription.KIND_NONE {
        eprintln("oi: not signed in to a subscription (`oi login codex` or `oi login grok`)")
        return 1
    }
    let out = subscription.usage_report(k.env, k.catalog, kind, raw, k.global_cancel())
    if str.starts_with(out, "ERROR: ") {
        eprintln("oi: " + str.slice(out, 7, str.len(out)))
        return 1
    }
    print(out)
    0
}
