//! `oi mcp ...`: server status, OAuth login/logout, and direct access to
//! MCP resources and prompts.

use std.str
use std.fs
use util
use json_util
use secrets
use engine_types
use plane.mcp
use kernel

const USAGE: str =
    "usage:\n" +
    "  oi mcp list                         configured servers: transport, catalog cache, auth\n" +
    "  oi mcp login <server> [--scope <s>] authorize an HTTP server with OAuth (opens a browser;\n" +
    "                                      OI_NO_BROWSER=1 only prints the URL)\n" +
    "  oi mcp logout <server>              forget a server's stored OAuth tokens\n" +
    "  oi mcp resources [server]           list resources (JSON)\n" +
    "  oi mcp read <server> <uri>          read a resource (JSON)\n" +
    "  oi mcp prompts                      list prompts (JSON)\n" +
    "  oi mcp prompt <server> <name> [arg=value ...]\n" +
    "                                      expand a prompt (JSON)\n"

fn bad() -> i64 {
    eprint(USAGE)
    2
}

@cold
pub fn run(mut k: kernel.Kernel, rest: StrVec) -> i64 with fs.Read + fs.Write {
    let sub = if rest.len() > 0 { rest.get(0) } else { "list" }
    var args = StrVec.new()
    var i: i64 = 1
    while i < rest.len() { args.push(rest.get(i)); i += 1 }

    if str.eq(sub, "help") || str.eq(sub, "-h") || str.eq(sub, "--help") {
        print(USAGE)
        return 0
    }
    var sup = mcp.new_supervisor()
    let cerr = sup.load_config(k.env, k.cfg)
    if str.len(cerr) > 0 {
        eprintln("oi: " + cerr)
        return 1
    }
    defer { sup.shutdown(k.env) }

    if str.eq(sub, "list") {
        print(mcp.cli_list(sup, k.env, mut k.store))
        return 0
    }
    if str.eq(sub, "logout") {
        if args.len() != 1 { return bad() }
        if mcp.cli_logout(sup, k.env, mut k.store, args.get(0)) {
            println("removed the stored OAuth tokens of " + args.get(0))
            return 0
        }
        println(args.get(0) + " has no stored OAuth tokens")
        return 1
    }
    if str.eq(sub, "login") {
        if args.len() == 0 { return bad() }
        var server_name = ""
        var extra_scopes = ""
        var ai: i64 = 0
        while ai < args.len() {
            let a = args.get(ai)
            if str.eq(a, "--scope") || str.eq(a, "--scopes") {
                if ai + 1 >= args.len() { return bad() }
                ai += 1
                extra_scopes = args.get(ai)
            } else if str.starts_with(a, "--scope=") {
                extra_scopes = str.slice(a, 8, str.len(a))
            } else if str.len(server_name) == 0 {
                server_name = a
            } else {
                return bad()
            }
            ai += 1
        }
        if str.len(server_name) == 0 { return bad() }
        let lerr = mcp.cli_login(sup, k.env, mut k.store, server_name, extra_scopes, k.global_cancel())
        if str.len(lerr) > 0 {
            eprintln("oi: login failed: " + lerr)
            return 1
        }
        let item = "mcp-oauth:" + server_name
        println("Logged in to " + server_name + "; tokens are stored in " + secrets.store_of(k.env, item) + " as " + item + ".")
        return 0
    }

    let who = engine_types.SessionRef { sid: "", cwd: util.str_clone(k.cfg.cwd) }
    let roots = k.scopes.write_roots(k.cfg, k.env, k.base_scope_id)

    if str.eq(sub, "resources") {
        if args.len() > 1 { return bad() }
        let filter = if args.len() == 1 { args.get(0) } else { "" }
        k.ensure_child_env()
        return run_list_cli(mut sup, k, roots, who, filter, false)
    }
    if str.eq(sub, "prompts") {
        if args.len() != 0 { return bad() }
        k.ensure_child_env()
        return run_list_cli(mut sup, k, roots, who, "", true)
    }
    if str.eq(sub, "read") {
        if args.len() != 2 { return bad() }
        let idx = sup.find_server_for(args.get(0), who)
        if idx < 0 { eprintln("oi: unknown MCP server \"" + args.get(0) + "\""); return 1 }
        sup.prepare_server(idx, k.env, k.cfg, k.self_exe, roots)
        k.ensure_child_env()
        let s = sup.servers[idx]
        let r = mcp.worker_read_resource(s.spec, k.env, k.child_env, s.conn, s.meta, s.tools_changed, s.resources_changed, s.prompts_changed, s.sub_stop, args.get(1))
        if !r.ok { eprintln("oi: " + r.text); return 1 }
        println(r.text)
        return 0
    }
    if str.eq(sub, "prompt") {
        if args.len() < 2 { return bad() }
        let idx = sup.find_server_for(args.get(0), who)
        if idx < 0 { eprintln("oi: unknown MCP server \"" + args.get(0) + "\""); return 1 }
        var sb = StringBuilder.new()
        sb.push_byte(123)
        var ai: i64 = 2
        while ai < args.len() {
            let kv = args.get(ai)
            let eq = str.find(kv, "=")
            if eq < 0 { return bad() }
            if ai > 2 { sb.push_byte(44) }
            json_util.push_quoted(mut sb, str.slice(kv, 0, eq))
            sb.push_byte(58)
            json_util.push_quoted(mut sb, str.slice(kv, eq + 1, str.len(kv)))
            ai += 1
        }
        sb.push_byte(125)
        sup.prepare_server(idx, k.env, k.cfg, k.self_exe, roots)
        k.ensure_child_env()
        let s = sup.servers[idx]
        let r = mcp.worker_get_prompt(s.spec, k.env, k.child_env, s.conn, s.meta, s.tools_changed, s.resources_changed, s.prompts_changed, s.sub_stop, args.get(1), sb.finish())
        if !r.ok { eprintln("oi: " + r.text); return 1 }
        println(r.text)
        return 0
    }

    eprintln("oi mcp: unknown subcommand \"" + sub + "\"")
    eprint(USAGE)
    2
}

fn run_list_cli(
    mut sup: mcp.Supervisor,
    k: kernel.Kernel,
    roots: StrVec,
    who: engine_types.SessionRef,
    filter: str,
    is_prompts: bool,
) -> i64 with fs.Read + fs.Write {
    let strict = str.len(filter) > 0
    var targets = Vec[i64].new()
    if strict {
        let idx = sup.find_server_for(filter, who)
        if idx < 0 {
            eprintln("oi: unknown MCP server \"" + filter + "\"")
            return 1
        }
        targets.push(idx)
    } else {
        var i: i64 = 0
        while i < sup.servers.len() {
            if sup.visible(i, who) { targets.push(i) }
            i += 1
        }
    }
    var items = StrVec.new()
    var errs = StrVec.new()
    var ti: i64 = 0
    while ti < targets.len() {
        let idx = targets[ti]
        sup.prepare_server(idx, k.env, k.cfg, k.self_exe, roots)
        let s = sup.servers[idx]
        let r = mcp.worker_list_items(s.spec, k.env, k.child_env, s.conn, s.meta, s.tools_changed, s.resources_changed, s.prompts_changed, s.sub_stop, is_prompts, strict)
        if r.ok {
            if str.len(r.text) > 0 { items.push(r.text) }
        } else {
            errs.push(s.spec.name + ": " + r.text)
        }
        ti += 1
    }
    let key = if is_prompts { "prompts" } else { "resources" }
    var sb = StringBuilder.new()
    sb.push_str("{\"" + key + "\":[")
    var i: i64 = 0
    while i < items.len() {
        if i > 0 { sb.push_byte(44) }
        sb.push_str(items.get(i))
        i += 1
    }
    sb.push_byte(93)
    if errs.len() > 0 {
        sb.push_str(",\"errors\":")
        json_util.push_quoted(mut sb, util.join_strvec(errs, "; "))
    }
    sb.push_byte(125)
    println(sb.finish())
    0
}
