//! MCP supervisor: a lazy pool of MCP servers, over stdio or streamable
//! HTTP (2025-06-18).
//!
//!  * Config lives in ~/.config/oi/mcp.json and <cwd>/.oi/mcp.json.
//!    Plaintext credentials are rejected: env values and HTTP headers must
//!    be {"env": "VAR"} or {"keychain": "name"} refs unless the name and
//!    value are obviously not secret.
//!  * Servers are started only when tool_search needs a catalog that is not
//!    cached in SQLite, or when one of their tools, resources or prompts is
//!    used. stdio servers run under the same OS sandbox as bash; HTTP
//!    servers are reached in-process and only while network access is on.
//!  * Remote servers may require OAuth (oauth.zig): `oi mcp login` stores
//!    tokens in the keychain, sessions refresh them.
//!  * All protocol I/O happens on worker jobs, one mutex per server. The
//!    catalog cache and the secret set are only touched in continuations,
//!    on the main thread.

const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const json = @import("../json.zig");
const util = @import("../util.zig");
const secrets = @import("../secrets.zig");
const sandbox = @import("../sandbox.zig");
const platform = @import("../platform.zig");
const Store = @import("../Store.zig");
const Kernel = @import("../Kernel.zig");
const oauth = @import("../oauth.zig");
const mhttp = @import("mcp_http.zig");
const Cont = Kernel.Cont;
const Result = Kernel.Result;

pub const protocol_version = "2025-06-18";
/// Versions an HTTP server may answer initialize with.
const http_versions = [_][]const u8{ protocol_version, "2025-03-26" };
const oi_version = @import("build_options").version;

const init_timeout_ms = 30_000;
const list_timeout_ms = 30_000;
const call_timeout_ms = 120_000;
const notify_timeout_ms = 10_000;
const delete_timeout_ms = 3_000;

/// One env entry or HTTP header of a server: a literal or a reference to
/// a credential.
pub const EnvRef = struct {
    name: []const u8,
    literal: []const u8 = "",
    /// {"env": VAR}: read from oi's own environment.
    env: []const u8 = "",
    /// {"keychain": name}: read from the OS keychain.
    keychain: []const u8 = "",
    /// Prepended to a resolved credential ("Bearer ").
    prefix: []const u8 = "",
};

pub const Transport = enum { stdio, http };

pub const OAuthConfig = struct {
    /// A pre-registered client; without one oi registers dynamically.
    client_id: []const u8 = "",
    /// Only as an {"env"} / {"keychain"} ref.
    client_secret: ?EnvRef = null,
    /// Space-separated; overrides the server's suggestion.
    scopes: []const u8 = "",
    /// Fixed loopback port for the redirect (0 = any free port).
    redirect_port: u16 = 0,
    configured: bool = false,
};

/// What a server's initialize result advertised.
pub const Caps = struct {
    tools: bool = false,
    resources: bool = false,
    prompts: bool = false,
};

pub const Server = struct {
    name: []const u8,
    transport: Transport = .stdio,
    command: []const u8 = "",
    args: []const []const u8 = &.{},
    env: []const EnvRef = &.{},
    url: []const u8 = "",
    headers: []const EnvRef = &.{},
    oauth: OAuthConfig = .{},
    description: []const u8 = "",
    /// Added by an ACP client (session/new, session/resume): its env and
    /// headers are literals the client owns, and it never loads OAuth
    /// tokens stored under its name.
    acp: bool = false,

    /// Held by the worker job talking to the server.
    mu: Io.Mutex = .init,
    child: ?std.process.Child = null,
    /// Bytes read past the last line (gpa).
    buf: std.ArrayList(u8) = .empty,
    next_id: i64 = 0,
    /// The sandbox-wrapped argv, computed on the main thread (kernel arena).
    argv: []const []const u8 = &.{},

    // HTTP connection state, under `mu`; `conn` is freed when it ends.
    conn: ?std.heap.ArenaAllocator = null,
    connected: bool = false,
    session_id: []const u8 = "",
    protocol: []const u8 = "",
    http_headers: []const mhttp.Header = &.{},
    tokens: ?oauth.Tokens = null,

    /// Guards `new_secrets` and the init info below, which the main thread
    /// reads.
    secrets_mu: Io.Mutex = .init,
    /// Credentials resolved on a worker, drained into k.secrets on the main
    /// thread (gpa-owned).
    new_secrets: std.ArrayList(secrets.Secret) = .empty,
    caps: Caps = .{},
    caps_known: bool = false,
    /// From the last initialize result (gpa).
    instructions: std.ArrayList(u8) = .empty,
    server_info: std.ArrayList(u8) = .empty,
    /// Set by notifications/tools/list_changed; the next continuation on
    /// the main thread drops the cached catalog.
    tools_changed: std.atomic.Value(bool) = .init(false),
};

/// Snapshot of a server's initialize result (main thread).
pub const Info = struct {
    caps: Caps,
    /// False until the server has been initialized once in this process.
    known: bool,
    instructions: []const u8,
    /// serverInfo as JSON ("" when unknown).
    server_info: []const u8,
};

pub const Supervisor = struct {
    servers: std.ArrayList(*Server) = .empty,

    /// Loads both mcp.json files (kernel arena). A bad file is a hard error:
    /// running with a half-understood credential policy is worse than not
    /// running.
    pub fn loadConfig(sup: *Supervisor, k: *Kernel, diag: *Kernel.Diagnostic) error{ InvalidConfig, OutOfMemory }!void {
        const a = k.arena.allocator();
        const files = [_][]const u8{
            try util.join(a, &.{ try util.configHome(a, k.env), "mcp.json" }),
            try util.join(a, &.{ k.cfg.cwd, ".oi", "mcp.json" }),
        };
        for (files) |path| {
            const data = util.readFile(a, k.io, path, 4 << 20) orelse continue;
            const v = json.parseOrNull(a, data) orelse return diag.set("{s}: invalid JSON", .{path});
            const servers = json.get(v, "servers") orelse json.get(v, "mcpServers") orelse continue;
            if (servers != .object) continue;
            var it = servers.object.iterator();
            while (it.next()) |e| {
                if (try sup.addServer(a, e.key_ptr.*, e.value_ptr.*)) |msg| {
                    return diag.set("{s}: server \"{s}\": {s}", .{ path, e.key_ptr.*, msg });
                }
            }
        }
    }

    /// Validates and adds one server definition (strings borrowed from `sv`,
    /// which must live as long as `a`). Returns why it was rejected.
    pub fn addServer(sup: *Supervisor, a: Allocator, name: []const u8, sv: json.Value) Allocator.Error!?[]const u8 {
        if (name.len == 0) return "server names may not be empty";
        for (name) |ch| {
            if (!(std.ascii.isAlphanumeric(ch) or ch == '-')) return "server names may only use [A-Za-z0-9-]";
        }
        const command = json.str(sv, "command");
        const url = json.str(sv, "url");
        const kind = if (json.str(sv, "transport").len > 0) json.str(sv, "transport") else json.str(sv, "type");
        if (std.mem.eql(u8, kind, "sse")) return "the legacy HTTP+SSE transport is not supported; use the server's streamable HTTP endpoint";
        if (command.len > 0 and url.len > 0) return "use either command (stdio) or url (HTTP), not both";
        if (command.len == 0 and url.len == 0) return "command or url is required";

        const s = try a.create(Server);
        s.* = .{ .name = name, .description = json.str(sv, "description") };
        if (command.len > 0) {
            if (json.get(sv, "headers") != null) return "headers apply to HTTP servers (url); stdio servers take env";
            if (json.get(sv, "oauth") != null) return "oauth applies to HTTP servers (url)";
            var args: std.ArrayList([]const u8) = .empty;
            for (json.arr(sv, "args")) |x| if (json.asStr(x)) |arg| try args.append(a, arg);
            var env: std.ArrayList(EnvRef) = .empty;
            if (try parseRefs(a, json.get(sv, "env"), "env", &env)) |msg| return msg;
            s.command = command;
            s.args = args.items;
            s.env = env.items;
        } else {
            if (!std.ascii.startsWithIgnoreCase(url, "https://") and !std.ascii.startsWithIgnoreCase(url, "http://")) return "url must be an http(s) URL";
            if (std.ascii.startsWithIgnoreCase(url, "http://") and !isLoopbackUrl(url)) return "remote MCP servers must use https (plain http is allowed for localhost only)";
            if (json.get(sv, "env") != null) return "env applies to stdio servers; HTTP servers take headers";
            var headers: std.ArrayList(EnvRef) = .empty;
            if (try parseRefs(a, json.get(sv, "headers"), "header", &headers)) |msg| return msg;
            s.transport = .http;
            s.url = url;
            s.headers = headers.items;
            if (json.get(sv, "oauth")) |o| {
                if (o != .object) return "oauth must be an object";
                s.oauth.configured = true;
                s.oauth.client_id = json.str(o, "client_id");
                if (json.get(o, "client_secret")) |cs| switch (cs) {
                    .object => {
                        const ref: EnvRef = .{ .name = "client_secret", .env = json.str(cs, "env"), .keychain = json.str(cs, "keychain") };
                        if (ref.env.len == 0 and ref.keychain.len == 0) return "oauth.client_secret: expected {\"env\": ...} or {\"keychain\": ...}";
                        s.oauth.client_secret = ref;
                    },
                    else => return "oauth.client_secret holds a plaintext credential; use {\"keychain\": \"<name>\"} (stored with oi secret set) or {\"env\": \"<VAR>\"}",
                };
                if (s.oauth.client_secret != null and s.oauth.client_id.len == 0) return "oauth.client_secret needs oauth.client_id";
                if (json.get(o, "scopes")) |sc| switch (sc) {
                    .string => |x| s.oauth.scopes = x,
                    .array => |xs| {
                        var b: std.ArrayList(u8) = .empty;
                        for (xs.items) |x| if (json.asStr(x)) |t| {
                            if (b.items.len > 0) try b.append(a, ' ');
                            try b.appendSlice(a, t);
                        };
                        s.oauth.scopes = b.items;
                    },
                    else => return "oauth.scopes must be a string or an array of strings",
                };
                const port = json.int(o, "redirect_port");
                if (port < 0 or port > 65535) return "oauth.redirect_port must be a port number";
                s.oauth.redirect_port = @intCast(port);
            }
        }
        try sup.servers.append(a, s);
        return null;
    }

    /// Adds the `mcpServers` of an ACP session/new or session/resume
    /// request. They join the pool for the rest of the process, next to the
    /// mcp.json servers; a server this connection already added with the
    /// same definition is reused. The client owns the env and header
    /// values, so plaintext credentials are accepted and every value is
    /// redacted like a resolved ref. The whole list is checked before any
    /// server is added. `untyped`: the transport of a server without a
    /// `type` ("stdio" in ACP v1, "" in v2, where it is required). Returns
    /// why it was rejected (main thread).
    pub fn addAcpServers(sup: *Supervisor, k: *Kernel, a: Allocator, list: []const json.Value, untyped: []const u8) Allocator.Error!?[]const u8 {
        const parsed = try a.alloc(Server, list.len);
        for (list, parsed, 0..) |sv, *s, i| {
            if (try parseAcpServer(a, sv, s, untyped)) |msg| return msg;
            for (parsed[0..i]) |*prev| {
                if (std.mem.eql(u8, prev.name, s.name)) return try std.fmt.allocPrint(a, "MCP server name \"{s}\" is used twice", .{s.name});
            }
            const old = sup.server(s.name) orelse continue;
            if (!old.acp) return try std.fmt.allocPrint(a, "MCP server name \"{s}\" is taken by a server in mcp.json", .{s.name});
            if (!sameAcpServer(old, s)) return try std.fmt.allocPrint(a, "MCP server \"{s}\" was added on this connection with a different definition", .{s.name});
        }
        const ka = k.arena.allocator();
        for (parsed) |*s| {
            if (sup.server(s.name) != null) continue;
            const added = try ka.create(Server);
            added.* = .{
                .name = try ka.dupe(u8, s.name),
                .transport = s.transport,
                .command = try ka.dupe(u8, s.command),
                .args = try dupeStrings(ka, s.args),
                .env = try dupeRefs(ka, s.env),
                .url = try ka.dupe(u8, s.url),
                .headers = try dupeRefs(ka, s.headers),
                .acp = true,
            };
            for (added.env) |e| k.secrets.add(ka, k.io, e.name, e.literal);
            for (added.headers) |h| {
                k.secrets.add(ka, k.io, h.name, h.literal);
                // "Bearer <token>": the token alone is the credential too
                if (looksLikeAuthValue(h.literal)) k.secrets.add(ka, k.io, h.name, util.trimSpace(h.literal[std.mem.findScalar(u8, h.literal, ' ').? + 1 ..]));
            }
            // a catalog cached under this name may be another server's
            k.store.catalogPut(added.name, &.{}) catch {};
            try sup.servers.append(ka, added);
        }
        return null;
    }

    pub fn server(sup: *const Supervisor, name: []const u8) ?*Server {
        for (sup.servers.items) |s| if (std.mem.eql(u8, s.name, name)) return s;
        return null;
    }

    /// Every cached catalog row (main thread).
    pub fn allRows(sup: *const Supervisor, k: *Kernel, a: Allocator) []const Store.CatalogRow {
        var out: std.ArrayList(Store.CatalogRow) = .empty;
        for (sup.servers.items) |s| {
            const rows = k.store.catalogGet(a, s.name) catch continue;
            out.appendSlice(a, rows) catch break;
        }
        return out.items;
    }

    /// The cached catalog row for "mcp__server__tool" (main thread).
    pub fn lookup(sup: *const Supervisor, k: *Kernel, a: Allocator, full: []const u8) ?Store.CatalogRow {
        const n = splitName(full) orelse return null;
        if (sup.server(n.server) == null) return null;
        const rows = k.store.catalogGet(a, n.server) catch return null;
        for (rows) |r| if (std.mem.eql(u8, r.name, n.tool)) return r;
        return null;
    }

    /// What a server's initialize advertised (main thread; strings in `a`).
    pub fn info(sup: *const Supervisor, k: *Kernel, a: Allocator, name: []const u8) ?Info {
        const s = sup.server(name) orelse return null;
        s.secrets_mu.lockUncancelable(k.io);
        defer s.secrets_mu.unlock(k.io);
        return .{
            .caps = s.caps,
            .known = s.caps_known,
            .instructions = a.dupe(u8, s.instructions.items) catch "",
            .server_info = a.dupe(u8, s.server_info.items) catch "",
        };
    }

    /// The `instructions` of every initialized server, one "## <server>"
    /// section each ("" when none). Main thread; allocated in `a`.
    pub fn instructions(sup: *const Supervisor, k: *Kernel, a: Allocator) []const u8 {
        var b: std.ArrayList(u8) = .empty;
        for (sup.servers.items) |s| {
            s.secrets_mu.lockUncancelable(k.io);
            defer s.secrets_mu.unlock(k.io);
            const text = util.trimSpace(s.instructions.items);
            if (text.len == 0) continue;
            b.print(a, "{s}## {s}\n{s}\n", .{ if (b.items.len > 0) "\n" else "", s.name, text }) catch break;
        }
        return b.items;
    }

    pub fn shutdown(sup: *Supervisor, k: *Kernel) void {
        for (sup.servers.items) |s| {
            s.mu.lockUncancelable(k.io);
            stop(s, k);
            s.mu.unlock(k.io);
            s.buf.deinit(k.gpa);
            drainSecrets(s, k);
            s.new_secrets.deinit(k.gpa);
            s.instructions.deinit(k.gpa);
            s.server_info.deinit(k.gpa);
        }
    }

    /// Connects (in parallel) to every configured server whose catalog is
    /// not cached yet, stores the catalogs, then settles `cont` (`ok` with
    /// "" or a note naming the servers that failed).
    pub fn ensureCatalogs(sup: *Supervisor, k: *Kernel, cont: Cont) void {
        var scratch: std.heap.ArenaAllocator = .init(k.gpa);
        defer scratch.deinit();
        const batch = k.gpa.create(Batch) catch return k.complete(cont, .failure("out of memory"));
        batch.* = .{ .cont = cont };
        for (sup.servers.items) |s| {
            applyListChanged(s, k);
            const rows = k.store.catalogGet(scratch.allocator(), s.name) catch &.{};
            if (rows.len > 0) continue;
            prepare(s, k) catch continue;
            const job = k.gpa.create(CatalogJob) catch continue;
            job.* = .{ .server = s, .batch = batch };
            batch.remaining += 1;
            k.spawn(.init(job, CatalogJob.done), CatalogJob.run, Worker{ .k = k, .server = s });
        }
        if (batch.remaining == 0) {
            k.gpa.destroy(batch);
            k.complete(cont, .success(""));
        }
    }

    /// Calls a tool. `cont` receives Result{ok = !isError, text = envelope}
    /// where the envelope is {"content": "<text>", "images": [{"media_type",
    /// "data"}]} (images omitted when none). A transport failure is a plain
    /// message with ok = false.
    pub fn call(sup: *Supervisor, k: *Kernel, server_name: []const u8, tool: []const u8, input: json.Value, cont: Cont) void {
        var tmp: std.heap.ArenaAllocator = .init(k.gpa);
        defer tmp.deinit();
        const text = json.stringify(tmp.allocator(), input) catch "{}";
        startOp(sup, k, server_name, .call, cont, &.{ tool, text });
    }

    /// Lists resources of one server, or of every server advertising them
    /// when `server_name` is "". Success text:
    /// {"resources": [{"server","uri","name","description","mimeType"}],
    ///  "errors": "<servers that failed, or empty>"}.
    pub fn listResources(sup: *Supervisor, k: *Kernel, server_name: []const u8, cont: Cont) void {
        fanOut(sup, k, server_name, .resources, cont);
    }

    /// Reads one resource; success text is the tool-result envelope, with a
    /// "--- <uri>" header per item when there are several.
    pub fn readResource(sup: *Supervisor, k: *Kernel, server_name: []const u8, uri: []const u8, cont: Cont) void {
        startOp(sup, k, server_name, .read_resource, cont, &.{uri});
    }

    /// Lists prompts of every server advertising them. Success text:
    /// {"prompts": [{"server","name","description","arguments":
    ///  [{"name","description","required"}]}], "errors": "..."}.
    pub fn listPrompts(sup: *Supervisor, k: *Kernel, cont: Cont) void {
        fanOut(sup, k, "", .prompts, cont);
    }

    /// Expands a prompt; `args` is an object of strings. Success text:
    /// {"messages": [{"role": "user"|"assistant", "text"}], "images": [...]}.
    pub fn getPrompt(sup: *Supervisor, k: *Kernel, server_name: []const u8, name: []const u8, args: json.Value, cont: Cont) void {
        var tmp: std.heap.ArenaAllocator = .init(k.gpa);
        defer tmp.deinit();
        const text = json.stringify(tmp.allocator(), if (args == .object) args else json.emptyObject()) catch "{}";
        startOp(sup, k, server_name, .get_prompt, cont, &.{ name, text });
    }

    // ---- CLI (oi mcp ...) ------------------------------------------------------------

    /// `oi mcp list`: servers, transport, catalog cache and auth status.
    pub fn cliList(sup: *Supervisor, k: *Kernel, a: Allocator, w: *Io.Writer) Io.Writer.Error!void {
        if (sup.servers.items.len == 0) {
            try w.writeAll("no MCP servers configured (.oi/mcp.json or ~/.config/oi/mcp.json)\n");
            return;
        }
        var width: usize = 4;
        for (sup.servers.items) |s| width = @max(width, s.name.len);
        for (sup.servers.items) |s| {
            const rows = k.store.catalogGet(a, s.name) catch &.{};
            var cat_buf: [32]u8 = undefined;
            const catalog = if (rows.len > 0) (std.fmt.bufPrint(&cat_buf, "{d} tool{s} cached", .{ rows.len, if (rows.len == 1) "" else "s" }) catch "cached") else "not cached";
            try w.writeAll(s.name);
            try w.splatByteAll(' ', width - s.name.len + 2);
            try w.print("{s: <5}  {s: <16}  auth: {s}\n", .{ @tagName(s.transport), catalog, authStatus(s, k, a) });
            try w.splatByteAll(' ', width + 2);
            try w.print("{s}\n", .{if (s.transport == .http) s.url else s.command});
        }
    }

    /// `oi mcp login <server>`: the OAuth browser flow. Returns an error
    /// message or null.
    pub fn cliLogin(sup: *Supervisor, k: *Kernel, a: Allocator, name: []const u8, w: *Io.Writer) ?[]const u8 {
        const s = sup.server(name) orelse return std.fmt.allocPrint(a, "no MCP server named \"{s}\"", .{name}) catch "unknown server";
        if (s.transport != .http) return std.fmt.allocPrint(a, "{s} is a stdio server; only HTTP servers use OAuth", .{name}) catch "not an HTTP server";
        var headers: std.ArrayList(mhttp.Header) = .empty;
        for (s.headers) |h| {
            const v = switch (resolveRef(s, k, a, h)) {
                .ok => |v| v,
                .err => |e| return e,
            };
            headers.append(a, .{ .name = h.name, .value = v }) catch return "out of memory";
        }
        var secret: []const u8 = "";
        if (s.oauth.client_secret) |ref| secret = switch (resolveRef(s, k, a, ref)) {
            .ok => |v| v,
            .err => |e| return e,
        };
        if (oauth.login(k, a, .{
            .name = s.name,
            .url = s.url,
            .headers = headers.items,
            .client_id = s.oauth.client_id,
            .client_secret = secret,
            .scopes = s.oauth.scopes,
            .redirect_port = s.oauth.redirect_port,
        }, w)) |e| return e;
        // a new identity may see other tools
        k.store.catalogPut(s.name, &.{}) catch {};
        return null;
    }

    /// `oi mcp logout <server>`: forgets the stored tokens. Returns false
    /// when there were none.
    pub fn cliLogout(sup: *Supervisor, k: *Kernel, a: Allocator, name: []const u8) bool {
        _ = sup;
        if (oauth.load(a, k.io, name) == null) return false;
        return oauth.remove(a, k.io, name);
    }
};

/// "mcp__server__tool" -> (server, tool)
pub fn splitName(full: []const u8) ?struct { server: []const u8, tool: []const u8 } {
    const prefix = "mcp__";
    if (!std.mem.startsWith(u8, full, prefix)) return null;
    const rest = full[prefix.len..];
    const i = std.mem.find(u8, rest, "__") orelse return null;
    if (i == 0 or i + 2 >= rest.len) return null;
    return .{ .server = rest[0..i], .tool = rest[i + 2 ..] };
}

/// Parses an env / headers object into refs. Returns why it was rejected.
fn parseRefs(a: Allocator, v: ?json.Value, what: []const u8, out: *std.ArrayList(EnvRef)) Allocator.Error!?[]const u8 {
    const obj = v orelse return null;
    if (obj != .object) return try std.fmt.allocPrint(a, "{s} must be an object", .{what});
    var it = obj.object.iterator();
    while (it.next()) |e| {
        const key = e.key_ptr.*;
        var ref: EnvRef = .{ .name = key };
        switch (e.value_ptr.*) {
            .string => |s| {
                if (secrets.isSecretName(key) or secrets.looksLikeSecretValue(s) or looksLikeAuthValue(s)) {
                    return try std.fmt.allocPrint(a, "{s} {s} holds a plaintext credential; use {{\"keychain\": \"<name>\"}} (stored with oi secret set) or {{\"env\": \"<VAR>\"}}", .{ what, key });
                }
                ref.literal = s;
            },
            .object => {
                ref.env = json.str(e.value_ptr.*, "env");
                ref.keychain = json.str(e.value_ptr.*, "keychain");
                ref.prefix = json.str(e.value_ptr.*, "prefix");
                if (ref.env.len == 0 and ref.keychain.len == 0) {
                    return try std.fmt.allocPrint(a, "{s} {s}: expected {{\"env\": ...}} or {{\"keychain\": ...}}", .{ what, key });
                }
            },
            else => return try std.fmt.allocPrint(a, "{s} {s}: unsupported value", .{ what, key }),
        }
        try out.append(a, ref);
    }
    return null;
}

/// Parses one ACP McpServer: {"type": "stdio", "name", "command", "args",
/// "env": [{"name", "value"}]} or {"type": "http", "name", "url",
/// "headers": [{"name", "value"}]}. A server without a `type` is `untyped`
/// (v1 sends stdio servers that way). Strings are borrowed from `sv`.
/// Returns why it was rejected.
fn parseAcpServer(a: Allocator, sv: json.Value, s: *Server, untyped: []const u8) Allocator.Error!?[]const u8 {
    if (sv != .object) return "each MCP server must be an object";
    const label = json.str(sv, "name");
    if (label.len == 0) return "an MCP server needs a name";
    s.* = .{ .name = try acpServerName(a, label), .acp = true };
    const kind = json.strOr(sv, "type", untyped);
    if (std.mem.eql(u8, kind, "stdio")) {
        const command = json.str(sv, "command");
        if (!std.fs.path.isAbsolute(command)) return try std.fmt.allocPrint(a, "MCP server {s}: command must be an absolute path", .{label});
        var args: std.ArrayList([]const u8) = .empty;
        for (json.arr(sv, "args")) |x| {
            const arg = json.asStr(x) orelse return try std.fmt.allocPrint(a, "MCP server {s}: args must be strings", .{label});
            try args.append(a, arg);
        }
        var env: std.ArrayList(EnvRef) = .empty;
        if (try parseAcpPairs(a, json.get(sv, "env"), "env", label, &env)) |msg| return msg;
        s.command = command;
        s.args = args.items;
        s.env = env.items;
    } else if (std.mem.eql(u8, kind, "http")) {
        const url = json.str(sv, "url");
        if (!std.ascii.startsWithIgnoreCase(url, "https://") and !std.ascii.startsWithIgnoreCase(url, "http://")) return try std.fmt.allocPrint(a, "MCP server {s}: url must be an http(s) URL", .{label});
        if (std.ascii.startsWithIgnoreCase(url, "http://") and !isLoopbackUrl(url)) return try std.fmt.allocPrint(a, "MCP server {s}: remote MCP servers must use https (plain http is allowed for localhost only)", .{label});
        var headers: std.ArrayList(EnvRef) = .empty;
        if (try parseAcpPairs(a, json.get(sv, "headers"), "headers", label, &headers)) |msg| return msg;
        s.transport = .http;
        s.url = url;
        s.headers = headers.items;
    } else if (kind.len == 0) {
        return try std.fmt.allocPrint(a, "MCP server {s}: type is required (stdio or http)", .{label});
    } else {
        return try std.fmt.allocPrint(a, "MCP server {s}: transport \"{s}\" is not supported (stdio or http)", .{ label, kind });
    }
    return null;
}

/// ACP's [{"name", "value"}] env / headers as literal refs. Returns why
/// they were rejected.
fn parseAcpPairs(a: Allocator, v: ?json.Value, what: []const u8, label: []const u8, out: *std.ArrayList(EnvRef)) Allocator.Error!?[]const u8 {
    const list = v orelse return null;
    if (list == .null) return null;
    if (list != .array) return try std.fmt.allocPrint(a, "MCP server {s}: {s} must be an array of {{\"name\", \"value\"}}", .{ label, what });
    for (list.array.items) |e| {
        const name = json.str(e, "name");
        const value = json.get(e, "value") orelse .null;
        if (name.len == 0 or value != .string) return try std.fmt.allocPrint(a, "MCP server {s}: {s} entries need a name and a string value", .{ label, what });
        try out.append(a, .{ .name = name, .literal = value.string });
    }
    return null;
}

/// An ACP server name as an oi server name: bytes outside [A-Za-z0-9-]
/// become "-" ("web tools" -> "web-tools").
fn acpServerName(a: Allocator, label: []const u8) Allocator.Error![]const u8 {
    const name = try a.dupe(u8, label);
    for (name) |*ch| {
        if (!(std.ascii.isAlphanumeric(ch.*) or ch.* == '-')) ch.* = '-';
    }
    return name;
}

fn sameAcpServer(x: *const Server, y: *const Server) bool {
    return x.transport == y.transport and std.mem.eql(u8, x.command, y.command) and std.mem.eql(u8, x.url, y.url) and
        sameStrings(x.args, y.args) and sameRefs(x.env, y.env) and sameRefs(x.headers, y.headers);
}

fn sameStrings(x: []const []const u8, y: []const []const u8) bool {
    if (x.len != y.len) return false;
    for (x, y) |p, q| if (!std.mem.eql(u8, p, q)) return false;
    return true;
}

fn sameRefs(x: []const EnvRef, y: []const EnvRef) bool {
    if (x.len != y.len) return false;
    for (x, y) |p, q| if (!std.mem.eql(u8, p.name, q.name) or !std.mem.eql(u8, p.literal, q.literal)) return false;
    return true;
}

fn dupeStrings(a: Allocator, xs: []const []const u8) Allocator.Error![]const []const u8 {
    const out = try a.alloc([]const u8, xs.len);
    for (xs, out) |x, *o| o.* = try a.dupe(u8, x);
    return out;
}

/// Copies literal refs (ACP servers have no env / keychain refs).
fn dupeRefs(a: Allocator, refs: []const EnvRef) Allocator.Error![]const EnvRef {
    const out = try a.alloc(EnvRef, refs.len);
    for (refs, out) |r, *o| o.* = .{ .name = try a.dupe(u8, r.name), .literal = try a.dupe(u8, r.literal) };
    return out;
}

/// "Bearer …" / "Basic …" values are credentials whatever the header name.
fn looksLikeAuthValue(v: []const u8) bool {
    return std.ascii.startsWithIgnoreCase(v, "bearer ") or std.ascii.startsWithIgnoreCase(v, "basic ");
}

fn isLoopbackUrl(url: []const u8) bool {
    const o = oauth.origin(url);
    const host_start = (std.mem.find(u8, o, "://") orelse return false) + 3;
    var host = o[host_start..];
    if (std.mem.findScalar(u8, host, '@')) |i| host = host[i + 1 ..];
    if (host.len > 0 and host[0] == '[') {
        return std.mem.startsWith(u8, host, "[::1]");
    }
    if (std.mem.findScalar(u8, host, ':')) |i| host = host[0..i];
    if (std.ascii.eqlIgnoreCase(host, "localhost")) return true;
    // 127.0.0.0/8 literals only: "127.example.com" is a public name
    const ip = Io.net.Ip4Address.parse(host, 0) catch return false;
    return ip.bytes[0] == 127;
}

/// How `oi mcp list` describes a server's credentials.
fn authStatus(s: *Server, k: *Kernel, a: Allocator) []const u8 {
    const refs = for (if (s.transport == .http) s.headers else s.env) |e| {
        if (e.literal.len == 0) break true;
    } else false;
    if (s.transport == .stdio) return if (refs) "env refs" else "none";
    if (oauth.load(a, k.io, s.name)) |t| {
        const now = oauth.nowS(k.io);
        if (!t.expired(now)) {
            if (t.expires_at == 0) return "oauth (logged in)";
            const left = t.expires_at - now;
            return std.fmt.allocPrint(a, "oauth (logged in, token expires in {d}m)", .{@divTrunc(left + 59, 60)}) catch "oauth (logged in)";
        }
        return if (t.refresh_token.len > 0) "oauth (expired; refreshed on next use)" else "oauth (expired; run oi mcp login)";
    }
    if (refs) return "headers";
    if (s.oauth.configured) return "oauth (not logged in)";
    return "none";
}

/// Computes the sandbox-wrapped argv once (main thread: it reads config).
fn prepare(s: *Server, k: *Kernel) Allocator.Error!void {
    if (s.transport != .stdio or s.argv.len > 0) return;
    const a = k.arena.allocator();
    var argv: std.ArrayList([]const u8) = .empty;
    try argv.append(a, s.command);
    try argv.appendSlice(a, s.args);
    s.argv = try sandbox.wrap(k, a, k.base, argv.items, &.{});
}

/// Moves credentials resolved by a worker into the kernel's redaction set.
fn drainSecrets(s: *Server, k: *Kernel) void {
    s.secrets_mu.lockUncancelable(k.io);
    defer s.secrets_mu.unlock(k.io);
    for (s.new_secrets.items) |sec| {
        k.secrets.add(k.arena.allocator(), k.io, sec.name, sec.value);
        k.gpa.free(sec.name);
        k.gpa.free(sec.value);
    }
    s.new_secrets.clearRetainingCapacity();
}

/// Drops the cached catalog of a server that announced a new tool list
/// (main thread).
fn applyListChanged(s: *Server, k: *Kernel) void {
    if (s.tools_changed.swap(false, .acq_rel)) k.store.catalogPut(s.name, &.{}) catch {};
}

/// Tracks a credential for redaction (worker; drained on the main thread).
fn trackSecret(s: *Server, k: *Kernel, name: []const u8, value: []const u8) void {
    if (value.len == 0) return;
    const n = k.gpa.dupe(u8, name) catch return;
    const v = k.gpa.dupe(u8, value) catch {
        k.gpa.free(n);
        return;
    };
    s.secrets_mu.lockUncancelable(k.io);
    defer s.secrets_mu.unlock(k.io);
    s.new_secrets.append(k.gpa, .{ .name = n, .value = v }) catch {
        k.gpa.free(n);
        k.gpa.free(v);
    };
}

const Resolved = union(enum) { ok: []const u8, err: []const u8 };

/// The value of an env / header ref (in `a`); a credential is tracked for
/// redaction.
fn resolveRef(s: *Server, k: *Kernel, a: Allocator, e: EnvRef) Resolved {
    if (e.literal.len > 0 or (e.env.len == 0 and e.keychain.len == 0)) return .{ .ok = e.literal };
    var value: []const u8 = "";
    if (e.env.len > 0) {
        value = util.getenv(k.env, e.env);
        if (value.len == 0) return .{ .err = std.fmt.allocPrint(a, "MCP server {s}: environment variable {s} is not set", .{ s.name, e.env }) catch "environment variable not set" };
    } else {
        value = secrets.keychainGet(a, k.io, e.keychain) orelse
            return .{ .err = std.fmt.allocPrint(a, "MCP server {s}: keychain item \"{s}\" not found (oi secret set {s})", .{ s.name, e.keychain, e.keychain }) catch "keychain item not found" };
    }
    // injected credentials are redacted from every tool output
    trackSecret(s, k, if (e.env.len > 0) e.env else e.name, value);
    if (e.prefix.len == 0) return .{ .ok = value };
    return .{ .ok = std.fmt.allocPrint(a, "{s}{s}", .{ e.prefix, value }) catch return .{ .err = "out of memory" } };
}

// ---- jobs ----------------------------------------------------------------------

/// What a worker job may use: kernel fields that are read-only after open
/// (io, gpa, env, child_env, cfg, http) and the server, under its mutex.
const Worker = struct {
    k: *Kernel,
    server: *Server,
};

const Batch = struct {
    remaining: usize = 0,
    errors: std.ArrayList(u8) = .empty,
    cont: Cont,
};

const CatalogJob = struct {
    server: *Server,
    batch: *Batch,

    fn run(a: Allocator, w: Worker) Result {
        const s = w.server;
        const io = w.k.io;
        s.mu.lockUncancelable(io);
        defer s.mu.unlock(io);
        if (ensureStarted(s, w.k, a)) |e| return .failure(e);
        if (s.caps_known and !s.caps.tools) return .success("[]");
        const tools = switch (listAll(s, w.k, a, "tools/list", "tools")) {
            .ok => |v| v,
            .err => |e| return .failure(e),
        };
        var out: std.ArrayList(u8) = .empty;
        out.append(a, '[') catch return .failure("out of memory");
        for (tools, 0..) |t, n| {
            if (n > 0) out.append(a, ',') catch return .failure("out of memory");
            out.print(a, "{{\"name\":{f},\"description\":{f},\"schema\":{f}}}", .{
                json.fmtString(json.str(t, "name")), json.fmtString(json.str(t, "description")), json.fmtValue(json.get(t, "inputSchema") orelse .null),
            }) catch return .failure("out of memory");
        }
        out.append(a, ']') catch return .failure("out of memory");
        return .success(out.items);
    }

    fn done(job: *CatalogJob, k: *Kernel, r: Result) void {
        const s = job.server;
        const batch = job.batch;
        k.gpa.destroy(job);
        drainSecrets(s, k);
        var scratch: std.heap.ArenaAllocator = .init(k.gpa);
        defer scratch.deinit();
        const a = scratch.allocator();
        if (r.ok) {
            // the list just fetched is the current one
            _ = s.tools_changed.swap(false, .acq_rel);
            const v = json.parseOrNull(a, r.text) orelse json.emptyArray(a);
            var rows: std.ArrayList(Store.CatalogRow) = .empty;
            for (json.items(v)) |t| {
                const schema = json.stringify(a, json.get(t, "schema") orelse .null) catch "null";
                rows.append(a, .{ .server = s.name, .name = json.str(t, "name"), .description = json.str(t, "description"), .schema = schema }) catch break;
            }
            k.store.catalogPut(s.name, rows.items) catch {};
        } else {
            if (batch.errors.items.len > 0) batch.errors.appendSlice(k.gpa, "; ") catch {};
            batch.errors.print(k.gpa, "{s}: {s}", .{ s.name, util.firstLine(r.text, 200) }) catch {};
        }
        batch.remaining -= 1;
        if (batch.remaining > 0) return;
        const cont = batch.cont;
        defer {
            batch.errors.deinit(k.gpa);
            k.gpa.destroy(batch);
        }
        if (batch.errors.items.len > 0) {
            const msg = std.fmt.allocPrint(a, "some MCP servers are unavailable ({s})", .{batch.errors.items}) catch "some MCP servers are unavailable";
            cont.run(k, .failure(msg));
        } else {
            cont.run(k, .success(""));
        }
    }
};

const OpKind = enum { call, read_resource, get_prompt };

const OpJob = struct {
    w: Worker,
    kind: OpKind,
    /// Tool / prompt name or resource URI, then JSON arguments (op arena).
    args: []const []const u8,
};

/// One request to one server (tools/call, resources/read, prompts/get).
const Op = struct {
    server: *Server,
    cont: Cont,
    /// The request's strings, alive until the job reports.
    arena: std.heap.ArenaAllocator,

    fn run(a: Allocator, job: OpJob) Result {
        const s = job.w.server;
        const k = job.w.k;
        s.mu.lockUncancelable(k.io);
        defer s.mu.unlock(k.io);
        if (ensureStarted(s, k, a)) |e| return .failure(e);
        const oom: Result = .failure("out of memory");
        switch (job.kind) {
            .call => {
                const params = std.fmt.allocPrint(a, "{{\"name\":{f},\"arguments\":{s}}}", .{ json.fmtString(job.args[0]), job.args[1] }) catch return oom;
                const res = switch (request(s, k, a, "tools/call", params, call_timeout_ms)) {
                    .ok => |v| v,
                    .err => |e| return .failure(e),
                };
                return .{ .ok = !json.boolean(res, "isError"), .text = renderToolResult(a, res) catch return oom };
            },
            .read_resource => {
                if (s.caps_known and !s.caps.resources) return .failure(std.fmt.allocPrint(a, "MCP server {s} does not provide resources", .{s.name}) catch "no resources");
                const params = std.fmt.allocPrint(a, "{{\"uri\":{f}}}", .{json.fmtString(job.args[0])}) catch return oom;
                const res = switch (request(s, k, a, "resources/read", params, list_timeout_ms)) {
                    .ok => |v| v,
                    .err => |e| return .failure(e),
                };
                return .success(renderResourceContents(a, res) catch return oom);
            },
            .get_prompt => {
                if (s.caps_known and !s.caps.prompts) return .failure(std.fmt.allocPrint(a, "MCP server {s} does not provide prompts", .{s.name}) catch "no prompts");
                const params = std.fmt.allocPrint(a, "{{\"name\":{f},\"arguments\":{s}}}", .{ json.fmtString(job.args[0]), job.args[1] }) catch return oom;
                const res = switch (request(s, k, a, "prompts/get", params, list_timeout_ms)) {
                    .ok => |v| v,
                    .err => |e| return .failure(e),
                };
                return .success(renderPrompt(a, res) catch return oom);
            },
        }
    }

    fn done(op: *Op, k: *Kernel, r: Result) void {
        drainSecrets(op.server, k);
        applyListChanged(op.server, k);
        const cont = op.cont;
        op.arena.deinit();
        k.gpa.destroy(op);
        cont.run(k, r);
    }
};

/// Starts an Op on a worker (main thread); `args` are copied.
fn startOp(sup: *Supervisor, k: *Kernel, server_name: []const u8, kind: OpKind, cont: Cont, args: []const []const u8) void {
    const s = sup.server(server_name) orelse {
        var buf: [256]u8 = undefined;
        return k.complete(cont, .failure(std.fmt.bufPrint(&buf, "unknown MCP server \"{s}\"", .{server_name}) catch "unknown MCP server"));
    };
    prepare(s, k) catch return k.complete(cont, .failure("out of memory"));
    const op = k.gpa.create(Op) catch return k.complete(cont, .failure("out of memory"));
    op.* = .{ .server = s, .cont = cont, .arena = .init(k.gpa) };
    const a = op.arena.allocator();
    const owned = a.alloc([]const u8, args.len) catch {
        op.arena.deinit();
        k.gpa.destroy(op);
        return k.complete(cont, .failure("out of memory"));
    };
    for (args, owned) |x, *o| o.* = a.dupe(u8, x) catch "";
    k.spawn(.init(op, Op.done), Op.run, OpJob{ .w = .{ .k = k, .server = s }, .kind = kind, .args = owned });
}

const ListKind = enum {
    resources,
    prompts,

    fn method(l: ListKind) []const u8 {
        return switch (l) {
            .resources => "resources/list",
            .prompts => "prompts/list",
        };
    }
};

/// A list request across servers; continuations merge the rows.
const Fan = struct {
    kind: ListKind,
    /// One named server: its failure fails the whole request.
    strict: bool,
    remaining: usize = 0,
    rows: std.ArrayList(u8) = .empty,
    errors: std.ArrayList(u8) = .empty,
    cont: Cont,
};

const FanJob = struct {
    w: Worker,
    kind: ListKind,
    strict: bool,
};

const FanItem = struct {
    fan: *Fan,
    server: *Server,

    fn run(a: Allocator, job: FanJob) Result {
        const s = job.w.server;
        const k = job.w.k;
        s.mu.lockUncancelable(k.io);
        defer s.mu.unlock(k.io);
        if (ensureStarted(s, k, a)) |e| return .failure(e);
        const has = switch (job.kind) {
            .resources => s.caps.resources,
            .prompts => s.caps.prompts,
        };
        if (!has) {
            if (!job.strict) return .success("");
            return .failure(std.fmt.allocPrint(a, "MCP server {s} does not provide {s}", .{ s.name, @tagName(job.kind) }) catch "not supported");
        }
        const list = switch (listAll(s, k, a, job.kind.method(), @tagName(job.kind))) {
            .ok => |v| v,
            .err => |e| return .failure(e),
        };
        var out: std.ArrayList(u8) = .empty;
        const oom: Result = .failure("out of memory");
        for (list, 0..) |x, i| {
            if (i > 0) out.append(a, ',') catch return oom;
            switch (job.kind) {
                .resources => out.print(a, "{{\"server\":{f},\"uri\":{f},\"name\":{f},\"description\":{f},\"mimeType\":{f}}}", .{
                    json.fmtString(s.name),                     json.fmtString(json.str(x, "uri")),      json.fmtString(json.str(x, "name")),
                    json.fmtString(json.str(x, "description")), json.fmtString(json.str(x, "mimeType")),
                }) catch return oom,
                .prompts => {
                    out.print(a, "{{\"server\":{f},\"name\":{f},\"description\":{f},\"arguments\":[", .{
                        json.fmtString(s.name), json.fmtString(json.str(x, "name")), json.fmtString(json.str(x, "description")),
                    }) catch return oom;
                    for (json.arr(x, "arguments"), 0..) |arg, j| {
                        out.print(a, "{s}{{\"name\":{f},\"description\":{f},\"required\":{}}}", .{
                            if (j > 0) "," else "", json.fmtString(json.str(arg, "name")), json.fmtString(json.str(arg, "description")), json.boolean(arg, "required"),
                        }) catch return oom;
                    }
                    out.appendSlice(a, "]}") catch return oom;
                },
            }
        }
        return .success(out.items);
    }

    fn done(item: *FanItem, k: *Kernel, r: Result) void {
        const fan = item.fan;
        const s = item.server;
        k.gpa.destroy(item);
        drainSecrets(s, k);
        applyListChanged(s, k);
        if (r.ok) {
            if (r.text.len > 0) {
                if (fan.rows.items.len > 0) fan.rows.append(k.gpa, ',') catch {};
                fan.rows.appendSlice(k.gpa, r.text) catch {};
            }
        } else {
            if (fan.errors.items.len > 0) fan.errors.appendSlice(k.gpa, "; ") catch {};
            if (fan.strict) {
                fan.errors.appendSlice(k.gpa, r.text) catch {};
            } else {
                fan.errors.print(k.gpa, "{s}: {s}", .{ s.name, util.firstLine(r.text, 200) }) catch {};
            }
        }
        fan.remaining -= 1;
        if (fan.remaining == 0) finishFan(fan, k);
    }
};

fn finishFan(fan: *Fan, k: *Kernel) void {
    const cont = fan.cont;
    var scratch: std.heap.ArenaAllocator = .init(k.gpa);
    defer scratch.deinit();
    defer {
        fan.rows.deinit(k.gpa);
        fan.errors.deinit(k.gpa);
        k.gpa.destroy(fan);
    }
    if (fan.strict and fan.errors.items.len > 0) return cont.run(k, .failure(fan.errors.items));
    const text = std.fmt.allocPrint(scratch.allocator(), "{{\"{s}\":[{s}],\"errors\":{f}}}", .{ @tagName(fan.kind), fan.rows.items, json.fmtString(fan.errors.items) }) catch
        return cont.run(k, .failure("out of memory"));
    cont.run(k, .success(text));
}

fn fanOut(sup: *Supervisor, k: *Kernel, server_name: []const u8, kind: ListKind, cont: Cont) void {
    const fan = k.gpa.create(Fan) catch return k.complete(cont, .failure("out of memory"));
    fan.* = .{ .kind = kind, .strict = server_name.len > 0, .cont = cont };
    for (sup.servers.items) |s| {
        if (fan.strict and !std.mem.eql(u8, s.name, server_name)) continue;
        if (!fan.strict) {
            // a server known to lack the capability is not worth a job
            s.secrets_mu.lockUncancelable(k.io);
            const skip = s.caps_known and !(switch (kind) {
                .resources => s.caps.resources,
                .prompts => s.caps.prompts,
            });
            s.secrets_mu.unlock(k.io);
            if (skip) continue;
        }
        prepare(s, k) catch continue;
        const item = k.gpa.create(FanItem) catch continue;
        item.* = .{ .fan = fan, .server = s };
        fan.remaining += 1;
        k.spawn(.init(item, FanItem.done), FanItem.run, FanJob{ .w = .{ .k = k, .server = s }, .kind = kind, .strict = fan.strict });
    }
    if (fan.remaining == 0) {
        if (fan.strict) {
            k.gpa.destroy(fan);
            var buf: [256]u8 = undefined;
            return k.complete(cont, .failure(std.fmt.bufPrint(&buf, "unknown MCP server \"{s}\"", .{server_name}) catch "unknown MCP server"));
        }
        // settle through the queue like every other path
        k.complete(.init(fan, struct {
            fn run(f: *Fan, kk: *Kernel, _: Result) void {
                finishFan(f, kk);
            }
        }.run), .success(""));
    }
}

const Listed = union(enum) { ok: []const json.Value, err: []const u8 };

/// Follows `nextCursor` (up to 20 pages) and concatenates `key` arrays.
fn listAll(s: *Server, k: *Kernel, a: Allocator, method: []const u8, key: []const u8) Listed {
    var out: std.ArrayList(json.Value) = .empty;
    var cursor: []const u8 = "";
    var page: usize = 0;
    while (page < 20) : (page += 1) {
        const params = if (cursor.len == 0) "{}" else std.fmt.allocPrint(a, "{{\"cursor\":{f}}}", .{json.fmtString(cursor)}) catch return .{ .err = "out of memory" };
        const res = switch (request(s, k, a, method, params, list_timeout_ms)) {
            .ok => |v| v,
            .err => |e| return .{ .err = e },
        };
        out.appendSlice(a, json.arr(res, key)) catch return .{ .err = "out of memory" };
        cursor = json.str(res, "nextCursor");
        if (cursor.len == 0) break;
    }
    return .{ .ok = out.items };
}

// ---- content rendering -----------------------------------------------------------

const image_types = [_][]const u8{ "image/png", "image/jpeg", "image/gif", "image/webp" };

fn isImageType(mime: []const u8) bool {
    for (image_types) |t| if (std.ascii.eqlIgnoreCase(mime, t)) return true;
    return false;
}

/// Text and images collected from content blocks.
const Rendered = struct {
    text: std.ArrayList(u8) = .empty,
    /// JSON objects, comma-separated.
    images: std.ArrayList(u8) = .empty,

    fn line(r: *Rendered, a: Allocator) Allocator.Error!*std.ArrayList(u8) {
        if (r.text.items.len > 0) try r.text.append(a, '\n');
        return &r.text;
    }

    fn image(r: *Rendered, a: Allocator, mime: []const u8, data: []const u8) Allocator.Error!void {
        if (r.images.items.len > 0) try r.images.append(a, ',');
        const lower = try std.ascii.allocLowerString(a, mime);
        try r.images.print(a, "{{\"media_type\":{f},\"data\":{f}}}", .{ json.fmtString(lower), json.fmtString(data) });
    }

    /// Renders one content block (tool result, prompt message).
    fn block(r: *Rendered, a: Allocator, blk: json.Value) Allocator.Error!void {
        const t = json.str(blk, "type");
        const eql = std.mem.eql;
        if (eql(u8, t, "text")) {
            try (try r.line(a)).appendSlice(a, json.str(blk, "text"));
        } else if (eql(u8, t, "image")) {
            const mime = json.str(blk, "mimeType");
            const data = json.str(blk, "data");
            if (isImageType(mime) and data.len > 0) {
                try r.image(a, mime, data);
            } else try (try r.line(a)).print(a, "[image: {s}]", .{mime});
        } else if (eql(u8, t, "audio")) {
            try (try r.line(a)).print(a, "[audio: {s}]", .{json.str(blk, "mimeType")});
        } else if (eql(u8, t, "resource")) {
            try r.resource(a, json.get(blk, "resource") orelse .null, false);
        } else if (eql(u8, t, "resource_link")) {
            const name = json.str(blk, "name");
            const b = try r.line(a);
            try b.appendSlice(a, json.str(blk, "uri"));
            if (name.len > 0) try b.print(a, " ({s})", .{name});
        } else {
            try (try r.line(a)).appendSlice(a, try json.stringify(a, blk));
        }
    }

    /// Renders embedded resource contents ({uri, mimeType, text | blob}).
    fn resource(r: *Rendered, a: Allocator, res: json.Value, header: bool) Allocator.Error!void {
        const uri = json.str(res, "uri");
        const mime = json.str(res, "mimeType");
        if (header) try (try r.line(a)).print(a, "--- {s}", .{uri});
        if (json.get(res, "text")) |tv| if (tv == .string) {
            try (try r.line(a)).appendSlice(a, tv.string);
            return;
        };
        const blob = json.str(res, "blob");
        if (blob.len > 0 and isImageType(mime)) return r.image(a, mime, blob);
        const n = std.base64.standard.Decoder.calcSizeForSlice(blob) catch blob.len / 4 * 3;
        try (try r.line(a)).print(a, "[resource {s}: {s}, {d} bytes]", .{ uri, if (mime.len > 0) mime else "application/octet-stream", n });
    }

    /// {"content": text, "images": [...]} (images omitted when none).
    fn envelope(r: *const Rendered, a: Allocator) Allocator.Error![]const u8 {
        if (r.images.items.len == 0) return std.fmt.allocPrint(a, "{{\"content\":{f}}}", .{json.fmtString(r.text.items)});
        return std.fmt.allocPrint(a, "{{\"content\":{f},\"images\":[{s}]}}", .{ json.fmtString(r.text.items), r.images.items });
    }
};

/// A tools/call result as the envelope.
fn renderToolResult(a: Allocator, res: json.Value) Allocator.Error![]const u8 {
    var r: Rendered = .{};
    for (json.arr(res, "content")) |blk| try r.block(a, blk);
    if (r.text.items.len == 0 and r.images.items.len == 0) {
        if (json.get(res, "structuredContent")) |sc| try r.text.appendSlice(a, try json.stringify(a, sc));
    }
    return r.envelope(a);
}

/// A resources/read result as the envelope.
fn renderResourceContents(a: Allocator, res: json.Value) Allocator.Error![]const u8 {
    var r: Rendered = .{};
    const contents = json.arr(res, "contents");
    for (contents) |c| try r.resource(a, c, contents.len > 1);
    return r.envelope(a);
}

/// A prompts/get result: {"messages": [{"role", "text"}], "images": [...]}.
fn renderPrompt(a: Allocator, res: json.Value) Allocator.Error![]const u8 {
    // one Rendered collects every message's images; text is per message
    var r: Rendered = .{};
    var b: std.ArrayList(u8) = .empty;
    try b.appendSlice(a, "{\"messages\":[");
    for (json.arr(res, "messages"), 0..) |m, i| {
        r.text.clearRetainingCapacity();
        const content = json.get(m, "content") orelse .null;
        if (content == .array) {
            for (content.array.items) |blk| try r.block(a, blk);
        } else try r.block(a, content);
        const role = if (std.mem.eql(u8, json.str(m, "role"), "assistant")) "assistant" else "user";
        try b.print(a, "{s}{{\"role\":\"{s}\",\"text\":{f}}}", .{ if (i > 0) "," else "", role, json.fmtString(r.text.items) });
    }
    try b.print(a, "],\"images\":[{s}]}}", .{r.images.items});
    return b.items;
}

// ---- connection lifecycle (worker thread, server mutex held) --------------------

/// Starts or connects to the server and runs the initialize handshake.
/// Returns an error message (in `a`) or null.
fn ensureStarted(s: *Server, k: *Kernel, a: Allocator) ?[]const u8 {
    return switch (s.transport) {
        .stdio => startStdio(s, k, a),
        .http => startHttp(s, k, a),
    };
}

fn initParams(a: Allocator) Allocator.Error![]const u8 {
    return std.fmt.allocPrint(a, "{{\"protocolVersion\":\"{s}\",\"capabilities\":{{\"roots\":{{\"listChanged\":false}}}},\"clientInfo\":{{\"name\":\"oi\",\"version\":{f}}}}}", .{ protocol_version, json.fmtString(oi_version) });
}

/// Records capabilities, serverInfo and instructions from an initialize
/// result.
fn recordInit(s: *Server, k: *Kernel, res: json.Value) void {
    const caps = json.get(res, "capabilities") orelse json.emptyObject();
    s.secrets_mu.lockUncancelable(k.io);
    defer s.secrets_mu.unlock(k.io);
    s.caps = .{
        .tools = json.get(caps, "tools") != null,
        .resources = json.get(caps, "resources") != null,
        .prompts = json.get(caps, "prompts") != null,
    };
    // servers that advertise nothing still get asked for tools, as before
    if (json.get(res, "capabilities") == null) s.caps.tools = true;
    s.caps_known = true;
    s.instructions.clearRetainingCapacity();
    s.instructions.appendSlice(k.gpa, json.str(res, "instructions")) catch {};
    s.server_info.clearRetainingCapacity();
    if (json.get(res, "serverInfo")) |si| {
        var tmp: std.heap.ArenaAllocator = .init(k.gpa);
        defer tmp.deinit();
        s.server_info.appendSlice(k.gpa, json.stringify(tmp.allocator(), si) catch "") catch {};
    }
}

fn startStdio(s: *Server, k: *Kernel, a: Allocator) ?[]const u8 {
    if (s.child != null) return null;
    const io = k.io;
    var env = k.child_env.clone(a) catch return "out of memory";
    for (s.env) |e| {
        const value = switch (resolveRef(s, k, a, e)) {
            .ok => |v| v,
            .err => |msg| return msg,
        };
        env.put(e.name, value) catch return "out of memory";
    }
    const child = std.process.spawn(io, .{
        .argv = s.argv,
        .cwd = .{ .path = k.cfg.cwd },
        .environ_map = &env,
        .stdin = .pipe,
        .stdout = .pipe,
        .stderr = .ignore,
    }) catch |e| return std.fmt.allocPrint(a, "cannot start MCP server {s} ({s}): {s}", .{ s.name, s.command, @errorName(e) }) catch "cannot start MCP server";
    s.child = child;
    s.buf.clearRetainingCapacity();

    const init = initParams(a) catch return "out of memory";
    switch (request(s, k, a, "initialize", init, init_timeout_ms)) {
        .ok => |res| recordInit(s, k, res),
        .err => |e| {
            stop(s, k);
            return std.fmt.allocPrint(a, "MCP server {s} failed to initialize: {s}", .{ s.name, e }) catch "MCP server failed to initialize";
        },
    }
    _ = send(s, io, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}");
    return null;
}

fn startHttp(s: *Server, k: *Kernel, a: Allocator) ?[]const u8 {
    if (s.connected) return null;
    if (!k.cfg.network) return std.fmt.allocPrint(a, "MCP server {s} is remote ({s}) and network access is off (--no-net / \"network\": false)", .{ s.name, s.url }) catch "network access is off";
    if (s.conn == null) {
        s.conn = .init(k.gpa);
        const ca = s.conn.?.allocator();
        var headers: std.ArrayList(mhttp.Header) = .empty;
        for (s.headers) |h| {
            const v = switch (resolveRef(s, k, ca, h)) {
                .ok => |v| v,
                .err => |e| {
                    const msg = a.dupe(u8, e) catch "credential not found";
                    resetConn(s);
                    return msg;
                },
            };
            headers.append(ca, .{ .name = h.name, .value = v }) catch return "out of memory";
        }
        s.http_headers = headers.items;
        // an ACP client's server brings its own credentials
        const stored = if (s.acp) null else oauth.load(ca, k.io, s.name);
        if (stored) |t| {
            s.tokens = t;
            trackTokens(s, k);
            if (t.expired(oauth.nowS(k.io)) and t.refresh_token.len > 0) _ = refreshTokens(s, k);
        }
    }
    s.session_id = "";
    s.protocol = "";
    const init = initParams(a) catch return "out of memory";
    const res = switch (request(s, k, a, "initialize", init, init_timeout_ms)) {
        .ok => |v| v,
        .err => |e| {
            // the next attempt re-reads credentials (e.g. after oi mcp login)
            resetConn(s);
            // "needs authorization" already names the server
            if (std.mem.startsWith(u8, e, "MCP server ")) return e;
            return std.fmt.allocPrint(a, "MCP server {s} failed to initialize: {s}", .{ s.name, e }) catch "MCP server failed to initialize";
        },
    };
    const version = json.str(res, "protocolVersion");
    const known = for (http_versions) |v| {
        if (std.mem.eql(u8, v, version)) break true;
    } else false;
    if (!known) {
        resetConn(s);
        return std.fmt.allocPrint(a, "MCP server {s} speaks protocol version \"{s}\"; oi supports {s} and 2025-03-26", .{ s.name, version, protocol_version }) catch "unsupported protocol version";
    }
    s.protocol = (s.conn.?.allocator()).dupe(u8, version) catch protocol_version;
    recordInit(s, k, res);
    s.connected = true;
    notify(s, k, a, "notifications/initialized");
    return null;
}

/// Ends the connection: kills a stdio child, or ends an HTTP session.
fn stop(s: *Server, k: *Kernel) void {
    switch (s.transport) {
        .stdio => stopStdio(s, k),
        .http => {
            if (s.session_id.len > 0) {
                var scratch: std.heap.ArenaAllocator = .init(k.gpa);
                defer scratch.deinit();
                // best effort: the server may already have dropped it
                _ = mhttp.fetch(k, scratch.allocator(), .{
                    .method = .DELETE,
                    .url = s.url,
                    .headers = sessionHeaders(s, scratch.allocator()) catch &.{},
                    .timeout_ms = delete_timeout_ms,
                });
            }
            resetConn(s);
        },
    }
}

fn resetConn(s: *Server) void {
    s.connected = false;
    s.session_id = "";
    s.protocol = "";
    s.http_headers = &.{};
    s.tokens = null;
    if (s.conn) |*c| c.deinit();
    s.conn = null;
}

fn stopStdio(s: *Server, k: *Kernel) void {
    var child = s.child orelse return;
    s.child = null;
    const io = k.io;
    if (child.stdin) |f| f.close(io);
    child.stdin = null;
    if (child.stdout) |f| f.close(io);
    child.stdout = null;
    var scratch: std.heap.ArenaAllocator = .init(k.gpa);
    defer scratch.deinit();
    platform.killTree(scratch.allocator(), io, &child);
    _ = child.wait(io) catch {};
    s.buf.clearRetainingCapacity();
}

const Response = union(enum) {
    ok: json.Value,
    err: []const u8,
};

fn request(s: *Server, k: *Kernel, a: Allocator, method: []const u8, params: []const u8, timeout_ms: i64) Response {
    return switch (s.transport) {
        .stdio => stdioRequest(s, k, a, method, params, timeout_ms),
        .http => httpRequest(s, k, a, method, params, timeout_ms),
    };
}

/// Handles a message from the server that is not the awaited response.
/// Returns the JSON-RPC reply to send for a server->client request.
fn serverMessage(s: *Server, k: *Kernel, a: Allocator, v: json.Value) ?[]const u8 {
    const m = json.str(v, "method");
    const rid = json.get(v, "id") orelse {
        if (std.mem.eql(u8, m, "notifications/tools/list_changed")) s.tools_changed.store(true, .release);
        return null;
    };
    if (std.mem.eql(u8, m, "ping")) {
        return std.fmt.allocPrint(a, "{{\"jsonrpc\":\"2.0\",\"id\":{f},\"result\":{{}}}}", .{json.fmtValue(rid)}) catch null;
    }
    if (std.mem.eql(u8, m, "roots/list")) {
        const uri = fileUri(a, k.cfg.cwd) catch return null;
        return std.fmt.allocPrint(a, "{{\"jsonrpc\":\"2.0\",\"id\":{f},\"result\":{{\"roots\":[{{\"uri\":{f},\"name\":{f}}}]}}}}", .{ json.fmtValue(rid), json.fmtString(uri), json.fmtString(util.basename(k.cfg.cwd)) }) catch null;
    }
    return std.fmt.allocPrint(a, "{{\"jsonrpc\":\"2.0\",\"id\":{f},\"error\":{{\"code\":-32601,\"message\":\"{s} is not supported by oi\"}}}}", .{ json.fmtValue(rid), m }) catch null;
}

/// file:// URI of an absolute path (RFC 8089), percent-encoding the rest.
pub fn fileUri(a: Allocator, path: []const u8) Allocator.Error![]const u8 {
    var b: std.ArrayList(u8) = .empty;
    try b.appendSlice(a, "file://");
    if (path.len == 0 or (path[0] != '/' and path[0] != '\\')) try b.append(a, '/');
    for (path) |c| {
        const ch = if (c == '\\') '/' else c;
        if (std.ascii.isAlphanumeric(ch) or std.mem.findScalar(u8, "-._~/:", ch) != null) {
            try b.append(a, ch);
        } else try b.print(a, "%{X:0>2}", .{ch});
    }
    return b.items;
}

// ---- stdio -----------------------------------------------------------------------

fn send(s: *Server, io: Io, line: []const u8) bool {
    const f = (s.child orelse return false).stdin orelse return false;
    f.writeStreamingAll(io, line) catch return false;
    f.writeStreamingAll(io, "\n") catch return false;
    return true;
}

fn stdioRequest(s: *Server, k: *Kernel, a: Allocator, method: []const u8, params: []const u8, timeout_ms: i64) Response {
    const io = k.io;
    s.next_id += 1;
    const id = s.next_id;
    const line = std.fmt.allocPrint(a, "{{\"jsonrpc\":\"2.0\",\"id\":{d},\"method\":{f},\"params\":{s}}}", .{ id, json.fmtString(method), params }) catch return .{ .err = "out of memory" };
    if (!send(s, io, line)) {
        stop(s, k);
        return .{ .err = "MCP server closed its stdin" };
    }
    const stdout = s.child.?.stdout orelse return .{ .err = "MCP server has no stdout" };
    // One reader per request: a pending read never outlives the job (and
    // its thread); bytes past a line wait in s.buf.
    var mr_buf: Io.File.MultiReader.Buffer(1) = undefined;
    var mr: Io.File.MultiReader = undefined;
    mr.init(k.gpa, io, mr_buf.toStreams(), &.{stdout});
    defer mr.deinit();
    const deadline = util.monoMs(io) + timeout_ms;
    while (true) {
        const text = readLine(s, k, a, &mr, deadline) orelse {
            stop(s, k);
            return .{ .err = std.fmt.allocPrint(a, "no response to {s} (server exited or timed out)", .{method}) catch "no response" };
        };
        const v = json.parseOrNull(a, text) orelse continue; // log noise on stdout
        if (json.str(v, "method").len > 0) {
            if (serverMessage(s, k, a, v)) |reply| _ = send(s, io, reply);
            continue;
        }
        if (json.intOr(v, "id", -1) != id) continue;
        return rpcOutcome(a, method, v);
    }
}

fn rpcOutcome(a: Allocator, method: []const u8, v: json.Value) Response {
    if (json.get(v, "error")) |e| {
        return .{ .err = std.fmt.allocPrint(a, "{s} error {d}: {s}", .{ method, json.int(e, "code"), json.str(e, "message") }) catch "error" };
    }
    return .{ .ok = json.get(v, "result") orelse .null };
}

fn readLine(s: *Server, k: *Kernel, a: Allocator, mr: *Io.File.MultiReader, deadline: i64) ?[]const u8 {
    const io = k.io;
    const r = mr.reader(0);
    while (true) {
        if (std.mem.findScalar(u8, s.buf.items, '\n')) |i| {
            const line = a.dupe(u8, s.buf.items[0..i]) catch return null;
            const rest = s.buf.items.len - (i + 1);
            std.mem.copyForwards(u8, s.buf.items[0..rest], s.buf.items[i + 1 ..]);
            s.buf.shrinkRetainingCapacity(rest);
            return line;
        }
        const left = deadline - util.monoMs(io);
        if (left <= 0) return null;
        mr.fill(1, .{ .duration = .{ .raw = .fromMilliseconds(@min(left, 1000)), .clock = .awake } }) catch |e| switch (e) {
            error.Timeout => continue,
            else => return null,
        };
        const got = r.buffered();
        if (got.len == 0 and mr.streams.contexts()[0].err != null) return null;
        s.buf.appendSlice(k.gpa, got) catch return null;
        r.tossBuffered();
    }
}

// ---- streamable HTTP -------------------------------------------------------------

/// Session, version and credential headers for a request (in `a`).
fn sessionHeaders(s: *Server, a: Allocator) Allocator.Error![]const mhttp.Header {
    var out: std.ArrayList(mhttp.Header) = .empty;
    if (s.protocol.len > 0) try out.append(a, .{ .name = "mcp-protocol-version", .value = s.protocol });
    if (s.session_id.len > 0) try out.append(a, .{ .name = "mcp-session-id", .value = s.session_id });
    if (s.tokens) |t| if (t.access_token.len > 0) {
        try out.append(a, .{ .name = "authorization", .value = try std.fmt.allocPrint(a, "Bearer {s}", .{t.access_token}) });
    };
    for (s.http_headers) |h| {
        // an OAuth token wins over a configured Authorization header
        if (s.tokens != null and std.ascii.eqlIgnoreCase(h.name, "authorization")) continue;
        try out.append(a, h);
    }
    return out.items;
}

fn trackTokens(s: *Server, k: *Kernel) void {
    const t = s.tokens orelse return;
    var buf: [128]u8 = undefined;
    const name = std.fmt.bufPrint(&buf, "mcp-oauth:{s}", .{s.name}) catch "mcp-oauth";
    trackSecret(s, k, name, t.access_token);
    trackSecret(s, k, name, t.refresh_token);
}

/// Refreshes the stored tokens and saves them. False when that failed.
fn refreshTokens(s: *Server, k: *Kernel) bool {
    const ca = s.conn.?.allocator();
    var t = s.tokens orelse return false;
    if (oauth.refresh(k, ca, &t) != null) return false;
    s.tokens = t;
    trackTokens(s, k);
    _ = oauth.save(ca, k.io, s.name, t);
    return true;
}

fn needsAuth(s: *Server, a: Allocator) []const u8 {
    const has_header = s.tokens == null and for (s.headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "authorization") or h.literal.len == 0) break true;
    } else false;
    if (has_header) return std.fmt.allocPrint(a, "MCP server {s} rejected its credentials (HTTP 401); check the headers in mcp.json", .{s.name}) catch "HTTP 401";
    return std.fmt.allocPrint(a, "MCP server {s} needs authorization: run `oi mcp login {s}`", .{ s.name, s.name }) catch "MCP server needs authorization";
}

const Posted = union(enum) {
    /// The JSON-RPC response to the request.
    answer: json.Value,
    /// 202: a notification or response was accepted.
    accepted,
    unauthorized,
    stale_session,
    failed: []const u8,
};

/// Reads server messages off an SSE response until the awaited one.
const StreamCtx = struct {
    s: *Server,
    k: *Kernel,
    a: Allocator,
    id: ?i64,
    answer: ?json.Value = null,

    fn onData(c: *StreamCtx, data: []const u8) bool {
        const v = json.parseOrNull(c.a, data) orelse return false;
        if (v == .array) {
            for (v.array.items) |m| if (c.message(m)) return true;
            return false;
        }
        return c.message(v);
    }

    /// True when `v` is the awaited response.
    fn message(c: *StreamCtx, v: json.Value) bool {
        if (json.str(v, "method").len > 0) {
            if (serverMessage(c.s, c.k, c.a, v)) |reply| postReply(c.s, c.k, c.a, reply);
            return false;
        }
        const id = c.id orelse return false;
        if (json.intOr(v, "id", -1) != id) return false;
        c.answer = v;
        return true;
    }
};

/// Sends our answer to a server->client request (expects 202).
fn postReply(s: *Server, k: *Kernel, a: Allocator, body: []const u8) void {
    _ = mhttp.fetch(k, a, .{
        .url = s.url,
        .headers = sessionHeaders(s, a) catch return,
        .body = body,
        .accept = "application/json, text/event-stream",
        .timeout_ms = notify_timeout_ms,
    });
}

/// POSTs one JSON-RPC message; `id` is the request's (null for a
/// notification).
fn post(s: *Server, k: *Kernel, a: Allocator, body: []const u8, id: ?i64, timeout_ms: i64) Posted {
    var ctx: StreamCtx = .{ .s = s, .k = k, .a = a, .id = id };
    const r = mhttp.fetch(k, a, .{
        .url = s.url,
        .headers = sessionHeaders(s, a) catch return .{ .failed = "out of memory" },
        .body = body,
        .accept = "application/json, text/event-stream",
        .timeout_ms = timeout_ms,
        .events = .init(&ctx, StreamCtx.onData),
    });
    if (r.net_err.len > 0) return .{ .failed = r.net_err };
    if (r.status == 401) return .unauthorized;
    if (r.status == 404 and s.session_id.len > 0) return .stale_session;
    if (!r.ok()) return .{ .failed = r.describe(a) };
    // the server assigns the session at initialize
    if (r.session_id.len > 0 and s.session_id.len == 0) s.session_id = s.conn.?.allocator().dupe(u8, r.session_id) catch "";
    if (r.status == 202 or id == null) return .accepted;
    if (!r.stream) {
        const v = json.parseOrNull(a, r.body) orelse return .{ .failed = "invalid JSON in the response body" };
        for (if (v == .array) v.array.items else &.{v}) |m| {
            if (ctx.message(m)) break;
        }
    }
    if (ctx.answer) |ans| return .{ .answer = ans };
    return .{ .failed = if (r.stream) "the event stream ended without a response" else "the response body held no reply to the request" };
}

fn httpRequest(s: *Server, k: *Kernel, a: Allocator, method: []const u8, params: []const u8, timeout_ms: i64) Response {
    s.next_id += 1;
    const id = s.next_id;
    const body = std.fmt.allocPrint(a, "{{\"jsonrpc\":\"2.0\",\"id\":{d},\"method\":{f},\"params\":{s}}}", .{ id, json.fmtString(method), params }) catch return .{ .err = "out of memory" };
    var refreshed = false;
    var reconnected = false;
    while (true) switch (post(s, k, a, body, id, timeout_ms)) {
        .answer => |v| return rpcOutcome(a, method, v),
        .accepted => return .{ .err = std.fmt.allocPrint(a, "no response to {s}", .{method}) catch "no response" },
        .unauthorized => {
            const can_refresh = if (s.tokens) |t| t.refresh_token.len > 0 else false;
            if (!refreshed and can_refresh) {
                refreshed = true;
                if (refreshTokens(s, k)) continue;
            }
            return .{ .err = needsAuth(s, a) };
        },
        .stale_session => {
            // the server forgot the session: start a new one, once
            if (reconnected or std.mem.eql(u8, method, "initialize")) return .{ .err = "MCP session expired" };
            reconnected = true;
            s.connected = false;
            if (startHttp(s, k, a)) |e| return .{ .err = e };
            continue;
        },
        .failed => |e| return .{ .err = e },
    };
}

fn notify(s: *Server, k: *Kernel, a: Allocator, method: []const u8) void {
    const body = std.fmt.allocPrint(a, "{{\"jsonrpc\":\"2.0\",\"method\":{f}}}", .{json.fmtString(method)}) catch return;
    _ = post(s, k, a, body, null, notify_timeout_ms);
}

// ---- tests -------------------------------------------------------------------------

test {
    _ = mhttp;
    _ = oauth;
}

test "plaintext credentials are rejected" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var sup: Supervisor = .{};
    const bad = try json.parse(a, "{\"command\":\"x\",\"env\":{\"API_KEY\":\"abc123secret\"}}");
    const msg = (try sup.addServer(a, "s1", bad)).?;
    try std.testing.expect(std.mem.find(u8, msg, "plaintext credential") != null);
    const sneaky = try json.parse(a, "{\"command\":\"x\",\"env\":{\"CONFIG\":\"ghp_0123456789abcdefghijklmn\"}}");
    try std.testing.expect((try sup.addServer(a, "s2", sneaky)) != null);
    const good = try json.parse(a, "{\"command\":\"x\",\"env\":{\"API_KEY\":{\"keychain\":\"svc\"},\"TOKEN\":{\"env\":\"MY_TOKEN\"},\"MODE\":\"fast\"}}");
    try std.testing.expect((try sup.addServer(a, "s3", good)) == null);
    try std.testing.expect((try sup.addServer(a, "bad_name", good)) != null);
    try std.testing.expectEqual(@as(usize, 1), sup.servers.items.len);
    try std.testing.expectEqual(@as(usize, 3), sup.servers.items[0].env.len);

    const n = splitName("mcp__s3__do_thing").?;
    try std.testing.expectEqualStrings("s3", n.server);
    try std.testing.expectEqualStrings("do_thing", n.tool);
    try std.testing.expect(splitName("bash") == null);
    try std.testing.expect(splitName("mcp____x") == null);
}

test "http server config" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var sup: Supervisor = .{};
    const cases = [_]struct { cfg: []const u8, err: ?[]const u8 }{
        .{ .cfg = "{\"url\":\"https://mcp.example.com/mcp\"}", .err = null },
        .{ .cfg = "{\"url\":\"http://127.0.0.1:9/mcp\",\"headers\":{\"X-Api-Key\":{\"env\":\"K\"},\"Authorization\":{\"keychain\":\"gh\",\"prefix\":\"Bearer \"},\"X-Tenant\":\"acme\"}}", .err = null },
        .{ .cfg = "{\"url\":\"https://x.test/mcp\",\"oauth\":{\"client_id\":\"abc\",\"client_secret\":{\"keychain\":\"x-secret\"},\"scopes\":[\"read\",\"write\"],\"redirect_port\":8976}}", .err = null },
        .{ .cfg = "{\"url\":\"https://x.test/mcp\",\"headers\":{\"Authorization\":\"Bearer abc\"}}", .err = "plaintext credential" },
        .{ .cfg = "{\"url\":\"https://x.test/mcp\",\"headers\":{\"X-Thing\":\"Bearer abcdef\"}}", .err = "plaintext credential" },
        .{ .cfg = "{\"url\":\"https://x.test/mcp\",\"headers\":{\"X-Api-Key\":\"k\"}}", .err = "plaintext credential" },
        .{ .cfg = "{\"url\":\"https://x.test/mcp\",\"headers\":{\"X-Custom\":\"sk-abcdefghijklmnop0123\"}}", .err = "plaintext credential" },
        .{ .cfg = "{\"url\":\"https://x.test/mcp\",\"oauth\":{\"client_id\":\"abc\",\"client_secret\":\"s3cr3t\"}}", .err = "plaintext credential" },
        .{ .cfg = "{\"url\":\"https://x.test/mcp\",\"oauth\":{\"client_secret\":{\"env\":\"S\"}}}", .err = "needs oauth.client_id" },
        .{ .cfg = "{\"url\":\"http://mcp.example.com/mcp\"}", .err = "must use https" },
        .{ .cfg = "{\"url\":\"ftp://x\"}", .err = "http(s) URL" },
        .{ .cfg = "{\"url\":\"https://x.test/sse\",\"transport\":\"sse\"}", .err = "legacy HTTP+SSE" },
        .{ .cfg = "{\"url\":\"https://x.test/mcp\",\"command\":\"x\"}", .err = "not both" },
        .{ .cfg = "{\"url\":\"https://x.test/mcp\",\"env\":{\"A\":\"b\"}}", .err = "take headers" },
        .{ .cfg = "{\"command\":\"x\",\"headers\":{\"A\":\"b\"}}", .err = "take env" },
        .{ .cfg = "{}", .err = "required" },
    };
    for (cases, 0..) |c, i| {
        const name = try std.fmt.allocPrint(a, "s{d}", .{i});
        const got = try sup.addServer(a, name, try json.parse(a, c.cfg));
        if (c.err) |want| {
            const m = got orelse {
                std.debug.print("case {d} accepted: {s}\n", .{ i, c.cfg });
                return error.TestUnexpectedResult;
            };
            if (std.mem.find(u8, m, want) == null) {
                std.debug.print("case {d}: {s}\n", .{ i, m });
                return error.TestUnexpectedResult;
            }
        } else if (got) |m| {
            std.debug.print("case {d} rejected: {s}\n", .{ i, m });
            return error.TestUnexpectedResult;
        }
    }
    const h = sup.server("s1").?;
    try std.testing.expectEqual(Transport.http, h.transport);
    try std.testing.expectEqual(@as(usize, 3), h.headers.len);
    const o = sup.server("s2").?.oauth;
    try std.testing.expectEqualStrings("read write", o.scopes);
    try std.testing.expectEqual(@as(u16, 8976), o.redirect_port);
    try std.testing.expectEqualStrings("x-secret", o.client_secret.?.keychain);
    try std.testing.expect(isLoopbackUrl("http://localhost:3000/mcp"));
    try std.testing.expect(isLoopbackUrl("http://[::1]:3000/mcp"));
    try std.testing.expect(isLoopbackUrl("http://127.0.0.1:8080"));
    try std.testing.expect(!isLoopbackUrl("http://127.example.com/mcp"));
    try std.testing.expect(!isLoopbackUrl("http://example.com/mcp"));
}

test "acp server config" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cases = [_]struct { cfg: []const u8, err: ?[]const u8 }{
        .{ .cfg = "{\"type\":\"stdio\",\"name\":\"workspace tools\",\"command\":\"/usr/bin/mcp\",\"args\":[\"--stdio\"],\"env\":[{\"name\":\"API_KEY\",\"value\":\"sk-abcdefghijklmnop0123\"}]}", .err = null },
        .{ .cfg = "{\"type\":\"http\",\"name\":\"api\",\"url\":\"https://api.example.com/mcp\",\"headers\":[{\"name\":\"Authorization\",\"value\":\"Bearer abc\"}]}", .err = null },
        .{ .cfg = "{\"type\":\"http\",\"name\":\"local\",\"url\":\"http://127.0.0.1:9/mcp\"}", .err = null },
        .{ .cfg = "{\"type\":\"stdio\",\"name\":\"rel\",\"command\":\"mcp-server\"}", .err = "absolute path" },
        .{ .cfg = "{\"type\":\"sse\",\"name\":\"old\",\"url\":\"https://x.test/sse\"}", .err = "not supported" },
        .{ .cfg = "{\"type\":\"_custom\",\"name\":\"x\"}", .err = "not supported" },
        .{ .cfg = "{\"name\":\"untyped\",\"command\":\"/usr/bin/mcp\"}", .err = "type is required" },
        .{ .cfg = "{\"type\":\"stdio\",\"command\":\"/usr/bin/mcp\"}", .err = "needs a name" },
        .{ .cfg = "{\"type\":\"http\",\"name\":\"plain\",\"url\":\"http://mcp.example.com/mcp\"}", .err = "must use https" },
        .{ .cfg = "{\"type\":\"http\",\"name\":\"h\",\"url\":\"https://x.test/mcp\",\"headers\":{\"A\":\"b\"}}", .err = "must be an array" },
        .{ .cfg = "{\"type\":\"stdio\",\"name\":\"e\",\"command\":\"/usr/bin/mcp\",\"env\":[{\"name\":\"A\"}]}", .err = "string value" },
        .{ .cfg = "[]", .err = "must be an object" },
    };
    for (cases, 0..) |c, i| {
        var s: Server = undefined;
        const got = try parseAcpServer(a, try json.parse(a, c.cfg), &s, "");
        if (c.err) |want| {
            const m = got orelse {
                std.debug.print("case {d} accepted: {s}\n", .{ i, c.cfg });
                return error.TestUnexpectedResult;
            };
            if (std.mem.find(u8, m, want) == null) {
                std.debug.print("case {d}: {s}\n", .{ i, m });
                return error.TestUnexpectedResult;
            }
        } else if (got) |m| {
            std.debug.print("case {d} rejected: {s}\n", .{ i, m });
            return error.TestUnexpectedResult;
        }
    }
    var stdio: Server = undefined;
    try std.testing.expect((try parseAcpServer(a, try json.parse(a, cases[0].cfg), &stdio, "")) == null);
    try std.testing.expectEqualStrings("workspace-tools", stdio.name);
    try std.testing.expect(stdio.acp);
    try std.testing.expectEqualStrings("sk-abcdefghijklmnop0123", stdio.env[0].literal);
    var again: Server = undefined;
    try std.testing.expect((try parseAcpServer(a, try json.parse(a, cases[0].cfg), &again, "")) == null);
    try std.testing.expect(sameAcpServer(&stdio, &again));
    again.args = &.{};
    try std.testing.expect(!sameAcpServer(&stdio, &again));
    var http: Server = undefined;
    try std.testing.expect((try parseAcpServer(a, try json.parse(a, cases[1].cfg), &http, "")) == null);
    try std.testing.expectEqual(Transport.http, http.transport);
    // ACP v1: a stdio server has no type
    var v1: Server = undefined;
    try std.testing.expect((try parseAcpServer(a, try json.parse(a, cases[6].cfg), &v1, "stdio")) == null);
    try std.testing.expectEqualStrings("/usr/bin/mcp", v1.command);
    try std.testing.expectEqualStrings("Bearer abc", http.headers[0].literal);
    try std.testing.expect(!sameAcpServer(&stdio, &http));
}

test "content envelope" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const res = try json.parse(a,
        \\{"content":[
        \\ {"type":"text","text":"hello"},
        \\ {"type":"image","mimeType":"image/png","data":"iVBORw0KGgo="},
        \\ {"type":"image","mimeType":"image/svg+xml","data":"PHN2Zy8+"},
        \\ {"type":"audio","mimeType":"audio/wav","data":"UklGRg=="},
        \\ {"type":"resource","resource":{"uri":"file:///a.txt","mimeType":"text/plain","text":"file body"}},
        \\ {"type":"resource","resource":{"uri":"file:///logo.gif","mimeType":"image/gif","blob":"R0lGODlh"}},
        \\ {"type":"resource","resource":{"uri":"file:///x.bin","mimeType":"application/zip","blob":"AAECAw=="}},
        \\ {"type":"resource_link","uri":"file:///big.log","name":"big log"}
        \\]}
    );
    const env = try json.parse(a, try renderToolResult(a, res));
    try std.testing.expectEqualStrings("hello\n[image: image/svg+xml]\n[audio: audio/wav]\nfile body\n[resource file:///x.bin: application/zip, 4 bytes]\nfile:///big.log (big log)", json.str(env, "content"));
    const imgs = json.arr(env, "images");
    try std.testing.expectEqual(@as(usize, 2), imgs.len);
    try std.testing.expectEqualStrings("image/png", json.str(imgs[0], "media_type"));
    try std.testing.expectEqualStrings("iVBORw0KGgo=", json.str(imgs[0], "data"));
    try std.testing.expectEqualStrings("image/gif", json.str(imgs[1], "media_type"));

    // text only: no images key; structuredContent fallback
    try std.testing.expectEqualStrings("{\"content\":\"ok\"}", try renderToolResult(a, try json.parse(a, "{\"content\":[{\"type\":\"text\",\"text\":\"ok\"}]}")));
    try std.testing.expectEqualStrings("{\"content\":\"{\\\"n\\\":1}\"}", try renderToolResult(a, try json.parse(a, "{\"content\":[],\"structuredContent\":{\"n\":1}}")));

    const many = try json.parse(a, try renderResourceContents(a, try json.parse(a, "{\"contents\":[{\"uri\":\"mem://a\",\"text\":\"A\"},{\"uri\":\"mem://b\",\"text\":\"B\"}]}")));
    try std.testing.expectEqualStrings("--- mem://a\nA\n--- mem://b\nB", json.str(many, "content"));
    const one = try json.parse(a, try renderResourceContents(a, try json.parse(a, "{\"contents\":[{\"uri\":\"mem://a\",\"text\":\"A\"}]}")));
    try std.testing.expectEqualStrings("A", json.str(one, "content"));

    const p = try json.parse(a, try renderPrompt(a, try json.parse(a,
        \\{"messages":[{"role":"user","content":{"type":"text","text":"review this"}},
        \\ {"role":"assistant","content":{"type":"image","mimeType":"image/jpeg","data":"/9j/"}}]}
    )));
    const msgs = json.arr(p, "messages");
    try std.testing.expectEqual(@as(usize, 2), msgs.len);
    try std.testing.expectEqualStrings("review this", json.str(msgs[0], "text"));
    try std.testing.expectEqualStrings("assistant", json.str(msgs[1], "role"));
    try std.testing.expectEqualStrings("image/jpeg", json.str(json.arr(p, "images")[0], "media_type"));
}

test fileUri {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try std.testing.expectEqualStrings("file:///home/me/my%20project", try fileUri(a, "/home/me/my project"));
    try std.testing.expectEqualStrings("file:///C:/src/oi", try fileUri(a, "C:\\src\\oi"));
}
