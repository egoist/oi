//! The oi kernel as a library. The CLI (main.zig), the C ABI (lib.zig) and
//! the tests all build on this module.

const std = @import("std");

pub const json = @import("json.zig");
pub const util = @import("util.zig");
pub const sqlite = @import("sqlite.zig");
pub const config = @import("config.zig");
pub const Store = @import("Store.zig");
pub const Kernel = @import("Kernel.zig");
pub const Scope = @import("Scope.zig");
pub const Turn = @import("Turn.zig");
pub const subagent = @import("subagent.zig");
pub const catalog = @import("catalog.zig");
pub const llm = @import("llm.zig");
pub const sse = @import("sse.zig");
pub const transport = @import("transport.zig");
pub const secrets = @import("secrets.zig");
pub const subscription = @import("subscription.zig");
pub const claude_code = @import("claude_code.zig");
pub const oauth = @import("oauth.zig");
pub const gate = @import("gate.zig");
pub const tools = @import("tools.zig");
pub const dispatch = @import("dispatch.zig");
pub const agent = @import("agent.zig");
pub const context = @import("context.zig");
pub const spill = @import("spill.zig");
pub const sandbox = @import("sandbox.zig");
pub const platform = @import("platform.zig");
pub const replay = @import("replay.zig");
pub const checkpoint = @import("checkpoint.zig");
pub const plane = @import("plane/plane.zig");
pub const rpc = @import("rpc.zig");
pub const serve = @import("serve.zig");
pub const media = @import("media.zig");
pub const regex = @import("regex.zig");
pub const glob = @import("glob.zig");
pub const diff = @import("diff.zig");
pub const html = @import("html.zig");
pub const search = @import("search.zig");
pub const web = @import("web.zig");
pub const shells = @import("shells.zig");
pub const rules = @import("rules.zig");
pub const reviewer = @import("reviewer.zig");
pub const title = @import("title.zig");
pub const hooks = @import("hooks.zig");
pub const rewind = @import("rewind.zig");
pub const commands = @import("commands.zig");
pub const skills = @import("skills.zig");
pub const expand = @import("expand.zig");
pub const frontmatter = @import("frontmatter.zig");

pub const version = @import("build_options").version;

test {
    std.testing.refAllDecls(@This());
    _ = @import("wire/tests.zig");
    _ = @import("agent_tests.zig");
}
