//! Incremental Server-Sent Events parser (WHATWG event-stream subset):
//! `event:` and `data:` fields, multi-line data, LF/CRLF/CR delimiters, comments.

const std = @import("std");
const Allocator = std.mem.Allocator;

pub const Handler = struct {
    ctx: *anyopaque,
    func: *const fn (ctx: *anyopaque, event: []const u8, data: []const u8) void,
    /// Optional callback invoked after a full network chunk is parsed (e.g. to
    /// flush coalesced token deltas with zero added latency).
    flush_fn: ?*const fn (ctx: *anyopaque) void = null,

    pub fn init(ptr: anytype, comptime f: fn (@TypeOf(ptr), []const u8, []const u8) void) Handler {
        const P = @TypeOf(ptr);
        return .{ .ctx = @ptrCast(ptr), .func = struct {
            fn call(ctx: *anyopaque, event: []const u8, data: []const u8) void {
                f(@as(P, @ptrCast(@alignCast(ctx))), event, data);
            }
        }.call };
    }

    pub fn initWithFlush(ptr: anytype, comptime f: fn (@TypeOf(ptr), []const u8, []const u8) void, comptime fl: fn (@TypeOf(ptr)) void) Handler {
        const P = @TypeOf(ptr);
        return .{
            .ctx = @ptrCast(ptr),
            .func = struct {
                fn call(ctx: *anyopaque, event: []const u8, data: []const u8) void {
                    f(@as(P, @ptrCast(@alignCast(ctx))), event, data);
                }
            }.call,
            .flush_fn = struct {
                fn call(ctx: *anyopaque) void {
                    fl(@as(P, @ptrCast(@alignCast(ctx))));
                }
            }.call,
        };
    }

    pub fn flush(h: Handler) void {
        if (h.flush_fn) |fl| fl(h.ctx);
    }
};

pub const Parser = struct {
    gpa: Allocator,
    handler: Handler,
    line: std.ArrayList(u8) = .empty,
    event: std.ArrayList(u8) = .empty,
    data: std.ArrayList(u8) = .empty,
    n_data: usize = 0,
    // A CR ends its line immediately; consume a following LF even in the next chunk.
    skip_lf: bool = false,
    at_start: bool = true,

    pub fn init(gpa: Allocator, handler: Handler) Parser {
        return .{ .gpa = gpa, .handler = handler };
    }

    pub fn deinit(p: *Parser) void {
        p.line.deinit(p.gpa);
        p.event.deinit(p.gpa);
        p.data.deinit(p.gpa);
    }

    pub fn feed(p: *Parser, chunk: []const u8) Allocator.Error!void {
        var rest = chunk;
        while (rest.len > 0) {
            if (p.skip_lf) {
                p.skip_lf = false;
                if (rest[0] == '\n') {
                    rest = rest[1..];
                    if (rest.len == 0) break;
                }
            }
            const i = std.mem.findAny(u8, rest, "\r\n") orelse {
                try p.line.appendSlice(p.gpa, rest);
                break;
            };
            if (p.line.items.len == 0) {
                try p.processLine(rest[0..i]);
            } else {
                try p.line.appendSlice(p.gpa, rest[0..i]);
                try p.processLine(p.line.items);
                p.line.clearRetainingCapacity();
            }
            p.skip_lf = rest[i] == '\r';
            rest = rest[i + 1 ..];
        }
    }

    /// Flushes a trailing event that was not terminated by a blank line.
    pub fn finish(p: *Parser) Allocator.Error!void {
        if (p.line.items.len > 0) {
            try p.processLine(p.line.items);
            p.line.clearRetainingCapacity();
        }
        try p.processLine("");
    }

    fn processLine(p: *Parser, raw_line: []const u8) Allocator.Error!void {
        var line = raw_line;
        if (p.at_start) {
            p.at_start = false;
            if (std.mem.startsWith(u8, line, "\xef\xbb\xbf")) line = line[3..];
        }
        if (line.len == 0) {
            if (p.n_data > 0) {
                const ev = if (p.event.items.len > 0) p.event.items else "message";
                p.handler.func(p.handler.ctx, ev, p.data.items);
            }
            p.event.clearRetainingCapacity();
            p.data.clearRetainingCapacity();
            p.n_data = 0;
            return;
        }
        if (line[0] == ':') return;
        var field = line;
        var value: []const u8 = "";
        if (std.mem.findScalar(u8, line, ':')) |i| {
            field = line[0..i];
            value = line[i + 1 ..];
            if (std.mem.startsWith(u8, value, " ")) value = value[1..];
        }
        if (std.mem.eql(u8, field, "event")) {
            p.event.clearRetainingCapacity();
            try p.event.appendSlice(p.gpa, value);
        } else if (std.mem.eql(u8, field, "data")) {
            if (p.n_data > 0) try p.data.append(p.gpa, '\n');
            try p.data.appendSlice(p.gpa, value);
            p.n_data += 1;
        }
    }
};

test Parser {
    const Collect = struct {
        buf: std.ArrayList(u8) = .empty,
        fn on(self: *@This(), event: []const u8, data: []const u8) void {
            self.buf.print(std.testing.allocator, "[{s}|{s}]", .{ event, data }) catch {};
        }
    };
    var c: Collect = .{};
    defer c.buf.deinit(std.testing.allocator);
    var p: Parser = .init(std.testing.allocator, .init(&c, Collect.on));
    defer p.deinit();
    try p.feed("event: a\r\ndata: 1\ndata: 2\n\n: comment\nda");
    try p.feed("ta: x\n\ndata: tail");
    try p.finish();
    try std.testing.expectEqualStrings("[a|1\n2][message|x][message|tail]", c.buf.items);
}

fn expectStreamAtEverySplit(input: []const u8, expected: []const u8) !void {
    const Collect = struct {
        buf: std.ArrayList(u8) = .empty,
        fn on(self: *@This(), event: []const u8, data: []const u8) void {
            self.buf.print(std.testing.allocator, "[{s}|{s}]", .{ event, data }) catch @panic("allocation failed");
        }
    };
    for (0..input.len + 2) |split| {
        var c: Collect = .{};
        defer c.buf.deinit(std.testing.allocator);
        var p: Parser = .init(std.testing.allocator, .init(&c, Collect.on));
        defer p.deinit();
        if (split <= input.len) {
            try p.feed(input[0..split]);
            try p.feed(input[split..]);
        } else {
            for (0..input.len) |i| try p.feed(input[i..][0..1]);
        }
        // A complete event is delivered during feed, not just on EOF.
        try std.testing.expectEqualStrings(expected, c.buf.items);
        try p.finish();
        try std.testing.expectEqualStrings(expected, c.buf.items);
    }
}

test "SSE accepts CR line endings, including mixed and split CRLF" {
    try expectStreamAtEverySplit("event: a\rdata: 1\rdata: 2\r\rdata: x\r\n\r\ndata: y\n\r", "[a|1\n2][message|x][message|y]");
}

test "SSE strips a single leading UTF-8 BOM across chunks" {
    try expectStreamAtEverySplit("\xef\xbb\xbfdata: first\n\ndata: second\xef\xbb\xbf\n\n", "[message|first][message|second\xef\xbb\xbf]");
}

test "SSE preserves blank lines and ignores a BOM in a later field name" {
    try expectStreamAtEverySplit(": comment\r\n\r\n\xef\xbb\xbfdata: ignored\n\ndata: actual\r\n\r\n", "[message|actual]");
}

test "SSE dispatches bare CR before receiving the next chunk" {
    const Collect = struct {
        count: usize = 0,
        fn on(self: *@This(), event: []const u8, data: []const u8) void {
            std.testing.expectEqualStrings("message", event) catch @panic("unexpected event");
            std.testing.expectEqualStrings("one", data) catch @panic("unexpected data");
            self.count += 1;
        }
    };
    var c: Collect = .{};
    var p: Parser = .init(std.testing.allocator, .init(&c, Collect.on));
    defer p.deinit();
    try p.feed("data: one\r\r");
    try std.testing.expectEqual(@as(usize, 1), c.count);
    try p.feed("");
    try p.feed("\n");
    try p.finish();
    try std.testing.expectEqual(@as(usize, 1), c.count);
}
