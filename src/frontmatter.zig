//! Markdown files with a `---` frontmatter block: custom slash commands,
//! skills. The frontmatter is the YAML subset these files use in practice:
//! `key: value` lines, quoted values, `[a, b]` lists, and `>` / `|` block
//! scalars whose indented continuation lines are joined. Unknown keys are
//! kept; callers pick the ones they understand.

const std = @import("std");
const Allocator = std.mem.Allocator;
const util = @import("util.zig");

pub const Field = struct { key: []const u8, value: []const u8 };

pub const Doc = struct {
    fields: []const Field = &.{},
    /// The text after the frontmatter (or the whole file), trimmed.
    body: []const u8,

    pub fn get(d: Doc, key: []const u8) ?[]const u8 {
        for (d.fields) |f| if (std.mem.eql(u8, f.key, key)) return f.value;
        return null;
    }

    pub fn getOr(d: Doc, key: []const u8, default: []const u8) []const u8 {
        return d.get(key) orelse default;
    }
};

pub const Error = error{ OutOfMemory, Unterminated };

/// Splits a document. Slices point into `text` except joined block scalars,
/// which are allocated in `a`.
pub fn parse(a: Allocator, text: []const u8) Error!Doc {
    const t = std.mem.trimStart(u8, text, " \t\r\n\xef\xbb\xbf");
    const nl0 = std.mem.findScalar(u8, t, '\n') orelse t.len;
    // A Markdown thematic break such as ---- is not a frontmatter fence.
    if (!std.mem.eql(u8, std.mem.trimEnd(u8, t[0..nl0], " \t\r"), "---")) return .{ .body = util.trimSpace(text) };
    if (nl0 == t.len) return error.Unterminated;
    const rest = t[nl0 + 1 ..];
    // the closing fence is a line that is exactly "---"
    var end: ?usize = null;
    var pos: usize = 0;
    while (pos <= rest.len) {
        const nl = std.mem.findScalarPos(u8, rest, pos, '\n') orelse rest.len;
        if (std.mem.eql(u8, std.mem.trimEnd(u8, rest[pos..nl], " \t\r"), "---")) {
            end = pos;
            break;
        }
        pos = nl + 1;
    }
    const front_end = end orelse return error.Unterminated;
    const front = rest[0..front_end];
    const after_fence = std.mem.findScalarPos(u8, rest, front_end, '\n');
    const body = if (after_fence) |i| rest[i + 1 ..] else "";

    var fields: std.ArrayList(Field) = .empty;
    var lines: std.ArrayList([]const u8) = .empty;
    var it = std.mem.splitScalar(u8, front, '\n');
    while (it.next()) |l| try lines.append(a, std.mem.trimEnd(u8, l, "\r"));
    var i: usize = 0;
    while (i < lines.items.len) : (i += 1) {
        const line = lines.items[i];
        const trimmed = util.trimSpace(line);
        if (trimmed.len == 0 or trimmed[0] == '#') continue;
        if (line[0] == ' ' or line[0] == '\t') continue; // nested YAML we don't model
        const colon = std.mem.findScalar(u8, line, ':') orelse continue;
        const key = util.trimSpace(line[0..colon]);
        var val = util.trimSpace(line[colon + 1 ..]);
        if (val.len > 0 and (val[0] == '>' or val[0] == '|')) {
            const folded = val[0] == '>';
            var out: std.ArrayList(u8) = .empty;
            while (i + 1 < lines.items.len) {
                const next = lines.items[i + 1];
                if (next.len > 0 and next[0] != ' ' and next[0] != '\t') break;
                i += 1;
                const piece = util.trimSpace(next);
                if (out.items.len > 0) try out.append(a, if (folded) ' ' else '\n');
                try out.appendSlice(a, piece);
            }
            val = out.items;
        } else val = unquote(val);
        try fields.append(a, .{ .key = key, .value = val });
    }
    return .{ .fields = fields.items, .body = util.trimSpace(body) };
}

pub fn unquote(v: []const u8) []const u8 {
    if (v.len >= 2 and ((v[0] == '"' and v[v.len - 1] == '"') or (v[0] == '\'' and v[v.len - 1] == '\''))) return v[1 .. v.len - 1];
    return v;
}

/// `[a, b]` or `a, b` (quotes optional).
pub fn list(a: Allocator, val: []const u8) Allocator.Error![]const []const u8 {
    var v = val;
    if (v.len >= 2 and v[0] == '[' and v[v.len - 1] == ']') v = v[1 .. v.len - 1];
    var out: std.ArrayList([]const u8) = .empty;
    var it = std.mem.splitScalar(u8, v, ',');
    while (it.next()) |item| {
        const x = unquote(util.trimSpace(item));
        if (x.len > 0) try out.append(a, x);
    }
    return out.items;
}

test parse {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const d = try parse(a,
        \\---
        \\name: pdf
        \\description: >
        \\  Work with PDF files:
        \\  fill forms.
        \\argument-hint: "[file]"
        \\metadata:
        \\  version: 2
        \\---
        \\
        \\# Body
        \\text
    );
    try std.testing.expectEqualStrings("pdf", d.get("name").?);
    try std.testing.expectEqualStrings("Work with PDF files: fill forms.", d.get("description").?);
    try std.testing.expectEqualStrings("[file]", d.get("argument-hint").?);
    try std.testing.expectEqualStrings("# Body\ntext", d.body);
    const plain = try parse(a, "just text\n");
    try std.testing.expectEqualStrings("just text", plain.body);
    try std.testing.expectError(error.Unterminated, parse(a, "---\nname: x\n"));
    const l = try list(a, "[read, 'bash', ]");
    try std.testing.expectEqual(@as(usize, 2), l.len);
}

test "thematic break at the start is plain Markdown" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_][]const u8{ "----\nReview the patch.", "-----" }) |text| {
        const d = try parse(a, text);
        try std.testing.expectEqual(@as(usize, 0), d.fields.len);
        try std.testing.expectEqualStrings(text, d.body);
    }
}

test "a hyphen-prefixed line does not consume body text as metadata" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const text = "--- not a fence\nname: this is body text\n---\nReview the patch.";
    const d = try parse(arena.allocator(), text);
    try std.testing.expectEqual(@as(usize, 0), d.fields.len);
    try std.testing.expectEqualStrings(text, d.body);
}

test "complete opening fences keep CRLF, trailing whitespace and errors" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const d = try parse(a, "--- \t\r\nname: review\r\n--- \r\nReview the patch.");
    try std.testing.expectEqualStrings("review", d.get("name").?);
    try std.testing.expectEqualStrings("Review the patch.", d.body);
    try std.testing.expectError(error.Unterminated, parse(a, "---"));
    try std.testing.expectError(error.Unterminated, parse(a, "---\nname: review\n"));
}
