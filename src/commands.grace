//! Custom slash commands: Markdown prompt templates invoked as `/name args`.
//!
//! Search order (later replaces earlier):
//!   ~/.config/oi/commands -> <cwd>/.oi/commands -> plugin-registered commands.

use std.str
use std.fs
use std.collections.{Dict}
use util
use frontmatter

pub struct SlashCommand {
    pub name: str,
    pub description: str,
    pub argument_hint: str,
    pub model: str,
    pub template: str,
    pub source: str,
    pub owner: i64, // 0 = file, >0 = plugin handle
}

pub struct SplitCommand {
    pub name: str,
    pub args: str,
}

pub fn is_builtin(name: str) -> bool {
    str.eq(name, "compact")
}

pub fn valid_name(n: str) -> bool {
    let len = str.len(n)
    if len == 0 || len > 64 { return false }
    var i: i64 = 0
    while i < len {
        let c = str.byte_at(n, i)
        if !((c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 95 || c == 45 || c == 58) {
            return false
        }
        i += 1
    }
    str.byte_at(n, 0) != 58 && str.byte_at(n, len - 1) != 58
}

pub fn split(text: str) -> SplitCommand {
    var t = util.trim_space(text)
    if str.starts_with(t, "/") { t = str.slice(t, 1, str.len(t)) }
    let n = str.len(t)
    var end = n
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(t, i)
        if c == 32 || c == 9 || c == 13 || c == 10 { end = i; break }
        i += 1
    }
    SplitCommand {
        name: str.slice(t, 0, end),
        args: util.trim_space(str.slice(t, end, n)),
    }
}

pub fn split_words(s: str) -> StrVec {
    var out = StrVec.new()
    let n = str.len(s)
    var i: i64 = 0
    while i < n {
        while i < n {
            let c = str.byte_at(s, i)
            if !(c == 32 || c == 9 || c == 13 || c == 10) { break }
            i += 1
        }
        if i >= n { break }
        let c0 = str.byte_at(s, i)
        if c0 == 34 || c0 == 39 {
            var end = i + 1
            while end < n && str.byte_at(s, end) != c0 { end += 1 }
            out.push(str.slice(s, i + 1, end))
            i = if end < n { end + 1 } else { n }
            continue
        }
        let start = i
        while i < n {
            let c = str.byte_at(s, i)
            if c == 32 || c == 9 || c == 13 || c == 10 { break }
            i += 1
        }
        out.push(str.slice(s, start, i))
    }
    out
}

pub fn render(template: str, args: str) -> str {
    let words = split_words(args)
    var sb = StringBuilder.with_capacity(str.len(template) + str.len(args) + 8)
    var used = false
    let n = str.len(template)
    var i: i64 = 0
    while i < n {
        if str.byte_at(template, i) == 36 { // '$'
            if i + 10 <= n && str.eq(str.slice(template, i, i + 10), "\$ARGUMENTS") {
                sb.push_str(args)
                i += 10
                used = true
                continue
            }
            if i + 1 < n {
                let d = str.byte_at(template, i + 1)
                if d >= 49 && d <= 57 { // '1'..'9'
                    let idx = d - 49
                    if idx < words.len() { sb.push_str(words.get(idx)) }
                    i += 2
                    used = true
                    continue
                }
            }
        }
        sb.push_byte(str.byte_at(template, i))
        i += 1
    }
    if !used && str.len(args) > 0 {
        sb.push_str("\n\n")
        sb.push_str(args)
    }
    sb.finish()
}

pub struct CommandRegistry {
    pub list: Vec[SlashCommand],
    pub warnings: StrVec,
}

impl CommandRegistry {
    pub fn new() -> CommandRegistry {
        CommandRegistry { list: Vec.new(), warnings: StrVec.new() }
    }

    pub fn load(mut self, env: Dict, cwd: str) with fs.Read {
        // Preserve plugin commands across reload
        var keep: Vec[SlashCommand] = Vec.new()
        var i: i64 = 0
        while i < self.list.len() {
            if self.list[i].owner != 0 { keep.push(self.list[i]) }
            i += 1
        }
        self.list = Vec.new()
        self.warnings = StrVec.new()

        let cfg_home = util.config_home(env)
        if str.len(cfg_home) > 0 {
            self.load_dir(util.path_join(cfg_home, "commands"), "", 0)
        }
        if str.len(cwd) > 0 {
            self.load_dir(util.path_join3(cwd, ".oi", "commands"), "", 0)
        }
        var k: i64 = 0
        while k < keep.len() {
            self.put(keep[k])
            k += 1
        }
    }

    fn load_dir(mut self, dir: str, prefix: str, depth: i64) with fs.Read {
        if depth > 4 || !fs.is_dir(dir) { return }
        let ents = fs.read_dir_entries(dir)
        var names = StrVec.new()
        var i: i64 = 0
        while i < ents.len() {
            let nm = ents.name(i)
            if str.len(nm) == 0 || str.byte_at(nm, 0) == 46 { i += 1; continue }
            if ents.kind(i) == fs.ENTRY_DIR {
                names.push(nm + "/")
            } else if str.ends_with(nm, ".md") {
                names.push(nm)
            }
            i += 1
        }
        util.sort_strvec(mut names)
        var j: i64 = 0
        while j < names.len() {
            let nm = names.get(j)
            j += 1
            if str.ends_with(nm, "/") {
                let sub = str.slice(nm, 0, str.len(nm) - 1)
                self.load_dir(util.path_join(dir, sub), prefix + sub + ":", depth + 1)
                continue
            }
            let path = util.path_join(dir, nm)
            let name = prefix + str.slice(nm, 0, str.len(nm) - 3)
            if fs.file_size(path) > 1048576 { continue }
            let text = fs.read_text(path)
            if !valid_name(name) || is_builtin(name) {
                self.warnings.push("command " + path + ": invalid or reserved name \"" + name + "\" (use [a-z0-9_-], subfolders give dir:name)")
                continue
            }
            let doc = frontmatter.parse(text)
            if !doc.ok {
                self.warnings.push("command " + path + ": unterminated frontmatter")
                continue
            }
            let desc = doc.get_or("description", util.first_line(doc.body, 80))
            self.put(SlashCommand {
                name: name,
                description: desc,
                argument_hint: doc.get_or("argument-hint", ""),
                model: doc.get_or("model", ""),
                template: doc.body,
                source: path,
                owner: 0,
            })
        }
    }

    pub fn put(mut self, take c: SlashCommand) {
        var i: i64 = 0
        while i < self.list.len() {
            if str.eq(self.list[i].name, c.name) {
                self.list[i] = take c
                return
            }
            i += 1
        }
        self.list.push(take c)
        // Insertion sort by name
        var j = self.list.len() - 1
        while j > 0 && str.cmp(self.list[j - 1].name, self.list[j].name) > 0 {
            let a_name = util.str_clone(self.list[j].name)
            let a_desc = util.str_clone(self.list[j].description)
            let a_hint = util.str_clone(self.list[j].argument_hint)
            let a_model = util.str_clone(self.list[j].model)
            let a_tmpl = util.str_clone(self.list[j].template)
            let a_src = util.str_clone(self.list[j].source)
            let a_own = self.list[j].owner
            let b_name = util.str_clone(self.list[j - 1].name)
            let b_desc = util.str_clone(self.list[j - 1].description)
            let b_hint = util.str_clone(self.list[j - 1].argument_hint)
            let b_model = util.str_clone(self.list[j - 1].model)
            let b_tmpl = util.str_clone(self.list[j - 1].template)
            let b_src = util.str_clone(self.list[j - 1].source)
            let b_own = self.list[j - 1].owner
            self.list[j] = SlashCommand { name: b_name, description: b_desc, argument_hint: b_hint, model: b_model, template: b_tmpl, source: b_src, owner: b_own }
            self.list[j - 1] = SlashCommand { name: a_name, description: a_desc, argument_hint: a_hint, model: a_model, template: a_tmpl, source: a_src, owner: a_own }
            j -= 1
        }
    }

    pub fn find_idx(self, name: str) -> i64 {
        var i: i64 = 0
        while i < self.list.len() {
            if str.eq(self.list[i].name, name) { return i }
            i += 1
        }
        -1
    }

    pub fn add_plugin(mut self, owner: i64, plugin: str, name: str, description: str, hint: str, model: str, template: str) -> str {
        if !valid_name(name) { return "invalid command name (use [a-z0-9_:-])" }
        if is_builtin(name) { return "that command name is reserved" }
        if str.len(template) == 0 { return "prompt (the command's template) is required" }
        self.put(SlashCommand {
            name: util.str_clone(name),
            description: util.str_clone(description),
            argument_hint: util.str_clone(hint),
            model: util.str_clone(model),
            template: util.str_clone(template),
            source: "plugin:" + plugin,
            owner: owner,
        })
        ""
    }

    pub fn remove_owned(mut self, owner: i64) {
        var kept: Vec[SlashCommand] = Vec.new()
        var i: i64 = 0
        while i < self.list.len() {
            if self.list[i].owner != owner { kept.push(self.list[i]) }
            i += 1
        }
        self.list = take kept
    }
}

test "commands render split and registry" {
    assert(str.eq(render("Fix issue $1 in $2", "12 api"), "Fix issue 12 in api"))
    assert(str.eq(render("Review: \$ARGUMENTS", "a \"b c\""), "Review: a \"b c\""))
    assert(str.eq(render("x $2", "a \"b c\""), "x b c"))
    assert(str.eq(render("Do it", "now"), "Do it\n\nnow"))
    assert(str.eq(render("Do it", ""), "Do it"))
    let sp = split("/git:commit  -m wip ")
    assert(str.eq(sp.name, "git:commit") && str.eq(sp.args, "-m wip"))
    assert(valid_name("git:commit") && !valid_name("Bad"))
}
