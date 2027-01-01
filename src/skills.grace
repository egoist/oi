//! Skills discovery (`<dir>/SKILL.md`), shared roots, exclusions, doctor diagnostics,
//! system-prompt section rendering, and direct `/<name>` invocation.

use std.str
use std.fs
use std.collections.{Dict}
use util
use frontmatter
use config
use commands

pub const ISSUE_BROKEN_SYMLINK: i64           = 0
pub const ISSUE_UNREADABLE: i64               = 1
pub const ISSUE_MISSING_SKILL_MD: i64         = 2
pub const ISSUE_UNTERMINATED_FRONTMATTER: i64 = 3
pub const ISSUE_INVALID_METADATA: i64         = 4
pub const ISSUE_OUTSIDE_PROJECT: i64          = 5

pub struct Skill {
    pub name: str,
    pub description: str,
    pub dir: str,
    pub path: str,
}

pub struct RootInfo {
    pub path: str,
    pub exists: bool,
    pub shared: bool,
    pub configured: bool,
}

pub struct SkillIssue {
    pub kind: i64,
    pub path: str,
    pub target: str,
    pub detail: str,
    pub hint: str,
}

struct CandidateRoot {
    path: str,
    shared: bool,
    configured: bool,
}

pub struct SkillRegistry {
    pub list: Vec[Skill],
    pub roots: Vec[RootInfo],
    pub issues: Vec[SkillIssue],
    pub excluded: StrVec,
    pub warnings: StrVec,
}

fn append_unique_root(mut cands: Vec[CandidateRoot], path: str, shared: bool, configured: bool) {
    if str.len(path) == 0 { return }
    let norm = util.resolve_path("/", path)
    var i: i64 = 0
    while i < cands.len() {
        if str.eq(cands[i].path, norm) { return }
        i += 1
    }
    cands.push(CandidateRoot { path: norm, shared: shared, configured: configured })
}

fn under_dir(p: str, dir: str) -> bool {
    str.len(dir) > 0 && str.len(p) > str.len(dir) + 1 && str.starts_with(p, dir) && str.byte_at(p, str.len(dir)) == 47
}

pub fn short_path(p: str, cwd: str, home: str) -> str {
    if under_dir(p, cwd) { return str.slice(p, str.len(cwd) + 1, str.len(p)) }
    if under_dir(p, home) { return "~/" + str.slice(p, str.len(home) + 1, str.len(p)) }
    util.str_clone(p)
}

fn is_excluded(excl: StrVec, name: str) -> bool {
    var i: i64 = 0
    while i < excl.len() {
        if str.eq(excl.get(i), name) { return true }
        i += 1
    }
    false
}

impl SkillRegistry {
    pub fn new() -> SkillRegistry {
        SkillRegistry {
            list: Vec.new(),
            roots: Vec.new(),
            issues: Vec.new(),
            excluded: StrVec.new(),
            warnings: StrVec.new(),
        }
    }

    pub fn load(mut self, env: Dict, cfg: config.Config) with fs.Read {
        self.list = Vec.new()
        self.roots = Vec.new()
        self.issues = Vec.new()
        self.excluded = StrVec.new()
        self.warnings = StrVec.new()

        let home = util.home_dir(env)
        let cfg_home = util.config_home(env)
        let cwd = cfg.cwd

        var cands: Vec[CandidateRoot] = Vec.new()
        if cfg.skills_shared_roots && str.len(home) > 0 {
            append_unique_root(mut cands, util.path_join3(home, ".agents", "skills"), true, false)
        }
        if str.len(cfg_home) > 0 {
            append_unique_root(mut cands, util.path_join(cfg_home, "skills"), false, false)
        }
        if cfg.skills_shared_roots && str.len(cwd) > 0 {
            append_unique_root(mut cands, util.path_join3(cwd, ".agents", "skills"), true, false)
        }
        if str.len(cwd) > 0 {
            append_unique_root(mut cands, util.path_join3(cwd, ".oi", "skills"), false, false)
        }

        if cfg.skills_root_paths.len() > 0 {
            let canon_cwd = if str.len(cwd) > 0 { util.canonical_path(env, cwd, ".") } else { "" }
            var ri: i64 = 0
            while ri < cfg.skills_root_paths.len() {
                let rp = cfg.skills_root_paths.get(ri)
                let trusted = cfg.skills_root_trusted[ri] != 0
                ri += 1
                if str.len(rp) == 0 { continue }
                let resolved = self.resolve_configured_root(env, rp, trusted, home, cwd, canon_cwd)
                if str.len(resolved) > 0 {
                    append_unique_root(mut cands, resolved, false, true)
                }
            }
        }

        var ci: i64 = 0
        while ci < cands.len() {
            self.load_root(cands[ci], cfg.skills_exclude)
            ci += 1
        }
        // Sort skills by name
        var si: i64 = 1
        while si < self.list.len() {
            var sj = si
            while sj > 0 && str.cmp(self.list[sj - 1].name, self.list[sj].name) > 0 {
                let a_name = util.str_clone(self.list[sj].name)
                let a_desc = util.str_clone(self.list[sj].description)
                let a_dir = util.str_clone(self.list[sj].dir)
                let a_path = util.str_clone(self.list[sj].path)
                let b_name = util.str_clone(self.list[sj - 1].name)
                let b_desc = util.str_clone(self.list[sj - 1].description)
                let b_dir = util.str_clone(self.list[sj - 1].dir)
                let b_path = util.str_clone(self.list[sj - 1].path)
                self.list[sj] = Skill { name: b_name, description: b_desc, dir: b_dir, path: b_path }
                self.list[sj - 1] = Skill { name: a_name, description: a_desc, dir: a_dir, path: a_path }
                sj -= 1
            }
            si += 1
        }
    }

    fn resolve_configured_root(mut self, env: Dict, rp: str, trusted: bool, home: str, cwd: str, canon_cwd: str) -> str with fs.Read {
        if trusted {
            var exp = rp
            if str.eq(exp, "~") {
                if str.len(home) == 0 { return "" }
                exp = home
            } else if str.starts_with(exp, "~/") {
                if str.len(home) == 0 { return "" }
                exp = util.path_join(home, str.slice(exp, 2, str.len(exp)))
            }
            if util.is_abs(exp) { return util.resolve_path("/", exp) }
            if str.len(cwd) == 0 { return "" }
            return util.resolve_path(cwd, exp)
        }
        // Untrusted project config root: must stay within project directory even through symlinks
        if str.len(cwd) == 0 || util.is_abs(rp) || str.eq(rp, "~") || str.starts_with(rp, "~/") {
            self.issues.push(SkillIssue {
                kind: ISSUE_OUTSIDE_PROJECT,
                path: util.str_clone(rp),
                target: "",
                detail: "untrusted root outside project",
                hint: "move external skill roots to ~/.config/oi/config.json",
            })
            return ""
        }
        let raw_abs = util.resolve_path(cwd, rp)
        let canon_root = util.canonical_path(env, cwd, rp)
        if !util.has_path_prefix(canon_root, canon_cwd) {
            self.issues.push(SkillIssue {
                kind: ISSUE_OUTSIDE_PROJECT,
                path: raw_abs,
                target: canon_root,
                detail: "resolves outside project",
                hint: "move external skill roots to ~/.config/oi/config.json or keep the target inside the project",
            })
            return ""
        }
        raw_abs
    }

    fn load_root(mut self, root: CandidateRoot, exclude: StrVec) with fs.Read {
        if !fs.is_dir(root.path) {
            self.roots.push(RootInfo { path: util.str_clone(root.path), exists: false, shared: root.shared, configured: root.configured })
            if fs.is_symlink(root.path) {
                let target = fs.readlink(root.path)
                let hint = if root.shared {
                    "remove or fix the broken root symlink, or set skills.shared_roots to false"
                } else {
                    "remove or fix the broken root symlink"
                }
                self.issues.push(SkillIssue {
                    kind: ISSUE_BROKEN_SYMLINK,
                    path: util.str_clone(root.path),
                    target: target,
                    detail: "target does not exist",
                    hint: hint,
                })
            } else if fs.exists(root.path) {
                self.issues.push(SkillIssue {
                    kind: ISSUE_UNREADABLE,
                    path: util.str_clone(root.path),
                    target: "",
                    detail: "NotDir",
                    hint: "expected a directory for the skill root",
                })
            }
            return
        }
        self.roots.push(RootInfo { path: util.str_clone(root.path), exists: true, shared: root.shared, configured: root.configured })

        let ents = fs.read_dir_entries(root.path)
        var names = StrVec.new()
        var kinds: Vec[i64] = Vec.new()
        var i: i64 = 0
        while i < ents.len() {
            let nm = ents.name(i)
            if str.len(nm) > 0 && str.byte_at(nm, 0) != 46 {
                names.push(nm)
                kinds.push(ents.kind(i))
            }
            i += 1
        }
        // Sort entries by name
        var a: i64 = 1
        while a < names.len() {
            var b = a
            while b > 0 && str.cmp(names.get(b - 1), names.get(b)) > 0 {
                let tn = names.get(b); names.set(b, names.get(b - 1)); names.set(b - 1, tn)
                let tk = kinds[b]; kinds[b] = kinds[b - 1]; kinds[b - 1] = tk
                b -= 1
            }
            a += 1
        }

        var idx: i64 = 0
        while idx < names.len() {
            let ename = names.get(idx)
            let kind = kinds[idx]
            idx += 1
            let dir = util.path_join(root.path, ename)
            let is_link = kind == fs.ENTRY_LINK || fs.is_symlink(dir)
            if !is_link && kind != fs.ENTRY_DIR && !fs.is_dir(dir) { continue }

            var link_target = ""
            if is_link {
                link_target = fs.readlink(dir)
                if !fs.exists(dir) {
                    let is_loop = str.eq(link_target, ename) || str.eq(link_target, dir)
                    let det = if is_loop { "symlink loop" } else { "target does not exist" }
                    let hint = if root.shared {
                        "remove the dead symlink, restore its target, or set skills.shared_roots to false"
                    } else {
                        "remove the dead symlink or restore its target"
                    }
                    self.issues.push(SkillIssue {
                        kind: ISSUE_BROKEN_SYMLINK,
                        path: dir, target: link_target, detail: det, hint: hint,
                    })
                    continue
                }
                if !fs.is_dir(dir) { continue }
            }

            let skill_md = util.path_join(dir, "SKILL.md")
            let md_is_link = fs.is_symlink(skill_md)
            if md_is_link {
                let flt = fs.readlink(skill_md)
                if !fs.exists(skill_md) {
                    let hint = if root.shared {
                        "remove or fix the broken SKILL.md symlink, or set skills.shared_roots to false"
                    } else {
                        "remove or fix the broken SKILL.md symlink"
                    }
                    self.issues.push(SkillIssue {
                        kind: ISSUE_BROKEN_SYMLINK,
                        path: skill_md, target: flt, detail: "target does not exist", hint: hint,
                    })
                    continue
                }
            }
            if fs.is_dir(skill_md) {
                self.issues.push(SkillIssue {
                    kind: ISSUE_UNREADABLE,
                    path: skill_md, target: "", detail: "IsDir",
                    hint: "SKILL.md is a directory; expected a Markdown file",
                })
                continue
            }
            if !fs.exists(skill_md) {
                // Distinguish permission-denied dir (chmod 000 -> stat(dir/.) fails) vs missing SKILL.md
                if !fs.exists(dir + "/.") {
                    self.issues.push(SkillIssue {
                        kind: ISSUE_UNREADABLE,
                        path: dir, target: link_target, detail: "AccessDenied",
                        hint: if str.len(link_target) > 0 { "check permissions on the symlink target" } else { "check permissions on the skill directory" },
                    })
                } else {
                    self.issues.push(SkillIssue {
                        kind: ISSUE_MISSING_SKILL_MD,
                        path: dir, target: link_target, detail: "missing SKILL.md",
                        hint: "add a SKILL.md with name and description frontmatter, or remove the folder",
                    })
                }
                continue
            }
            let fsz = fs.file_size(skill_md)
            if fsz > 1048576 {
                self.issues.push(SkillIssue {
                    kind: ISSUE_UNREADABLE,
                    path: skill_md, target: "", detail: "StreamTooLong",
                    hint: "SKILL.md exceeds the 1 MiB size limit",
                })
                continue
            }
            let head_b = fs.read_head(skill_md, 4096)
            if head_b.len() == 0 && fsz > 0 {
                self.issues.push(SkillIssue {
                    kind: ISSUE_UNREADABLE,
                    path: skill_md, target: "", detail: "AccessDenied",
                    hint: "check permissions on SKILL.md",
                })
                continue
            }
            var doc = frontmatter.parse(head_b.to_str())
            if !doc.ok && head_b.len() == 4096 && fsz > 4096 {
                doc = frontmatter.parse(fs.read_text(skill_md))
            }
            if !doc.ok {
                self.issues.push(SkillIssue {
                    kind: ISSUE_UNTERMINATED_FRONTMATTER,
                    path: skill_md, target: "", detail: "unterminated frontmatter",
                    hint: "add a closing --- line to the YAML frontmatter",
                })
                self.warnings.push("skill " + skill_md + ": unterminated frontmatter")
                continue
            }
            let name = doc.get_or("name", ename)
            if is_excluded(exclude, name) {
                self.record_excluded(name)
                continue
            }
            let desc = doc.get_or("description", "")
            if !commands.valid_name(name) {
                self.issues.push(SkillIssue {
                    kind: ISSUE_INVALID_METADATA,
                    path: skill_md, target: "", detail: "invalid name \"" + name + "\"",
                    hint: "set a lowercase name using [a-z0-9_:-] in SKILL.md frontmatter",
                })
                self.warnings.push("skill " + skill_md + ": needs a name of [a-z0-9_-] and a description")
                continue
            }
            if commands.is_builtin(name) {
                self.issues.push(SkillIssue {
                    kind: ISSUE_INVALID_METADATA,
                    path: skill_md, target: "", detail: "reserved name \"" + name + "\"",
                    hint: "choose a name that does not conflict with a built-in command",
                })
                self.warnings.push("skill " + skill_md + ": needs a name of [a-z0-9_-] and a description")
                continue
            }
            if str.len(desc) == 0 {
                self.issues.push(SkillIssue {
                    kind: ISSUE_INVALID_METADATA,
                    path: skill_md, target: "", detail: "missing description",
                    hint: "add a description field to SKILL.md frontmatter",
                })
                self.warnings.push("skill " + skill_md + ": needs a name of [a-z0-9_-] and a description")
                continue
            }
            self.put(Skill {
                name: name,
                description: util.first_line(desc, 1024),
                dir: dir,
                path: skill_md,
            })
        }
    }

    fn record_excluded(mut self, name: str) {
        var i: i64 = 0
        while i < self.excluded.len() {
            if str.eq(self.excluded.get(i), name) { return }
            i += 1
        }
        self.excluded.push(name)
    }

    fn put(mut self, take s: Skill) {
        var i: i64 = 0
        while i < self.list.len() {
            if str.eq(self.list[i].name, s.name) {
                self.list[i] = take s
                return
            }
            i += 1
        }
        self.list.push(take s)
    }

    pub fn find_idx(self, name: str) -> i64 {
        var i: i64 = 0
        while i < self.list.len() {
            if str.eq(self.list[i].name, name) { return i }
            i += 1
        }
        -1
    }

    pub fn prompt_section(self, cwd: str, home: str) -> str {
        if self.list.len() == 0 { return "" }
        var sb = StringBuilder.with_capacity(512)
        sb.push_str("\n\n<skills>\nSkills are folders of instructions for specific kinds of tasks. When the task matches a skill's description, read its SKILL.md before you start and follow it. Paths in a skill are relative to its folder.\n")
        var i: i64 = 0
        while i < self.list.len() {
            let s = self.list[i]
            sb.push_str("- " + s.name + ": " + s.description + " (" + short_path(s.path, cwd, home) + ")\n")
            i += 1
        }
        sb.push_str("</skills>")
        sb.finish()
    }

    pub fn doctor_report(self, cwd: str, home: str, shared_roots: bool) -> str {
        var sb = StringBuilder.with_capacity(512)
        sb.push_str("skills      " + str.from_i64(self.list.len()) + " loaded")
        if self.excluded.len() > 0 { sb.push_str(", " + str.from_i64(self.excluded.len()) + " excluded") }
        if self.issues.len() > 0 { sb.push_str(", " + str.from_i64(self.issues.len()) + " issue(s)") }
        sb.push_str(" (shared roots " + (if shared_roots { "on" } else { "off" }) + ")\n")

        var any_active = false
        var ri: i64 = 0
        while ri < self.roots.len() {
            let r = self.roots[ri]
            ri += 1
            if !r.exists { continue }
            if !any_active { sb.push_str("            roots: "); any_active = true } else { sb.push_str(", ") }
            sb.push_str(short_path(r.path, cwd, home))
        }
        if any_active { sb.push_byte(10) }

        var ii: i64 = 0
        while ii < self.issues.len() {
            let iss = self.issues[ii]
            ii += 1
            sb.push_str("            warn: " + short_path(iss.path, cwd, home) + ": ")
            if iss.kind == ISSUE_BROKEN_SYMLINK {
                sb.push_str("broken symlink")
                if str.len(iss.target) > 0 { sb.push_str(" -> " + iss.target) }
                if str.len(iss.detail) > 0 && !str.eq(iss.detail, "target does not exist") {
                    sb.push_str(" (" + iss.detail + "; " + iss.hint + ")")
                } else if str.len(iss.hint) > 0 {
                    sb.push_str(" (" + iss.hint + ")")
                }
            } else if iss.kind == ISSUE_UNREADABLE {
                if str.len(iss.target) > 0 { sb.push_str("unreadable target -> " + iss.target) }
                else { sb.push_str("unreadable") }
                if str.len(iss.detail) > 0 && str.len(iss.hint) > 0 { sb.push_str(" (" + iss.detail + "; " + iss.hint + ")") }
                else if str.len(iss.detail) > 0 { sb.push_str(" (" + iss.detail + ")") }
                else if str.len(iss.hint) > 0 { sb.push_str(" (" + iss.hint + ")") }
            } else if iss.kind == ISSUE_MISSING_SKILL_MD {
                sb.push_str("missing SKILL.md")
                if str.len(iss.hint) > 0 { sb.push_str(" (" + iss.hint + ")") }
            } else if iss.kind == ISSUE_UNTERMINATED_FRONTMATTER {
                sb.push_str("unterminated frontmatter")
                if str.len(iss.hint) > 0 { sb.push_str(" (" + iss.hint + ")") }
            } else if iss.kind == ISSUE_INVALID_METADATA {
                sb.push_str(iss.detail)
                if str.len(iss.hint) > 0 { sb.push_str(" (" + iss.hint + ")") }
            } else if iss.kind == ISSUE_OUTSIDE_PROJECT {
                sb.push_str("skipped untrusted root outside project")
                if str.len(iss.target) > 0 { sb.push_str(" -> " + iss.target) }
                if str.len(iss.hint) > 0 { sb.push_str(" (" + iss.hint + ")") }
            }
            sb.push_byte(10)
        }
        sb.finish()
    }
}

pub fn render_skill(s: Skill) -> str with fs.Read {
    if !fs.exists(s.path) { return "" }
    let text = fs.read_text(s.path)
    let doc = frontmatter.parse(text)
    let body = if doc.ok { doc.body } else { text }
    var sb = StringBuilder.with_capacity(str.len(body) + 256)
    sb.push_str("<skill name=\"" + s.name + "\" dir=\"" + s.dir + "\">\n" + body + "\n</skill>")
    var files = StrVec.new()
    list_skill_files(s.dir, "", mut files, 0)
    util.sort_strvec(mut files)
    if files.len() > 1 {
        sb.push_str("\nFiles in this skill's folder (read them with paths under the dir above when the instructions call for it):\n")
        var i: i64 = 0
        while i < files.len() {
            if i >= 200 {
                sb.push_str("… " + str.from_i64(files.len() - i) + " more\n")
                break
            }
            sb.push_str("- " + files.get(i) + "\n")
            i += 1
        }
    }
    sb.finish()
}

fn list_skill_files(dir: str, rel: str, mut out: StrVec, depth: i64) with fs.Read {
    if depth > 6 || out.len() > 1000 { return }
    let ents = fs.read_dir_entries(dir)
    var i: i64 = 0
    while i < ents.len() {
        let nm = ents.name(i)
        if str.len(nm) > 0 && str.byte_at(nm, 0) != 46 {
            let r = if str.len(rel) == 0 { nm } else { rel + "/" + nm }
            if ents.kind(i) == fs.ENTRY_DIR {
                list_skill_files(util.path_join(dir, nm), r, mut out, depth + 1)
            } else {
                out.push(r)
            }
        }
        i += 1
    }
}

test "skills load exclude and doctor diagnostics" {
    let tmp = fs.make_temp_dir("oi_skills_test_")
    defer { let _ = fs.remove_all(tmp) }
    let _ = fs.mkdir_all(tmp + "/home/.agents/skills/shared-user")
    let _ = fs.mkdir_all(tmp + "/proj/.oi/skills/good")
    let _ = fs.mkdir_all(tmp + "/proj/.oi/skills/empty-dir")
    let _ = fs.write_text(tmp + "/home/.agents/skills/shared-user/SKILL.md", "---\nname: shared-user\ndescription: shared skill\n---\nbody\n")
    let _ = fs.write_text(tmp + "/proj/.oi/skills/good/SKILL.md", "---\nname: good\ndescription: valid skill\n---\nhello\n")
    // Windows allows links only to some accounts
    let linked = fs.symlink("/nonexistent/target", tmp + "/home/.agents/skills/dead-link")

    var env = Dict.new()
    env.set("HOME", tmp + "/home")
    env.set("XDG_CONFIG_HOME", tmp + "/xdg")
    var cfg = config.defaults(env)
    cfg.cwd = tmp + "/proj"
    var reg = SkillRegistry.new()
    reg.load(env, cfg)
    assert(reg.list.len() == 2)
    assert(reg.find_idx("good") >= 0 && reg.find_idx("shared-user") >= 0)
    assert(reg.issues.len() == (if linked { 2 } else { 1 }))
    let doc = reg.doctor_report(tmp + "/proj", tmp + "/home", true)
    assert(str.find(doc, if linked { "2 loaded, 2 issue(s)" } else { "2 loaded, 1 issue(s)" }) >= 0)
    assert(!linked || str.find(doc, "broken symlink -> /nonexistent/target") >= 0)
    assert(str.find(doc, "missing SKILL.md") >= 0)
}
