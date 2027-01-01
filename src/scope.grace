//! Scope: per-agent execution context (session, cwd, model, effort, permission policy,
//! and parent-chained atomic cancellation token).
//!
//! Stored in an arena-style `ScopePool` indexed by integer `scope_id` (0..N) so root
//! and sub-agent trees are 100% ownership-safe with zero circular module dependencies.

use std.str
use std.fs
use std.sync.{AtomicBool, Shared}
use std.collections.{Dict}
use util
use config
use catalog
use sandbox

/// Thread-safe cancellation chain: cancelling a parent cancels every descendant;
/// cancelling a child leaves the parent untouched.
pub struct CancelToken {
    pub flags: Vec[Shared[AtomicBool]],
}

impl CancelToken {
    pub fn new(take root_flag: Shared[AtomicBool]) -> CancelToken {
        var fs_vec = Vec.new()
        fs_vec.push(take root_flag)
        fs_vec.push(Shared.new(AtomicBool.new(false)))
        CancelToken { flags: fs_vec }
    }

    pub fn clone_token(self) -> CancelToken {
        var out = Vec.new()
        var i: i64 = 0
        while i < self.flags.len() {
            out.push(self.flags[i].clone())
            i += 1
        }
        CancelToken { flags: out }
    }

    pub fn child(self) -> CancelToken {
        var out = Vec.new()
        var i: i64 = 0
        while i < self.flags.len() {
            out.push(self.flags[i].clone())
            i += 1
        }
        out.push(Shared.new(AtomicBool.new(false)))
        CancelToken { flags: out }
    }

    pub fn requested(self) -> bool {
        var i: i64 = 0
        while i < self.flags.len() {
            if self.flags[i].get().load_acquire() { return true }
            i += 1
        }
        false
    }

    /// Sets this token's own cancellation flag (the last entry in the chain).
    pub fn set(self) {
        let n = self.flags.len()
        if n > 0 { self.flags[n - 1].get().store_release(true) }
    }

    pub fn reset(self) {
        let n = self.flags.len()
        if n > 0 { self.flags[n - 1].get().store_release(false) }
    }
}

pub struct ScopePolicy {
    pub ceiling: i64,          // config.MODE_*
    pub has_tools: bool,
    pub tools: StrVec,
    pub has_write_roots: bool,
    pub write_roots: StrVec,
    pub worktree: bool,
    pub network: bool,
    pub can_spawn: bool,
}

pub fn default_policy() -> ScopePolicy {
    ScopePolicy {
        ceiling: config.MODE_YOLO,
        has_tools: false,
        tools: StrVec.new(),
        has_write_roots: false,
        write_roots: StrVec.new(),
        worktree: false,
        network: true,
        can_spawn: true,
    }
}

pub struct Scope {
    pub active: bool,
    pub sid: str,
    pub cwd: str,
    pub model: catalog.Model,
    pub effort: str,
    pub fast: bool,
    pub cache_key: str,
    pub policy: ScopePolicy,
    pub cancel: CancelToken,
    pub agent: str,
    pub label: str,
    pub depth: i64,
    pub parent_id: i64,
    pub parent_call: str,
    pub max_steps: i64,
    pub fork: bool,
    pub instructions: str,
    pub review_blocks_row: i64,
    pub review_blocks_total: i64,
}

pub struct ScopePool {
    pub scopes: Vec[Scope],
    pub kernel_cancel: Shared[AtomicBool],
}

pub fn mode_rank(m: i64) -> i64 {
    if m == config.MODE_READ_ONLY { return 0 }
    if m == config.MODE_ASK { return 1 }
    if m == config.MODE_AUTO { return 2 }
    3
}

pub fn stricter(a: i64, b: i64) -> i64 {
    if mode_rank(a) <= mode_rank(b) { a } else { b }
}

/// `*` matches any run of characters; everything else is literal. Iterative O(1) stack.
pub fn glob_match(pat: str, name: str) -> bool {
    let pn = str.len(pat)
    let sn = str.len(name)
    var pi: i64 = 0
    var si: i64 = 0
    var star_pi: i64 = -1
    var star_si: i64 = 0
    while si < sn {
        if pi < pn && str.byte_at(pat, pi) == 42 {
            while pi < pn && str.byte_at(pat, pi) == 42 { pi += 1 }
            star_pi = pi
            star_si = si
        } else if pi < pn && str.byte_at(pat, pi) == str.byte_at(name, si) {
            pi += 1
            si += 1
        } else if star_pi >= 0 {
            star_si += 1
            si = star_si
            pi = star_pi
        } else {
            return false
        }
    }
    while pi < pn && str.byte_at(pat, pi) == 42 { pi += 1 }
    pi == pn
}

impl ScopePool {
    pub fn new() -> ScopePool {
        ScopePool {
            scopes: Vec.new(),
            kernel_cancel: Shared.new(AtomicBool.new(false)),
        }
    }

    pub fn cancel_all(self) {
        self.kernel_cancel.get().store_release(true)
    }

    pub fn reset_kernel_cancel(self) {
        self.kernel_cancel.get().store_release(false)
    }

    pub fn kernel_cancelled(self) -> bool {
        self.kernel_cancel.get().load_acquire()
    }

    pub fn create_root(
        mut self,
        sid: str,
        cwd: str,
        take model: catalog.Model,
        effort: str,
        fast: bool,
        take policy: ScopePolicy,
    ) -> i64 {
        let id = self.scopes.len()
        self.scopes.push(Scope {
            active: true,
            sid: util.str_clone(sid),
            cwd: util.str_clone(cwd),
            model: model,
            effort: util.str_clone(effort),
            fast: fast,
            cache_key: util.str_clone(sid),
            policy: policy,
            cancel: CancelToken.new(self.kernel_cancel.clone()),
            agent: "",
            label: "",
            depth: 0,
            parent_id: -1,
            parent_call: "",
            max_steps: 0,
            fork: false,
            instructions: "",
            review_blocks_row: 0,
            review_blocks_total: 0,
        })
        id
    }

    pub fn create_child(
        mut self,
        parent_id: i64,
        sid: str,
        cwd_in: str,
        has_model: bool,
        model_in: catalog.Model,
        effort_in: str,
        has_fast: bool,
        fast_in: bool,
        take policy: ScopePolicy,
        agent: str,
        label: str,
        parent_call: str,
        max_steps: i64,
        fork: bool,
        instructions: str,
        detach_cancel: bool,
    ) -> i64 {
        let p = self.scopes[parent_id]
        let eff_cwd = if str.len(cwd_in) > 0 { util.str_clone(cwd_in) } else { util.str_clone(p.cwd) }
        let eff_model = catalog.clone_model(if has_model { model_in } else { p.model })
        let eff_effort = if str.len(effort_in) > 0 { util.str_clone(effort_in) } else { util.str_clone(p.effort) }
        let eff_fast = if has_fast { fast_in } else { p.fast }
        let tok = if detach_cancel { CancelToken.new(self.kernel_cancel.clone()) } else { p.cancel.child() }
        let id = self.scopes.len()
        self.scopes.push(Scope {
            active: true,
            sid: util.str_clone(sid),
            cwd: eff_cwd,
            model: eff_model,
            effort: eff_effort,
            fast: eff_fast,
            cache_key: util.str_clone(p.cache_key),
            policy: policy,
            cancel: tok,
            agent: util.str_clone(agent),
            label: util.str_clone(label),
            depth: p.depth + 1,
            parent_id: parent_id,
            parent_call: util.str_clone(parent_call),
            max_steps: max_steps,
            fork: fork,
            instructions: util.str_clone(instructions),
            review_blocks_row: 0,
            review_blocks_total: 0,
        })
        id
    }

    pub fn is_root(self, id: i64) -> bool {
        self.scopes[id].parent_id < 0
    }

    pub fn root_id(self, id: i64) -> i64 {
        var cur = id
        while cur >= 0 && self.scopes[cur].parent_id >= 0 {
            cur = self.scopes[cur].parent_id
        }
        cur
    }

    /// Effective permission mode: strictest of live config and every ancestor ceiling.
    pub fn mode(self, cfg: config.Config, id: i64) -> i64 {
        var m = cfg.mode
        var cur = id
        while cur >= 0 {
            m = stricter(m, self.scopes[cur].policy.ceiling)
            cur = self.scopes[cur].parent_id
        }
        m
    }

    /// True when this scope and every ancestor allows the tool by name.
    pub fn allows(self, id: i64, name: str) -> bool {
        var cur = id
        while cur >= 0 {
            if self.scopes[cur].policy.has_tools {
                let tools = self.scopes[cur].policy.tools
                var ok = false
                var i: i64 = 0
                while i < tools.len() {
                    if glob_match(tools.get(i), name) { ok = true; break }
                    i += 1
                }
                if !ok { return false }
            }
            cur = self.scopes[cur].parent_id
        }
        true
    }

    pub fn network(self, cfg: config.Config, id: i64) -> bool {
        if !cfg.network { return false }
        var cur = id
        while cur >= 0 {
            if !self.scopes[cur].policy.network { return false }
            cur = self.scopes[cur].parent_id
        }
        true
    }

    pub fn can_spawn(self, cfg: config.Config, id: i64) -> bool {
        self.scopes[id].policy.can_spawn && self.scopes[id].depth < cfg.subagent_max_depth
    }

    pub fn roots_narrowed(self, id: i64) -> bool {
        var cur = id
        while cur >= 0 {
            if self.scopes[cur].policy.has_write_roots { return true }
            cur = self.scopes[cur].parent_id
        }
        false
    }

    pub fn write_roots(self, cfg: config.Config, env: Dict, id: i64) -> StrVec with fs.Read {
        let s = self.scopes[id]
        var inherited = StrVec.new()
        if s.parent_id >= 0 {
            inherited = self.write_roots(cfg, env, s.parent_id)
        } else {
            inherited.push(util.canonical_path(env, s.cwd, s.cwd))
            var i: i64 = 0
            while i < cfg.write_roots.len() {
                inherited.push(util.canonical_path(env, s.cwd, cfg.write_roots.get(i)))
                i += 1
            }
        }
        if !s.policy.has_write_roots { return inherited }
        var out = StrVec.new()
        var i: i64 = 0
        while i < s.policy.write_roots.len() {
            let abs = util.canonical_path(env, s.cwd, s.policy.write_roots.get(i))
            if s.policy.worktree {
                out.push(abs)
            } else {
                var j: i64 = 0
                while j < inherited.len() {
                    if util.has_path_prefix(abs, inherited.get(j)) {
                        out.push(abs)
                        break
                    }
                    j += 1
                }
            }
            i += 1
        }
        out
    }

    /// True when a read-only agent can safely run shell commands because the OS sandbox
    /// confines them to zero write roots.
    pub fn read_only_shell(self, cfg: config.Config, env: Dict, self_exe: str, id: i64) -> bool with fs.Read {
        let net = self.network(cfg, id)
        let nar = self.roots_narrowed(id)
        if !sandbox.is_enabled(cfg.sandbox, self_exe, net, nar) || !sandbox.available() { return false }
        self.write_roots(cfg, env, id).len() == 0
    }
}

test "scope glob_match ceiling and cancel chain" {
    assert(glob_match("read", "read"))
    assert(!glob_match("read", "reader"))
    assert(glob_match("mcp__github__*", "mcp__github__issues"))
    assert(!glob_match("mcp__github__*", "mcp__gitlab__x"))
    assert(glob_match("*", "anything"))
    assert(glob_match("a*c", "abbc"))
    assert(stricter(config.MODE_AUTO, config.MODE_READ_ONLY) == config.MODE_READ_ONLY)
    assert(stricter(config.MODE_ASK, config.MODE_AUTO) == config.MODE_ASK)

    var pool = ScopePool.new()
    let cat = catalog.Catalog.new()
    let m = cat.resolve("opus-4-6")
    let r = pool.create_root("s_1", "/tmp", catalog.clone_model(m), "high", false, default_policy())
    var cp = default_policy()
    cp.ceiling = config.MODE_READ_ONLY
    let c = pool.create_child(r, "s_2", "", false, m, "", false, false, cp, "explore", "find", "tc_1", 8, false, "", false)
    assert(!pool.scopes[c].cancel.requested())
    pool.scopes[c].cancel.set()
    assert(pool.scopes[c].cancel.requested())
    assert(!pool.scopes[r].cancel.requested())
    pool.scopes[c].cancel.reset()
    assert(!pool.scopes[c].cancel.requested())
    pool.scopes[r].cancel.set()
    assert(pool.scopes[c].cancel.requested())
}
