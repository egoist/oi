//! Event-sourced session tree store powered by pure-Grace `std.sqlite`.
//!
//! 100% schema- and binary-format-compatible with SQLite 3 (`PRAGMA user_version = 4`,
//! WAL mode, `sqlite3` CLI interoperable). Fast-path skips schema DDL when an existing
//! database is already at v4, and initializes new databases in a single transaction.

use __mem
use std.str
use std.sys
use std.fs
use std.sqlite
use std.sqlite.{Sqlite, SqliteRows}
use std.crypto
use util

pub struct Event {
    pub found: bool,
    pub id: str,
    pub parent_id: str,
    pub session_id: str,
    pub ts_ns: i64,
    pub kind: str,
    pub plugin_id: str,
    pub tokens_in: i64,
    pub tokens_out: i64,
    pub tainted: bool,
    pub payload: str,
}

pub struct SessionInfo {
    pub found: bool,
    pub id: str,
    pub created_ns: i64,
    pub head: str,
    pub cwd: str,
    pub title: str,
    pub n_events: i64,
    pub parent_session: str,
    pub spawn_event: str,
    pub agent: str,
}

pub struct SessionHead {
    pub found: bool,
    pub id: str,
    pub head: str,
}

pub struct ProjectList {
    pub paths: StrVec,
    pub counts: Vec[i64],
    pub last_nss: Vec[i64],
}

pub struct EventList {
    pub ids: StrVec,
    pub parent_ids: StrVec,
    pub session_ids: StrVec,
    pub ts_nss: Vec[i64],
    pub kinds: StrVec,
    pub plugin_ids: StrVec,
    pub tokens_ins: Vec[i64],
    pub tokens_outs: Vec[i64],
    pub tainteds: Vec[i64],
    pub payloads: StrVec,
}

pub struct PathDelta {
    pub connected: bool,
    pub events: EventList,
}

pub struct SessionList {
    pub ids: StrVec,
    pub created_nss: Vec[i64],
    pub heads: StrVec,
    pub cwds: StrVec,
    pub titles: StrVec,
    pub n_eventss: Vec[i64],
    pub parent_sessions: StrVec,
    pub spawn_events: StrVec,
    pub agents: StrVec,
}

pub struct McpCatalogRows {
    pub servers: StrVec,
    pub names: StrVec,
    pub descriptions: StrVec,
    pub schemas: StrVec,
}

pub struct Store {
    pub db: Sqlite,
    pub ok: bool,
    pub err: str,
    pub is_disk: bool,
    pub wrote_disk: bool,
    pub tx_depth: i64,
    pub tx_sid: str,
    pub tx_head: str,
}

const SESSION_COLS: str = "SELECT id, created_ns, head, cwd, title, (SELECT COUNT(*) FROM events WHERE session_id = sessions.id), parent_session, spawn_event, agent FROM sessions"
const SESSION_META_COLS: str = "SELECT id, created_ns, head, cwd, title, 0, parent_session, spawn_event, agent FROM sessions"
const EVENT_COLS: str = "id, parent_id, session_id, ts_ns, kind, plugin_id, tokens_in, tokens_out, tainted, payload"

const MEM_INIT_V4_SQL: str =
    "CREATE TABLE sessions (id TEXT PRIMARY KEY, created_ns INTEGER NOT NULL, head TEXT, cwd TEXT NOT NULL, title TEXT NOT NULL DEFAULT '', parent_session TEXT, spawn_event TEXT, agent TEXT);\n" +
    "CREATE TABLE events (id TEXT PRIMARY KEY, parent_id TEXT REFERENCES events(id), session_id TEXT NOT NULL, ts_ns INTEGER NOT NULL, kind TEXT NOT NULL, plugin_id TEXT, tokens_in INTEGER DEFAULT 0, tokens_out INTEGER DEFAULT 0, tainted INTEGER DEFAULT 0, payload BLOB NOT NULL);\n" +
    "CREATE TABLE mcp_catalog (server TEXT NOT NULL, name TEXT NOT NULL, description TEXT NOT NULL, schema TEXT NOT NULL, fetched_ns INTEGER NOT NULL, expires_ns INTEGER NOT NULL DEFAULT 0, cache_scope TEXT NOT NULL DEFAULT '', auth_hash TEXT NOT NULL DEFAULT '', PRIMARY KEY (server, name));\n" +
    "CREATE TABLE blobs (hash TEXT PRIMARY KEY, size INTEGER NOT NULL, data BLOB NOT NULL);\n" +
    "CREATE TABLE projects (path TEXT PRIMARY KEY, added_ns INTEGER NOT NULL, removed INTEGER NOT NULL DEFAULT 0);\n" +
    "PRAGMA user_version = 4;"

const FULL_INIT_V4_SQL: str = "BEGIN;\n" +
    "CREATE TABLE IF NOT EXISTS sessions (\n" +
    "  id             TEXT PRIMARY KEY,\n" +
    "  created_ns     INTEGER NOT NULL,\n" +
    "  head           TEXT,\n" +
    "  cwd            TEXT NOT NULL,\n" +
    "  title          TEXT NOT NULL DEFAULT '',\n" +
    "  parent_session TEXT,\n" +
    "  spawn_event    TEXT,\n" +
    "  agent          TEXT\n" +
    ");\n" +
    "CREATE INDEX IF NOT EXISTS idx_sessions_parent ON sessions(parent_session);\n" +
    "CREATE TABLE IF NOT EXISTS events (\n" +
    "  id          TEXT PRIMARY KEY,\n" +
    "  parent_id   TEXT REFERENCES events(id),\n" +
    "  session_id  TEXT NOT NULL,\n" +
    "  ts_ns       INTEGER NOT NULL,\n" +
    "  kind        TEXT NOT NULL,\n" +
    "  plugin_id   TEXT,\n" +
    "  tokens_in   INTEGER DEFAULT 0,\n" +
    "  tokens_out  INTEGER DEFAULT 0,\n" +
    "  tainted     INTEGER DEFAULT 0,\n" +
    "  payload     BLOB NOT NULL\n" +
    ");\n" +
    "CREATE INDEX IF NOT EXISTS idx_session_parent ON events(session_id, parent_id);\n" +
    "CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_id, id);\n" +
    "CREATE TABLE IF NOT EXISTS mcp_catalog (\n" +
    "  server      TEXT NOT NULL,\n" +
    "  name        TEXT NOT NULL,\n" +
    "  description TEXT NOT NULL,\n" +
    "  schema      TEXT NOT NULL,\n" +
    "  fetched_ns  INTEGER NOT NULL,\n" +
    "  expires_ns  INTEGER NOT NULL DEFAULT 0,\n" +
    "  cache_scope TEXT NOT NULL DEFAULT '',\n" +
    "  auth_hash   TEXT NOT NULL DEFAULT '',\n" +
    "  PRIMARY KEY (server, name)\n" +
    ");\n" +
    "CREATE TABLE IF NOT EXISTS blobs (\n" +
    "  hash TEXT PRIMARY KEY,\n" +
    "  size INTEGER NOT NULL,\n" +
    "  data BLOB NOT NULL\n" +
    ");\n" +
    "CREATE TABLE IF NOT EXISTS projects (\n" +
    "  path     TEXT PRIMARY KEY,\n" +
    "  added_ns INTEGER NOT NULL,\n" +
    "  removed  INTEGER NOT NULL DEFAULT 0\n" +
    ");\n" +
    "PRAGMA user_version = 4;\n" +
    "COMMIT;"

/// Frees the text of an event nobody reads any more.
pub fn release_event(e: Event) {
    util.release(e.id)
    util.release(e.parent_id)
    util.release(e.session_id)
    util.release(e.kind)
    util.release(e.plugin_id)
    util.release(e.payload)
}

pub fn empty_event() -> Event {
    Event { found: false, id: "", parent_id: "", session_id: "", ts_ns: 0, kind: "", plugin_id: "", tokens_in: 0, tokens_out: 0, tainted: false, payload: "" }
}

pub fn empty_session() -> SessionInfo {
    SessionInfo { found: false, id: "", created_ns: 0, head: "", cwd: "", title: "", n_events: 0, parent_session: "", spawn_event: "", agent: "" }
}

pub fn empty_event_list() -> EventList {
    EventList {
        ids: StrVec.new(), parent_ids: StrVec.new(), session_ids: StrVec.new(),
        ts_nss: Vec.new(), kinds: StrVec.new(), plugin_ids: StrVec.new(),
        tokens_ins: Vec.new(), tokens_outs: Vec.new(), tainteds: Vec.new(), payloads: StrVec.new(),
    }
}

pub fn empty_session_list() -> SessionList {
    SessionList {
        ids: StrVec.new(), created_nss: Vec.new(), heads: StrVec.new(), cwds: StrVec.new(),
        titles: StrVec.new(), n_eventss: Vec.new(), parent_sessions: StrVec.new(),
        spawn_events: StrVec.new(), agents: StrVec.new(),
    }
}

/// Frees a list that Grace does not free, because it was in a struct field.
pub fn release_events(list: EventList) {
    let box = __mem.ptr_of(list)
    var columns = (box as EventList)
    release_columns(mut columns)
    util.release_box(box)
}

fn own_strs(take v: StrVec) -> StrVec { v }
fn own_ints(take v: Vec[i64]) -> Vec[i64] { v }

// Grace frees what it takes out of a struct
fn release_columns(mut l: EventList) {
    let _a = own_strs(take l.ids); l.ids = 0 as StrVec
    let _b = own_strs(take l.parent_ids); l.parent_ids = 0 as StrVec
    let _c = own_strs(take l.session_ids); l.session_ids = 0 as StrVec
    let _d = own_ints(take l.ts_nss); l.ts_nss = 0 as Vec[i64]
    let _e = own_strs(take l.kinds); l.kinds = 0 as StrVec
    let _f = own_strs(take l.plugin_ids); l.plugin_ids = 0 as StrVec
    let _g = own_ints(take l.tokens_ins); l.tokens_ins = 0 as Vec[i64]
    let _h = own_ints(take l.tokens_outs); l.tokens_outs = 0 as Vec[i64]
    let _i = own_ints(take l.tainteds); l.tainteds = 0 as Vec[i64]
    let _j = own_strs(take l.payloads); l.payloads = 0 as StrVec
}

impl EventList {
    /// Frees the contents, for a list that is about to be replaced.
    pub fn clear(mut self) {
        self.ids.clear(); self.parent_ids.clear(); self.session_ids.clear(); self.ts_nss.clear()
        self.kinds.clear(); self.plugin_ids.clear(); self.tokens_ins.clear(); self.tokens_outs.clear()
        self.tainteds.clear(); self.payloads.clear()
    }

    pub fn len(self) -> i64 { self.ids.len() }

    pub fn append_from(mut self, other: EventList) {
        let n = other.len()
        var i: i64 = 0
        while i < n {
            self.ids.push(other.ids.get(i))
            self.parent_ids.push(other.parent_ids.get(i))
            self.session_ids.push(other.session_ids.get(i))
            self.ts_nss.push(other.ts_nss[i])
            self.kinds.push(other.kinds.get(i))
            self.plugin_ids.push(other.plugin_ids.get(i))
            self.tokens_ins.push(other.tokens_ins[i])
            self.tokens_outs.push(other.tokens_outs[i])
            self.tainteds.push(other.tainteds[i])
            self.payloads.push(other.payloads.get(i))
            i += 1
        }
    }

    pub fn get(self, i: i64) -> Event {
        Event {
            found: true,
            id: self.ids.get(i),
            parent_id: self.parent_ids.get(i),
            session_id: self.session_ids.get(i),
            ts_ns: self.ts_nss[i],
            kind: self.kinds.get(i),
            plugin_id: self.plugin_ids.get(i),
            tokens_in: self.tokens_ins[i],
            tokens_out: self.tokens_outs[i],
            tainted: self.tainteds[i] != 0,
            payload: self.payloads.get(i),
        }
    }
}

impl SessionList {
    pub fn len(self) -> i64 { self.ids.len() }

    pub fn append_from(mut self, other: EventList) {
        let n = other.len()
        var i: i64 = 0
        while i < n {
            self.ids.push(other.ids.get(i))
            self.parent_ids.push(other.parent_ids.get(i))
            self.session_ids.push(other.session_ids.get(i))
            self.ts_nss.push(other.ts_nss[i])
            self.kinds.push(other.kinds.get(i))
            self.plugin_ids.push(other.plugin_ids.get(i))
            self.tokens_ins.push(other.tokens_ins[i])
            self.tokens_outs.push(other.tokens_outs[i])
            self.tainteds.push(other.tainteds[i])
            self.payloads.push(other.payloads.get(i))
            i += 1
        }
    }

    pub fn get(self, i: i64) -> SessionInfo {
        SessionInfo {
            found: true,
            id: self.ids.get(i),
            created_ns: self.created_nss[i],
            head: self.heads.get(i),
            cwd: self.cwds.get(i),
            title: self.titles.get(i),
            n_events: self.n_eventss[i],
            parent_session: self.parent_sessions.get(i),
            spawn_event: self.spawn_events.get(i),
            agent: self.agents.get(i),
        }
    }
}

fn read_session_row(rows: SqliteRows, r: i64) -> SessionInfo {
    SessionInfo {
        found: true,
        id: rows.str(r, 0),
        created_ns: rows.i64(r, 1),
        head: rows.str(r, 2),
        cwd: rows.str(r, 3),
        title: rows.str(r, 4),
        n_events: rows.i64(r, 5),
        parent_session: rows.str(r, 6),
        spawn_event: rows.str(r, 7),
        agent: rows.str(r, 8),
    }
}

fn read_session_list(mut rows: SqliteRows) -> SessionList {
    var out = empty_session_list()
    var r: i64 = 0
    while r < rows.len() {
        push_col(mut out.ids, rows, r, 0)
        out.created_nss.push(rows.i64(r, 1))
        push_col(mut out.heads, rows, r, 2)
        push_col(mut out.cwds, rows, r, 3)
        push_col(mut out.titles, rows, r, 4)
        out.n_eventss.push(rows.i64(r, 5))
        push_col(mut out.parent_sessions, rows, r, 6)
        push_col(mut out.spawn_events, rows, r, 7)
        push_col(mut out.agents, rows, r, 8)
        r += 1
    }
    rows.free()
    out
}

/// Appends a text column. `rows.str` hands out a copy that Grace does not free.
fn push_col(mut out: StrVec, rows: SqliteRows, r: i64, c: i64) {
    let t = rows.str(r, c)
    out.push(t)
    util.release(t)
}

fn read_event_row(rows: SqliteRows, r: i64) -> Event {
    let payload = rows.str(r, 9)
    let text = util.valid_utf8(payload) // events saved by oi <= 0.2.0 can hold raw bytes
    util.release(payload)
    Event {
        found: true,
        id: rows.str(r, 0),
        parent_id: rows.str(r, 1),
        session_id: rows.str(r, 2),
        ts_ns: rows.i64(r, 3),
        kind: rows.str(r, 4),
        plugin_id: rows.str(r, 5),
        tokens_in: rows.i64(r, 6),
        tokens_out: rows.i64(r, 7),
        tainted: rows.i64(r, 8) != 0,
        payload: text,
    }
}

/// Reads and frees `rows`.
fn read_event_list(mut rows: SqliteRows) -> EventList {
    var out = empty_event_list()
    var r: i64 = 0
    while r < rows.len() {
        push_col(mut out.ids, rows, r, 0)
        push_col(mut out.parent_ids, rows, r, 1)
        push_col(mut out.session_ids, rows, r, 2)
        out.ts_nss.push(rows.i64(r, 3))
        push_col(mut out.kinds, rows, r, 4)
        push_col(mut out.plugin_ids, rows, r, 5)
        out.tokens_ins.push(rows.i64(r, 6))
        out.tokens_outs.push(rows.i64(r, 7))
        out.tainteds.push(rows.i64(r, 8))
        let payload = rows.str(r, 9)
        let text = util.valid_utf8(payload)
        out.payloads.push(text)
        util.release(payload)
        r += 1
    }
    rows.free()
    out
}

pub fn hash_of_bytes(data: Bytes) -> str {
    crypto.sha256_bytes(data)
}

pub fn hash_of_str(data: str) -> str {
    crypto.sha256_str(data)
}

fn make_store(take db: Sqlite, ok: bool, err: str, is_disk: bool, wrote_disk: bool) -> Store {
    Store { db: take db, ok: ok, err: util.str_clone(err), is_disk: is_disk, wrote_disk: wrote_disk, tx_depth: 0, tx_sid: "", tx_head: "" }
}

pub fn open_readonly(db_path: str) -> Store with fs.Read {
    if str.eq(db_path, ":memory:") || !fs.exists(db_path) {
        return make_store(take sqlite.open_memory(), false, "not found", false, false)
    }
    var db = sqlite.open_readonly(db_path)
    if !db.is_valid() {
        let msg = "cannot open " + db_path
        return make_store(take db, false, msg, false, false)
    }
    make_store(take db, true, "", false, false)
}

pub fn open(db_path: str) -> Store with fs.Read + fs.Write {
    let is_mem = str.eq(db_path, ":memory:")
    if !is_mem {
        let dir = util.dirname(db_path)
        if str.len(dir) > 0 && !str.eq(dir, ".") && !str.eq(dir, "/") {
            let _ = fs.mkdir_all(dir)
        }
    }
    var db = if is_mem { sqlite.open_memory() } else { sqlite.open(db_path) }
    if !db.is_valid() {
        let msg = "cannot open " + db_path
        return make_store(take db, false, msg, false, false)
    }
    if is_mem {
        let _ = db.exec("PRAGMA foreign_keys = ON;")
        if !db.exec(MEM_INIT_V4_SQL) {
            let msg = "schema: " + db.last_error()
            db.close()
            return make_store(take sqlite.open_memory(), false, msg, false, false)
        }
        return make_store(take db, true, "", false, false)
    }
    if !db.exec("PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON; PRAGMA temp_store = MEMORY; PRAGMA cache_size = -1000; PRAGMA journal_size_limit = 16777216;") {
        let msg = "pragma: " + db.last_error()
        db.close()
        return make_store(take sqlite.open_memory(), false, msg, false, false)
    }
    // Check current schema version first: skip all DDL when already at v4!
    let vr = db.query("PRAGMA user_version")
    let ver = if vr.len() > 0 { vr.i64(0, 0) } else { 0 }
    if ver == 0 {
        // Brand-new DB or pre-v1 DB: check if sessions table exists
        let chk = db.query("SELECT name FROM sqlite_master WHERE type='table' AND name='sessions'")
        if chk.len() == 0 {
            if !db.exec(FULL_INIT_V4_SQL) {
                let msg = "schema: " + db.last_error()
                db.close()
                return make_store(take sqlite.open_memory(), false, msg, false, false)
            }
            return make_store(take db, true, "", true, true)
        }
    }
    var did_migrate = false
    if ver < 4 {
        let merr = migrate_incremental(mut db, ver)
        if str.len(merr) > 0 {
            db.close()
            return make_store(take sqlite.open_memory(), false, merr, false, false)
        }
        did_migrate = true
    }
    make_store(take db, true, "", true, did_migrate)
}

fn migrate_incremental(mut db: Sqlite, ver: i64) -> str {
    if ver < 1 {
        if !db.exec("BEGIN; ALTER TABLE sessions ADD COLUMN parent_session TEXT; ALTER TABLE sessions ADD COLUMN spawn_event TEXT; ALTER TABLE sessions ADD COLUMN agent TEXT; CREATE INDEX IF NOT EXISTS idx_sessions_parent ON sessions(parent_session); PRAGMA user_version = 1; COMMIT;") {
            return "migration v1: " + db.last_error()
        }
    }
    if ver < 2 {
        if !db.exec("BEGIN; CREATE TABLE IF NOT EXISTS blobs (hash TEXT PRIMARY KEY, size INTEGER NOT NULL, data BLOB NOT NULL); PRAGMA user_version = 2; COMMIT;") {
            return "migration v2: " + db.last_error()
        }
    }
    if ver < 3 {
        if !db.exec("BEGIN; CREATE TABLE IF NOT EXISTS projects (path TEXT PRIMARY KEY, added_ns INTEGER NOT NULL, removed INTEGER NOT NULL DEFAULT 0); PRAGMA user_version = 3; COMMIT;") {
            return "migration v3: " + db.last_error()
        }
    }
    if ver < 4 {
        if !db.exec("BEGIN; ALTER TABLE mcp_catalog ADD COLUMN expires_ns INTEGER NOT NULL DEFAULT 0; ALTER TABLE mcp_catalog ADD COLUMN cache_scope TEXT NOT NULL DEFAULT ''; ALTER TABLE mcp_catalog ADD COLUMN auth_hash TEXT NOT NULL DEFAULT ''; PRAGMA user_version = 4; COMMIT;") {
            return "migration v4: " + db.last_error()
        }
    }
    ""
}

impl Store {
    pub fn close(mut self) {
        if self.ok && self.is_disk && self.wrote_disk && self.tx_depth == 0 {
            let _ = self.db.exec("PRAGMA wal_checkpoint(PASSIVE)")
            self.wrote_disk = false
        }
        self.db.close()
    }

    pub fn errmsg(self) -> str {
        util.str_clone(self.db.last_error())
    }

    pub fn create_session(mut self, cwd: str, id_in: str, parent_session: str, spawn_event: str, agent: str, head: str, title: str) -> str {
        let sid = if str.len(id_in) > 0 { util.str_clone(id_in) } else { util.new_id("s_") }
        var st = self.db.prepare("INSERT INTO sessions(id, created_ns, head, cwd, title, parent_session, spawn_event, agent) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
        let _ = st.arg_str(sid).arg_i64(util.now_ns())
        if str.len(head) > 0 { let _ = st.arg_str(head) } else { let _ = st.arg_null() }
        let _ = st.arg_str(cwd).arg_str(title)
        if str.len(parent_session) > 0 { let _ = st.arg_str(parent_session) } else { let _ = st.arg_null() }
        if str.len(spawn_event) > 0 { let _ = st.arg_str(spawn_event) } else { let _ = st.arg_null() }
        if str.len(agent) > 0 { let _ = st.arg_str(agent) } else { let _ = st.arg_null() }
        if !st.run() { return "" }
        if self.is_disk { self.wrote_disk = true }
        sid
    }

    pub fn get_session(mut self, id: str) -> SessionInfo {
        if str.len(id) == 0 { return empty_session() }
        var st1 = self.db.prepare(SESSION_COLS + " WHERE id = ?")
        let _ = st1.arg_str(id)
        let r1 = st1.query()
        if r1.len() > 0 { return read_session_row(r1, 0) }
        var st2 = self.db.prepare(SESSION_COLS + " WHERE id LIKE ? ORDER BY id DESC LIMIT 1")
        let _ = st2.arg_str(id + "%")
        let r2 = st2.query()
        if r2.len() > 0 { return read_session_row(r2, 0) }
        empty_session()
    }

    /// Fast session lookup omitting the correlated `COUNT(*)` subquery on `events`.
    pub fn get_session_meta(mut self, id: str) -> SessionInfo {
        if str.len(id) == 0 { return empty_session() }
        var st1 = self.db.prepare(SESSION_META_COLS + " WHERE id = ?")
        let _ = st1.arg_str(id)
        let r1 = st1.query()
        if r1.len() > 0 { return read_session_row(r1, 0) }
        var st2 = self.db.prepare(SESSION_META_COLS + " WHERE id LIKE ? ORDER BY id DESC LIMIT 1")
        let _ = st2.arg_str(id + "%")
        let r2 = st2.query()
        if r2.len() > 0 { return read_session_row(r2, 0) }
        empty_session()
    }

    pub fn latest_session_meta(mut self) -> SessionInfo {
        let r = self.db.query(SESSION_META_COLS + " WHERE parent_session IS NULL ORDER BY id DESC LIMIT 1")
        if r.len() > 0 { return read_session_row(r, 0) }
        empty_session()
    }

    pub fn get_session_created_ns(mut self, id: str) -> i64 {
        if str.len(id) == 0 { return 0 }
        var st = self.db.prepare("SELECT created_ns FROM sessions WHERE id = ?")
        let _ = st.arg_str(id)
        let r = st.query()
        if r.len() > 0 { return r.i64(0, 0) }
        0
    }

    pub fn get_session_head(mut self, id: str) -> SessionHead {
        if str.len(id) == 0 { return SessionHead { found: false, id: "", head: "" } }
        var st1 = self.db.prepare("SELECT id, head FROM sessions WHERE id = ?")
        let _ = st1.arg_str(id)
        let r1 = st1.query()
        if r1.len() > 0 { return SessionHead { found: true, id: r1.str(0, 0), head: r1.str(0, 1) } }
        var st2 = self.db.prepare("SELECT id, head FROM sessions WHERE id LIKE ? ORDER BY id DESC LIMIT 1")
        let _ = st2.arg_str(id + "%")
        let r2 = st2.query()
        if r2.len() > 0 { return SessionHead { found: true, id: r2.str(0, 0), head: r2.str(0, 1) } }
        SessionHead { found: false, id: "", head: "" }
    }

    pub fn list_sessions(mut self, limit: i64) -> SessionList {
        var st = self.db.prepare(SESSION_COLS + " WHERE parent_session IS NULL ORDER BY id DESC LIMIT ?")
        let _ = st.arg_i64(limit)
        var rows = st.query()
        read_session_list(mut rows)
    }

    pub fn list_sessions_in(mut self, cwd: str, limit: i64) -> SessionList {
        var st = self.db.prepare(SESSION_COLS + " WHERE parent_session IS NULL AND cwd = ? ORDER BY id DESC LIMIT ?")
        let _ = st.arg_str(cwd).arg_i64(limit)
        var rows = st.query()
        read_session_list(mut rows)
    }

    pub fn list_projects(mut self) -> ProjectList {
        let rows = self.db.query(
            "WITH used AS (SELECT cwd AS path, COUNT(*) AS n, MAX(created_ns) AS last FROM sessions WHERE parent_session IS NULL GROUP BY cwd) " +
            "SELECT p.path, COALESCE(u.n, 0), MAX(COALESCE(u.last, 0), p.added_ns) FROM projects p LEFT JOIN used u ON u.path = p.path WHERE p.removed = 0 " +
            "UNION ALL " +
            "SELECT u.path, u.n, u.last FROM used u WHERE u.path NOT IN (SELECT path FROM projects) " +
            "ORDER BY 3 DESC"
        )
        var paths = StrVec.new()
        var counts = Vec.new()
        var last_nss = Vec.new()
        var r: i64 = 0
        while r < rows.len() {
            paths.push(rows.str(r, 0))
            counts.push(rows.i64(r, 1))
            last_nss.push(rows.i64(r, 2))
            r += 1
        }
        ProjectList { paths: paths, counts: counts, last_nss: last_nss }
    }

    pub fn add_project(mut self, dir: str) -> bool {
        var st = self.db.prepare("INSERT INTO projects(path, added_ns, removed) VALUES (?, ?, 0) ON CONFLICT(path) DO UPDATE SET removed = 0, added_ns = excluded.added_ns")
        let _ = st.arg_str(dir).arg_i64(util.now_ns())
        let ok = st.run()
        if ok && self.is_disk { self.wrote_disk = true }
        ok
    }

    pub fn remove_project(mut self, dir: str) -> bool {
        var st = self.db.prepare("INSERT INTO projects(path, added_ns, removed) VALUES (?, ?, 1) ON CONFLICT(path) DO UPDATE SET removed = 1")
        let _ = st.arg_str(dir).arg_i64(util.now_ns())
        let ok = st.run()
        if ok && self.is_disk { self.wrote_disk = true }
        ok
    }

    pub fn children(mut self, sid: str) -> SessionList {
        var st = self.db.prepare(SESSION_COLS + " WHERE parent_session = ? ORDER BY id")
        let _ = st.arg_str(sid)
        var rows = st.query()
        read_session_list(mut rows)
    }

    pub fn children_meta(mut self, sid: str) -> SessionList {
        var st = self.db.prepare(SESSION_META_COLS + " WHERE parent_session = ? ORDER BY id")
        let _ = st.arg_str(sid)
        var rows = st.query()
        read_session_list(mut rows)
    }

    pub fn descendants(mut self, sid: str) -> SessionList {
        var out = empty_session_list()
        self.collect_descendants(sid, mut out)
        out
    }

    pub fn descendants_meta(mut self, sid: str) -> SessionList {
        var out = empty_session_list()
        self.collect_descendants_meta(sid, mut out)
        out
    }

    fn collect_descendants_meta(mut self, sid: str, mut out: SessionList) {
        let kids = self.children_meta(sid)
        var i: i64 = 0
        while i < kids.len() {
            let cid = kids.ids.get(i)
            out.ids.push(cid)
            out.created_nss.push(kids.created_nss[i])
            out.heads.push(kids.heads.get(i))
            out.cwds.push(kids.cwds.get(i))
            out.titles.push(kids.titles.get(i))
            out.n_eventss.push(kids.n_eventss[i])
            out.parent_sessions.push(kids.parent_sessions.get(i))
            out.spawn_events.push(kids.spawn_events.get(i))
            out.agents.push(kids.agents.get(i))
            self.collect_descendants_meta(cid, mut out)
            i += 1
        }
    }

    fn collect_descendants(mut self, sid: str, mut out: SessionList) {
        let kids = self.children(sid)
        var i: i64 = 0
        while i < kids.len() {
            let cid = kids.ids.get(i)
            out.ids.push(cid)
            out.created_nss.push(kids.created_nss[i])
            out.heads.push(kids.heads.get(i))
            out.cwds.push(kids.cwds.get(i))
            out.titles.push(kids.titles.get(i))
            out.n_eventss.push(kids.n_eventss[i])
            out.parent_sessions.push(kids.parent_sessions.get(i))
            out.spawn_events.push(kids.spawn_events.get(i))
            out.agents.push(kids.agents.get(i))
            self.collect_descendants(cid, mut out)
            i += 1
        }
    }

    pub fn set_title(mut self, sid: str, title: str) -> bool {
        var st = self.db.prepare("UPDATE sessions SET title = ? WHERE id = ? AND title = ''")
        let _ = st.arg_str(title).arg_str(sid)
        if !st.run() { return false }
        let ch = self.db.changes() > 0
        if ch && self.is_disk { self.wrote_disk = true }
        ch
    }

    pub fn replace_title(mut self, sid: str, old: str, title: str) -> bool {
        var st = self.db.prepare("UPDATE sessions SET title = ? WHERE id = ? AND title = ?")
        let _ = st.arg_str(title).arg_str(sid).arg_str(old)
        if !st.run() { return false }
        let ch = self.db.changes() > 0
        if ch && self.is_disk { self.wrote_disk = true }
        ch
    }

    /// Moves head; returns 0 on ok, 1 if event not in session, -1 on sqlite error.
    pub fn begin_tx(mut self) -> bool {
        if self.tx_depth == 0 {
            if !self.db.exec("BEGIN IMMEDIATE") { return false }
            self.tx_sid = ""
            self.tx_head = ""
        }
        self.tx_depth += 1
        true
    }

    pub fn commit_tx(mut self) -> bool {
        if self.tx_depth <= 0 { return true }
        self.tx_depth -= 1
        if self.tx_depth == 0 {
            self.tx_sid = ""
            self.tx_head = ""
            if !self.db.exec("COMMIT") {
                let _ = self.db.exec("ROLLBACK")
                return false
            }
            if self.is_disk { self.wrote_disk = true }
        }
        true
    }

    pub fn rollback_tx(mut self) {
        if self.tx_depth > 0 {
            self.tx_depth = 0
            self.tx_sid = ""
            self.tx_head = ""
            let _ = self.db.exec("ROLLBACK")
        }
    }

    pub fn set_head(mut self, sid: str, head_in: str) -> i64 {
        self.tx_sid = ""
        self.tx_head = ""
        var resolved_head = util.str_clone(head_in)
        if str.len(head_in) > 0 {
            if str.len(head_in) < 4 { return 1 }
            var st1 = self.db.prepare("SELECT id, session_id FROM events WHERE id = ?")
            let _ = st1.arg_str(head_in)
            let r1 = st1.query()
            if r1.len() > 0 {
                if !str.eq(r1.str(0, 1), sid) { return 1 }
                resolved_head = r1.str(0, 0)
            } else {
                var st2 = self.db.prepare("SELECT id, session_id FROM events WHERE id LIKE ? OR id LIKE ? ORDER BY id DESC LIMIT 1")
                let _ = st2.arg_str(head_in + "%").arg_str("%" + head_in)
                let r2 = st2.query()
                if r2.len() == 0 { return 1 }
                if !str.eq(r2.str(0, 1), sid) { return 1 }
                resolved_head = r2.str(0, 0)
            }
        }
        var stu = self.db.prepare("UPDATE sessions SET head = ? WHERE id = ?")
        if str.len(resolved_head) > 0 { let _ = stu.arg_str(resolved_head) } else { let _ = stu.arg_null() }
        let _ = stu.arg_str(sid)
        if !stu.run() { return -1 }
        if self.is_disk { self.wrote_disk = true }
        0
    }

    pub fn append(mut self, sid: str, kind: str, payload: str, plugin_id: str, tokens_in: i64, tokens_out: i64, tainted: bool) -> Event {
        var resolved_sid = ""
        var prev_head = ""
        if self.tx_depth > 0 && str.len(self.tx_sid) > 0 && str.eq(sid, self.tx_sid) {
            resolved_sid = util.str_clone(self.tx_sid)
            prev_head = util.str_clone(self.tx_head)
        } else {
            let sh = self.get_session_head(sid)
            if !sh.found { return empty_event() }
            resolved_sid = sh.id
            prev_head = sh.head
        }
        let eid = util.new_id("e_")
        let ts = util.now_ns()
        let manage_tx = self.tx_depth == 0
        if manage_tx {
            if !self.db.exec("BEGIN IMMEDIATE") { return empty_event() }
        }
        let ok_ins = self.insert_event_sql("INSERT", eid, prev_head, resolved_sid, ts, kind, plugin_id, tokens_in, tokens_out, tainted, payload)
        if !ok_ins {
            if manage_tx { let _ = self.db.exec("ROLLBACK") }
            return empty_event()
        }
        var stu = self.db.prepare("UPDATE sessions SET head = ? WHERE id = ?")
        let _ = stu.arg_str(eid).arg_str(resolved_sid)
        if !stu.run() {
            if manage_tx { let _ = self.db.exec("ROLLBACK") }
            return empty_event()
        }
        if manage_tx {
            if !self.db.exec("COMMIT") {
                let _ = self.db.exec("ROLLBACK")
                return empty_event()
            }
            if self.is_disk { self.wrote_disk = true }
        } else {
            util.release(self.tx_sid)
            util.release(self.tx_head)
            self.tx_sid = util.str_clone(resolved_sid)
            self.tx_head = util.str_clone(eid)
        }
        Event {
            found: true, id: eid, parent_id: prev_head, session_id: resolved_sid, ts_ns: ts,
            kind: util.str_clone(kind), plugin_id: util.str_clone(plugin_id),
            tokens_in: tokens_in, tokens_out: tokens_out, tainted: tainted, payload: util.str_clone(payload),
        }
    }

    /// `append` for callers that need no more than whether it worked.
    pub fn add(mut self, sid: str, kind: str, payload: str, plugin_id: str, tokens_in: i64, tokens_out: i64, tainted: bool) -> bool {
        let ev = self.append(sid, kind, payload, plugin_id, tokens_in, tokens_out, tainted)
        let found = ev.found
        release_event(ev)
        found
    }

    pub fn insert_raw(mut self, ev: Event) -> bool {
        self.insert_event_sql("INSERT OR IGNORE", ev.id, ev.parent_id, ev.session_id, ev.ts_ns, ev.kind, ev.plugin_id, ev.tokens_in, ev.tokens_out, ev.tainted, ev.payload)
    }

    fn insert_event_sql(mut self, verb: str, id: str, parent_id: str, session_id: str, ts_ns: i64, kind: str, plugin_id: str, tokens_in: i64, tokens_out: i64, tainted: bool, payload: str) -> bool {
        var st = self.db.prepare(verb + " INTO events(id, parent_id, session_id, ts_ns, kind, plugin_id, tokens_in, tokens_out, tainted, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
        let _ = st.arg_str(id)
        if str.len(parent_id) > 0 { let _ = st.arg_str(parent_id) } else { let _ = st.arg_null() }
        let _ = st.arg_str(session_id).arg_i64(ts_ns).arg_str(kind)
        if str.len(plugin_id) > 0 { let _ = st.arg_str(plugin_id) } else { let _ = st.arg_null() }
        let _ = st.arg_i64(tokens_in).arg_i64(tokens_out).arg_i64(if tainted { 1 } else { 0 }).arg_bytes(Bytes.from_str(payload))
        st.run()
    }

    pub fn get_event(mut self, id: str) -> Event {
        if str.len(id) < 4 { return empty_event() }
        var st1 = self.db.prepare("SELECT " + EVENT_COLS + " FROM events WHERE id = ?")
        let _ = st1.arg_str(id)
        let r1 = st1.query()
        if r1.len() > 0 { return read_event_row(r1, 0) }
        var st2 = self.db.prepare("SELECT " + EVENT_COLS + " FROM events WHERE id LIKE ? OR id LIKE ? ORDER BY id DESC LIMIT 1")
        let _ = st2.arg_str(id + "%").arg_str("%" + id)
        let r2 = st2.query()
        if r2.len() > 0 { return read_event_row(r2, 0) }
        empty_event()
    }

    pub fn event_timestamp(mut self, id: str) -> i64 {
        if str.len(id) == 0 { return 0 }
        var st = self.db.prepare("SELECT ts_ns FROM events WHERE id = ?")
        let _ = st.arg_str(id)
        let r = st.query()
        if r.len() > 0 { return r.i64(0, 0) }
        0
    }

    pub fn head_has_parent(mut self, sid: str) -> bool {
        let sh = self.get_session_head(sid)
        if !sh.found || str.len(sh.head) == 0 {
            if sh.found { util.release(sh.id); util.release(sh.head) }
            return false
        }
        var st = self.db.prepare("SELECT parent_id FROM events WHERE id = ?")
        let _ = st.arg_str(sh.head)
        util.release(sh.id)
        util.release(sh.head)
        var r = st.query()
        var ok = false
        if r.len() > 0 {
            let p = r.str(0, 0)
            ok = str.len(p) > 0
            util.release(p)
        }
        r.free()
        ok
    }

    pub fn latest_event_on_head_path(mut self, sid: str, kind: str) -> Event {
        let sh = self.get_session_head(sid)
        if !sh.found || str.len(sh.head) == 0 {
            if sh.found { util.release(sh.id); util.release(sh.head) }
            return empty_event()
        }
        var cur_buf = StrVec.new()
        cur_buf.push(sh.head)
        util.release(sh.id)
        util.release(sh.head)
        var guard: i64 = 0
        while guard < 100000 {
            let cur = cur_buf.get(0)
            if str.len(cur) == 0 { break }
            var st = self.db.prepare("SELECT " + EVENT_COLS + " FROM events WHERE id = ?")
            let _ = st.arg_str(cur)
            var r = st.query()
            if r.len() == 0 { r.free(); break }
            let k = r.str(0, 4)
            let matched = str.eq(k, kind)
            util.release(k)
            if matched {
                let ev = read_event_row(r, 0)
                r.free()
                return ev
            }
            let pid = r.str(0, 1)
            cur_buf.set(0, pid)
            util.release(pid)
            r.free()
            guard += 1
        }
        empty_event()
    }

    fn walk_path_backwards(mut self, start_id: str, stop_parent: str) -> EventList {
        var rev = empty_event_list()
        if str.len(start_id) == 0 { return rev }
        var cur_idx: i64 = -1
        var guard: i64 = 0
        while guard < 100000 {
            var st = self.db.prepare("SELECT " + EVENT_COLS + " FROM events WHERE id = ?")
            if cur_idx < 0 {
                let _ = st.arg_str(start_id)
            } else {
                let nxt = rev.parent_ids.get(cur_idx)
                let _ = st.arg_str(nxt)
            }
            var r = st.query()
            if r.len() == 0 {
                r.free()
                break
            }
            push_col(mut rev.ids, r, 0, 0)
            push_col(mut rev.parent_ids, r, 0, 1)
            push_col(mut rev.session_ids, r, 0, 2)
            rev.ts_nss.push(r.i64(0, 3))
            push_col(mut rev.kinds, r, 0, 4)
            push_col(mut rev.plugin_ids, r, 0, 5)
            rev.tokens_ins.push(r.i64(0, 6))
            rev.tokens_outs.push(r.i64(0, 7))
            rev.tainteds.push(r.i64(0, 8))
            let payload = r.str(0, 9)
            let text = util.valid_utf8(payload)
            rev.payloads.push(text)
            util.release(payload)
            r.free()
            cur_idx = rev.len() - 1
            let pid = rev.parent_ids.get(cur_idx)
            if str.len(pid) == 0 || (str.len(stop_parent) > 0 && str.eq(pid, stop_parent)) {
                break
            }
            guard += 1
        }
        let n = rev.len()
        var lo: i64 = 0
        var hi = n - 1
        while lo < hi {
            let tid = rev.ids.get(lo); rev.ids.set(lo, rev.ids.get(hi)); rev.ids.set(hi, tid)
            let tpid = rev.parent_ids.get(lo); rev.parent_ids.set(lo, rev.parent_ids.get(hi)); rev.parent_ids.set(hi, tpid)
            let tsid = rev.session_ids.get(lo); rev.session_ids.set(lo, rev.session_ids.get(hi)); rev.session_ids.set(hi, tsid)
            let tts = rev.ts_nss[lo]; rev.ts_nss[lo] = rev.ts_nss[hi]; rev.ts_nss[hi] = tts
            let tk = rev.kinds.get(lo); rev.kinds.set(lo, rev.kinds.get(hi)); rev.kinds.set(hi, tk)
            let tpl = rev.plugin_ids.get(lo); rev.plugin_ids.set(lo, rev.plugin_ids.get(hi)); rev.plugin_ids.set(hi, tpl)
            let tti = rev.tokens_ins[lo]; rev.tokens_ins[lo] = rev.tokens_ins[hi]; rev.tokens_ins[hi] = tti
            let tto = rev.tokens_outs[lo]; rev.tokens_outs[lo] = rev.tokens_outs[hi]; rev.tokens_outs[hi] = tto
            let tta = rev.tainteds[lo]; rev.tainteds[lo] = rev.tainteds[hi]; rev.tainteds[hi] = tta
            let tpy = rev.payloads.get(lo); rev.payloads.set(lo, rev.payloads.get(hi)); rev.payloads.set(hi, tpy)
            lo += 1
            hi -= 1
        }
        rev
    }

    pub fn path(mut self, leaf: str) -> EventList {
        if str.len(leaf) == 0 { return empty_event_list() }
        self.walk_path_backwards(leaf, "")
    }

    pub fn head_path(mut self, sid: str) -> EventList {
        let sh = self.get_session_head(sid)
        if !sh.found { return empty_event_list() }
        let out = self.path(sh.head)
        util.release(sh.id)
        util.release(sh.head)
        out
    }

    /// Incremental head path fetch: walks backwards from session head, stopping right before `stop_id`.
    /// When `connected` is true, `events` holds only the new events strictly after `stop_id`.
    /// When `connected` is false (rewind/branch/empty), `events` holds the full root-to-head path.
    pub fn path_since(mut self, sid: str, stop_id: str) -> PathDelta {
        let sh = self.get_session_head(sid)
        if !sh.found || str.len(sh.head) == 0 {
            if sh.found {
                util.release(sh.id)
                util.release(sh.head)
            }
            return PathDelta { connected: str.len(stop_id) == 0, events: empty_event_list() }
        }
        if str.len(stop_id) > 0 && str.eq(sh.head, stop_id) {
            util.release(sh.id)
            util.release(sh.head)
            return PathDelta { connected: true, events: empty_event_list() }
        }
        if str.len(stop_id) == 0 {
            let full = self.path(sh.head)
            util.release(sh.id)
            util.release(sh.head)
            return PathDelta { connected: false, events: full }
        }
        let evs = self.walk_path_backwards(sh.head, stop_id)
        util.release(sh.id)
        util.release(sh.head)
        let conn = evs.len() > 0 && str.eq(evs.parent_ids.get(0), stop_id)
        PathDelta { connected: conn, events: evs }
    }

    pub fn all_events(mut self, sid: str) -> EventList {
        var st = self.db.prepare("SELECT " + EVENT_COLS + " FROM events WHERE session_id = ? ORDER BY id")
        let _ = st.arg_str(sid)
        var rows = st.query()
        read_event_list(mut rows)
    }

    pub fn put_blob(mut self, data: Bytes) -> str {
        let h = hash_of_bytes(data)
        self.put_blob_with_hash(h, data)
    }

    pub fn put_blob_with_hash(mut self, h: str, data: Bytes) -> str {
        var st = self.db.prepare("INSERT OR IGNORE INTO blobs(hash, size, data) VALUES (?, ?, ?)")
        let _ = st.arg_str(h).arg_i64(data.len()).arg_bytes(data)
        if st.exec() && self.is_disk { self.wrote_disk = true }
        util.str_clone(h)
    }

    pub fn get_blob(mut self, hash: str) -> Bytes {
        var st = self.db.prepare("SELECT data FROM blobs WHERE hash = ?")
        let _ = st.arg_str(hash)
        let r = st.query()
        if r.len() > 0 { return r.bytes(0, 0) }
        Bytes.new()
    }

    pub fn get_blob_checked(mut self, hash: str, mut found_out: Vec[i64]) -> Bytes {
        var st = self.db.prepare("SELECT data FROM blobs WHERE hash = ?")
        let _ = st.arg_str(hash)
        let r = st.query()
        if r.len() > 0 {
            found_out[0] = 1
            return r.bytes(0, 0)
        }
        found_out[0] = 0
        Bytes.new()
    }

    pub fn has_blob(mut self, hash: str) -> bool {
        var st = self.db.prepare("SELECT 1 FROM blobs WHERE hash = ?")
        let _ = st.arg_str(hash)
        st.query().len() > 0
    }

    pub fn catalog_get(mut self, server: str) -> McpCatalogRows {
        var st = self.db.prepare("SELECT server, name, description, schema FROM mcp_catalog WHERE server = ? ORDER BY name")
        let _ = st.arg_str(server)
        let r = st.query()
        var servers = StrVec.new()
        var names = StrVec.new()
        var descs = StrVec.new()
        var schemas = StrVec.new()
        var i: i64 = 0
        while i < r.len() {
            servers.push(r.str(i, 0))
            names.push(r.str(i, 1))
            descs.push(r.str(i, 2))
            schemas.push(r.str(i, 3))
            i += 1
        }
        McpCatalogRows { servers: servers, names: names, descriptions: descs, schemas: schemas }
    }

    pub fn catalog_fresh(mut self, server: str, auth_hash: str) -> bool {
        var st = self.db.prepare("SELECT expires_ns, cache_scope, auth_hash FROM mcp_catalog WHERE server = ? LIMIT 1")
        let _ = st.arg_str(server)
        let r = st.query()
        if r.len() == 0 { return false }
        let exp = r.i64(0, 0)
        let scope = r.str(0, 1)
        let stored_auth = r.str(0, 2)
        if str.eq(scope, "private") && !str.eq(stored_auth, auth_hash) { return false }
        if exp > 0 && util.now_ns() >= exp { return false }
        true
    }

    pub fn catalog_put(mut self, server: str, names: StrVec, descs: StrVec, schemas: StrVec, expires_ns: i64, cache_scope: str, auth_hash: str) -> bool {
        if !self.db.exec("BEGIN") { return false }
        var std = self.db.prepare("DELETE FROM mcp_catalog WHERE server = ?")
        let _ = std.arg_str(server)
        if !std.run() { let _ = self.db.exec("ROLLBACK"); return false }
        let ts = util.now_ns()
        let auth = if str.eq(cache_scope, "private") { util.str_clone(auth_hash) } else { "" }
        var sti = self.db.prepare("INSERT OR REPLACE INTO mcp_catalog(server, name, description, schema, fetched_ns, expires_ns, cache_scope, auth_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
        var i: i64 = 0
        while i < names.len() {
            let _ = sti.reset().arg_str(server).arg_str(names.get(i)).arg_str(descs.get(i)).arg_str(schemas.get(i)).arg_i64(ts).arg_i64(expires_ns).arg_str(cache_scope).arg_str(auth)
            if !sti.run() { let _ = self.db.exec("ROLLBACK"); return false }
            i += 1
        }
        let ok = self.db.exec("COMMIT")
        if ok && self.is_disk { self.wrote_disk = true }
        ok
    }
}

test "store append path rewind fork and mcp catalog" {
    let tmp = util.path_join(sys.temp_dir(), "oi_store_" + util.new_id("t") + ".db")
    let _ = fs.remove(tmp)
    let _ = fs.remove(tmp + "-wal")
    let _ = fs.remove(tmp + "-shm")
    var s = open(tmp)
    if !s.ok { println("STORE ERR: " + s.err) }
    assert(s.ok)
    defer {
        s.close()
        let _ = fs.remove(tmp)
        let _ = fs.remove(tmp + "-wal")
        let _ = fs.remove(tmp + "-shm")
    }
    let sid = s.create_session("/w", "", "", "", "", "", "")
    assert(str.starts_with(sid, "s_"))
    let e1 = s.append(sid, "user", "{\"text\":\"a\"}", "", 0, 0, false)
    assert(e1.found)
    let e2 = s.append(sid, "assistant", "{}", "", 10, 5, false)
    assert(e2.found)
    assert(s.head_path(sid).len() == 2)
    assert(s.set_head(sid, e1.id) == 0)
    let e3 = s.append(sid, "user", "{\"text\":\"b\"}", "", 0, 0, false)
    assert(e3.found)
    let p = s.head_path(sid)
    assert(p.len() == 2 && str.eq(p.payloads.get(1), "{\"text\":\"b\"}"))
    assert(s.all_events(sid).len() == 3)
    assert(s.set_head("other", e1.id) == 1)

    // Forked child session inherits parent path
    let child = s.create_session("/w", "", sid, "", "explore", e1.id, "")
    let _ = s.append(child, "user", "{\"text\":\"c\"}", "", 0, 0, false)
    assert(s.head_path(child).len() == 2)
    assert(s.all_events(child).len() == 1)
    assert(s.list_sessions(10).len() == 1)
    let kids = s.children(sid)
    assert(kids.len() == 1 && str.eq(kids.agents.get(0), "explore"))

    // Blobs
    let h = s.put_blob(Bytes.from_str("hello blob"))
    assert(str.len(h) == 64 && str.eq(s.get_blob(h).to_str(), "hello blob"))

    // MCP catalog TTL & cacheScope
    var ns = StrVec.new(); ns.push("ping")
    var ds = StrVec.new(); ds.push("d")
    var ss = StrVec.new(); ss.push("{}")
    assert(s.catalog_put("srv", ns, ds, ss, 0, "", ""))
    assert(s.catalog_fresh("srv", ""))
    let future = util.now_ns() + 60_000_000_000
    assert(s.catalog_put("srv", ns, ds, ss, future, "private", "aaa"))
    assert(s.catalog_fresh("srv", "aaa"))
    assert(!s.catalog_fresh("srv", "bbb"))
    assert(s.catalog_put("srv", ns, ds, ss, util.now_ns() - 1, "public", ""))
    assert(!s.catalog_fresh("srv", ""))
}
