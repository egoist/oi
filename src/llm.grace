//! LLM supervisor: credential resolution, SSE streaming across all 4 wire adapters,
//! exponential backoff retries, subscription auto-refresh, and scripted Mock provider.

use std.str
use std.fs
use std.json
use std.thread
use std.sync.{Mutex, Shared}
use std.collections.{Dict}
use util
use json_util
use scope
use config
use catalog
use secrets
use transport
use subscription
use oauth
use wire_common
use wire.anthropic
use wire.responses
use wire.completions
use wire.gemini

// ---- Mock JSONL provider -------------------------------------------------------

pub struct MockState {
    pub lines: StrVec,
    pub agents: StrVec,
    pub used: Vec[i64],
    pub next: i64,
    pub record_path: str,
}

pub struct MockProvider {
    pub active: bool,
    pub has_delay: bool,
    pub inner: Shared[Mutex[MockState]],
}

pub fn no_mock() -> MockProvider {
    MockProvider {
        active: false,
        has_delay: false,
        inner: Shared.new(Mutex.new(MockState {
            lines: StrVec.new(), agents: StrVec.new(), used: Vec.new(), next: 0, record_path: "",
        })),
    }
}

pub fn clone_mock(m: MockProvider) -> MockProvider {
    MockProvider { active: m.active, has_delay: m.has_delay, inner: m.inner.clone() }
}

pub fn load_mock(env: Dict, path: str) -> MockProvider with fs.Read {
    if str.len(path) == 0 || !fs.exists(path) { return no_mock() }
    let data = fs.read_text(path)
    let has_delay = str.find(data, "delay_ms") >= 0
    var lines = StrVec.new()
    var agents = StrVec.new()
    var used: Vec[i64] = Vec.new()
    let raw_lines = str.split(data, "\n")
    var i: i64 = 0
    while i < raw_lines.len() {
        let l = util.trim_space(raw_lines.get(i))
        i += 1
        if str.len(l) == 0 || str.starts_with(l, "//") { continue }
        lines.push(l)
        let d = json.parse(l)
        let ag = if d.is_valid() && d.node_kind(0) == json_util.J_OBJECT { json_util.obj_str_or(d, 0, "agent", "") } else { "" }
        agents.push(ag)
        used.push(0)
    }
    MockProvider {
        active: true,
        has_delay: has_delay,
        inner: Shared.new(Mutex.new(MockState {
            lines: lines,
            agents: agents,
            used: used,
            next: 0,
            record_path: util.env_get(env, "OI_MOCK_RECORD"),
        })),
    }
}

pub fn mock_answers(m: MockProvider, agent: str) -> bool {
    if !m.active { return false }
    var g = m.inner.get().lock()
    var found = false
    var i: i64 = 0
    while i < g.get().agents.len() {
        if str.eq(g.get().agents.get(i), agent) { found = true; break }
        i += 1
    }
    g.unlock()
    found
}

pub fn mock_complete(
    m: MockProvider,
    cfg: config.Config,
    req: wire_common.LlmRequest,
    sink: wire_common.StreamSink,
) -> wire_common.LlmResult with fs.Write {
    var res = wire_common.empty_result()
    res.model = "mock"

    var g = m.inner.get().lock()
    let rec = util.str_clone(g.get().record_path)
    var idx: i64 = -1
    var i: i64 = 0
    while i < g.get().lines.len() {
        if g.get().used[i] == 0 && str.eq(g.get().agents.get(i), req.agent) {
            idx = i
            break
        }
        i += 1
    }
    var line = ""
    var turn_n: i64 = 0
    if idx >= 0 {
        g.get_mut().used[idx] = 1
        g.get_mut().next += 1
        turn_n = g.get().next
        line = g.get().lines.get(idx)
    }
    g.unlock()

    if str.len(rec) > 0 {
        let wreq = anthropic.build(cfg, req.model, wire_common.Credential {
            valid: true, value: "mock", bearer: false, source: "mock", login_kind: 0, account: "", expires_at: 0,
        }, req, true)
        res.request_bytes = str.len(wreq.body)
        res.tokens_in = util.approx_tokens(str.len(wreq.body))
        let _ = fs.append_text(rec, wreq.body + "\n")
        util.release(wreq.url)
        util.release(wreq.body)
        util.release(wreq.headers)
    } else {
        let approx_bytes = str.len(req.system) + str.len(req.messages_json) + str.len(req.tools_json) + 256
        res.request_bytes = approx_bytes
        res.tokens_in = util.approx_tokens(approx_bytes)
    }
    if idx < 0 {
        res.err = if str.len(req.agent) > 0 { "mock script exhausted (agent " + req.agent + ")" } else { "mock script exhausted" }
        return res
    }

    let doc = json.parse(line)
    if !doc.is_valid() || doc.node_kind(0) != json_util.J_OBJECT {
        res.err = "mock script line " + str.from_i64(idx + 1) + " is not valid"
        return res
    }
    let err_s = json_util.obj_str_or(doc, 0, "error", "")
    if str.len(err_s) > 0 {
        var st = json_util.obj_i64_or(doc, 0, "status", 400)
        if st < 0 { st = 0 }
        if st > 599 { st = 599 }
        res.err = "HTTP " + str.from_i64(st) + ": " + err_s
        res.overflow = wire_common.is_context_overflow(st, err_s)
        return res
    }

    let delay_ms = json_util.obj_i64_or(doc, 0, "delay_ms", 0)
    res.id = "msg_mock_" + str.from_i64(turn_n)
    var blocks = StrVec.new()
    var has_tool = false

    let txt = json_util.obj_str_or(doc, 0, "text", "")
    if str.len(txt) > 0 {
        blocks.push("{\"type\":\"text\",\"text\":" + json_util.quote(txt) + "}")
    }
    let single_tool = json_util.obj_str_or(doc, 0, "tool", "")
    if str.len(single_tool) > 0 {
        let iidx = doc.obj_find(0, "input")
        let inp_raw = if iidx >= 0 && doc.node_kind(iidx) != json_util.J_NULL { json_util.node_raw(doc, iidx) } else { "{}" }
        blocks.push("{\"type\":\"tool_use\",\"id\":\"toolu_mock_" + str.from_i64(turn_n) + "_0\",\"name\":" + json_util.quote(single_tool) + ",\"input\":" + inp_raw + "}")
        has_tool = true
    }
    let tarr = doc.obj_find(0, "tools")
    if tarr >= 0 && doc.node_kind(tarr) == json_util.J_ARRAY {
        let tend = doc.node_end(tarr)
        var tc = tarr + 1
        var ti: i64 = 0
        while tc < tend {
            if doc.node_kind(tc) == json_util.J_OBJECT {
                let nm = json_util.obj_str_or(doc, tc, "name", "")
                let iidx = doc.obj_find(tc, "input")
                let inp_raw = if iidx >= 0 && doc.node_kind(iidx) != json_util.J_NULL { json_util.node_raw(doc, iidx) } else { "{}" }
                blocks.push("{\"type\":\"tool_use\",\"id\":\"toolu_mock_" + str.from_i64(turn_n) + "_" + str.from_i64(ti) + "\",\"name\":" + json_util.quote(nm) + ",\"input\":" + inp_raw + "}")
                has_tool = true
                ti += 1
            }
            tc = doc.node_next(tc)
        }
    }
    let carr = doc.obj_find(0, "content")
    if carr >= 0 && doc.node_kind(carr) == json_util.J_ARRAY {
        let cend = doc.node_end(carr)
        var cc = carr + 1
        while cc < cend {
            blocks.push(json_util.node_raw(doc, cc))
            if doc.node_kind(cc) == json_util.J_OBJECT && str.eq(json_util.obj_str_or(doc, cc, "type", ""), "tool_use") {
                has_tool = true
            }
            cc = doc.node_next(cc)
        }
    }
    res.content_json = json_util.rawvec_to_json(blocks)
    res.stop_reason = json_util.obj_str_or(doc, 0, "stop_reason", "")
    if str.len(res.stop_reason) == 0 {
        res.stop_reason = if has_tool { "tool_use" } else { "end_turn" }
    }
    let bad_inp = json_util.obj_str_or(doc, 0, "invalid_input", "")
    if str.len(bad_inp) > 0 {
        let bdoc = json.parse(res.content_json)
        if bdoc.is_valid() {
            let bend = bdoc.node_end(0)
            var bc = 1
            while bc < bend {
                if bdoc.node_kind(bc) == json_util.J_OBJECT && str.eq(json_util.obj_str_or(bdoc, bc, "type", ""), "tool_use") {
                    res.invalid_inputs.set(json_util.obj_str_or(bdoc, bc, "id", ""), bad_inp)
                }
                bc = bdoc.node_next(bc)
            }
        }
    }

    // Stream text chunks like a real SSE response
    let bdoc = json.parse(res.content_json)
    if bdoc.is_valid() {
        let bend = bdoc.node_end(0)
        var bc = 1
        while bc < bend {
            if bdoc.node_kind(bc) == json_util.J_OBJECT && str.eq(json_util.obj_str_or(bdoc, bc, "type", ""), "text") {
                let s = json_util.obj_str_or(bdoc, bc, "text", "")
                var pos: i64 = 0
                let slen = str.len(s)
                while pos < slen {
                    var step = pos + 12
                    if step > slen { step = slen }
                    while step < slen && util.is_continuation(str.byte_at(s, step)) { step += 1 }
                    sink.emit(wire_common.DELTA_TEXT, str.slice(s, pos, step))
                    pos = step
                }
            }
            bc = bdoc.node_next(bc)
        }
    }
    res.tokens_out = util.approx_tokens(str.len(line))
    res.done = true
    if delay_ms > 0 {
        var left = delay_ms
        while left > 0 {
            if req.cancel.requested() { res.err = "cancelled"; return res }
            let sl = if left < 50 { left } else { 50 }
            thread.sleep_ns(sl * 1_000_000)
            left -= sl
        }
    }
    res
}

// ---- Credential resolution -----------------------------------------------------

pub struct CredLookup {
    pub cred: wire_common.Credential,
    pub err: str,
}

pub fn is_local_url(url: str) -> bool {
    let p = transport.parse_url(url)
    if !p.valid { return false }
    let h = str.to_lower(p.host)
    str.eq(h, "localhost") || str.eq(h, "127.0.0.1") || str.eq(h, "::1") || str.eq(h, "[::1]")
}

pub fn resolve_credential(env: Dict, cat: catalog.Catalog, mut secs: secrets.SecretSet, m: catalog.Model) -> CredLookup with fs.Read {
    let sub_k = subscription.kind_of_provider(m.provider)
    if sub_k != subscription.KIND_NONE {
        let l = subscription.load_login(env, sub_k)
        if !l.valid {
            return CredLookup { cred: wire_common.empty_cred(), err: subscription.not_signed_in_msg(sub_k) }
        }
        secs.add(subscription.kind_item(sub_k), l.access_token)
        secs.add(subscription.kind_item(sub_k), l.refresh_token)
        return CredLookup {
            cred: wire_common.Credential {
                valid: true,
                value: l.access_token,
                bearer: true,
                source: "oi login " + subscription.kind_id(sub_k),
                login_kind: sub_k,
                account: l.account_id,
                expires_at: l.expires_at,
            },
            err: "",
        }
    }

    let pidx = cat.provider_index(m.provider)
    var val = ""
    var src = ""
    var bearer = false
    if pidx >= 0 {
        let ke = cat.prov_key_env.get(pidx)
        let kk = cat.prov_key_kc.get(pidx)
        if str.len(ke) > 0 { val = util.env_get(env, ke); src = ke }
        else if str.len(kk) > 0 { val = secrets.keychain_get(env, kk); src = "keychain" }
    }
    if str.len(val) == 0 && str.eq(m.provider, "anthropic") {
        let tok = util.env_get(env, "ANTHROPIC_AUTH_TOKEN")
        if str.len(tok) > 0 && str.len(util.env_get(env, "ANTHROPIC_API_KEY")) == 0 {
            val = tok; src = "ANTHROPIC_AUTH_TOKEN"; bearer = true
        }
    }
    if str.len(val) == 0 && pidx >= 0 {
        let envs_csv = cat.prov_envs.get(pidx)
        if str.len(envs_csv) > 0 {
            let evs = str.split(envs_csv, ",")
            var i: i64 = 0
            while i < evs.len() {
                let en = util.trim_space(evs.get(i))
                if str.len(en) > 0 {
                    let v = util.env_get(env, en)
                    if str.len(v) > 0 { val = v; src = en; break }
                }
                i += 1
            }
        }
    }
    if str.len(val) == 0 {
        let kc = secrets.keychain_get(env, m.provider)
        if str.len(kc) > 0 { val = kc; src = "keychain" }
    }
    if str.len(val) == 0 {
        if str.eq(m.provider, "opencode") && m.cost_input == 0.0 && m.cost_output == 0.0 {
            return CredLookup {
                cred: wire_common.Credential {
                    valid: true, value: "public", bearer: m.api != catalog.API_ANTHROPIC_MESSAGES,
                    source: "none (free tier)", login_kind: 0, account: "", expires_at: 0,
                },
                err: "",
            }
        }
        if !str.eq(m.provider, "opencode") && wire_common.is_local_url(m.base_url) {
            return CredLookup {
                cred: wire_common.Credential {
                    valid: true, value: "local", bearer: true, source: "none (local)",
                    login_kind: 0, account: "", expires_at: 0,
                },
                err: "",
            }
        }
        let env_hint = if pidx >= 0 && str.len(cat.prov_envs.get(pidx)) > 0 {
            util.replace_all(cat.prov_envs.get(pidx), ",", " or ")
        } else { "an API key" }
        return CredLookup {
            cred: wire_common.empty_cred(),
            err: "no credentials for " + m.provider + ": set " + env_hint + ", or run `oi secret set " + m.provider + "`",
        }
    }
    if m.api != catalog.API_ANTHROPIC_MESSAGES && m.api != catalog.API_GOOGLE_GENERATIVE { bearer = true }
    let label = if str.eq(src, "keychain") { str.to_upper(m.provider) } else { src }
    secs.add(label, val)
    CredLookup {
        cred: wire_common.Credential {
            valid: true, value: val, bearer: bearer, source: src,
            login_kind: 0, account: "", expires_at: 0,
        },
        err: "",
    }
}

@cold
pub fn build_wire_request(
    cfg: config.Config,
    cat: catalog.Catalog,
    m: catalog.Model,
    cred: wire_common.Credential,
    req: wire_common.LlmRequest,
    is_mock: bool,
) -> wire_common.WireRequest {
    var wreq = if m.api == catalog.API_OPENAI_RESPONSES {
        responses.build(cfg, m, cred, req)
    } else if m.api == catalog.API_OPENAI_COMPLETIONS {
        completions.build(cfg, cat, m, cred, req)
    } else if m.api == catalog.API_GOOGLE_GENERATIVE {
        gemini.build(cfg, m, cred, req)
    } else {
        anthropic.build(cfg, m, cred, req, is_mock)
    }
    let pidx = cat.provider_index(m.provider)
    if pidx >= 0 {
        let ph = cat.prov_headers.get(pidx)
        if str.len(ph) > 2 {
            let hdoc = json.parse(ph)
            if hdoc.is_valid() && hdoc.node_kind(0) == json_util.J_OBJECT {
                let end = hdoc.node_end(0)
                var cur = 1
                while cur < end {
                    let hk = hdoc.node_str(cur)
                    let vi = hdoc.node_next(cur)
                    if vi < end && hdoc.node_kind(vi) == json_util.J_STRING {
                        wreq.headers = wreq.headers + hk + ": " + hdoc.node_str(vi) + "\n"
                    }
                    cur = if vi < end { hdoc.node_next(vi) } else { end }
                }
            }
        }
    }
    // One stray byte in stored history would make the provider reject every later request
    wreq.body = util.valid_utf8(wreq.body)
    wreq
}

fn is_retryable_status(status: i64) -> bool {
    status == 408 || status == 409 || status == 429 || status == 500 || status == 502 || status == 503 || status == 504 || status == 529
}

/// Executes one complete LLM call (mock or live SSE with retries and subscription refresh).
@cold
pub fn complete_stream(
    env: Dict,
    cfg: config.Config,
    cat: catalog.Catalog,
    mut secs: secrets.SecretSet,
    mock: MockProvider,
    req: wire_common.LlmRequest,
    sink: wire_common.StreamSink,
) -> wire_common.LlmResult with fs.Read + fs.Write {
    if mock.active {
        return mock_complete(mock, cfg, req, sink)
    }
    let m = req.model
    if m.api == catalog.API_UNSUPPORTED {
        var r = wire_common.empty_result()
        r.err = m.provider + "/" + m.id + " has no supported wire API"
        return r
    }
    let cl = resolve_credential(env, cat, mut secs, m)
    if !cl.cred.valid {
        var r = wire_common.empty_result()
        r.err = cl.err
        return r
    }
    var cred = cl.cred
    var reauthed = false
    if cred.login_kind != subscription.KIND_NONE && subscription.stale_at(cred.expires_at, oauth.now_s()) {
        reauthed = true
        let rr = subscription.refresh_shared(env, cred.login_kind, cred.value, req.cancel)
        if !rr.ok {
            var r = wire_common.empty_result()
            r.err = rr.err
            return r
        }
        cred.value = rr.login.access_token
        cred.account = rr.login.account_id
        cred.expires_at = rr.login.expires_at
        secs.add(subscription.kind_item(cred.login_kind), cred.value)
    }

    var attempt: i64 = 0
    while attempt < wire_common.MAX_ATTEMPTS {
        let wreq = build_wire_request(cfg, cat, m, cred, req, false)
        var res = wire_common.empty_result()
        res.request_bytes = str.len(wreq.body)

        var stream = transport.open_sse_stream(env, "POST", wreq.url, wreq.body, wreq.headers)
        util.release(wreq.url)
        util.release(wreq.body)
        util.release(wreq.headers)
        let status = stream.status()
        if status <= 0 {
            res.err = stream.last_error()
            if str.len(res.err) == 0 { res.err = "connection failed" }
            stream.close()
            if req.cancel.requested() { res.err = "cancelled"; return res }
            attempt += 1
            if attempt >= wire_common.MAX_ATTEMPTS { return res }
            let d = wire_common.retry_delay_ms(attempt, 0)
            sink.emit(wire_common.DELTA_NOTICE, "retrying model request (attempt " + str.from_i64(attempt + 1) + " of " + str.from_i64(wire_common.MAX_ATTEMPTS) + "): " + util.first_line(res.err, 160))
            if !sleep_cancellable(d, req.cancel) { res.err = "cancelled"; return res }
            continue
        }

        if status < 200 || status >= 300 {
            let err_body = stream.read_body_str(65536)
            let ra_ms = wire_common.parse_retry_after_ms(stream.header("retry-after"))
            stream.close()
            if status == 401 && !reauthed && cred.login_kind != subscription.KIND_NONE {
                reauthed = true
                let rr = subscription.refresh_shared(env, cred.login_kind, cred.value, req.cancel)
                if !rr.ok { res.err = rr.err; return res }
                cred.value = rr.login.access_token
                cred.account = rr.login.account_id
                cred.expires_at = rr.login.expires_at
                continue
            }
            res.err = "HTTP " + str.from_i64(status) + ": " + util.first_line(util.trim_space(err_body), 300)
            res.overflow = wire_common.is_context_overflow(status, err_body)
            var retry = is_retryable_status(status)
            if cred.login_kind != subscription.KIND_NONE && status == 429 && subscription.is_usage_limit(err_body) {
                retry = false
                res.err = res.err + " (your " + subscription.kind_name(cred.login_kind) + " plan's usage limit; `oi usage` shows when it resets)"
            }
            if !retry || req.cancel.requested() || attempt + 1 >= wire_common.MAX_ATTEMPTS { return res }
            let d = wire_common.retry_delay_ms(attempt + 1, ra_ms)
            if d < 0 {
                res.err = res.err + " (the provider asked to retry after " + str.from_i64(ra_ms / 1000) + "s)"
                return res
            }
            attempt += 1
            sink.emit(wire_common.DELTA_NOTICE, "retrying model request (attempt " + str.from_i64(attempt + 1) + " of " + str.from_i64(wire_common.MAX_ATTEMPTS) + "): " + util.first_line(res.err, 160))
            if !sleep_cancellable(d, req.cancel) { res.err = "cancelled"; return res }
            continue
        }

        // Stream SSE events with cancel + idle timeout checks
        var st_anth = anthropic.AnthropicStream.new()
        var st_resp = responses.ResponsesStream.new()
        var st_comp = completions.CompletionsStream.new()
        var st_gem = gemini.GeminiStream.new()
        let idle_lim = transport.DEFAULT_STREAM_IDLE_TIMEOUT_MS
        var last_io = util.mono_ms()
        var cancelled = false
        var timed_out = false

        while true {
            if req.cancel.requested() { cancelled = true; break }
            if !stream.poll_readable(100) {
                if util.mono_ms() - last_io > idle_lim { timed_out = true; break }
                continue
            }
            last_io = util.mono_ms()
            let ev = stream.next()
            if !ev.is_valid() { break }
            if m.api == catalog.API_ANTHROPIC_MESSAGES {
                st_anth.on_event(ev.data, mut res, sink)
            } else if m.api == catalog.API_OPENAI_RESPONSES {
                st_resp.on_event(ev.event, ev.data, mut res, sink)
            } else if m.api == catalog.API_OPENAI_COMPLETIONS {
                st_comp.on_event(ev.data, mut res, sink)
            } else if m.api == catalog.API_GOOGLE_GENERATIVE {
                st_gem.on_event(ev.data, mut res, sink)
            }
            if str.len(res.err) > 0 { break }
        }
        stream.close()

        if cancelled {
            res.err = "cancelled"
            return res
        }
        if timed_out {
            res.err = "stream timed out"
            res.retryable_err = !res.got_output
        } else if str.len(res.err) > 0 {
            res.overflow = wire_common.is_context_overflow(0, res.err)
        } else if !res.done {
            res.err = "stream ended before the response completed"
            res.retryable_err = !res.got_output
        } else {
            if m.api == catalog.API_ANTHROPIC_MESSAGES { st_anth.finish(mut res) }
            else if m.api == catalog.API_OPENAI_RESPONSES { st_resp.finish(mut res) }
            else if m.api == catalog.API_OPENAI_COMPLETIONS { st_comp.finish(mut res) }
            else if m.api == catalog.API_GOOGLE_GENERATIVE { st_gem.finish(mut res) }
        }

        if str.len(res.err) > 0 && res.retryable_err && !res.got_output && !req.cancel.requested() && attempt + 1 < wire_common.MAX_ATTEMPTS {
            attempt += 1
            let d = wire_common.retry_delay_ms(attempt, 0)
            sink.emit(wire_common.DELTA_NOTICE, "retrying model request (attempt " + str.from_i64(attempt + 1) + " of " + str.from_i64(wire_common.MAX_ATTEMPTS) + "): " + util.first_line(res.err, 160))
            if !sleep_cancellable(d, req.cancel) { res.err = "cancelled"; return res }
            continue
        }

        // Compute cost if gateway didn't report billed cost
        if str.len(res.err) == 0 && res.cost_usd == 0.0 {
            var uncached = res.tokens_in - res.cache_read - res.cache_write
            if uncached < 0 { uncached = 0 }
            res.cost_usd = m.cost_usd(uncached, res.cache_read, res.cache_write, res.tokens_out)
            if res.fast { res.cost_usd = res.cost_usd * m.fast_factor }
        }
        if str.len(res.err) == 0 && str.len(res.model) == 0 { res.model = util.str_clone(m.id) }
        return res
    }
    var r = wire_common.empty_result()
    r.err = "model request failed"
    r
}

pub fn complete(
    env: Dict,
    cfg: config.Config,
    cat: catalog.Catalog,
    mut secs: secrets.SecretSet,
    mock: MockProvider,
    req: wire_common.LlmRequest,
) -> wire_common.LlmResult with fs.Read + fs.Write {
    complete_stream(env, cfg, cat, mut secs, mock, req, wire_common.StreamSink.noop())
}

fn sleep_cancellable(ms: i64, cancel: scope.CancelToken) -> bool {
    var left = ms
    while left > 0 {
        if cancel.requested() { return false }
        let sl = if left < 50 { left } else { 50 }
        thread.sleep_ns(sl * 1_000_000)
        left -= sl
    }
    !cancel.requested()
}

fn noop_str(s: str) {}

test "llm mock provider and all four wire builders" {
    let tmp = fs.make_temp_dir("oi_llm_test_")
    defer { let _ = fs.remove_all(tmp) }
    let mpath = tmp + "/mock.jsonl"
    let _ = fs.write_text(mpath, "{\"text\":\"hello world\"}\n{\"tool\":\"read\",\"input\":{\"path\":\"a.txt\"}}\n")
    var env = Dict.new()
    let cfg = config.defaults(env)
    let cat = catalog.Catalog.new()
    let mock = load_mock(env, mpath)
    assert(mock.active && mock_answers(mock, ""))

    let pool = scope.ScopePool.new()
    let cancel = scope.CancelToken.new(pool.kernel_cancel.clone())
    let m = cat.resolve("claude-opus-5-5")
    let req = wire_common.LlmRequest {
        purpose: wire_common.PURPOSE_TURN,
        system: "be brief",
        messages_json: "[{\"role\":\"user\",\"content\":[{\"type\":\"text\",\"text\":\"hi\"}]}]",
        tools_json: "[]",
        max_tokens: 0,
        model: m,
        effort: "medium",
        has_fast: false,
        fast: false,
        cache_key: "s_1",
        agent: "",
        session_id: "s_1",
        cancel: cancel,
        input_estimate: 100,
    }
    var secs = secrets.SecretSet.new()
    let r1 = complete(env, cfg, cat, mut secs, mock, req)
    assert(str.len(r1.err) == 0 && str.eq(r1.stop_reason, "end_turn") && str.find(r1.content_json, "hello world") >= 0)
    let r2 = complete(env, cfg, cat, mut secs, mock, req)
    assert(str.len(r2.err) == 0 && str.eq(r2.stop_reason, "tool_use") && str.find(r2.content_json, "read") >= 0)

    // Exercise all 4 wire builders
    let cred = wire_common.Credential { valid: true, value: "k", bearer: true, source: "env", login_kind: 0, account: "", expires_at: 0 }
    let wa = anthropic.build(cfg, m, cred, req, false)
    assert(str.ends_with(wa.url, "/messages") && str.find(wa.body, "claude-opus-5-5") >= 0)
    let wr = responses.build(cfg, cat.resolve("gpt-6.2-sol"), cred, req)
    assert(str.ends_with(wr.url, "/responses"))
    let wc = completions.build(cfg, cat, cat.resolve("deepseek-flash"), cred, req)
    assert(str.ends_with(wc.url, "/chat/completions"))
    let wg = gemini.build(cfg, cat.resolve("gemini-pro-latest"), cred, req)
    assert(str.find(wg.url, ":streamGenerateContent?alt=sse") >= 0)
}
