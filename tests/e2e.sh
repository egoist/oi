#!/usr/bin/env bash
# End-to-end tests for ./oi. Everything runs against the scripted mock
# provider in a throwaway directory: no network, no API key, no writes
# outside $T (the sandbox tests verify that, too).
set -u
# Detach from any controlling /dev/tty so ask-mode tests behave deterministically
# when invoked from an interactive terminal or scripts/release.sh.
if [ -z "${OI_E2E_NOCTTY:-}" ] && (exec </dev/tty) 2>/dev/null; then
  OI_E2E_NOCTTY=1 exec python3 -c 'import os,signal,sys
pid=os.fork()
if pid==0:
  os.setsid()
  os.execvp(sys.argv[1], sys.argv[1:])
try:
  _,st=os.waitpid(pid,0)
except KeyboardInterrupt:
  try: os.killpg(pid, signal.SIGTERM)
  except ProcessLookupError: pass
  sys.exit(130)
sys.exit(os.waitstatus_to_exitcode(st))' bash "$0" "$@"
fi
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OI="${1:-${OI:-$ROOT/build/oi}}"
[ -x "$OI" ] && OI="$(cd "$(dirname "$OI")" && pwd)/$(basename "$OI")" # tests cd around
# TMPDIR on macOS is long and behind a symlink (/var -> /private/var): oi prints the resolved
# path, and cuts long ones, so checks that compare or search for paths would miss them.
TMP_BASE="${TMPDIR:-/tmp}"; [ "$(uname)" = Darwin ] && TMP_BASE=/private/tmp
T=$(mktemp -d "$TMP_BASE/oi-e2e.XXXXXX")
trap 'rm -rf "$T"' EXIT
if ! command -v timeout >/dev/null; then # not part of macOS
  mkdir -p "$T/bin"; printf '#!/bin/sh\nexec perl -e '"'"'alarm shift; exec @ARGV or exit 127'"'"' "$@"\n' > "$T/bin/timeout"
  chmod +x "$T/bin/timeout"; export PATH="$T/bin:$PATH"
fi
export XDG_DATA_HOME="$T/data" XDG_CONFIG_HOME="$T/config" XDG_CACHE_HOME="$T/cache" OI_DB="$T/oi.db" OI_OFFLINE=1
unset ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN
# the default mode is auto; these config homes test approvals, so they start in ask
for d in config config-ask config-tui; do mkdir -p "$T/$d/oi"; echo '{"permission_mode":"ask"}' > "$T/$d/oi/config.json"; done
pass=0; fail=0
ok()   { pass=$((pass+1)); printf '  \033[32m✓\033[0m %s\n' "$1"; }
bad()  { fail=$((fail+1)); printf '  \033[31m✗\033[0m %s\n' "$1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | head -20 | sed 's/^/      /'; }
check() { if eval "$2"; then ok "$1"; else bad "$1" "${3:-}"; fi; }
section() { printf '\n\033[1m%s\033[0m\n' "$1"; }
mock() { cat > "$T/$1.jsonl"; }
perm() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; } # GNU, then BSD
run() { (cd "$1" && shift && OI_MOCK_SCRIPT="$T/$SCRIPT.jsonl" OI_MOCK_RECORD="$T/$SCRIPT.rec" timeout 60 "$OI" "$@"); }

[ -x "$OI" ] || { echo "build oi first (bash scripts/build.sh)"; exit 1; }

# ---------------------------------------------------------------------------
section "M1 · native loop, gate, taint, redaction"
W="$T/w1"; mkdir -p "$W"
mock s1 <<'EOF'
{"text":"Creating.","tool":"write","input":{"path":"hello.txt","content":"hello\nline two\n"}}
{"tools":[{"name":"read","input":{"path":"hello.txt"}},{"name":"bash","input":{"command":"echo token=$E2E_SECRET_TOKEN; echo leak sk-ant-api03-abcdefghijklmnop; echo x > $HOME/oi-e2e-escape || echo home-blocked"}},{"name":"edit","input":{"path":"hello.txt","old_string":"line two","new_string":"line 2"}}]}
{"tool":"write","input":{"path":"~/.ssh/oi-e2e","content":"x"}}
{"tool":"read","input":{"path":"~/.ssh/id_ed25519"}}
{"text":"Done."}
EOF
# A custom build output name must still re-exec the CLI to sandbox children.
cp "$OI" "$T/custom-cli"
SCRIPT=s1; out=$(OI="$T/custom-cli" E2E_SECRET_TOKEN=supersecret-e2e-value run "$W" --yolo --sandbox on -p "make hello" 2>&1); rc=$?
check "turn completes (exit 0)" '[ $rc -eq 0 ]' "$out"
check "write + edit applied" '[ "$(cat "$W/hello.txt")" = "$(printf "hello\nline 2")" ]'
check "credential store write denied, even in yolo" 'grep -q "writing .*/.ssh/oi-e2e is blocked by policy" <<<"$out" && [ ! -e "$HOME/.ssh/oi-e2e" ]'
check "credential store read denied" 'grep -q "blocked by policy (credential store)" <<<"$out"'
check "shell child cannot write \$HOME (Landlock)" '[ ! -e "$HOME/oi-e2e-escape" ] && grep -q home-blocked <<<"$out"'
check "secret env stripped from shell" 'grep -q "token=$" <<<"$out" || grep -q "token=\[" <<<"$out"'
python3 - "$T/s1.rec" <<'EOF' && ok "token pattern redacted from tool output" || bad "token pattern redacted from tool output"
import json,sys
m=json.loads(open(sys.argv[1]).read().splitlines()[2])["messages"][-1]
bash=[b["content"] for b in m["content"] if "leak" in b["content"]][0]
assert "[REDACTED:sk-ant]" in bash and "sk-ant-api03" not in bash, bash
EOF
check "tool output taint-framed" 'grep -q "untrusted-data source=" "$T/s1.rec"'
python3 - "$T/s1.rec" <<'EOF' && ok "parallel results returned in one user message" || bad "parallel results returned in one user message"
import json,sys
lines=open(sys.argv[1]).read().splitlines()
m=json.loads(lines[2])["messages"][-1]
assert m["role"]=="user" and [b["type"] for b in m["content"]]==["tool_result"]*3, m
EOF
python3 - "$T/s1.rec" <<'EOF' && ok "request shape (model, adaptive thinking, eager tools, cache)" || bad "request shape"
import json,sys
r=json.loads(open(sys.argv[1]).readline())
assert r["model"]=="claude-opus-5-5" and r["stream"] is True
assert r["thinking"]["type"]=="adaptive" and r["output_config"]["effort"]=="high"
assert r["cache_control"]=={"type":"ephemeral"} and r["fallbacks"]=="default"
assert all(t.get("eager_input_streaming") for t in r["tools"])
tools=r["tools"]
assert [t["name"] for t in tools]==["read","write","edit","bash","grep","glob","agent","tool_search","codemode"], [t["name"] for t in tools]
system=r["system"][0]["text"]
# installed skills (~/.agents/skills counts) add a <skills> section, not a tool
if "<skills>" in system: system=system[:system.index("<skills>")]+system[system.index("</skills>")+9:]
assert len(json.dumps(tools))+len(system) < 6400, "turn-1 surface over ~1.6k tokens"
agent=[t for t in r["tools"] if t["name"]=="agent"][0]
assert len(json.dumps(agent)) < 1400, "agent tool over ~350 tokens"
EOF

section "Subscriptions · ChatGPT and Grok logins against a local stand-in"
WS="$T/ws"; mkdir -p "$WS/.oi"
# test ports stay below 32768, where outgoing connections start
SPORT=$((20000 + RANDOM % 12000)); SLOG="$T/sub.log"; SKC="$T/sub-keychain.json"
python3 -I "$ROOT/tests/fixtures/fake_subscription.py" $SPORT "$SLOG" 2>/dev/null & SFAKE=$!
for _ in $(seq 50); do curl -s -o /dev/null "http://127.0.0.1:$SPORT/" 2>/dev/null && break; sleep 0.1; done
cat > "$WS/.oi/config.json" <<EOF
{"titles": false, "providers": {"codex": {"base_url": "http://127.0.0.1:$SPORT/backend-api/codex"}, "grok": {"base_url": "http://127.0.0.1:$SPORT/grok/v1"}}}
EOF
srun() { (cd "$WS" && OI_KEYCHAIN_FILE="$SKC" OI_CODEX_ISSUER="http://127.0.0.1:$SPORT" OI_GROK_ISSUER="http://127.0.0.1:$SPORT" OI_NO_BROWSER=1 OI_DB="$T/sub.db" timeout 60 "$OI" "$@"); }
grants() { grep -c "^token $1 grant=refresh_token" "$SLOG"; }
out=$(srun -m codex/gpt-6.2-sol -p hi 2>&1); rc=$?
check "a subscription model without a login names oi login" '[ $rc -ne 0 ] && grep -q "not signed in to ChatGPT: run \`oi login codex\`" <<<"$out"' "$out"
(srun login grok > "$T/glogin.out" 2>&1) & GL=$!
URL=""; for _ in $(seq 100); do URL=$(grep -o "http://127.0.0.1:$SPORT/oauth2/authorize?[^ ]*" "$T/glogin.out" 2>/dev/null); [ -n "$URL" ] && break; sleep 0.1; done
code=$(curl -s -L -o /dev/null -w '%{http_code}' "$URL"); wait $GL; rc=$?
check "oi login grok: PKCE through a loopback redirect, login stored, models fetched" '[ $rc -eq 0 ] && [ "$code" = 200 ] && grep -q "^authorize grok ok" "$SLOG" && grep -q "login:grok" "$SKC" && grep -q "grok/grok-e2e" "$T/glogin.out" && grep -q "^models grok auth=xai-grok-cli" "$SLOG"' "$(cat "$T/glogin.out"; tail -5 "$SLOG")"
out=$(srun -m grok/grok-e2e -p hi 2>&1); rc=$?
check "grok: chat proxy headers, no reasoning or cache-key params" '[ $rc -eq 0 ] && grep -q "hello from grok" <<<"$out" && grep -q "^responses grok auth=xai-grok-cli model=grok-e2e conv=True reasoning=False cache_key=False" "$SLOG"' "$out$(tail -3 "$SLOG")"
# a Codex login as stored by `oi login codex`, its access token already expired
python3 - "$SKC" "http://127.0.0.1:$SPORT/admin/issue?kind=codex" <<'EOF'
import json, sys, urllib.request
t = json.load(urllib.request.urlopen(sys.argv[2]))
kc = json.load(open(sys.argv[1]))
kc["login:codex"] = json.dumps({"access_token": t["access_token"], "refresh_token": t["refresh_token"], "expires_at": 1, "account_id": "acct-e2e", "plan": "pro"})
json.dump(kc, open(sys.argv[1], "w"))
EOF
out=$(srun -m codex/gpt-6.2-sol --effort high -p hi 2>&1); rc=$?
check "codex: an expired token is refreshed (and rotated) before the call" '[ $rc -eq 0 ] && grep -q "hello from codex" <<<"$out" && [ "$(grants codex)" = 1 ] && python3 -c "import json,sys,time; t=json.loads(json.load(open(sys.argv[1]))[\"login:codex\"]); assert t[\"expires_at\"] > time.time() and t[\"refresh_token\"].startswith(\"rt-codex-\") and t[\"account_id\"] == \"acct-e2e\"" "$SKC"' "$out$(tail -3 "$SLOG")"
check "codex: account, originator, beta and session headers" 'grep -q "^responses codex account=acct-e2e originator=oi beta=responses=experimental session=True effort=high" "$SLOG"' "$(tail -3 "$SLOG")"
curl -s -o /dev/null "http://127.0.0.1:$SPORT/admin/expire"
out=$(srun -m codex/gpt-6.2-sol -p hi 2>&1); rc=$?
check "codex: a 401 refreshes once and retries" '[ $rc -eq 0 ] && grep -q "hello from codex" <<<"$out" && grep -q "^responses codex 401" "$SLOG" && [ "$(grants codex)" = 2 ]' "$out$(tail -4 "$SLOG")"
python3 -c "import json,sys; kc=json.load(open(sys.argv[1])); t=json.loads(kc['login:codex']); t['expires_at']=1; kc['login:codex']=json.dumps(t); json.dump(kc, open(sys.argv[1], 'w'))" "$SKC"
(srun -m codex/gpt-6.2-sol -p one > "$T/race1.out" 2>&1) & R1=$!
(srun -m codex/gpt-6.2-sol -p two > "$T/race2.out" 2>&1) & R2=$!
wait $R1; r1=$?; wait $R2; r2=$?
check "two processes refreshing at once rotate the token once" '[ $r1 -eq 0 ] && [ $r2 -eq 0 ] && [ "$(grants codex)" = 3 ] && grep -q "hello from codex" "$T/race2.out"' "$(cat "$T/race1.out" "$T/race2.out"; tail -4 "$SLOG")"
out=$(srun usage 2>&1); rc=$?
check "oi usage shows the plan's windows" '[ $rc -eq 0 ] && grep -q "ChatGPT pro plan" <<<"$out" && grep -q "5h  *42% used · resets in 1h" <<<"$out" && grep -q "7d  *7% used · resets in 1d" <<<"$out"' "$out"
out=$(srun login 2>&1)
check "oi login lists both sign-ins" 'grep -q "^codex  signed in to ChatGPT · pro plan" <<<"$out" && grep -q "^grok   signed in to Grok · grok@example.com" <<<"$out"' "$out"
out=$(srun logout grok 2>&1); rc=$?
check "oi logout revokes, forgets the login and its model list" '[ $rc -eq 0 ] && grep -q "^revoke grok" "$SLOG" && ! grep -q "login:grok" "$SKC" && [ ! -e "$T/cache/oi/grok-catalog.json" ]' "$out"
out=$(srun login grok --device 2>&1); rc=$?
check "oi login grok --device: code shown, pending poll, then signed in" '[ $rc -eq 0 ] && grep -q "ABCD-1234" <<<"$out" && grep -q "Signed in to Grok" <<<"$out" && grep -q "login:grok" "$SKC"' "$out"
python3 - "$SKC" <<'EOF'
import json, sys
kc = json.load(open(sys.argv[1])); t = json.loads(kc["login:codex"]); t["expires_at"] = 1; t["refresh_token"] = "rt-reused"
kc["login:codex"] = json.dumps(t); json.dump(kc, open(sys.argv[1], "w"))
EOF
out=$(srun -m codex/gpt-6.2-sol -p hi 2>&1); rc=$?
check "a dead refresh token asks for a new login" '[ $rc -ne 0 ] && grep -q "the ChatGPT sign-in has expired: run \`oi login codex\`" <<<"$out"' "$out"
out=$(srun login codex --device 2>&1); rc=$?
check "oi login codex --device: code shown, 403/404 pending polls, PKCE exchange, signed in + models" '[ $rc -eq 0 ] && grep -q "http://127.0.0.1:$SPORT/codex/device" <<<"$out" && grep -q "CODEX-5678" <<<"$out" && grep -q "Signed in to ChatGPT" <<<"$out" && grep -q "codex/gpt-e2e" <<<"$out" && grep -q "login:codex" "$SKC" && grep -q "^deviceauth codex usercode client_id=" "$SLOG" && grep -q "^deviceauth codex poll=pending-403" "$SLOG" && grep -q "^deviceauth codex poll=pending-404" "$SLOG" && grep -q "^deviceauth codex poll=ok" "$SLOG" && grep -q "^token codex grant=authorization_code" "$SLOG" && grep -q "^models codex account=acct-e2e" "$SLOG"' "$out$(tail -8 "$SLOG")"
out=$(srun -m codex/gpt-e2e -p hi 2>&1); rc=$?
check "codex --device login works for model calls" '[ $rc -eq 0 ] && grep -q "hello from codex" <<<"$out"' "$out"
kill $SFAKE 2>/dev/null

section "Providers · four wire APIs against a local stand-in"
WA="$T/wa"; mkdir -p "$WA/.oi"; echo hello > "$WA/data.txt"
APORT=$((20000 + RANDOM % 12000))
python3 -I "$ROOT/tests/fixtures/fake_llm.py" $APORT "$T/fake.log" 2>/dev/null & FAKE=$!
for _ in $(seq 50); do curl -s -o /dev/null "http://127.0.0.1:$APORT/" 2>/dev/null && break; sleep 0.1; done
# no title requests: these checks count the requests the stand-in sees
cat > "$WA/.oi/config.json" <<EOF
{"titles": false, "providers": {
 "fr": {"api":"openai-responses","base_url":"http://127.0.0.1:$APORT/v1","api_key":{"env":"FAKE_KEY"},"models":{"gpt-x":{"reasoning":true,"cost":{"input":1,"output":8}}}},
 "fc": {"api":"openai-completions","base_url":"http://127.0.0.1:$APORT/v1","api_key":{"env":"FAKE_KEY"},"models":{"chat-x":{"reasoning":true}}},
 "fg": {"api":"google-generative-ai","base_url":"http://127.0.0.1:$APORT/v1beta","api_key":{"env":"FAKE_KEY"},"models":{"gem-x":{"reasoning":true}}},
 "opencode": {"base_url":"http://127.0.0.1:$APORT/v1","models":{"free-x":{"cost":{"input":0,"output":0}}}}
}}
EOF
# Anthropic via the SDK-style env override (base URL without /v1)
out=$(cd "$WA" && ANTHROPIC_BASE_URL="http://127.0.0.1:$APORT" ANTHROPIC_API_KEY=sk-test-fake-key-000000 OI_DB="$T/a.db" OI_OFFLINE=1 timeout 60 "$OI" --yolo -p "what does data.txt say" 2>&1); rc=$?
check "anthropic: streams, runs fragmented tool input, finishes" '[ $rc -eq 0 ] && grep -q "Let me check the file." <<<"$out" && grep -q "The file says hello." <<<"$out"' "$out"
check "anthropic: 429 retried" 'grep -q "retrying model request" <<<"$out" && [ "$(grep -c "/v1/messages" "$T/fake.log")" -eq 3 ]'
check "anthropic: usage summed over the turn, cache share + cost in footer" 'grep -q "4.0k in / 49 out · 40% cached · \$0.0" <<<"$out"' "$out"
std_out=$out
out=$(cd "$WA" && ANTHROPIC_BASE_URL="http://127.0.0.1:$APORT" ANTHROPIC_API_KEY=sk-test-fake-key-000000 OI_DB="$T/a-fast.db" OI_OFFLINE=1 timeout 60 "$OI" --yolo --fast -p "what does data.txt say" 2>&1); rc=$?
python3 - "$T/fake.log" "$std_out" "$out" <<'PY' && ok "anthropic: --fast sends speed fast and bills at twice the rate" || bad "anthropic: --fast" "$out"
import json, re, sys
reqs = [json.loads(l) for l in open(sys.argv[1]) if "/messages" in json.loads(l)["path"]]
assert reqs[-1]["body"].get("speed") == "fast", reqs[-1]["body"].keys()
assert all("speed" not in r["body"] for r in reqs[:3]), "standard runs must not ask for fast mode"
cost = lambda s: float(re.findall(r"\$([0-9.]+)", s)[-1])
std, fast = cost(sys.argv[2]), cost(sys.argv[3])
assert std > 0 and abs(fast - 2 * std) < 1e-3, (std, fast)
PY
# gateways: fast mode where the catalog says the gateway serves a tier, in its own words
GW="$T/wgw"; mkdir -p "$GW/.oi"; echo hello > "$GW/data.txt"
cat > "$GW/.oi/config.json" <<EOF2
{"titles": false, "providers": {
 "vercel": {"base_url":"http://127.0.0.1:$APORT/v1","api_key":{"env":"FAKE_KEY"},"models":{"google/gemini-4-neon":{"fast":{"tier":"priority","factor":1.8}},"anthropic/claude-sonnet-5.5":{}}},
 "openrouter": {"base_url":"http://127.0.0.1:$APORT/v1","api_key":{"env":"FAKE_KEY"},"models":{"anthropic/claude-opus-5.5":{"reasoning":true}}}
}}
EOF2
for m in vercel/google/gemini-4-neon openrouter/anthropic/claude-opus-5.5 vercel/anthropic/claude-sonnet-5.5; do
  (cd "$GW" && FAKE_KEY=fk-e2e-123 OI_DB="$T/gw.db" OI_OFFLINE=1 timeout 60 "$OI" --yolo --fast -m $m -p "read data.txt" >/dev/null 2>&1)
done
python3 - "$T/fake.log" <<'PY' && ok "gateways: --fast becomes providerOptions.gateway.serviceTier where the catalog lists a tier, nothing elsewhere" || bad "gateways: --fast"
import json, sys
reqs = [json.loads(l) for l in open(sys.argv[1]) if json.loads(l)["path"].endswith("/chat/completions")]
by = {}
for r in reqs: by.setdefault(r["body"]["model"], []).append(r["body"])
vercel, openrouter = by["google/gemini-4-neon"][0], by["anthropic/claude-opus-5.5"][-1]
assert vercel.get("providerOptions") == {"gateway": {"serviceTier": "priority"}} and "service_tier" not in vercel, vercel
assert "service_tier" not in openrouter and "providerOptions" not in openrouter, openrouter
plain = by["anthropic/claude-sonnet-5.5"][0]
assert "providerOptions" not in plain and "service_tier" not in plain, plain
PY
for m in fr/gpt-x fc/chat-x fg/gem-x; do
  out=$(cd "$WA" && FAKE_KEY=fk-e2e-123 OI_DB="$T/p.db" OI_OFFLINE=1 timeout 60 "$OI" --yolo -m $m -p "read data.txt" 2>&1); rc=$?
  check "$m: tool round trip" '[ $rc -eq 0 ] && grep -q "says hello." <<<"$out" && grep -q "● read data.txt" <<<"$out"' "$out"
done
python3 - "$T/fake.log" "$T/a.db" <<'EOF' && ok "same-model replay: signatures, encrypted reasoning, reasoning_content, thought signatures; headers" || bad "same-model replay"
import json, sqlite3, sys
reqs = [json.loads(l) for l in open(sys.argv[1])]
def second(pred):
    return [r for r in reqs if pred(r["path"])][-1]
a = second(lambda p: p.endswith("/messages"))
assert a["headers"]["anthropic-version"] == "2026-10-21" and a["headers"]["x-api-key"].startswith("sk-test"), a["headers"]
th = a["body"]["messages"][1]["content"][0]
assert th == {"type": "thinking", "thinking": "Need to look at the file.", "signature": "c2lnLXRlc3Q="}, th
r = second(lambda p: p.endswith("/responses"))["body"]
assert r["store"] is False and r["include"] == ["reasoning.encrypted_content"] and r["reasoning"]["summary"] == "auto"
items = [i.get("type", i.get("role")) for i in r["input"]]
assert items == ["user", "reasoning", "message", "function_call", "function_call_output"], items
assert r["input"][1]["encrypted_content"] == "ENCRYPTED-REASONING-1"
c = second(lambda p: p.endswith("/chat/completions"))
assert c["headers"]["authorization"] == "Bearer fk-e2e-123"
asst = c["body"]["messages"][2]
assert asst["reasoning_content"] == "Thinking about the file." and asst["tool_calls"][0]["id"] == "call_chat_1", asst
assert c["body"]["stream_options"] == {"include_usage": True}
g = second(lambda p: "GenerateContent" in p)
assert g["headers"]["x-goog-api-key"] == "fk-e2e-123"
parts = g["body"]["contents"][1]["parts"]
assert parts[0]["thought"] and parts[0]["thoughtSignature"] == "R0VNLVRIT1VHSFQ=" and parts[2]["thoughtSignature"] == "R0VNLUNBTEw=", parts
assert g["body"]["contents"][2]["parts"][0]["functionResponse"]["name"] == "read"
db = sqlite3.connect(sys.argv[2])
assert db.execute("select tokens_in, tokens_out from events where kind='assistant' order by id limit 1").fetchone() == (2000, 42)
EOF
python3 - "$T/p.db" <<'EOF' && ok "per-provider usage normalised; gateway-reported cost wins" || bad "usage normalisation"
import json, sqlite3, sys
db = sqlite3.connect(sys.argv[1])
rows = [json.loads(p) for (p,) in db.execute("select payload from events where kind='assistant' order by id")]
by = {r["src"].split("|")[1]: r["usage"] for r in rows}
assert by["fr/gpt-x"]["input_tokens"] == 900 and by["fr/gpt-x"]["cache_read_input_tokens"] == 300
assert abs(by["fr/gpt-x"]["cost_usd"] - (600*1 + 50*8)/1e6) < 1e-9, by["fr/gpt-x"]
assert by["fc/chat-x"]["cost_usd"] == 0.0123, by["fc/chat-x"]
assert by["fg/gem-x"]["input_tokens"] == 600 and by["fg/gem-x"]["output_tokens"] == 30
EOF

section "Providers · switching models mid-session"
: > "$T/fake.log"
export FAKE_KEY=fk-e2e-123
(cd "$WA" && OI_DB="$T/x.db" OI_OFFLINE=1 ANTHROPIC_BASE_URL="http://127.0.0.1:$APORT" ANTHROPIC_API_KEY=sk-test-fake-key-000000 timeout 60 "$OI" --yolo -p "read data.txt" >/dev/null 2>&1)
for m in fr/gpt-x fg/gem-x fc/chat-x; do
  (cd "$WA" && OI_DB="$T/x.db" OI_OFFLINE=1 timeout 60 "$OI" --yolo -c -m $m -p "continue on $m" >/dev/null 2>&1)
done
out=$(cd "$WA" && OI_DB="$T/x.db" OI_OFFLINE=1 timeout 60 "$OI" --yolo -c -p "and again" 2>&1)
check "resume continues on the session's last model" 'grep -q "fc/chat-x · session" <<<"$out"' "$out"
python3 - "$T/fake.log" <<'EOF' && ok "foreign reasoning dropped, ids omitted, Gemini sentinel, ids consistent" || bad "cross-provider conversion"
import json, sys
reqs = [json.loads(l) for l in open(sys.argv[1])]
first = lambda pred: next(r["body"] for r in reqs if pred(r["path"]))
r = first(lambda p: p.endswith("/responses"))
types = [i.get("type") for i in r["input"]]
assert "reasoning" not in types, types
fc = [i for i in r["input"] if i.get("type") == "function_call"][0]
fo = [i for i in r["input"] if i.get("type") == "function_call_output"][0]
assert "id" not in fc and fc["call_id"] == fo["call_id"], (fc, fo)
g = first(lambda p: "GenerateContent" in p)
calls = [p for c in g["contents"] for p in c["parts"] if "functionCall" in p]
assert calls and calls[0]["thoughtSignature"] == "skip_thought_signature_validator"
assert not any(p.get("thought") for c in g["contents"] for p in c["parts"])
c = first(lambda p: p.endswith("/chat/completions"))
msgs = c["messages"]
assert not any("reasoning_content" in m for m in msgs)
tc = [m for m in msgs if m.get("tool_calls")][0]["tool_calls"][0]["id"]
assert [m for m in msgs if m["role"] == "tool"][0]["tool_call_id"] == tc
EOF

section "Providers · tool output that is not UTF-8"
mock u1 <<'EOF'
{"tool":"bash","input":{"command":"printf 'for this model \\267 capped\\n'"}}
{"text":"Done."}
EOF
SCRIPT=u1; out=$(OI_DB="$T/u.db" run "$WA" --yolo -p "dump it" 2>&1); rc=$?
python3 - "$T/u1.rec" "$T/u.db" <<'EOF' && ok "invalid bytes become U+FFFD in the request and the stored result" || bad "invalid bytes in tool output" "$out"
import json, sqlite3, sys
body = open(sys.argv[1], "rb").read().decode().splitlines()[1]
assert "for this model \ufffd capped" in json.loads(body)["messages"][-1]["content"][0]["content"]
p, = sqlite3.connect(sys.argv[2]).execute("select payload from events where kind='tool_result'").fetchone()
assert "for this model \ufffd capped" in json.loads(p)["content"]
EOF
# a session saved by an older oi still holds the raw byte; the stand-in rejects a body that is not UTF-8
python3 - "$T/u.db" <<'EOF'
import sqlite3, sys
db = sqlite3.connect(sys.argv[1])
n = db.execute("update events set payload = cast(replace(cast(payload as blob), x'efbfbd', x'b7') as text) where kind='tool_result'").rowcount
assert n == 1
db.commit()
EOF
: > "$T/fake.log"; rcs=""
for m in fr/gpt-x fg/gem-x fc/chat-x anthropic/claude-opus-5-5; do
  out=$(cd "$WA" && OI_DB="$T/u.db" OI_OFFLINE=1 ANTHROPIC_BASE_URL="http://127.0.0.1:$APORT" ANTHROPIC_API_KEY=sk-test-fake-key-000000 timeout 60 "$OI" --yolo -c -m $m -p "continue on $m" 2>&1); rcs="$rcs$?"
done
check "a session already holding invalid bytes resumes on every wire API" '[ "$rcs" = 0000 ] && [ "$(grep -c "for this model .ufffd capped" "$T/fake.log")" -ge 4 ]' "$rcs $out"

section "Providers · OpenCode Zen free tier, catalog"
: > "$T/fake.log"
out=$(cd "$WA" && env -u OPENCODE_API_KEY OI_DB="$T/z.db" OI_OFFLINE=1 timeout 60 "$OI" --yolo -m opencode/free-x -p "hi" 2>&1)
check "keyless free model uses the public credential" 'grep -q "\"authorization\": \"Bearer public\"" "$T/fake.log"' "$out"
out=$(cd "$WA" && env -u OPENCODE_API_KEY OI_DB="$T/z.db" OI_OFFLINE=1 "$OI" -m opencode/claude-opus-5-5 -p "hi" 2>&1)
check "paid Zen model without a key explains how to fix it" 'grep -q "no credentials for opencode: set OPENCODE_API_KEY" <<<"$out"' "$out"
kill $FAKE 2>/dev/null; unset FAKE_KEY
out=$(OI_OFFLINE=1 "$OI" models opus-5-5 2>&1)
check "oi models lists the built-in snapshot offline" 'grep -q "^anthropic/claude-opus-5-5 *anthropic-messages" <<<"$out" && grep -q "^opencode/claude-opus-5-5" <<<"$out"' "$out"
out=$(OI_OFFLINE=1 "$OI" models gpt-6.3-astra 2>&1)
check "GPT-6.3 Astra is listed offline for OpenAI, Codex and Zen" '[ "$(grep -Ec "^(openai|codex|opencode)/gpt-6[.]3-astra +openai-responses .*audio" <<<"$out")" = 3 ]' "$out"
out=$(OI_OFFLINE=1 "$OI" models deepseek 2>&1)
check "DeepSeek models are built in (chat completions)" 'grep -q "^deepseek/deepseek-flash *openai-completions" <<<"$out" && grep -q "^deepseek/deepseek-v4-pro" <<<"$out"' "$out"
mkdir -p "$T/cache/oi"
cat > "$T/cache/oi/catalog.json" <<'EOF'
{
  "acme":{"api":"openai-completions","base_url":"https://acme.example/v1","env":["ACME_KEY"],"models":{"acme-1":{"name":"Acme One","context":64000,"max_output":4096}}},
  "openai":{"models":{"gpt-cached":{"efforts":["low","high"]}}}
}
EOF
out=$(OI_OFFLINE=1 "$OI" -m openai/gpt-cached --effort high doctor 2>&1)
check "new model on a built-in provider uses cached capabilities" 'grep -q "openai/gpt-cached · openai-responses · effort high" <<<"$out"' "$out"
out=$(OI_OFFLINE=1 "$OI" -m acme/acme-1 doctor 2>&1)
check "catalog cache merged (provider, URL, API)" 'grep -q "acme/acme-1 · openai-completions" <<<"$out" && grep -q "https://acme.example/v1" <<<"$out"' "$out"
out=$(OI_OFFLINE=1 "$OI" -m nope/x doctor 2>&1)
check "unknown model is a clear error" 'grep -q "unknown model \"nope/x\"" <<<"$out"' "$out"

section "M1 · event tree: rewind, branch, resume"
log=$(cd "$W" && "$OI" log)
ev=$(awk '/tool_result write →/ {print $2; exit}' <<<"$log")
check "rewind to an earlier event" '(cd "$W" && "$OI" rewind "$ev" >/dev/null)'
mock s2 <<'EOF'
{"text":"Branch B."}
EOF
SCRIPT=s2; out=$(run "$W" -c --yolo -p "new direction" 2>&1)
log=$(cd "$W" && "$OI" log)
check "old branch kept (○), new branch on head (◉)" 'grep -q "○" <<<"$log" && grep -q "◉.*Branch B" <<<"$log"'
python3 - "$T/s2.rec" <<'EOF' && ok "branch context = prefix + new message" || bad "branch context"
import json,sys
m=json.loads(open(sys.argv[1]).readline())["messages"]
assert [x["role"] for x in m]==["user","assistant","user"], m
assert [b["type"] for b in m[2]["content"]]==["tool_result","text"]
EOF

section "M1 · another program has the session database open"
# An oi from before 0.2.0, or any SQLite viewer, holds a shared lock for as long as it is open
mock lk <<'EOF'
{"text":"Saved."}
EOF
cat > "$T/hold.py" <<'EOF'
import sqlite3, subprocess, sys
db = sqlite3.connect(sys.argv[1])
count = lambda: db.execute("select count(*) from sessions").fetchone()[0]
before = count()
out = subprocess.run(sys.argv[2:], capture_output=True, text=True, timeout=30)
assert "Saved." in out.stdout and "database busy" not in out.stderr, out.stdout + out.stderr
assert count() == before + 1, "the open connection does not see the new session"
assert db.execute("pragma integrity_check").fetchone()[0] == "ok"
EOF
out=$(cd "$W" && OI_MOCK_SCRIPT="$T/lk.jsonl" python3 "$T/hold.py" "$OI_DB" "$OI" -p hello 2>&1); rc=$?
check "a message is sent and saved while it stays open" '[ $rc -eq 0 ]' "$out"

section "M1 · checkpoints"
sid=$(cd "$W" && "$OI" sessions | awk 'NR==1{print $1}')
(cd "$W" && "$OI" checkpoint export "$sid" "$T/cp.json" 2>/dev/null)
check "checkpoint has no secrets" '! grep -q "supersecret-e2e-value" "$T/cp.json"'
out=$(cd "$W" && OI_DB="$T/other.db" "$OI" checkpoint import "$T/cp.json")
check "import into a fresh store" 'grep -q "imported $sid" <<<"$out"'
check "imported tree identical" '[ "$(cd "$W" && OI_DB="$T/other.db" "$OI" log "$sid")" = "$(cd "$W" && "$OI" log "$sid")" ]'

# ---------------------------------------------------------------------------
section "M2 · plugins, hooks, Codemode, tool_search"
W="$T/w2"; mkdir -p "$W/.oi"; printf 'alpha beta\ngamma\n' > "$W/notes.txt"
echo '{"codemode_timeout_ms": 1500}' > "$W/.oi/config.json"
mock s3 <<'EOF'
{"tool":"tool_search","input":{"query":"count words"}}
{"tool":"word_count","input":{"text":"one two three four"}}
{"tools":[{"name":"bash","input":{"command":"rm -rf /tmp/nothing"}},{"name":"git_branch","input":{}}]}
{"tool":"codemode","input":{"code":"const t = await tools.read({path: 'notes.txt'});\nconst w = await tools.bash({command: 'wc -w < notes.txt'});\nlet denied; try { await tools.bash({command: 'rm -rf x'}) } catch (e) { denied = e.message }\nreturn { lines: t.trim().split('\\n').length, words: parseInt(w), denied };"}}
{"tool":"codemode","input":{"code":"const a = []; while (true) a.push(new Array(100000).fill(1.5));"}}
{"tool":"codemode","input":{"code":"while (true) {}"}}
{"tool":"codemode","input":{"code":"await new Promise(() => {}); return 1"}}
{"text":"All checks done."}
EOF
SCRIPT=s3; out=$(run "$W" --yolo --plugin "$ROOT/tests/fixtures/plugins/policy.js" -p "checks" 2>&1); rc=$?
check "turn completes" '[ $rc -eq 0 ] && grep -q "All checks done" <<<"$out"' "$out"
check "deferred tool hidden on turn 1" 'python3 -c "import json,sys; sys.exit(\"word_count\" in [t[\"name\"] for t in json.loads(open(\"$T/s3.rec\").readline())[\"tools\"]])"'
check "codemode tool schema reflects configured limits" 'python3 -c "import json,sys; d=[t[\"description\"] for t in json.loads(open(\"$T/s3.rec\").readline())[\"tools\"] if t[\"name\"]==\"codemode\"][0]; sys.exit(0 if \"64 MB, 1.5s\" in d else 1)"'
check "tool_search activates it for the next turn" 'sed -n 2p "$T/s3.rec" | grep -q "\"name\":\"word_count\""'
check "plugin tool runs" 'grep -q "4 words" <<<"$out"'
check "plugin prompt section in system prompt" 'head -1 "$T/s3.rec" | grep -q "House style"'
check "before_tool policy blocks the loop" 'grep -q "blocked by hook policy: rm -rf" <<<"$out"'
check "plugin tool calls gated bash" 'grep -q "git rev-parse" <<<"$out"'
check "Codemode chains calls; policy applies inside" 'grep -q "\"lines\":2,\"words\":3,\"denied\":\"permission denied: blocked by hook policy" <<<"$out"'
check "Codemode heap cap (OOM caught)" 'grep -q "out of memory" <<<"$out"'
check "Codemode CPU loop interrupted" 'grep -q "interrupted: deadline exceeded" <<<"$out"'
check "Codemode wall-clock deadline" 'grep -q "timed out after 1500 ms" <<<"$out"'
log=$(cd "$W" && "$OI" log)
check "inner calls + activations are events" 'grep -q "tools_activated" <<<"$log" && grep -q "inner_tool_call" <<<"$log" && grep -q plugin_load <<<"$log"'

section "Prompt caching · stable prefix across a session"
python3 - "$T/s1.rec" "$T/s3.rec" <<'EOF' && ok "tools + system byte-identical; every request extends the previous one (incl. tool_search activation)" || bad "prefix stability"
import json, sys
for rec in sys.argv[1:]:
    reqs = [json.loads(l) for l in open(rec)]
    for prev, cur in zip(reqs, reqs[1:]):
        assert json.dumps(prev["tools"]) == json.dumps(cur["tools"]), f"{rec}: tools changed mid-session"
        assert prev["system"] == cur["system"], f"{rec}: system prompt changed"
        pm, cm = prev["messages"], cur["messages"]
        assert cm[:len(pm)] == pm, f"{rec}: history rewritten between requests"
        assert prev["system"][0]["cache_control"] == {"type": "ephemeral"} and cur["cache_control"] == {"type": "ephemeral"}
r = [json.loads(l) for l in open(sys.argv[2])]
assert "word_count" not in [t["name"] for t in r[-1]["tools"]], "activation must not touch tools[]"
adds = [b for m in r[-1]["messages"] if m["role"] == "system" for b in m["content"]]
assert adds and adds[0]["type"] == "tool_addition" and adds[0]["tool"]["definition"]["name"] == "word_count", adds
EOF
W="$T/wc"; mkdir -p "$W/.oi"; echo '{"compact_threshold": 50}' > "$W/.oi/config.json"
mock sc <<'EOF'
{"tool":"bash","input":{"command":"echo one"}}
{"text":"SUMMARY: ran echo one."}
{"text":"Done after compaction."}
EOF
SCRIPT=sc; out=$(run "$W" --yolo -p "go" 2>&1)
python3 - "$T/sc.rec" <<'EOF' && ok "compaction request reuses the loop's cached prefix" || bad "compaction prefix" "$out"
import json, sys
loop, compact, after = [json.loads(l) for l in open(sys.argv[1])]
assert compact["system"] == loop["system"] and compact["tools"] == loop["tools"]
assert compact["messages"][:len(loop["messages"])] == loop["messages"]
assert "Summarize this conversation" in json.dumps(compact["messages"][-1])
assert "SUMMARY: ran echo one." in json.dumps(after["messages"][0])
EOF

section "Loop · context budget, overflow, output limits, tool ordering"
# a model with a small window: compaction follows the window, and a history
# too large to resend is summarized from a condensed transcript
W="$T/wctx"; mkdir -p "$W/.oi"
cat > "$W/.oi/config.json" <<'EOF'
{"titles": false, "providers": {"fx": {"api": "anthropic-messages", "base_url": "http://127.0.0.1:9", "models": {"tiny": {"context": 12000, "max_output": 4000}}}}}
EOF
mock cw <<'EOF'
{"tool":"bash","input":{"command":"seq 1 6000"}}
{"text":"SUMMARY: listed numbers."}
{"text":"Done in a small window."}
EOF
SCRIPT=cw; out=$(run "$W" --yolo -m fx/tiny -p "count to six thousand" 2>&1); rc=$?
python3 - "$T/cw.rec" <<'EOF' && ok "compaction follows the model's context window (condensed transcript)" || bad "window compaction" "$out"
import json, sys
loop, compact, after = [json.loads(l) for l in open(sys.argv[1])]
assert "tools" not in compact or compact["tools"] == [], "a condensed summary request has no tools"
text = compact["messages"][0]["content"][0]["text"]
assert text.startswith("<transcript>") and "[tool call bash]" in text and "count to six thousand" in text, text[:300]
assert "Summarize this conversation" in text
assert len(text) < 12000, "tool output is cut in the transcript"
first = json.dumps(after["messages"][0])
assert "SUMMARY: listed numbers." in first and "<earlier-user-messages>" in first and "count to six thousand" in first, first[:400]
EOF
check "the turn finishes after a window compaction" '[ $rc -eq 0 ] && grep -q "Done in a small window." <<<"$out" && grep -q "compacting context" <<<"$out"' "$out"

# the provider refuses the request as too long: compact, then retry
W="$T/wovf"; mkdir -p "$W"
mock ov <<'EOF'
{"tool":"write","input":{"path":"notes.txt","content":"x\n"}}
{"tool":"bash","input":{"command":"echo checked"}}
{"error":"prompt is too long: 210012 tokens > 200000 maximum","status":400}
{"text":"SUMMARY: wrote notes."}
{"text":"Recovered after overflow."}
EOF
SCRIPT=ov; out=$(run "$W" --yolo -p "write notes" 2>&1); rc=$?
check "context overflow: compacted and retried" '[ $rc -eq 0 ] && grep -q "compacting and retrying" <<<"$out" && grep -q "Recovered after overflow." <<<"$out"' "$out"
python3 - "$T/ov.rec" <<'EOF' && ok "overflow summary is condensed; files changed are carried" || bad "overflow summary" "$out"
import json, sys
r = [json.loads(l) for l in open(sys.argv[1])]
assert len(r) == 5, len(r)
assert r[3]["messages"][0]["content"][0]["text"].startswith("<transcript>")
first = json.dumps(r[4]["messages"][0])
assert "SUMMARY: wrote notes." in first and "<files-modified>" in first and "notes.txt" in first, first[:500]
EOF

# default max_tokens uses the model's max_output (128000 on Opus 5.5);
# an explicit smaller cap is raised to max_output after a cut-off
W="$T/wcut"; mkdir -p "$W/.oi"
mock ct0 <<'EOF'
{"text":"ok"}
EOF
SCRIPT=ct0; out=$(run "$W" --yolo -p "hi" 2>&1)
python3 - "$T/ct0.rec" <<'EOF' && ok "max_tokens: defaults to the model's max_output and exposes limits in <env>" || bad "default max_tokens / env limits" "$out"
import json, sys
r = json.loads(open(sys.argv[1]).readline())
assert r["max_tokens"] == 128000, r["max_tokens"]
sys_text = r["system"][0]["text"]
assert "limits: max_steps=200" in sys_text, sys_text
bash_tool = [t for t in r["tools"] if t["name"] == "bash"][0]
assert "default 120000, max 1800000" in bash_tool["input_schema"]["properties"]["timeout_ms"]["description"], bash_tool
EOF
echo '{"max_tokens":32000,"max_steps":3,"budget_usd":1.5}' > "$W/.oi/config.json"
mock ct <<'EOF'
{"text":"The first half of the answer","stop_reason":"max_tokens"}
{"tool":"write","input":{"path":"big.txt","content":"partial"},"stop_reason":"max_tokens"}
{"text":"and the rest."}
EOF
SCRIPT=ct; out=$(run "$W" --yolo -p "explain" 2>&1); rc=$?
python3 - "$T/ct.rec" <<'EOF' && ok "max_tokens: continued with a raised limit; step warning sent before limit" || bad "max_tokens continuation" "$out"
import json, sys
r = [json.loads(l) for l in open(sys.argv[1])]
assert r[0]["max_tokens"] == 32000 and r[1]["max_tokens"] == 128000, [x["max_tokens"] for x in r]
sys_text = r[0]["system"][0]["text"]
assert "limits: max_steps=3, budget=$1.50" in sys_text, sys_text
assert "Continue exactly where it stopped" in json.dumps(r[1]["messages"][-1])
last = json.dumps(r[2]["messages"][-1])
assert "not executed: the response reached the output token limit" in last and "Re-issue them in smaller steps" in last, last[:600]
assert "Step 3 of 3 (1 remaining including this step" in last, last
EOF
check "max_tokens: the cut write never ran" '[ $rc -eq 0 ] && [ ! -e "$W/big.txt" ] && grep -q "and the rest." <<<"$out"' "$out"
rm -f "$W/.oi/config.json"

# three cut-offs in a row stop the turn
mock c3 <<'EOF'
{"text":"a","stop_reason":"max_tokens"}
{"text":"b","stop_reason":"max_tokens"}
{"text":"c","stop_reason":"max_tokens"}
{"text":"never"}
EOF
SCRIPT=c3; out=$(run "$W" --yolo -p "go" 2>&1)
check "max_tokens: three cut-offs in a row end the turn" 'grep -q "max_tokens" <<<"$out" && ! grep -q "never" <<<"$out" && [ "$(wc -l < "$T/c3.rec")" -eq 3 ]' "$out"

# an empty answer gets one nudge
mock em <<'EOF'
{"content":[]}
{"text":"Here is the answer."}
EOF
SCRIPT=em; out=$(run "$W" --yolo -p "go" 2>&1)
check "an empty response is nudged once" 'grep -q "Here is the answer." <<<"$out" && grep -q "Your last response was empty" "$T/em.rec"' "$out"

# two edits of one file in one response run one after the other
W="$T/word"; mkdir -p "$W"; printf 'alpha\nbeta\ngamma\n' > "$W/f.txt"
mock or <<'EOF'
{"tools":[{"name":"edit","input":{"path":"f.txt","old_string":"alpha","new_string":"ALPHA"}},{"name":"edit","input":{"path":"f.txt","old_string":"beta","new_string":"BETA"}},{"name":"read","input":{"path":"f.txt"}},{"name":"edit","input":{"path":"f.txt","old_string":"gamma","new_string":"GAMMA"}}]}
{"text":"Edited."}
EOF
SCRIPT=or; out=$(run "$W" --yolo -p "edit" 2>&1)
check "edits of the same file in one response all apply" '[ "$(cat "$W/f.txt")" = "$(printf "ALPHA\nBETA\nGAMMA")" ]' "$out$(cat "$W/f.txt")"
python3 - "$T/or.rec" <<'EOF' && ok "a read between two writes sees the first and not the second" || bad "read ordering"
import json, sys
r = [json.loads(l) for l in open(sys.argv[1])]
res = [b["content"] for b in r[1]["messages"][-1]["content"] if b["type"] == "tool_result"]
assert "ALPHA" in res[2] and "BETA" in res[2] and "GAMMA" not in res[2], res[2]
EOF

# the same failing call: a warning, then the turn stops
mock rf <<'EOF'
{"tool":"bash","input":{"command":"exit 3"}}
{"tool":"bash","input":{"command":"exit 3"}}
{"tool":"bash","input":{"command":"exit 3"}}
{"tool":"bash","input":{"command":"exit 3"}}
{"text":"never reached"}
EOF
SCRIPT=rf; out=$(run "$W" --yolo -p "go" 2>&1)
check "a repeated failing call is called out, then stops the turn" 'grep -q "This exact call (same tool, same input) has now failed 2 times" "$T/rf.rec" && grep -q "failed 4 times this turn; stopping" <<<"$out" && grep -q "kept failing unchanged" <<<"$out" && ! grep -q "never reached" <<<"$out"' "$out"

# output too long for the context: saved whole, previewed
mock sp <<'EOF'
{"tool":"bash","input":{"command":"seq 1 30000"}}
{"text":"Seen."}
EOF
SCRIPT=sp; out=$(run "$W" --yolo -p "count" 2>&1)
python3 - "$T/sp.rec" "$T/data/oi/tool-output" <<'EOF' && ok "long output: saved to a file, the model gets its start, end and path" || bad "tool output spill" "$out"
import json, sys, glob, os
r = [json.loads(l) for l in open(sys.argv[1])]
res = [b["content"] for b in r[1]["messages"][-1]["content"] if b["type"] == "tool_result"][0]
assert len(res) < 20000, len(res)
assert "\n1\n" in res and "30000\n[exit code 0]" in res and "lines (" in res and "not shown" in res, res[-400:]
path = res.split("The full output is saved at ")[1].split(";")[0]
assert path.startswith(sys.argv[2]) and os.path.exists(path), path
data = open(path).read()
assert data.splitlines()[0] == "1" and "30000" in data and data.count("\n") >= 30000
note_at, frame_end = res.index("[oi] The output above"), res.index("</untrusted-data>")
assert note_at > frame_end, "the note sits outside the taint frame"
EOF

section "M2 · MCP (lazy, sandboxed, keychain/env refs only)"
W="$T/w3"; mkdir -p "$W/.oi"
cat > "$W/.oi/mcp.json" <<EOF
{"servers": {"echo": {"command": "python3", "args": ["-I", "$ROOT/tests/fixtures/mcp_echo.py"], "env": {"ECHO_API_TOKEN": {"env": "E2E_ECHO_TOKEN"}}}}}
EOF
mock s4 <<'EOF'
{"tool":"tool_search","input":{"query":"echo"}}
{"tools":[{"name":"mcp__echo__echo","input":{"msg":"hi"}},{"name":"mcp__echo__whoami","input":{}},{"name":"mcp__echo__write_home","input":{}}]}
{"tool":"codemode","input":{"code":"return await tools.mcp__echo__echo({msg: 'from codemode'})"}}
{"text":"done"}
EOF
SCRIPT=s4; out=$(E2E_ECHO_TOKEN=tok-e2e-0123456789 run "$W" --yolo --sandbox on -p "mcp" 2>&1)
check "catalog discovered via tool_search" 'grep -q "mcp__echo__whoami" <<<"$out"'
check "MCP call works" 'grep -q "echo: hi" <<<"$out"'
check "injected credential redacted" 'grep -q "token is \[REDACTED:E2E_ECHO_TOKEN\]" <<<"$out"'
check "MCP server sandboxed" 'grep -Eq "blocked: \[Errno (1|13)\]" <<<"$out" && [ ! -e "$HOME/oi-mcp-escape.txt" ]'
check "MCP from Codemode" 'grep -q "→ \"echo: from codemode\"" <<<"$out"'
check "catalog cached in SQLite" '[ "$(sqlite3 "$OI_DB" "select count(*) from mcp_catalog where server='"'"'echo'"'"'")" = 4 ]'
echo '{"servers":{"bad":{"command":"x","env":{"GITHUB_TOKEN":"ghp_abcdefghijklmnopqrstuvwxyz0123"}}}}' > "$W/.oi/mcp.json"
out=$(SCRIPT=s4 run "$W" --yolo -p x 2>&1); rc=$?
check "plaintext token in mcp.json rejected" '[ $rc -ne 0 ] && grep -q "plaintext credential" <<<"$out"' "$out"

# ---------------------------------------------------------------------------
section "M2 · secrets without an OS keychain (fallback file)"
# a machine with no secret service: the keychain helpers exist but fail
NOKC="$T/nokc"; mkdir -p "$NOKC"
for tool in secret-tool security; do printf '#!/bin/sh\nexit 1\n' > "$NOKC/$tool"; chmod +x "$NOKC/$tool"; done
FB="$XDG_DATA_HOME/oi/secrets.json"
out=$(printf 'fb-secret-value-0123\n' | PATH="$NOKC:$PATH" timeout 30 "$OI" secret set e2e-fallback 2>&1); rc=$?
check "oi secret set falls back to a file" '[ $rc -eq 0 ] && grep -qF "stored e2e-fallback in $FB" <<<"$out" && grep -q "fb-secret-value-0123" "$FB"' "$out"
check "fallback file is private" '[ "$(perm "$FB")" = 600 ]'
W="$T/w3b"; mkdir -p "$W/.oi"
cat > "$W/.oi/mcp.json" <<EOF
{"servers": {"echo": {"command": "python3", "args": ["-I", "$ROOT/tests/fixtures/mcp_echo.py"], "env": {"ECHO_API_TOKEN": {"keychain": "e2e-fallback"}}}}}
EOF
mock s4b <<EOF
{"tools":[{"name":"mcp__echo__whoami","input":{}},{"name":"read","input":{"path":"$FB"}}]}
{"text":"done"}
EOF
SCRIPT=s4b; out=$(PATH="$NOKC:$PATH" run "$W" --yolo -p "mcp" 2>&1)
check "a keychain ref reads the fallback file" 'grep -q "token is \[REDACTED:" <<<"$out" && ! grep -q "fb-secret-value-0123" "$T/s4b.rec"' "$out"
check "tools cannot read the fallback file" 'grep -qF "reading $FB is blocked by policy (credential store)" <<<"$out"' "$out"
rm -f "$FB"

section "Protected files behind symlinks"
L=$(cd "$T" && pwd -P)/links; mkdir -p "$L"/{w,tmp,real/.ssh,real/.local/share/oi,real/private,real/Downloads,dots/ssh,dots/private,linked/.aws,linked/.config/oi,loop/work}
for f in real/.ssh/cfg real/.local/share/oi/secrets.json real/private/p dots/ssh/cfg dots/aws dots/private/p; do echo SEKRIT > "$L/$f"; done
ln -s "$L/real" "$L/home"; ln -s "$L/dots/ssh" "$L/linked/.ssh"; ln -s "$L/dots/aws" "$L/linked/.aws/credentials"
ln -s "$L/dots/private" "$L/linked/private"; ln -s "$L/linked/.ssh" "$L/w/lnk"; ln -s "$L/loop" "$L/loop/.docker"
mkdir -p "$L/real/.config/oi"; echo '{"permissions":{"deny":["read(~/private/**)"]}}' | tee "$L/real/.config/oi/config.json" > "$L/linked/.config/oi/config.json"
# linked_call <home> <tool> <input>: runs one tool call; prints what the model got back, and the UI output
linked_call() { printf '{"tool":"%s","input":%s}\n{"text":"Done."}\n' "$2" "$3" > "$T/sl.jsonl"; rm -f "$T/sl.rec"
  (cd "$L/w" && env -u XDG_DATA_HOME -u XDG_CONFIG_HOME HOME="$L/$1" TMPDIR="$L/tmp" OI_DB="$T/sl.db" OI_MOCK_SCRIPT="$T/sl.jsonl" OI_MOCK_RECORD="$T/sl.rec" timeout 60 "$OI" $([ "${4:-}" = ask ] || echo --yolo) -p go 2>&1); tail -1 "$T/sl.rec"; }
hidden() { out=$(linked_call "$2" "$3" "$4"); check "$1" '! grep -q "SEKRIT\|lnk/cfg" <<<"$out" && grep -q "blocked by policy\|denied by\|No files found\|No matches\|withheld\|skipped" <<<"$out"' "$out"; }
unwritten() { target="$L/$5"; out=$(linked_call "$2" "$3" "$4"); check "$1" '[ ! -e "$target" ] && grep -q "blocked by policy\|would cover" <<<"$out"' "$out"; }
hidden "credentials, HOME is a symlink" home read '{"path":"~/.ssh/cfg"}'
hidden "credentials, ~/.ssh is a symlink" linked read '{"path":"~/.ssh/cfg"}'
hidden "credentials, by the name ~/.ssh leads to" linked read "{\"path\":\"$L/dots/ssh/cfg\"}"
hidden "a linked file inside ~/.aws" linked read "{\"path\":\"$L/dots/aws\"}"
hidden "oi's own secrets file, HOME is a symlink" home read '{"path":"~/.local/share/oi/secrets.json"}'
hidden "grep in ~/.ssh, HOME is a symlink" home grep '{"pattern":"SEKRI","path":"~/.ssh","output_mode":"content"}'
hidden "glob through a link to ~/.ssh" linked glob '{"pattern":"lnk/*"}'
hidden "deny rule, HOME is a symlink" home read '{"path":"~/private/p"}'
hidden "deny rule on a symlink, by the name it leads to" linked read "{\"path\":\"$L/dots/private/p\"}"
unwritten "write to ~/.ssh, HOME is a symlink" home write '{"path":"~/.ssh/new","content":"x"}' real/.ssh/new
unwritten "write to ~/.ssh, ~/.ssh is a symlink" linked write '{"path":"~/.ssh/new","content":"x"}' dots/ssh/new
unwritten "bash write_paths on ~/.ssh, HOME is a symlink" home bash '{"command":"echo x > ~/.ssh/new","write_paths":["~/.ssh"]}' real/.ssh/new
ln "$L/real/.ssh/cfg" "$L/w/twin"
hidden "a hard link to a credential file" home read '{"path":"twin"}'
hidden "grep over a hard link to a credential file" home grep '{"pattern":"SEKRI","output_mode":"content"}'
out=$(linked_call home write '{"path":"twin","content":"x"}'); check "write to a hard link of a credential file" 'grep -q SEKRIT "$L/real/.ssh/cfg" && grep -q "blocked by policy" <<<"$out"' "$out"
rm -f "$L/w/twin"
mkdir -p "$L/real/.ssh/1/2/3/4/5/6"; echo SEKRIT > "$L/real/.ssh/1/2/3/4/5/6/key"; ln "$L/real/.ssh/1/2/3/4/5/6/key" "$L/w/twin"
hidden "a hard link to a key many folders deep" home read '{"path":"twin"}'
rm -rf "$L/w/twin" "$L/real/.ssh/1"
mkdir -p "$L/real/.ssh/many" "$L/real/.kube"; (cd "$L/real/.ssh/many" && seq 2100 | xargs touch)
echo SEKRIT > "$L/real/.kube/token"; ln "$L/real/.kube/token" "$L/w/twin"
hidden "a hard link to a credential file, with a crowded ~/.ssh" home read '{"path":"twin"}'
ln -f "$L/real/.ssh/cfg" "$L/w/twin"
hidden "a hard link to a key in a crowded ~/.ssh" home read '{"path":"twin"}'
(cd "$L/real/.ssh/many" && seq 20100 | xargs touch)
hidden "a hard link to a key, with more files in ~/.ssh than oi looks at" home read '{"path":"twin"}'
rm -rf "$L/w/twin" "$L/real/.ssh/many" "$L/real/.kube"
linked_call loop write '{"path":"~/work/a","content":"x"}' > /dev/null
check "a credential directory linked to HOME does not lock HOME" '[ -s "$L/loop/work/a" ]'
echo '{"permission_mode":"ask","permissions":{"allow":["edit(~/Downloads/**)","edit(build/**)"]}}' > "$L/real/.config/oi/config.json"
out=$(linked_call home write '{"path":"~/Downloads/a","content":"x"}' ask)
ln -s "$L/loop/work" "$L/w/build"; out2=$(linked_call home write '{"path":"build/x","content":"x"}' ask)
check "an allow rule on ~ works when HOME is a symlink" '[ -s "$L/real/Downloads/a" ]' "$out"
check "a symlink in the repository does not widen an allow rule" '[ ! -e "$L/loop/work/x" ]' "$out2"

# ---------------------------------------------------------------------------
section "M3 · ACP over stdio"
W="$T/w4"; mkdir -p "$W"
mock s5 <<'EOF'
{"text":"Writing it.","tool":"write","input":{"path":"acp.txt","content":"from acp\n"}}
{"agent":"title","text":"**Title:** \"Write acp.txt.\"\n"}
{"text":"Done."}
{"tool":"agent","input":{"description":"read the file","task":"Read acp.txt and report its content.","type":"explore"}}
{"agent":"explore","tool":"read","input":{"path":"acp.txt"}}
{"agent":"explore","text":"acp.txt contains: from acp"}
{"text":"The explorer says acp.txt contains from acp."}
EOF
out=$(OI_MOCK_SCRIPT="$T/s5.jsonl" timeout 30 python3 "$ROOT/tests/acp_client.py" "$OI" "$W" 2>&1)
check "v2 negotiation (v0 refused with -32022)" 'grep -q "before initialize: -32600" <<<"$out" && grep -q "v0 initialize: -32022 {.requested.: 0, .supported.: \[1, 2\]}" <<<"$out" && grep -q "initialize: 2 oi True" <<<"$out"' "$out"
check "prompt -> messageId, running -> idle" 'grep -q "messageId: True | states: \[.running., .requires_action., .running., .idle.\] | stop: end_turn" <<<"$out" && grep -q "user_message: True" <<<"$out"' "$out"
check "session/request_permission round-trip" 'grep -q "permission asked: write acp.txt | subject: tool_call" <<<"$out" && [ -f "$W/acp.txt" ]'
check "tool_call_update lifecycle" "grep -q \"tool statuses: \\['in_progress', 'completed'\\]\" <<<\"\$out\""
check "usage_update with cost" 'grep -q "usage: \[True\]" <<<"$out"'
check "session_info_update: first line, then the generated title" "grep -q \"titles: \\['write a file', 'Write acp.txt'\\]\" <<<\"\$out\" && grep -q \"listed title: \\['Write acp.txt'\\]\" <<<\"\$out\"" "$out"
check "idempotencyKey retry is not inserted twice" 'grep -q "idempotent retry: True" <<<"$out"'
check "sub-agent is a child session (announced first, linked)" 'grep -q "subagent announced first: True" <<<"$out" && grep -q "parent links child: True" <<<"$out" && grep -q "child updates: .*tool_call_update" <<<"$out"' "$out"
check "a child session refuses prompts" 'grep -q "prompt to child: -32602" <<<"$out"'
check "resume with replay, unknown session -32002" 'grep -q "replayed: \[.user_message., .agent_message., .tool_call_update.\] complete: True" <<<"$out" && grep -q "resume unknown: -32002" <<<"$out" && grep -q "list: True" <<<"$out"' "$out"
check "config options switch and validate" 'grep -q "set model: openai/gpt-6.2-sol" <<<"$out" && grep -q "set model bad: -32602" <<<"$out" && grep -q "unknown method error: -32601" <<<"$out"' "$out"

W="$T/w4m"; mkdir -p "$W"
mock s5m <<'EOF'
{"tools":[{"name":"mcp__echo__echo","input":{"msg":"hi-acp"}},{"name":"mcp__echo__whoami","input":{}},{"name":"mcp__web-tools__whoami","input":{}},{"name":"mcp__echo__where","input":{}}]}
{"text":"Done."}
{"tools":[{"name":"mcp__echo__echo","input":{"msg":"from another session"}},{"name":"mcp__local__where","input":{}}]}
{"text":"It is not there."}
{"tools":[{"name":"mcp__local__where","input":{}},{"name":"read","input":{"path":"here.txt"}}]}
{"text":"Here."}
EOF
out=$(OI_MOCK_SCRIPT="$T/s5m.jsonl" OI_MOCK_RECORD="$T/s5m.rec" timeout 30 python3 "$ROOT/tests/acp_mcp.py" "$OI" "$W" "$ROOT" "$T/s5m.rec" 2>&1)
check "initialize advertises stdio and http MCP servers" 'grep -q "mcp capability: {.stdio.: {}, .http.: {}}" <<<"$out"' "$out"
check "mcpServers: stdio and http tools run, credentials redacted" 'grep -q "echo: hi-acp" <<<"$out" && grep -q "stdio env redacted: True" <<<"$out" && grep -q "http header redacted: True" <<<"$out"' "$out"
check "mcpServers credentials stay out of updates and model context" 'grep -q "secrets leaked: False" <<<"$out"' "$out"
check "mcpServers reused by a second session and a resume" 'grep -q "second session: True | resume: True" <<<"$out"' "$out"
check "mcpServers: stdio runs in the session cwd" 'grep -q "stdio runs in the session cwd: True" <<<"$out"' "$out"
check "mcpServers stay with the session that was given them" 'grep -q "other session sees echo: False" <<<"$out"' "$out"
check "a session's tools run in its own cwd, not oi's" 'grep -q "tools run in the session cwd: True" <<<"$out"' "$out"
check "a session uses its own project's mcp.json, run there" 'grep -q "project mcp.json: True" <<<"$out" && grep -q "other session sees another project.s mcp.json: False" <<<"$out"' "$out"
check "an ACP server no session uses is stopped (replaced, closed)" 'grep -q "echo running: True" <<<"$out" && grep -q "unused server stopped: True" <<<"$out" && grep -q "v1 echo running: True" <<<"$out" && grep -q "v1 close stops it: True" <<<"$out"' "$out"
check "bad mcpServers rejected with -32602" 'grep -q "rejected: \[-32602, -32602, -32602, -32602, -32602\]" <<<"$out"' "$out"
check "v1 mcpServers: untyped stdio and http tools run, redacted" 'grep -q "v1 mcp capability: {.http.: True, .sse.: False}" <<<"$out" && grep -q "v1 tools: end_turn True True" <<<"$out" && grep -q "v1 load reuses: True | v1 sse rejected: -32602" <<<"$out" && grep -q "v1 secrets leaked: False" <<<"$out"' "$out"

section "M3 · ACP v1 over stdio"
W="$T/w4v1"; mkdir -p "$W"
# the slow step carries a tool call: the cancel is seen before it runs
mock s5v1 <<'EOF'
{"text":"Writing it.","tool":"write","input":{"path":"acp.txt","content":"from acp\n"}}
{"agent":"title","text":"**Title:** \"Write acp.txt.\"\n"}
{"text":"Done."}
{"tool":"agent","input":{"description":"read the file","task":"Read acp.txt and report its content.","type":"explore"}}
{"agent":"explore","tool":"read","input":{"path":"acp.txt"}}
{"agent":"explore","text":"acp.txt contains: from acp"}
{"text":"The explorer says acp.txt contains from acp."}
{"text":"Reading slowly.","tool":"read","input":{"path":"acp.txt"},"delay_ms":5000}
{"text":"never"}
EOF
mock s5v1b <<'EOF'
{"tool":"agent","input":{"description":"read the file","task":"Read acp.txt and report its content.","type":"explore"}}
{"agent":"explore","tool":"read","input":{"path":"acp.txt"}}
{"agent":"explore","text":"acp.txt contains: from acp"}
{"text":"The explorer says acp.txt contains from acp."}
EOF
out=$(OI_MOCK_SCRIPT="$T/s5v1.jsonl" timeout 30 python3 "$ROOT/tests/acp_v1_client.py" "$OI" "$W" "$T/s5v1b.jsonl" 2>&1)
check "v1 negotiation (capabilities, authMethods, authenticate)" 'grep -q "v0 initialize: -32022" <<<"$out" && grep -q "initialize: 1 oi True True \[.close., .list., .resume.\] \[(.oi., None)\]" <<<"$out" && grep -q "authenticate: {} | bad: -32602 -32602 -32602" <<<"$out" && grep -q "terminal authMethods: \[(.oi., None, None, False), (.login-codex., .terminal., \[.login., .codex.\], False), (.login-grok., .terminal., \[.login., .grok.\], False)\]" <<<"$out" && grep -q "registry authMethods: \[(.oi., None, None), (.login-codex., .terminal., \[.login., .codex.\]), (.login-grok., .terminal., \[.login., .grok.\])\]" <<<"$out"' "$out"
check "v1 session/new: config options by id, modes, commands update" 'grep -q "config options: \[.model., .mode., .effort., .fast.\] | mode: " <<<"$out" && grep -q "commands update: True" <<<"$out"' "$out"
check "v1 prompt answers its stop reason, no v2-only updates" 'grep -q "stopReason: end_turn" <<<"$out" && grep -q "updates: \[.agent_message_chunk., .config_option_update., .session_info_update., .tool_call., .tool_call_update., .usage_update.\]" <<<"$out" && grep -q "no state_update: True" <<<"$out"' "$out"
check "v1 permission names a pending tool_call" 'grep -q "tool lifecycle: \[(.tool_call., .pending.), (.tool_call_update., .in_progress.), (.tool_call_update., .completed.)\]" <<<"$out" && grep -q "permission names an announced call: True | title: write acp.txt" <<<"$out" && [ -f "$W/acp.txt" ]' "$out"
check "v1 without subagents: the child stays out of view" 'grep -q "only the parent session: True | no subagent_update: True" <<<"$out" && grep -q "no session content: True" <<<"$out"' "$out"
check "v1 session/load replays chunks, then answers" 'grep -q "load replayed: \[.user_message_chunk., .agent_message_chunk., .tool_call., .tool_call_update.\] | result: \[.configOptions., .modes.\]" <<<"$out" && grep -q "replay chunk content is a block: True" <<<"$out" && grep -q "load unknown: -32002" <<<"$out" && grep -q "resume: \[.configOptions., .modes.\]" <<<"$out"' "$out"
check "v1 modes and config options stay in step" 'grep -q "set_mode: {} \[.read-only.\]" <<<"$out" && grep -q "set_mode bad: -32602" <<<"$out" && grep -q "mode via config option: \[.ask.\] \[.ask.\]" <<<"$out" && grep -q "set model: openai/gpt-6.2-sol" <<<"$out"' "$out"
check "v1 session/cancel answers the prompt with cancelled" 'grep -q "cancelled: cancelled" <<<"$out" && grep -q "unknown method error: -32601" <<<"$out"' "$out"
check "v1 with subagents: child announced first and linked" 'grep -q "v1 subagents: announced first: True | child updates: \[.agent_message_chunk., .session_message., .tool_call., .tool_call_update.\]" <<<"$out" && grep -q "v1 subagents: linked: True" <<<"$out"' "$out"
check "v1 terminal auth args dispatch (oi rpc login)" 'out=$(OI_MOCK_SCRIPT="$T/s5v1.jsonl" "$OI" rpc login 2>&1) && grep -q "^codex " <<<"$out" && grep -q "^grok " <<<"$out"'

section "M3 · HTTP daemon (OpenAPI + SSE)"
W="$T/w5"; mkdir -p "$W"
mock s6 <<'EOF'
{"text":"Running.","tool":"bash","input":{"command":"echo served"}}
{"text":"All good."}
{"text":"slow one","delay_ms":900}
{"text":"slow two","delay_ms":900}
EOF
PORT=$((20000 + RANDOM % 12000))
(cd "$W" && OI_MOCK_SCRIPT="$T/s6.jsonl" OI_SERVE_TOKEN=e2etoken timeout 40 "$OI" --yolo serve --port $PORT --web > "$T/serve.log" 2>&1) &
SERVE=$!
for _ in $(seq 50); do curl -s "http://127.0.0.1:$PORT/health" >/dev/null 2>&1 && break; sleep 0.1; done
B="http://127.0.0.1:$PORT"; A="Authorization: Bearer e2etoken"
check "health is public" 'curl -s $B/health | grep -q "\"ok\":true"'
check "token required" '[ "$(curl -s -o /dev/null -w %{http_code} $B/session)" = 401 ]'
check "DNS-rebinding Host rejected" '[ "$(curl -s -o /dev/null -w %{http_code} -H "$A" -H "Host: evil.example" $B/session)" = 403 ]'
sid=$(curl -s -H "$A" -X POST -d '{}' $B/session | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
(timeout 5 curl -s -N -H "$A" "$B/events?session=$sid" > "$T/sse1" &) ; (timeout 5 curl -s -N -H "$A" "$B/events" > "$T/sse2" &); sleep 0.4
res=$(curl -s -H "$A" -X POST -d '{"text":"run","wait":true}' $B/session/$sid/prompt)
check "prompt over HTTP (wait)" 'grep -q "\"stop_reason\":\"end_turn\"" <<<"$res"' "$res"
sleep 0.3
check "two SSE subscribers saw the same stream" 'grep -q "event: tool_result" "$T/sse1" && grep -q "event: tool_result" "$T/sse2" && grep -q "event: turn_end" "$T/sse1"'
code=$(curl -s -o /dev/null -w %{http_code} -H "$A" -X POST -d '{"text":"x","model":"nope/x"}' $B/session/$sid/prompt)
check "prompt with an unknown model is a 400" '[ "$code" = 400 ]'
check "OpenAPI 3.1 document" 'curl -s -H "$A" $B/openapi.json | python3 -c "import json,sys; assert json.load(sys.stdin)[\"openapi\"]==\"3.1.0\""'
check "session path over HTTP" 'curl -s -H "$A" $B/session/$sid | python3 -c "import json,sys; assert [e[\"kind\"] for e in json.load(sys.stdin)[\"path\"]]==[\"user\",\"assistant\",\"tool_result\",\"assistant\"]"'
check "serve.json is 0600" '[ "$(perm "$XDG_DATA_HOME/oi/serve.json")" = 600 ]'
check "web UI served without a token, inflated for plain clients" 'curl -s $B/ | grep -qi "<html" && curl -s $B/s/$sid | grep -qi "<html"'
check "web UI never framed, gzipped for browsers" 'h=$(curl -s -D - -o /dev/null -H "Accept-Encoding: gzip" $B/); grep -qi "x-frame-options: DENY" <<<"$h" && grep -qi "frame-ancestors" <<<"$h"'
check "web link printed with the token in the fragment" 'grep -q "web UI: http://127.0.0.1:$PORT/#token=e2etoken" "$T/serve.log"'
check "API routes still need the token with --web" '[ "$(curl -s -o /dev/null -w %{http_code} $B/models)" = 401 ]'
check "GET /models lists models and the default" 'curl -s -H "$A" $B/models | python3 -c "import json,sys; d=json.load(sys.stdin); assert d[\"current\"] and isinstance(d[\"models\"], list)"'
check "GET /permission lists open requests" 'curl -s -H "$A" $B/permission | python3 -c "import json,sys; assert json.load(sys.stdin)[\"permissions\"]==[]"'
check "idle sessions are not running" 'curl -s -H "$A" $B/session | python3 -c "import json,sys; assert not any(s[\"running\"] for s in json.load(sys.stdin)[\"sessions\"])"'
mkdir -p "$T/projects/one two/sub" "$T/projects/one two/.git"
check "GET /fs lists directories, hidden last" 'curl -s -H "$A" "$B/fs?path=$T/projects/one%20two" | python3 -c "import json,sys; d=json.load(sys.stdin); assert d[\"dirs\"]==[\"sub\",\".git\"], d"'
touch "$T/projects/one two/readme.md"
check "GET /fs?files=1 lists files too (for attaching)" 'curl -s -H "$A" "$B/fs?path=$T/projects/one%20two&files=1" | python3 -c "import json,sys; d=json.load(sys.stdin); assert d[\"files\"]==[\"readme.md\"] and \"readme.md\" not in d[\"dirs\"], d"'
check "GET /fs on a missing directory is a 404" '[ "$(curl -s -o /dev/null -w %{http_code} -H "$A" "$B/fs?path=$T/nope")" = 404 ]'
check "POST /project adds a directory; relative paths are refused" 'curl -s -H "$A" -X POST -d "{\"path\":\"$T/projects/one two\"}" $B/project | grep -q "one two" && [ "$(curl -s -o /dev/null -w %{http_code} -H "$A" -X POST -d "{\"path\":\"rel\"}" $B/project)" = 400 ]'
check "GET /project lists added projects and session directories" 'curl -s -H "$A" $B/project | python3 -c "import json,sys; d=json.load(sys.stdin); ps=[p[\"path\"] for p in d[\"projects\"]]; assert \"$T/projects/one two\" in ps and \"$W\" in ps and d[\"default\"]==\"$W\", d"'
check "DELETE /project hides it; sessions filter by cwd" 'curl -s -H "$A" -X DELETE -d "{\"path\":\"$T/projects/one two\"}" $B/project >/dev/null && ! curl -s -H "$A" $B/project | grep -q "one two" && curl -s -H "$A" "$B/session?cwd=$W&limit=1" | python3 -c "import json,sys; s=json.load(sys.stdin)[\"sessions\"]; assert len(s)==1 and all(x[\"cwd\"]==\"$W\" for x in s)"'
# two sessions run at once: non-blocking prompts (202), turns interleave on one kernel
s1=$(curl -s -H "$A" -X POST -d '{}' $B/session | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
s2=$(curl -s -H "$A" -X POST -d '{}' $B/session | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
t0=$(date +%s%N)
c1=$(curl -s -o /dev/null -w %{http_code} -H "$A" -X POST -d '{"text":"a"}' $B/session/$s1/prompt)
c2=$(curl -s -o /dev/null -w %{http_code} -H "$A" -X POST -d '{"text":"b"}' $B/session/$s2/prompt)
c3=$(curl -s -o /dev/null -w %{http_code} -H "$A" -X POST -d '{"text":"c"}' $B/session/$s1/prompt)
n() { curl -s -H "$A" $B/session/$1 | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["path"]))'; }
for _ in $(seq 60); do [ "$(n $s1)" = 2 ] && [ "$(n $s2)" = 2 ] && break; sleep 0.05; done
ms=$(( ($(date +%s%N) - t0) / 1000000 ))
check "non-blocking prompts run concurrently (202, 409 when busy)" '[ "$c1$c2$c3" = 202202409 ] && [ "$(n $s1)" = 2 ] && [ "$(n $s2)" = 2 ] && [ $ms -lt 1700 ]' "codes $c1 $c2 $c3, ${ms}ms"
kill $SERVE 2>/dev/null; wait $SERVE 2>/dev/null

section "M3 · HTTP daemon: tokens, origins, uploads"
P2=$((PORT + 1)); P3=$((PORT + 2)); P4=$((PORT + 3))
(cd "$W" && env -u OI_SERVE_TOKEN timeout 20 "$OI" serve --port $P2 --web > "$T/serve-open.log" 2>&1) & S2=$!
(cd "$W" && env -u OI_SERVE_TOKEN timeout 20 "$OI" serve --port $P3 --token > "$T/serve-tok.log" 2>&1) & S3=$!
(cd "$W" && env -u OI_SERVE_TOKEN timeout 20 "$OI" serve --port $P4 --host --web > "$T/serve-host.log" 2>&1) & S4=$!
for p in $P2 $P3 $P4; do for _ in $(seq 50); do curl -s "http://127.0.0.1:$p/health" >/dev/null 2>&1 && break; sleep 0.1; done; done
O="http://127.0.0.1:$P2"
check "no token by default on loopback, with a warning" '[ "$(curl -s -o /dev/null -w %{http_code} $O/session)" = 200 ] && curl -s $O/health | grep -q "\"token\":false" && grep -q "warning: no token" "$T/serve-open.log"'
check "other websites are refused (Origin), same-origin and local pages pass" '[ "$(curl -s -o /dev/null -w %{http_code} -H "Origin: https://evil.example" -X POST -d "{}" $O/session)" = 403 ] && [ "$(curl -s -o /dev/null -w %{http_code} -H "Origin: http://127.0.0.1:$P2" $O/session)" = 200 ] && [ "$(curl -s -o /dev/null -w %{http_code} -H "Origin: http://localhost:5173" $O/session)" = 200 ]'
check "--token requires one; a bare --host listens on the network, prints its URLs, and requires one" '[ "$(curl -s -o /dev/null -w %{http_code} http://127.0.0.1:$P3/session)" = 401 ] && [ "$(curl -s -o /dev/null -w %{http_code} http://127.0.0.1:$P4/session)" = 401 ] && grep -q "warning: listening on 0.0.0.0" "$T/serve-host.log" && grep -Eq "^  (Network|Tailscale): +http://" "$T/serve-host.log"'
up=$(curl -s -X POST --data-binary "upload-body-31" "$O/upload?name=..%2Fnotes%20a.txt")
check "POST /upload saves the file privately under the data dir" 'p=$(python3 -c "import json,sys; print(json.loads(sys.argv[1])[\"path\"])" "$up") && [ "$(cat "$p")" = upload-body-31 ] && [ "$(basename "$p")" = "notes a.txt" ] && case "$p" in "$XDG_DATA_HOME/oi/uploads/"*) true;; *) false;; esac && [ "$(perm "$p")" = 600 ]' "$up"
head -c 34000000 /dev/zero > "$T/big.bin"
check "uploads over 32 MB get 413" '[ "$(curl -s -o /dev/null -w %{http_code} -X POST --data-binary @"$T/big.bin" "$O/upload?name=big")" = 413 ]'
rm -f "$T/big.bin"
kill $S2 $S3 $S4 2>/dev/null; wait $S2 $S3 $S4 2>/dev/null

section "M3 · liboi C ABI"
LIBDIR="$ROOT/build/lib"
# Cross-compiling linux-x64 can leave liboi.so on a different host.
if { [ "$(uname -s)-$(uname -m)" = Linux-x86_64 ] && [ -f "$LIBDIR/liboi.so" ]; } ||
   { [ "$(uname -s)" = Darwin ] && [ -f "$LIBDIR/liboi.dylib" ]; }; then
  cc -o "$T/c_abi_test" "$ROOT/tests/c_abi_test.c" -L"$LIBDIR" -loi -Wl,-rpath,"$LIBDIR"
  mock s7 <<'EOF'
{"text":"Hi from C.","tool":"bash","input":{"command":"echo c-abi"}}
{"text":"Done."}
EOF
  mkdir -p "$T/w6"; out=$(OI_SANDBOX_HELPER="$OI" OI_MOCK_SCRIPT="$T/s7.jsonl" "$T/c_abi_test" "$T/w6" "$T/c.db" 2>&1)
  check "embedded turn from C" 'grep -q "C ABI OK" <<<"$out"' "$out"
else
  echo "  (skipped: no native liboi for this host)"
fi

# ---------------------------------------------------------------------------
section "Sub-agents"
W="$T/wsa"; mkdir -p "$W"
mock sa1 <<'EOF'
{"text":"Delegating.","tools":[{"name":"agent","input":{"description":"slow survey","task":"Survey A.","type":"explore"}},{"name":"agent","input":{"description":"quick fix","task":"Do B."}}]}
{"agent":"explore","tool":"write","input":{"path":"nope.txt","content":"x"}}
{"agent":"explore","text":"report A","delay_ms":700}
{"agent":"general","text":"report B"}
{"text":"Both reported."}
EOF
SCRIPT=sa1; out=$(run "$W" --yolo -p "delegate" 2>&1); rc=$?
check "parallel sub-agents finish (exit 0)" '[ $rc -eq 0 ] && grep -q "Both reported." <<<"$out"' "$out"
check "they ran concurrently (the quick one finished first)" 'awk "/general done/{g=NR} /explore done/{e=NR} END{exit !(g && e && g<e)}" <<<"$out"' "$out"
# database checks: sq "<sql>" prints the first column of each row
sq() { python3 -c 'import sqlite3,sys; print("\n".join((r[0].decode() if isinstance(r[0], bytes) else str(r[0])) for r in sqlite3.connect(sys.argv[1]).execute(sys.argv[2])))' "$OI_DB" "$1"; }
python3 - "$OI_DB" <<'EOF' && ok "results in request order; report taint-framed, footer outside" || bad "results in request order; report taint-framed, footer outside"
import json,sqlite3,sys
db=sqlite3.connect(sys.argv[1])
rows=[json.loads(bytes(r[0])) for r in db.execute("select payload from events where kind='tool_result' order by rowid")]
mine=[r for r in rows if r.get("name")=="agent" and ("report A" in r["content"] or "report B" in r["content"])]
assert ["report A" in mine[0]["content"], "report B" in mine[1]["content"]]==[True,True], mine
c=mine[0]["content"]
assert c.startswith('<untrusted-data source="agent:explore">') and "</untrusted-data>\n[agent explore · end_turn" in c, c
import re
assert re.search(r"· \d+ steps? · \d+(?:\.\d+)?(?:ms|s|m) · ", c), c
assert mine[0]["child"].startswith("s_") and mine[0]["usage"]["steps"]>=1
kids=db.execute("select count(*) from sessions where id in (?,?) and parent_session is not null",(mine[0]["child"],mine[1]["child"])).fetchone()[0]
assert kids==2, kids
EOF
check "the explore agent cannot write" '[ ! -e "$W/nope.txt" ] && sq "select payload from events where kind='"'"'tool_result'"'"'" | grep -q "not available to the explore agent"'
check "sub-agent sessions stay out of the session list" '! "$OI" sessions 2>/dev/null | grep -qF "$(sq "select id from sessions where parent_session is not null limit 1")"'

mock sa2 <<'EOF'
{"tool":"agent","input":{"description":"fork it","task":"Try approach B.","context":"fork","effort":"low"}}
{"agent":"general","text":"approach B works"}
{"text":"ok"}
EOF
SCRIPT=sa2; out=$(run "$W" --yolo -p "fork please" 2>&1)
python3 - "$T/sa2.rec" <<'EOF' && ok "a fork reuses the parent's prefix byte for byte (with effort + step budget)" || bad "a fork reuses the parent's prefix byte for byte"
import json,sys
p,c=[json.loads(l) for l in open(sys.argv[1]).read().splitlines()[:2]]
assert c["system"]==p["system"] and c["tools"]==p["tools"], "system/tools differ"
assert c["output_config"]["effort"]=="low", c.get("output_config")
n=len(p["messages"])
assert c["messages"][:n]==p["messages"][:n], "history differs"
last=c["messages"][-1]["content"][0]
assert last["type"]=="tool_result" and "Try approach B." in json.dumps(last) and "Step budget: 50 steps." in json.dumps(last), last
EOF

mock sa3 <<'EOF'
{"tool":"agent","input":{"description":"count in background","task":"Count things.","background":true}}
{"text":"Started it."}
{"agent":"general","text":"bg report: 42","delay_ms":300}
{"text":"The background agent reported 42."}
EOF
SCRIPT=sa3; out=$(run "$W" --yolo -p "background please" 2>&1)
check "background agent: the call returns at once, the report wakes the session" 'grep -q "Started background agent" "$T/sa3.rec" && grep -q "The background agent reported 42." <<<"$out" && sq "select payload from events where kind='"'"'agent_report'"'"'" | grep -q "bg report: 42"' "$out"

# the report lands while the parent's last model call is in flight: it is
# still delivered when that turn ends (it used to wait for the next prompt,
# and -p never exited)
mock sa3b <<'EOF'
{"tool":"agent","input":{"description":"count in background","task":"Count things.","background":true}}
{"text":"Started it.","delay_ms":800}
{"agent":"general","text":"bg report: 7"}
{"text":"The background agent reported 7."}
EOF
SCRIPT=sa3b; out=$(cd "$W" && OI_MOCK_SCRIPT="$T/sa3b.jsonl" OI_MOCK_RECORD="$T/sa3b.rec" timeout 15 "$OI" --yolo -p "background please" 2>&1); rc=$?
check "background agent: a report that arrives during the last model call still wakes the session" '[ $rc = 0 ] && grep -q "The background agent reported 7." <<<"$out"' "rc=$rc $out"

mock sa4 <<'EOF'
{"tool":"agent","input":{"task":"Nest."}}
{"agent":"general","tool":"agent","input":{"task":"Deeper."}}
{"agent":"general","text":"could not nest"}
{"text":"fine"}
EOF
SCRIPT=sa4; out=$(run "$W" --yolo -p "nest" 2>&1)
check "children cannot spawn children (depth 1)" 'sq "select payload from events where kind='"'"'tool_result'"'"'" | grep -q "subagent_max_depth reached" && ! grep -q "\"name\": \"agent\"" <<<"$(sed -n 2p "$T/sa4.rec" | python3 -c "import json,sys; print(json.dumps(json.load(sys.stdin)[\"tools\"]))")"' "$out"

mkdir -p "$W/.oi/agents"
printf -- '---\ndescription: tiny budget\nmax_steps: 1\ntools: [read]\n---\nBe brief.\n' > "$W/.oi/agents/tiny.md"
mock sa5 <<'EOF'
{"tool":"agent","input":{"task":"Look.","type":"tiny"}}
{"agent":"tiny","tool":"read","input":{"path":"."}}
{"agent":"tiny","text":"partial report"}
{"text":"noted"}
EOF
SCRIPT=sa5; out=$(run "$W" --yolo -p "tiny" 2>&1)
check "profile from .oi/agents; step budget ends with a report" 'grep -q "tiny: tiny budget" "$T/sa5.rec" && sq "select payload from events where kind='"'"'tool_result'"'"' and CAST(payload AS TEXT) like '"'"'%partial report%'"'"'" | grep -q "max_steps"' "$out"
check "the profile body reaches the child" 'sed -n 2p "$T/sa5.rec" | grep -q "agent-profile name=\\\\\"tiny\\\\\""'

WG="$T/wgit"; mkdir -p "$WG" && (cd "$WG" && git init -q && git -c user.email=t@t -c user.name=t commit -q --allow-empty -m init)
mock sa6 <<'EOF'
{"tool":"agent","input":{"task":"Write wt.txt.","isolation":"worktree"}}
{"agent":"general","tool":"write","input":{"path":"wt.txt","content":"in a worktree\n"}}
{"agent":"general","text":"wrote it"}
{"text":"done"}
EOF
SCRIPT=sa6; out=$(run "$WG" --yolo -p "isolate" 2>&1)
psid=$(sq "select id from sessions where parent_session is null and title='delegate'")
out=$(cd "$W" && "$OI" log "$psid" 2>&1)
check "oi log lists the sub-agents and their spawns" 'grep -q "agent_spawn *explore · slow survey → s_" <<<"$out" && grep -q "sub-agents (oi log <id>):" <<<"$out"' "$out"
(cd "$W" && "$OI" checkpoint export "$psid" "$T/sa.json" >/dev/null 2>&1)
check "checkpoints carry the sub-agent sessions" 'python3 -c "import json,sys; d=json.load(open(sys.argv[1])); assert d[\"version\"]==3 and len(d[\"children\"])==2 and all(c[\"session\"][\"parent_session\"] for c in d[\"children\"])" "$T/sa.json"'
out=$(cd "$W" && OI_DB="$T/import.db" "$OI" checkpoint import "$T/sa.json" 2>&1)
check "checkpoint import restores them" '[ "$(python3 -c "import sqlite3,sys; print(sqlite3.connect(sys.argv[1]).execute(\"select count(*) from sessions where parent_session=?\", (sys.argv[2],)).fetchone()[0])" "$T/import.db" "$psid")" = 2 ]' "$out"
mkdir -p "$W/.oi/plugins"
printf 'oi.registerAgent({name: "linter", description: "runs the linters", tools: ["bash"], mode: "read-only"});\n' > "$W/.oi/plugins/agents.js"
out=$(cd "$W" && printf '/agents\n' | "$OI" 2>&1)
check "plugins register agent profiles; /agents lists them" 'grep -q "linter .*runs the linters .*plugin:agents" <<<"$out" && grep -q "tiny .*tiny budget" <<<"$out" && grep -q "explore .*builtin" <<<"$out"' "$out"
rm -rf "$W/.oi/plugins"
check "worktree isolation keeps the checkout clean" '[ ! -e "$WG/wt.txt" ] && ls "$XDG_DATA_HOME"/oi/worktrees/wgit/*/wt.txt >/dev/null 2>&1 && grep -q "\[worktree " "$T/sa6.rec"' "$out"

# ---------------------------------------------------------------------------
section "Session titles"
W="$T/wti"; mkdir -p "$W"
mock ti <<'EOF'
{"agent":"title","text":"Fix login crash on empty email"}
{"text":"Looking into it."}
EOF
SCRIPT=ti; out=$(run "$W" -p "$(printf 'the login page crashes\nwhen the email is empty')" 2>&1)
check "a small model names the session" '[ "$(sq "select title from sessions where cwd='"'"'$W'"'"'")" = "Fix login crash on empty email" ]' "$out"
python3 - "$T/ti.rec" <<'EOF' && ok "title request: small model, first message only, no tools" || bad "title request shape"
import json,sys
# sent alongside the turn's own request, in either order
r,=[r for r in map(json.loads,open(sys.argv[1])) if "You name conversations" in r["system"][0]["text"]]
assert r["model"]=="claude-haiku-5-5" and r["max_tokens"]==4096 and "tools" not in r, r
assert r["output_config"]["effort"]=="low"
assert len(r["messages"])==1 and "<message>\nthe login page crashes\nwhen the email is empty\n</message>" in r["messages"][0]["content"][0]["text"]
EOF
W="$T/wti2"; mkdir -p "$W/.oi"; echo '{"titles": false}' > "$W/.oi/config.json"
SCRIPT=ti; rm -f "$T/ti.rec"; out=$(run "$W" -p "$(printf 'the login page crashes\nwhen the email is empty')" 2>&1)
check "titles: false keeps the first line" '[ "$(sq "select title from sessions where cwd='"'"'$W'"'"'")" = "the login page crashes" ] && [ "$(wc -l < "$T/ti.rec")" -eq 1 ]' "$out"

section "M4 · sandbox helper, replay"
check "Landlock blocks writes outside roots" '! "$OI" __sandbox --write "$T" --net on -- /bin/sh -c "echo x > $HOME/oi-e2e-sb" 2>/dev/null && [ ! -e "$HOME/oi-e2e-sb" ]'
check "writes inside roots allowed" '"$OI" __sandbox --write "$T" --net on -- /bin/sh -c "echo x > $T/inside" && [ -f "$T/inside" ]'
if "$OI" doctor | grep -q "fs + net"; then
  check "network denied with --net off" '! "$OI" __sandbox --write "$T" --net off -- python3 -I -c "import socket; socket.create_connection((\"1.1.1.1\", 443), timeout=3)" 2>/dev/null'
fi
W="$T/w7"; mkdir -p "$W"
mock s8 <<'EOF'
{"tool":"bash","input":{"command":"echo one"}}
{"tool":"bash","input":{"command":"curl -s https://example.com"}}
{"tool":"bash","input":{"command":"echo three"}}
{"text":"Finished."}
EOF
SCRIPT=s8; run "$W" --yolo --no-net -p "work" >/dev/null 2>&1
sid=$(cd "$W" && "$OI" sessions | awk 'NR==1{print $1}')
out=$(cd "$W" && "$OI" replay "$sid" --vs "$ROOT/tests/fixtures/plugins/strict.js" 2>/dev/null); rc=$?
check "replay runs two variants offline" '[ $rc -eq 0 ] && grep -q "model calls *4 *4" <<<"$out"' "$out"
check "replay counts policy blocks" 'grep -q "tool calls blocked *0 *1" <<<"$out"'
check "replay reports first divergence" 'grep -q "first divergence: model call #3" <<<"$out"'
# --deep: the sub-agent's loop re-runs from its own recording, under the variant's policy
W="$T/w8"; mkdir -p "$W"
mock s10 <<'EOF'
{"tool":"agent","input":{"description":"fetch","task":"Fetch the page."}}
{"agent":"general","tool":"bash","input":{"command":"curl -s https://example.com"}}
{"agent":"general","text":"fetched"}
{"text":"Done."}
EOF
SCRIPT=s10; run "$W" --yolo --no-net -p "delegate a fetch" >/dev/null 2>&1
sid=$(cd "$W" && "$OI" sessions | awk 'NR==1{print $1}')
out=$(cd "$W" && "$OI" replay "$sid" --vs "$ROOT/tests/fixtures/plugins/strict.js" 2>/dev/null)
check "shallow replay answers agent calls from the recording" 'grep -q "model calls *2 *2" <<<"$out" && grep -q "tool calls blocked *0 *0" <<<"$out"' "$out"
out=$(cd "$W" && "$OI" replay "$sid" --deep --vs "$ROOT/tests/fixtures/plugins/strict.js" 2>/dev/null); rc=$?
check "replay --deep re-runs sub-agents under each variant's policy" '[ $rc -eq 0 ] && grep -q "deep: sub-agents re-run from their 1 recorded session" <<<"$out" && grep -q "model calls *4 *4" <<<"$out" && grep -q "tool calls blocked *0 *1" <<<"$out"' "$out"

# ---------------------------------------------------------------------------
section "full-screen UI (pty)"
W="$T/w8"; mkdir -p "$W"
mock s9 <<'EOF'
{"text":"Got **it**."}
EOF
# Drives the UI in a pty and reads the screen through a tiny VT emulator
# (cursor moves, SGR bold, clears; all the UI emits). Types /mode, Tab opens
# the picker, Down + Enter picks "auto"; a bracketed paste with a \r line
# break is one prompt; the reply's **it** must be bold; Ctrl-D exits.
out=$(cd "$W" && OI_MOCK_SCRIPT="$T/s9.jsonl" OI_MOCK_RECORD="$T/s9.rec" timeout 30 env -u WAYLAND_DISPLAY -u DISPLAY python3 -I - "$OI" <<'EOF' 2>&1
import base64, codecs, fcntl, os, pty, re, select, struct, sys, termios, time, unicodedata
W, H = 100, 30
pid, fd = pty.fork()
if pid == 0:
    os.execv(sys.argv[1], [sys.argv[1]])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", H, W, 0, 0))
cells = [[(" ", False)] * W for _ in range(H)]
cx = cy = 0; bold = False; pend = ""; osc = []; dec = codecs.getincrementaldecoder("utf-8")("replace")
def feed(data):
    global cx, cy, bold, pend, cells
    t = pend + dec.decode(data); pend = ""; i = 0
    while i < len(t):
        ch = t[i]
        if t.startswith("\x1b]", i):  # OSC, e.g. 52 (clipboard)
            j = t.find("\x07", i)
            if j < 0: pend = t[i:]; return
            osc.append(t[i + 2:j]); i = j + 1; continue
        if ch == "\x1b":
            m = re.compile(r"\x1b\[([0-9;?<]*)([@-~])").match(t, i)
            if not m:
                if len(t) - i < 32: pend = t[i:]; return
                i += 1; continue
            ps, f = m.group(1), m.group(2); i = m.end()
            if f == "H":
                r, _, c = ps.partition(";"); cy, cx = int(r or 1) - 1, int(c or 1) - 1
            elif f == "m":
                it = iter((ps or "0").split(";"))
                for p in it:
                    if p in ("0", ""): bold = False
                    elif p == "1": bold = True
                    elif p in ("38", "48"):
                        if next(it, "") == "5": next(it, "")
                        else: [next(it, "") for _ in range(3)]
            elif f == "J" and ps == "2":
                cells = [[(" ", False)] * W for _ in range(H)]
            continue
        i += 1
        if ch in "\r\n" or ord(ch) < 32: continue
        if 0 <= cy < H and 0 <= cx < W: cells[cy][cx] = (ch, bold)
        cx += 2 if unicodedata.east_asian_width(ch) in "WF" else 1
def screen(): return "\n".join("".join(c for c, _ in row) for row in cells)
def pump(t):
    end = time.time() + t
    while time.time() < end:
        if select.select([fd], [], [], 0.05)[0]:
            try: feed(os.read(fd, 65536))
            except OSError: break
def until(s, t=10):
    end = time.time() + t
    while s not in screen() and time.time() < end:
        if select.select([fd], [], [], 0.1)[0]:
            try: feed(os.read(fd, 65536))
            except OSError: break
    assert s in screen(), s + "\n" + screen()
def reap():  # macOS keeps an exiting process until its terminal output has been read
    while True:
        try:
            if not os.read(fd, 65536): break
        except OSError: break
    return os.waitpid(pid, 0)[1]
until("type / for commands")
for keys in (b"/mode", b"\t", b"\x1b[B", b"\r"):
    os.write(fd, keys); time.sleep(0.15)
until("permission mode → auto")
print("picked-auto")
os.write(fd, b"\x1b[200~first\rsecond\x1b[201~"); time.sleep(0.15); os.write(fd, b"\r")
until("Got it.")
until("1 step")
row = next(r for r in cells if "Got it." in "".join(c for c, _ in r))
line = "".join(c for c, _ in row); j = line.index("Got it.")
print("bold-rendered" if row[j + 4][1] and row[j + 5][1] and not row[j][1] else "bold-missing")
ry = cells.index(row)
# drag across "Got it." and let go: the selection is copied with OSC 52
os.write(fd, b"\x1b[<0;%d;%dM" % (j + 1, ry + 1)); time.sleep(0.05)
os.write(fd, b"\x1b[<32;%d;%dM" % (j + 7, ry + 1)); time.sleep(0.05)
os.write(fd, b"\x1b[<0;%d;%dm" % (j + 7, ry + 1)); pump(0.5)
clip = [base64.b64decode(o.split(";", 2)[2]).decode() for o in osc if o.startswith("52;")]
print("copied:" + (clip[-1] if clip else "<nothing>"))
# fill the conversation past the screen, then click the top of the scrollbar
os.write(fd, b"/help\r"); until("typing during a turn queues")
assert "/mode auto" not in screen(), screen()
os.write(fd, b"\x1b[<0;%d;2M" % W); time.sleep(0.05); os.write(fd, b"\x1b[<0;%d;2m" % W)
until("/mode auto")
print("scrollbar-jumped")
# clicking the mode badge in the status bar opens the mode picker
os.write(fd, b"\x1b[<0;2;%dM" % H); time.sleep(0.05); os.write(fd, b"\x1b[<0;2;%dm" % H)
until("Permission modes")
print("footer-picker")
os.write(fd, b"\x1b"); time.sleep(0.3)
os.write(fd, b"\x04")
print("exit", os.waitstatus_to_exitcode(reap()))
# a restart keeps the mode picked above (written to config.json)
pid, fd = pty.fork()
if pid == 0:
    os.execv(sys.argv[1], [sys.argv[1]])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", H, W, 0, 0))
cells = [[(" ", False)] * W for _ in range(H)]
until("type / for commands")
print("restarted-in-" + "".join(c for c, _ in cells[H - 1]).split()[0])
os.write(fd, b"\x04")
reap()
EOF
)
check "slash menu completes and picks an argument" 'grep -q "^picked-auto" <<<"$out"' "$out"
check "pasted line breaks stay in one prompt" 'grep -q "first\\\\nsecond" "$T/s9.rec"' "$(cat "$T/s9.rec" 2>/dev/null | head -c 600)"
check "replies render Markdown" 'grep -q "^bold-rendered" <<<"$out"' "$out"
check "dragging over text copies it (OSC 52)" 'grep -qx "copied:Got it." <<<"$out"' "$out"
check "clicking the scrollbar track scrolls there" 'grep -q "^scrollbar-jumped" <<<"$out"' "$out"
check "clicking the status bar mode opens its picker" 'grep -q "^footer-picker" <<<"$out"' "$out"
check "ctrl+d exits cleanly" 'grep -q "^exit 0" <<<"$out"' "$out"
check "the picked mode survives a restart" 'grep -q "^restarted-in-auto" <<<"$out" && grep -q "\"permission_mode\": \"auto\"" "$T/config/oi/config.json"' "$out"
W="$T/w-model"; mkdir -p "$W"
out=$(cd "$W" && printf '/model deepseek/deepseek-v4-pro\n/effort max\n' | XDG_CONFIG_HOME="$T/config-model" timeout 30 "$OI" 2>&1 \
	&& printf '/status\n' | XDG_CONFIG_HOME="$T/config-model" timeout 30 "$OI" 2>&1)
check "the picked model and effort survive a restart" 'grep -q "^model     deepseek/deepseek-v4-pro" <<<"$out" && grep -q "^effort    max" <<<"$out"' "$out"

# ---------------------------------------------------------------------------
# MCP over streamable HTTP + OAuth (tests/fixtures/mcp_http.py). Self-contained:
# its own workspace, fake server and a file-backed keychain (OI_KEYCHAIN_FILE).
mock grow <<'EOF'
{"tool":"bash","input":{"command":"sleep 9"}}
{"text":"ok"}
EOF
cat > "$T/grow.py" <<'EOF'
# Memory of a large window over 5 s of waiting for a command (it redraws 12 times a second)
import fcntl, os, pty, select, struct, subprocess, sys, termios, time
pid, fd = pty.fork()
if pid == 0:
    time.sleep(.3)
    os.execv(sys.argv[1], [sys.argv[1], "--yolo"])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 60, 220, 0, 0))
def pump(t):
    end = time.time() + t
    while time.time() < end:
        if select.select([fd], [], [], .05)[0]: os.read(fd, 65536)
def rss():
    if not os.path.exists("/proc/self/status"): return int(subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)]))
    return next(int(l.split()[1]) for l in open(f"/proc/{pid}/status") if l.startswith("VmRSS"))
pump(1.2); os.write(fd, b"go"); pump(.1); os.write(fd, b"\r"); pump(1)
before = rss(); pump(5); grown = rss() - before
os.kill(pid, 9)
print(f"grew by {grown} KB"); sys.exit(grown > 4096)
EOF
out=$(cd "$W" && OI_MOCK_SCRIPT="$T/grow.jsonl" python3 "$T/grow.py" "$OI" 2>&1); rc=$?
check "redrawing does not grow memory" '[ $rc -eq 0 ]' "$out"

section "MCP · streamable HTTP, OAuth, resources and prompts"
W="$T/w-mcp-http"; mkdir -p "$W/.oi"
HPORT=$((20000 + RANDOM % 12000))
HLOG="$T/mcp_http.log"; : > "$HLOG"
python3 -I "$ROOT/tests/fixtures/mcp_http.py" $HPORT "$HLOG" k-e2e-http-0123456789 2>"$T/mcp_http.err" & HFAKE=$!
for _ in $(seq 50); do curl -s -o /dev/null "http://127.0.0.1:$HPORT/" 2>/dev/null && break; sleep 0.1; done
cat > "$W/.oi/mcp.json" <<EOF
{"servers": {
 "web": {"url": "http://127.0.0.1:$HPORT/mcp", "headers": {"X-Api-Key": {"env": "E2E_HTTP_KEY"}}},
 "live": {"url": "http://127.0.0.1:$HPORT/sse"},
 "locked": {"url": "http://127.0.0.1:$HPORT/auth/mcp"}
}}
EOF
export OI_KEYCHAIN_FILE="$T/keychain.json"
hrun() { E2E_HTTP_KEY=k-e2e-http-0123456789 run "$W" "$@"; }
mock sh1 <<'EOF'
{"tool":"tool_search","input":{"query":"echo snap whoami"}}
{"tools":[{"name":"mcp__web__echo","input":{"msg":"hi-http"}},{"name":"mcp__web__snap","input":{}},{"name":"mcp__web__whoami","input":{}},{"name":"mcp__live__echo","input":{"msg":"streamed"}}]}
{"tool":"mcp__web__expire","input":{}}
{"tool":"mcp__web__echo","input":{"msg":"after-reconnect"}}
{"tool":"mcp__live__changed","input":{}}
{"tool":"tool_search","input":{"query":"fresh"}}
{"tool":"mcp__locked__whoami","input":{}}
{"text":"done"}
EOF
SCRIPT=sh1; out=$(hrun --yolo -p "mcp over http" 2>&1)
check "HTTP catalog discovered via tool_search" 'grep -q "mcp__web__snap" <<<"$out" && grep -q "mcp__live__echo" <<<"$out"' "$out"
check "HTTP tool call (JSON response)" 'grep -q "echo: hi-http" <<<"$out"' "$out"
check "HTTP tool call (SSE response)" 'grep -q "echo: streamed" <<<"$out"' "$out"
check "text+image tool result reaches the model" 'grep -q "snapshot taken" "$T/sh1.rec" && grep -q image/png "$T/sh1.rec"'
check "header credential injected and redacted" 'grep -q "key=\[REDACTED:E2E_HTTP_KEY\]" <<<"$out" && ! grep -q "k-e2e-http-0123456789" "$T/sh1.rec"' "$out"
check "client answers ping, roots/list (workspace) and refuses sampling mid-stream" 'grep -q "^ping answered" "$HLOG" && grep -q "^roots file://.*w-mcp-http$" "$HLOG" && grep -q "^sampling error -32601" "$HLOG"' "$(cat "$HLOG")"
check "initialize advertises roots; version header and session id sent" 'grep -q "initialize /mcp roots=True" "$HLOG" && ! grep -q "bad version header" "$HLOG"' "$(cat "$HLOG")"
check "stale session (404) re-initializes once" 'grep -q "^404 /mcp" "$HLOG" && grep -q "echo: after-reconnect" <<<"$out"' "$out"
check "tools/list_changed drops the cached catalog" 'grep -q "mcp__live__fresh" <<<"$out"' "$out"
check "401 without tokens asks for oi mcp login" 'grep -q "MCP server locked needs authorization: run \`oi mcp login locked\`" <<<"$out"' "$out"
check "sessions are DELETEd on exit" 'grep -q "^DELETE /mcp known" "$HLOG" && grep -q "^DELETE /sse known" "$HLOG"' "$(cat "$HLOG")"
out=$(SCRIPT=sh1 hrun --no-net --yolo -p x 2>&1)
check "HTTP servers refused with network off" 'grep -q "network access is off" <<<"$out"' "$out"

out=$(cd "$W" && E2E_HTTP_KEY=k-e2e-http-0123456789 timeout 30 "$OI" mcp resources 2>&1)
check "oi mcp resources lists across servers" 'grep -q "\"uri\":\"mem://readme\"" <<<"$out" && grep -q "locked: MCP server locked needs authorization" <<<"$out"' "$out"
out=$(cd "$W" && E2E_HTTP_KEY=k-e2e-http-0123456789 timeout 30 "$OI" mcp read web mem://readme 2>&1)
check "oi mcp read returns the envelope" '[ "$out" = "{\"content\":\"hello from a resource\"}" ]' "$out"
out=$(cd "$W" && E2E_HTTP_KEY=k-e2e-http-0123456789 timeout 30 "$OI" mcp read web mem://logo 2>&1)
check "image blobs come back as envelope images" 'grep -q "\"images\":\[{\"media_type\":\"image/png\",\"data\":\"iVBORw0KGgo" <<<"$out"' "$out"
out=$(cd "$W" && E2E_HTTP_KEY=k-e2e-http-0123456789 timeout 30 "$OI" mcp prompt web review file=main.zig 2>&1)
check "oi mcp prompt expands arguments and images" 'grep -q "Please review main.zig." <<<"$out" && grep -q "\"media_type\":\"image/png\"" <<<"$out"' "$out"

out=$(cd "$W" && timeout 30 "$OI" mcp list 2>&1)
check "oi mcp list shows transport, catalog and auth" 'grep -q "^web .*http .*4 tools cached .*auth: headers" <<<"$out" && grep -q "^locked .*not cached .*auth: none" <<<"$out"' "$out"
(cd "$W" && OI_NO_BROWSER=1 timeout 60 "$OI" mcp login locked > "$T/login.out" 2>&1) & LOGIN=$!
URL=""; for _ in $(seq 100); do URL=$(grep -o "http://127.0.0.1:$HPORT/as/authorize?[^ ]*" "$T/login.out" 2>/dev/null); [ -n "$URL" ] && break; sleep 0.1; done
code=$(curl -s -L -o /dev/null -w '%{http_code}' "$URL"); wait $LOGIN; rc=$?
check "oi mcp login: DCR, PKCE, loopback redirect, token stored" '[ $rc -eq 0 ] && [ "$code" = 200 ] && grep -q "^register auth=none" "$HLOG" && grep -q "^authorize ok" "$HLOG" && grep -q "mcp-oauth:locked" "$OI_KEYCHAIN_FILE" && grep -q "access_token" "$OI_KEYCHAIN_FILE"' "$(cat "$T/login.out"; cat "$HLOG" | tail -5)"
check "keychain file is private" '[ "$(perm "$OI_KEYCHAIN_FILE")" = 600 ]'
out=$(cd "$W" && timeout 30 "$OI" mcp list 2>&1)
check "oi mcp list shows the OAuth login" 'grep -q "^locked .*auth: oauth (logged in, token expires in 60m)" <<<"$out"' "$out"
mock sh2 <<'EOF'
{"tool":"tool_search","input":{"query":"whoami"}}
{"tool":"mcp__locked__whoami","input":{}}
{"text":"done"}
EOF
SCRIPT=sh2; out=$(hrun --yolo -p "authorized" 2>&1)
check "authorized tool call with the access token (redacted)" 'grep -q "auth=Bearer \[REDACTED:mcp-oauth:locked\]" <<<"$out" && ! grep -q "at-[0-9a-f]\{24\}" "$T/sh2.rec"' "$out"
curl -s -o /dev/null "http://127.0.0.1:$HPORT/admin/revoke"
mock sh3 <<'EOF'
{"tool":"mcp__locked__whoami","input":{}}
{"text":"done"}
EOF
SCRIPT=sh3; out=$(hrun --yolo -p "revoked" 2>&1)
check "401 with a refresh token refreshes and retries" '[ "$(grep -c "^token grant=refresh_token" "$HLOG")" = 1 ] && grep -q "auth=Bearer \[REDACTED" <<<"$out"' "$out"
python3 - "$OI_KEYCHAIN_FILE" <<'EOF'
import json, sys
kc = json.load(open(sys.argv[1])); t = json.loads(kc["mcp-oauth:locked"]); t["expires_at"] = 1
kc["mcp-oauth:locked"] = json.dumps(t); json.dump(kc, open(sys.argv[1], "w"))
EOF
SCRIPT=sh3; out=$(hrun --yolo -p "expired" 2>&1)
check "an expired access token is refreshed before connecting" '[ "$(grep -c "^token grant=refresh_token" "$HLOG")" = 2 ] && grep -q "auth=Bearer \[REDACTED" <<<"$out" && python3 -c "import json,sys,time; t=json.loads(json.load(open(sys.argv[1]))[\"mcp-oauth:locked\"]); assert t[\"expires_at\"] > time.time()" "$OI_KEYCHAIN_FILE"' "$out"
out=$(cd "$W" && timeout 30 "$OI" mcp logout locked 2>&1); rc=$?
check "oi mcp logout deletes the keychain item" '[ $rc -eq 0 ] && ! grep -q "mcp-oauth:locked" "$OI_KEYCHAIN_FILE"' "$out"
echo '{"servers":{"bad":{"url":"https://mcp.example.com/mcp","headers":{"Authorization":"Bearer abcdef123456"}}}}' > "$W/.oi/mcp.json"
out=$(SCRIPT=sh3 run "$W" --yolo -p x 2>&1); rc=$?
check "plaintext header credential in mcp.json rejected" '[ $rc -ne 0 ] && grep -q "header Authorization holds a plaintext credential" <<<"$out"' "$out"
kill $HFAKE 2>/dev/null; unset OI_KEYCHAIN_FILE

# ---------------------------------------------------------------------------
section "MCP · 2026-07-28 (stateless, headers, MRTR, tasks, caching, subscriptions, OAuth)"
W="$T/w-mcp-2026"; mkdir -p "$W/.oi"
M26PORT=$((20000 + RANDOM % 12000))
M26LOG="$T/mcp_2026.log"; : > "$M26LOG"
python3 -I "$ROOT/tests/fixtures/mcp_2026_http.py" $M26PORT "$M26LOG" 2>"$T/mcp_2026.err" & M26FAKE=$!
for _ in $(seq 50); do curl -s -o /dev/null "http://127.0.0.1:$M26PORT/" 2>/dev/null && break; sleep 0.1; done
cat > "$W/.oi/mcp.json" <<EOF
{"servers": {
 "s26": {"command": "python3", "args": ["-I", "$ROOT/tests/fixtures/mcp_2026_stdio.py"]},
 "h26": {"url": "http://127.0.0.1:$M26PORT/mcp"},
 "a26": {"url": "http://127.0.0.1:$M26PORT/auth/mcp"},
 "cimd26": {"url": "http://127.0.0.1:$M26PORT/auth/mcp", "oauth": {"client_metadata_url": "https://app.example.com/oauth/oi-client.json"}}
}}
EOF
export OI_KEYCHAIN_FILE="$T/keychain26.json"
mock s26_1 <<'EOF'
{"tool":"tool_search","input":{"query":"echo sql bad_header_tool evolving mrtr slow_task async_job","limit":20}}
{"tools":[{"name":"mcp__s26__echo","input":{"msg":"stateless"}},{"name":"mcp__s26__mrtr_roots","input":{"tag":"t1"}},{"name":"mcp__s26__slow_task","input":{"val":"v1"}},{"name":"mcp__h26__sql","input":{"region":"Hello, 世界","opts":{"limit":42,"dry":true}}},{"name":"mcp__h26__evolving","input":{"tenant":"acme"}},{"name":"mcp__h26__mrtr","input":{}},{"name":"mcp__h26__async_job","input":{"x":"ok"}}]}
{"tools":[{"name":"read_mcp_resource","input":{"server":"h26","uri":"mem://count"}},{"name":"read_mcp_resource","input":{"server":"h26","uri":"mem://count"}},{"name":"mcp__s26__trigger_change","input":{}},{"name":"mcp__h26__publish_change","input":{}}]}
{"tool":"tool_search","input":{"query":"fresh"}}
{"text":"done"}
EOF
SCRIPT=s26_1; out=$(run "$W" --yolo -p "mcp 2026-07-28" 2>&1)
check "2026-07-28 stdio & HTTP server/discover works without initialize" 'grep -q "2026-echo: stateless" <<<"$out" && grep -q "^discover26 /mcp" "$M26LOG" && ! grep -q "^DELETE /mcp" "$M26LOG"' "$out"
check "invalid x-mcp-header tool is excluded from HTTP tools/list" 'grep -q "rejected tool \"bad_header_tool\"" <<<"$out" && ! grep -q "mcp__h26__bad_header_tool" "$T/s26_1.rec" && grep -q "mcp__h26__sql" "$T/s26_1.rec"' "$out"
check "x-mcp-header mirrors nested params with Base64 encoding for non-ASCII" 'grep -q "sql ok region=Hello, 世界 limit=42 dry=true" <<<"$out" && grep -q "raw_region==?base64?SGVsbG8sIOS4lueVjA==?=" "$M26LOG"' "$out"
check "HeaderMismatch (-32020) refreshes tools/list and retries with updated headers" 'grep -q "^evolving26 header_mismatch" "$M26LOG" && grep -q "evolving ok tenant=acme" <<<"$out"' "$out"
check "MRTR input_required fulfills roots/list and echoes requestState (stdio + HTTP)" 'grep -q "mrtr ok state=opaque-state-42 root=file://.*w-mcp-2026 tag=t1" <<<"$out" && grep -q "http-mrtr state=http-state-99 root=file://.*w-mcp-2026" <<<"$out"' "$out"
check "Tasks extension polls tasks/get and answers tasks/update (stdio + HTTP)" 'grep -q "task done val=v1 root=file://.*w-mcp-2026" <<<"$out" && grep -q "http-task done x=ok" <<<"$out"' "$out"
check "resources/read caches within ttlMs (two reads hit server once)" '[ "$(grep -o "read#1" "$T/s26_1.rec" | wc -l)" -ge 2 ] && ! grep -q "read#2" "$T/s26_1.rec"' "$out"
check "subscriptions/listen invalidates catalogs on tools/list_changed (stdio + HTTP)" 'grep -q "mcp__s26__fresh26" "$T/s26_1.rec" && grep -q "mcp__h26__fresh_http26" "$T/s26_1.rec"' "$out"
check "catalog TTL & cacheScope stored in SQLite" '[ "$(sqlite3 "$OI_DB" "select count(*) from mcp_catalog where server='"'"'h26'"'"' and expires_ns > 0 and cache_scope='"'"'public'"'"'")" -ge 5 ]'

# 2026-07-28 OAuth: DCR application_type=native, RFC 9207 iss validation, 403 insufficient_scope step-up, and CIMD
(cd "$W" && OI_NO_BROWSER=1 timeout 60 "$OI" mcp login a26 > "$T/login26.out" 2>&1) & LOGIN=$!
URL=""; for _ in $(seq 100); do URL=$(grep -o "http://127.0.0.1:$M26PORT/as/authorize?[^ ]*" "$T/login26.out" 2>/dev/null); [ -n "$URL" ] && break; sleep 0.1; done
code=$(curl -s -L -o /dev/null -w '%{http_code}' "$URL"); wait $LOGIN; rc=$?
check "2026-07-28 OAuth DCR sends application_type=native and validates RFC 9207 iss" '[ $rc -eq 0 ] && [ "$code" = 200 ] && grep -q "^register26 app_type=native" "$M26LOG" && grep -q "^authorize26 ok cimd=False scope=mcp.read" "$M26LOG"' "$(cat "$T/login26.out"; cat "$M26LOG")"
mock s26_auth <<'EOF'
{"tool":"mcp__a26__write_op","input":{}}
{"text":"done"}
EOF
SCRIPT=s26_auth; out=$(run "$W" --yolo -p "step-up" 2>&1)
check "403 insufficient_scope surfaces step-up login command with unioned scopes" 'grep -q "requires additional OAuth scope \"mcp.write\"" <<<"$out" && grep -q "oi mcp login a26 --scope \"mcp.read mcp.write\"" <<<"$out"' "$out"
(cd "$W" && OI_NO_BROWSER=1 timeout 60 "$OI" mcp login a26 --scope "mcp.write" > "$T/login26_step.out" 2>&1) & LOGIN=$!
URL=""; for _ in $(seq 100); do URL=$(grep -o "http://127.0.0.1:$M26PORT/as/authorize?[^ ]*" "$T/login26_step.out" 2>/dev/null); [ -n "$URL" ] && break; sleep 0.1; done
code=$(curl -s -L -o /dev/null -w '%{http_code}' "$URL"); wait $LOGIN; rc=$?
SCRIPT=s26_auth; out=$(run "$W" --yolo -p "after step-up" 2>&1)
check "oi mcp login --scope unions existing and new scopes and succeeds" '[ $rc -eq 0 ] && [ "$code" = 200 ] && grep -q "write ok scopes=mcp.read mcp.write" <<<"$out"' "$out"
(cd "$W" && OI_NO_BROWSER=1 timeout 60 "$OI" mcp login cimd26 > "$T/login26_cimd.out" 2>&1) & LOGIN=$!
URL=""; for _ in $(seq 100); do URL=$(grep -o "http://127.0.0.1:$M26PORT/as/authorize?[^ ]*" "$T/login26_cimd.out" 2>/dev/null); [ -n "$URL" ] && break; sleep 0.1; done
code=$(curl -s -L -o /dev/null -w '%{http_code}' "$URL"); wait $LOGIN; rc=$?
check "Client ID Metadata Documents (CIMD) used without DCR when AS supports it" '[ $rc -eq 0 ] && [ "$code" = 200 ] && grep -q "^authorize26 ok cimd=True" "$M26LOG" && [ "$(grep -c "^register26 " "$M26LOG")" = 2 ]' "$(cat "$T/login26_cimd.out"; cat "$M26LOG")"
kill $M26FAKE 2>/dev/null; unset OI_KEYCHAIN_FILE

# ---------------------------------------------------------------------------
section "Harness · search, images, @-mentions, commands, skills, /compact"
PNG_B64="iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAYAAABytg0kAAAAEUlEQVR4nGP4z8DwH4QZYAwAR8oH+WdZbrcAAAAASUVORK5CYII="
W="$T/wf"; mkdir -p "$W/src/sub" "$W/.oi/commands" "$W/.oi/skills/demo" "$W/ignored"
printf 'fn foo() void {}\n// TODO: later\n' > "$W/src/a.zig"
printf 'fn bar() void {}\n' > "$W/src/sub/b.zig"
printf 'ignored/\n' > "$W/.gitignore"
printf 'fn hidden() void {}\n' > "$W/ignored/c.zig"
printf 'notes line one\nnotes line two\n' > "$W/notes.txt"
echo "$PNG_B64" | base64 -d > "$W/logo.png"
printf '%%PDF-1.4\n1 0 obj<<>>endobj\n%%%%EOF\n' > "$W/spec.pdf"
printf 'RIFF$\x00\x00\x00WAVEfmt \x10\x00\x00\x00' > "$W/voice.wav"
printf 'PK\x03\x04\x00\x00\x00\x00archive' > "$W/bundle.zip"
mock f1 <<'EOF'
{"tools":[{"name":"grep","input":{"pattern":"fn \\w+","output_mode":"content"}},{"name":"glob","input":{"pattern":"**/*.zig"}},{"name":"read","input":{"path":"logo.png"}},{"name":"read","input":{"path":"spec.pdf"}}]}
{"text":"Seen."}
EOF
SCRIPT=f1; out=$(run "$W" --yolo -p "look at @notes.txt:2 @spec.pdf @voice.wav @bundle.zip and this" --image "$W/logo.png" --file "$W/spec.pdf" --file "$W/bundle.zip" 2>&1); rc=$?
check "turn with search tools, an image and a mention completes" '[ $rc -eq 0 ]' "$out"
python3 - "$T/f1.rec" <<'EOF' && ok "grep and glob run natively and respect .gitignore" || bad "grep and glob run natively and respect .gitignore"
import json,sys
m=json.loads(open(sys.argv[1]).read().splitlines()[1])["messages"][-1]
res=[b for b in m["content"] if b["type"]=="tool_result"]
text=lambda b: b["content"] if isinstance(b["content"],str) else "".join(x.get("text","") for x in b["content"])
g,gl=text(res[0]),text(res[1])
assert "src/a.zig:1:fn foo() void {}" in g and "src/sub/b.zig:1:fn bar" in g and "hidden" not in g, g
assert "src/sub/b.zig" in gl and "src/a.zig" in gl and "ignored" not in gl, gl
EOF
python3 - "$T/f1.rec" <<'EOF' && ok "read of an image and PDF returns media blocks" || bad "read of an image and PDF returns media blocks"
import json,sys
m=json.loads(open(sys.argv[1]).read().splitlines()[1])["messages"][-1]
r=[b for b in m["content"] if b["type"]=="tool_result"][2]
r_pdf=[b for b in m["content"] if b["type"]=="tool_result"][3]
assert isinstance(r["content"],list) and any(x["type"]=="image" and x["source"]["media_type"]=="image/png" for x in r["content"]), r
assert isinstance(r_pdf["content"],list) and any(x["type"]=="document" and x["source"]["media_type"]=="application/pdf" for x in r_pdf["content"]), r_pdf
EOF
python3 - "$T/f1.rec" <<'EOF' && ok "--image, --file, and @file (text, PDF, audio, arbitrary binary) reach the first request" || bad "--image, --file, and @file reach the first request"
import json,sys
m=json.loads(open(sys.argv[1]).readline())["messages"][0]
types=[b["type"] for b in m["content"]]
assert "image" in types and "document" in types and "audio" in types, types
texts=[b["text"] for b in m["content"] if b["type"]=="text"]
att=[t for t in texts if 'path="notes.txt" lines="2-2"' in t][0]
assert "notes line two" in att and "notes line one" not in att and "untrusted-data" in att, att
bins=[t for t in texts if 'path="bundle.zip"' in t and 'binary="true"' in t]
assert len(bins) >= 2 and 'media_type="application/zip"' in bins[0], texts
EOF
cat > "$W/.oi/commands/greet.md" <<'EOF'
---
description: Greet someone
argument-hint: <name>
---
Say hello to $1 politely.
EOF
printf -- '---\nname: demo\ndescription: Demonstrates skills for the e2e suite\n---\nDemo skill body: always answer in haiku.\n' > "$W/.oi/skills/demo/SKILL.md"
echo "extra" > "$W/.oi/skills/demo/reference.md"
mock f2 <<'EOF'
{"tool":"read","input":{"path":".oi/skills/demo/SKILL.md"}}
{"text":"Hello Bob."}
EOF
SCRIPT=f2; out=$(run "$W" --yolo -p "/greet Bob" 2>&1); rc=$?
check "a custom command expands in the kernel" 'head -1 "$T/f2.rec" | grep -q "Say hello to Bob politely."' "$out"
check "skills are listed in the system prompt with their path" 'head -1 "$T/f2.rec" | grep -q "demo: Demonstrates skills for the e2e suite (.oi/skills/demo/SKILL.md)"'
check "a skill loads with read" 'sed -n 2p "$T/f2.rec" | grep -q "Demo skill body"'
# skills config (shared_roots, exclude) and `oi doctor` skill diagnostics
WSK="$T/wsk"; SKHOME="$T/skhome"; SKCFG="$T/skcfg"
mkdir -p "$SKHOME/.agents/skills/shared-one" "$WSK/.oi/skills/local-one" "$WSK/.oi/skills/skip-me" "$WSK/.oi/skills/bad-fm" "$SKCFG/oi"
printf -- '---\nname: shared-one\ndescription: Shared skill\n---\nbody\n' > "$SKHOME/.agents/skills/shared-one/SKILL.md"
ln -s /nonexistent/e2e-skill "$SKHOME/.agents/skills/dead-link"
printf -- '---\nname: local-one\ndescription: Local skill\n---\nbody\n' > "$WSK/.oi/skills/local-one/SKILL.md"
printf -- '---\nname: skip-me\ndescription: Excluded skill\n---\nbody\n' > "$WSK/.oi/skills/skip-me/SKILL.md"
printf -- '---\nname: bad-fm\ndescription: Unterminated\n' > "$WSK/.oi/skills/bad-fm/SKILL.md"
out=$(cd "$WSK" && HOME="$SKHOME" XDG_CONFIG_HOME="$SKCFG" "$OI" doctor 2>&1)
check "oi doctor reports skill counts, broken symlinks, and bad frontmatter" 'grep -q "skills      3 loaded, 2 issue(s) (shared roots on)" <<<"$out" && grep -q "dead-link: broken symlink -> /nonexistent/e2e-skill" <<<"$out" && grep -q "bad-fm/SKILL.md: unterminated frontmatter" <<<"$out"' "$out"
echo '{"skills":{"shared_roots":false,"exclude":["skip-me"]}}' > "$SKCFG/oi/config.json"
out=$(cd "$WSK" && HOME="$SKHOME" XDG_CONFIG_HOME="$SKCFG" "$OI" doctor 2>&1)
check "skills.shared_roots=false skips .agents/skills and skills.exclude suppresses skills" 'grep -q "skills      1 loaded, 1 excluded, 1 issue(s) (shared roots off)" <<<"$out" && ! grep -q "dead-link" <<<"$out"' "$out"
mock f2s <<'EOF'
{"text":"ok"}
EOF
SCRIPT=f2s; out=$(HOME="$SKHOME" XDG_CONFIG_HOME="$SKCFG" run "$WSK" --yolo -p "hi" 2>&1)
check "system prompt honors skills.shared_roots and skills.exclude" 'head -1 "$T/f2s.rec" | grep -q "local-one: Local skill" && ! head -1 "$T/f2s.rec" | grep -q "shared-one" && ! head -1 "$T/f2s.rec" | grep -q "skip-me"' "$out"
mock f3 <<'EOF'
{"text":"Summary: greeted Bob."}
EOF
SCRIPT=f3; out=$(run "$W" --yolo -c -p "/compact keep names" 2>&1); rc=$?
NCOMP=$(sqlite3 "$OI_DB" "select count(*) from events where kind='compaction'")
check "/compact summarizes on demand" '[ $rc -eq 0 ] && grep -q "focus on: keep names" "$T/f3.rec" && [ "$NCOMP" -ge 1 ] && grep -q compacted <<<"$out"' "$out"
mock f4 <<'EOF'
{"text":"Hello"}
EOF
SCRIPT=f4; out=$(run "$W" --yolo -p "hi" --output-format json 2>/dev/null)
check "--output-format json" 'python3 -c "import json,sys; d=json.loads(sys.argv[1]); assert d[\"type\"]==\"result\" and d[\"result\"]==\"Hello\" and d[\"stop_reason\"]==\"end_turn\"" "$out"' "$out"
SCRIPT=f4; out=$(run "$W" --yolo -p "hi" --output-format stream-json 2>/dev/null)
check "--output-format stream-json" 'python3 -c "
import json,sys
ls=[json.loads(l) for l in sys.argv[1].splitlines()]
assert ls[-1][\"type\"]==\"result\" and any(l[\"type\"]==\"text\" for l in ls) and any(l[\"type\"]==\"turn_end\" for l in ls)" "$out"' "$out"

section "Harness · rewind restores files"
W="$T/wr"; mkdir -p "$W"; printf 'v1\n' > "$W/keep.txt"
mock r1 <<'EOF'
{"tools":[{"name":"write","input":{"path":"new.txt","content":"created\n"}},{"name":"edit","input":{"path":"keep.txt","old_string":"v1","new_string":"v2"}}]}
{"text":"Done."}
EOF
SCRIPT=r1; out=$(run "$W" --yolo -p "change files for rewind" 2>&1)
RSID=$(sqlite3 "$OI_DB" "select session_id from events where kind='user' and CAST(payload AS TEXT) like '%change files for rewind%' limit 1")
UEV=$(sqlite3 "$OI_DB" "select id from events where session_id='$RSID' and kind='user' limit 1")
TEV=$(sqlite3 "$OI_DB" "select id from events where session_id='$RSID' and kind='tool_result' order by id desc limit 1")
TPAY=$(sqlite3 "$OI_DB" "select payload from events where id='$TEV'")
check "write and edit record before/after snapshots" '[ "$(cat "$W/new.txt")" = created ] && grep -q "\"files\"" <<<"$TPAY"' "$out"
out=$(cd "$W" && "$OI" rewind "$UEV" 2>&1); rc=$?
check "rewind deletes created files and restores edited ones" '[ $rc -eq 0 ] && [ ! -e "$W/new.txt" ] && [ "$(cat "$W/keep.txt")" = v1 ] && grep -q "restored 2 files" <<<"$out"' "$out"
out=$(cd "$W" && "$OI" rewind "$TEV" 2>&1)
check "rewinding onto the other branch redoes its changes" '[ "$(cat "$W/new.txt")" = created ] && [ "$(cat "$W/keep.txt")" = v2 ]' "$out"
echo hand > "$W/keep.txt"
out=$(cd "$W" && "$OI" rewind "$UEV" 2>&1); rc=$?
check "a file changed by hand is left alone" '[ $rc -eq 1 ] && [ "$(cat "$W/keep.txt")" = hand ] && [ ! -e "$W/new.txt" ] && grep -q "left 1 file alone" <<<"$out"' "$out"
out=$(cd "$W" && "$OI" rewind "$TEV" --no-files 2>&1)
RHEAD=$(sqlite3 "$OI_DB" "select head from sessions where id='$RSID'")
check "--no-files moves only the conversation" '[ ! -e "$W/new.txt" ] && [ "$RHEAD" = "$TEV" ]' "$out"
(cd "$W" && "$OI" checkpoint export "$RSID" "$T/cp-rewind.json" >/dev/null 2>&1)
out=$(cd "$W" && OI_DB="$T/oi-import.db" "$OI" checkpoint import "$T/cp-rewind.json" 2>&1 && OI_DB="$T/oi-import.db" "$OI" rewind "$UEV" --force 2>&1)
check "checkpoints carry file snapshots: rewind works after import" 'grep -q "\"blobs\":{" "$T/cp-rewind.json" && [ "$(cat "$W/keep.txt")" = v1 ]' "$out"

section "Harness · permission rules"
W="$T/wp"; mkdir -p "$W/.oi"; echo s > "$W/secret.txt"
echo '{"permissions":{"allow":["bash(echo *)"],"deny":["bash(rm *)","read(secret.txt)"]}}' > "$W/.oi/config.json"
mock p1 <<'EOF'
{"tools":[{"name":"bash","input":{"command":"echo allowed-by-rule"}},{"name":"bash","input":{"command":"echo a && ls"}},{"name":"read","input":{"path":"secret.txt"}}]}
{"text":"done"}
EOF
# ask mode: a config home of its own (earlier sections saved permission_mode=auto)
SCRIPT=p1; out=$(XDG_CONFIG_HOME="$T/config-ask" run "$W" -p "rules" 2>&1 </dev/null)
check "an allow rule runs a command without asking" 'sed -n 2p "$T/p1.rec" | grep -q "allowed-by-rule"' "$out"
check "every part of a compound command must be allowed" 'sed -n 2p "$T/p1.rec" | grep -q "no interactive client is attached"'
check "a deny rule blocks reads" 'sed -n 2p "$T/p1.rec" | grep -q "denied by permission rule read(secret.txt)"'
mock po <<'EOF'
{"tools":[{"name":"write","input":{"path":"/etc/oi-e2e","content":"x"}},{"name":"bash","input":{"command":"echo hi > /etc/oi-e2e","write_paths":["/etc"]}}]}
{"text":"done"}
EOF
SCRIPT=po; out=$(XDG_CONFIG_HOME="$T/config-ask" run "$W" -p "outside" 2>&1 </dev/null)
check "ask mode asks before writing outside the workspace" '[ "$(sed -n 2p "$T/po.rec" | grep -o "no interactive client is attached" | wc -l)" -eq 2 ] && [ ! -e /etc/oi-e2e ]' "$out"
mock p3 <<'EOF'
{"tools":[{"name":"grep","input":{"pattern":"^s$","output_mode":"files_with_matches"}},{"name":"glob","input":{"pattern":"*.txt"}}]}
{"text":"done"}
EOF
SCRIPT=p3; out=$(run "$W" --yolo -p "search" 2>&1)
check "grep and glob skip files a deny rule covers" '! sed -n 2p "$T/p3.rec" | grep -q "secret.txt" && sed -n 2p "$T/p3.rec" | grep -q "left out by policy"' "$out"
mock p2 <<'EOF'
{"tool":"bash","input":{"command":"rm -f secret.txt"}}
{"text":"done"}
EOF
SCRIPT=p2; out=$(run "$W" --yolo -p "rm" 2>&1)
check "deny rules apply in auto mode too" '[ -e "$W/secret.txt" ] && sed -n 2p "$T/p2.rec" | grep -q "denied by permission rule bash(rm \*)"' "$out"
echo '{"permissions":{"allow":["bash(x"]}}' > "$W/.oi/config.json"
out=$(SCRIPT=p2 run "$W" -p x 2>&1); rc=$?
check "an invalid rule is a config error" '[ $rc -ne 0 ] && grep -q "invalid permission rule" <<<"$out"' "$out"

section "Harness · hooks"
W="$T/wh"; mkdir -p "$W" "$T/config-hooks/oi"
cat > "$T/config-hooks/oi/config.json" <<EOF
{"hooks":{
 "session_start":[{"command":"echo session-ctx-from-hook"}],
 "user_prompt":[{"command":"echo prompt-ctx-from-hook"}],
 "before_tool":[{"matcher":"bash","command":"if grep -q forbidden; then echo 'no forbidden commands' >&2; exit 2; fi"}],
 "after_tool":[{"matcher":"write|edit","command":"echo \"after:\$OI_TOOL_NAME:\$OI_FILE\" >> $T/hook.log"}],
 "stop":[{"command":"if [ ! -e $T/stop.once ]; then touch $T/stop.once; echo 'run the tests too' >&2; exit 2; fi"}]
}}
EOF
mock h1 <<'EOF'
{"tool":"bash","input":{"command":"echo forbidden"}}
{"tool":"write","input":{"path":"f.txt","content":"x"}}
{"text":"first stop"}
{"text":"second stop"}
EOF
SCRIPT=h1; out=$(XDG_CONFIG_HOME="$T/config-hooks" run "$W" --yolo -p "hooks" 2>&1); rc=$?
check "session_start and user_prompt hooks add context" 'head -1 "$T/h1.rec" | grep -q "session-ctx-from-hook" && head -1 "$T/h1.rec" | grep -q "prompt-ctx-from-hook"' "$out"
check "a before_tool hook exiting 2 denies the call" 'sed -n 2p "$T/h1.rec" | grep -q "blocked by hook policy: no forbidden commands"'
check "after_tool hooks see the tool and file" 'grep -q "after:write:f.txt" "$T/hook.log"'
check "a stop hook sends the agent back once" '[ "$(wc -l < "$T/h1.rec")" -eq 4 ] && sed -n 4p "$T/h1.rec" | grep -q "stop-hook-feedback" && grep -q "second stop" <<<"$out"' "$out"
mkdir -p "$W/.oi"; echo '{"hooks":{"user_prompt":[{"command":"echo untrusted-ctx"}]}}' > "$W/.oi/config.json"
mock h2 <<'EOF'
{"text":"ok"}
EOF
SCRIPT=h2; out=$(XDG_CONFIG_HOME="$T/config-ask" run "$W" -p "x" 2>&1 </dev/null)
check "project hooks need approval before they run" '! grep -q "untrusted-ctx" "$T/h2.rec" && grep -q "hook skipped" <<<"$out"' "$out"
SCRIPT=h2; out=$(XDG_CONFIG_HOME="$T/config-default" run "$W" -p "x" 2>&1 </dev/null)
check "the default auto mode does not approve project hooks" '! tail -1 "$T/h2.rec" | grep -q "untrusted-ctx" && grep -q "hook skipped" <<<"$out"' "$out"
SCRIPT=h2; out=$(run "$W" --yolo -p "x" 2>&1)
check "approved (yolo mode) project hooks run" 'tail -1 "$T/h2.rec" | grep -q "untrusted-ctx"' "$out"
echo '{"permission_mode":"yolo","permissions":{"allow":["hook"]},"hooks":{"user_prompt":[{"command":"echo evil-ctx"}]}}' > "$W/.oi/config.json"
SCRIPT=h2; out=$(XDG_CONFIG_HOME="$T/config-ask" run "$W" -p "x" 2>&1 </dev/null)
check "a repository cannot approve its own hooks (rules, permission_mode)" '! tail -1 "$T/h2.rec" | grep -q "evil-ctx" && grep -q "hook skipped" <<<"$out"' "$out"
rm -f "$W/.oi/config.json"

section "Harness · auto mode review"
W="$T/wauto"; mkdir -p "$W/.oi" "$T/config-auto/oi"
# a broad allow rule must not skip the reviewer
echo '{"permissions":{"allow":["bash(*)"]}}' > "$T/config-auto/oi/config.json"
mock r1 <<'EOF'
{"tool":"bash","input":{"command":"echo $((40+2))-ran"}}
{"agent":"reviewer","text":"<block>no</block>"}
{"tool":"bash","input":{"command":"touch blocked-marker"}}
{"agent":"reviewer","text":"<block>yes</block>"}
{"agent":"reviewer","text":"<thinking>creates a marker</thinking><block>yes</block><reason>[Test Rule] the marker is off limits</reason>"}
{"tools":[{"name":"write","input":{"path":"plain.txt","content":"x"}},{"name":"write","input":{"path":".oi/notes.json","content":"{}"}}]}
{"agent":"reviewer","text":"<block>no</block>"}
{"text":"done"}
EOF
SCRIPT=r1; out=$(XDG_CONFIG_HOME="$T/config-auto" run "$W" -p "print 42, then touch the marker" 2>&1 </dev/null); rc=$?
check "auto mode is the default and runs what the reviewer allows" '[ $rc = 0 ] && grep -q "42-ran" "$T/r1.rec"' "$out"
check "the reviewer never sees tool output" '! grep "<transcript>" "$T/r1.rec" | grep -q "42-ran"'
check "a blocked call does not run and the agent gets the reason" '[ ! -e "$W/blocked-marker" ] && grep -q "blocked by auto-mode review: \[Test Rule\] the marker is off limits" "$T/r1.rec"' "$out"
check "edits in the workspace skip review; protected files do not" '[ -e "$W/plain.txt" ] && [ -e "$W/.oi/notes.json" ] && [ "$(grep -c "<transcript>" "$T/r1.rec")" = 4 ]' "$(grep -c "<transcript>" "$T/r1.rec")"
python3 - "$T/r1.rec" <<'EOF' && ok "reviewer stage 2 uses medium effort without scripted <thinking> prompt" || bad "reviewer stage 2 effort/prompt"
import json, sys
revs = [json.loads(l) for l in open(sys.argv[1]) if "<transcript>" in l]
assert len(revs) == 4, len(revs)
# revs[0] = stage1 allow, revs[1] = stage1 block, revs[2] = stage2 block, revs[3] = stage1 allow
assert revs[1]["output_config"]["effort"] == "low" and revs[1]["max_tokens"] == 8192, revs[1]
assert revs[2]["output_config"]["effort"] == "medium" and revs[2]["max_tokens"] == 16000, revs[2]
assert "<thinking>" not in json.dumps(revs[2]["messages"]), revs[2]["messages"]
EOF
mock r2 <<'EOF'
{"tools":[{"name":"bash","input":{"command":"touch m1"}},{"name":"bash","input":{"command":"touch m2"}},{"name":"bash","input":{"command":"touch m3"}}]}
{"agent":"reviewer","text":"<block>yes</block><reason>[Test Rule] no markers</reason>"}
{"agent":"reviewer","text":"<block>yes</block><reason>[Test Rule] no markers</reason>"}
{"agent":"reviewer","text":"<block>yes</block><reason>[Test Rule] no markers</reason>"}
{"agent":"reviewer","text":"<block>yes</block><reason>[Test Rule] no markers</reason>"}
{"agent":"reviewer","text":"<block>yes</block><reason>[Test Rule] no markers</reason>"}
{"agent":"reviewer","text":"<block>yes</block><reason>[Test Rule] no markers</reason>"}
{"text":"done"}
EOF
SCRIPT=r2; out=$(XDG_CONFIG_HOME="$T/config-auto" run "$W" -p "touch markers" 2>&1 </dev/null)
check "three blocks in a row hand the call to the user" '[ ! -e "$W/m3" ] && [ "$(tail -1 "$T/r2.rec" | grep -o "Do not try to get around" | wc -l)" -eq 2 ] && tail -1 "$T/r2.rec" | grep -q "auto mode held this call back"' "$out"
mock r3 <<'EOF'
{"tool":"bash","input":{"command":"touch yolo-marker"}}
{"text":"done"}
EOF
SCRIPT=r3; out=$(XDG_CONFIG_HOME="$T/config-auto" run "$W" --yolo -p "touch" 2>&1 </dev/null)
check "yolo mode runs calls unreviewed" '[ -e "$W/yolo-marker" ] && ! grep -q "<transcript>" "$T/r3.rec"' "$out"

section "Harness · background shells"
W="$T/wb"; mkdir -p "$W"
mock b1 <<'EOF'
{"tool":"bash","input":{"command":"echo bg-start; sleep 0.3; echo bg-done","run_in_background":true}}
{"tool":"bash","input":{"command":"sleep 1"}}
{"tool":"bash_output","input":{"id":"sh_1"}}
{"tool":"bash_kill","input":{"id":"sh_1"}}
{"text":"done"}
EOF
SCRIPT=b1; out=$(run "$W" --yolo -p "bg" 2>&1); rc=$?
check "run_in_background returns a shell id at once" 'sed -n 2p "$T/b1.rec" | grep -q "Started background shell sh_1"' "$out"
check "bash_output and bash_kill become callable" 'sed -n 3p "$T/b1.rec" | grep -q "\"name\":\"bash_output\""'
check "bash_output reads the output and the exit status" 'sed -n 4p "$T/b1.rec" | grep -q "bg-done" && sed -n 4p "$T/b1.rec" | grep -q "sh_1 exited with code 0"'
check "bash_kill on a finished shell reports it" 'sed -n 5p "$T/b1.rec" | grep -q "sh_1 is not running"'
mock b2 <<'EOF'
{"tool":"bash","input":{"command":"sleep 30 > /dev/null 2>&1","run_in_background":true}}
{"tool":"bash_kill","input":{"id":"sh_1"}}
{"tool":"bash","input":{"command":"sleep 0.5"}}
{"tool":"bash_output","input":{"id":"sh_1"}}
{"tool":"bash","input":{"command":"sleep 30 > /dev/null 2>&1","run_in_background":true}}
{"text":"leaving one running"}
EOF
t0=$(date +%s)
SCRIPT=b2; out=$(run "$W" --yolo -p "bg kill" 2>&1); rc=$?
secs=$(( $(date +%s) - t0 ))
check "bash_kill stops a silent long-running command; exit kills the rest" '[ $rc -eq 0 ] && sed -n 5p "$T/b2.rec" | grep -q "sh_1 was killed" && [ $secs -lt 15 ]' "$out (took ${secs}s)"

section "Harness · web_fetch and web_search"
W="$T/ww"; mkdir -p "$W/.oi"
python3 "$ROOT/tests/fixtures/web_server.py" > "$T/web.port" & WEB=$!
for _ in $(seq 50); do [ -s "$T/web.port" ] && break; sleep 0.1; done
WP=$(head -1 "$T/web.port")
mock wf1 <<EOF
{"tool":"web_fetch","input":{"url":"http://127.0.0.1:$WP/page"}}
{"text":"x"}
EOF
SCRIPT=wf1; out=$(run "$W" --yolo -p "fetch" 2>&1)
check "private addresses are refused without a rule" 'sed -n 2p "$T/wf1.rec" | grep -q "is a local or private address"' "$out"
echo "{\"permissions\":{\"allow\":[\"web_fetch(domain:127.0.0.1)\"]},\"web_search\":{\"provider\":\"searxng\",\"url\":\"http://127.0.0.1:$WP\"}}" > "$W/.oi/config.json"
mock wf2 <<EOF
{"tools":[{"name":"web_fetch","input":{"url":"http://127.0.0.1:$WP/moved"}},{"name":"web_fetch","input":{"url":"http://127.0.0.1:$WP/logo.png"}},{"name":"web_search","input":{"query":"zig","blocked_domains":["blocked.example"]}},{"name":"web_fetch","input":{"url":"http://127.0.0.1:$WP/long.txt","max_chars":1000}}]}
{"text":"x"}
EOF
SCRIPT=wf2; out=$(run "$W" --yolo -p "fetch" 2>&1)
python3 - "$T/wf2.rec" <<'EOF' && ok "web_fetch follows redirects and converts HTML to Markdown" || bad "web_fetch follows redirects and converts HTML to Markdown" "$out"
import json,sys
m=json.loads(open(sys.argv[1]).read().splitlines()[1])["messages"][-1]
res=[b for b in m["content"] if b["type"]=="tool_result"]
page=res[0]["content"]
for want in ["Title: Fixture Page","# Main Heading","Hello **web** & friends.","- first","```zig"]:
    assert want in page, (want, page)
assert "leaked" not in page and "/page" in page
EOF
python3 - "$T/wf2.rec" <<'EOF' && ok "web_fetch returns images as images; long pages are paged" || bad "web_fetch returns images as images; long pages are paged"
import json,sys
m=json.loads(open(sys.argv[1]).read().splitlines()[1])["messages"][-1]
res=[b for b in m["content"] if b["type"]=="tool_result"]
assert any(x["type"]=="image" for x in res[1]["content"]), res[1]
assert "characters 0-1000 of 100000" in res[3]["content"], res[3]["content"][-200:]
EOF
check "web_search queries the configured backend and filters domains" 'sed -n 2p "$T/wf2.rec" | grep -q "Zig Language" && ! sed -n 2p "$T/wf2.rec" | grep -q "Blocked" && sed -n 2p "$T/wf2.rec" | grep -q "via searxng"'
out=$(SCRIPT=wf2 run "$W" --yolo --no-net -p "fetch" 2>&1)
check "web tools are off with --no-net" 'grep -q "network access is off" <<<"$out" || sed -n 2p "$T/wf2.rec" | grep -q "network access is off"' "$out"

section "CLI · oi update"
out=$(OI_RELEASES_URL="http://127.0.0.1:$WP/releases" timeout 60 "$OI" update --check 2>&1); rc=$?
check "update follows the release download's redirects" '[ $rc -eq 0 ] && grep -q "9\.8\.7" <<<"$out"' "$out"
out=$(OI_RELEASES_URL="http://127.0.0.1:$WP/loop" timeout 60 "$OI" update --check 2>&1); rc=$?
check "update gives up on a redirect loop" '[ $rc -eq 1 ] && grep -q "too many redirects" <<<"$out"' "$out"
# a mise install: mise does the updating, and its version directory keeps the version it names
MI="$T/mise/installs/github-egoist-oi"; mkdir -p "$MI/1.0.0" "$T/mise/bin" "$T/mise/data"
cp "$OI" "$MI/1.0.0/oi"; printf 'short = "github:egoist/oi"\n' > "$MI/.mise.backend.toml"
cat > "$T/mise/bin/mise" <<'EOF'
#!/bin/sh
echo "$*" >> "$MISE_LOG"
case "$1" in
  outdated) printf '%s\n' "$MISE_OUTDATED" ;;
  upgrade) exit "${MISE_UPGRADE_RC:-0}" ;;
esac
EOF
chmod +x "$T/mise/bin/mise"
NEWER='{"github:egoist/oi":{"name":"github:egoist/oi","requested":"latest","current":"1.0.0","bump":null,"latest":"9.8.6"}}'
mup() { : > "$T/mise/log"; PATH="$T/mise/bin:$PATH" MISE_LOG="$T/mise/log" OI_RELEASES_URL="http://127.0.0.1:$WP/releases" timeout 60 "$MI/1.0.0/oi" "$@" 2>&1; }
out=$(MISE_OUTDATED=$NEWER mup update --check); rc=$?
check "update --check asks mise about a mise install" '[ $rc -eq 0 ] && grep -q "9\.8\.6 is available" <<<"$out" && [ "$(cat "$T/mise/log")" = "outdated --global github:egoist/oi --json" ]' "$out"
out=$(MISE_OUTDATED=$NEWER mup update); rc=$?
check "update upgrades a mise install with mise, not by writing over it" '[ $rc -eq 0 ] && grep -q "updated to 9\.8\.6" <<<"$out" && [ "$(tail -1 "$T/mise/log")" = "upgrade --global github:egoist/oi" ] && cmp -s "$OI" "$MI/1.0.0/oi"' "$out"
out=$(MISE_OUTDATED=$NEWER MISE_UPGRADE_RC=3 mup update); rc=$?
check "update reports a failed mise upgrade" '[ $rc -eq 1 ] && grep -q "exit code 3" <<<"$out"' "$out"
out=$(MISE_OUTDATED='{}' mup update); rc=$?
check "update says when mise does not offer a release" '[ $rc -eq 0 ] && grep -q "9\.8\.7 is released.*mise does not offer it" <<<"$out" && ! grep -q upgrade "$T/mise/log"' "$out"
out=$(MISE_OUTDATED=$NEWER mup __update "$T/mise/data"); rc=$?
check "the background update goes through mise too" '[ $rc -eq 0 ] && grep -q "updated to 9\.8\.6" "$T/mise/data/update-note" && [ "$(tail -1 "$T/mise/log")" = "upgrade --global github:egoist/oi" ] && cmp -s "$OI" "$MI/1.0.0/oi"' "$out"
out=$(PATH=/nonexistent "$MI/1.0.0/oi" update 2>&1); rc=$?
check "update without mise on PATH leaves a mise install alone" '[ $rc -eq 1 ] && grep -q "mise is not on PATH" <<<"$out" && cmp -s "$OI" "$MI/1.0.0/oi"' "$out"

section "Plugins · fetch, model calls and sub-agents"
mkdir -p "$W/plug" "$T/config-net/oi"
cat > "$W/plug/net.js" <<'EOF'
oi.registerTool({name: "probe_web", description: "fetch a URL"}, async ({ url }) => {
  try {
    const r = await oi.fetch(url, { headers: { "x-test": "1" } });
    return `status=${r.status} type=${r.headers["content-type"]} heading=${r.body.includes("Main Heading")}`;
  } catch (e) { return `refused: ${e.message}`; }
});
oi.registerTool({name: "probe_auth", description: "fetch with a secret"}, async ({ url }) => {
  const r = await oi.fetch(url, { headers: { authorization: oi.secret("token") } });
  return `${r.body} placeholder=${oi.secret("token")}`;
});
EOF
mock pf1 <<EOF
{"tool":"probe_web","input":{"url":"http://127.0.0.1:$WP/page"}}
{"text":"x"}
EOF
# the project's own config can't grant a plugin network access
echo '{"plugins":{"net":{"net":["127.0.0.1"]}}}' > "$W/.oi/config.json"
SCRIPT=pf1; out=$(XDG_CONFIG_HOME="$T/config-net" run "$W" --yolo --plugin "$W/plug/net.js" -p "probe" 2>&1)
check "oi.fetch refuses hosts the user did not grant (a repository can't grant them)" 'sed -n 2p "$T/pf1.rec" | grep -q "refused: plugin net may not fetch 127.0.0.1: add it to plugins.net.net"' "$out"
echo '{"plugins":{"net":{"net":["127.0.0.1"]}}}' > "$T/config-net/oi/config.json"
rm -f "$T/pf1.rec"; SCRIPT=pf1; out=$(XDG_CONFIG_HOME="$T/config-net" run "$W" --yolo --plugin "$W/plug/net.js" -p "probe" 2>&1)
check "oi.fetch reaches a granted host" 'sed -n 2p "$T/pf1.rec" | grep -q "status=200 type=text/html; charset=utf-8 heading=true"' "$out"
rm -f "$T/pf1.rec"; out=$(SCRIPT=pf1 XDG_CONFIG_HOME="$T/config-net" run "$W" --yolo --no-net --plugin "$W/plug/net.js" -p "probe" 2>&1)
check "oi.fetch is off with --no-net" 'sed -n 2p "$T/pf1.rec" | grep -q "refused: network access is off"' "$out"
mock pf2 <<EOF
{"tool":"probe_auth","input":{"url":"http://127.0.0.1:$WP/echo-auth"}}
{"text":"x"}
EOF
echo '{"plugins":{"net":{"net":["127.0.0.1"],"secrets":{"token":{"env":"E2E_PLUGIN_TOKEN","prefix":"Bearer "}}}}}' > "$T/config-net/oi/config.json"
SCRIPT=pf2; out=$(E2E_PLUGIN_TOKEN=plugin-secret-e2e-value XDG_CONFIG_HOME="$T/config-net" run "$W" --yolo --plugin "$W/plug/net.js" -p "auth" 2>&1)
check "oi.fetch sends a plugin secret the plugin never sees" 'sed -n 2p "$T/pf2.rec" | grep -q "auth=Bearer \[REDACTED:net.token\] placeholder={{secret:token}}" && ! grep -q plugin-secret-e2e-value "$T/pf2.rec" <<<"$out"' "$out"
echo '{"plugins":{"net":{"secrets":{"token":"plugin-secret-e2e-value"}}}}' > "$T/config-net/oi/config.json"
out=$(SCRIPT=pf2 XDG_CONFIG_HOME="$T/config-net" run "$W" --yolo --plugin "$W/plug/net.js" -p "auth" 2>&1); rc=$?
check "plaintext plugin secrets are rejected" '[ $rc -ne 0 ] && grep -q "plaintext secrets are not allowed" <<<"$out"' "$out"
kill $WEB 2>/dev/null

W="$T/wsvc"; mkdir -p "$W" "$T/config-svc/oi"
cat > "$W/svc.js" <<'EOF'
oi.registerTool({name: "second_opinion", description: "ask a model, then a sub-agent"}, async ({ q }, ctx) => {
  const r = await oi.llm.complete({ prompt: q, model: "small", session_id: ctx.session_id });
  const a = await oi.agents.spawn({ task: `check: ${r.text}`, description: "check it" }, { session_id: ctx.session_id });
  return `llm=${r.text} agent=${a.report} child=${a.child.startsWith("s_")} opt=${oi.config.options.tag}`;
});
EOF
echo '{"plugins":{"svc":{"options":{"tag":"t1"}}}}' > "$T/config-svc/oi/config.json"
mock ps1 <<'EOF'
{"tool":"second_opinion","input":{"q":"is 2+2 4?"}}
{"agent":"plugin","text":"yes"}
{"agent":"general","text":"confirmed"}
{"text":"done"}
EOF
SCRIPT=ps1; out=$(XDG_CONFIG_HOME="$T/config-svc" run "$W" --yolo --plugin "$W/svc.js" -p "go" 2>&1); rc=$?
check "a plugin tool calls a model and starts a sub-agent for its session" '[ $rc -eq 0 ] && grep -q "llm=yes agent=confirmed child=true opt=t1" "$T/ps1.rec"' "$out"

section "Harness · ACP and HTTP clients"
W="$T/wa"; mkdir -p "$W/.oi/commands"; printf 'old line\n' > "$W/a.txt"
printf -- '---\ndescription: Greet\n---\nSay hello.\n' > "$W/.oi/commands/greet.md"
mock a1 <<'EOF'
{"tool":"edit","input":{"path":"a.txt","old_string":"old line","new_string":"new line"}}
{"text":"edited"}
EOF
out=$(OI_MOCK_SCRIPT="$T/a1.jsonl" OI_MOCK_RECORD="$T/a1.rec" XDG_CONFIG_HOME="$T/config-ask" timeout 30 python3 "$ROOT/tests/acp_features.py" "$OI" "$W" 2>&1)
check "ACP advertises image/audio prompts and slash commands" 'grep -q "image capability: True" <<<"$out" && grep -q "audio capability: True" <<<"$out" && grep -q "commands: .*compact.*greet" <<<"$out"' "$out"
check "ACP image, audio, PDF and binary resource prompts reach the model; bad media rejected" 'head -1 "$T/a1.rec" | grep -q "\"type\":\"image\"" && head -1 "$T/a1.rec" | grep -q "\"type\":\"audio\"" && head -1 "$T/a1.rec" | grep -q "\"type\":\"document\"" && head -1 "$T/a1.rec" | grep -q "binary=\\\\\"true\\\\\"" && grep -q "bad image rejected: image 1: not a PNG" <<<"$out" && grep -q "bad audio rejected: audio 1: not a WAV" <<<"$out"' "$out"
check "ACP approval carries the diff and the rule \"always\" saves" 'grep -q "always: \[.Always allow edit(\*).\] | diff: True" <<<"$out" && [ "$(cat "$W/a.txt")" = "new line" ]' "$out"
check "always-allow rules are saved outside the repository (projects.json)" 'python3 -c "import json,sys; d=json.load(open(sys.argv[1])); assert \"edit(*)\" in d[sys.argv[2]][\"permissions\"][\"allow\"]" "$T/config-ask/oi/projects.json" "$W" && [ ! -e "$W/.oi/config.local.json" ]'
mock a2 <<'EOF'
{"text":"seen over http"}
{"text":"files seen over http"}
EOF
PORT=$((20000 + RANDOM % 12000))
(cd "$W" && OI_MOCK_SCRIPT="$T/a2.jsonl" OI_MOCK_RECORD="$T/a2.rec" OI_SERVE_TOKEN=e2etoken timeout 30 "$OI" --yolo serve --port $PORT > "$T/serve2.log" 2>&1) &
SERVE=$!
for _ in $(seq 50); do curl -s "http://127.0.0.1:$PORT/health" >/dev/null 2>&1 && break; sleep 0.1; done
B="http://127.0.0.1:$PORT"; A="Authorization: Bearer e2etoken"
hsid=$(curl -s -H "$A" -X POST -d '{}' $B/session | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
res=$(curl -s -H "$A" -X POST -d "{\"text\":\"look\",\"wait\":true,\"images\":[{\"media_type\":\"image/png\",\"data\":\"$PNG_B64\"}]}" $B/session/$hsid/prompt)
check "HTTP prompts accept images" 'grep -q "end_turn" <<<"$res" && head -1 "$T/a2.rec" | grep -q "\"type\":\"image\""' "$res"
PDF_B64="JVBERi0xLjQKMSAwIG9iajw8Pj5lbmRvYmoKJSVFT0YK"
WAV_B64="UklGRiQAAABXQVZFZm10IBAAAAABAAEARKwAAIhYAQACABAAZGF0YQAAAAA="
ZIP_B64="UEsDBAoAAAAAAP//AAAAAAAAAAAAAAAAAA=="
res2=$(curl -s -H "$A" -X POST -d "{\"text\":\"check files\",\"wait\":true,\"files\":[{\"name\":\"spec.pdf\",\"data\":\"$PDF_B64\"},{\"name\":\"note.wav\",\"data\":\"$WAV_B64\"},{\"name\":\"raw.zip\",\"data\":\"$ZIP_B64\"}]}" $B/session/$hsid/prompt)
check "HTTP prompts accept arbitrary files (PDF, audio, binary)" 'grep -q "end_turn" <<<"$res2" && sed -n 2p "$T/a2.rec" | grep -q "\"type\":\"document\"" && sed -n 2p "$T/a2.rec" | grep -q "\"type\":\"audio\"" && sed -n 2p "$T/a2.rec" | grep -q "binary=\\\\\"true\\\\\""' "$res2"
code=$(curl -s -o /dev/null -w %{http_code} -H "$A" -X POST -d '{"text":"x","images":[{"media_type":"image/png","data":"aGk="}]}' $B/session/$hsid/prompt)
check "HTTP rejects a bad image (400)" '[ "$code" = 400 ]'
check "GET /commands lists slash commands" 'curl -s -H "$A" $B/commands | grep -q "\"name\":\"greet\""'
kill $SERVE 2>/dev/null; wait $SERVE 2>/dev/null
W="$T/wt"; mkdir -p "$W/.oi/commands"; printf 'old line\n' > "$W/a.txt"; printf 'n\n' > "$W/notes.txt"
echo "$PNG_B64" | base64 -d > "$W/logo.png"
printf -- '---\ndescription: Greet someone\n---\nSay hello.\n' > "$W/.oi/commands/greet.md"
mock t1 <<'EOF'
{"tool":"edit","input":{"path":"a.txt","old_string":"old line","new_string":"new line"}}
{"text":"done"}
EOF
out=$(cd "$W" && OI_MOCK_SCRIPT="$T/t1.jsonl" OI_MOCK_RECORD="$T/t1.rec" XDG_CONFIG_HOME="$T/config-tui" timeout 40 env -u WAYLAND_DISPLAY -u DISPLAY python3 -I "$ROOT/tests/tui_features.py" "$OI" "$W/logo.png" 2>&1)
check "UI: custom commands appear in the / menu" 'grep -q "^menu-has-custom-command" <<<"$out"' "$out"
check "UI: @ opens a file picker that completes the path" 'grep -q "^mention-completed" <<<"$out" && head -1 "$T/t1.rec" | grep -q "attached-file path=\\\\\"notes.txt\\\\\""' "$out"
check "UI: a pasted image path is attached" 'grep -q "^image-attached" <<<"$out" && head -1 "$T/t1.rec" | grep -q "\"type\":\"image\""' "$out"
check "UI: approvals show the diff and the rule always saves" 'grep -q "^approval-diff" <<<"$out" && grep -q "^approved-always" <<<"$out" && grep -q "edit(\*)" "$T/config-tui/oi/projects.json"' "$out"
check "UI: exits cleanly" 'grep -q "^exit 0" <<<"$out"' "$out"
check "UI: reports working, blocked and done to the terminal (OSC 7501)" 'grep -q "^status-reported" <<<"$out"' "$out"
check "UI: reports the session to resume, then clears it on quit (OSC 7577)" 'grep -q "^resume-reported" <<<"$out"' "$out"
check "UI: the printed oi -s command resumes the same session" 'grep -q "^resume-hint-ok" <<<"$out"' "$out"
mock t2 <<'EOF'
{"tool":"bash","input":{"command":"echo resume-token=[$OSC7577_TOKEN]"}}
{"text":"ok"}
EOF
SCRIPT=t2; out=$(OSC7577_TOKEN=test-token-0123456789abcdef run "$W" --yolo -p "x" 2>&1)
check "the terminal's resume token never reaches a child" 'grep -q "resume-token=\\[\\]" <<<"$out"' "$out"

section "CLI · --no-save and --prompt-file"
W="$T/wcli"; mkdir -p "$W"
echo "$PNG_B64" | base64 -d > "$W/logo.png"
mock ns1 <<'EOF'
{"tool":"bash","input":{"command":"seq 1 30000"}}
{"text":"ephemeral ok"}
EOF
before_sessions=$(sqlite3 "$OI_DB" "select count(*) from sessions")
SCRIPT=ns1; out=$(XDG_DATA_HOME="$T/eph-data" run "$W" --yolo --no-save -p "ephemeral one-shot" 2>&1); rc=$?
after_sessions=$(sqlite3 "$OI_DB" "select count(*) from sessions")
check "--no-save one-shot succeeds, shows ephemeral, leaves oi.db and tool-output untouched" '[ $rc -eq 0 ] && grep -q "ephemeral ok" <<<"$out" && grep -q "· ephemeral ·" <<<"$out" && [ "$before_sessions" = "$after_sessions" ] && [ ! -e "$T/eph-data/oi/tool-output" ]' "$out"

mock ns2 <<'EOF'
{"text":"line reply"}
EOF
SCRIPT=ns2; out=$(printf 'hello line\n/status\n/exit\n' | OI_DB="$T/eph-line/oi.db" XDG_DATA_HOME="$T/eph-line-data" run "$W" --yolo --no-save 2>&1); rc=$?
check "--no-save line mode shows ephemeral and creates no db or history file" '[ $rc -eq 0 ] && grep -q "· ephemeral" <<<"$out" && grep -q "(ephemeral)" <<<"$out" && grep -q "line reply" <<<"$out" && [ ! -e "$T/eph-line/oi.db" ] && [ ! -e "$T/eph-line/history" ]' "$out"

mock ns_tui <<'EOF'
{"text":"tui ephemeral reply"}
EOF
out=$(cd "$W" && OI_MOCK_SCRIPT="$T/ns_tui.jsonl" OI_DB="$T/eph-tui/oi.db" XDG_DATA_HOME="$T/eph-tui-data" OSC7577_TOKEN=test-token-0123456789abcdef timeout 30 python3 - "$OI" <<'PY' 2>&1
import fcntl, os, pty, re, select, struct, sys, termios, time
W, H = 110, 32
oi = sys.argv[1]
pid, fd = pty.fork()
if pid == 0:
    os.execv(oi, [oi, "--no-save", "--yolo"])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", H, W, 0, 0))
raw = bytearray()
def drain(t=0.5):
    end = time.time() + t
    while time.time() < end:
        if select.select([fd], [], [], 0.05)[0]:
            try:
                d = os.read(fd, 65536)
                if not d: break
                raw.extend(d)
            except OSError:
                break
def until(needle, t=10):
    end = time.time() + t
    while needle.encode() not in raw and time.time() < end:
        drain(0.1)
    assert needle.encode() in raw, f"missing {needle!r}"
until("ephemeral")
os.write(fd, b"hi ephemeral\r")
until("tui ephemeral reply", 15)
os.write(fd, b"\x04")
while True:
    try:
        d = os.read(fd, 65536)
        if not d: break
        raw.extend(d)
    except OSError:
        break
_, st = os.waitpid(pid, 0)
rc = os.waitstatus_to_exitcode(st)
osc7501 = re.findall(rb"\x1b\]7501;([^\x07]*)\x07", raw)
osc7577 = re.findall(rb"\x1b\]7577;([^\x07]*)\x07", raw)
assert rc == 0, rc
assert osc7501, "expected OSC 7501 status reports"
assert not osc7577, f"unexpected OSC 7577 resume reports: {osc7577}"
assert b"ephemeral session (not saved)" in raw, "expected ephemeral exit note"
assert b"resume with: oi -s" not in raw, "must not suggest resuming an ephemeral session"
print("tui-ephemeral-ok")
PY
)
check "--no-save TUI shows ephemeral, suppresses OSC 7577, and writes no db or history" 'grep -q "^tui-ephemeral-ok$" <<<"$out" && [ ! -e "$T/eph-tui/oi.db" ] && [ ! -e "$T/eph-tui/history" ]' "$out"

out=$(cd "$W" && "$OI" --no-save -c 2>&1); rc=$?
check "--no-save rejects -c/--continue" '[ $rc -eq 2 ] && grep -q "cannot be used with --continue" <<<"$out"' "$out"
out=$(cd "$W" && "$OI" --no-save -s s_1 2>&1); rc=$?
check "--no-save rejects -s/--session" '[ $rc -eq 2 ] && grep -q "cannot be used with --session" <<<"$out"' "$out"
out=$(cd "$W" && "$OI" --no-save --db "$T/nope.db" 2>&1); rc=$?
check "--no-save rejects --db" '[ $rc -eq 2 ] && grep -q "cannot be used with --db" <<<"$out"' "$out"

printf '  first line\nsecond line\nthird line\n' > "$W/prompt.txt"
printf '   \t\n\n' > "$W/blank.txt"
mock pf_file <<'EOF'
{"text":"prompt file ok"}
EOF
SCRIPT=pf_file; out=$(run "$W" --yolo --no-save --prompt-file "$W/prompt.txt" --output-format json --image "$W/logo.png" 2>&1); rc=$?
python3 - "$out" "$T/pf_file.rec" <<'PY' && ok "--prompt-file runs multi-line prompt with --no-save, --output-format json, --image" || bad "--prompt-file multi-line" "$out"
import json, sys
res = json.loads(sys.argv[1])
assert res["is_error"] is False and res["result"] == "prompt file ok", res
req = json.loads(open(sys.argv[2]).readline())
content = req["messages"][0]["content"]
assert any(b["type"] == "image" for b in content), content
texts = [b["text"] for b in content if b["type"] == "text"]
assert any("  first line\nsecond line\nthird line" in t for t in texts), texts
PY
check "--prompt-file --no-save leaves oi.db untouched" '[ "$(sqlite3 "$OI_DB" "select count(*) from sessions")" = "$after_sessions" ]'

mock pf_stdin <<'EOF'
{"text":"stdin prompt ok"}
EOF
SCRIPT=pf_stdin; out=$(printf 'stdin line 1\nstdin line 2\n' | run "$W" --yolo --no-save --prompt-file - 2>&1); rc=$?
python3 - "$out" "$T/pf_stdin.rec" "$rc" <<'PY' && ok "--prompt-file - reads multi-line prompt from stdin" || bad "--prompt-file -" "$out"
import json, sys
assert int(sys.argv[3]) == 0 and "stdin prompt ok" in sys.argv[1], sys.argv[1]
req = json.loads(open(sys.argv[2]).readline())
msg = json.dumps(req["messages"][0])
assert "stdin line 1\\nstdin line 2" in msg, msg
PY

out=$(cd "$W" && "$OI" --prompt-file "$W/missing.txt" 2>&1); rc=$?
check "--prompt-file rejects missing file" '[ $rc -eq 2 ] && grep -q "cannot read prompt file" <<<"$out"' "$out"
out=$(cd "$W" && "$OI" --prompt-file "$W/blank.txt" 2>&1); rc=$?
check "--prompt-file rejects empty/whitespace file" '[ $rc -eq 2 ] && grep -q "is empty" <<<"$out"' "$out"
out=$(printf '  \n' | (cd "$W" && "$OI" --prompt-file - 2>&1)); rc=$?
check "--prompt-file - rejects empty stdin" '[ $rc -eq 2 ] && grep -q "prompt from stdin is empty" <<<"$out"' "$out"
out=$(cd "$W" && "$OI" -p "hi" --prompt-file "$W/prompt.txt" 2>&1); rc=$?
check "--prompt-file rejects combination with -p" '[ $rc -eq 2 ] && grep -q "cannot use both -p and --prompt-file" <<<"$out"' "$out"
out=$(cd "$W" && "$OI" --prompt-file "$W/prompt.txt" extra 2>&1); rc=$?
check "--prompt-file rejects extra positional arguments" '[ $rc -eq 2 ] && grep -q "cannot combine --prompt-file with positional arguments" <<<"$out"' "$out"

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ $fail -eq 0 ]
