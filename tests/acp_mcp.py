#!/usr/bin/env python3
"""Drives `oi rpc` with MCP servers from the client (ACP mcpServers): the
capability, a stdio and an HTTP server whose credentials stay out of the
updates and the model context, reuse by a second session and a resume, and
the -32602 rejections. Then the same over ACP v1 (untyped stdio servers,
session/load)."""
import json, os, socket, subprocess, sys, time

oi, cwd, root, record = sys.argv[1:5]
STDIO_TOKEN, HTTP_KEY = "tok-acp-stdio-0123456789", "k-acp-http-0123456789"

s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
http = subprocess.Popen([sys.executable, "-I", os.path.join(root, "tests/fixtures/mcp_http.py"), str(port), cwd + ".http.log", HTTP_KEY], stderr=subprocess.DEVNULL)
for _ in range(50):
    try:
        socket.create_connection(("127.0.0.1", port), 0.2).close(); break
    except OSError:
        time.sleep(0.1)

p = subprocess.Popen([oi, "rpc"], cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
nid = 0
raw = []      # every line oi wrote
updates = []  # (sessionId, update)

def send(obj):
    p.stdin.write(json.dumps(obj) + "\n"); p.stdin.flush()

def pump_until(pred):
    while True:
        line = p.stdout.readline()
        raw.append(line)
        msg = json.loads(line)
        if msg.get("method") == "session/update":
            updates.append((msg["params"]["sessionId"], msg["params"]["update"]))
        elif msg.get("method") == "session/request_permission":
            send({"jsonrpc": "2.0", "id": msg["id"], "result": {"outcome": {"outcome": "selected", "optionId": "allow"}}})
        if pred(msg):
            return msg

def call(method, params):
    global nid
    nid += 1; my = nid
    send({"jsonrpc": "2.0", "id": my, "method": method, "params": params})
    return pump_until(lambda m: m.get("id") == my and "method" not in m)

def idle(sid):
    return lambda m: m.get("method") == "session/update" and m["params"]["sessionId"] == sid \
        and m["params"]["update"].get("sessionUpdate") == "state_update" and m["params"]["update"]["state"] == "idle"

echo = {"type": "stdio", "name": "echo", "command": sys.executable, "args": ["-I", os.path.join(root, "tests/fixtures/mcp_echo.py")],
        "env": [{"name": "ECHO_API_TOKEN", "value": STDIO_TOKEN}]}
web = {"type": "http", "name": "web tools", "url": f"http://127.0.0.1:{port}/mcp", "headers": [{"name": "X-Api-Key", "value": HTTP_KEY}]}

r = call("initialize", {"protocolVersion": 2, "info": {"name": "t", "version": "0"}, "capabilities": {}})
print("mcp capability:", r["result"]["capabilities"]["session"].get("mcp"))
r = call("session/new", {"cwd": cwd, "mcpServers": [echo, web]})
sid = r["result"]["sessionId"]
call("session/prompt", {"sessionId": sid, "prompt": [{"type": "text", "text": "use the tools"}]})
pump_until(idle(sid))
outputs = [c["content"]["text"] for s, u in updates if s == sid and u["sessionUpdate"] == "tool_call_update"
           for c in u.get("content") or [] if c.get("type") == "content" and c["content"].get("type") == "text"]
print("outputs:", outputs)
print("stdio env redacted:", any("token is [REDACTED:" in o for o in outputs))
print("http header redacted:", any("key=[REDACTED:" in o for o in outputs))
seen = "".join(raw) + open(record).read()
print("secrets leaked:", STDIO_TOKEN in seen or HTTP_KEY in seen)

r2 = call("session/new", {"cwd": cwd, "mcpServers": [echo, web]})
r3 = call("session/resume", {"sessionId": sid, "cwd": cwd, "mcpServers": [web]})
print("second session:", "result" in r2, "| resume:", "result" in r3)

bad = [
    [{"type": "stdio", "name": "rel", "command": "python3"}],
    [{"type": "sse", "name": "old", "url": "https://x.test/sse"}],
    [{"name": "untyped", "command": sys.executable}],
    [dict(echo, name="twin"), dict(echo, name="twin")],
    [dict(echo, args=["-I", "elsewhere.py"])],
]
print("rejected:", [call("session/new", {"cwd": cwd, "mcpServers": b}).get("error", {}).get("code") for b in bad])
p.stdin.close(); p.wait(timeout=10)

# ACP v1: stdio servers have no type; the prompt answers when the turn ends
p = subprocess.Popen([oi, "rpc"], cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
raw, updates = [], []
r = call("initialize", {"protocolVersion": 1, "clientCapabilities": {}})
print("v1 mcp capability:", r["result"]["agentCapabilities"]["mcpCapabilities"])
v1echo = {k: v for k, v in echo.items() if k != "type"}
r = call("session/new", {"cwd": cwd, "mcpServers": [v1echo, web]})
sid = r["result"]["sessionId"]
r = call("session/prompt", {"sessionId": sid, "prompt": [{"type": "text", "text": "use the tools"}]})
outputs = [c["content"]["text"] for s, u in updates if s == sid and u["sessionUpdate"] == "tool_call_update"
           for c in u.get("content") or [] if c.get("type") == "content" and c["content"].get("type") == "text"]
print("v1 tools:", r["result"]["stopReason"], any("token is [REDACTED:" in o for o in outputs), any("key=[REDACTED:" in o for o in outputs))
r = call("session/load", {"sessionId": sid, "cwd": cwd, "mcpServers": [v1echo]})
print("v1 load reuses:", "result" in r, "| v1 sse rejected:", call("session/new", {"cwd": cwd, "mcpServers": [{"type": "sse", "name": "s", "url": "https://x.test/sse", "headers": []}]}).get("error", {}).get("code"))
print("v1 secrets leaked:", STDIO_TOKEN in "".join(raw) or HTTP_KEY in "".join(raw))
p.stdin.close(); p.wait(timeout=10)
http.terminate()
