#!/usr/bin/env python3
"""A stand-in for Claude Code's print mode with streaming JSON input and
output (`claude -p --input-format stream-json --output-format stream-json`),
for tests/e2e.sh. It speaks the protocol the real program does: the host's
system prompt arrives in `initialize`, its tools come from an in-process MCP
server over control requests, and a tool call waits for the host's result.

A prompt with "make hello" writes hello.txt through the host's write tool and
answers with the tool's result; one ending in "hang" never finishes; any other
prompt is echoed, noting whether the history was replayed. FAKE_CLAUDE_LOG receives one JSON line per event;
FAKE_CLAUDE_MODE=logged_out answers like a signed-out Claude Code."""
import json
import os
import sys
import uuid

LOG = os.environ.get("FAKE_CLAUDE_LOG")
MODE = os.environ.get("FAKE_CLAUDE_MODE", "")
pending = []


def log(**kw):
    if LOG:
        with open(LOG, "a") as f:
            f.write(json.dumps(kw) + "\n")


def out(o):
    sys.stdout.write(json.dumps(o) + "\n")
    sys.stdout.flush()


def read():
    line = sys.stdin.readline()
    if not line:
        log(event="eof")
        sys.exit(0)
    return json.loads(line)


def next_message():
    return pending.pop(0) if pending else read()


def control(message):
    """Sends an MCP message to the host's server; returns the response."""
    rid = str(uuid.uuid4())
    out({"type": "control_request", "request_id": rid, "request": {"subtype": "mcp_message", "server_name": "oi", "message": message}})
    while True:
        m = read()
        if m.get("type") == "control_response" and m["response"].get("request_id") == rid:
            return m["response"]["response"]["mcp_response"]
        pending.append(m)


def event(e):
    out({"type": "stream_event", "event": e, "parent_tool_use_id": None})


def text_message(msg_id, text, stop_reason="end_turn"):
    event({"type": "message_start", "message": {"id": msg_id, "model": MODEL, "role": "assistant", "content": [], "usage": {"input_tokens": 10, "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0, "output_tokens": 1}}})
    event({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}})
    for i in range(0, len(text), 8):
        event({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": text[i:i + 8]}})
    out({"type": "assistant", "message": {"id": msg_id, "model": MODEL, "role": "assistant", "content": [{"type": "text", "text": text}]}, "parent_tool_use_id": None})
    event({"type": "content_block_stop", "index": 0})
    event({"type": "message_delta", "delta": {"stop_reason": stop_reason}, "usage": {"output_tokens": 5}})
    event({"type": "message_stop"})


def result():
    out({"type": "result", "subtype": "success", "is_error": False, "result": "", "total_cost_usd": 0.01})


def make_hello(rpc_id):
    tool_id = "toolu_fake_%d" % rpc_id
    event({"type": "message_start", "message": {"id": "msg_tool", "model": MODEL, "role": "assistant", "content": [], "usage": {"input_tokens": 10, "output_tokens": 1}}})
    event({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}})
    event({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Writing."}})
    event({"type": "content_block_stop", "index": 0})
    event({"type": "content_block_start", "index": 1, "content_block": {"type": "tool_use", "id": tool_id, "name": "mcp__oi__write", "input": {}, "caller": {"type": "direct"}}})
    args = {"path": "hello.txt", "content": "hello from claude\n"}
    raw = json.dumps(args)
    event({"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": raw[:10]}})
    event({"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": raw[10:]}})
    event({"type": "content_block_stop", "index": 1})
    # Claude Code starts a tool as soon as its block is complete, before the message ends
    rid = str(uuid.uuid4())
    out({"type": "control_request", "request_id": rid, "request": {"subtype": "mcp_message", "server_name": "oi", "message": {
        "method": "tools/call", "params": {"name": "write", "arguments": args, "_meta": {"claudecode/toolUseId": tool_id, "progressToken": rpc_id}}, "jsonrpc": "2.0", "id": rpc_id}}})
    event({"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 20}})
    event({"type": "message_stop"})
    while True:
        m = read()
        if m.get("type") == "control_response" and m["response"].get("request_id") == rid:
            break
        pending.append(m)
    res = m["response"]["response"]["mcp_response"]
    content = res["result"]["content"]
    text = " ".join(c.get("text", "") for c in content if c.get("type") == "text")
    log(event="tool_result", id=res["id"], text=text, is_error=res["result"].get("isError", False))
    out({"type": "user", "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": tool_id, "content": content}]}, "parent_tool_use_id": None})
    text_message("msg_done", "Done: " + text.strip().splitlines()[0] if text.strip() else "Done.")
    result()


argv = sys.argv[1:]
MODEL = argv[argv.index("--model") + 1] if "--model" in argv else "?"
log(event="start", pid=os.getpid(), argv=argv, has_api_key="ANTHROPIC_API_KEY" in os.environ)
init = read()
assert init.get("type") == "control_request" and init["request"]["subtype"] == "initialize", init
log(event="initialize", system=init["request"].get("systemPrompt", "")[:200])
out({"type": "control_response", "response": {"subtype": "success", "request_id": init["request_id"], "response": {}}})
control({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "fake-claude"}}})
control({"jsonrpc": "2.0", "method": "notifications/initialized"})
tools = control({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]
log(event="tools", names=[t["name"] for t in tools], schemas=all("inputSchema" in t for t in tools))
out({"type": "system", "subtype": "init", "model": MODEL, "tools": ["mcp__oi__" + t["name"] for t in tools]})
rpc = 2
while True:
    m = next_message()
    if m.get("type") != "user":
        continue
    content = m["message"]["content"]
    text = "".join(b.get("text", "") for b in content if b.get("type") == "text")
    log(event="user", text=text)
    if MODE == "logged_out":
        out({"type": "assistant", "message": {"model": "<synthetic>", "role": "assistant", "content": [{"type": "text", "text": "Not logged in · Please run /login"}]}, "error": "authentication_failed"})
        out({"type": "result", "subtype": "success", "is_error": True, "api_error": "no_credential", "result": "Not logged in · Please run /login"})
        continue
    if text.strip().endswith("hang"):
        # streams a little, then never finishes: the host has to cancel
        event({"type": "message_start", "message": {"id": "msg_hang", "model": MODEL, "role": "assistant", "content": [], "usage": {"input_tokens": 10, "output_tokens": 1}}})
        event({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}})
        event({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Thinking about it"}})
        continue
    if "make hello" in text and "<conversation-history>" not in text:
        make_hello(rpc)
        rpc += 1
        continue
    replayed = "<conversation-history>" in text
    text_message("msg_echo_%d" % rpc, "Echo (%s): %s" % ("replayed" if replayed else "live", text.strip().splitlines()[-1]))
    rpc += 1
    result()