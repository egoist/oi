# Hooks

Hooks run shell commands, or [plugin](plugins.md) handlers, at points in the agent loop:

```json
{ "hooks": {
    "after_tool": [{ "matcher": "write|edit", "command": "zig fmt \"$OI_FILE\"" }],
    "stop":       [{ "command": "zig build test >/dev/null 2>&1 || { echo 'the tests fail: fix them' >&2; exit 2; }", "timeout_ms": 300000 }],
    "notification": [{ "command": "notify-send oi \"$OI_MESSAGE\"" }] } }
```

| Event | When | Can answer |
| --- | --- | --- |
| `session_start` | a session's first turn | `context` |
| `user_prompt` | before the model sees a message | `block`, `context` |
| `before_tool` | before a tool call is approved | `deny`, `input` (rewritten) |
| `after_tool` | after a tool runs | `content` (replace), `append` |
| `stop` | the agent is about to finish | `continue` (keep working, up to 8 times per turn) |
| `notification` | an approval is waiting, or a turn ended | nothing |

`matcher` is a regex matched against the tool name.

## Input and output

A hook gets the event as JSON on stdin, plus `OI_HOOK_EVENT`, `OI_SESSION_ID`, `OI_TOOL_NAME`, `OI_FILE` and `OI_MESSAGE`.

- **Exit `0`:** a JSON object on stdout is the answer. For `session_start` and `user_prompt`, plain text becomes `context`.
- **Exit `2`:** stderr is the message. It denies the tool, blocks the prompt, appends to the tool result, or sends the agent back to work.
- **Any other exit:** reported and ignored.

Hooks run in the sandbox when it's on, and time out after `timeout_ms` (default 60 s).

### Tool hook payloads

- `before_tool` receives the tool `name` and its `input`. For Bash, the command is
  in `input.command`. To change it, return `{"input": {...}}` with the full input
  object, including any unchanged fields. oi checks permissions on the rewritten
  input.
- `after_tool` receives the final `input`, a text preview in `content`, and the
  boolean `is_error`. For Bash, a nonzero exit sets `is_error` and the exit code
  appears in the text. The hook sees up to 64 KiB of tool content. Return `{}`
  to keep the tool result as it is.

## Trust

Hooks in your own config run as written. Hooks from a repository's `.oi/config.json` ask for approval first, unless one of your own `hook(<command>)` rules allows them or you chose `yolo` mode yourself (in your own config, with `--yolo`, or in the UI). The repository's own rules and `permission_mode` can't approve them.
