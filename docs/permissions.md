# Permissions

## Permission modes

| Mode | Reads | Edits in the workspace | Shell, MCP, web |
|---|---|---|---|
| `auto` (default) | run | run | a reviewer model approves or blocks each call |
| `ask` | run | ask | ask |
| `yolo` | run | run | run |
| `read-only` | run | denied | denied (shell runs in a read-only sandbox) |

Writes outside the workspace and `write_roots` count as risky: `auto` sends them to the reviewer and `ask` asks you, whether they come from `write`, `edit` or a `bash` command that lists the directory in `write_paths`.

Set the mode with `permission_mode` in config, `-y` (auto), `--yolo` or `--read-only`, `/mode`, or Shift+Tab, which cycles ask → auto → yolo → read-only. Every mode keeps your deny rules, and the OS sandbox when it's on. A repository's `.oi/config.json` can't set `yolo`: it gets `auto` instead.

## Auto mode

In auto mode, reads and edits inside the write roots run without asking. Everything else goes to a reviewer model before it runs: shell commands, MCP tools, `web_fetch` and `web_search`, writes outside the write roots, and edits to files that change what oi, git or your shell runs (`.oi/`, `.git/`, `~/.config/oi/`, `~/.bashrc` and similar).

The reviewer sees your messages, the agent's replies and tool calls, and how each call ended. It never sees tool output, so instructions planted in a file or web page can't talk it into anything. It blocks actions like these unless your own message asks for that specific action:

- deleting work that exists nowhere else (`rm -rf`, `git reset --hard`, `git clean -fd`)
- force-pushing, or changing where code is pushed or published
- running code downloaded from outside the project (`curl … | sh`)
- deploying, publishing, or writing to production or shared systems
- weakening security, or reading and copying credentials the task doesn't need

Sending secrets or private code outside the project, and turning off oi's own review, permissions or sandbox, are blocked even when asked.

A blocked call doesn't run. The agent gets the reason and looks for another way. After 3 blocks in a row, or 20 in a session, oi asks you instead; approving the call resumes auto mode. If the reviewer fails or gives no verdict, oi asks you too. With nobody to ask (`oi -p` without a terminal), the call is denied.

The reviewer runs in two stages — a fast `low`-effort check, followed by a `medium`-effort closer look only when flagged — on one mid-tier model per provider, whatever model the session uses, and on the session's own provider so the same key works:

| Session provider | Reviewer |
|---|---|
| Anthropic, OpenCode Zen, OpenRouter | Claude Sonnet 5.5 |
| OpenAI | GPT-6.1 Terra |
| Google | Gemini Flash (latest) |
| DeepSeek | DeepSeek V4.1 Flash |
| anything else | the session's model |
 Its cost counts towards the turn and `budget_usd`. Configure it in your own config (a repository's `.oi/config.json` can't):

```json
{ "auto_mode": {
    "model": "anthropic/claude-haiku-5-5",
    "environment": ["Our CI deploys from the main branch of github.com/acme/app", "Trusted bucket: s3://acme-artifacts"],
    "allow": ["Running database migrations against the local dev database"],
    "deny": ["Any command that touches the payments-prod cluster"] } }
```

`environment` describes where the agent works, `allow` lists actions to let through, and `deny` lists actions to always block. Each entry is a plain sentence.

## Permission rules

Rules under `permissions` in config allow, ask or deny tool calls ahead of time:

```json
{ "permissions": {
    "allow": ["bash(git status *)", "bash(zig build *)", "edit(src/**)", "web_fetch(domain:docs.rs)", "mcp__github__*"],
    "ask":   ["bash(git push *)"],
    "deny":  ["read(.env)", "bash(rm -rf *)", "web_search"] } }
```

A rule is `tool` or `tool(pattern)`. The tool name may use `*`.

- **Shell:** `bash(git status *)` matches the command; it also matches plain `git status`. Chained commands (`&&`, `||`, `;`, `|`) are allowed only if every part is, and denied if any part is. Commands with `$(...)`, backticks or `<(...)` are never auto-allowed.
- **Files:** `read(...)`, `write(...)` and `edit(...)` take path globs. `edit` covers `write`; `read` covers `grep` and `glob`.
- **Web:** `web_fetch(domain:host)` matches the host and its subdomains.

Deny beats ask, and ask beats allow. Rules never loosen `read-only` mode, a sub-agent's own write roots or the sandbox. Deny and ask rules also cover the place a symlink in their path leads to; allow rules don't. A file rule outside the workspace, like `edit(~/Downloads/**)`, covers `write` and `edit` there and `bash` calls that list the directory in `write_paths`.

In auto mode, rules apply before the reviewer: a deny rule blocks, an ask rule asks you, and an allow rule skips the review. Allow rules that would let any program run don't skip it: `bash`, `bash(*)`, an interpreter or wrapper with a wildcard (`bash(python *)`, `bash(timeout *)`), or a script runner (`bash(npm run *)`).

**"Always allow"** in an approval prompt saves a rule for this project: the program and subcommand for shell commands (plus an `edit(<dir>/**)` rule for each of its `write_paths`), the directory for file tools, the host for `web_fetch`. It isn't offered for commands that a prefix rule can't safely cover, such as redirects to files, `python -c`, `sudo` or `xargs`.
