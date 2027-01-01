# Integrations

oi can be driven by other programs in three ways, and from a browser with the web UI. All of them share sessions, approvals and sub-agents with the terminal UI.

## ACP (`oi rpc`)

`oi rpc` speaks [ACP](https://agentclientprotocol.com) over stdio, for editors and other clients: v2 (schema `v2.0.0-beta.4`) and v1 (schema `v1.22`). `initialize` picks the version the client asks for.

- **Methods:** `initialize`, `session/new`, `session/list`, `session/resume`, `session/close`, `session/prompt`, `session/cancel`, `session/set_config_option` (`model`, `mode`, `effort`, and `fast` on models that have it) and `$/cancel_request`.
- **Extensions:** `_oi/tree`, `_oi/rewind`, `_oi/models`, `_oi/checkpoint/export` and `_oi/checkpoint/import`.
- **Prompts** accept text, images and resources. Slash commands are advertised as `availableCommands`.
- **Approvals** arrive as `session/request_permission`, with the diff for file changes.
- **MCP servers** in `session/new` and `session/resume` (`mcpServers`, `stdio` and `http`) belong to that session and its sub-agents, beside the `mcp.json` servers; other sessions don't see them. A resume with a list replaces the session's servers, one without keeps them. Stdio servers run in the session's `cwd`, and sessions that send the same server from the same `cwd` share one process; one no session uses any more is stopped. Their `env` and `headers` values are redacted like any credential. A name is made of `[A-Za-z0-9-]` (other characters become `-`); one already taken by `mcp.json`, or used twice in one list, is refused with `-32602`.
- **Sub-agents** are ACP child sessions, announced with `subagent_update`. A child only accepts `session/cancel`.
- **Titles** arrive as `session_info_update`: the first line of the first message right away, then a short title written by a small model (see `titles` in [Configuration](configuration.md)).

### v1

v1 clients get the same sessions, tools and approvals, in v1's shape:

- **Methods:** `initialize`, `authenticate`, `session/new`, `session/load`, `session/list`, `session/resume`, `session/close`, `session/prompt`, `session/cancel`, `session/set_mode`, `session/set_config_option` and the `_oi/*` extensions.
- **Authentication:** `initialize` advertises `oi` (configured credentials: API keys from environment variables, config or OS keychain, or an existing `oi login` subscription) in `authMethods`, and when the client advertises terminal auth (`auth.terminal: true` or `_meta["terminal-auth"]: true`), also `login-codex` and `login-grok` (`type: "terminal"`, `args: ["login", "codex"|"grok"]`). `authenticate` accepts `oi` and rejects unknown or terminal method ids with `-32602`.
- **Prompts** answer `{stopReason}` when the turn ends; a failed turn is a JSON-RPC error and a cancelled one answers `cancelled`. There is no `state_update`.
- **History:** `session/load` replays the current branch as chunks and tool calls before it answers; `session/resume` does not replay.
- **Modes:** the permission modes (`ask`, `auto`, `yolo`, `read-only`) are also session `modes`, kept in step with the `mode` config option.
- **Approvals:** the tool call is sent as `pending` first, then `session/request_permission` refers to it.
- **Sub-agents** appear as child sessions only when the client advertises `subagents`. Otherwise their approvals are asked on the root session and their other updates are not sent; the parent's `agent` tool call carries the report. Notices are sent only when the client advertises `session.notices`.
- **MCP servers** in `session/new`, `session/load` and `session/resume` work as above (a load with a list replaces the session's servers). A stdio server has no `type` in v1; `sse` servers are refused (`mcpCapabilities` advertises `http` only).

## HTTP (`oi serve`)

`oi serve --port 4096` runs a local HTTP API with server-sent events. The full spec is at `GET /openapi.json`.

- **Access:** it listens on 127.0.0.1 and needs no token there, so any program or user on the machine can use it (it prints a warning). Requests from other websites are refused: a browser's `Origin` must be this server or a page on this machine, and the `Host` header must be a local name (DNS rebinding). `--token` (or `OI_SERVE_TOKEN=…`) requires `Authorization: Bearer <token>` on every route except `/health`; the token changes each start unless set, and is written to `<data>/serve.json`. `GET /health` says whether one is needed.
- **Other devices:** `--host` alone listens on every interface, like `vite --host`, and prints a `Network:` URL per address (`Tailscale:` for a tailnet address); `--host <address>` listens on one. Either way the token is required. IP-address `Host` headers are accepted then; add names such as a MagicDNS name with `--allow-host my-box.tailnet.ts.net`. Requests travel as plain HTTP, so use a private network (Tailscale, a VPN) or put a TLS proxy in front.
- **Prompts:** `POST /session/{id}/prompt` returns `202` and runs the turn in the background. It takes `model`, `effort` and `fast` for that turn; `GET /models` lists each model's `efforts` and whether it has `fast` mode, with the configured defaults. Pass `"wait": true` to get the result instead. Sessions run in parallel; a busy session answers `409`.
- **Events:** `GET /events` streams updates to any number of clients, so a terminal and an editor can watch the same session. `?session=` filters to one session and its sub-agents. A `title` event carries a session's new title.
- **Other routes:** `POST /session/{id}/rewind`, `POST /session/{id}/cancel`, `GET /session/{id}/children`, `GET /commands` and `GET /models`. `GET /session` takes `?cwd=` and `?limit=`. Approvals are answered with `POST /permission/{id}`; `GET /permission` lists the open ones, for clients that connect after they were announced. Sessions report `running` while a turn runs.
- **Projects:** `GET /project` lists the directories sessions ran in plus the ones added with `POST /project {"path"}` (an existing directory; `~` is expanded), most recently used first. `DELETE /project {"path"}` takes one off the list and keeps its sessions. `GET /fs?path=` lists a directory's subdirectories (`&files=1`: its files too), for folder and file pickers.
- **Uploads:** `POST /upload?name=file` saves the request body (at most 32 MB) under `<data>/uploads/`, readable by you only, and returns its `path`; mention it as `@path` in a prompt to attach it.

## Web UI (`oi serve --web`)

`oi serve --web` also serves a web UI from the same port: open `http://127.0.0.1:4096/`. With a token, the printed link carries it after `#` (`/#token=…`), so it never reaches a server log or a Referer header; the page keeps it in the browser's local storage. Without one, the sidebar shows "no token".

To use it from a phone, run `oi serve --web --host` and open the `Network:` or `Tailscale:` link it prints (Tailscale is the safer choice).

The sidebar groups sessions by project. "New session" opens the home page, where the headline picks the project the session starts in; its last entry, Add project, browses the server's folders (type a path, Tab opens a folder, Enter adds the typed path). The UI streams turns, shows tool calls and their output, and asks for approvals with the diff. It picks the model per prompt, expands slash commands, attaches files (the paperclip: "From this device" uploads one, "From oi's machine" browses the server; either inserts `@path`) and pasted images, rewinds to an earlier message ("Edit from here") and exports checkpoints. Sub-agent approvals appear in their parent session.

The page is a single file embedded in the binary. It is served without the token, cannot be framed by another site, and renders model output through a sanitizer.

## C library (`liboi`)

`bash scripts/build.sh --release` builds `build/lib/liboi.so` and `build/include/oi.h` (or run `grace build --release --emit shared -o build/lib/liboi.so src/lib.grace`). Link with `-loi`. The main calls are `oi_open`, `oi_session_new`, `oi_prompt` (with an update callback), `oi_cancel`, `oi_set_approval` and `oi_close`. See `include/oi.h` and `tests/c_abi_test.c`.

Set `OI_SANDBOX_HELPER=/path/to/oi` so shell and MCP children are still sandboxed when oi is embedded.
