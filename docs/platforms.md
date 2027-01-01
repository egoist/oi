# Platforms and limitations

oi runs on Linux (x64, arm64), macOS (arm64) and Windows (x64, arm64). The Linux binaries are fully static and run on any distribution.

On Linux and macOS, the `bash` tool uses `OI_SHELL` if set, otherwise `bash` from `PATH` (or `/bin/bash`), falling back to `sh` (from `PATH` or `/bin/sh`) when `bash` isn't installed.

## Windows

- The full-screen UI needs Windows Terminal, or conhost on Windows 10 and later.
- Keys are stored in Credential Manager as `oi:<name>`.
- The `bash` tool uses Git for Windows' bash if installed (or `OI_SHELL`), otherwise PowerShell.
- **There is no sandbox.** `sandbox: "require"` refuses to run shell commands or MCP servers, and the `explore` agent has no shell.
- Config and data live in `%USERPROFILE%\.config\oi` and `%USERPROFILE%\.local\share\oi`.
- Commands cannot ask for input in your console, for example for an ssh password.
- Ctrl+Z does not suspend. Alt+V pastes an image, as Windows Terminal uses Ctrl+V itself.

## Limitations

- **Network** is all or nothing; there is no per-host allowlist.
- **Rewind** only tracks `write` and `edit`, not files changed by shell commands, and only restores files inside the write roots.
- **Images** are sent as-is, up to 5 MB and 8000×8000 pixels. Pasting from the clipboard on Linux needs `wl-paste` or `xclip`.
- **MCP:** no sampling, elicitation, resource templates or subscriptions. Ctrl+C doesn't interrupt an MCP request in flight.
- **Sub-agents** can't be started from Codemode or plugins.
- **ACP v2** is still a preview spec and may change.
- **macOS:** the Seatbelt sandbox doesn't run in CI yet.
- **Subscriptions:** ChatGPT and Grok only (see [Providers](providers.md)). `oi usage` doesn't report Grok plans yet, and the Codex browser sign-in needs port 1455 free.
- **Not supported:** Bedrock, Vertex, Azure OpenAI, and Claude Pro/Max or Copilot subscriptions.
