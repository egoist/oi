# Development

## Build

oi is written in [Grace](https://github.com/egoist/grace) with pure-Grace SQLite (`std.sqlite`), TLS/HTTP/SSE (`std.http`, `std.sse`), regex (`std.regex_pure`), and sandbox (`std.sandbox`), plus vendored `quickjs-ng` for plugins and Codemode.

Run `mise install` to install Grace 0.5.8, pinned in `mise.toml`. The build and release scripts prefer this version. Without mise, they look for Grace 0.5.8 or later in `../grace/build/grace` and then on `PATH`.

```sh
bash scripts/build.sh --release                        # native build/oi (linux-x64 also builds liboi.so and oi.h)
bash scripts/build.sh --release --target macos-arm64   # cross-compile (linux-x64, linux-arm64, macos-arm64, windows-x64, windows-arm64)
bash scripts/build.sh --dev                            # debug build
mise exec -- grace test src/main.grace                 # unit tests
bash tests/e2e.sh ./build/oi                           # end-to-end tests (offline, no API key)
```

Set `GRACE=/path/to/grace` to select a specific compiler and `OI_VERSION=1.2.3` to stamp a release version.

## Web UI

`oi serve --web` serves `web/`, a Solid app built into one gzipped HTML file that `scripts/build.sh` embeds via `include_bytes` when `web/dist/index.html.gz` exists. Without it, the binary serves a page that says how to build it.

```sh
bun install
bun run build:web               # web/dist/index.html.gz, then bash scripts/build.sh --release
bun run dev:web                 # Vite on :5173, proxying the API to oi serve on :4096
```

For the dev server, run `oi serve --port 4096` (or set `OI_SERVE_URL`) and open `http://localhost:5173/#token=<token>`.

## Testing

The end-to-end suite also needs `python3`, `curl`, `sqlite3` and a C compiler. It runs against a scripted mock provider (`OI_MOCK_SCRIPT`, with requests recorded to `OI_MOCK_RECORD`), a local stand-in for all four LLM APIs, fake MCP servers, and the terminal UI driven through a pty.

A mock script line with `"agent": "<profile>"` answers that sub-agent, and `"delay_ms"` delays the response, so parallel sub-agents finish in a known order. `{"error": "...", "status": 400}` makes the request fail with that error (for example a context overflow).

## Releases

Update `version` in `package.grace` and commit it before releasing. The website reads this version at build time. After publishing the release, run `bun run deploy` to update `oi.egoist.dev`.

Releases are cross-compiled for all 5 platforms (`linux-x64`, `linux-arm64`, `macos-arm64`, `windows-x64`, `windows-arm64`) and published locally from one host with `scripts/release.sh` (requires `gh auth login`, `bun`, `grace`, and `zig` for cross-compiling vendored `quickjs-ng`):

```sh
scripts/release.sh 0.2.0 --dry-run                   # build web UI + all 5 binaries, run tests, stage checksums.txt & latest.json
scripts/release.sh 0.2.0                             # verify, tag v0.2.0, push, and publish all 5 binaries to GitHub Releases
scripts/release.sh 0.2.0 --targets host --dry-run    # build and verify only the current host platform
```

The install scripts are served by the website (`website/public/install.sh`, `website/public/install.ps1`) and read `checksums.txt`; `oi update` reads `latest.json` and `checksums.txt`. Tags with a `-` suffix are published as GitHub prereleases, which the updater ignores.
