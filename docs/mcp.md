# MCP

Configure servers in `.oi/mcp.json` or `~/.config/oi/mcp.json`. Use `command` for a stdio server and `url` for a remote one:

```json
{ "servers": {
    "github": { "command": "github-mcp", "args": ["stdio"],
      "env": { "GITHUB_TOKEN": { "keychain": "github" }, "GH_HOST": "github.com" } },
    "docs": { "url": "https://mcp.example.com/mcp",
      "headers": { "X-Api-Key": { "env": "DOCS_KEY" }, "X-Tenant": "acme" } },
    "tracker": { "url": "https://tracker.example.com/mcp",
      "oauth": { "scopes": ["issues:read"] } } } }
```

- **Secrets** in `env` and `headers` must be `{"keychain": "name"}` (stored with `oi secret set name`) or `{"env": "VAR"}`, optionally with a `"prefix"` like `"Bearer "`. Plaintext is rejected, and secret values are redacted from output.
- **Servers start lazily**, the first time one of their tools, resources or prompts is needed.
- **Stdio servers run in the sandbox** when it's on, like `bash`. Remote servers must use `https` (plain `http` only for localhost) and are off with `--no-net`.
- **Tool results** pass text and images to the model. Other content becomes a short placeholder.

## OAuth

Run `oi mcp login <server>` for a remote server that needs a login. oi opens the browser (and prints the URL), then stores the tokens in your keychain and refreshes them as needed. Set `oauth.client_id` if the server doesn't support dynamic registration, and `OI_NO_BROWSER=1` to only print the URL.

## Commands

```
oi mcp list                          servers, status and auth
oi mcp login <server>                log in with OAuth
oi mcp logout <server>               forget stored tokens
oi mcp resources [server]            list resources
oi mcp read <server> <uri>           read a resource
oi mcp prompts                       list prompts
oi mcp prompt <server> <name> [arg=value ...]
```

MCP prompts are also available as `/mcp__server__prompt` in the UI.

ACP clients can add servers of their own with `mcpServers` (see [Integrations](integrations.md)).
