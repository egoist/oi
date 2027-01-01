# Providers

Models are named `provider/model`, such as `anthropic/claude-opus-5-5` or `openai/gpt-6.3-astra`. A bare model id resolves to its first-party provider. Run `oi models [query]` to search the catalog.

Anthropic, OpenAI, Google, DeepSeek, OpenCode Zen, OpenRouter, Ollama and LM Studio are built in and work offline. Every other provider on [models.dev](https://models.dev) works too, through oi's catalog at `https://oi.egoist.dev/v1/models.json`: models.dev's providers and models, with the API oi speaks to each and its fast tier. oi caches it and keeps it current in the background: an interactive session, `oi rpc` or `oi serve` checks for a new one at launch and when you open a model list, at most once an hour, without waiting for it. `oi models --refresh` updates the cache right away, `OI_MODELS_URL` points it elsewhere, and `OI_OFFLINE=1` turns fetching off. Providers that need an account-specific URL (Azure, Bedrock, Vertex, Cloudflare) aren't in the catalog: add them as custom providers.

## API keys

Run `/provider` in the UI, or `oi secret set <provider>`. The key is stored in your OS keychain.

On a machine without a keychain (a container, a VM, a server with no secret service), oi stores the key in `~/.local/share/oi/secrets.json` instead, a file only your user can read, and tells you so. Sign-ins and `{"keychain": "name"}` references use the same file there. Set `OI_KEYCHAIN_FILE=<path>` to always use a file of your choice.

oi also reads each provider's usual environment variable, such as `GEMINI_API_KEY`. A key set in config wins over the environment, which wins over the keychain.

- Ollama and LM Studio on localhost need no key.
- OpenCode Zen without a key uses its free tier, which only allows free models.

## Subscriptions

A ChatGPT or Grok subscription works instead of an API key:

| Provider | Sign in | Plans |
|---|---|---|
| `codex` | `oi login codex` | ChatGPT Plus, Pro, Business, Enterprise or Edu |
| `grok` | `oi login grok` | SuperGrok or X Premium |

A browser opens to sign in. In the UI, run `/login codex` (or pick the provider in `/provider`). On remote, SSH or headless machines without a local browser redirect, pass `--device` (`oi login codex --device` or `oi login grok --device`) to print a URL and one-time code to enter on another device. `OI_NO_BROWSER=1` only prints the browser login URL.

```sh
oi login codex              # or `oi login codex --device` over SSH / headless
oi -m codex/gpt-6.3-astra
oi login            # which subscriptions are signed in
oi usage            # the ChatGPT plan's limits and when they reset
oi logout codex
```

Signing in fetches the models your plan includes; `oi models --refresh` fetches them again. Calls bill your plan, so the turn footer shows no cost. When a usage limit is reached, the error says so and `oi usage` shows when it resets.

The tokens are stored in your OS keychain as `login:codex` and `login:grok`. oi refreshes them before they expire. A refresh token works only once, so a lock keeps two oi processes from refreshing at the same time. These are the public sign-in clients of the Codex and Grok CLIs.

Claude Pro/Max and Copilot subscriptions are not supported.

## Custom providers

Add any OpenAI-, Anthropic- or Gemini-compatible server under `providers` in config:

```json
{ "model": "vllm/qwen3-coder",
  "providers": { "vllm": { "api": "openai-completions", "base_url": "http://gpu:8000/v1",
      "api_key": { "env": "VLLM_KEY" }, "headers": { "X-Team": "infra" },
      "models": { "qwen3-coder": { "context": 262144, "max_output": 32768, "reasoning": true,
                                   "cost": { "input": 0.5, "output": 1.5 } } } } } }
```

- `api` is `anthropic-messages`, `openai-responses`, `openai-completions` or `google-generative-ai`.
- A model takes `name`, `context`, `max_output`, `reasoning`, `efforts` (the levels it accepts), `temperature` (`false` if it rejects one), `images`, `cost` (USD per million tokens: `input`, `output`, `cache_read`, `cache_write`), `fast` (`{"tier": "priority", "factor": 2}`; see [Fast mode](#fast-mode)), and its own `api` and `base_url` when they differ from the provider's. oi's catalog has the same shape.
- `api_key` is `{"env": "VAR"}` or `{"keychain": "name"}`. Plaintext keys are rejected.
- `"cache_control": true` turns on prompt caching for a Claude proxy.

`ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL` and `GOOGLE_GEMINI_BASE_URL` override the built-in endpoints.

## Switching models

Switch any time with `/model` or `-m`, even mid-session. History carries over; one model's hidden reasoning is never sent to another. `oi -c` resumes on the model the session last used.

Effort (`/effort`, `--effort`) is clamped to the levels each model supports.

## Fast mode

Fast mode (`/fast`, `--fast`, `"fast": true`) runs the same model faster at premium pricing, where the provider serves it. oi's catalog lists each model's faster tier per provider, from models.dev, the way opencode reads it, and oi asks for it in the provider's own words:

| Where | Request |
|---|---|
| Messages API (`anthropic`, OpenCode Zen's Claude), tier `fast` | `speed: "fast"` |
| OpenAI-style APIs (`openai`, `xai`, OpenCode Zen's GPT, ...), tier `priority` | `service_tier: "priority"` |
| `vercel` (AI Gateway) | `providerOptions.gateway.serviceTier: "priority"` |
| `codex` (ChatGPT plans) | `service_tier: "priority"`: faster use of the plan's limits |

OpenRouter lists no faster tiers, so oi sends nothing there; neither does it to any model the catalog lists none for. A custom provider's model gets fast mode from its `fast` entry. The premium (the tier's `factor`, 2× when none is listed) is charged only when the provider confirms the call ran fast (`usage.speed`, `service_tier`, or Vercel's `provider_metadata.gateway`); a request that falls back to standard is billed as standard.

## Prompt caching

oi keeps the start of every request identical for the whole session, so each provider can cache it. The turn footer shows how much was cached:

```
4.0k in / 49 out · 40% cached · $0.0087
```

Set `prompt_cache` to `5m` (default), `1h` for sessions with long pauses between turns, or `off`.
