# HTTP Gateway

Exposes the State-Loop engine over HTTP for remote services and AI agents. Bundled in the [Node SDK](../sdk/README.md#installation); requires Node >= 22 with zero external dependencies.

## When Do You Need This?

| Scenario | Recommended setup |
|---|---|
| Service and engine on the same host | Not needed — use the [SDK](../sdk/README.md) directly and pass the authenticated actor |
| Local agent with its own ledger | Not needed — use the engine's [stdio MCP](../README.md#mcp-for-ai-agents) |
| Remote services or remote AI agents | **Use this gateway.** Issue one API key per agent/service |
| Enterprise login for the Approval Web UI | Not needed — see [Connecting Enterprise Login](../auth/README.md#connecting-enterprise-login) |

## Starting the Gateway

Run on the same host as the SQLite ledger (never store SQLite on a network share).

```sh
npx state-loop-client keys new --keys keys.json --name ap-bot-2026 --kind agent --id ap-bot --tenant t1
npx state-loop-client http --db ledger.db --config config.json --keys keys.json
```

**Do not run via `npx` as a long-lived daemon:** use `node node_modules/state-loop-client/cli.mjs http ...` so stopping the parent cleanly terminates the gateway.

When running from source, build the engine first, set `STATE_LOOP_ENGINE`, and replace `npx state-loop-client` with `node engine/sdk/node/cli.mjs`.

| Option | Purpose |
|---|---|
| `--keys` | API key file (see [API Keys](../auth/README.md#api-keys)) |
| `--login` | Enterprise login adapter module (see [Connecting Enterprise Login](../auth/README.md#connecting-enterprise-login)). At least one of `--keys` or `--login` is required |
| `--host` | Bind address (default `127.0.0.1`) |
| `--port` | Listen port (default `8080`) |
| `--origin` | Allowed browser CORS origin (exact match, e.g. `https://app.example`, repeatable). Non-browser clients without `Origin` are unaffected |
| `--engine` | Path to engine binary (defaults to `STATE_LOOP_ENGINE`, bundled binary, or `PATH`) |

**Config updates** take effect when submitted via the engine's rule-change flow without restarting the gateway. Set `ruleChanges.tenant` if remote approvers also approve rule changes.

**Remote access:** place an HTTPS reverse proxy in front forwarding to `127.0.0.1:8080`. Disable response buffering for `/v1/watch` and `/mcp`, allow upstream timeouts > 30s, keep upstream idle connections under 3 minutes (nginx 60s / Caddy 2m defaults work out of the box), and enforce per-IP connection/rate limits at the proxy.

**Browser clients:** send credentials via headers (e.g. `Authorization`). Since `EventSource` cannot send custom headers, consume `/v1/watch` with `fetch`. Never embed API keys in public web pages.

## Fair Queuing & Isolation

- Each identity has its own queue and round-robins across the shared engine (`/v1/call`: 1 active per identity; `/mcp`: up to 4 concurrent).
- Up to 100 concurrent requests and 32 MB buffered payload/response bytes per identity (excess returns `429`). Pipelined floods beyond 100 requests are disconnected.
- Request body upload timeout is 60s; disconnected requests are dropped before reaching the engine.
- Revoked keys are re-checked for requests queued longer than 5s and rejected with `401`.

## Service RPC: `POST /v1/call`

```sh
curl http://127.0.0.1:8080/v1/call -H "Authorization: Bearer $SL_KEY" \
  -d '{"v":1,"id":"7f3c","op":"state.context","input":{"entity":"order/7"}}'
```

- Request and response bodies follow [SPEC.md](../SPEC.md) sections 1 and 3 verbatim. Actor identity is always derived from authentication, never from the body.
- **Engine refusals still return HTTP 200** — inspect `ok` in the JSON body.
- **Use a unique `id` per request.** On disconnect or timeout, retry with the same `id` and payload for idempotency.

| HTTP | Meaning | Action |
|---|---|---|
| 400 | Body is not a JSON object or not valid UTF-8 | Fix request payload |
| 401 | Missing, expired, or disabled credentials | Rotate/refresh credentials |
| 403 | Disallowed `Origin` or actor kind | Check `--origin` or endpoint permissions |
| 413 | Request plus identity exceeds 4 MB | Store large payload externally via `after.ref` |
| 429 | Per-identity limit reached; request not executed | Back off per `Retry-After` and retry |
| 503, 504 | Engine exited or timed out (30s); outcome unknown | Retry with the same `id` |

## Event Stream: `GET /v1/watch`

Streams Server-Sent Events matching [Watch notifications](../README.md#watch-notifications), with `id` set to the event sequence number.

```sh
curl -N "http://127.0.0.1:8080/v1/watch?after=120" -H "Authorization: Bearer $SL_KEY"
```

- Resume cleanly after disconnect via `Last-Event-ID` header or `?after=<seq>`.
- Max 10 concurrent streams per identity (`429` beyond that).
- Active streams disconnect within seconds when a key is disabled.

## AI Agents: `POST /mcp`

Implements MCP Streamable HTTP (`2026-07-28` and legacy `2025-03-26` through `2025-11-25`). Restricted to `agent` API keys.

| Client | Configuration |
|---|---|
| Claude Code (`.mcp.json`) | `{"mcpServers":{"ledger":{"type":"http","url":"https://.../mcp","headers":{"Authorization":"Bearer ${SL_KEY}"}}}}` |
| Antigravity CLI (`.agents/mcp_config.json`) | `{"mcpServers":{"ledger":{"serverUrl":"https://.../mcp","headers":{"Authorization":"Bearer sl_..."}}}}` |
| Codex (`.codex/config.toml`) | `[mcp_servers.ledger]`, `url = "https://.../mcp"`, `bearer_token_env_var = "SL_KEY"` |

- **Issue separate keys for separate agents** so per-process notifications do not mix across conversations.
- **Agents cannot approve changes** — humans approve via the Web UI, host system, or [approval CLI](../README.md#approval-cli).
- Idle processes close after 1 hour (modern protocol respawns automatically; legacy sessions return `404` and require re-initialization).
- Engine exit (`503`) or 30s timeout (`504`) indicates an unknown outcome; retry change proposals with the same `key` and content.

## Access Logs

Prints one JSON line per request to stdout containing timestamp, actor, endpoint, operation, result code, HTTP status, and duration in ms (never payloads or keys). Errors are logged to stderr.

## Tests

```sh
cd engine/http && node --test
cd engine && python conformance/accept_mcp.py --engine "node http/testing/fake-engine.mjs"
```

Set `STATE_LOOP_ENGINE` before running. The second command runs the engine's MCP conformance suite over HTTP.

## File Layout

| File | Responsibility |
|---|---|
| `server.mjs` | Routing, auth/CORS gates, `/v1/call`, `/v1/watch`, resource caps, logging |
| `mcp.mjs` | `/mcp` Streamable HTTP bridge, headers, sessions, child processes |
| `turns.mjs` | FIFO concurrency queue with disconnect cancellation |
| `cli.mjs` | CLI entrypoint |
| `testing/` | Shared test helpers and `fake-engine.mjs` HTTP-to-stdio shim |
