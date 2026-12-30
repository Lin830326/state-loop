# 2. HTTP Entry & API Keys

**Summary:** Let remote systems and AI agents talk to the engine over HTTP while authenticating every caller.

**Done.** See [HTTP entry](../../engine/http/README.md) and [authentication](../../engine/auth/README.md) for usage. The original requirements follow. Remaining future work: two physical machines, reverse proxy + HTTPS testing, and MCP OAuth.

The engine itself only speaks newline-delimited JSON over stdio on the same host. This module sits in front of the engine without modifying it.

[Shared rules and setup](README.md) · Lives in `engine/http/` and `engine/auth/` · Built with Node.js

## Read First

- Spec Sections 1 & 3: envelopes, replies, errors, and retries
- Spec Section 11: engine MCP mode
- [`sdk/node/index.mjs`](../../engine/sdk/node/index.mjs): how the existing SDK manages the engine process
- Official MCP specs: [Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http) and [Authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)

## Scope

1. **Authentication (`engine/auth/`):** API keys for services and agents, plus a pluggable interface for organization human login.
2. **System endpoint:** `POST /v1/call`, one operation in, one reply out.
3. **AI agent endpoint:** `POST /mcp`, following MCP Streamable HTTP.
4. **Notifications:** `GET /v1/watch`, streaming events via Server-Sent Events.

**Out of scope:** Human login UI (see [Human login](#human-login-optional)), multi-host clustering, billing/rate metering, account management UI. TLS termination belongs to the reverse proxy in front.

## Integration

**Identity hook:** All three endpoints and the approval web UI share the same two functions:

```js
/** Return null when unauthenticated or invalid. */
async function identify(request) { return { kind: 'agent', id: 'ap-bot', tenant: 't1', roles: [] }; }

/** Browser login routes: /auth/login?next=..., /auth/callback, /auth/logout. Return true if handled. */
async function handle(request, response) { return false; }
```

- Services and agents authenticate via `Authorization: Bearer ...`. Config stores only key hashes along with their fixed `kind`, `id`, and `tenant`.
- Each key represents exactly one identity. An agent key can never act as a human.
- MCP recommends OAuth; API keys work immediately, with OAuth as a follow-up so agents can open interactive login prompts.

### Human Login (Optional)

**This module does not build a user directory or login screen.** Most enterprises already have AD or SSO; we only need to know who is signed in and their roles:

| Scenario | Approach |
|---|---|
| Engine embedded inside your own app | Skip this module; use the SDK directly and pass the signed-in user |
| Corporate auth proxy or existing login | Provide a module exporting `identify` and `handle`, passed at startup |
| Neither, but you have an OIDC IdP | Install optional [corporate login connector](7-addons.md#7-c-corporate-login-connector-optional) |

- This interface may only return `human`; API keys may only return `agent` or `service`. The two never cross.
- Without a human login hook, humans cannot access HTTP endpoints while agents and services continue working normally.

**`POST /v1/call`**

```json
{ "v": 1, "id": "7f3c...", "op": "change.get", "input": { "change": "..." } }
```

The body is `req` from Spec Section 1. **Embed the raw bytes verbatim inside the envelope** without parse-and-re-serialize. Re-serializing turns `9007199254740993` into `...992` and drops duplicate keys before the engine can reject them.

1. Validate UTF-8 and that the body is a single JSON object (otherwise return 400). Do not rely solely on the engine's duplicate-key rejection to stop injected identity fields.
2. Replace newlines with spaces and wrap as `{"actor":...,"now":...,"req":<raw>}` on one line.
3. Add a raw-forwarding method to `sdk/node/index.mjs` that sends raw text and returns raw text while reusing its timeout, restart, and retry logic.

- Replies follow Spec Section 3 verbatim. Engine rejections (`ok: false`) still return HTTP 200 because the request itself was processed.
- HTTP 400 for invalid JSON, 401 for unauthenticated, 413 for payload too large, 504 for engine timeout. The engine's 4 MB limit includes the envelope (which grows with role lists), so measure the assembled line length.
- Requests containing `actor` or `now` are rejected by the engine with `E_INPUT`.
- **Callers supply `id`; retrying with the same `id` after a disconnect is idempotent.**

**`POST /mcp`**

The engine's `mcp` mode binds an agent identity at process start, so spawn one process per agent and forward HTTP messages to it.

- **Older revisions (`2025-03-26` through `2025-11-25`)** require `initialize` and hold session state in the process. Issue a random `Mcp-Session-Id` on `initialize`, route subsequent requests by session ID after verifying identity ownership, and reap idle sessions.
- **`2024-11-05`** uses a different HTTP transport and is unsupported.
- **`2026-07-28`** is stateless; each agent shares one process. Note two effects: notifications like "previous change returned" may surface in another conversation of the same agent, and while one call waits for checks (up to 5 s), other calls for that agent queue behind it. Use distinct keys for distinct agents.
- Validate MCP HTTP headers (`MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`) in the HTTP layer and reject mismatches per the official spec.
- Notifications (messages without `id`) produce no engine reply; return HTTP 202 directly so replies never shift out of sync.
- Omit `--approver` by default so remote agents cannot use in-chat approval; enable only for testing.

**`GET /v1/watch`**

Set SSE `id` to `event.seq`. On reconnect, browsers send `Last-Event-ID`; pass it as `after`. Initial connections may specify `?after=`.

## Pitfalls

- **Reply misrouting.** The engine replies in FIFO order. Under concurrent load with mid-flight disconnects or timeouts, replies must never go to the wrong caller.
- **Disconnect does not mean unexecuted.** A request already sent to the engine may have committed even if the client dropped.
- **DNS rebinding / browser access to `127.0.0.1`.** Enforce `Origin` checks (also required by MCP).
- **Bind `127.0.0.1` by default.** Listening on non-loopback interfaces must be explicitly configured.
- **Logs record only actor, op, result code, and duration**—never payloads or keys.
- Run on the same machine as the ledger; never store the ledger on a network filesystem.

## Acceptance Criteria

- [x] All 34 tests in `accept_mcp.py` pass over HTTP via [`fake-engine.mjs`](../../engine/http/testing/fake-engine.mjs).
- [x] Dedicated tests cover all "MUST" HTTP header requirements from the MCP specification.
- [x] Large integers, duplicate keys, and injected envelope fields are rejected identically to direct stdio access.
- [x] Impersonating another actor, approving with an agent key, and cross-tenant reads all fail.
- [x] Expired, revoked, and unknown keys all fail; revoking a key disconnects active streams.
- [x] Custom enterprise login modules can only produce `human` identities.
- [x] 50 concurrent callers with random disconnects: zero misrouted replies.
- [x] Killing the engine mid-request and retrying with the same `id` executes exactly once.
- [ ] Real AI agent connecting from another physical machine completes proposal and approval (currently tested across OSes on one physical host).
- [x] README documents issuing, rotating, and revoking keys, plus plugging in corporate login.

> `accept.py` cannot be pointed at HTTP directly because it injects arbitrary timestamps and identities, which the HTTP entry intentionally forbids.
