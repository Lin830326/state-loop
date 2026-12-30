# State-Loop Approval Web UI (`engine/web/`)

A browser-based approval desk for human reviewers to inspect changes waiting for their approval — comparing before/after diffs, check warnings, approval stages, and consequences — and approve, return for revision, or reject them. Also includes a [Lessons page](#lessons-page) to review and curate lessons shown to agents.

- **Zero third-party dependencies:** uses only Node >= 22 built-ins and is bundled in the [Node SDK](../sdk/node/README.md) for offline deployment.
- **Co-located with the ledger:** spawns the local `state-loop-engine` binary against a local SQLite ledger (never store SQLite on a network share).

---

## Prerequisites

Requires **Node >= 22** and the [Node SDK](../sdk/README.md#installation).

When running from source, build the engine first, set `STATE_LOOP_ENGINE` (or `--engine`), and replace `npx state-loop-client` with `node engine/sdk/node/cli.mjs`.

---

## Local Development & Testing

Local dev login (`--dev-auth`) **only binds to `127.0.0.1`** and refuses to start in production (`NODE_ENV=production`) or on non-loopback hosts. Browsers must connect via `127.0.0.1`, `localhost`, or `[::1]` (other `Host` headers return `403 E_HOST` to prevent DNS rebinding against passwordless dev login).

```sh
npx state-loop-client web --db ledger.db --config config.json --dev-auth
```

Open `http://127.0.0.1:3000` and pick a test account (use `--port` to change the port).

Default test users belong to tenant `t1`. Pass `--tenant t1` when initializing agents or supply custom test users via `--dev-users` (JSON array of `{ id, tenant, roles }`).

---

## Production Deployment

1. **Connect enterprise login:**
   Create a module exporting `identify(request)` and `handle(request, response)` (see [Connecting Enterprise Login](../auth/README.md#connecting-enterprise-login)):
   - `async function identify(request)`: returns `{ kind: 'human', id, tenant, roles }` or `null`.
   - `async function handle(request, response)`: handles `/auth/login?next=...`, `/auth/callback`, `/auth/logout` and returns `true` when handled.

   Start with `--auth`, `NODE_ENV=production`, and `--public-origin` (used for same-origin write checks):

   ```sh
   NODE_ENV=production \
   node /opt/state-loop/node_modules/state-loop-client/cli.mjs web \
     --db /var/lib/state-loop/ledger.db \
     --config /etc/state-loop/config.json \
     --auth /etc/state-loop/company-login.mjs \
     --host 127.0.0.1 \
     --port 3000 \
     --public-origin https://approval.internal.example
   ```

   Do not run via `npx` as a long-lived daemon.

2. **Place behind a reverse proxy (Nginx / Caddy / internal LB):**
   - Terminate TLS at the proxy and forward to `127.0.0.1:3000`.
   - Preserve the browser `Origin` header, restrict ledger file permissions to the service account, keep upstream idle connections under 3 minutes (Nginx 60s / Caddy 2m defaults work), and set `HttpOnly`, `SameSite=Lax` (or `Strict`), and `Secure` on session cookies.

---

## Rule Changes

When rule changes require approval, approvers in `ruleChanges.tenant` see `state-loop/rules` in their queue with every relaxation listed in check warnings. Because rules live in the config file, "Return for revision" behaves like "Reject".

---

## Lessons Page

Available at `/lessons` via the top navigation bar.

| Section | Contents | Actions |
|---|---|---|
| **Awaiting confirmation** | Agent-authored notes not yet visible to agents | Approve or Archive |
| **Active** | Human notes, approved agent notes, and auto-recorded self-heals | Archive |

- **Top 20 per policy:** agents see at most 20 active lessons per policy (ranked by hits, then creation order). Hidden lessons are visually marked so reviewers can archive unused ones to make room.
- **Review before approving:** agent-authored notes may reflect untrusted input and will be shown to all agents working on that policy once approved.
- **Archiving is permanent** and requires confirmation via a modal dialog (auto-recorded self-heals will be re-recorded if the same pattern recurs).
- **Optimistic status guard:** decisions include the on-screen status; if another reviewer already updated the lesson, the decision is not applied and the board refreshes.
- Up to 1000 lessons per status are loaded; a truncation notice appears if more exist.

---

## Security & Presentation Guarantees

- **What-you-see-is-what-you-approve:** submits the exact `digest` loaded on screen; if content (`E_CONTENT_CHANGED`) or state/policy (`E_STATE`) changed in the meantime, the server returns `409` with the refreshed detail and never auto-retries.
- **Honest outcome reporting:** `stale` and `voided` outcomes are explicitly labeled as not applied.
- **Untrusted content isolation:** strict CSP (`script-src 'self'`), `textContent`-only DOM rendering, `visible()` control/bidi escaping matching `engine/src/present.rs`, and Unicode FSI/PDI isolation around RTL text.
- **Unexpanded diff guard:** diffs beyond 200 items lock the Approve button until expanded; external `after.ref` payloads display the reference and SHA-256 instead of an inline diff.

---

## Tests

```sh
STATE_LOOP_ENGINE=/path/to/state-loop-engine \
node --test --test-timeout=60000 engine/web/test/*.test.mjs
```

- `test/present.test.mjs`: escaping, diffing, four content-source modes, outcome descriptions, path byte budgets, and RTL isolation.
- `test/lessons.test.mjs`: lesson ordering, top-20 visibility, hidden-character escaping, and truncation caps.
- `test/server.test.mjs`: production/loopback guards, auth/CSRF/host checks, self-approval/non-approver rejection, stale digest conflicts, and lessons API contracts.
- `test/browser.test.mjs`: end-to-end headless Chrome/Edge CDP tests covering login, approve/return/reject, multi-stage approvals, content change conflicts, `stale` banners, XSS and `\u202e` escaping, 375px mobile layout, keyboard-only flows, DNS-rebinding rejection, and the Lessons page.
