# Authentication

The [HTTP gateway](../http/README.md) and [Approval Web UI](../web/README.md) use this module to identify callers. Services and AI agents authenticate with API keys; humans authenticate through your organization's existing login.

**The two paths are strictly non-interchangeable:** API keys can only identify `agent` or `service`, and login can only identify `human`. An agent can never approve a change regardless of which key it holds. These rules are defined in [`specs/http_entry.alang`](../../specs/http_entry.alang) and formally proven with Z3.

The commands below are included in the [Node SDK](../sdk/README.md#installation). When running from source, replace `npx state-loop-client` with `node engine/sdk/node/cli.mjs`.

## API Keys

**Issue:**

```sh
npx state-loop-client keys new --keys keys.json --name ap-bot-2026 --kind agent --id ap-bot --tenant t1 --days 365
```

The plaintext key is printed once; only its SHA-256 hash is stored in the file. `--name` is the key's label; `--id` is the actor ID recorded on each change. Omit `--days` for a non-expiring key.

**Rotate:** Issue a new key with the same `--id` and a new `--name`. Both keys remain valid simultaneously. Once the caller switches over, disable the old key.

**Disable:** Takes effect immediately without restarting; active watch streams disconnect within seconds.

```sh
npx state-loop-client keys disable --keys keys.json --name ap-bot-2026
npx state-loop-client keys list --keys keys.json
```

- Issue one key per agent or service; do not share keys so audit logs stay attributable.
- Restrict key file read/write permissions to the account running the gateway. Anyone who can edit the file can issue keys for themselves.
- When editing the file directly, any malformed field rejects the entire file fail-closed; no caller is admitted, and the reason is printed to stderr.

## Connecting Enterprise Login

**There is no built-in user database or login screen.** Your organization already has AD or SSO — write a small adapter module that reports the current user. For example, forward the browser cookie to your internal portal:

```js
// company-login.mjs
export async function identify({ headers }) {
  if (!headers.cookie) return null;
  const reply = await fetch('https://portal.example/api/session', { headers: { cookie: headers.cookie }, signal: AbortSignal.timeout(5000) });
  const user = reply.ok ? (await reply.json()).user : null;
  return user && { kind: 'human', id: user.id, tenant: 't1', roles: user.groups };
}

export async function handle(request, response) {
  if (!request.url.startsWith('/auth/login')) return false;
  response.writeHead(302, { Location: 'https://portal.example/login' }).end();
  return true;
}
```

```sh
npx state-loop-client web  --db ledger.db --config config.json --auth company-login.mjs     # Approval Web UI
npx state-loop-client http --db ledger.db --config config.json --login company-login.mjs    # HTTP gateway
```

- **`identify`:** Called on every request. Return `null` when unauthenticated; `roles` maps to `approval.roles` in your config.
- **`handle`:** Handles URLs starting with `/auth/`. Return `true` when handled.
- When using cookies, serve the web UI under the same hostname as your internal portal so the browser sends the cookie.
- If a reverse proxy authenticates users and passes identity via headers, ensure direct connections to the gateway are blocked so headers cannot be spoofed.
- Logout and account revocation rely on `identify` returning `null`; avoid caching identity results for long periods.

**No built-in OpenID Connect (OIDC) connector is included yet.** Only needed when you have no internal session endpoint to query; see [Addon 7-C](../../docs/work-orders/7-addons.md#7-c-oidc-login-optional).

## Tests

```sh
cd engine/auth && node --test
```

Verified against an existing OIDC-authenticated portal (staging copy with test accounts): approvals work through the existing login, and signing out immediately invalidates the old cookie.

## Updating Rules

`gates.mjs` is auto-generated — do not edit it by hand. After updating `specs/http_entry.alang`, regenerate it (requires `alang`, `z3`, and Node >= 22.13):

```sh
node engine/auth/gates.build.mjs
```
