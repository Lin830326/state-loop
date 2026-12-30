# 1. Approval Web UI

**Summary:** Let managers open a browser to see changes waiting for their approval, inspect exact before -> after diffs, and approve, return, or reject them.

Previously, approvers could only approve in-chat or via the terminal `approve` command on the engine host—neither is suitable for everyday managers.

[Shared rules and setup](README.md) · Lives in `engine/web/` · Built with Node.js

## Read First

- Spec [Section 5](../../engine/SPEC.md#5-changes) (change fields and states) and Section 6 (`change.decide`)
- Spec Section 12: terminal approval tool—the web UI must offer the same guarantees
- [`src/present.rs`](../../engine/src/present.rs): how changes are formatted for humans (see tests at bottom)
- [Node.js SDK README](../../engine/sdk/node/README.md)

## Scope

1. **Queue:** Show only changes currently waiting for the signed-in human, with entity, requester, remaining time, approval stage, and summary.
2. **Details:** Line-by-line "before -> after" diff, check warnings/notes, prior approvers, and what happens after approval.
3. **Decision:** Approve, return for revision, or reject. Return and reject require a reason.
4. **Sign-in & Sign-out:** Ship a localhost-only dev sign-in first. Production sign-in connects to the organization's login or optional [corporate login connector](7-addons.md#7-c-corporate-login-connector-optional) using the same two functions below.
5. **Mobile-friendly** and fully operable with keyboard only.

**Out of scope:** Editing rules/config, batch approval, email notifications, full history browsing.

**Added later:** [Lessons page](../../engine/web/README.md) to approve agent-recorded lessons or archive unused ones (2026-12-27).

## Integration

The web server spawns the engine via the Node.js SDK and sends requests as the signed-in human. It must run on the same machine as the ledger.

```js
import { Engine } from '../sdk/node/index.mjs';

const engine = new Engine({ db: 'ledger.db', config: 'config.json' });
const amy = engine.human('amy', { tenant: 't1', roles: ['finance'] });   // from login session

const { change, waitingFor } = await amy.call('change.get', { change: id });
await amy.call('change.decide', { change: id, decision: 'approve', digest: change.digest, via: 'web' });
```

**Identity hook:** Organization login provides these two functions. Start with a dev stub with the same signature so it can be swapped cleanly:

```js
/** Return null when not signed in. */
async function identify(request) { return { kind: 'human', id: 'amy', tenant: 't1', roles: ['finance'] }; }

/** Handle /auth/login?next=..., /auth/callback, /auth/logout. Return true if handled. */
async function handle(request, response) { return false; }
```

**Finding pending items:** `change.list` with `state: 'pending'` returns the whole tenant regardless of stage. `watch` filters by stage: without `after`, it emits currently waiting items first and then streams new ones.

```js
for await (const news of amy.watch({ signal })) {
  if (news.change.state === 'pending') show(news.change);   // also emits outcomes for changes amy proposed, so filter
}
```

Using `watch` for the list has three caveats:

- **Items do not remove themselves.** When someone else approves first, the requester cancels, or the item moves to the next stage, no removal event arrives. Re-open a fresh `watch` without `after` on load/refresh.
- **No end-of-snapshot marker.** Treat 1-2 seconds of silence as end of initial list.
- **Each `watch` is a process.** Abort via `signal` when done or when the viewer disconnects.

Module 6 adds a direct query (`6-1`, `waitingForMe`); isolate list loading in a single function so it can switch cleanly.

**Where "before" content comes from:**

| Case | Before content |
|---|---|
| Engine-managed data | `state.read`. Before approval, `change.before` is `null` |
| External system data | `change.before`. If `null`, state clearly that prior content is unknown |
| Undo of external system data | `after` only holds executor instructions. Fetch `undoOf` via `change.get` and display what it did |
| External payload (`after.ref`) | No inline diff; show location and SHA-256 |

For engine-managed data, if `state.read` version differs from `baseVersion`, someone else already modified the entity—warn the approver that approving will not write. For external systems, `state.read` version is `null`, so skip this comparison.

## Pitfalls

- **Approve only what was shown.** Pass the `digest` from the rendered view—never re-fetch on click. On `E_CONTENT_CHANGED` or `E_STATE`, re-render and ask the user to review again; never auto-retry.
- **Success does not always mean written.** If the entity moved concurrently, approval succeeds with state `stale`. Render the outcome from `state` and `waitingFor`: completed, waiting for next stage, waiting for external system, or not written.
- **Content may be hostile.** Use `textContent`, never `innerHTML`, and enforce a strict CSP. Escape invisible and bidirectional control characters like `visible()` in `present.rs` (`\u{...}`) so what is displayed matches what is written.
- **Never hide truncated content.** If anything cannot be shown in full, say so explicitly.
- **CSRF protection:** Set `HttpOnly` and `SameSite` on cookies, and verify `Origin` on mutating requests.
- **Never trust names or roles sent by the browser.**
- **Dev sign-in must bind to `127.0.0.1` only** and refuse to start in production mode.

## Acceptance Criteria

- [ ] Real-browser automated test: sign in -> queue -> inspect diff -> approve -> data updated. Also test return and reject flows.
- [ ] Two-stage approval: stage 2 approver sees the change only after stage 1 approves.
- [ ] Unauthenticated users, non-approvers, and self-approvers are all rejected.
- [ ] If content changes after the page opens, clicking approve fails and shows the updated content.
- [ ] If the entity moves after the page opens, approving reports "not written" rather than success.
- [ ] Changes approved by someone else disappear after refresh.
- [ ] Payloads containing `<script>`, newlines, or `\u202e` render literally without executing or breaking layout.
- [ ] All four "before content" cases in the table above render accurately.
- [ ] At 375px width nothing is clipped or obscured, and approval can be completed using keyboard only.
- [ ] README documents installation and deployment behind a corporate network.
