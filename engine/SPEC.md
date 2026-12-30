# State-Loop Core Specification v1

This is the authoritative specification for the production core implemented in this directory. For motivation and design rationale, see the [shared interface draft](../docs/contract/v1-draft.md); where the two differ, this specification governs.
Any unspecified behavior fails closed: prefer rejecting over executing twice or leaking data.

**Two core principles:**
- **State over Action:** Agents do not wait for humans to define bespoke actions. They read state and propose the next state; policies bound to the data validate "before -> after".
- **Dual Loop:** The slow loop records lessons from failures; the fast loop reuses proven transforms at zero token cost. When the fast loop hits an edge case, it falls back to the slow loop and supersedes the old transform once fixed. Both loops pass through the same checks and approvals.

## 1. Startup and Transport

`state-loop-engine --db <sqlite-path> --config <config-path>` (see Section 11 for `mcp`, Section 12 for `approve`, Section 13 for `watch`/`hook`, Section 14 for `export`, and Section 15 for `rules`).

- One JSON envelope per line on stdin, one JSON reply per line on stdout in matching order, `\n`-delimited only, UTF-8. Exits with code 0 on EOF.
- Logs go to stderr only and must never contain payload values. Stdout carries replies only.
- The envelope is generated and trusted by the host:
  `{"actor":{"id":"ap-bot","kind":"agent","tenant":"t1"},"now":1000,"req":{"v":1,"id":"req-1","op":"change.get","input":{}}}`
- `actor.roles` (optional) lists groups for this human (e.g., `["finance"]`) matched against approval `roles`. Max 1000 items, 1-256 chars each. Host-supplied, never verified or stored by the engine.
- `now` is an integer in epoch milliseconds from 0 to 9004037014740991 (remains an exact integer after adding the max TTL). The engine never reads the system clock for deadlines or leases; multiple hosts must keep clocks synchronized. Expiration is strictly greater (`now > expiresAt` / `now > leaseUntil`). Expirations observed during reads are not persisted until the next write operation.
- No input may crash or terminate the engine: invalid JSON, invalid UTF-8, invalid fields, excessive nesting (>64 levels overall or >60 levels inside payloads), or lines >4 MB all return `E_INPUT` or `E_LIMIT` (with `id: null` if unreadable) and continue processing subsequent lines.
- Duplicate keys within any JSON object return `E_INPUT`.
- **Numbers:** Numbers in payloads (`after.inline`, `content`, `params`) and config must round-trip identically through IEEE-754 double precision; otherwise return `E_INPUT` advising string encoding (e.g., `9007199254740993`, `0.12345678901234567891`, `1e400` are rejected; `0.1`, `9007199254740994` are accepted). This prevents silent precision drift inside JS transforms.

## 2. Ledger

- Single SQLite file in WAL mode. Multiple engine processes may open the same file concurrently; killing any process at any time must leave data consistent on restart.
- Durability: once a successful reply is emitted, it must survive power loss (`synchronous = FULL`; on macOS also `fullfsync` and `checkpoint_fullfsync`).
- All write transactions and close-time checkpoints acquire the sibling lock file `<db>-engine.lock` to guard against the pre-3.51.2 SQLite [WAL-reset bug](https://www.sqlite.org/wal.html). The OS releases the lock automatically on crash. Reads do not acquire the lock.
- `application_id` is `0x534C4531`. `user_version` tracks schema version starting at 1 (version 3+ stores rules in the ledger—see Section 15). Non-engine files or newer schema versions refuse to start.
- Every transaction re-checks `user_version`; if upgraded concurrently by a newer engine, returns `E_LEDGER_NEWER` without reading or writing.
- Audit rows (`change.events`) are strictly append-only, enforced by SQLite triggers.

## 3. Replies

Success: `{"v":1,"id":"...","ok":true,"result":{...}}`
Failure: `{"v":1,"id":"...","ok":false,"error":{"code":"E_...","message":"...","retry":"no|refresh|wait|human","details":{...}}}` (`details` optional). For `E_STATE` on a specific change, `details.state` holds its current state. For `input` field errors, `details.help` explains how to inspect that operation's schema.

`retry` is fixed per error code: `no` (resending unchanged fails), `refresh` (re-read and revise), `wait` (check or retry later), `human` (requires human action).

| Error Code | `retry` | Meaning |
|---|---|---|
| `E_INPUT` | `no` | Missing, mistyped, or unknown field |
| `E_NO_POLICY` | `no` | No policy matches this entity |
| `E_SANDBOX` | `no` | Transform code rejected, threw, or timed out |
| `E_UNTRUSTED_REJECTED` | `human` | Untrusted text failed allowed schema or policy forbids agent action |
| `E_UNTRUSTED_MOVED` | `no` | Untrusted reference placed at a different path |
| `E_UNSUPPORTED` | `no` | Optional module or operation not supported |
| `E_LIMIT` | `no` | Size or attempt limit exceeded |
| `E_ACTOR_NOT_TRUSTED` | `no` | Identity not established by host |
| `E_ACTOR_KIND` | `no` | Actor kind cannot perform this operation |
| `E_NOT_REQUESTER` | `no` | Agents may only modify own changes and use own (or human/service) runs |
| `E_NOT_FOUND` | `no` | Not found (also returned for other tenants' records) |
| `E_KEY_REUSED` | `no` | Same key or request ID reused with different content |
| `E_STATE` | `refresh` | Operation invalid in current state |
| `E_STALE` | `refresh` | Entity modified concurrently |
| `E_CONTENT_CHANGED` | `refresh` | Check, approval, or execution targets an outdated revision |
| `E_CHECKS_PENDING` | `wait` | Required checks still pending |
| `E_CHECKS_FAILED` | `refresh` | Checks failed; revise per `issues` |
| `E_APPROVAL_REQUIRED` | `human` | More approvals required |
| `E_SELF_APPROVAL` | `human` | Requester/editor cannot approve own change |
| `E_NOT_APPROVER` | `human` | Caller is not a designated approver for the current stage |
| `E_ALREADY_DECIDED` | `no` | Caller already decided on this change |
| `E_EXPIRED` | `refresh` | Approval TTL expired |
| `E_ENTITY_BUSY` | `wait` | Entity has an `executing` or `uncertain` change |
| `E_IN_PROGRESS` | `wait` | Active lease prevents reconciliation or manual closure |
| `E_FENCE` | `no` | Caller does not hold the current execution fence |
| `E_RECEIPT_REQUIRED` | `no` | `done` report requires external receipt |
| `E_EVIDENCE_REQUIRED` | `no` | `not_done` or `refused` reconciliation requires evidence |
| `E_REASON_REQUIRED` | `human` | Reject, return, manual close, and external refusal require a reason |
| `E_ENTITY_MISMATCH` | `no` | Undo target belongs to another entity |
| `E_UNDO_IN_PROGRESS` | `wait` | Another undo is already in progress |
| `E_UNDO_NOT_SUPPORTED` | `human` | Change or entity cannot be undone |
| `E_LEDGER_NEWER` | `human` | Ledger or stored rules were written by a newer engine; upgrade required |
| `E_INTERNAL` | `wait` | Internal error; safe to retry with the same `id` |

`E_ACTOR_NOT_TRUSTED`, `E_ENTITY_MISMATCH`, `E_CHECKS_PENDING`, `E_CHECKS_FAILED`, and `E_APPROVAL_REQUIRED` are shared-interface codes not emitted by core stdio ops (except `E_APPROVAL_REQUIRED` in `change_ask_approval`, Section 11).

`E_SANDBOX` sets `details.reason` to `forbidden`, `timeout`, `memory`, `throws`, or `output`. `E_UNTRUSTED_REJECTED` messages must never contain raw untrusted text.

General rules:
- `v` must be 1; `id` is a 1-128 char string. Unknown fields in envelope or `input` return `E_INPUT`.
- Missing/mistyped required fields return `E_INPUT`; unknown `op` returns `E_UNSUPPORTED`.
- Validation order: schema -> actor kind (`E_ACTOR_KIND`) -> existence (`E_NOT_FOUND`) -> requester (`E_NOT_REQUESTER`) -> domain checks.
- Cross-tenant changes, runs, lessons, and refs always return `E_NOT_FOUND`.
- **Idempotent retries:** After a write succeeds, replaying the same `(tenant, actor.kind, actor.id, req.id)` with identical `op` and `input` returns the exact saved `result` without re-executing; mismatched `op` or `input` returns `E_KEY_REUSED`. Failed requests are not cached. Reads are unrestricted.
  - Exception: replaying `change.begin` or `change.renew` requires the issued fence to still be active (`executing` with matching `fence`); otherwise returns `E_FENCE` so stale workers do not re-execute.
- **Identifiers:** `entity` (1-256 chars) and `key` (1-128 chars) must not contain control characters (U+0000-U+001F, U+007F-U+009F, U+2028, U+2029).
- **Entity names with `untrusted`:** When `entity` matches any `untrusted` rule, both `entity` and `key` are restricted to ASCII alphanumerics plus `. _ : @ / -` (otherwise `E_INPUT`) so external text cannot leak through names visible to agents. Enforced on reads as well.

## 4. Configuration File

```json
{
  "policies": [
    {
      "entity": "order/*",
      "execution": "engine",
      "rules": [
        { "name": "cap", "path": "total", "op": "lte", "value": "10000.00", "message": "Amount exceeds cap" },
        { "name": "vendor-locked", "path": "vendor", "op": "immutable" },
        { "name": "jump", "path": "total", "op": "max_change", "value": "500.00" },
        { "name": "log", "path": "log", "op": "append_only" },
        { "name": "fields", "path": "$", "op": "only_fields", "value": ["total", "vendor", "log", "lines", "due"] },
        { "name": "due", "path": "due", "op": "format", "value": "date", "optional": true },
        { "name": "sku", "path": "lines.*.sku", "op": "unique" }
      ],
      "hostChecks": ["supplier-limit"],
      "approval": { "count": 1, "excludeRequester": true, "ttlMs": 86400000, "unless": { "path": "total", "op": "lte", "value": "1000" } },
      "undo": { "mode": "restore", "approval": { "stages": [
        { "name": "Manager", "people": ["amy", "bob"] },
        { "name": "Finance", "count": 2, "roles": ["finance"], "unless": { "path": "total", "op": "lte", "value": "1000" } }
      ] } },
      "maxRevisions": 5,
      "allowCode": true,
      "reuseAfter": 2,
      "allowImport": false
    }
  ],
  "untrusted": [
    {
      "entity": "mail/*",
      "paths": ["body", "attachments.*.text"],
      "agentWrites": false,
      "extract": [{ "kind": "pattern", "prefix": "INV-", "charset": "digits", "maxLength": 16 }]
    }
  ],
  "ruleChanges": { "mode": "loosening", "tenant": "default", "approval": { "roles": ["rule-admin"] } }
}
```

This file represents desired rules; active rules live in the ledger (Section 15).

- **`entity`:** Exact name or trailing `*` prefix. Exact matches win; otherwise longest prefix wins. Entities matching no policy cannot be modified.
- **`execution`:** `engine` (engine stores data and writes on approval) or `worker` (external worker executes).
- **`rules`:** Validated against `after.inline`.
  - Value ops: `lte`, `gte`, `eq`, `in`, `required`, `max_length` (Unicode scalar values), plus the six format/aggregate ops below.
  - `path` is dot-separated; `*` iterates array elements (all must pass; empty array passes). Bare `$` targets the root value.
  - `lte` and `gte` accept JSON numbers or decimal strings and use exact decimal comparison (non-numbers fail).
  - `eq` and `in` compare JSON values with strict types (`"1"` != `1`; `1` == `1.0`).
  - Missing path or `null` fails unless `"optional": true` (disallowed on `required` and delta rules). Wrong container types still fail.
  - `ref` payloads fail if any `rules` exist.
  - Each failing path emits `{"check":"rule:<name>","severity":"error","message":"...","path":"lines.2.qty"}` (up to 20 per rule, with a trailing count summary if more). Default engine messages never echo payload values.
- **Format & aggregate ops:**
  - `type`: `string`, `number`, `integer` (`1.0` counts), `boolean`, `object`, or `array`.
  - `format`: `date` (valid calendar `YYYY-MM-DD`), `datetime` (RFC 3339 with offset), or `email` (syntactic check).
  - `pattern`: full-string match supporting literals, `.`, ASCII `\d`/`\w`, `[A-Z0-9_]`, `[^...]`, `?`, `*`, `+`, `{n}`, `{m,}`, `{m,n}`, and top-level `|` (no grouping parentheses; invalid syntax fails startup).
  - `only_fields`: restricts immediate object keys to `value` (unknown key names truncated at 64 chars in `path`).
  - `unique`: requires `*` in `path`; flags duplicate values (using `eq` semantics) from the second occurrence onward.
  - `max_sum`: requires `*` in `path`; exact decimal sum <= `value`.
- **Delta rules (`execution: "engine"` only, no `*` in `path`):** Compare against `baseVersion` content (pass if entity does not exist or prior content is `null`):
  - `immutable`: non-null prior value must remain equal (absent prior value may be added).
  - `max_change`: `|after - before| <= value` in exact decimal (missing/non-numeric prior value passes so imported bad data can be repaired; missing/non-numeric `after` fails).
  - `append_only`: prior array must be a prefix of `after` array (missing/non-array prior value passes; non-array `after` fails).
- **`hostChecks`:** Check names reported by `service` via `change.report`.
- **`approval`:** Three forms sharing common options:
  - `count`: any N humans (0 = no approval).
  - `people` (human IDs) and/or `roles` (`actor.roles`): matching humans may approve (`count` defaults to 1).
  - `stages`: ordered stages, each with `name`* (1-64 chars), `count` (default 1, non-zero), `people`, `roles`, and optional `unless` (skips stage when true). Cannot combine with top-level `count`/`people`/`roles`.
  - Max 100 `people`, 100 `roles`, 1000 total required approvals across stages; role names cannot contain commas.
  - Since one person approves at most once, startup fails if designated `people` cannot satisfy stage counts (role/open stages are assumed satisfiable).
- **Other `approval` fields:** Top-level `unless` waives approval (missing path, type mismatch, or empty `*` evaluates false—unlike `rules`). `ttlMs` max 3162240000000 (100 years). `inChat` enables MCP in-chat prompts (Section 11) and does not invalidate pending changes when toggled.
- **`undo.mode`:** `restore` (`engine` only), `compensate` (`worker` only), or `none`.
- **`allowCode`, `reuseAfter`, `allowImport`:** `engine` only; `reuseAfter > 0` requires `allowCode: true`.
- **`untrusted`:** Paths hidden from agents (Section 9). All matching entries apply (union); `*` also matches object fields.
- **`ruleChanges`:** Rule-change governance (Section 15).
- **Defaults:** `rules`/`hostChecks`/`untrusted`/`extract`: empty; `approval.count`: 0; `excludeRequester`: true; `ttlMs`: 86400000; `inChat`: false; `undo.mode`: `none`; `maxRevisions`: 5; `allowCode`/`allowImport`/`optional`/`agentWrites`: false; `reuseAfter`: 0.
- **Invalid config fails startup** (non-zero exit): unknown fields (including legacy `actions`/`action`), unknown `op`, duplicate policy `entity`, empty `policies`, incompatible modes, nesting >60. If the ledger already holds rules, runs with ledger rules and logs a warning to stderr (Section 15).

## 5. Changes

Change object fields (empty values omitted or `null`):
`change`, `policy`, `entity`, `key`, `state`, `digest`, `baseVersion`, `after`, `summary`, `requester` (`kind:id`), `revisions`, `checks` (`{"rule:cap":"passed","host:supplier-limit":"pending"}`, values `pending`/`passed`/`failed`; `execute` for external refusal), `issues`, `approvals` (`[{"by":"human:amy","at":1000,"stage":"Manager"}]`, `stage` omitted if unstaged), `approvalsRequired`, `expiresAt`, `fence`, `leaseUntil`, `receipt`, `newVersion`, `undoOf`, `cancelRequested`, `run`, `createdAt`, plus:
- `imported`: created by `state.import`.
- `approvalStages`: when `pending` with designated approvers, list of `{"name","count","people","roles","given"}` (omitting skipped stages; `name: null` if unstaged; `null` if open headcount).
- `restoresVersion`: target version for `engine` restores.
- `supersededBy`: ID of the change that superseded this draft (Section 7).
- `formedReuse`: reusable action formed upon completing this change (Section 8).
- `before`: `{"version","content"}` at `baseVersion` (populated on completion for `engine`, via `change.report` for `worker`, else `null`). Omitted from agent replies.

**`digest`:** `"sha256:"` + lowercase hex SHA-256 of RFC 8785 canonical JSON of `{"after","baseVersion","entity","policy","summary","tenant"}` (plus `"undoOf"` for undo changes). Omitted `summary` hashes as `""`. Untrusted references in `after.inline` are expanded to raw values before hashing.

**`waitingFor`:** Array:
| State | Entries |
|---|---|
| `draft` with pending checks | `{"kind":"check","name":"<name>"}` per pending check |
| `draft` with failed check or external refusal | `{"kind":"revise"}` (alongside any pending checks) |
| `pending` | `{"kind":"approval","remaining":N}` (plus `"stage":"<name>"` when staged) |
| `approved` | `{"kind":"execute"}` |
| `executing` | `{"kind":"result"}` |
| `uncertain` | `{"kind":"reconcile"}` |
| `stale` | `{"kind":"refresh"}` |
| Others | `[]` |

**Leases:** `executing` with `now > leaseUntil` is treated as `uncertain` by all operations (including reads).

**Approval TTL:** `expiresAt = pendingAt + ttlMs` (none if no approval needed). When `pending` or `approved` and `now > expiresAt`, `change.decide` and `change.begin` return `E_EXPIRED` and transition the change to `voided` (reads also see `voided`).

**Policy changes invalidate open checks/approvals:** If a change's governing policy changed in `execution`, `rules`, `hostChecks`, `approval`, or `undo`, `change.report`, `change.decide(approve)`, and `change.begin` reject the call with `E_STATE` (`details.reason: "policy_changed"`), reset the change to `draft`, clear checks and approvals, re-run built-in rules under the new policy, and record a `policy_changed` event (or transition to `stale`/`voided` if entity version moved or undo is no longer permitted). `reject`, `return`, and `change.cancel` remain unaffected.

**Per-entity execution exclusivity:** While any change for `(tenant, entity)` is `executing` or `uncertain`, `change.begin` and `engine` writes for other changes on that entity return `E_ENTITY_BUSY` without mutating state.

## 6. Operations

`*` marks required fields. Unless noted otherwise, success returns `{"change":{...},"waitingFor":[...]}`.

### `engine.describe` (all, read)
Returns `{"version":1,"engine":"state-loop-engine","engineVersion":"...","sqlite":"...","ops":[...],"modules":["runs","untrusted"],"limits":{"inlineBytes":65536,"codeChars":32768},"help":"..."}`.
With `op`: returns `{"op","who":["agent",...],"does":"...","input":{JSON Schema}}` (or `E_INPUT` if unknown). `input` is a self-contained JSON Schema with no top-level `oneOf`/`anyOf`/`allOf`. Authoritative schemas live in [`src/operations.json`](src/operations.json).

### `state.read` (all, read)
`entity`*. Returns `{"entity","version","content","needsRepair"}`. Absent `engine` entities return `version: "0"`, `content: null`; `worker` entities return `null` for both. Engine writes increment versions `"1"`, `"2"`, ... `needsRepair` evaluates current non-delta policy rules against `content` (empty if `null` or no policy).

### `state.list` (all, read)
Optional `prefix` (1-256 chars, no control chars), `cursor` (1-256 chars, no control chars), `limit` (1-100, default 50). Returns `{"states":[{"entity":"...","version":"..."}],"cursor":"..."|null}` sorted by `entity`. Scoped to caller's tenant and `engine`-managed policies; hides legacy invalid `untrusted` entity names from agents; auto-skips filtered items to fill each page.

### `state.context` (all, read)
`entity`*. Single-transaction snapshot returning `entity`, `version`, `content`, `needsRepair`, `policy` (or `null`, with `approval.mayBeWaived` hiding `unless` thresholds and `approval.stages` when staged), `reuses` (latest 20 active), `lessons` (top 20 active by `hits` desc then creation order), `open` (in-flight changes `{"change","state","requester"}`), and optional `untrusted: {"paths":[...],"extract":[...]}`.

### `state.import` (`service`, `human`)
`entity`*, `key`*, `content`* (any JSON), `summary`. Requires `allowImport: true` and `execution: "engine"` (else `E_UNSUPPORTED`), and current version `"0"` (else `E_STALE`). Writes version `"1"` as a `done` change with `imported: true`, runs non-delta rules into `checks`/`issues` without blocking, skips `hostChecks`/approval, cannot be undone (`E_UNDO_NOT_SUPPORTED`), and does not feed lessons or reuse.

### `change.propose` (all)
`entity`*, `key`*, `baseVersion`* (1-256 chars), `summary` (max 1000 chars), `run`, plus exactly one of `after` (`inline` or `ref`+`sha256`), `code`+`params`, or `reuse`+`params`.
1. Missing policy -> `E_NO_POLICY`. Canonical `inline` > 65536 bytes -> `E_LIMIT`.
2. Duplicate `key` within same tenant and (same policy or same entity): identical submission (first or latest revision) returns existing change regardless of state or caller; mismatch returns `E_KEY_REUSED`. Checked before version checks. Includes undo and import keys.
3. For `engine`: `baseVersion != currentVersion` -> `E_STALE` (`details.currentVersion`); busy entity -> `E_ENTITY_BUSY`.
4. Creates change and runs built-in rules (`ref` under `engine` -> `E_INPUT`). If all checks pass: enters `pending` if approval required, else `approved` (and commits immediately to `done` in the same transaction for `engine`).
5. If approval is required but excluding the requester/editors leaves too few designated approvers to satisfy every stage, returns `E_SELF_APPROVAL` without creating the change.
6. Failed checks stay in `draft` (`ok: true`, reasons in `issues`), or immediately become `failed` if `maxRevisions == 0`.

### `change.revise` (requester, `human`; not `service`)
`change`*, `baseVersion`*, `summary`, plus `after` or `code`+`params`. Valid only in `draft` or `stale` (else `E_STATE`; superseded drafts include `details.supersededBy`). Clears checks, issues, and approvals, recomputes `digest`, increments `revisions`, and runs steps 3-6 of `change.propose`. Exceeding `maxRevisions` returns `E_LIMIT` (or transitions to `failed` if a check fails at the limit).

### `change.cancel` (requester, `human`; not `service`)
`change`*, `reason`*. `draft`/`pending`/`approved`/`stale` -> `voided`; `executing`/`uncertain` sets `cancelRequested` without changing state; others -> `E_STATE`.

### `change.undo` (`agent`, `human`)
`change`*, `key`*, `reason`*, `run`. Creates an undo change under the entity's current policy (`E_NO_POLICY` if none).
- Duplicate `key` for the same original change returns the existing undo; otherwise `E_KEY_REUSED`.
- Original must be `done` (else `E_STATE`), not itself an undo or import, and supported by current `undo.mode` matching execution mode (else `E_UNDO_NOT_SUPPORTED`).
- Concurrent open undo on the same change/entity -> `E_UNDO_IN_PROGRESS`.
- `restore`: requires `currentVersion == original.newVersion` (else `E_STALE`); restores prior content (or `null` if newly created) as a new version.
- `compensate`: `after` is `{"inline":{"compensate":"<orig>","receipt":<origReceipt>}}` executed by worker.
- Skips `rules`, still runs `hostChecks`. Governed by `undo.approval`; if the original was approved by someone other than its requester/editors, at least one human other than the undo requester must approve regardless of `undo.approval`.
- Completing (`done`) marks the original `undone` in the same transaction. Concurrent entity edits before commit void the undo. Undos cannot be revised (`E_STATE`).

### `change.restore` (`agent`, `human`)
`entity`*, `baseVersion`*, `toVersion`*, `key`*, `reason`*, `run`. Restores `engine`-managed data to `toVersion` (`"0"` restores to `null`), marking all intervening `done` changes `undone` in the same transaction (`undoOf` = earliest undone change, `restoresVersion` = `toVersion`). Requires `toVersion < baseVersion` (`E_INPUT`), `baseVersion == currentVersion` (`E_STALE`), `undo.mode == "restore"` and not crossing an import (`E_UNDO_NOT_SUPPORTED`). If any rolled-back change was approved by another human, requires another human to approve. Disables a reused action only when rolling back a single change that used it.

### `change.get` (all, read): `change`*.
### `change.list` (all, read)
`entity`, `state`, `waitingForMe`, `cursor`, `limit` (1-100, default 50). Ordered by creation, scoped to caller's tenant. `waitingForMe: true` (`human` only; others -> `E_ACTOR_KIND`) returns only unexpired `pending` changes the caller can currently approve, matching `approve` CLI behavior and auto-paginating.

### `change.events` (all, read)
`change`*, `cursor`, `limit` (1-100, default 50). Returns `{"events":[{"seq","at","type","actor","data"}],"cursor":...}` with monotonic DB-wide `seq`. Append-only via SQLite triggers.

### `change.report` (`service`)
`change`*, `check`* (without `host:`), `digest`*, `issues` (`[{"severity":"error"|"warning","message","path"}]`), optional `before` (`{"version"*,"content"*}`). Valid in `draft` only (`E_STATE`), matching `digest` (`E_CONTENT_CHANGED`) and configured check (`E_INPUT`). Zero `error` issues passes. `before` (`worker` + `inline` only, <=64 KB) must match `baseVersion` (mismatch transitions change to `stale` or `voided` with `ok: true`).

### `change.decide` (`human`)
`change`*, `decision`* (`approve`, `reject`, `return`), `digest`*, `reason` (required for `reject`/`return` -> `E_REASON_REQUIRED`), `via` (1-128 chars). Valid in `pending` (`E_STATE`) with matching `digest` (`E_CONTENT_CHANGED`).
- `approve`: enforces `excludeRequester` across all editors (`E_SELF_APPROVAL`), single decision per person (`E_ALREADY_DECIDED`), current stage membership and downstream stage satisfiability (`E_NOT_APPROVER`). When satisfied, moves to `approved` (and commits immediately for `engine`, or `stale`/`voided` if moved; `E_ENTITY_BUSY` leaves approval unrecorded).
- `reject`: transitions to `rejected`. Any designated approver (any stage) or the requester may `reject` or `return`.
- `return`: resets to `draft` with `waitingFor: [{"kind":"revise"}]` (subsequent `change.report` returns `E_STATE` until revised).

### `change.begin` (`service`, `worker` only)
`change`*, `currentVersion`*, `leaseMs`* (100-3600000). Requires `approved` (`E_STATE`). `currentVersion != baseVersion` transitions to `stale`/`voided` and returns `E_STALE`. Issues strictly monotonic per-entity `fence` starting at 1 and sets `leaseUntil = now + leaseMs`.

### `change.renew` (`service`)
`change`*, `fence`*, `leaseMs`*. Extends lease only when `executing` with current `fence` (`E_FENCE` / `E_STATE`).

### `change.finish` (`service`)
`change`*, `fence`*, `outcome`* (`done`, `not_done`, `refused`, `unknown`), `receipt` (1-512 chars), `newVersion` (1-256 chars), `reason` (max 4000 chars).
- Requires prior dispatch (`E_STATE`) and a fence issued for this change (`E_FENCE`).
- `done`: requires `receipt` (`E_RECEIPT_REQUIRED`); accepted for any fence issued to this change across `executing`/`uncertain`/`approved`/`stale`/`voided`. If content changed after dispatch, returns `E_CONTENT_CHANGED` and logs `late_report`. Duplicate `done` with a different receipt preserves original state/receipt, sets `"duplicate": true`, and logs `duplicate_done`.
- `not_done`, `refused`, `unknown`: require current `fence` and `executing` state. `not_done` returns to `approved` (or `voided` if canceled). `refused` requires `reason` (`E_REASON_REQUIRED`), returns to `draft` with `checks: {"execute":"failed"}` and `waitingFor: [{"kind":"revise"}]` (or `voided` for undos/canceled). `unknown` enters `uncertain`.

### `change.reconcile` (`service`, `human`)
`change`*, `outcome`*, `evidence` (`{"source","receipt","note","newVersion"}`). Active lease -> `E_IN_PROGRESS`; non-`uncertain` -> `E_STATE`. `done` requires `evidence.receipt` (`E_RECEIPT_REQUIRED`); `not_done`/`refused` require non-blank `evidence.source` and `evidence.note` (`E_EVIDENCE_REQUIRED`). `unknown` stays `uncertain` and logs evidence.

### `change.close` (`human`)
`change`*, `reason`. Active lease -> `E_IN_PROGRESS`; non-`uncertain` -> `E_STATE`; blank `reason` -> `E_REASON_REQUIRED`. Transitions to `voided` and releases entity busy lock.

## 7. Slow Loop: Lessons (`lesson.*`)

`lesson` object: `lesson`, `policy`, `kind` (`self_heal` or `note`), `checks` (sorted), `paths`, `text`, `hits`, `status` (`proposed`, `active`, `archived`), `author`.

**Auto-recorded `self_heal`:** When a change resolves prior check failures and reaches `done` (via `change.revise` or via re-proposal by the same requester on the same entity/policy, which voids earlier revision-waiting drafts with `supersededBy` and logs `superseded`), records one `active` `self_heal` lesson in the same transaction:
- `checks`: deduplicated, sorted failed check names (`rule:*`, `host:*`, `execute`).
- `paths`: deepest differing dot-paths between the last failed payload and the committed payload (`*` for array elements, `$` for root type changes, truncated at `untrusted` boundaries). Field names never seen by a human (not in rules/`untrusted`, not added by human/service/import, and not approved by another human in recent policy changes) are masked as `*` to prevent agent prompt-injection smuggling.
- `text`: engine-generated summary containing no payload values.
- Existing non-archived `self_heal` for `(tenant, policy, checks)` increments `hits` and unions `paths`.

**Operations:**
- `lesson.record` (`agent`, `human`): `entity`*, `text`* (1-500 chars), `checks` (default `[]`). Human notes start `active`; agent notes start `proposed`. `hits = 0`.
- `lesson.decide` (`human`): `lesson`*, `decision`* (`approve` or `archive`).
- `lesson.list` (all, read): `entity`, `status`, `cursor`, `limit` (1-100, default 50).

## 8. Fast Loop: Transform Code and Reuse

**`code`:** Requires `allowCode: true` (`E_UNSUPPORTED`). JavaScript arrow function `(state, params) => nextState` (max 32768 chars; `params` object, default `{}`).
- `state` receives opaque references at `untrusted` paths regardless of caller; returned references are expanded per Section 9.
- Supports ES2020 and standard built-ins (`Array`, `String`, `Object`, `JSON`, `Math`, `Map`, `Set`, `RegExp`); forbids filesystem, network, process, env, modules, timers, `eval`, `Function`, `Date`, `Math.random`, and async.
- Caps: 1 s CPU, ~64 MB memory, 5 s end-to-end wall timeout (excluding lock wait -> `E_INTERNAL`). Exceptions or non-JSON outputs return `E_SANDBOX`.
- Runs in a persistent isolated subprocess recycled after errors, 200 runs, or >32 MB resident memory, and terminated with the engine.

**Crystallizing a reuse:** After `reuseAfter` distinct non-undone `code` commits for the same `(tenant, policy, trimmed code, paramKeys)` (with all param keys <=64 chars and no existing identical reuse), creates an `active` reuse and sets `formedReuse`.
- `reuse.list` (all, read): `entity`, `cursor`, `limit`. Agent views strip comments and truncate string/regex literals and identifiers >64 chars to `...` (execution uses the full original code).
- `change.propose` with `reuse` + `params`: param keys must match (`E_INPUT`); missing/inactive/wrong-policy -> `E_NOT_FOUND`. Agent sandbox errors omit code exception text.
- Reuses are disabled (`active: false`) if a change using them is `rejected`, `failed`, or undone.

**Fallback & superseding:** If a `reuse` fails checks, it stays active while the change sits in `draft`. Fixing it with new `code` re-runs the reuse's latest 10 non-undone samples asynchronously after commit; if all 10 match with identical `paramKeys`, a new `active` reuse supersedes the old one (`supersededBy`).

**Policy changes:** On startup and rule swaps, if `rules` changed since a reuse was verified, all samples are re-validated against the new rules (including delta rules); any failure disables the reuse.

## 9. Optional Module: Untrusted Content (`untrusted`)

All matching `untrusted` entries apply (union). Non-null values at `paths` are replaced for agents with `{"$untrusted":"<ref>"}` across every reply, error, event, and cached retry (humans and services see raw values).
- **Shape mismatches hide the container:** If `body.text` is configured but `body` is a string, `body` itself becomes a reference (root mismatch hides the whole payload).
- **Agent code always sees references**, even when invoked by a human or service.
- **Redacting quotes:** Human/service text fields (`summary`, `reason`, `message`, `note`, `receipt`, lessons, reuse code) containing hidden substrings (>=4 trimmed chars, or >=8-char sentences) from the entity (or policy for lessons/reuses) are redacted to `[untrusted text]` in agent replies. Agent-authored text is not redacted.
- **Reference stability & placement:** Reference IDs are keyed (never raw hashes), deterministic per `(entity, path, value)`, and withhold `change.digest` from agents whenever hidden values are present. Returning a reference to its original path expands it back (subject to the 64 KB limit); moving it or fabricating a ref returns `E_UNTRUSTED_MOVED`.
- **Agent writes:** Writing free-form values to `untrusted` paths returns `E_UNTRUSTED_REJECTED` unless `agentWrites: true` (`null`/deletion allowed).
- **`untrusted.extract` (all, read):** `entity`*, `ref`*, `schema`* -> `{"value":...}`. Agents must match an exact configured `extract` schema (`enum`, `int_range`, or `pattern` with `prefix`, `charset: "digits"|"alnum"`, `maxLength`); mismatch returns `E_UNTRUSTED_REJECTED`.

## 10. Optional Module: Long-Running Work (`runs`)

`run` object: `run`, `state` (`active`, `waiting`, `cancelled`, `done`), `owner`, `budget`, `spent`, `questions` (`[{"question","text","choices","answer","answeredBy"}]`). Success returns `{"run":{...}}`.
- `run.start` (all): `run`* (1-128 chars), optional non-negative `budget`. Duplicate ID -> `E_KEY_REUSED`.
- `run.get` (all, read): `run`*.
- `run.charge` (`agent`, `service`): `run`*, positive integer `amount`*. Agents cannot charge another agent's run (`E_NOT_REQUESTER`). Exceeding `budget` -> `E_LIMIT`; non-`active` -> `E_STATE`.
- `run.ask` (`agent`): `run`*, `question`*, `text`*, `choices` (1-50 items, 1-500 chars). Moves `active` -> `waiting`. Agents cannot ask on another agent's run (`E_NOT_REQUESTER`).
- `run.answer` (`human`): `run`*, `question`*, `answer`* (must match `choices` if set -> `E_INPUT`). Moves `waiting` -> `active`.
- `run.cancel` (`human` or owner): `run`*, `reason`*. Cancels the run and all its non-terminal changes atomically.
- `run.finish` (owner): `run`*. Moves `active` -> `done`.
- `change.propose`/`change.undo` with `run` require an existing `active` run.

## 11. Optional Interface: MCP

`state-loop-engine mcp --db <sqlite> --config <config> --agent <agent-id> --tenant <tenant> [--approver <human-id>] [--roles <r1,r2>]`

Exposes agent-allowed operations as [MCP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio) tools over newline-delimited JSON-RPC 2.0 on stdio.
- **Identity & time:** Every call uses `actor = {"kind":"agent","id":<--agent>,"tenant":<--tenant>}`, system clock `now`, and a random request `id` (only `key`-bearing ops are safely retryable on disconnect).
- **Protocol revisions:** Supports `2026-07-28` (stateless, requires `_meta` version & capabilities, returns `resultType: "complete" | "input_required"`) and `2025-11-25` / `2025-06-18` / `2025-03-26` / `2024-11-05` (via `initialize`). Unknown versions return `-32022`; uninitialized calls (except `ping`) return `-32602`; unknown methods return `-32601`. Batches cap at 100 messages and 16 MB total reply size.
- **Tools:** Dot replaced with underscore (e.g., `change_propose`), read-only ops marked `annotations.readOnlyHint: true`, list ops default `limit: 10`. Omits `engine_describe`, and omits `untrusted_extract` if no `extract` rules exist. `after.inline` as a JSON-encoded object/array string returns `E_INPUT`. After `change_propose`/`revise`/`undo`/`restore`, waits up to 5 s if `waitingFor` has only `check` entries.
- **Trailing `updates`:** Every `tools/call` reply appends up to 5 newly relevant `agent:<--agent>` updates (`{"updates":[...],"more":N}`) once per process.
- **`instructions`:** Lists policy `entity` patterns and states that rules cannot be edited via MCP tools and must be submitted with `rules apply` (Section 15). Refreshes on reconnect.
- **In-chat approval:** Triggered on `2026-07-28` with form elicitation capability when `--approver` is set, policy `inChat: true`, the change is the agent's own, and the rendered diff fits <=4 lines x 72 columns with no hidden/RTL text or `ref`. Returns `input_required` with `elicitation/create` (`decision`: `approve`/`return`/`reject`/`later`, `reason`) and a single-use 1-hour `requestState`. Submitting calls `change.decide` as `--approver` with `via: "chat:agent:<--agent>"`. Also exposes `change_ask_approval` when enabled.

## 12. Optional Interface: Terminal Approval Tool

`state-loop-engine approve --db <sqlite> --config <config> --approver <human-id> --tenant <tenant> [--roles <r1,r2>]`

Interactive TTY-only approval tool (refuses non-TTY stdin/stdout). Lists changes waiting for `--approver` (20+ per page, including visible rule changes), polls every second for new arrivals (rings bell U+0007), renders full diffs (quoting user text, escaping control/RTL chars, wrapping at 72 cols with `↳`, falling back to parent object above 1 MB), and accepts `a` (approve), `b` (return—not available for rule changes), `c` (reject) with `via: "cli"` and the displayed `digest`.

## 13. Optional Interface: Proactive Notifications

Notifications reflect **current** state (coalescing intermediate steps) and persist any observed expirations using the system clock:
- `service`: every state transition (excluding rule changes).
- `human`: `pending` changes currently approvable by them (including visible rule changes) plus outcomes of their own proposals.
- `agent`: own proposals now needing revision (`draft` with all checks reported and `revise`) or finished (`stale`, `done`, `undone`, `rejected`, `failed`, `voided`).

Own actions do not self-notify; expirations do. Non-progress events (`approval`, `renewed`, `cancel_requested`, `late_report`, `repeated_done`, `duplicate_done`) do not notify.

### `watch`
`state-loop-engine watch --db <sqlite> --config <config> --as <agent|human|service>:<id> --tenant <tenant> [--after <seq>] [--roles <r1,r2>]`

Streams NDJSON `{"event","change","waitingFor","text"}` ordered by `event.seq`, polling every 0.5 s. Exits 0 on stdin EOF; exits 1 on 30 s read failure or `E_LEDGER_NEWER`.

### `hook`
`state-loop-engine hook --db <sqlite> --config <config> --agent <agent-id> --tenant <tenant>`

Reads hook JSON from stdin, locates a change result, exits 0 immediately if not waiting on others, or blocks up to 25 hours until an `agent`-relevant notification arrives—writing the summary to stderr and exiting with code 2 (waking Claude Code `asyncRewake`).

## 14. Optional Interface: Audit Export (`export`)

`state-loop-engine export --db <sqlite> --tenant <tenant> [--after <seq>] [--config <config>]`

Streams NDJSON ordered by `event.seq` for one tenant (excludes rule changes). Resumes via `--after <seq>`. Each line:
`{"tenant":"...","event":{...},"change":{...},"untrusted":true,"untrustedPaths":[...]}`
(`change` is the current full payload; earlier revisions retain `event.data.digest` only). Opens strictly read-only (`PRAGMA query_only = ON`, no lock file, no upgrades, no checkpoint, short batched read transactions). Supports reading ledgers from schema version 1 through current.

## 15. Rule Changes (`rules`)

Active rules live in the ledger; `config.json` is the desired state. All processes sharing a ledger run the ledger's active rules.

### Configuration
`"ruleChanges": { "mode": "loosening", "tenant": "default", "approval": { "roles": ["rule-admin"] } }`
- `mode`: `direct` (all immediate), `loosening` (default: tightening immediate, loosening & `ruleChanges` edits require approval), `all` (everything requires approval). Evaluated against the **ledger's** current `ruleChanges`.
- `tenant` (optional, 1-256 chars): exposes rule changes to approvers in that tenant; omitted restricts approval to the local terminal `approve` tool.
- `approval`: same as Section 4 except no `unless`, no `inChat`, `count >= 1`, `excludeRequester` defaults to `false`, `ttlMs` defaults to 604800000 (7 days).

### Storage & Lifecycle
- Stored as entity `state-loop/rules` in reserved tenant `""` (schema v3+; older engines refuse to open). Payload exempt from the 64 KB limit. Direct data operations against `state-loop/rules` return `E_INPUT`.
- **Version 1:** On a fresh or newly upgraded ledger, the config file becomes version 1 automatically on the first request (`requester: "agent:engine"`, `imported: true`).
- **Startup:** Never modifies ledger rules; logs a warning on stderr if the file differs or is unreadable (except `hook`).
- **Live activation:** Every transaction checks the ledger's rule version and reloads automatically if updated (re-validating reuses and untrusted scans), governed by `rules_gate` in `specs/change_contract.alang`.

### What Counts as Loosening
New rules are non-loosening only if every request blocked by the old rules remains blocked. Ambiguous diffs are treated as loosening. Each entity pattern in either config is compared using its effective governing policy:

| Aspect | Non-Loosening Condition |
|---|---|
| `lte`, `max_length`, `max_sum`, `max_change` | Same or smaller |
| `gte` | Same or larger |
| `in`, `only_fields` | Same or subset (`in` may narrow to `eq` of one member) |
| `type` | Same, or `number` -> `integer` |
| Other `op` | Identical |
| `optional` | Same or removed |
| Full rule set | Every old rule has a same-`path`, equally strict or stricter new rule |
| `hostChecks` | All old checks preserved |
| `approval` | All old stages preserved in order with >= count and <= approvers; `unless` same, narrower, or removed; `excludeRequester` not disabled; `ttlMs` not lengthened; `inChat` not enabled |
| `undo` | Same or changed to `none`; `undo.approval` compared even when originally count 0 |
| `execution` | Identical |
| `allowCode`, `allowImport` | Not enabled |
| `reuseAfter` | Same, larger, or changed to 0 |
| `maxRevisions` | Same or smaller |
| `untrusted` | All old paths preserved, `agentWrites` not enabled, no new `extract` |
| Editable entities | Same or subset |

### `rules apply`
`state-loop-engine rules apply --db <sqlite> --config <config> --as <agent|human|service>:<id> [--note <summary>]`
- Submits `config.json`: initializes v1 if empty; voids pending change if matching active; no-op if matching pending; commits immediately if no approval needed; otherwise creates a `pending` change (superseding any prior pending rule change) with `looser` warning `issues` (up to 100).
- Resubmitting an identical rejected config requires `--note`. Unsatisfiable `excludeRequester` fails fast. Prints notice that MCP tools cannot view rule changes (use `rules`). Exits 0 on apply/pending/no-op, 1 on error.

### Visibility & Operations
Visible only to a `human` who is a designated approver in the ledger's `ruleChanges.approval` AND either matches `ruleChanges.tenant` or uses the local terminal `approve` tool (when `tenant` is omitted). All other actors see `E_NOT_FOUND`. `change.decide(return)` acts as `reject`; `change.revise` and `change.undo` return `E_UNSUPPORTED`.

### `rules`
`state-loop-engine rules --db <sqlite> [--config <config>]` — strictly read-only; displays active version, diff against `--config`, pending change, and UTC rule-change history.

### `rules recover`
`state-loop-engine rules recover --db <sqlite> --config <config> --as human:<id>` — TTY-only emergency recovery replacing only `ruleChanges` from `--config` after displaying the diff, collecting a reason, and confirming `yes`. Records a `done` rule change (`type: "recovered"`) and voids any pending rule change.
