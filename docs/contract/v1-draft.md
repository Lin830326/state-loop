# State-Loop Shared Interface v1 (Draft)

Status: draft; the 4 open questions in Section 12 may still change. The production Rust core lives in [`engine/`](../../engine/README.md) and implements this draft.
This document explains purpose and rationale; exact per-operation behavior is governed by [`engine/SPEC.md`](../../engine/SPEC.md).
Approval, undo, import, and supersede rules are specified in [`specs/change_contract.alang`](../../specs/change_contract.alang) and verified contradiction-free by Z3.

## 1. Purpose

Different organizations, languages, and agents use one shared set of JSON messages to change software state.

**Two core principles every engine must uphold:**

- **State over Action:** Agents do not wait for humans to define bespoke actions. They read state and propose the next state; policies bound to the data validate "before -> after". Organizations govern what data may become, not which buttons an agent may click.
- **Dual Loop:** The slow loop lets agents solve novel problems and record lessons after fixing rejections; the fast loop reuses proven transforms at zero token cost. When the fast loop hits an edge case, it falls back to the slow loop and supersedes the old transform once fixed. Both loops pass through the exact same checks and approvals.

**Fixed vs. Replaceable:**

- **Fixed:** Message format, states, error codes, shared conformance tests.
- **Replaceable:** Engine implementation (TypeScript or Rust), transport, rules, approval workflows, data connectors, identity providers.
- **Must always block:** Agent self-asserted identity, self-approval, post-approval content swaps, and duplicate execution.

This interface cannot govern writes that bypass it. If an agent also holds direct database or ERP credentials, approvals and undo cannot protect that data.

## 2. Four Actor Roles

| Role | `kind` | Responsibilities | Transport |
|---|---|---|---|
| Agent | `agent` | Read data, propose changes, revise or cancel own changes, propose undo | MCP, HTTP, CLI |
| Approver | `human` | Approve, reject, return for revision, close uncertain changes manually | Organization UI via HTTP, or bundled in-chat prompts / approval tool |
| Checker | `service` | Run organization rules and report results | HTTP, in-process |
| Executor | `service` | Claim approved changes, write to external systems, report outcomes | HTTP, in-process |

All transports carry identical message payloads:

| Transport | Wire Format |
|---|---|
| HTTP | `POST /v1/call` with one request body. Business rejections still return HTTP 200; 401, 413, and 5xx indicate transport or auth errors |
| Stdio | One request per line, one reply per line, `\n`-delimited only |
| MCP | Each agent-usable operation is exposed as a tool with `.` replaced by `_` (e.g., `change_propose`) |
| In-process | `call(request) -> reply` |

## 3. Messages

```json
{
  "v": 1,
  "id": "req-7f3a",
  "op": "change.propose",
  "input": {
    "entity": "erp/invoice/INV-2041",
    "key": "INV-2041",
    "baseVersion": "etag-88",
    "after": { "inline": { "status": "paid", "amount": "12500.00", "currency": "USD" } },
    "summary": "Pay INV-2041 for 12,500.00 USD"
  }
}
```

```json
{
  "v": 1,
  "id": "req-7f3a",
  "ok": true,
  "result": {
    "change": {
      "change": "chg-01",
      "entity": "erp/invoice/INV-2041",
      "policy": "erp/invoice/*",
      "state": "draft",
      "digest": "sha256:9c1e...",
      "requester": "agent:ap-bot"
    },
    "waitingFor": [{ "kind": "check", "name": "supplier-limit" }]
  }
}
```

```json
{
  "v": 1,
  "id": "req-7f40",
  "ok": false,
  "error": {
    "code": "E_STALE",
    "message": "Entity moved from etag-88 to etag-91",
    "retry": "refresh",
    "details": { "currentVersion": "etag-91" }
  }
}
```

- **`id`:** Unique per request. Retrying a write with the same `id` returns the same result without executing twice.
- **`key`:** Business idempotency key, unique within a tenant and policy (and remains unique even if the entity moves to another policy). Two agents submitting the same key produce one change; conflicting content is rejected.
- **Identity:** Determined by host login or API key, never carried in the request body. Only host code may act on behalf of another actor, with explicit authorization and audit logging.
- **Versions:** Always strings, compared strictly for equality, so ETags, row versions, or sequence numbers work directly.
- **Monetary amounts:** Strings, avoiding cross-language floating-point drift.
- **Payloads:** Inline JSON (`inline`), transform code (`code`, `params`), reusable action (`reuse`, `params`), or external reference (`ref`, `sha256`, external systems only).
- **Digests:** SHA-256 over RFC 8785 canonical JSON.
- **`waitingFor`:** Explicitly tells the caller what the change is waiting on so agents never guess.
- **Unknown fields:** Rejected in requests (`E_INPUT`) to catch typos; ignored in replies for forward compatibility.

## 4. Change Lifecycle States

| State | Meaning | Next States |
|---|---|---|
| `draft` | Waiting for checks, or returned/refused for revision | `pending`, `approved`, `failed`, `stale`, `voided` |
| `pending` | Waiting for human approval | `approved`, `draft` (returned or policy changed), `rejected`, `voided` |
| `approved` | Ready to execute | `executing`, `done` (engine-managed data), `draft` (policy changed), `stale`, `voided` |
| `executing` | External worker currently executing | `done`, `approved` (confirmed not done; retryable), `draft` (external refusal; needs revision), `uncertain`, `voided` (canceled and confirmed not done, or un-revisable undo refused) |
| `uncertain` | External execution outcome unknown | `done`, `approved` (proven not done), `draft` (proven refused), `voided` (closed by human, or same as above) |
| `stale` | Entity changed concurrently before execution | `draft` (revise on new version), `voided` |
| `done` | Confirmed complete | `undone` |
| `undone` | Undone after completion | Terminal |
| `rejected` | Rejected by an approver | Terminal |
| `failed` | Exhausted revision attempts without passing checks | Terminal |
| `voided` | Canceled, expired, or closed by human | Terminal; transitions to `done` if a late receipt proves execution succeeded |

- Editing content invalidates all prior checks and approvals. Policy changes likewise reset changes to `draft` for re-checking.
- At most one `executing` or `uncertain` change may exist per entity at any time, regardless of `baseVersion`.
- An `executing` change cannot be canceled immediately; cancellation is recorded (`cancelRequested`) and resolved once the outcome is known.
- An undo is itself a change subject to checks, approval, and execution; only after it finishes does the original transition to `undone`. Engine-managed data can also restore directly to an earlier version, marking all intervening changes `undone`.
- Approval may be split into ordered stages with designated approvers per stage; one person can approve at most once across all stages.

## 5. Operations

| Operation | Allowed Actors | Inputs | Behavior |
|---|---|---|---|
| **Read state** | | | |
| `engine.describe` | All | `op` | Returns protocol version, optional modules, and limits; with `op`, returns that operation's input JSON Schema |
| `state.read` | All | `entity` | Reads engine-managed content and version (`null` for external systems) |
| `state.context` | All | `entity` | Single-call snapshot: state, open issues, rules, reusable actions, lessons, and in-flight changes |
| `state.import` | `service`, `human` | `entity`, `key`, `content`, `summary` | Imports existing data even if non-compliant (flagging open issues); must be enabled by policy |
| **Propose next state** | | | |
| `change.propose` | All | `entity`, `key`, `baseVersion`, `after`, `code`, `reuse`, `params`, `summary` | Proposes a change |
| `change.revise` | Requester, `human` | `change`, `after`, `code`, `params`, `baseVersion`, `summary` | Updates content and re-runs checks |
| `change.cancel` | Requester, `human` | `change`, `reason` | Cancels a change |
| `change.undo` | `agent`, `human` | `change`, `key`, `reason` | Proposes an undo change |
| `change.restore` | `agent`, `human` | `entity`, `baseVersion`, `toVersion`, `key`, `reason` | Restores engine-managed data to an earlier version, undoing all later changes |
| `change.get` | All | `change` | Returns change record and `waitingFor` |
| `change.list` | All | `entity`, `state`, `cursor`, `limit` | Lists changes |
| `change.events` | All | `change`, `cursor`, `limit` | Chronological append-only audit events |
| **Check & approve** | | | |
| `change.report` | `service` | `change`, `check`, `digest`, `issues`, `before` | Reports one check result; for external systems, `before` carries prior content and version for approver diffing |
| `change.decide` | `human` | `change`, `decision`, `digest`, `reason`, `via` | `approve`, `reject`, or `return` |
| **External execution** | | | |
| `change.begin` | `service` | `change`, `currentVersion`, `leaseMs` | Claims execution lease; returns `fence` and lease expiry |
| `change.renew` | `service` | `change`, `fence`, `leaseMs` | Extends an active execution lease |
| `change.finish` | `service` | `change`, `fence`, `outcome`, `receipt`, `newVersion`, `reason` | Reports `done`, `not_done`, `refused` (with reason), or `unknown` |
| `change.reconcile` | `service`, `human` | `change`, `outcome`, `evidence` | Resolves an `uncertain` change after verification |
| `change.close` | `human` | `change`, `reason` | Closes an `uncertain` change manually when outcome cannot be proven |
| **Dual loop** | | | |
| `reuse.list` | All | `entity`, `cursor`, `limit` | Lists reusable actions |
| `lesson.record` | `agent`, `human` | `entity`, `text`, `checks` | Records a lesson; agent-recorded lessons require human confirmation |
| `lesson.decide` | `human` | `lesson`, `decision` | Activates or archives a lesson |
| `lesson.list` | All | `entity`, `status`, `cursor`, `limit` | Lists lessons |

- `digest` covers entity, policy, version, content, and summary. Approving must echo the reviewed `digest`; content swaps are rejected.
- When content contains text hidden from agents, `digest` is withheld from agents so they cannot brute-force hidden values.
- Anyone who edited content is treated as a requester and cannot approve their own edit.
- For external systems, `before` must match `baseVersion`; mismatches transition to `stale` rather than prompting approvers. Agents never see `before` and must read external systems with their own permissions.
- Externally refused changes return to `draft` with the reason in `issues` so the requester can revise rather than retrying endlessly.
- Lease expiry without a report moves the change to `uncertain`—never auto-retried.
- A late `done` report from a superseded executor is still accepted (the external write happened); late `not_done` reports are rejected.

## 6. Organization-Specific Configuration

All domain differences live in host config, never in engine code. Policies bind to entities, not actions:

```json
{
  "policies": [
    {
      "entity": "erp/invoice/*",
      "rules": [
        { "name": "vendor-locked", "path": "vendor", "op": "immutable" },
        { "name": "jump", "path": "total", "op": "max_change", "value": "500.00" }
      ],
      "hostChecks": ["supplier-limit"],
      "approval": { "count": 1, "excludeRequester": true, "ttlMs": 86400000 },
      "execution": "worker",
      "undo": { "mode": "compensate" }
    }
  ]
}
```

| Configurable Aspect | Options |
|---|---|
| Rules | Built-in `rules` check end state and deltas (`immutable`, `max_change`, append-only, field allowlists, types, formats, uniqueness, sums); `hostChecks` invoke external validators |
| Approval workflow | None, single, multi-approver; named people or roles; ordered stages; self-approval toggle; TTL; threshold exemptions (`unless`) |
| Data binding | `engine` (engine stores data and writes immediately on approval) or `worker` (external service executes) |
| Identity & roles | Organization login or API keys mapped to tenant, `kind`, and `actor.roles` |

- Entities matching no policy cannot be modified.
- Entity names (`entity`) are always visible to agents—use opaque IDs, never untrusted filenames or email subjects. For policies with untrusted fields, the engine rejects entity names containing whitespace or non-alphanumeric characters.
- Delta rules require knowing prior state and apply only to `engine`-managed data; for `worker` data, host checks perform delta validation.

## 7. Errors

`retry` guides agent recovery: `no` (resending unchanged will fail), `refresh` (re-read and revise), `wait` (check or retry later), `human` (human intervention required).

| Error Code | `retry` | Meaning |
|---|---|---|
| `E_INPUT` | `no` | Missing, mistyped, or unknown field |
| `E_NO_POLICY` | `no` | No policy matches this entity |
| `E_SANDBOX` | `no` | Transform code rejected, threw, or timed out |
| `E_UNTRUSTED_REJECTED` | `human` | Untrusted text failed its allowed extraction format |
| `E_UNTRUSTED_MOVED` | `no` | Untrusted reference moved to a different path |
| `E_UNSUPPORTED` | `no` | Optional module not supported by this engine |
| `E_LIMIT` | `no` | Size or attempt limit exceeded |
| `E_ACTOR_NOT_TRUSTED` | `no` | Identity not established by host |
| `E_ACTOR_KIND` | `no` | Actor kind not permitted for this operation |
| `E_NOT_REQUESTER` | `no` | Agents may only modify their own changes |
| `E_NOT_FOUND` | `no` | Not found (also returned for other tenants' records) |
| `E_KEY_REUSED` | `no` | Same `key` submitted with different content |
| `E_STATE` | `refresh` | Operation invalid in current state |
| `E_STALE` | `refresh` | Entity modified concurrently |
| `E_CONTENT_CHANGED` | `refresh` | Check or approval targets an outdated revision |
| `E_CHECKS_PENDING` | `wait` | Required checks still pending |
| `E_CHECKS_FAILED` | `refresh` | Checks failed; revise according to `issues` |
| `E_APPROVAL_REQUIRED` | `human` | More approvals required |
| `E_SELF_APPROVAL` | `human` | Requester/editor cannot approve own change |
| `E_NOT_APPROVER` | `human` | Caller is not a designated approver for the current stage |
| `E_ALREADY_DECIDED` | `no` | Caller already decided on this change |
| `E_EXPIRED` | `refresh` | Approval TTL expired |
| `E_ENTITY_BUSY` | `wait` | Another change on this entity is `executing` or `uncertain` |
| `E_IN_PROGRESS` | `wait` | Active lease prevents reconciliation/closure |
| `E_FENCE` | `no` | Caller does not hold the current execution fence |
| `E_RECEIPT_REQUIRED` | `no` | `done` report requires external receipt |
| `E_EVIDENCE_REQUIRED` | `no` | `not_done` or `refused` reconciliation requires evidence |
| `E_REASON_REQUIRED` | `human` | Reject, return, manual close, and external refusal require a reason |
| `E_ENTITY_MISMATCH` | `no` | Undo target belongs to a different entity |
| `E_UNDO_IN_PROGRESS` | `wait` | Another undo is already in progress |
| `E_UNDO_NOT_SUPPORTED` | `human` | Policy does not allow undo for this change |
| `E_LEDGER_NEWER` | `human` | Ledger was upgraded by a newer engine; upgrade the engine |
| `E_INTERNAL` | `wait` | Internal engine error; safe to retry with the same `id` |

## 8. Five Reference Scenarios

| Scenario | Operation Sequence |
|---|---|
| Agent edits an order past a limit | `state.context` -> `change.propose` fails checks -> `change.revise` (or re-propose) -> `done`, recording a lesson for future agents |
| Repeating the same task | Reuse ID returned on completion or via `state.context` -> `change.propose` with `reuse`, zero re-reasoning |
| Python reporting platform with manager approval | `change.propose` (external `ref` + `sha256`) -> `change.report` -> `change.decide` -> `change.begin` -> `change.finish` |
| External system refuses after approval | `change.begin` -> `change.finish` (`refused` + reason) -> agent `change.revise` -> re-check & re-approve -> `done`, lesson recorded |
| ERP payment times out mid-flight | `change.begin` -> `change.finish` (`unknown`) -> query ERP -> `change.reconcile` with evidence -> `done`, or retry only if proven `not_done` |

Reconciliation payload for the last scenario:

```json
{
  "v": 1,
  "id": "req-91c2",
  "op": "change.reconcile",
  "input": {
    "change": "chg-01",
    "outcome": "done",
    "evidence": { "source": "erp", "receipt": "PAY-77120" }
  }
}
```

## 9. Optional Modules

The 22 operations above and the transform sandbox (required by the fast loop) form the core. Optional capabilities are advertised by `engine.describe` (otherwise returning `E_UNSUPPORTED`):

- **Long-running work:** Jobs, questions, batch cancellation, and cost caps.
- **Untrusted content isolation:** Replaces external text with opaque references to prevent prompt injection.
  - Agent-authored transform code always sees opaque references regardless of who executes it.
  - By default, agents cannot overwrite hidden paths with free-form values and may only extract values matching configured patterns (e.g., `INV-` + digits), preventing gradual exfiltration.
  - Human-authored summaries, reasons, and lessons referencing hidden text are redacted before delivery to agents.

## 10. Compatibility Rules

- Within the same major version `v`, operations are never removed, field meanings never change, and inputs are never tightened.
- New operations, optional fields, and error codes bump the minor version only; clients handle unknown error codes via `retry`.
- An engine claims conformance only by passing the shared conformance suite. Both prototypes passed; the production release uses the Rust core in `engine/`.
- Database table schemas are outside this wire contract and will only be frozen if two engines need to open the same ledger concurrently.

## 11. Gaps in the Legacy Core

Audited against State-Loop 0.10.0 plus undo fixes (2026-12-25):

| Capability | Legacy StateKernel | Legacy Tool Firewall |
|---|---|---|
| Propose inline state without writing JS | Yes | N/A |
| Reject stale versions | Yes | No |
| Content-conditional approval | Yes | Yes |
| Block agent self-approval | Yes | Yes (with login check) |
| Block requester self-approval | **No** | Yes |
| Business key idempotency | **No** (creates duplicates) | Yes |
| Reconcile uncertain outcomes | Halts and reports only | Yes |
| Bind approval to content digest | **No** | Yes (checks draft before exec) |
| Approval TTL & multi-approver | **No** | **No** |
| Return for in-place revision | **No** (must re-propose) | **No** |
| Block requester undoing others' approvals | **No** | **No** |
| Step-by-step audit trail | **No** (final state only) | **No** |
| Cross-process / cross-language workers | **No** | **No** (in-process Node only) |

## 12. Open Decisions

| | Question | Draft Default |
|---|---|---|
| 1 | May agents propose undo? | Yes, subject to standard checks and approval |
| 2 | Store payloads inside the ledger? | Up to 64 KB inline; larger payloads store `ref` + `sha256` only |
| 3 | Default approval TTL? | 24 hours |
| 4 | Keep legacy `StateKernel` API? | Yes, coexists without forced migration |

## 13. Out of Scope for v1 Draft

- HTTP transport: the core binary provides stdio and [MCP mode](../../engine/README.md#direct-use-by-ai-agents-mcp) (HTTP entry lives separately in `engine/http/`).
- Multi-host failover clustering.
- Audit export, retention/deletion, and cross-change event queries.
- Listing all entities or jobs.
- Built-in email or webhook delivery (use [`watch`](../../engine/README.md#proactive-notifications) to forward events from the host).
- Live config reload without restart: now supported in the core—see [Changing rules](../../engine/README.md#changing-rules).
- Real power-loss testing (durability settings are enabled, tested via process kill so far).

Gaps found during prototyping were folded into the core: importing existing data, learning lessons across re-proposals, returning newly crystallized actions on completion, rejecting precision-losing numbers, and preventing older engines from opening upgraded ledgers.
