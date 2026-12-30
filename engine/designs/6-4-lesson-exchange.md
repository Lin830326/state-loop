# Design Proposal 6-4: Lesson Exchange (Export and Import)

> **Status:** On 2026-12-27 the maintainer chose a zero-engine-change approach built as an optional add-on (now complete). **Exact behavior is governed by the [add-on specification](../addons/lessons/SPEC.md)**; this document preserves the original design rationale.  
> **Differences from this proposal:** No `lesson.import` operation, no new ledger columns, and no `proposed` imported lessons in the ledger. Unconfirmed lessons stay in a file until a human confirms them, then are recorded via `lesson.record` as `note` (Option B in Section 2.2).  
> **Packaged as an add-on:** Not every organization needs it—see `docs/work-orders/7-addons.md` (7-A).  
> **Work order:** `docs/work-orders/6-engine-core.md` (6-4).  
> **Scope:** Covers slow-loop `lessons` only; **explicitly excludes reusable code actions (`reuses`)**.

## Decisions

| Question | Decision | Rationale |
|---|---|---|
| Imported `self_heal` is still `proposed` when local ledger learns the same check | **Option A** (Section 2): archive the imported entry and create a local `active` entry | Local proof activates immediately without promoting unreviewed external content |
| Human imports lessons | **Always starts as `proposed`**, then confirmed one by one via `lesson.decide` | Imports are batched; confirmation must be reviewed per lesson |
| Per-policy `allowLessonImport` switch | **Omitted** | Imported lessons have no effect until confirmed (provided agents cannot see them—see 5.2). `state.import` needs a switch because it mutates data immediately |
| Check name absent from target policy | **Skip that lesson** and report it in the reply; no `allowUnknownChecks` flag | Dead lessons waste the 20-lesson `state.context` budget; use `checkMap` to rename |

Section 5 lists gaps in the initial proposal that must be addressed in any spec.

---

## 1. Goals and Boundaries

Enable one department (tenant or ledger) to share proven lessons safely with another while preserving State-Loop's security boundaries:

1. **Untrusted isolation:** Imported lessons enter as `proposed` and require human confirmation (`lesson.decide`) before becoming `active` in `state.context`.
2. **No source data leakage:** Lesson text, check names, and field paths can carry sensitive data or untrusted raw text from the source department; export enforces automated filtering plus human review.
3. **Explicitly excludes `reuses`:** Reusable actions are sandboxed JavaScript transforms tied to source schemas, limits, and historical `samples`. Without those samples, the target cannot prove safety or re-validate on rule changes. Each department accumulates its own `reuses` locally.

---

## 2. Question 1: Local Learning While an Imported `self_heal` Is Still `proposed`

### 2.1 Root Cause in Existing Code

In `engine/src/schema.sql` and `engine/src/ops/lessons.rs`:

- Unique index:
  ```sql
  CREATE UNIQUE INDEX one_lesson_per_failure ON lessons (tenant, policy, checks)
    WHERE kind = 'self_heal' AND status <> 'archived';
  ```
- When a local change fixes a check failure, `learn_lesson()` looks up an existing non-archived `self_heal` row for `(tenant, policy, checks)`. If found, it increments `hits`, merges `paths`, and recomputes `text`, **without changing `status`**.

If an imported `self_heal` sits in `proposed` when the local agent solves the same failure:

- `learn_lesson()` hits the `proposed` row, increments `hits`, and leaves it `proposed`.
- The locally proven lesson stays stuck forever, while the unique index blocks creating a new `active` row.

### 2.2 Options Compared

| Option | Approach | Pros | Cons / Risks |
|---|---|---|---|
| **A. Store as `self_heal`; on local fix, archive `proposed` and create local `active` (chosen)** | If `learn_lesson()` finds `active`: keep existing behavior. If `proposed`: mark it `archived` (recording `superseded_by`) and insert a fresh `active` (`hits = 1`) local `self_heal` with local `paths` and `text`. | 1. Preserves `one_lesson_per_failure`.<br>2. Unreviewed external `paths`/`text` are never silently promoted.<br>3. Local proof activates immediately.<br>4. Retains audit trail. | Unseen external `paths` are not auto-merged (which is a safety win). |
| **B. Convert all imported lessons to `kind = 'note'`** | Downgrade imported `self_heal` to `note` (keeping `checks` and `text`), bypassing `one_lesson_per_failure`. | Simplest implementation. | After local learning, `state.context` shows both the `note` and the local `self_heal`, and imported notes do not accumulate `hits`. |
| **C. Promote `proposed` directly to `active` and merge `paths`** | Flip `status` to `active` and union `paths`. | Keeps a single lesson ID. | **Unsafe:** unreviewed external `paths` become active without human sign-off. |

### 2.3 Design Details

Adopt **Option A**, plus:

1. **Duplicate handling on import:** If an `active` local `self_heal` already exists for the same `checks`, skip with `skipped: "already_active"`. If a `proposed` one already exists, skip with `skipped: "already_proposed"`.
2. **Local proof wins:** In one transaction, archive the `proposed` import and create the local `active` `self_heal` (`hits = 1`, local `paths` only, engine-generated `healing_text`).
3. **Re-generate `text`:** Never trust imported `text` for `self_heal`; regenerate via `healing_text()` from validated `checks` and `paths`. Because `checks` and `paths` still come from the file, also enforce strict validation (5.1) and human confirmation.

---

## 3. Question 2: Preventing Data Leakage Before Export

### 3.1 Leakage Surfaces

1. **`text` (especially `note`):** Human notes often paste real customer names, invoice numbers, or internal thresholds.
2. **`checks`:** `host:<name>` or manual check tags may embed internal codes.
3. **`paths` (`self_heal`):** JSON object keys recorded by `diff.rs` may contain dynamic business keys (e.g., `allocations.<projectCode>.amount`).
4. **`entity`, `author`, `quotes`:**
   - `quotes` holds extracted untrusted snippets—**never export**.
   - `entity` identifies a specific record (e.g. `order/PO-2026-0042`)—**omit**.
   - `author` identifies a person—**strip or anonymize**.

### 3.2 Two-Layer Safeguard

#### Layer 1: Automated Engine Filtering on Export

1. **Field allowlist:** Export only `kind`, `checks`, `paths`, `text` (preview only for `self_heal`), and source policy metadata—never `quotes`, `entity`, `author`, `tenant`, or `hits`.
2. **Untrusted text blocking:**
   - For `note`: if `quotes` is non-empty or a fresh scan against policy `refs` and `untrusted` rules matches, **refuse to export that lesson by default** and report its ID and reason (without printing raw text).
   - For `self_heal`: truncate paths at `untrusted` boundaries (same as `untrusted::trim_lesson`) and flag any path segment absent from static policy `rules` with `needsReview: true`.
3. **Active only:** Export `active` lessons only; exclude `proposed` and `archived`.

#### Layer 2: Dual Human Review

- **Export side (DLP):** Export produces a human-readable JSON file reviewed by the source policy owner (`human`), focusing on `note` entries and `needsReview: true` paths before handoff.
- **Import side (anti-poisoning / prompt injection):** All imported lessons land as `proposed` and must be reviewed and approved by a target-department `human` via `lesson.decide(approve)`.

---

## 4. Question 3: Mapping Differing Policy Names and Access Control

### 4.1 Explicit Policy and Check Mapping

Departments may name policies (`order/*` vs `purchase/*`) and rules differently. **Never guess mappings automatically:**

1. **Proposed export format:**
   ```json
   {
     "format": "state-loop-lessons-v1",
     "exportedAt": 1766700000000,
     "policies": [
       {
         "sourcePolicy": "order/*",
         "ruleNames": ["cap", "due", "sku"],
         "hostChecks": ["supplier-limit"],
         "lessons": [
           {
             "kind": "self_heal",
             "checks": ["rule:cap"],
             "paths": ["total"],
             "text": "rule:cap failed previously; updating total resolved it.",
             "needsReview": false
           },
           {
             "kind": "note",
             "checks": ["host:supplier-limit"],
             "paths": [],
             "text": "Split oversized orders or obtain updated supplier credit docs first.",
             "needsReview": true
           }
         ]
       }
     ]
   }
   ```
   - Include only `ruleNames` and `hostChecks` names—**never numeric limits or approver lists**.

2. **Explicit `policyMap` and optional `checkMap`:**
   - `policyMap`: `{"order/*": "purchase/*"}` (unlisted source policies are skipped; nonexistent target policies return `E_NO_POLICY`).
   - `checkMap` (optional): `{"rule:cap": "rule:max_total"}`.
   - **Check validation:** Skip lessons referencing unknown checks (`skipped: "unknown_check"`). Valid checks are `rule:<name>` (in target `rules`), `host:<name>` (in target `hostChecks`), and `execute` (for `worker` policies only).

### 4.2 Permissions

| Action | Interface | Allowed | Denied | Extra Gate |
|---|---|---|---|---|
| **Export** | Read-only CLI: `state-loop-engine export-lessons --db ... --tenant ... [--config ...]` (never exposed to MCP) | Operators / managers with ledger file access | **`agent` always denied** | Read-only open; strips `quotes`/`entity`/`author` and blocks untrusted-text matches |
| **Import** | Engine op: `lesson.import` | **`human`, `service`** (matches `state.import`) | **`agent` always denied** (`E_ACTOR_KIND`) | Forces status `proposed` even for `human`; no policy flag |
| **Activate** | Existing `lesson.decide` (`approve` / `archive`) | **`human`** | `agent`, `service` | Existing `actor_gate` |

> **A-Lang contract impact:** Adding `lesson.import` requires updating `specs/change_contract.alang` with `lesson_import_gate` (`imported_status == "proposed"` and `kind != "agent"`) and regenerating `engine/src/gates.rs` using `alang >= 2.4.3`.

---

## 5. Gaps to Close in the Spec

### 5.1 Treat Every Imported Field as Untrusted Input

Validate on import and skip malformed entries (listing them in the reply):

| Field | Validation |
|---|---|
| `checks` | Only the three recognized prefixes from 4.1, within `lesson.record` count/length caps |
| `paths` | Dot-separated segments of `*` or 1-64 chars `[A-Za-z0-9_-]` (no spaces, punctuation, or control chars), or bare `$`; total length within `diff.rs` `MAX_BYTES` |
| `text` | Ignored and regenerated for `self_heal`; 1-500 chars for `note` |

- Apply target `untrusted` path truncation on import.
- Scan imported `note` entries with `quoted_words` against the target ledger's `refs` to populate `quotes`.
- Confirmation UI must flag lessons as imported and display all `checks` and `paths`.

### 5.2 Hide Unconfirmed Imports from Agents

`state.context` returns `active` lessons only, but `lesson.list` currently lets agents query `status: "proposed"`. Hide imported `proposed` and `archived` lessons from all agent responses while keeping them visible to `human` and `service` (leaving agent-authored `proposed` lessons unchanged).

### 5.3 Provenance Columns

Add a forward-only migration in `FORMATS`:
- `origin`: source policy, export file SHA-256, importer, and timestamp (`NULL` for local lessons).
- `superseded_by`: ID of the local lesson that replaced this import.

Deduplicate re-imports of the same file via `origin` hash (in addition to request `id` idempotency), and decide the placeholder `entity` value for policy-scoped imports while ensuring agent redaction still holds.

### 5.4 Minimum Acceptance Tests

- [ ] Agent calling `lesson.import` receives `E_ACTOR_KIND`; human/service imports land as `proposed` and are invisible to agents in `state.context` and `lesson.list`.
- [ ] Local fix while import is `proposed` activates a local-only `self_heal` and archives the import.
- [ ] Existing local `active` `self_heal` is untouched by import.
- [ ] `paths` or `checks` containing sentences, newlines, or `\u202e` are skipped and listed.
- [ ] Unknown checks skip only that lesson; `execute` imports cleanly on `worker` policies.
- [ ] Export files omit `quotes`, `entity`, `author`, `tenant`, and any `note` quoting untrusted raw text.
- [ ] Cross-tenant isolation holds; replaying the same request `id` or re-importing the same file produces no duplicates.
