# Design Proposal 6-5: Ledger Retention, Cleanup, and Personal Data Deletion

> **Status:** Approach finalized by maintainer on 2026-12-27. **Retention periods and personal-data rules must still be confirmed by each organization's legal/audit team** (see "Still to Confirm"). Neither spec nor code has been written yet.  
> **Packaged as an add-on:** Rotation, archiving, and destruction ship separately—see `docs/work-orders/7-addons.md` (7-B). The engine core handles only the ledger format and rejecting writes to sealed ledgers.  
> **Work order:** `docs/work-orders/6-engine-core.md` (6-5).

## Decisions

| Question | Decision |
|---|---|
| Retention period | **Configured per organization; nothing is deleted by default.** Recommended active window: 1 year; archive retention set by legal |
| Cleanup mechanism | **Ledger rotation** (Section 2.2, Option A)—no in-place deletion |
| Personal data (PII) | **Mode 1 first:** audit export plus full-archive destruction at end of retention (Section 5) |
| Request `id` deduplication | Keep `requests` for **90 days** |
| Business `key` deduplication | **Same duration as archive retention**, carried into each rotated ledger |
| Undo window | **Completed within the last 30 days AND at least the latest 1 change per entity** (both must hold) |

When rotation is never run, engine behavior is 100% unchanged. All durations above are rotation parameters, never hardcoded in the engine.

### Still to Confirm (By Each Organization's Legal / Audit Team)

1. **Record classification:** Statutory retention periods vary by jurisdiction and industry (for example, accounting vouchers vs. general ledgers and financial statements often carry 5- to 10-year retention requirements after fiscal year-end).
2. **Pre-expiry PII deletion:** Mode 1 does not delete individual records before archive expiration.

---

## 1. Background

The SQLite ledger is currently strictly **append-only**:

- `events` is protected by SQLite triggers (`events_no_update`, `events_no_delete`, `events_no_replace`).
- `changes`, `requests`, `refs`, and `fences` grow without bound.

Long-running deployments face three needs:
1. **Storage & operations:** Multi-year ledgers grow to tens of gigabytes, slowing backups and migrations.
2. **Tamper-evident auditability:** Auditors must be able to verify that archived history was neither altered nor selectively deleted.
3. **Privacy regulations (e.g., GDPR right to erasure):** Reconciling personal-data deletion requests with an immutable audit log.

---

## 2. Question 1: Cleaning Up Protected `events` While Proving Integrity

### 2.1 Archive Evidence Chain (Works Without Changing Triggers)

Before any cleanup, archive and anchor cryptographic evidence:

1. **Daily incremental export:** Run read-only `state-loop-engine export` per tenant resuming from the last `event.seq`.
2. **Archive Manifest chain:**
   ```json
   {
     "tenant": "t1",
     "seqFrom": 1,
     "seqTo": 100000,
     "eventCount": 81234,
     "eventsSha256": "...",
     "fileSha256": "...",
     "prevManifestSha256": null,
     "sealedAt": 1766700000000
   }
   ```
   - `eventsSha256` hashes only each line's immutable `event` object so auditors can recompute it against the ledger at any time.
   - `fileSha256` hashes the full file (verifying file integrity; cannot be recomputed later because embedded `change` snapshots evolve).
   - `eventCount` counts rows for this tenant (`seq` is shared across tenants, so per-tenant gaps are normal).
3. **Store manifests out of reach of the engine** (e.g., S3 Object Lock or a separate account/host).

**What this proves:** Because `events` itself is not hash-chained, manifests prove no tampering occurred *after* export. Exporting daily bounds the window to 24 hours (export more frequently to tighten it).

### 2.2 Cleanup Approaches

#### Option A: Ledger Rotation (Chosen)

An offline maintenance command `state-loop-engine rotate` leaves all `events` triggers intact, creates a fresh ledger carrying only live state and required metadata, and seals the old ledger whole.

**Steps:**

1. Stop all engine processes using the ledger (`mcp`, `watch`, `hook`, approval web UI, workers).
2. Acquire the write lock on the old ledger and write a "sealed" marker in a single transaction. Every subsequent write transaction checks this marker first and rejects writes.
   - Checking only on open is insufficient on Linux/macOS where an unstopped process holding an open FD would keep writing to the renamed old file.
   - Ship alongside a schema version bump so older binaries refuse to open the ledger.
3. Export the final batch and verify manifest continuity.
4. Create the new ledger, copy all required data below, verify row counts, and swap into place.
5. Crash-safe: re-running after a crash either completes or rolls back (removing the new file and clearing the sealed marker).

**Must be carried over:**

| Data | Why |
|---|---|
| All `states` | Current content and versions |
| All non-terminal `changes` + their `events`, `fences`, `refs` | In-flight work must continue |
| Completed `changes` within undo window (including later undone ones), plus at least the latest 1 per entity | Required for `change.undo` and `change.restore` (derive completion time from `events`) |
| Terminal `changes` within window that issued a fence (e.g., `stale`, `voided`) | External workers may still deliver late `done` receipts |
| Any `changes` referenced by `undo_of` or `superseded_by` above | Foreign-key integrity |
| **Last `fence` per entity** | Fences must stay strictly monotonic (`max(fence) + 1`); store in a dedicated table checked by `last_fence` so external systems never see fence numbers reset to 1 |
| **`meta.ref_secret`** | Untrusted reference IDs are derived from it; rotating the secret would invalidate every reference held by agents |
| `refs` for surviving entities | Agents must still resolve existing references |
| **All `reuses`, including disabled ones** | Disabled records prevent rejected transforms from re-crystallizing |
| Samples for active `reuses` | See Section 4.2 |
| Non-archived `lessons` | Learned slow-loop knowledge |
| Active `runs` and runs referenced by carried `changes` | Jobs and budgets |
| `requests` within 90 days | See Section 3 |
| Business `key` records within archive retention | See Section 3 |
| `sqlite_sequence` for `events` and `changes` | Keeps `event.seq` monotonic for `watch` and `export` |

Record `rotated_from_seq` and the sealed old ledger's SHA-256 (computed after checkpointing `-wal` and closing) in the new ledger's `meta`.

**Documented behavior changes:**
- `change.get` for an archived change returns `E_NOT_FOUND`.
- `reuseAfter` counts and `reuse.list` `uses` reflect only the active ledger.

**Pros:** Triggers are never disabled; old ledgers remain intact for re-verification; avoids `VACUUM` on huge live databases.

#### Option B: In-Place Pruning (Rejected)

Temporarily disabling triggers to delete rows undermines the append-only guarantee and complicates audits.

---

## 3. Question 2: Idempotency After Pruning `requests` and `changes.key`

1. **`requests`: retain 90 days.**
   - Add `created_at` (`now` at write time) in the schema migration; backfill existing rows on first rotation.
   - Network retries happen within seconds to days, so 90 days is ample.
   - Document in the spec: after retention expires, never blindly replay an old `id`; query state first.

2. **Business `key`: retain for the full archive window.**
   - Carry archived keys into a compact table (`tenant`, `policy`, `entity`, `key`, change ID, final state, `first_submission`, `last_submission`, completed timestamp—~200 bytes/row, ~2 GB per 10M keys).
   - Match scope mirrors `change_by_key`: same policy **or** same entity.
   - Replaying an archived key with matching content returns a dedicated error carrying the change ID and final state (never treats it as new); conflicting content still returns `E_KEY_REUSED`.

---

## 4. Question 3: Impact on Undo and Reusable Actions (`reuses`)

### 4.1 Undo (`change.undo` / `change.restore`)

1. Retain the last 30 days of completed changes per entity AND at least the latest 1 change so recent writes can always be undone.
2. Store `earliest_restorable_version` on `states` marking the oldest version with **unbroken** history. This column is essential because sample retention (4.2) keeps older non-contiguous changes; without it, `change.restore` could miss an intervening human approval inside a gap and bypass the "another human must approve" gate.
3. Out-of-range calls fail explicitly:
   - `change.undo` on an archived change -> `E_NOT_FOUND` (on a sample-retained older change -> `E_STALE`).
   - `change.restore` with `toVersion < earliest_restorable_version` -> `E_UNDO_NOT_SUPPORTED` (same code/semantics as restoring prior to an import).

### 4.2 Reusable Actions (`reuses`) and Samples

`follows_rules()` already returns `false` when zero samples exist (`engine/src/ops/reuse.rs`), so missing samples cannot cause unsafe transforms to survive rule changes—instead, healthy transforms would be unnecessarily disabled and never re-crystallize.

**Solution:** During rotation, carry the `changes` rows corresponding to the latest 10 samples for each active reuse (including superseded predecessors, matching `samples()`). No separate `reuse_samples` table needed.

---

## 5. Personal Data (PII) Deletion

| Mode | Mechanism | Audit Integrity | Complexity | Best For |
|---|---|---|---|---|
| **Mode 1: Statutory retention + export + full-archive destruction (chosen)** | No single-row deletion in active ledger; use `export` for access requests; destroy entire archive files once retention expires | 100% intact | Low | Finance, ERP, healthcare, regulated enterprises |
| **Mode 2: Keep PII in your own system (documented pattern, zero engine changes)** | Store only opaque IDs (e.g., `customer/c-9981`) in `after.inline`, `entity`, and `key`; keep names/phones in your own DB and delete them there on request | 100% intact | Zero engine work | Systems needing immediate erasure + immutable audits |
| **Mode 3: Crypto-shredding (not planned)** | Per-subject KMS encryption of ledger payloads | Structure intact | High (KMS, rules/sandbox decryption) | Engine-hosted PII requiring immediate erasure |

**Why Mode 2 uses opaque IDs instead of `after.ref`:** `execution: "engine"` rejects `ref`, `ref` disables built-in rules and reuse, and hashes of low-entropy PII (phone numbers, national IDs) are reversible via brute force.

**Where PII can appear in a ledger:** `states` (`content`, `entity`), `changes` (`after`, `before`, `params`, `code`, `summary`, `checks`, `failure`, `approvals`, `receipt`, `requester`), `events` (`data`, `actor`), `requests` (`result`, `actor`), `refs` (`value`), `lessons`/`reuses` (`text`, `paths`, `quotes`, `author`, `code`), `runs` (`questions`, `owner`), plus `-wal`, backups, exports, and archived ledgers—which is why Mode 1 + Mode 2 are preferred over single-row erasure.

---

## 6. Required Acceptance Tests

- [ ] Without rotation, all behavior is identical to today.
- [ ] An engine process already open before rotation fails every subsequent write; sealed ledger hash never changes (tested on Linux too).
- [ ] Next `fence` after rotation is strictly greater than any prior fence, even if all changes for that entity were archived.
- [ ] Untrusted reference IDs issued before rotation remain valid afterwards.
- [ ] Disabled reuses never re-crystallize; active reuses retain samples for post-rotation rule checks.
- [ ] Replaying an archived business `key` never executes twice.
- [ ] Restoring across a history gap is rejected, especially when a human-approved change fell in the gap.
- [ ] Late `done` receipts from external workers still locate their change after rotation.
- [ ] `watch` and `export` resume seamlessly from a pre-rotation `seq` with zero drops or duplicates.
- [ ] Modifying an exported ledger event is detected by `eventsSha256`.
- [ ] Killing rotation at any step recovers cleanly (complete or cancel) with zero data loss.
- [ ] Every test runs with two tenants to verify isolation.
