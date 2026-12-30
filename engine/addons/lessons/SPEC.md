# Lesson Exchange Addon Specification

> **Status:** Approved on 2026-12-27; implementation and tests are complete. See [README.md](README.md) for usage.
> Supersedes the engine-level `lesson.import` approach in [Proposal 6-4](../../designs/6-4-lesson-exchange.md). Uses only existing public engine operations — **zero changes to the Rust engine**.

## 1. Purpose

Transfer lessons learned in one deployment to another deployment after human review on both sides.

- **Across subsidiaries or departments:** pitfalls learned by Company A's agents help Company B's agents avoid repeating them.
- **Bundled with a product:** ship a starter lesson pack and let customers adopt items that match their policies.

```
Sender: export, review one by one -> share file (JSON) -> Recipient: import, confirm one by one -> visible to recipient's agents
```

**Before confirmation, lessons remain only in the file and never enter the recipient's ledger**, so recipient agents cannot see them.

**Out of scope:** reusable transforms (`reuses`), automatic synchronization, and file transport.

## 2. Packaging & Runtime

- npm package `state-loop-lessons` in `engine/addons/lessons/`, requiring Node >= 22. Sole dependency is `state-loop-client` (`peerDependencies`). Until published to npm, install both tarballs together: `npm install ./state-loop-client-0.1.0.tgz ./state-loop-lessons-0.1.0.tgz`.
- When uninstalled, engine and SDK behavior are unchanged. After removal, previously adopted lessons stay in the ledger and continue working normally.
- Run on the host that holds the ledger using the normal config file. Abort immediately if `--db` or `--config` does not exist (otherwise the engine would silently create a blank database). Engine binary lookup follows `state-loop-client` conventions or `--engine`.
- On startup, call `engine.describe`. Abort with an explanation if `version !== 1` or if `ops` lacks `state.context`, `lesson.list`, `lesson.record`, or `lesson.decide`.

## 3. CLI Commands

```sh
state-loop-lessons export --db ledger.db --config config.json --tenant t1 --policy 'order/*' --approver kim --source "Company A Procurement" --out order.lessons.json
state-loop-lessons import order.lessons.json --db ledger.db --config config.json --tenant t2 --policy 'purchase/*' --approver amy --check rule:cap=rule:max-total
state-loop-lessons undo order.lessons.json --db ledger.db --config config.json --tenant t2 --approver amy
```

For `undo`, if the original file is gone, pass its 64-character hex SHA-256 digest instead (when no file with that name exists).

All three commands require an interactive TTY on both stdin and stdout, matching the engine's `approve` CLI. Pressing Enter declines ("no"); EOF or Ctrl-C acts as `q`. Buffered type-ahead input is flushed before prompting so unseen items cannot be confirmed accidentally.

Exit codes: `0` on completion (including when items are skipped or declined), `1` on runtime error, `2` on invalid CLI usage.

**`--policy`** is the literal `entity` pattern from config (one policy per command). When an engine call requires a concrete entity name, trailing `*` is replaced with `lesson-exchange` (or used verbatim if there is no `*`). Verify via `state.context` that `policy.entity === --policy`; otherwise abort and report which policy actually matched.

## 4. Export

1. **Read as an agent.** Call `lesson.list` as `agent:lesson-exchange` with `entity` (derived per section 3) and `status: "active"` across all pages. Reading as an agent causes the engine to replace any quoted untrusted text with `[untrusted text]`.
2. If `paths` contains `$`, normalize `paths` to `["$"]` (engine aggregation may combine `$` with sub-paths).
3. **Block unshareable entries** (print ID and reason without prompting):

   | Reason | Condition |
   |---|---|
   | Quotes untrusted text | `text`, `checks`, or `paths` contains `[untrusted text]` |
   | Invalid format | Violates section 5 (e.g. whitespace in a path segment); report the offending value |

4. **Prompt for each remaining lesson**, showing contextual warnings when applicable:

   | Warning | Condition |
   |---|---|
   | Verify no customer names, order numbers, or amounts | Every `note` |
   | Written by an agent; not scanned for quoted untrusted text | `note` whose `author` starts with `agent:` |
   | Path(s) not in rules (may be data keys such as customer IDs) | `self_heal` path not equal to or an ancestor of any rule `path` (`only_fields` fields count as in-rules; engine-masked `*` segments do not trigger this warning) |
   | Imported from another source (`<source>`) | Lesson ID appears in log `adopted` entries (section 7) |
   | Possibly imported from another source (`<source>`) | Matching interrupted `adopt` entry without `adopted` (section 7) |

5. **Write the share file.** Re-read active lessons before writing; omit any lesson archived or modified during review and report it. Refuse to overwrite an existing `--out` file (checked both upfront and atomically with `wx`). Pressing `q` or selecting 0 items writes nothing. Validate the serialized payload against section 5 before writing. Append to the provenance log before writing the output file.
6. Print the file's SHA-256 digest and instruct the user to send it over a separate channel.

To edit a lesson before exporting, record a new lesson in the source ledger via `lesson.record` first so the engine scans the new text for untrusted quotes.

## 5. Share File Format

UTF-8 JSON, one policy per file, max 1 MB (1,048,576 bytes), max 200 lessons.

```json
{
  "format": "state-loop-lessons/1",
  "source": "Company A Procurement",
  "exportedAt": "2026-12-27T08:00:00.000Z",
  "policy": "order/*",
  "lessons": [
    { "kind": "self_heal", "checks": ["rule:cap"], "paths": ["total"] },
    { "kind": "note", "checks": ["host:supplier-limit"], "text": "Split orders that exceed the cap." }
  ]
}
```

| Field | Constraints |
|---|---|
| `format` | Fixed string `"state-loop-lessons/1"`; reject entire file if different |
| `source` | 1-80 visible characters; self-declared by exporter, unverified |
| `exportedAt` | Exact `Date.toISOString()` format |
| `policy` | 1-256 visible characters; informational only, never auto-matched |
| `checks` | Up to 100 unique strings, each `rule:<name>`, `host:<name>`, or `execute`, max 300 visible chars. `self_heal` requires at least 1 |
| `paths` | `self_heal` only. Up to 100 unique strings, max 500 visible chars each. Dot-separated segments of `*` or 1-64 letters/digits/`_`/`-`; or `["$"]` for whole-payload replacement; or `[]` for unchanged retry |
| `text` | `note` only. 1-500 characters, non-blank. No hidden/control characters except `\n` and emoji selector U+FE0F |

- Character counts use Unicode code points, matching the engine. Hidden characters match [`web/present.mjs`](../../web/present.mjs) `visible()` plus lone surrogates.
- **Excluded fields:** ledger lesson IDs, authors, hit counts, tenants, entity names, rule expressions, and numeric thresholds.
- Unknown or missing outer fields reject the entire file. Invalid individual lessons are skipped and reported.

## 6. Import

1. Read the file and print SHA-256 first, followed by source, export timestamp, original policy, target policy, and lesson count.
2. Call `state.context` as `human:<approver>` to obtain valid checks for the target policy: `rule:<name>` for each rule, `host:<name>` for each `hostChecks` entry, and `execute` when `execution === "worker"`.
3. **Remap check names.** `--check old=new` (repeatable). Abort if `old` is absent from the file or `new` is absent from the target policy. Deduplicate checks after remapping.
4. **Derive note text.** Every adopted item is stored via `lesson.record` as a `note`:

   | Input kind | Stored `text` |
   |---|---|
   | `note` | Original text |
   | `self_heal` with paths | `rule:cap previously failed; passed after modifying total, due.` |
   | `self_heal` with `["$"]` | `rule:cap previously failed; passed after replacing the entire content.` |
   | `self_heal` with `[]` | `rule:cap previously failed; passed after resubmitting unchanged.` |

   If the sentence exceeds 500 characters, keep as many paths as fit and append `(and K more, N total)`. If even one path does not fit, treat as `E_FORMAT`.

5. **Block ineligible items** (read all pages of `lesson.list` as `human` without `status` filter so text is unmasked). Report the first failing reason in order:

   | Reason | Condition |
   |---|---|
   | Invalid format (`E_FORMAT`) | Violates section 5 |
   | Unknown check (`E_UNKNOWN_CHECK`) | Any remapped check is absent from the target policy |
   | Already exists (`E_ALREADY_THERE`) | Non-archived lesson in this policy with identical `text` and `checks` set (indicate if currently `proposed`) |
   | Already learned locally (`E_LEARNED_HERE`) | Incoming `self_heal` whose `checks` set matches an active local `self_heal` |
   | Full (`E_FULL`) | Policy already has 20 active lessons (`state.context` returns at most 20 to agents) |

6. **Prompt for each remaining lesson**, showing checks, paths, and text (noting if an identical lesson was previously archived). Re-check step 5 immediately before writing after human confirmation.
7. On confirmation, **append `adopt` to the provenance log before calling `lesson.record`**, then append `adopted` with the returned lesson ID. Abort on log or engine write error; previously adopted lessons remain.
8. Pressing `q` stops cleanly while keeping already-adopted lessons. Print a summary of adopted and skipped counts.

Re-running import on the same file is idempotent: already-adopted lessons are skipped automatically.

## 7. Provenance Log & Undo

Because the engine does not track external lesson origin, the addon maintains an append-only sidecar log at `<db>.lessons.jsonl`. Every line contains `at`, `by`, `tenant`, and `act`:

| `act` | Meaning | Extra fields |
|---|---|---|
| `share` | Exported a share file | `policy`, `source`, `sha256`, `count` |
| `adopt` | Confirmed for import (pre-write) | `id` (UUID), `policy`, `source`, `sha256`, `checks`, `text` |
| `adopted` | Recorded in ledger (post-write) | `id` (same), `lesson` |
| `withdraw` | Archived via `undo` | `lesson` |

Back up and protect `<db>.lessons.jsonl` alongside the ledger. Truncated trailing lines from power loss are skipped with a warning on read, and new writes start on a fresh line.

**`undo`** archives active lessons imported from a specific share file (without modifying the file):

1. Match `adopt` records for the current tenant and file SHA-256; map to ledger lesson IDs via `adopted`. Abort (exit 1) if no `adopt` records match.
2. List matching active lessons and ask once for confirmation; archive each via `lesson.decide` and log `withdraw`.
3. **Interrupted imports are prompted individually:** for `adopt` records without a matching `adopted`, find active notes matching `policy`, `checks`, `text`, and `author` whose IDs are not in any `adopted` record, and ask per item before archiving.

Locally learned lessons are never touched. Archiving is permanent, though the file may be re-imported.

## 8. Security

- **Formal gates** live in [`specs/lesson_exchange.alang`](../../../specs/lesson_exchange.alang), proven with Z3 and compiled to `gates.mjs`.
- **Two-phase gate checks:** evaluate with `confirmed: false` before prompting (prompt only when `E_NOT_CONFIRMED` is the sole blocker), then re-read the ledger and evaluate with `confirmed: true` before mutating.
- **Untrusted text isolation:** escape hidden/control characters, hard-wrap lines to terminal width with a `|` prefix so spaces cannot push fake prompts to column 0, collapse 3+ blank lines, warn when output exceeds terminal height, and render untrusted error excerpts on separate marked lines.
- **`--approver` is unauthenticated** (same trust model as the local `approve` CLI); never grant agents shell access to run this command.
- **Residual risks:** unspaced text can still be placed in path names, and `note` text is shown to agents; human review is mandatory and no "adopt all" shortcut is provided.

## 9. Known Limitations

- Imported lessons become `note` entries with 0 hits and rank behind locally learned lessons when approaching the 20-lesson `state.context` cap.
- If the local deployment later learns a `self_heal` for the same check, both entries coexist.
- Concurrent imports of the same file by two operators may create duplicates; resolve with `undo` and re-import.

## 10. Decisions

Approved 2026-12-27:

| # | Question | Decision |
|---|---|---|
| 1 | Modify the Rust engine to track origin? | No — avoids ledger schema migration and keeps the addon strictly decoupled |
| 2 | Initial review interface? | Interactive terminal CLI; web UI can be added later for non-CLI approvers |

## 11. Acceptance Criteria

Tested against the real engine binary with injected interactive answers across all platforms, plus packaged tarball installation and PTY tests on Linux/macOS (included in `engine/check.py`):

- [x] Export from tenant A, import to tenant B: agent sees adopted lessons in `state.context`, not declined ones.
- [x] Before confirmation, no lessons are visible to agents or written to the ledger.
- [x] Share file omits internal IDs, authors, hit counts, tenants, entity names, rule thresholds, other policies, and lessons quoting untrusted text.
- [x] `$` combined with other paths exports as `["$"]`; agent-authored notes display an extra warning.
- [x] Data keys not in rules trigger a warning on export; rule fields do not.
- [x] Spaces, newlines, and excessive blank lines cannot spoof prompts or SHA-256 output.
- [x] Malformed paths, check names with newlines, bidi/zero-width characters skip only the offending lesson with visible escapes.
- [x] Invalid outer envelope, wrong `format`, >1 MB, or non-UTF-8 rejects the entire file without mutating the ledger.
- [x] `--check` remapping works and validates both sides; `execute` is only accepted by `worker` policies.
- [x] Locally learned `self_heal` lessons are not overwritten or duplicated.
- [x] Policy at 19 active lessons accepts 1 more and blocks the next with `E_FULL`.
- [x] Re-importing or resuming after interruption never creates duplicates.
- [x] `undo` archives only lessons from the specified share file and tenant.
- [x] Unwritable provenance log aborts before mutating the ledger or writing a share file.
- [x] Interrupted `adopt` entries prompt individually during `undo`.
- [x] Non-TTY, Enter, `q`, and type-ahead input never confirm an item.
- [x] Lessons archived during export review are omitted before writing.
- [x] Wrong `--policy` or missing `--db` aborts cleanly without creating a blank database.
- [x] Existing tests pass without the addon; incompatible engine versions abort upfront.
