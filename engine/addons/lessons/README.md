# Lesson Exchange

An optional addon for the State-Loop engine: export lessons learned in one deployment to a share file, then let a human in another deployment review and adopt them one by one.

- **Across subsidiaries or departments:** pitfalls discovered by Team A's agents can be shared with Team B's agents.
- **Bundled with a product:** ship a starter lesson pack and let customers adopt the items that fit their policies.

Before human confirmation, lessons live only in the share file and never enter the ledger, so agents cannot see them. Without this addon installed, engine behavior is completely unchanged.

## Installation

Requires Node >= 22 and the [client SDK](../../sdk/README.md#installation) (which bundles the engine binary):

```sh
npm install state-loop-client state-loop-lessons
```

**Not yet published to npm.** Install from local tarballs together so npm does not resolve a third-party package from the registry:

```sh
npm install ./state-loop-client-0.1.0.tgz ./state-loop-lessons-0.1.0.tgz
```

Packaging the [client SDK](../../sdk/README.md#packaging) builds both tarballs together.

To remove, run `npm uninstall state-loop-lessons`. Previously adopted lessons remain in the ledger and continue working normally.

## Usage

Run interactively by a human in a terminal on the host that holds the ledger. Each item prompts for confirmation: press Enter for "no", `y` for "yes", `q` to quit.

### 1. Export

```sh
npx state-loop-lessons export --db ledger.db --config config.json --tenant t1 --policy 'order/*' --approver kim --source "Company A Procurement" --out order.lessons.json
```

```
order/* has 3 active lesson(s).

[1/3] Auto-recorded self-heal (les-083486b71b00a039f5efa2d1)
  Checks: rule:cap
  Paths: total
Share this lesson? (y=yes, Enter=no, q=quit): y
```

- `--policy` is the literal `entity` pattern from config (quote it in the shell). One share file holds one policy.
- Lessons quoting untrusted text are blocked automatically.
- If warned that a path is not in the rules, verify it is not a customer ID or personal name.
- The file's SHA-256 digest is printed at the end. Send it to the recipient over a separate channel (e.g., phone or verified message).

### 2. Import

```sh
npx state-loop-lessons import order.lessons.json --db ledger.db --config config.json --tenant t2 --policy 'purchase/*' --approver amy --check rule:cap=rule:max-total
```

```
File SHA-256: 87f16edc054ea51146d2f5e8131c5b3afecf2ed681fc42ec1af356e89107a650
  Source (self-declared, unverified): Company A Procurement
  Exported at: 2026-12-27T08:00:00.000Z
  Original policy: order/*
  Target policy: purchase/*
Total: 2 lesson(s).

[1/2]
  Checks: rule:max-total
  Original names: rule:cap
  Paths: total
    | rule:max-total previously failed; passed after modifying total.
Adopt this lesson? (y=yes, Enter=no, q=quit):
```

- **Verify the SHA-256 first** against what the sender communicated before proceeding.
- **Contents come from an external party.** Adopted lessons are shown to agents, so skip anything unclear or unsuitable. Lines prefixed with `|` are external text, not messages from this CLI.
- Use `--check old=new` (repeatable) to map differing check names between deployments.
- Unmatched checks, duplicates, and checks already learned locally are skipped automatically with an explanation.
- A policy can hold at most 20 active lessons (the engine caps `state.context` at 20).
- If you quit partway through, re-running the same command skips already-adopted items.

### 3. Undo

```sh
npx state-loop-lessons undo order.lessons.json --db ledger.db --config config.json --tenant t2 --approver amy
```

Archives every active lesson previously imported from this file without touching locally learned lessons or lessons from other files. If the file is gone, pass its 64-character SHA-256 digest instead.

## Notes

- **`<db>.lessons.jsonl` is the addon's provenance log:** records who adopted which lesson from which file. Required for `undo`, so back it up alongside the ledger with the same permissions.
- **`--approver` is self-declared without authentication.** Anyone with read/write access to the ledger file can impersonate an approver, same as the engine's [approval CLI](../../README.md#approval-cli). Do not allow AI agents to execute this command.
- Imported lessons are recorded as human notes (`note`) with 0 hits, ranking behind locally learned lessons.
- Share files are unsigned; always verify the SHA-256 out of band.
- Reusable transforms (`reuses`) and automatic sync are intentionally out of scope.

See [SPEC.md](SPEC.md) for the complete specification.

## Tests

[`check.py`](../../check.py) runs all tests. To run standalone:

```sh
STATE_LOOP_ENGINE=../../target/release/state-loop-engine node --test                                # inside this folder
python conformance/accept_lessons.py --engine target/release/state-loop-engine                      # inside engine/
```

The second command tests installation from packaged tarballs. PTY interactive tests run on Linux and macOS; Windows is verified interactively.

| File | Responsibility |
|---|---|
| `cli.mjs` | CLI argument parsing and interactive terminal prompts |
| `exchange.mjs` | Export, import, and undo workflows |
| `file.mjs` | Share file format and validation |
| `show.mjs` | Safe rendering of untrusted text in terminals |
| `log.mjs` | Sidecar JSONL provenance log |
| `gates.mjs` | Share/adopt/withdraw gates auto-generated by A-Lang from `specs/lesson_exchange.alang` (do not edit manually) |
