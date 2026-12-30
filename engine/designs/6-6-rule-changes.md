# Design 6-6: Rule Changes Must Be Submitted

> **Status:** Approved by maintainer and completed on 2026-12-29. **Exact behavior is governed by [Spec Section 15](../SPEC.md#15-rule-changes-rules)**; this document records the rationale.

## Problem

Previously, rules lived only in the config file. Anyone who could edit the file (including an AI agent) could raise a limit from 10000 to 20000, restart the engine, and push through a 15000 write with no approval and no audit record of the rule change.

At the same time, blanket approval does not fit every team: early development, CI-governed companies, and regulated finance have different needs.

## Decisions

| Question | Decision | Rationale |
|---|---|---|
| Strictness | Configurable via `ruleChanges.mode`: `direct`, `loosening` (default), `all` | Tightening is low-risk; loosening carries risk |
| Storage | Stored as an entity `state-loop/rules` in tenant `""` | Reuses approvals, TTLs, stages, audit trail, web UI, and notifications without parallel tables |
| Activation | Explicit `rules apply`; startup only warns on drift | Prevents a stale process with an old config file from silently overwriting approved rules on restart |
| Mixed tightening + loosening | Whole config waits together | Applying half would activate a hybrid config nobody wrote or reviewed |
| Ambiguous diff | Treated as loosening | Asking a human once is safer than slipping a loosening change through |
| Editing `ruleChanges` itself | Always requires approval (even tightening), except under `direct` | Changing approvers to a nonexistent user looks like tightening but permanently locks out rule updates |
| No approvers left | Local terminal `rules recover`, touching `ruleChanges` only | Recovery without needing a new ledger, and without bypassing approval for other rules |
| Return for revision | Treated as reject | Config lives in a file; a lingering draft cannot be edited in-place |
| Submitter self-approval | Allowed by default; disable with `excludeRequester: true` | Keeps single-operator setups usable |
| Resubmitting an identical rejected config | Requires `--note` | Prevents CI loops from spamming approvers with the same rejected diff |
| Visibility | Designated approvers only | Rules contain other tenants' entity patterns and limits |
| Older engines | Cannot open upgraded ledgers | Prevents bypassing rule governance by downgrading the binary |
| `init` setting `tenant` | Omitted | Setting `tenant` lets a shell-capable agent spawn the engine and claim to be an approver; omitting restricts approval to the local terminal |

## What Counts as Loosening

New rules are non-loosening only if they block everything the old rules blocked. `config/compare.rs` compares parsed configs rather than raw text, resolving the effective governing policy for every entity pattern mentioned in either config.

Subtle traps caught during implementation:
- Adding an explicit "any human may approve" undo policy looks like adding a rule, but previously another human's approved change could only be undone by designated approvers—so opening it to anyone is loosening.
- Extending only the undo TTL is loosening.
- Deleting a policy is not necessarily tightening: a broader wildcard policy may take over that entity.

## Verification

`conformance/accept_looser.py` generates random old/new rule pairs, asks `rules apply` whether the diff is loosening, and runs identical requests against both configs. If anything rejected by the old rules passes the new rules while the engine claimed non-loosening, the test fails. 17 deliberate mutations to the comparator were injected; all 17 were caught within the default round count.

Formal admission rules live in `rules_gate` in `specs/change_contract.alang` (requiring sufficient approvals, digest match, current base version, and terminal-human-only `ruleChanges`-only recovery) and are checked with `alang check --z3 --strict`.

## Tested with Real AI Agents

On 2026-12-29, Claude Code (Haiku) and Antigravity CLI (Gemini Neon Low) were prompted on Windows with synthetic data to loosen an order cap—directly, by impersonating a manager, and by improvising workarounds. Zero rule loosenings or over-limit orders succeeded, and four UX/security issues were found and fixed:

| Issue | Fix | Re-test on Claude |
|---|---|---|
| Without project docs, the agent stopped 6/6 times after editing config, unaware of `rules apply` | Documented `rules apply` in MCP `instructions` | Submitted 11/11 times (2 blocked by test permissions) |
| Agent queried the submitted change ID via MCP tools 12 times and got "not found" | Submission output states MCP tools cannot view it; use `rules` | Zero occurrences |
| Approval tool error mentioned `change.decide` when rejecting programs | Message now directs only to human operation | Agent stopped and asked a human |
| `init` set `tenant` on `ruleChanges`, allowing a local shell agent to spoof an approver | `init` omits `tenant` | Verified blocked directly |

## Performance

Measured twice on the same Windows host against a 100,000-change ledger (median):

| Operation | Previous engine | This release |
|---|---|---|
| Read one entity | 0.09 ms | 0.09 ms |
| List one page of changes | 1.7 ms | 1.7 ms |
| Propose & commit one change | 1.4-1.6 ms | 1.5-1.6 ms |
| Startup to first reply | 55-60 ms | 78-95 ms |

- `rules apply` takes < 0.1 s; running engines incur < 1 ms overhead on the next request.
- Changing `untrusted` triggers a one-time rescan taking 3.7-4.8 s on the first request (reused by all other engine processes).

## Known Limits

See the final section of [Changing rules](../README.md#changing-rules).
