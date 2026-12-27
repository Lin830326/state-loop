# Changelog

All notable changes to **State-Loop** are documented in this file.

---

## [Unreleased]

The MCP server runs the rules that were approved, not whatever is in the files. This closes the "after a restart" gap listed under 0.10.2. It affects `state-loop mcp` only; code that embeds `StateKernel` is unchanged.

**Before you upgrade:** check your rule files and `.state-loop/project.json`. The first start records what they contain as the approved rules. If you keep `project.json` in version control but not `kernel.sqlite`, leave the new `ruleApproval` field out of the committed file; otherwise a fresh copy is refused until a person approves it.

### Security

- Every approval is recorded in `.state-loop/kernel.sqlite`: the full text of the specifications and their imports, the bindings and the protection settings, with who approved it and when. The server loads rules from that record only. Editing a specification or `project.json` no longer changes the rules, whether the server restarts, reloads the workspace or runs beside another process.
- The record can only be added to; the database refuses updates and deletes. `project.json` names the approval it expects. When the ledger does not have it, or has an older or altered one, the server refuses to load (`E_RULE_APPROVAL_MISSING`, `E_RULE_APPROVAL_OUTDATED`, `E_RULE_APPROVAL_CORRUPT`, `E_RULE_APPROVAL_MISMATCH`).
- `sl_evolve_rules` without authorization can no longer point an existing binding at another field, or at a rule with the same name in another pack (`E_RULE_BINDING_ILLEGAL_REMOVAL`). In `patch` mode, packs that are not being replaced keep their approved content instead of being read from disk again.
- The PreToolUse hook also protects `.state-loop/kernel.sqlite`, and an agent cannot run `state-loop rules approve`. Shell commands that name the ledger are denied unless they only read, copy or list it; `sqlite3 .state-loop/kernel.sqlite` is denied too, so use `state-loop ui` to look inside.
- **Not covered:** an agent with an unrestricted shell and no hook can still rewrite the ledger. Isolate untrusted agents.

### Added

- `state-loop rules` shows which approved rules are in force and how the files differ from them. `state-loop rules approve` lets a person review the differences and approve them, in an interactive terminal only. Running servers use the new rules from their next call.
- `sl_init_project`, `sl_get_context` and `sl_evolve_rules` return `rulesApproval`, and `rulesDrift` when files differ from the approved rules.
- `AlangRulePack.getLoadedSpec()`, `readSpecContent()` and `compileFromContent()` save a specification with its imports and load it again without the files. Hosts can call `reviewRules()` and `approveRules()` on the MCP server object; they are not MCP tools.

### Changed

- To loosen a rule or change other settings, edit the files and run `state-loop rules approve`, or use `sl_evolve_rules` with a signed human token as before. Tightening through `sl_evolve_rules` needs no approval, as before.
- `kernel.sqlite` has one new table, `kernel_rule_approvals`. No conversion is needed. Version 0.10.x can still open the file, but it ignores the approvals and reads rules from disk as before.

---

## [0.10.2] - 2026-12-28

Fixes how rule packs are compared when they evolve: in 0.10.1 and earlier, a looser rule could pass without authorization. The database file format is unchanged.

### Security

- Rules imported under a namespace, `(import "./shared.alang" (sha256 "...") (as shared))`, are now compared when rule packs evolve. In 0.10.1 and earlier, loosening such a rule passed without authorization, because `shared.cap_guard` was not found and the comparison was skipped.
- Rule packs are compared with the content that was loaded, including imported files. In 0.10.1 and earlier, the old version was read from disk again, so after a specification was edited in place, both sides were the new content: a looser `memory`, `world` or imported rule passed `evolveRulePacks()` and `sl_evolve_rules` without authorization. Module hashes, certificates, CAS commits and the other A-Lang commands of a loaded pack use the loaded content too.
- Rules imported from a parent directory (`../`) are compared. A rule that cannot be compared, such as one in an `.alir` file, is refused with `E_RULE_EVOLUTION_DENIED` unless the content is identical. Both passed before.
- Loading fails with `E_SPEC_CHANGED_WHILE_LOADING` when a specification changes while it is compiled.
- **Not covered:** the comparison needs the running kernel. After a restart, the specification on disk is loaded as it is, so keep specification files under review or out of reach of the agent.

### Fixed

- Loading an edited specification again with the same `outDir` runs the new rules. It kept running the rules of the first load, because Node caches modules by path.
- `checkRule`, `checkMemory`, `runTransform`, `createFlow` and `stepFlow` find units imported under a namespace. They threw "not found" before.
- A rule that uses a type from a namespace can be evolved. Every change to it was refused before, also a tighter one.
- With `(parent_hash ...)` in a `world`, distilling lessons updates it, and a change that only advances the story no longer puts tools and skills on probation. Both only recognised the older `(parent ...)`.
- `sl_export_skill` with several rule packs writes one `(module ...)` line. It wrote one per pack, and a file may declare it only once.

### Changed

- The specifications in this repository, and those that State-Loop generates, use the standard A-Lang spelling: `parent_hash`, a written `evolution`, and pinned imports with a namespace. A-Lang 2.4.1 and later accept it; a coming A-Lang version refuses the older spellings with `--strict`. Your own specifications keep working with A-Lang 2.4.x as they are.

---

## [0.10.1] - 2026-12-27

Fixes two defects in 0.10.0 and earlier: undoing one entity could change others, and a transform could end the host process by using up memory. The database file format is unchanged.

### Security

- A transform can no longer abort the host process by using up memory. In 0.10.0 and earlier, code such as `new Array(2**27).fill(0)`, or a plain loop of `push` or `Map.set`, ended the whole Node process with `JavaScript heap out of memory` (exit code 134). A worker's `resourceLimits` only ask it to stop, and built-in operations do not check for that while they allocate. Each sandbox worker now runs in its own child process, so only that process ends: the call fails with `RUNTIME_MEMORY_LIMIT_EXCEEDED` and the kernel keeps working. This covers `evolveState`, `fulfill`, regression runs, read-only tools, SSI transforms and the runner.
- **Not covered:** where the host cannot start child processes (an outer `--permission` without `--allow-child-process`, an operating system rule, or an executable that is not `node`, such as Electron), the worker stays in the host process as before, and `probeSandboxCoexistence` / `sl_probe_sandbox` says so in `diagnostics`. `vm_isolated_fallback` also still runs in the host process.

### Fixed

- With a remote state driver that serves several entities (each with its own version numbers), undoing one entity affected the others. `undo()` could restore the wrong version, because it followed rollback records of another entity or tenant. `undo()` and `rollbackTo()` marked transactions of other entities of the same tenant as rolled back, cancelled their pending outside actions and compensated the delivered ones, for example with a refund. When a rollback could not be recorded, the next undo of another entity could complete that one instead of its own. Each commit and rollback now records which entity it wrote (`entityKey`), and a rollback touches only that entity. The database schema is unchanged.

### Changed

- State drivers can declare `entityId` (also an option of `HttpStateDriver`): a function of the actor when the driver serves several entities, or a fixed string when the whole domain is one entity. Without it, drivers that keep their own history are one entity, and other drivers are told apart by `actor.rlsScope`. Set it if your host selects the data by anything else, such as `userId`.
- `undo()` and `rollbackTo()` throw `E_ROLLBACK_ENTITY_AMBIGUOUS`, before anything changes, when the range contains a transaction that may belong to another entity. With a remote driver this includes every change committed before this version, and changes that users with a different `rlsScope` made to the same entity. If the domain is one entity, set `entityId` to a fixed string: undo then works as before, also for old records.
- The first transform, and the first one after a timeout or memory failure, takes longer because a process has to start: about 190 ms instead of 35 ms on the Windows test machine. Reused sandboxes are as fast as before (about 3 ms). Start-up does not count toward `timeoutMs`.
- Each sandbox process uses about 70 MB. At most 4 stay idle per pool, and at most as many as there are CPU cores (minimum 4) run at once; further calls wait, and the wait does not count toward `timeoutMs`. Sandbox processes end together with the host.
- With an outer `--permission` that allows child processes but not workers, transforms now run instead of failing with `RUNTIME_OUTER_SANDBOX_CONFLICT`.

---

## [0.10.0] - 2026-12-25

Fixes defects that could run an outside action twice, lose a committed change, or skip a permission prompt. Several fixes change an API. Each change fails with an error code instead of silently behaving differently.

### Breaking changes

**Tool Firewall**
- Tools that write must declare `idempotencyKey`: a function of the input, or `'caller'` when every call passes `meta.idempotencyKey`. Otherwise registration throws `E_IDEMPOTENCY_KEY_REQUIRED`. Read-only tools set `readOnly: true`. The automatic content-hash key is gone, because it could not tell a resend from a second order with the same content.
- The same key with different content is refused (`E_IDEMPOTENCY_KEY_REUSED`), and an undone key stays closed. A key whose action is confirmed as not executed can be corrected and sent again.
- `approveAndExecute(txId, credential)` passes the credential to the new `authenticateApprover` option. `meta.humanApproved` and `meta.approvedBy` are refused, the requester cannot approve, and actions that need approval must carry `meta.actorId` (`E_ACTOR_REQUIRED`).
- Drafts of another tenant, domain or tool are not visible. A draft whose content or key no longer matches what was submitted is refused (`E_DRAFT_CONTENT_CHANGED`).

**MCP server and Inspector**
- `sl_commit` and `sl_undo` require `expectedVersion`, the version you read. `forceOverwrite` is removed.
- Every Inspector page and API needs the launch token in the printed URL. Approving needs `--approver <id>`, `decision` must be exactly `approve` or `reject`, and `/api/approve` requires `expectedRevision` (the `revision` in `/api/overview`), so a transaction that was recalculated in the meantime is not approved unseen. `/api/undo` requires `expectedVersion`.

**PreToolUse hook**
- The hook prints nothing when no rule matches. Earlier versions answered `allow`, which skipped the agent's own permission prompts.
- Bad input, unknown flags and internal errors deny. So do inputs that are too large to scan in time (`E_HOOK_INPUT_TOO_LARGE`) and shell or MCP events without content (`E_HOOK_NOTHING_TO_INSPECT`).
- Writes to the hook and settings files of the supported agents, `.git/hooks/**` and `.state-loop/project.json` are denied, also from the shell. The hook is a deny list, not a security boundary.
- Claude Code output has no top-level `decision` or `reason` any more; read `hookSpecificOutput.permissionDecision`.
- `init --agent cursor`, `codex` and `antigravity` print a different snippet, and Gemini CLI has its own `--agent gemini`. Print the snippet again and replace the old one: the Cursor hook of 0.9.4 let every shell and MCP call through. These four follow the published hook documentation and have not been run inside the products.
- `init` refuses workspace paths that a shell would rewrite (`E_INIT_UNSAFE_PATH`).

**Kernel, A-Lang and runtime**
- `InMemoryStateDriver` with a file-backed store throws `E_VOLATILE_STATE_WITH_PERSISTENT_STORE`. Use `SqliteStateDriver` or `createGuardedKernel({ dbPath })`; `allowVolatileState: true` opts out.
- Committing a staged transaction whose base content has changed throws `StaleTransactionError`, even when the version number is the same.
- `approveTransaction()` refuses an actor with `principalKind: 'agent'` (`E_AGENT_APPROVAL_FORBIDDEN`). A second approval throws `TX_ALREADY_DECIDED`; an approved transaction can still be rejected until it is committed.
- Decisions and commits that collide throw `TransactionDecisionError` (`TX_NOT_STAGED`, `TX_CONCURRENT_UPDATE`, `TX_COMMIT_IN_PROGRESS`) instead of a plain `Error`. `undo()` throws `StaleTransactionError` when the version changes while it runs. When a commit through a state driver outside the kernel's store ends without a known result (a timeout, a lost response, a failed record), the transaction keeps that mark: `rebaseTransaction()` throws `TX_COMMIT_OUTCOME_UNKNOWN` once the version has moved, and a rejection always closes it as `failed`, because the change may be applied or may still arrive. The commit itself throws the same code, and in `direct_tx` mode `fulfill()` stops with it instead of planning and committing again. It also no longer repeats a committed change because an execution trace, a usage count or the record of a failure could not be stored.
- A `SqliteStateDriver` that shares the kernel's store must override `rollbackStateSync` instead of `rollbackState` (`E_ROLLBACK_OVERRIDE_UNSUPPORTED`). Compensation keys are now `compensate:<forward key>`.
- `sl_undo` refuses a `targetVersion` that is not an integer of 0 or more (`E_INVALID_TARGET_VERSION`) instead of undoing one step.
- In workspaces with untrusted fields, errors returned to the agent carry only codes; the full text stays in the stored transaction.
- `alang >= 2.4.1` is required for A-Lang features (`E_ALANG_VERSION_UNSUPPORTED`). `human` and `verifier` gates accept only the host-supplied `ActorContext.principalKind` or a verified `CapabilityToken`.
- `ArrayBuffer` allocations count toward `maxMemoryMb`; `WebAssembly.Memory` is refused inside transforms.
- `maxMemoryMb` is now the allowance of the transform itself. The worker's heap limit adds what the input and output need, about 60 MB by default and up to 1-2 GB for states near 10 MiB made of many small objects. Take this into account when you set a container memory limit.
- A state that could be written can always be read again: input and output share one size rule. States and `params` above the limit are refused (`RUNTIME_INPUT_LIMIT_EXCEEDED`, `RUNTIME_OUTPUT_LIMIT_EXCEEDED`); an older oversized state can still be read by a transform that makes it smaller.
- TypeScript: declarations match the source. The loose index signatures are gone from option and result types, so a misspelled member is a compile error, and the constructors of `AlangRulePack` and `SandboxRunner` are private.
- `sl_init_project` refuses an initial state that a transform could not read, and the runner accepts request bodies up to 24 MiB.
- Node.js `^22.13.0 || >=23.4.0`. Node 22.12 never loaded the package.

### Upgrading
- Stop every process that uses a ledger file, back the file up, then start 0.10.0. The first open converts the file in one transaction. A record that cannot be read stops the conversion (`E_LEDGER_MIGRATION_FAILED`) and leaves the file unchanged.
- 0.9.x cannot record new tool actions in a converted ledger, so an old process that is still running fails before it acts.
- Records made without a key receive one from your `idempotencyKey` function. If that is not possible, a request that may repeat an old one waits (`E_LEGACY_EFFECT_AMBIGUOUS`) for `resolveEffect()`: `assign_key` when it is the old request, `separate_request` when this key is a new one, `retire_legacy` when no request from before the upgrade will be sent again. Renamed, removed or retyped fields do not count as a difference.
- In 0.9.1 a key was shared by all tenants, domains and tools of a file, so a later execution replaced the record of an earlier one. The conversion restores the replaced records from the transaction log. When only the key of an interrupted action is left, it needs `resolveEffect()`, and its result is never returned for another request (`E_EFFECT_CONTENT_UNKNOWN`). Two cases left no trace in the file and cannot be recognized, so check them by hand if several tenants or tools shared one 0.9.1 file: an attempt that failed with your own key when another tenant or tool used the same key later, and an attempt that was interrupted by a crash between two executions of the same key by others.
- Downgrading is not supported for undo and rollback: releases up to 0.9.1 do not understand the append-only rollback versions, so an undo after a downgrade can restore the change that had just been undone.

### Added
- Firewall leases (`effectLeaseMs`): a running action is never reconciled or repeated by another process. After a crash, one process takes over when the lease has expired.
- `listUnresolvedEffects()` and `resolveEffect()` to record the outcome of an action by hand, with a reason and a verified identity.
- `reconcileTimeoutMs`, `ctx.idempotencyKey` guidance for outside systems, `SL_RUNNER_ALLOWED_HOSTS`, and `auth_token` in the Python client.
- Approve and Reject buttons for staged transactions in the Inspector, when it is started with `--approver`.
- Dispatch leases (`outboxLeaseMs`) in the kernel: an outside action interrupted by a crash becomes `dead_letter` with an unknown result and is not sent again.
- CI builds the runner image and checks its health.
- CI runs a type check, the complete suite with Z3 and A-Lang, Windows, and the lowest supported Node version.

### Fixed
- The MCP server stopped answering after one shared lesson was recorded.
- `sl_get_context` could return a state and a version from two different reads.
- `sl_undo` returned untrusted fields in full.
- Crafted commands could make the hook patterns run past the hook timeout, which lets the command through; the scan is now linear and limited to 512 KiB.
- PowerShell paths ending in a backslash hid the commands after them from the hook. Commit messages and search patterns that only mention a dangerous command are no longer blocked. Neither is a quoted heredoc, when every command in the line only moves text (`cat`, `git commit`, `gh pr create` and the like) and the target is a document or source file; anything else in the line and the text is scanned.
- `audit-skill` downgraded scripts and referenced files inside `vendor/` and `node_modules/`.
- A retry after a storage error could apply a change twice in memory.
- Undo saved the restored version and its record separately, so a crash or a second process in between could bring back a change that had just been undone.
- Undo, redo and undo again repeated a compensating action such as a refund.
- Approve, reject, rebase, commit and flow steps from two processes could overwrite each other without an error.
- An oversized commit or transform result ended the MCP server or runner process; it now returns an error.
- `/v1/regress` reported `RUNTIME_TIMEOUT` when the time budget of the whole batch had run out during a case; it now reports `REGRESSION_BUDGET_EXCEEDED`.
- The runner Docker image did not start because a source file was missing, and its Compose example had no auth token.
- TypeScript declarations missed options and declared a method that does not exist. Interfaces and types are now copied from the source, and CI compares the rest. The Python client's `health()` reported wrong concurrency values.
- An undo while another process committed could later restore the wrong version.
- Lessons stored by releases before 0.9.4 were not found because the default tenant had changed.
- On Windows, scripts of the file sandbox could not read their own folder when the temp path contained a short name such as `RUNNER~1`.
- The hook now also denies downloads that reach an interpreter as a here-string, through `source /dev/stdin`, or as the code of `node -e`, `perl -e`, `ruby -e` and `php -r`.
- Arguments after a substitution or `&>` belong to the command, and text around a substitution is one word: `git push origin $(git branch --show-current) --force` and `echo a >> $(pwd)/.env` are denied, `git push origin $(git remote)-fix` is not.
- Commands inside nested quotes, `$'...'` strings, escaped backticks, `case` branches or the `${ command; }` form of bash 5.3 were hidden from the hook. When it cannot be sure where a quote or heredoc ends, it now also scans the text without regard to quotes.

---

## [0.9.4] - 2026-12-25

### Fixed
- Sandbox: comment, template and regex evasions of the static checks; deep JSON; SSI proxy gaps.
- Tool Firewall: approvals stored in SQLite, atomic undo and reconcile, keys separated by tool and tenant.
- Kernel: commits in one SQLite transaction, append-only rollback, fencing tokens that only increase.
- Hook, skill audit, MCP and Inspector: more shell evasions covered, batch JSON-RPC, escaping and CSRF checks in the Inspector.
- Packaging: CommonJS entry points and complete type declarations for all 8 subpaths.

---

## [0.9.3] - 2026-12-24

### Security & CI Hardening
- **MCP `sl_undo` Multi-Window Optimistic Lock (`src/mcp/server.ts`)** — Extends `lastObservedVersion` / `expectedVersion` conflict detection to `sl_undo`, preventing a stale window from inadvertently reverting a newer commit made by another window.
- **Shell Hook Evasion Hardening (`src/cli/hook.ts`)** — Closes `/bin/rm -fr /`, `/usr/bin/rm -r -f ~`, `git -C <dir> reset --hard`, `git -C <dir> push --force`, `git --git-dir=... clean -fd`, and `git -C <dir> checkout -- .` evasion variants.
- **CI Hygiene & Pure Node 22 ESM Verification (`.github/workflows/ci.yml`)** — Adds top-level `concurrency: cancel-in-progress: true` (via PreFlight Kit Pro), `timeout-minutes: 10`, and `node --no-experimental-strip-types` pure ESM verification against compiled `dist/*.mjs` modules.
- **Multi-Process Stress Regression Coverage (`tests/external_review_v092_regression.test.ts`)** — Adds 4-process concurrent `ToolFirewall` SQLite double-payment stress test, 2-process real stdio MCP race test (both `sl_commit` and `sl_undo`), shell evasion tests, and `--no-experimental-strip-types` Node 22 LTS pure ESM runtime verification.

---

## [0.9.2] - 2026-12-24

### Security & Reliability Fixes (Hardening Release)
- **Eliminate Dynamic `import()` Host-Process Crash (`src/kernel/runtime.ts`, `src/kernel/ssi-runtime.ts`)** — Blocks dynamic `import()` and `import.meta` statically, adds fail-closed `importModuleDynamically` callbacks on all `vm.Script` instances, traps stray `unhandledRejection` inside sandbox Workers, and attaches permanent pool-level `error`/`exit` eviction handlers so no guest transform can ever crash the host Node.js process.
- **Monotonic Append-Only Rollback (`src/kernel/sqlite-driver.ts`, `src/kernel/types.ts`, `src/kernel/kernel.ts`)** — `undo()` and `rollbackTo()` now append the restored snapshot at `currentVersion + 1` instead of pruning history and reusing old version numbers, eliminating ABA stale-write overwrites and preserving full version audit trails.
- **Fail-Closed `ToolFirewall` Retry Lock (`src/firewall/tool-firewall.ts`)** — Any external execution failure (including HTTP 500/502/503 or mid-flight crashes) now defaults to locking the `idempotencyKey` in `unknown_state_in_flight` (`pending`) to prevent double payments on retry unless reconciled via `reconcile()` or explicitly opted in via `isSafeToRetryWithoutReconcile` (which acquires an atomic lock before retrying).
- **MCP Server Multi-Window Optimistic Lock (`src/mcp/server.ts`)** — `sl_commit` now tracks per-handle `lastObservedVersion` and supports explicit `expectedVersion` / `forceOverwrite`, rejecting stale writes from competing windows with structured `{ ok: false, status: 'conflict', code: 'E_STALE_WORKSPACE_VERSION' }` instead of silently overwriting each other.
- **Hardened `PreToolUse` Hook & Honest `audit-skill` Verdict (`src/cli/hook.ts`, `src/cli.ts`, `src/cli/audit-skill.ts`, `src/entries/firewall.ts`)** — Catches `rm -fr /`, `rm -r -f ~`, `rm --recursive --force /`, `git reset --hard`, `git clean -f`, and `git checkout -- .`; exempts `.env.example`/`.sample`/`.template` and non-secret read-only inspection outside workspace (`allowReadOutsideWorkspace: true` by default) to cut false rejections; aligns CLI JSON output & exit-0 protocol with Claude Code `PreToolUse` & Gemini CLI `BeforeTool`; renames static scan verdict from `clean` to `no_known_patterns_found` with explicit `caveat`; exports hook & skill-audit APIs directly from `state-loop/firewall`.
- **Standalone Zero-Dep `.d.ts` Declarations (`scripts/build-dist.ts`, `src/entries/core.ts`)** — Generates self-contained `.d.ts` files for all 8 subpath exports with zero `.ts` import specifiers and zero `@types/node` leakage, fixing `TS5097` / `TS2591` errors in standard `tsc --noEmit` consumer projects (verified under TypeScript 7 with `skipLibCheck: false`).

---

## [0.9.1] - 2026-12-24

### Fixed
- **Cross-Platform Unix LF Shebang Normalization (`scripts/build-dist.ts`)** — Normalizes line endings to Unix LF (`\n`) for all generated `dist/*.mjs` outputs and enforces a build-time guard confirming `dist/src/cli.mjs` and `dist/src/mcp/cli.mjs` start with `#!/usr/bin/env node\n` (no `\r`), preventing Linux/macOS `env: 'node\r': No such file or directory` errors when packaged on Windows.
- **Clean npm Metadata (`package.json`)** — Uses canonical `bin` relative paths (`dist/src/cli.mjs`, `dist/src/mcp/cli.mjs`) and `git+https://` `repository.url` for zero-warning npm publishing.

---

## [0.9.0] - 2026-12-24

### Highlights
- **Multi-Process SQLite Concurrency & `SqliteStateDriver` (`src/kernel/store.ts`, `src/kernel/sqlite-driver.ts`, `src/mcp/server.ts`)** — Configures `WAL`, `busy_timeout = 5000`, `synchronous = NORMAL`, `temp_store = MEMORY`, `wal_autocheckpoint = 1000`, `BEGIN IMMEDIATE` atomic commits (`runAtomic`), and strict version CAS (`saveVersionCas`); migrates the 12-tool MCP server from `InMemoryStateDriver` to shared `SqliteStateDriver` to eliminate multi-window split-brain and TOCTOU overwrites (verified with 4-process concurrent stress test: 60/60 commits, 0 `SQLITE_BUSY`).
- **A-Lang Z3 Tool Firewall & 5-Line `guardTool()` SDK (`specs/tool_firewall.alang`, `generated/tool_firewall.ts`, `src/firewall/tool-firewall.ts`)** — Z3-verified `tool_call_firewall_gate` & `agent_hook_exec_gate` compiled to zero-dependency TS; provides `createToolFirewall()` and `guardTool()` with `extra='forbid'` schema checks, prototype-pollution/NaN/bool guards, CaMeL `OpaqueUntrustedValue` masking, SQLite `UNIQUE` `idempotency_key` deduplication, unknown-state `reconcile()`, approval queue, and 1-second `undoToken` compensation.
- **Unified `state-loop` CLI, `PreToolUse` Hook & Skill Supply-Chain Audit (`src/cli.ts`, `src/cli/hook.ts`, `src/cli/audit-skill.ts`, `src/cli/init.ts`)** — Adds `npx state-loop init | mcp | hook pre-tool | audit-skill | ui | demo`; detects hidden Unicode Tag/BiDi/zero-width injection, `curl|bash`, `irm|iex`, credential harvesting, and emits `SHA256SUMS` manifests.
- **Local `StateKernel` Inspector UI (`src/inspector/inspector-server.ts`)** — Zero-dependency `127.0.0.1` web UI with DNS-Rebinding `Host` allowlist, per-session CSRF token, live transaction timeline, version diff, `VeteranLessons`, crystallized 0-token actions, and 1-click Undo (audited with headless Chromium `ui-geometry-audit --strict`: 0 errors, 0 warnings).
- **Modular 8-Subpath Exports & Zero-Dependency `dist/*.mjs` Build (`scripts/build-dist.ts`, `src/entries/*`, `src/kernel/*-engine.ts`)** — Decomposes `kernel.ts` into internal engines (`tx-engine`, `security-engine`, `crystallization-engine`, `evolution-engine`), publishes clean subpath exports (`state-loop`, `/firewall`, `/mcp`, `/alang`, `/evolution`, `/runner`, `/legacy`, `/full`), and compiles pure ESM `dist/*.mjs` via Node 24's built-in `stripTypeScriptTypes` so `npx state-loop` and `node_modules` imports work cleanly on **Node `>= 22.12` LTS and Node 24+** with `dependencies: {}` and `devDependencies: {}`.

---

## [0.8.1] - 2026-12-19

### Security & Hardening
- **MCP Control Plane & Runner Hardening (`src/mcp/server.ts`, `src/mcp/cli.ts`, `src/runner/server.ts`, `src/runner/cli.ts`)** — Harden workspace confinement, request validation, bearer/auth enforcement, and cross-boundary error handling.
- **VM / SSI Sandbox, External Bridge & Capability Hardening (`src/kernel/runtime.ts`, `src/kernel/ssi-runtime.ts`, `src/kernel/external-bridge.ts`, `src/kernel/capability.ts`, `src/kernel/alang-pack.ts`, `src/kernel/kernel.ts`, `src/kernel/store.ts`, `src/core/sandbox.ts`)** — Tighten zero-capability VM & SSI isolation, attested CLI bridge verification, capability token validation, grounded verification, and A-Lang cross-boundary checks.
- **211/211 Passing Tests (`tests/security_hardening_regression.test.ts`, `tests/cross_boundary_hardening_regression.test.ts`)** — Add comprehensive security and cross-boundary hardening regression coverage across all kernel, sandbox, bridge, and MCP surfaces.

---

## [0.8.0] - 2026-12-18

### Highlights
- **Soft-to-Hard Memory Distillation Loop (`lesson-distiller.ts` + MCP `sl_propose_hardening`)** — Deterministically compiles high-hit `VeteranLesson` records into `.alang` invariants and `world` `forbid` rules, previews Z3 evolution (`STRICT_TIGHTENING` vs `EQUIVALENT_NOOP_REDUNDANT` / `SELF_UNSAT`), and persists verified tightenings into `.alang-cas`.
- **Memory, Rule & Skill-Portability Anti-Laundering Hardening (V1/V2/V10 & S4–S7)** — Enforces anti-rename/anti-omission guards across `memory`, `rule`, and `world` redlines, `allowedRemovedMemories` authorization checks, atomic `evolveWorld` rollback before `cas.commit`, layered contract hashing (preventing `probation` thrashing on pure `world` progress updates), real SHA-256 `manifest.json` pinning with explicit `activateSpec`, and `sl_evolve_rules(mode: 'patch')` path matching.
- **196/196 Passing Tests** — Includes `tests/lesson_distillation.test.ts` and `tests/redteam-v1-v11-regression.test.ts` (covering V1–V11, S4–S7, P3-1, P3-2 `AncestryMask`, and P3-3 `world` normalization + `protocol`/`world` certificates).

---

## [0.7.0] - 2026-12-14

### Highlights
- **Remote Heterogeneous Control Plane (`HttpStateDriver` + `createRemoteDomainValidator`)** — attach existing Python / .NET / Java Systems of Record and domain calculation engines over HTTP or UDS/Named Pipes with optimistic locking (`expectedRevisionTag`, HTTP 409 → `StaleTransactionError`) and multi-entity actor scoping.
- **v4 Evolution Primitives (PR 1–3 + v4.1 Persistence & Pilot)** — first-class Class-B batch contact-sheet verification (`createBatchGroundedValidator`), Tier-2 SHA-256 attested external CLI bridges + versioned Outbox Canary with SQLite-persisted `e-Process` / `CUSUM` telemetry, and bidirectional `ConsolidatedSkillPack` ⇄ `SKILL.md` portability bridge.
- **Zero external npm dependencies**, untouched locked 8-table SQLite governance schemas, and **34 test files / 167 passing tests**.

### Added
- **Remote Heterogeneous Driver & Domain Validator (`src/kernel/remote.ts`, `tests/kernel_remote_driver.test.ts`)**:
  - Added `HttpStateDriver` supporting async `readSnapshot()`, `resolveCurrentVersion()`, `expectedRevisionTag` (ETag/hash optimistic concurrency), and `RemoteVersionConflictError` → `StaleTransactionError` rebase translation.
  - Added `createRemoteDomainValidator()` supporting HTTP/UDS endpoints with configurable `fail_closed` / `throw` transport policy.
- **PR 1 — Batch Grounded Contact-Sheet Verifier (`src/kernel/grounded-verifier.ts`, `tests/grounded_verifier.test.ts`)**:
  - Added domain-agnostic `createBatchGroundedValidator()` aligned with `class_b_grounded`: zero-cost skip on empty diffs, automatic chunking (`maxItemsPerSheet`), `[sheet:<sha256>]` traceable issue codes, optional `requireExplicitVerdictPerItem` omission guard, and `onAllBatchesPassed` callback.
  - Updated `StateKernel.validateStateWithValidators()` so warning-only reports commit cleanly while preserving warnings in `tx.validation.issues`, while errors block commit and feed `fulfill()` self-healing + `VeteranLesson` distillation.
- **PR 2 & v4.1 — Tier-2 Attested CLI Bridge & Versioned Outbox Canary (`src/kernel/external-bridge.ts`, `tests/external_bridge_evolution.test.ts`)**:
  - Added `computeFileSha256()`, `verifyBridgeScriptAttestation()`, and `invokeAttestedBridge()` with `shell: false`, stdin JSON payloads, pre-execution SHA-256 tamper rejection (`BRIDGE_DIGEST_MISMATCH`), executable allowlists, timeout process termination, output byte limits, and optional CaMeL `outputDeclassifier`.
  - Extended `CanonicalReadOnlyTool` with `tier: 'tier2_attested_cli'` and added `kernel.registerAttestedExternalTool()` + `kernel.invokeReadOnlyTool()`.
  - Added `kernel.registerVersionedEffectHandler()` and `kernel.getEffectHandlerStatus()` (100% compatible with `registerEffectHandler()`), wiring deterministic Canary traffic routing, Anytime-Valid `e-Process` auto-promotion, resetting `CUSUM` quarantine with automatic fallback to `active`, versioned rollback compensation, and SQLite cold-restart persistence (`kernel_effect_handlers`) so `e-Process` progress and `quarantined` circuit-breakers survive restarts.
- **PR 3 — `ConsolidatedSkillPack` ⇄ `SKILL.md` Portability Bridge (`src/kernel/skill-portability.ts`, `tests/skill_portability.test.ts`)**:
  - Added `exportActiveSkillPackToDir()` (blocks non-`active` packs by default; outputs valid YAML frontmatter `SKILL.md`, `manifest.json`, optional `references/lessons.md`, `resources/spec.alang`, and SHA-256 attested `scripts/*`).
  - Added `importSkillDirAsApprenticeship()` (verifies script path safety and SHA-256 digests, then routes all imported steps through `kernel.learnFromExemplars()` CaMeL isolation and `sensitiveLiterals` scanning, downgrading imported skills to `candidate`).
- **v4 End-to-End Integration Pilot (`examples/pilots/v4-grounded-pipeline/demo.ts`, `npm run pilot:v4`, `tests/pilot_v4_grounded_pipeline.test.ts`)**:
  - Connects PR 1 batch grounded self-healing, PR 2 Tier-2 attested CLI + cold-restart Outbox Canary promotion, and PR 3 cross-domain skill export/import in a single zero-dependency flow.
- **Roadmap & Onboarding Docs**:
  - Added [docs/evolution-roadmap-v4.md](docs/evolution-roadmap-v4.md) and updated `AGENTS.md` API quick reference with all new v0.7.0 primitives.

---

## [0.6.0] - 2026-12-13

### Highlights
- **First-class Apprenticeship Learning Loop (`kernel.learnFromExemplars()`)** — domain-agnostic **Replicate → Deconstruct → Distill → Apply** closed loop protected by CaMeL untrusted-source isolation, zero-memorization leak scanning, `e-Process` promotion, and automatic retirement cleanup.
- **Layered Agent Onboarding (`AGENTS.md`)** verified via blind subagent integration testing, plus **4 new end-to-end pilot applications** including a playable 2.5D Japanese timber stacking mini-game demonstrating Mentor → Apprentice coaching.
- **Zero external npm dependencies**, untouched locked SQLite governance schemas, and **29 test files / 148 passing tests**.

### Added
- **First-Class Apprenticeship Learning Loop (`kernel.learnFromExemplars()`)**:
  - Added domain-agnostic `distillExemplarsPipeline()` (`src/kernel/apprenticeship.ts`) and `StateKernel.learnFromExemplars()` implementing the 4-stage **Replicate → Deconstruct → Distill → Apply** closed loop.
  - Enforces source allowlist filtering (`E_EXEMPLAR_SOURCE_DENIED`), CaMeL `UntrustedPayloadVault` physical isolation, deterministic declassification gates (`regex_bounded` / `enum`), prompt-injection detection (`E_EPISTEMIC_TAINT_VIOLATION`), and zero-memorization literal leak scanning (`E_ZERO_MEMORIZATION_LEAK`).
  - Persists distilled principles as `VeteranLesson` (`kind: 'apprenticeship'`) without modifying any locked SQLite governance table schema, and optionally synthesizes a candidate `ConsolidatedSkillPack` wired into `BurnableHoldoutPool` → `canary_active` → `e-Process` promotion and `CUSUM` degradation.
  - Added automatic retirement cleanup (`archiveBoundLessonsOnRetire`, default `true`) in `resolveSkillProbation()` and `runProbationAblation()` so retiring an ineffective apprenticeship skill automatically archives its bound `apprenticeship` lessons while preserving `manual_note` lessons.
  - Added `tests/apprenticeship_loop.test.ts` covering security gates, `e-Process` promotion, `CUSUM` retirement cleanup across SQLite cold restarts, and `evolveRulePacks()` archival.
- **Agent Integration Map (`AGENTS.md`)**:
  - Added layered coding-agent integration guide with exact API signatures, minimal `StateKernel` skeleton, and Top-6 gotchas verified via blind subagent integration testing.
- **4 New End-to-End Pilot Applications & Tests**:
  - **Site Change-Order Copilot** (`examples/pilots/site-change-order/`, `npm run pilot:site`, `tests/pilot_site_change_order.test.ts`).
  - **Aesthetic Frontend Studio** (`examples/pilots/aesthetic-frontend-studio/`, `npm run pilot:aesthetic`, `tests/pilot_aesthetic_frontend.test.ts`).
  - **Market Pulse / 鮮價誌 FRESH LENS** (`examples/pilots/market-pulse-app/`, `npm run pilot:market`, `tests/pilot_market_pulse.test.ts`) — Japanese minimalist 2.5D photography marketing showcase powered by `kernel.learnFromExemplars()`.
  - **Kigumi Tower / 木構疊塔** (`examples/pilots/kigumi-tower-game/`, `npm run pilot:kigumi`, `tests/pilot_kigumi_tower.test.ts`) — playable 2.5D Japanese timber stacking mini-game demonstrating Mentor → Apprentice coaching (`recordLesson` + `evolveRulePacks` v1→v2 + `learnFromExemplars` + 0-Token crystallization + `e-Process` promotion) with live Rookie v1 vs Mentored Veteran v2 toggle.

### Improved
- `AlangRulePack.compileFromFile()` now prefers the `(module "...")` declaration inside the `.alang` file over the filename, enabling seamless cross-file `(memory ...)` matching during `evolveRulePacks()`.
- Added `actionMatchStrategy: 'param_keys_unique'` on `StateKernel` so natural-language or dynamic `goal` strings can hit crystallized 0-Token actions when parameter key signatures uniquely match.

---

## [0.5.0] - 2026-12-13

### Highlights
- **Closed all 5 SL-AESA v3 self-evolution loops inside `StateKernel`** — zero external npm dependencies, full backward compatibility, and SQLite persistence verified across restarts.
- Includes all **SL-AESA v3**, **VeteranLesson memory**, **A-Lang Ω v2.2.1 World/CAS SDK**, and **Multi-hop Blind Wind-Tunnel** capabilities introduced since `v0.4.0`.

### Added
- **Deterministic Canary Traffic Routing (`canary_active`)**:
  - `StateKernelOptions.canaryTrafficRatio` (default `0.2`) and per-call `getAgentContext()` / `fulfill()` overrides (`includeCanary`, `canaryTrafficRatio`, `sessionId`).
  - Deterministic SHA-256 hash sampling injects RLS-authorized `canary_active` read-only tools and non-conflicting skill packs (`selectNonConflictingSkills({ allowedStates })`), attaching `lifecycleState` and `canaryCohort` (`'treatment' | 'control'`).
- **Probation Exit & Counterfactual Ablation Helper**:
  - Exposed `listProbationAssets()`, `resolveToolProbation()`, `resolveSkillProbation()`, and `runProbationAblation()` directly on `StateKernel`.
  - Evaluates paired `withAsset` vs `withoutAsset` cases (plus optional zero-capability sandbox probing for tools) and transitions assets to `active`, `superseded`, or `quarantined` with SQLite persistence.
  - Rule evolution and model epoch upgrades now also transition `canary_active` assets into `probation`.
- **Automatic `fulfill()` Telemetry Closed-Loop**:
  - Added `StateKernelOptions.autoTelemetry` (default `true`) and per-call `recordTelemetry` override.
  - `fulfill()` automatically records `ExecutionTraceRecord` (with `recordedAt` and `modelEpoch`), reports outcomes for injected/used tools and skills to drive Anytime-Valid `e-Process` promotion and resetting `CUSUM` drift alarms, and returns `FulfillResult.telemetry`.
  - Extended `KernelPlanner` return shape with optional `usedToolIds`, `usedSkillIds`, and `usedLessonFingerprints`.
- **Rule Evolution Cleanup & Scoped Causal Sleep Consolidation**:
  - `evolveRulePacks()` now defaults `archiveStaleLessons` to `true`, automatically archiving stale auto-distilled `VeteranLesson` entries while preserving supervisor `manual_note` lessons, and reports `archivedLessonIds`.
  - `consolidateSkills()` supports filtering traces by `rulePackDigest` (`'current' | 'all' | string`), `modelEpoch` (`'current' | 'all' | string`), `sinceTimestamp`, and sliding `maxTraceAgeMs`.
- **CaMeL Dual-LLM Taint Sanitization by Default**:
  - When `fieldLabels` declares `untrusted` paths, `getAgentContext()` automatically sanitizes `state` into `__opaqueUntrustedRef` placeholders and isolates raw bytes in `untrustedVault` (`sanitizeUntrustedInContext` defaults to `true`, overridable per call).
  - Added `kernel.extractDeclassifiedField()` convenience wrapper for quarantined Q-LLM extraction through deterministic declassifier schemas, plus automatic CaMeL safety guidance in `createOpenAICompatiblePlanner()`.
- **Closed-Loop Integration Test Suite**:
  - Added `tests/aesa_v3_closed_loop.test.ts` covering all 5 closed-loop upgrades; total suite now **25 test files / 140 passing tests**.

### Previously Merged Since `v0.4.0`
- **SL-AESA v3 Foundation**: Zero-capability SSI read-only runtime (`ssi-runtime.ts`), Alpha-canonical AST + behavioral probe deduplication, `BurnableHoldoutPool` (zCDP Thresholdout), `e-Process`, resetting `CUSUM`, CaMeL dual-LLM firewall (`dual-llm.ts`), and offline Shapley causal sleep consolidator (`causal-sleep.ts`).
- **VeteranLesson Pitfall Memory**: 0-token self-heal and action-fallback lesson distillation (`lessons.ts`), SHA-256 fingerprint deduplication, tenant isolation, and SQLite `kernel_lessons` persistence.
- **A-Lang Ω v2.2.1 & Blind Wind-Tunnel**: Non-numeric `(world ...)` / `lens --compact` / negation-aware `--audit-doc`, UTF-8 BOM tolerance, CAS compact `@rule` summaries, and multi-hop blind relay wind-tunnel benchmark.

---

## [0.4.0] - Omega v2.2.0 Architecture
- Tier-0 W3C WebAssembly reflex pool with SHA-256 tamper protection.
- Ed25519 `CapabilityToken` non-self-signing principal gates, millisecond CRL revocation, and monotonic `FencingToken` watermarks.
- 5-tier epistemic firewall with Jøsang subjective logic consensus and GBNF constrained decoding.
- Serverless local & remote AL2A 128-byte signed MPST bus (`AlangBusBridge`) and RFC-6962 `.alang-cas` audit ledger.

---

## [0.3.0] - Stateless Runner & Python SDK
- Safe inside-realm `structuredClone` in `ZeroCapabilityRuntime` and `sl-runner` HTTP/UDS service.
- Official Python SDK (`state-loop-runner`) with sync/async clients and hardened `Dockerfile.runner`.
