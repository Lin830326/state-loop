<div align="center">

<img src="docs/assets/logo.png" alt="State-Loop Logo" width="180" />

<h1>State-Loop</h1>

<p><b>In-app AI execution kernel for Node.js — draft transactions, zero-token crystallized actions, and sandboxed rollbacks.</b></p>

<p>
  <a href="#get-started-30-seconds"><b>Quickstart</b></a> ·
  <a href="#see-it-in-action">Architecture</a> ·
  <a href="#embedded-apps--real-project-pilot">Demos</a> ·
  <b>English</b> ·
  <a href="docs/translations/README.zh-TW.md">繁體中文</a>
</p>

<p>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-blue.svg" alt="License: Apache-2.0"/></a>
  <a href="https://github.com/Lin830326/state-loop/actions/workflows/ci.yml"><img src="https://github.com/Lin830326/state-loop/actions/workflows/ci.yml/badge.svg" alt="CI"/></a>
  <a href="package.json"><img src="https://img.shields.io/badge/Node-%3E%3D24-339933?logo=node.js&logoColor=white" alt="Node >= 24"/></a>
  <a href="package.json"><img src="https://img.shields.io/badge/Deps-0%20npm-0b7285" alt="Zero npm Dependencies"/></a>
  <a href="src/kernel/store.ts"><img src="https://img.shields.io/badge/Persistence-node%3Asqlite-blue" alt="Persistence: node:sqlite"/></a>
  <a href="https://github.com/Lin830326/alang"><img src="https://img.shields.io/badge/Specs-A--Lang%20%CE%A9-118d4f" alt="Specs: A-Lang Omega"/></a>
</p>

</div>

---

> **100% local · Zero telemetry · Zero npm dependencies.** Embeds directly into any Node >= 24 application state using built-in `node:sqlite`, `Worker --permission`, and `vm.createContext` — backed by Z3-verified A-Lang Ω policies, Ed25519 capability tokens, CaMeL dual-LLM defense, and SL-AESA v3 autonomous skill evolution ([full architecture below](#core-architecture-4-logical-pillars--5th-sandbox-fence)).

Instead of bolting fragile prompt-driven tool loops onto the outside of your app, **State-Loop** lets your software run an **Action-First Dual-Loop** inside its own state kernel (`StateKernel`), turning repeated agent repairs into proven, hashed, zero-token deterministic actions.

- **In-process, UI-agnostic, zero npm dependencies.** Runs natively on **Node >= 24** (`node:sqlite`, `Worker --permission`, `vm.createContext`), with zero third-party `dependencies` or `devDependencies` ([package.json](package.json)).
- **4 logical pillars + 5th execution fence.** Every mutation stages in an isolated Draft transaction with RBAC/RLS checks, optimistic concurrency + `rebaseTransaction()`, deterministic rule verification, `ZeroCapabilityRuntime` (no filesystem, no child processes, no `process`/`fetch`, memory/timeout enforced), and full `undo()` / `rollbackTo()`.
- **First-class A-Lang + Z3/World governance, Action-First self-healing & veteran pitfall memory.** Software rules, multi-stage flows, and non-numeric `world` handoff contracts live in `.alang` specs proved by `alang --z3 --strict` (v2.2.1 with UTF-8 BOM tolerance, compact CAS `@rule` summaries, and negation-aware doc auditing); `fulfill()` tries 0-token crystallized actions first, falls back to the Planner to self-heal when hitting new boundaries, distills 0-token `VeteranLesson` notes into SQLite (`kernel_lessons`), and `PatternObserver` crystallizes verified recurring patterns.
- **SL-AESA v3 autonomous tool & skill maturation.** Recurring read-only diagnostic tools are semantically merged via Alpha-canonical AST + behavioral probe signatures, gated by cross-session/cross-task thresholds, qualified on burnable zCDP differential-privacy holdouts (`Thresholdout`), promoted via Anytime-Valid `e-Process`, monitored by resetting `CUSUM` drift detectors, and bundled with actions & lessons into non-conflicting `ConsolidatedSkillPack`s by an offline causal Shapley sleep consolidator — automatically moving stale assets to `probation` and pruning weak-model crutches whenever specs or model generations evolve.

> [!NOTE]
> **Powered by [`A-Lang`](https://github.com/Lin830326/alang) formal specs:** Lifecycle invariants ([`specs/run_lifecycle.alang`](specs/run_lifecycle.alang)) and embedded app policies are checked against Z3 before execution, guaranteeing staged-draft isolation, single- or multi-stage approval gates, bounded retry loops, and safe rollback.

---

## Get started (30 seconds)

Needs **Node >= 24** only (zero `npm install` required). Optionally install [`alang`](https://github.com/Lin830326/alang) on `PATH` for Z3 formal proofs (`spec:check` / `spec:build`).

```bash
# 1. Instant 10-second AI Security Red-Team Benchmark (0 API keys, pure Node 24)
npm run demo:security:node   # or `npm run demo:security` with alang + Z3

# 2. Run pure Node 24 core test suites (no external binaries required)
npm run test:node

# 3. Full suite with A-Lang Ω v2.2.1 + Z3 strict proofs (37 suites, 173 tests)
npm run spec:check
alang cas status --store .alang-cas --compact
npm test

# 4. Launch zero-dependency stdio MCP Server (10 governance tools) or embedded demos
npm run mcp
npm run demo:kernel
npm run pilot:site
```

Optional external sandbox bridge & local DevTools console:

```bash
npm run demo      # external read-only /input, /context & verify-output sandbox bridge
npm run console   # optional local DevTools inspection server
```

---

## See it in action

Inside [`StateKernel`](src/kernel/kernel.ts), every request follows an **Action-First Dual-Loop**:

```text
  Request ─▶ Fast Path: 0-Token Crystallized Action (SHA-256 verified) + Active Read-Only Tools & SkillPacks
                │
                ├─[hit & passes AlangRulePack]──▶ Draft ─▶ Gate / Multi-Stage Flow ─▶ Commit + Outbox
                │
                └─[miss or boundary violation]──▶ Slow Path: CaMeL Dual-LLM / Planner Self-Heal (SSI Sandbox + Lessons)
                                                       │
                                                       ▼
                                    PatternObserver + ToolRegistry + LessonRegistry (SQLite)
                                                       │
                                                       ▼
                              Burnable zCDP Holdout + e-Process / CUSUM + Causal Sleep Consolidator
                                                       │
                                                       ▼
                         Active 0-Token Actions, Read-Only Tools & Non-Conflicting SkillPacks (Auto-Pruned)
```

Core lifecycle invariants declared in [`specs/run_lifecycle.alang`](specs/run_lifecycle.alang):
- **Draft-first writes**: every mutation enters `staged_draft`; `deterministic_validate` cannot be bypassed.
- **Guarded commit**: requires `verify_gate_rule`, `draft_staged` gate, conditional `approval_gate`, and `commit_policy_rule` (RBAC + human approval when required + monotonic optimistic version).
- **Bounded self-healing & safe rollback**: `retry_verify` and `revise_draft` carry strict retry budgets; committed versions support `rollback_policy_rule`-verified `undo()` / `rollbackTo()` with automatic outbox compensation.

---

## Core architecture (4 logical pillars + 5th sandbox fence)

| Layer | Key Modules | Responsibility |
|---|---|---|
| **In-Process Harness** | [`StateKernel`](src/kernel/kernel.ts) / [`StateDriver`](src/kernel/types.ts) | Embeds directly into any application state (no fixed UI, no required file bridge); supports `direct_tx`, `approval_gate`, and principal-bound multi-stage `alang_flow` |
| **Zero-Trust Principal & Fencing** | [`capability.ts`](src/kernel/capability.ts) / `kernel_fencing_watermarks` | Ed25519 `CapabilityToken` (`human`/`verifier`/`agent` non-self-signing), millisecond CRL key revocation, and strict monotonic `FencingToken` watermarks preventing ABA & zombie replays |
| **5-Tier Epistemic Firewall** | [`epistemic.ts`](src/kernel/epistemic.ts) | `axiom < verified < grounded < claim < untrusted` taint guard, Jøsang subjective logic `consensus` with 64-bit `AncestryMask` anti-Sybil echo-chamber protection, and `createMultiModelConsensusPlanner()` |
| **Dual-Tier Execution Fence** | [`WasmReflexPool` / `ZeroCapabilityWorkerPool`](src/kernel/runtime.ts) | Tier-0 zero-I/O W3C WebAssembly reflex pool (sub-ms, SHA-256 bit-flip guarded) + Tier-1 pre-warmed `Worker --permission` & locked `vm.createContext` pool |
| **SSI Read-Only & Taint Runtime** | [`ssi-runtime.ts`](src/kernel/ssi-runtime.ts) / [`aesa-types.ts`](src/kernel/aesa-types.ts) | Zero-capability read-only mutation hard barrier (`RUNTIME_READONLY_MUTATION_VIOLATION`), full SSI `Read`/`Write`/`Absence`/`Keyset` witness conflict checks (Write-Skew & Phantom-Read defense), field-level Dual Security Lattice taint propagation, and zero-memorization literal leak scanner |
| **Autonomous Tool & Skill Lifecycle** | [`assets.ts`](src/kernel/assets.ts) | Alpha-canonical AST + behavioral probe equivalence merging, cross-session/cross-task promotion gates, `BurnableHoldoutPool` (zCDP privacy budget & causal epoch rotation), Anytime-Valid `e-Process`, resetting `CUSUM` drift alarms, and model-epoch weak-patch pruning |
| **CaMeL Dual-LLM Firewall** | [`dual-llm.ts`](src/kernel/dual-llm.ts) | Separates Privileged Planner (P-LLM, sees only `OpaqueUntrustedRef` placeholders) from Quarantined Extractor (Q-LLM) via a deterministic schema declassifier (`enum`, `int_range`, `regex_bounded`) |
| **Causal Sleep Consolidator** | [`causal-sleep.ts`](src/kernel/causal-sleep.ts) | Compares success vs failure traces via log-odds uplift & Shapley attribution to prune background-noise tools, computes 2×2 pairwise negative-interference exclusion matrices, and routes non-conflicting RLS-authorized `ConsolidatedSkillPack`s |
| **A-Lang Ω v2.2.1 & CAS Ledger** | [`AlangRulePack` / `AlangCASClient`](src/kernel/alang-pack.ts) | `(memory ...)` 4-state Z3 evolution, non-numeric `(world ...)` / `lens --compact` / negation-aware `--audit-doc` / `createWorldValidator()`, UTF-8 BOM tolerance, SHA-256 pinned `(import ...)`, bounded `vec` quantifiers, 128-bit `scale_mul`, RFC-6962 `.alang-cas` (`compactStatus` with `@rule` summaries / `history` / `initHumanTrust`), GBNF grammars, and zero-Z3 Farkas certificates |
| **Veteran Pitfall Memory** | [`lessons.ts`](src/kernel/lessons.ts) / `kernel_lessons` | 0-token distillation from `fulfill()` self-heals, action boundary fallbacks & supervisor `recordLesson()`, SHA-256 fingerprint deduplication (`hits`), tenant isolation, and relevance-ranked wakeup injection into `getAgentContext()` |
| **Federated AL2A MPST Bus** | [`AlangBusBridge`](src/kernel/bus-bridge.ts) | Serverless local (`.alang-cas`) & remote 128-byte `"AL2A"` Ed25519-signed MPST sessions, 0-token symbolic residual solving (`partial-eval` / `solve`), and `transcript_merkle_root` outbox anchoring |
| **Persistence & Fenced Outbox** | [`SqliteKernelStore`](src/kernel/store.ts) / Outbox | 12 domain-agnostic `node:sqlite` tables: versions, SHA-256 + Ed25519 signed actions, SHA-256 tamper-verified `kernel_tools` (`ToolIntegrityError`), `kernel_skills`, `kernel_holdout_epochs`, `kernel_execution_traces`, `kernel_fencing_watermarks`, `kernel_lessons`, and Fenced Saga `kernel_outbox` |
| **Action-First Dual-Loop** | `fulfill()` · [`PatternObserver`](src/kernel/observer.ts) · [`planner.ts`](src/kernel/planner.ts) | Runs Tier-0 WASM or Tier-1 0-token actions first; falls back to constrained multi-model consensus self-healing and crystallizes verified patterns |
| **Optional Bridge & DevTools** | [`StateLoopEngine`](src/core/engine.ts) · [`examples/devtools`](examples/devtools/console.ts) | Read-only `/input`, `/context` & `verify-output` sandbox bridge for existing apps, plus optional local DevTools console |

---

## Embedded apps & real-project pilot

| Target Software | What it demonstrates | Source & Specs |
|---|---|---|
| **Software A — Nonlinear Timeline Editor** | `direct_tx` + `auto` crystallization, one-click Undo, and agent composition of previously crystallized `actions.*` | [`timeline-editor.ts`](examples/embedded-apps/timeline-editor.ts), [`timeline_rules.alang`](examples/embedded-apps/specs/timeline_rules.alang) |
| **Software B — Engineering Ledger Approval** | Both single `approval_gate` and 3-stage joint `alang_flow` approvals with Outbox compensation | [`ledger-approval.ts`](examples/embedded-apps/ledger-approval.ts), [`ledger_rules.alang`](examples/embedded-apps/specs/ledger_rules.alang), [`multistage_approval.alang`](examples/embedded-apps/specs/multistage_approval.alang) |
| **Real Pilot — Potao Deck Generator** | Zero-modification attachment to sibling `../potao-deck`; combines A-Lang + native `validateStory()`, `fulfill()` self-heal, crystallization, and Outbox `.pptx` build + Undo rebuild | [`adapter.ts`](examples/pilots/potao-deck/adapter.ts), [`potao_deck_rules.alang`](examples/pilots/potao-deck/specs/potao_deck_rules.alang) |
| **Multi-Hop Relay & Blind Wind-Tunnel** | 5-hop novel & engineering shift handover (`world` + `memory`) plus a pluggable live-LLM blind benchmark (`5/5` 1st-try pass across independent 0-tool subagents) with automatic `rejected.jsonl` friction mining | [`alang-relay-sandbox.ts`](src/sandbox/alang-relay-sandbox.ts), [`blind-wind-tunnel.ts`](src/sandbox/blind-wind-tunnel.ts), [`blind-bench.ts`](examples/pilots/alang-relay-sandbox/blind-bench.ts) |

---

## When to reach for State-Loop

| Situation | How State-Loop helps |
|---|---|
| Letting AI modify domain state safely (schedules, ledgers, configs, timelines) | Isolates every write in Draft transactions guarded by RBAC, Z3-proven rules, and versioned rollback |
| Cutting token cost & latency on repetitive edits | `fulfill()` executes SHA-256 verified crystallized actions at 0 LLM tokens, calling the Planner only on novel edge cases |
| Separating deterministic commits from side effects (files, webhooks, `.pptx` export) | Transactional `kernel_outbox` ensures idempotency, retries, dead-lettering, and rollback compensation |
| Running untrusted generated transforms in-process | `ZeroCapabilityRuntime` & `ssi-runtime` enforce `Worker --permission` + locked `vm.createContext` with strict timeout/memory caps, Write-Skew/Phantom-Read SSI checks & field-level taint tracking |
| Letting agents mature recurring tools & skills across sessions safely | SL-AESA v3 promotes only cross-task verified tools/skills via burnable zCDP holdouts, causal Shapley sleep consolidation & CaMeL dual-LLM isolation, while pruning obsolete patches as models improve |

---

## Command reference & translations

| Script | Purpose |
|---|---|
| `npm run spec:check` | Verify [`specs/run_lifecycle.alang`](specs/run_lifecycle.alang) with `alang check --z3 --strict` |
| `npm run spec:build` | Compile [`specs/run_lifecycle.alang`](specs/run_lifecycle.alang) to [`generated/run_lifecycle.ts`](generated/run_lifecycle.ts) + [`generated/run_lifecycle.test.ts`](generated/run_lifecycle.test.ts) |
| `npm run test:node` | Run all pure Node 24 core test suites (zero external binaries required, runs in GitHub Actions CI) |
| `npm test` | Run all 37 `node:test` suites (173 tests) across CaMeL security, SL-AESA v3 closed-loop, MCP server, red-team demo, runner HTTP/UDS, persistence & pilots |
| `npm run demo:security` | Run the 6-case AI security red-team benchmark with Ed25519 receipts (`npm run demo:security:node` for pure Node 24) |
| `npm run mcp` | Start the zero-dependency stdio MCP Server (`sl_init_project` .. `sl_import_skill`) |
| `npm run runner` | Start the stateless `sl-runner` HTTP/UDS execution server |
| `npm run demo:kernel` | Run the Timeline Editor + Ledger Approval embedded `StateKernel` demo |
| `npm run pilot:site` | Run the full closed-loop Site Change Order pilot |
| `npm run demo` | Run the optional external sandbox bridge demo |
| `npm run console` | Start the optional local DevTools HTTP console |

- **Runner HTTP/UDS Service & Python SDK**: See [`docs/runner-api.md`](docs/runner-api.md) and [`sdks/python/README.md`](sdks/python/README.md) (`state-loop-runner` v0.3.0, sync `SLRunnerClient` & async `AsyncSLRunnerClient`, safe inside-realm `structuredClone`, and hardened `Dockerfile.runner`).
- **Agent Skill guidance**: [`skills/SKILL.md`](skills/SKILL.md) · **Contributing**: [`CONTRIBUTING.md`](CONTRIBUTING.md) · **Security Policy**: [`SECURITY.md`](SECURITY.md)
- **Languages**: [English](README.md) | [繁體中文](docs/translations/README.zh-TW.md)

---

## License

State-Loop (including the full CaMeL dual-LLM security kernel, SL-AESA v3 autonomous evolution engine, MCP server, and Python SDK) is 100% open source under the **[Apache License 2.0](LICENSE)**. See [`NOTICE`](NOTICE) for attribution details.
