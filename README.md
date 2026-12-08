<div align="center">

<h1>State-Loop</h1>

<p><b>Headless <i>State over Action</i> &amp; Dual-Loop execution harness where AI agents evolve inside your application's state.</b></p>

<div align="center">
<details><summary><b>Read this in other languages</b></summary>

<a href="README.md">English</a> | <a href="docs/translations/README.zh-TW.md">繁體中文</a>

</details>
</div>

<p>
  <a href="package.json"><img src="https://img.shields.io/badge/Node-%3E%3D24-339933?logo=node.js&logoColor=white" alt="Node >= 24"/></a>
  <a href="package.json"><img src="https://img.shields.io/badge/Deps-0%20npm-0b7285" alt="Zero npm Dependencies"/></a>
  <a href="src/kernel/store.ts"><img src="https://img.shields.io/badge/Persistence-node%3Asqlite-blue" alt="Persistence: node:sqlite"/></a>
  <a href="https://github.com/Lin830326/alang"><img src="https://img.shields.io/badge/Specs-A--Lang%20%2B%20Z3-118d4f" alt="Specs: A-Lang + Z3"/></a>
</p>

<p><b>Deterministic AI state evolution without external glue scripts.</b><br/>
Embed a pure Node 24 TypeScript kernel directly into any software state — protected by RBAC, draft transactions, A-Lang + Z3 formal rules, zero-capability Worker/VM sandboxes, transactional outboxes, and one-click versioned rollback.</p>

</div>

---

Instead of bolting fragile prompt-driven tool loops onto the outside of your app, **State-Loop** lets your software run an **Action-First Dual-Loop** inside its own state kernel (`StateKernel`), turning repeated agent repairs into proven, hashed, zero-token deterministic actions.

- **In-process, UI-agnostic, zero npm dependencies.** Runs natively on **Node >= 24** (`node:sqlite`, `Worker --permission`, `vm.createContext`), with zero third-party `dependencies` or `devDependencies` ([package.json](package.json)).
- **4 logical pillars + 5th execution fence.** Every mutation stages in an isolated Draft transaction with RBAC/RLS checks, optimistic concurrency + `rebaseTransaction()`, deterministic rule verification, `ZeroCapabilityRuntime` (no filesystem, no child processes, no `process`/`fetch`, memory/timeout enforced), and full `undo()` / `rollbackTo()`.
- **First-class A-Lang + Z3 governance & Action-First self-healing.** Software rules and multi-stage approval flows live in `.alang` specs proved by `alang --z3 --strict`; `fulfill()` tries 0-token crystallized actions first, falls back to the Planner to self-heal when hitting new boundaries, and `PatternObserver` crystallizes verified recurring patterns — while automatically invalidating stale actions (`revalidateActions()`) whenever specs evolve.

> [!NOTE]
> **Powered by [`A-Lang`](https://github.com/Lin830326/alang) formal specs:** Lifecycle invariants ([`specs/run_lifecycle.alang`](specs/run_lifecycle.alang)) and embedded app policies are checked against Z3 before execution, guaranteeing staged-draft isolation, single- or multi-stage approval gates, bounded retry loops, and safe rollback.

---

## Get started (30 seconds)

Needs **Node >= 24** (plus `alang` on `PATH` for `spec:check` / `spec:build`).

```bash
# 1. Verify formal A-Lang lifecycle invariants (with Z3)
alang check specs/run_lifecycle.alang --z3 --strict
alang check examples/pilots/potao-deck/specs/potao_deck_rules.alang --z3 --strict

# 2. Run all 14 test suites (lifecycle, sandbox, dual-loop, concurrency, security, SQLite & Potao pilot)
npm test

# 3. Run the two embedded apps + Potao Deck real-project pilot demos
npm run demo:kernel
npm run pilot:potao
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
  Request ─▶ Fast Path: 0-Token Crystallized Action (SHA-256 verified)
                │
                ├─[hit & passes AlangRulePack]──▶ Draft ─▶ Gate / Multi-Stage Flow ─▶ Commit + Outbox
                │
                └─[miss or boundary violation]──▶ Slow Path: Planner Self-Heal (ZeroCapabilityRuntime)
                                                       │
                                                       ▼
                                          PatternObserver tracks & regresses
                                                       │
                                                       ▼
                                      Auto-crystallize new 0-Token Action (or drop stale on spec upgrade)
```

Core lifecycle invariants declared in [`specs/run_lifecycle.alang`](specs/run_lifecycle.alang):
- **Draft-first writes**: every mutation enters `staged_draft`; `deterministic_validate` cannot be bypassed.
- **Guarded commit**: requires `verify_gate_rule`, `draft_staged` gate, conditional `approval_gate`, and `commit_policy_rule` (RBAC + human approval when required + monotonic optimistic version).
- **Bounded self-healing & safe rollback**: `retry_verify` and `revise_draft` carry strict retry budgets; committed versions support `rollback_policy_rule`-verified `undo()` / `rollbackTo()` with automatic outbox compensation.

---

## Core architecture (4 logical pillars + 5th sandbox fence)

| Layer | Key Modules | Responsibility |
|---|---|---|
| **In-Process Harness** | [`StateKernel`](src/kernel/kernel.ts) / [`StateDriver`](src/kernel/types.ts) | Embeds directly into any application state (no fixed UI, no required file bridge); supports `direct_tx`, `approval_gate`, and custom multi-stage `alang_flow` |
| **4 Logical Pillars** | RBAC · Draft Tx · Validation · Rollback | Role/scope permissions, isolated Draft transactions with optimistic locking + `rebaseTransaction()`, deterministic checks, versioned `undo()` / `rollbackTo()` |
| **5th Execution Fence** | [`ZeroCapabilityRuntime`](src/kernel/runtime.ts) | `Worker --permission` (zero fs / zero spawn) + `vm.createContext` (`codeGeneration` disabled, no `process`/`fetch`) + memory/timeout termination, JSON-only I/O |
| **First-Class Specs & Flows** | [`AlangRulePack`](src/kernel/alang-pack.ts) / `AlangFlowPolicy` | Declare domain rules, formulas, and multi-stage approval flows in `.alang` proved by `alang + Z3`; `revalidateActions()` retires stale actions on spec upgrades |
| **Persistence & Safe Outbox** | [`SqliteKernelStore`](src/kernel/store.ts) / Outbox | `node:sqlite`-backed version chain, observation samples, SHA-256 signed actions, and `kernel_outbox` (idempotent dispatch, retries, dead-letter isolation, rollback compensation) |
| **Action-First Dual-Loop** | `fulfill()` · [`PatternObserver`](src/kernel/observer.ts) · [`planner.ts`](src/kernel/planner.ts) | Runs 0-token actions first; self-heals via Planner on misses/rule errors and promotes regression-tested patterns into new actions |
| **Optional Bridge & DevTools** | [`StateLoopEngine`](src/core/engine.ts) · [`examples/devtools`](examples/devtools/console.ts) | Read-only `/input`, `/context` & `verify-output` sandbox bridge for existing apps, plus optional local DevTools console |

---

## Embedded apps & real-project pilot

| Target Software | What it demonstrates | Source & Specs |
|---|---|---|
| **Software A — Nonlinear Timeline Editor** | `direct_tx` + `auto` crystallization, one-click Undo, and agent composition of previously crystallized `actions.*` | [`timeline-editor.ts`](examples/embedded-apps/timeline-editor.ts), [`timeline_rules.alang`](examples/embedded-apps/specs/timeline_rules.alang) |
| **Software B — Engineering Ledger Approval** | Both single `approval_gate` and 3-stage joint `alang_flow` approvals with Outbox compensation | [`ledger-approval.ts`](examples/embedded-apps/ledger-approval.ts), [`ledger_rules.alang`](examples/embedded-apps/specs/ledger_rules.alang), [`multistage_approval.alang`](examples/embedded-apps/specs/multistage_approval.alang) |
| **Real Pilot — Potao Deck Generator** | Zero-modification attachment to sibling `../potao-deck`; combines A-Lang + native `validateStory()`, `fulfill()` self-heal, crystallization, and Outbox `.pptx` build + Undo rebuild | [`adapter.ts`](examples/pilots/potao-deck/adapter.ts), [`potao_deck_rules.alang`](examples/pilots/potao-deck/specs/potao_deck_rules.alang) |

---

## When to reach for State-Loop

| Situation | How State-Loop helps |
|---|---|
| Letting AI modify domain state safely (schedules, ledgers, configs, timelines) | Isolates every write in Draft transactions guarded by RBAC, Z3-proven rules, and versioned rollback |
| Cutting token cost & latency on repetitive edits | `fulfill()` executes SHA-256 verified crystallized actions at 0 LLM tokens, calling the Planner only on novel edge cases |
| Separating deterministic commits from side effects (files, webhooks, `.pptx` export) | Transactional `kernel_outbox` ensures idempotency, retries, dead-lettering, and rollback compensation |
| Running untrusted generated transforms in-process | `ZeroCapabilityRuntime` enforces `Worker --permission` + locked `vm.createContext` with strict timeout/memory caps |

---

## Command reference & translations

| Script | Purpose |
|---|---|
| `npm run spec:check` | Verify [`specs/run_lifecycle.alang`](specs/run_lifecycle.alang) with `alang check --z3 --strict` |
| `npm run spec:build` | Compile [`specs/run_lifecycle.alang`](specs/run_lifecycle.alang) to [`generated/run_lifecycle.ts`](generated/run_lifecycle.ts) + [`generated/run_lifecycle.test.ts`](generated/run_lifecycle.test.ts) |
| `npm test` | Run all `node:test` suites across lifecycle, security, runner HTTP/UDS, persistence, dual-loop & pilots |
| `npm run demo:kernel` | Run the Timeline Editor + Ledger Approval embedded `StateKernel` demo |
| `npm run pilot:potao` | Run the Potao Deck external pilot demo |
| `npm run demo` | Run the optional external sandbox bridge demo |
| `npm run console` | Start the optional local DevTools HTTP console |

- **Runner HTTP/UDS Service & Python SDK**: See [`docs/runner-api.md`](docs/runner-api.md) and [`sdks/python/README.md`](sdks/python/README.md) (`state-loop-runner` v0.3.0, sync `SLRunnerClient` & async `AsyncSLRunnerClient`, safe inside-realm `structuredClone`, and hardened `Dockerfile.runner`).
- Agent Skill guidance: [`skills/SKILL.md`](skills/SKILL.md)
- Languages: [English](README.md) | [繁體中文](docs/translations/README.zh-TW.md)
