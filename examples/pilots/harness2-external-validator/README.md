# External Validation Companion for `google-research/harness2` (State-Loop + A-Lang Ω)

[繁體中文](README.zh-TW.md)

> **Independent community companion template** compatible with [`google-research/harness2`](https://github.com/google-research/harness2) per-domain library artifacts (`INDEX.md` + `harnesses/<task>/EXPERIENCE.md` + `harness/`). Not affiliated with or endorsed by Google Research.

## Why this companion exists (`harness2` PR #289 gap)

In [`google-research/harness2`](https://github.com/google-research/harness2), task-level recursion (`Propose–Probe–Compose`) is deliberately ground-truth-free, and harnessing-level recursion saves adopted harnesses and `EXPERIENCE.md` (`cue / lesson / evidence`) triples into a per-domain library.

As highlighted by community adopters in **[PR #289 (`docs: external validation pattern for adopted lessons`)](https://github.com/google-research/harness2/pull/289)**, treating generator-side adoption as evidence introduces **self-reinforcement**: a lesson that overfits development probes or steals neighboring tasks can stay active without any independent gain/regression ledger.

This zero-dependency template keeps **Harness²** untouched as the mutation generator and wraps its on-disk library with **State-Loop** (Node.js >= 24 transactional kernel) + **A-Lang Ω** (compile-time Z3 invariants):

```mermaid
flowchart LR
    H2["Harness² Generator<br/>(Propose-Probe-Compose -> EXPERIENCE.md)"] --> P["parser.ts<br/>(Tree SHA-256 + Grader Leak Check)"]
    P --> Q["State-Loop Quarantine Lane<br/>(<=20% Exploration Slot, Never Primary)"]
    Q --> HO["Pre-Registered Held-Out Adjudication<br/>(SHA-256 Hash + BurnableHoldoutPool zCDP + False-Capture Veto)"]
    HO -->|"false_captures > 0 or overfit"| REJ["Rejected (Audit Logged)"]
    HO -->|"0 false captures + Thresholdout pass"| CAN["Bounded Canary Exploration<br/>(>=3 Real Runs, >=80% Success, e-Process)"]
    CAN -->|"A-Lang Z3 graduation_gate_rule"| ACT["Graduated Primary Lesson<br/>(SQLite Ledger)"]
    ACT -->|"Resetting CUSUM Drift / Regression"| UNDO["1-Second StateKernel.undo() -> Retired"]
```

## Mapping PR #289 requirements to State-Loop + A-Lang Ω

| PR #289 Requirement | Concrete Implementation in This Template |
| :--- | :--- |
| **1. Keep Propose–Probe–Compose separate** | [`parser.ts`](parser.ts) reads `harness2/core/library.py`'s exact `INDEX.md` + `harnesses/<slug>/EXPERIENCE.md` + `harness/` tree without modifying Harness² internals. |
| **2. Quarantine lane (`>=3` runs, `>=0.8`, `0` regressions)** | [`specs/lesson_graduation.alang`](specs/lesson_graduation.alang) enforces `quarantine_admission_rule` (`<= 20%` exploration, `is_primary_pick == false`) and `graduation_gate_rule` (`real_runs >= 3`, `success_rate_bps >= 8000`, `regressions == 0`). |
| **3. Pre-registered held-out hash + neighboring false-capture veto** | [`validator.ts`](validator.ts) checks `taskSetHash` against the frozen SHA-256 digest, runs `BurnableHoldoutPool.evaluateThresholdout` (zCDP anti-overfit budget), and rejects `neighborFalseCaptures > 0` (`E_FALSE_CAPTURE_REGRESSION`). |
| **4. Outcome ledger with credit decay + retirement** | `StateKernel` persists every `gain` / `regression` / `neutral` outcome in SQLite, tracks decayed credit + Anytime-Valid `e-Process` + Resetting `CUSUM`, and executes **1-second `undo()`** upon post-graduation drift. |
| **5. Prevent silent policy loosening by agents** | `(memory lesson_validation_policy)` uses **A-Lang Z3 4-state evolution** (`alang memory evolve`) to block agents from secretly relaxing `80% -> 50%` or `0 regressions` without human authorization. |

## Quickstart (30 seconds, zero npm deps)

```bash
# Full mode (with local alang + Z3 compile-time proofs & anti-relaxation check)
npm run pilot:harness2

# Pure Node >= 24 fallback mode (zero external binaries required)
npm run pilot:harness2:node

# Audit an existing Harness² per-domain library directory on disk (JSON output)
node examples/pilots/harness2-external-validator/demo.ts --library /path/to/domain_library --json

# Optional Python 3.12 drop-in bridge for Harness² scripts/ slots
python examples/pilots/harness2-external-validator/harness2_hook_snippet.py --library /path/to/domain_library --no-alang
```

## Run regression tests

```bash
node --test tests/pilot_harness2_external_validator.test.ts
```

## Honest scope & limitations

- This companion governs **adoption, quarantine, graduation, drift rollback, and policy anti-relaxation** around Harness² library artifacts; it does not replace Harness²'s model executors or benchmark judges.
- Same-model lexical wording bias (as noted in PR #289) still requires independent held-out task authoring; `BurnableHoldoutPool` prevents repeated adaptive overfitting against that held-out set once authored.
