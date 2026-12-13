# Changelog

All notable changes to **State-Loop** are documented in this file.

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
