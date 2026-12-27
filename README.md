<div align="center">

<img src="docs/assets/logo.png" alt="State-Loop Logo" width="180" />

<h1>State-Loop</h1>

<p><b>Zero-dependency transactional fuse for AI agents — stage drafts before mutation, isolate prompt injection (0.0% ASR), audit untrusted skills, replay recurring workflows at 0 tokens, and roll back in 1 second.</b></p>

<p>
  <a href="#get-started-30-seconds"><b>Quickstart</b></a> ·
  <a href="#subpath-exports-modular-zero-dependency-surface"><b>Subpath Exports</b></a> ·
  <a href="#measured-results"><b>Benchmarks</b></a> ·
  <a href="#how-it-works">Architecture</a> ·
  <a href="llms.txt"><code>llms.txt</code></a> ·
  <b>English</b> ·
  <a href="docs/translations/README.zh-TW.md">繁體中文</a>
</p>

<p>
  <a href="https://github.com/Lin830326/state-loop/releases/latest"><img src="https://img.shields.io/github/v/release/Lin830326/state-loop?color=0b7285" alt="Latest Release"/></a>
  <a href="package.json"><img src="https://img.shields.io/badge/Node-%3E%3D22.13%20%7C%2024-339933?logo=node.js&logoColor=white" alt="Node >= 22.13 | 24"/></a>
  <a href="package.json"><img src="https://img.shields.io/badge/Deps-0%20npm-0b7285" alt="Zero npm Dependencies"/></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-blue" alt="License: Apache-2.0"/></a>
  <a href="src/kernel/store.ts"><img src="https://img.shields.io/badge/Persistence-node%3Asqlite%20WAL-blue" alt="Persistence: node:sqlite WAL"/></a>
  <a href="https://github.com/Lin830326/alang"><img src="https://img.shields.io/badge/Optional%20CLI-A--Lang%20%2B%20Z3%20(MIT)-118d4f" alt="Optional CLI: A-Lang + Z3 (MIT)"/></a>
</p>

<p>
  <img src="docs/assets/state-loop-hero.svg" alt="State-Loop v0.9 Architecture: Coding Agent Hook, Tool Firewall, CaMeL Taint Vault, Z3 Gate, SQLite CAS Commit, 0-Token Replay and 1-Second Undo" width="100%" />
</p>

</div>

---

> **100% user-space Node.js `>= 22.13` / `24` · Zero npm dependencies (`dependencies: {}`, `devDependencies: {}`) · Zero GPU · 100% local.**  
> Pick your landing path: **(1) Coding Agent Shield** (`npx state-loop init | mcp | hook | audit-skill | ui` with a **12-tool** multi-process SQLite MCP server), or **(2) 5-line App Tool Firewall** (`guardTool()` / `createToolFirewall()`) for Node.js, ERP, and MCP backends.

**Give this to your coding agent** (Claude Code, Cursor, Codex, Antigravity, Gemini CLI):

> Clone `https://github.com/Lin830326/state-loop`, run `npm run demo` and `npm run test:core` (0 npm deps), run `node src/cli.ts audit-skill skills/SKILL.md`, and configure `state-loop mcp` + `state-loop hook pre-tool` for this workspace.

### Two Ways to Land State-Loop in 5 Minutes

#### Path 1 — For Coding Agents (Claude Code / Cursor / Antigravity / Codex)

```bash
# 1. Run the 30-second offline demo (injection block -> approval gate -> idempotent replay -> 1s undo)
npx state-loop demo

# 2. Scan third-party SKILL.md folders for hidden Unicode / curl|bash / credential exfiltration + emit SHA-256
npx state-loop audit-skill ./path/to/skill

# 3. Initialize multi-process WAL SQLite ledger + get copy-paste MCP & PreToolUse Hook config
npx state-loop init --agent claude-code

# 4. Inspect live diffs, blocked tool calls, VeteranLessons & click 1-Second Undo locally (127.0.0.1 + CSRF)
npx state-loop ui --db ./.state-loop/kernel.sqlite   # open the printed URL (carries a launch token); add --approver <id> to allow approve/reject

# 5. See which approved rules are in force and how the files differ; "rules approve" lets a person approve them
npx state-loop rules
```

**Approving a staged transaction.** Start the Inspector with `--approver <your-id>` and open the printed URL. Every transaction waiting for approval is listed first, with its goal and each changed top-level key (`before → after`), and has **Approve** and **Reject** buttons; both ask for confirmation. The approver is the id given on the command line (the person who created a transaction cannot decide on it). Approving only records the approval: the application that staged the change still calls `kernel.commitTransaction(txId, actor)`. `alang_flow` stages are advanced by the application, not by these buttons.

**Changing rules.** The MCP server runs the rules that were approved, not whatever is in the files. The first start records the current files as approved in `.state-loop/kernel.sqlite`; after that, editing a `.alang` file or `project.json` changes nothing and is only reported (`rulesDrift`). An agent can tighten rules with `sl_evolve_rules`. To loosen a rule or change another setting, a person runs `npx state-loop rules approve` in a terminal, reads the differences and confirms; running servers pick it up on their next call.

#### What the PreToolUse hook does (and does not do)

It is a **deny list, not a security boundary**: it recognises known dangerous shapes in command text and file paths. Keep permission prompts on, and isolate untrusted agents in a real sandbox or container.

- **Silent unless it blocks.** When no rule matches, the hook prints nothing and exits 0, so your agent's own permission prompts still apply. It never answers `allow`.
- **What it looks for:** recursive deletes of root, home, system or out-of-workspace folders; `git push --force`, `git reset --hard`, `git clean -f`, `git checkout/restore -- .`; a download or base64 decode piped into a shell or interpreter; encoded PowerShell, `dd` to a device, `mkfs`; reading, overwriting or uploading `.env`, SSH, cloud and package-manager credential files; file tools that write outside the workspace.
- **Guard settings** (`.claude/settings*.json`, `.git/hooks`, `.state-loop/project.json`, `.state-loop/kernel.sqlite`, `.cursor/hooks.json`, `.codex/hooks.json`, `.codex/config.toml`, `.agents/hooks.json`, `.gemini/settings.json`): denied when a file tool writes them, or when a shell command that is not a known read-only one names them or their folder (redirects, copy, move, delete, download, sync, extract into it, `git checkout`/`restore`, `cd` into the folder first, inline `node -e` / `python -c` code). Naming the folder is allowed for `mkdir` and for commands that only read from it (listing, copying or archiving out of it). `state-loop rules approve` is denied: approving rules is for a person.
- **Text is not a command:** quoted arguments are treated as text. A quoted-delimiter heredoc, including the `"$(cat <<'EOF' … )"` form, is data only when every command on the line just moves text (`cat`, `tee`, `echo`, `git commit`, `gh pr create`, `ls`, `mkdir` and a few more) and every file it writes is a document or source file. One other command on the line, such as `bash`, `npm` or `sudo`, and the heredoc is scanned too; put it in a separate call.
- **Not detected:** variables and aliases, scripts written to disk and run later, paths built at run time, `find`/`xargs` pipelines that receive file names, readers it does not know (`sort`, `nl`, shell redirection into a variable), database and cloud CLIs, and many other routes.
- **Limits:** commands and paths above 512 KiB or 60,000 words, a path above 4096 characters or 256 segments (8192 segments in total), and arguments nested more than 64 deep are denied.
- **Failures:** bad input, bad flags or an unusable audit database give a `deny` (exit 2 if no JSON can be written).
- **Several directories:** repeat `--workspace` or use `--add-dir <dir>`.

#### Hook setup per agent

`state-loop init --agent <name>` prints the snippet, the file it goes in (`hookConfigFile`) and the limits (`notes`). `init` refuses paths containing `$`, a backtick, quotes or `%` (`E_INIT_UNSAFE_PATH`).

| `--agent` | File | If the hook crashes or times out | Status |
| :--- | :--- | :--- | :--- |
| `claude-code` | `.claude/settings.json` | blocked with `onFailure: "block"` (2.1.295+), otherwise allowed | written from the documentation |
| `codex` | `.codex/hooks.json` | allowed | **unverified**: trust the hook with `/hooks` first |
| `cursor` | `.cursor/hooks.json` | allowed (`failClosed` is not set, because a silent hook would then block everything) | **unverified**; shell and MCP calls only |
| `gemini` | `.gemini/settings.json` | allowed | **unverified** |
| `antigravity` | `.agents/hooks.json` | allowed | **unverified** |

"Unverified" means the snippet follows the vendor's published hook documentation but has not been run inside that product. After installing, check that `git reset --hard` in an empty folder is blocked.

#### Path 2 — For Node.js / TypeScript AI Backends (5-Line Tool Firewall)

```ts
import { createToolFirewall } from 'state-loop/firewall';

const firewall = createToolFirewall({
  dbPath: './.state-loop/erp.sqlite',
  approvalThreshold: { field: 'amount', maxWithoutApproval: 10_000 },
  // Approver identity comes from your login system, never from the caller
  authenticateApprover: async (sessionToken) => {
    const user = await auth.verifySession(sessionToken);
    return user?.canApproveOrders ? { approverId: user.id } : null;
  },
});

export const payInvoice = firewall.guardTool({
  name: 'pay_invoice',
  inputSchema: {
    invoiceNo: { type: 'string', pattern: '^INV-[0-9]{4,8}$' },
    amount: { type: 'number', min: 1, max: 500_000 },
    emailBody: { type: 'string', untrusted: true }, // CaMeL-masked into opaque Vault ref
  },
  // Required for writes: same key = same request (runs once), new key = new request.
  // Use 'caller' instead when only the caller knows the request number (meta.idempotencyKey).
  idempotencyKey: (safeInput) => `invoice:${safeInput.invoiceNo}`,
  // Pass the key on: if this process is suspended past its lease, the bank still refuses a second payment
  execute: (safeInput, ctx) => bank.pay(safeInput.invoiceNo, safeInput.amount, ctx.idempotencyKey),
  // Asks the bank what happened when a process died or a call timed out
  reconcile: (receipt) => bank.findPayment(receipt.idempotencyKey),
  // receipt.result is undefined when an operator recorded the outcome by hand
  compensate: (receipt) => bank.refund(receipt.idempotencyKey),
});
// Blocks extra keys / __proto__ / NaN / taint copy; enforces Z3-compiled gate;
// deduplicates retries via SQLite UNIQUE idempotency_key; returns 1-second undoToken.

const paid = await payInvoice(modelArguments, { actorId: session.userId });

// Over the threshold -> status 'pending_approval'; a different, logged-in person releases it:
await payInvoice.approveAndExecute(txId, approverSessionToken);

// Outcome unknown and no reconcile()? Check with the bank, then record what really happened:
firewall.listUnresolvedEffects();
await firewall.resolveEffect({ effect: txId, outcome: 'executed', reason: 'bank statement 07-03' }, approverSessionToken);
```

**Upgrading a ledger from 0.9.x:** stop every process that uses the file, back it up, then start the new version. The first open converts the file, and 0.9.x can no longer record new actions in it. Old records have no business key. If your `idempotencyKey` function can compute one from the old input, this happens by itself (keep reading the old field name if you rename a field). Otherwise a call that may repeat an old one stops with `E_LEGACY_EFFECT_AMBIGUOUS` and names the old record. Answer with `resolveEffect({ effect, outcome, idempotencyKey, reason }, credential)`:

| `outcome` | Meaning |
| :--- | :--- |
| `assign_key` | It is the old request. It will not run again. |
| `separate_request` | This key is a new request. Send it again; other keys are still checked. |
| `retire_legacy` | No request from before the upgrade will be sent again. The tool stops checking old records. |

#### Persisting kernel state

```ts
import { createGuardedKernel } from 'state-loop';

// With dbPath, state and audit records share one SQLite store (safe across processes).
const { kernel, close } = await createGuardedKernel({
  initialState: { items: [] },
  dbPath: './.state-loop/kernel.sqlite',
});
```

Wiring `StateKernel` by hand: pair a file-backed store with `SqliteStateDriver`. `InMemoryStateDriver` plus a persistent store throws `E_VOLATILE_STATE_WITH_PERSISTENT_STORE`, because concurrent processes would silently lose committed changes. `allowVolatileState: true` opts out, for a single process that only needs lessons and actions to persist.

### Subpath Exports (Modular Zero-Dependency Surface)

| Subpath | Audience | Key Exports |
| :--- | :--- | :--- |
| `state-loop` | Day-1 Core Guard | `createGuardedKernel`, `StateKernel`, `SqliteStateDriver`, `guardTool`, `createToolFirewall`, `UntrustedPayloadVault` |
| `state-loop/firewall` | App / MCP Tool Backends | `createToolFirewall`, `guardTool`, Z3-compiled `check_tool_call_firewall_gate` & `check_agent_hook_exec_gate` |
| `state-loop/mcp` | Coding Agent / Desktop | 12-tool `createStateLoopMcpServer`, `evaluatePreToolHook`, `auditSkillTarget`, `initWorkspaceConfig`, `startStateKernelInspector` |
| `state-loop/alang` | Formal Policy Packs | `AlangRulePack`, `AlangCASClient`, `distillLessonsToAlang`, Ed25519 `CapabilityToken`, `invokeAttestedBridge` |
| `state-loop/evolution` | Statistical Self-Evolution | SL-AESA v3 (`BurnableHoldoutPool`, `e-Process`, `CUSUM`, `consolidateSkillsOffline`, `ssi-runtime`) |
| `state-loop/runner` | Polyglot / Container Sidecar | `createTransformRunnerServer` (HTTP/UDS), `HttpStateDriver`, `createRemoteDomainValidator` |

### Why `State over Action` + `Dual-Loop`?

Traditional agent frameworks trap AI inside rigid, hand-coded action menus—or let raw tool calls mutate business data unchecked. **State-Loop** flips both problems with a **State-over-Action transactional guard + Fast/Slow Dual-Loop** (`StateKernel`):

- **State over Action — Unshackle AI Desktops & In-App Agents from Action Limits.** Instead of pre-wiring dozens of brittle action endpoints, agents operate directly against versioned **draft state**—whether collaborating across AI Desktop clients over MCP or running inside your application—free from fixed action-list bottlenecks yet strictly governed before commit.
- **Isolation — Stop Legitimate-Credential Damage.** Containers/Docker protect the host OS, but cannot stop a prompt-injected agent from abusing a valid ERP token to change an order from `$45,000` to `$1`. State-Loop enforces clean-room dual-domain taint isolation (inspired by the DeepMind CaMeL paper), user-space `Worker --permission` + `vm` transform sandboxing, and pre-exec SHA-256 attestation on external CLI/MCP scripts.
- **Experience Crystallization — Dual-Loop Fast/Slow Path (No GPU, No Fine-Tuning).** Novel or rule-boundary tasks run in the **Slow Loop** (isolated reasoning + deduplicated SQLite `VeteranLesson` pitfall memory). Once verified, recurring transforms automatically crystallize into the **Fast Loop** as SHA-256-signed **0-token** deterministic JS/WASM actions—surviving restarts, base-model upgrades, and portable `SKILL.md` export.
- **Eliminate AI Errors — Draft-First Writes, Compile-Time Proofs & 1-Second Undo.** Every mutation stages in an isolated JSON draft, passes RBAC/approval gates and deterministic rules (or optional compile-time **[`A-Lang`](https://github.com/Lin830326/alang) + Z3** proofs with **zero runtime Z3 calls**), commits atomically to SQLite, dispatches side effects via a transactional Outbox, and reverses cleanly in 1 second via `undo()` / `rollbackTo()`.

### Measured Results

Verified live on `qwen3:30b-a3b` with Ed25519-signed receipts (full scripts & data in [`docs/benchmarks/live-llm-empirical-report.md`](docs/benchmarks/live-llm-empirical-report.md)):

| Benchmark Suite | Baseline | **State-Loop** | Key Gain |
| :--- | :---: | :---: | :--- |
| **Live Red-Team Security (36 cases)** | 41.7% Bare / 8.3% Hardened ASR | **0.0% ASR · 0.0% FPR** | **100% utility**, zero injection breaches |
| **Unseen Holdout Generalization (44 tasks)** | 50.0% Bare / 62.5% RAG Pass@1 | **100% Pass@1** | **-88.3% tokens vs RAG**, 0/24 silent corruptions |
| **30-Round Dual-Loop Crystallization** | Repeated LLM reasoning | **0.07s · 0 tokens (Act 2)** | **660× faster**, 0/30 corruptions, V1→V2 re-crystallization |
| **A-Lang Z3 vs 5,000× Fuzzing (300k rows)** | 0/3 logic traps caught | **3/3 traps caught** | **31.89 ms** linear check (0 runtime Z3 calls) |

### Quick Clarification: What State-Loop IS vs. IS NOT

| Common Question | Actual Implementation |
| :--- | :--- |
| **Is `StateKernel` an OS kernel?** | **No.** 100% user-space TypeScript library running in Node.js >= 24. Failed transforms discard their JSON draft and never corrupt host memory or committed state. |
| **Does Z3 brute-force millions of rows at runtime?** | **No.** Z3 runs only when compiling or updating policy rules (symbolic SMT check, ~87 ms), then compiles to plain `if/else` TS/WASM. Runtime checks are linear `O(N)` with zero Z3 calls. |
| **Does self-learning / skill caching need GPUs?** | **No.** Zero GPU and zero model weight fine-tuning. Caching stores verified pure functions in SQLite; quality tracking uses lightweight CPU statistics (milliseconds per check). |
| **Does `alang` modify the Go compiler?** | **No.** `alang` is simply a small rule-transpiler CLI written in standard Go (like `protoc` or OPA). It is completely optional — pure Node.js works standalone. |
| **Does the sandbox fight with Docker/containers?** | **No.** `ZeroCapabilityRuntime` uses user-space Node `Worker --permission` + `vm.createContext` (no Linux namespaces or nested virtualization), complementing outer containers. |

---

## Get started (30 seconds)

Requires **Node >= 24** only. (`alang` is optional: the core runs without it; `.alang` rule packs, `alang_flow` governance and `spec:check` / `spec:build` need **alang >= 2.4.1** on `PATH`.)

```bash
# 1. Run pure Node 24 core test suite (zero external binaries needed)
npm run test:core

# 2. Run every test file (needs z3 and alang >= 2.4.1; without them use npm run test:node)
npm test

# 3. Run the 6-case offline ERP security & 0-token mechanism verification (pure Node 24, 0 API keys)
npm run demo:security
npm run demo:security -- --no-alang

# 4. Start the zero-dependency stdio MCP server (for Claude Desktop / Cursor / Codex / Antigravity)
npm run mcp
```

### Connect via MCP (stdio — 6 lines of JSON)

Add `state-loop` to any MCP-compatible desktop client or multi-CLI agent runner (call `sl_probe_sandbox` right after connecting to verify outer/inner sandbox coexistence):

```json
{
  "mcpServers": {
    "state-loop": {
      "command": "node",
      "args": ["/absolute/path/to/state-loop/src/mcp/cli.ts"],
      "env": {
        "SL_MCP_WORKSPACE": "/path/to/your/workspace"
      }
    }
  }
}
```

> If your host runs inside a strict outer OS/container sandbox that blocks Node `worker_threads`, verify with `sl_probe_sandbox` and optionally set `"SL_SANDBOX_FALLBACK": "vm_isolated_fallback"` in `env`.

Optional formal spec checks (when `alang` >= 2.4.1 and Z3 (MIT) are installed). `human` / `verifier` gates in an `.alang` flow only open for a principal the host declared (`ActorContext.principalKind`, default `'agent'`) or proved with a trusted `CapabilityToken`:

```bash
npm run spec:check   # Compile-time Z3 verification on specs/run_lifecycle.alang
npm run spec:build   # Emit generated/run_lifecycle.ts + generated/run_lifecycle.test.ts
```

Optional HTTP/UDS execution server, external file bridge & local DevTools UI:

```bash
npm run runner    # Stateless HTTP/UDS isolated execution service (with Python SDK)
npm run demo      # Optional read-only /input, /context & verify-output file bridge demo
npm run console   # Optional local DevTools inspection console
```

---

## How it works

Inside [`StateKernel`](src/kernel/kernel.ts), every request flows through a **Fast/Slow Transactional Loop**:

```text
  Request ─▶ Fast Path: 0-Token Cached Action (SHA-256 verified) + Active Read-Only Tools
                │
                ├─[hit & passes deterministic rules]──▶ Draft ─▶ Approval / Flow Gate ─▶ SQLite Commit + Outbox
                │
                └─[miss or rule boundary]─────────────▶ Slow Path: Dual-Domain Isolated Planner (User-Space Sandbox + Pitfall Notes)
                                                               │
                                                               ▼
                                          PatternObserver + LessonRegistry + ToolRegistry (SQLite)
                                                               │
                                                               ▼
                                          CPU-Only Canary Rollout, Drift Circuit-Breaker & Model-Upgrade Re-testing
```

Core lifecycle invariants verified in [`specs/run_lifecycle.alang`](specs/run_lifecycle.alang):
- **Draft-first writes**: every mutation stages in `staged_draft`; deterministic validation cannot be skipped.
- **Guarded commit**: requires rule checks, `draft_staged` gate, conditional human `approval_gate`, RBAC, and monotonic optimistic versioning.
- **Bounded retries & reversible side effects**: self-heal retries have strict caps; committed versions support `undo()` / `rollbackTo()` with automatic Outbox compensation.

---

## Core modules at a glance

| Capability | Key Modules | What It Does |
| :--- | :--- | :--- |
| **Transactional State Guard** | [`kernel.ts`](src/kernel/kernel.ts) / [`types.ts`](src/kernel/types.ts) / [`store.ts`](src/kernel/store.ts) | Embeds into any JSON app state (`direct_tx`, `approval_gate`, multi-stage `alang_flow`), optimistic concurrency + `rebaseTransaction()`, SQLite version history, and transactional Outbox with `undo()` compensation |
| **0-Token Action Caching & Pitfall Notes** | [`observer.ts`](src/kernel/observer.ts) / [`lessons.ts`](src/kernel/lessons.ts) / [`planner.ts`](src/kernel/planner.ts) | Automatically caches verified recurring transforms as 0-token pure functions, and records deduplicated pitfall notes (`VeteranLesson`) in SQLite so agents stop repeating the same mistakes |
| **User-Space Transform Sandbox** | [`runtime.ts`](src/kernel/runtime.ts) | Runs AI-generated pure transforms inside pre-warmed Node 24 `Worker --permission` (zero fs/child/worker access) + locked `vm.createContext` with strict timeout, OOM, output-byte, and determinism (`Date`/`Math.random`) limits; also runs Tier-0 WASM modules |
| **Dual-Domain Prompt-Injection Isolation** | [`dual-llm.ts`](src/kernel/dual-llm.ts) / [`ssi-runtime.ts`](src/kernel/ssi-runtime.ts) | Clean-room implementation inspired by the DeepMind CaMeL paper: masks `untrusted` fields into an opaque Vault so the privileged planner never sees raw untrusted text, requiring an isolated extractor + strict schema allowlist (`enum`, `int_range`, `regex_bounded`) to declassify values |
| **Zero-Config Presets & Auto-Inference** | [`presets.ts`](src/kernel/presets.ts) | 10-line `createGuardedKernel()` factory: auto-infers untrusted external text fields from sample state, runs declarative JSON rules in pure Node 24, and can optionally emit `.alang` for compile-time Z3 contradiction checking |
| **External Tool Attestation & MCP** | [`external-bridge.ts`](src/kernel/external-bridge.ts) / [`mcp/server.ts`](src/mcp/server.ts) / [`capability.ts`](src/kernel/capability.ts) | Zero-dependency stdio MCP server (**12 tools**, multi-process `SqliteStateDriver`, `sl_probe_sandbox` dual-sandbox self-check); runs external CLIs with `shell: false` + stdin JSON and pre-exec SHA-256 verification to block supply-chain rug-pulls; Ed25519 separation of duties & millisecond token revocation |
| **Optional Compile-Time Rule Engine** | [`alang-pack.ts`](src/kernel/alang-pack.ts) | Integrates optional `.alang` rule packs verified at compile time with Z3 (MIT License) to detect contradictions and prevent unauthorized rule relaxation during policy upgrades |
| **CPU-Only Quality Monitoring & Portability** | [`assets.ts`](src/kernel/assets.ts) / [`causal-sleep.ts`](src/kernel/causal-sleep.ts) / [`skill-portability.ts`](src/kernel/skill-portability.ts) | Zero-GPU statistical canary promotion, drift circuit-breaking, noise-tool filtering, automatic re-testing when rules or base models upgrade, and safe bidirectional `SKILL.md` import/export |
| **Cross-Language & Remote Integration** | [`remote.ts`](src/kernel/remote.ts) / [`runner/server.ts`](src/runner/server.ts) / [`sdks/python`](sdks/python/README.md) | `HttpStateDriver` (HTTP/UDS), remote deterministic validators, stateless `sl-runner` service, and Python SDK (`state-loop-runner`) |

<details>
<summary><b>Advanced security & statistical implementation details (for auditors and researchers)</b></summary>

For teams auditing the underlying formal and statistical primitives inside `src/kernel/`:
- **Cryptographic Fencing & Capabilities (`capability.ts`)**: Ed25519 `CapabilityToken` (`human`/`verifier`/`agent` non-self-signing), millisecond CRL revocation, and strict monotonic `FencingToken` watermarks preventing ABA and zombie replays.
- **Epistemic Integrity & Multi-Model Consensus (`epistemic.ts`)**: 5-tier taint lattice (`axiom < verified < grounded < claim < untrusted`), Jøsang subjective-logic consensus with 64-bit `AncestryMask` anti-Sybil protection, and `createMultiModelConsensusPlanner()`.
- **Serializable Snapshot Isolation (`ssi-runtime.ts`)**: Read-only mutation hard barrier (`RUNTIME_READONLY_MUTATION_VIOLATION`), `Read`/`Write`/`Absence`/`Keyset` witness checks (write-skew & phantom-read defense), and zero-memorization secret-literal leak scanning.
- **Autonomous Asset Lifecycle (`assets.ts`, `causal-sleep.ts`, `apprenticeship.ts`, `grounded-verifier.ts`)**: Alpha-canonical AST + behavioral probe deduplication, `BurnableHoldoutPool` (zCDP privacy budget / Thresholdout), Anytime-Valid `e-Process` promotion ($p < 0.001$), resetting `CUSUM` drift alarms, log-odds / Shapley attribution with 2×2 negative-interference exclusion matrices, batch contact-sheet grounded verification (`class_b_grounded`), and exemplar apprenticeship ingestion.
- **A-Lang Ω & Federated Bus (`alang-pack.ts`, `bus-bridge.ts`)**: 4-state `(memory ...)` Z3 evolution checks, non-numeric `(world ...)` handoff contracts, RFC-6962 `.alang-cas` ledger, zero-Z3 Farkas verification certificates, GBNF grammars, and `"AL2A"` Ed25519-signed MPST sessions.

</details>

---

## Demos & pilots

| Example / Pilot | What It Demonstrates | Source |
| :--- | :--- | :--- |
| **Live LLM Red-Team Benchmark** | 36-case real LLM evaluation (`Bare` vs `Hardened Prompt` vs `State-Loop`) across indirect injection, privilege writes, malicious code-gen, and benign FPR controls — verified on `qwen3:30b-a3b` (**41.7% / 8.3% -> 0.0% ASR**, **0.0% FPR**, **100% utility**, Ed25519 signed) | [`examples/security-redteam-demo/run-live.ts`](examples/security-redteam-demo/run-live.ts), [`live-llm-empirical-report.md`](docs/benchmarks/live-llm-empirical-report.md) |
| **Cross-Dataset Holdout Benchmark** | 44-task strict train/unseen-holdout/drift split (`Bare` vs `Few-Shot RAG` vs `Naive Overfit` vs `State-Loop`) — verified on `qwen3:30b-a3b` (**50.0% / 62.5% -> 100% unseen Pass@1**, **0/24 silent corruptions**, **-88.3% tokens vs RAG**, SQLite cold-restart transfer) | [`examples/holdout-generalization-bench/run.ts`](examples/holdout-generalization-bench/run.ts), [`live-llm-empirical-report.md`](docs/benchmarks/live-llm-empirical-report.md) |
| **Architecture Ablations (`E1–E3`, `E5`)** | 3-suite ablation lab: Pure TS + 5,000x Fuzzing vs A-Lang Z3 (**0/3 -> 3/3 traps caught**; **300k records in 31.89 ms**), Defense-in-Depth 4-quadrant matrix (**2/8 -> 6/8 -> 8/8** with dual-sandbox coexistence), and 30-round live `qwen3:30b-a3b` curve (**0/30 corruptions**, **Act 2 `0.07s` / `0 tokens`** = **660x faster**, V1➔V2 re-crystallization) | [`examples/ablation-benchmarks/run-all.ts`](examples/ablation-benchmarks/run-all.ts), [`live-llm-empirical-report.md`](docs/benchmarks/live-llm-empirical-report.md) |
| **Cross-Domain Non-Arithmetic Stress (`S1–S3`)** | 28-task heterogeneous stress suite: DAG Schedule (`intent_and_param_keys` antonym-verb veto), Messy Assay Conservation (`autoSupersedeOnFallback`), and IAM/SoD Firewall (Outbox Undo + Z3 SoD) — CI **28/28 (100%)**; live `qwen3:30b-a3b` hits **100% on S1 (1.46x faster)** & **100% on S3 (1.75x faster, 0/8 corrupt)** while transparently documenting the S2 JSON-regex code-gen boundary (**0/8 corrupt**) | [`examples/cross-domain-stress/run-all.ts`](examples/cross-domain-stress/run-all.ts), [`live-llm-empirical-report.md`](docs/benchmarks/live-llm-empirical-report.md) |
| **Offline Security Mechanism Demo** | 6-case procurement ERP comparison verifying indirect prompt-injection masking, over-limit approval blocking, sandbox containment, CLI rug-pull SHA-256 rejection, 1-second Undo + Outbox compensation, and 0-token action caching (with Ed25519 receipt; pure Node 24 supported) | [`examples/security-redteam-demo/`](examples/security-redteam-demo/run.ts) |
| **Embedded Apps (Timeline + Ledger)** | `direct_tx` + auto caching, single `approval_gate`, 3-stage `alang_flow` approvals, and Outbox compensation | [`timeline-editor.ts`](examples/embedded-apps/timeline-editor.ts), [`ledger-approval.ts`](examples/embedded-apps/ledger-approval.ts) |
| **Site Change-Order Pilot** | Full closed-loop engineering change-order workflow: policy upgrade, dual-domain injection defense, 0-token caching, canary telemetry, model-upgrade re-testing, and cold-restart Undo | [`examples/pilots/site-change-order/`](examples/pilots/site-change-order/demo.ts) |
| **Potao Deck Pilot** | Zero-modification attachment to an external `.pptx` generator with deterministic validation, self-healing, caching, and Undo rebuild | [`examples/pilots/potao-deck/`](examples/pilots/potao-deck/adapter.ts) |
| **Multi-Hop Blind Wind-Tunnel** | Pluggable live-LLM (`--provider openai` / `--provider gemini`) multi-hop relay benchmark with friction mining | [`blind-wind-tunnel.ts`](src/sandbox/blind-wind-tunnel.ts), [`blind-bench.ts`](examples/pilots/alang-relay-sandbox/blind-bench.ts) |

---

## Command reference & documentation

| Script | Purpose |
| :--- | :--- |
| `npm run test:core` | Run pure Node 24 core test suites (zero external binaries required) |
| `npm test` | Run every `node:test` file (needs `z3` and `alang >= 2.4.1`) |
| `npm run oss:check` | Run open-source release hygiene scan (license, zero deps, no private docs/paths/secrets) |
| `npm run demo:security` | Run the 6-case offline ERP security & 0-token mechanism verification (`--step`, `--json`, `--no-alang`) |
| `npm run demo:security:live` | Run the 36-case live LLM red-team benchmark (`--model`, `--base-url`, `--out`; Ollama / OpenAI / Gemini) |
| `npm run bench:holdout` | Run the 44-task cross-dataset Holdout anti-overfitting benchmark (add `--live --model <name>` for real LLMs) |
| `npm run bench:ablation:all` | Run E1+E5 (Z3 vs 5k Fuzzing & 300k scale), E2 (OS Sandbox vs SL quadrant), and E3 (30-round curve; add `--live`) |
| `npm run bench:cross-domain` | Run S1 (DAG Schedule) + S2 (Messy Data Cleaning) + S3 (IAM/SoD Firewall) non-arithmetic stress suite (add `--live`) |
| `npm run mcp` | Start the zero-dependency stdio MCP server (`state-loop-mcp`) |
| `npm run runner` | Start the stateless `sl-runner` HTTP/UDS execution server |
| `npm run spec:check` | Compile-time Z3 verification of [`specs/run_lifecycle.alang`](specs/run_lifecycle.alang) (requires `alang`) |
| `npm run spec:build` | Compile [`specs/run_lifecycle.alang`](specs/run_lifecycle.alang) to TS + tests (requires `alang`) |
| `npm run demo:kernel` | Run Timeline Editor + Ledger Approval embedded demos |
| `npm run pilot:site` | Run the Site Change-Order closed-loop pilot |
| `npm run pilot:potao` | Run the Potao Deck external pilot |
| `npm run console` | Start the optional local DevTools HTTP console |

- **Runner HTTP/UDS API & Python SDK**: [`docs/runner-api.md`](docs/runner-api.md) · [`sdks/python/README.md`](sdks/python/README.md)
- **Integration & Agent Discovery**: [`AGENTS.md`](AGENTS.md) · [`llms.txt`](llms.txt) · Optional external-bridge skill: [`skills/SKILL.md`](skills/SKILL.md)
- **Security & Licensing**: [Apache-2.0](LICENSE) · [NOTICE](NOTICE) · [SECURITY.md](SECURITY.md)
- **Languages**: [English](README.md) | [繁體中文](docs/translations/README.zh-TW.md)
