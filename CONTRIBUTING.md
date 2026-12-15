# Contributing to State-Loop

Thank you for your interest in contributing to **State-Loop**! All contributions are licensed under the [Apache License 2.0](LICENSE).

## Core Architectural Invariants (Non-Negotiable)

Before opening a pull request, please review [`AGENTS.md`](AGENTS.md) and ensure your changes preserve these repository invariants (automatically enforced by [`tests/architecture.test.ts`](tests/architecture.test.ts)):

1. **Zero external npm dependencies**: `package.json` must keep `"dependencies": {}` and `"devDependencies": {}`. Use only built-in Node.js `>= 24` modules (`node:sqlite`, `node:crypto`, `node:worker_threads`, `node:vm`, `node:test`, etc.).
2. **Pure headless & domain-agnostic core**: `src/core/` and `src/kernel/` must remain completely domain-agnostic (no domain-specific identifiers) and must never introduce an embedded HTTP server (`src/server/` is forbidden).
3. **Locked SQLite governance schema**: The core 8 governance tables in `src/kernel/store.ts` are schema-locked by `tests/architecture.test.ts` to guarantee backwards compatibility.
4. **Formal spec alignment**: Changes to run lifecycle transitions must be reflected in [`specs/run_lifecycle.alang`](specs/run_lifecycle.alang) and pass Z3 strict verification.

## Development Workflow

### Prerequisites
- **Node.js `>= 24`** (native TypeScript execution & `node:sqlite`)
- Optional: [`alang`](https://github.com/Lin830326/alang) binary on `PATH` for `npm run spec:check` / `npm run spec:build` and A-Lang integration tests

### Local Verification

```bash
# 1. Run full test suite (Node >= 24)
npm test

# 2. Run the 6-case AI security red-team benchmark (zero API keys required)
npm run demo:security
# Or without alang installed:
node examples/security-redteam-demo/run.ts --no-alang

# 3. If alang is installed, verify formal Z3 specs & CAS status
npm run spec:check
alang cas status --store .alang-cas --compact
```

## Pull Request Checklist

- [ ] `package.json` still has zero npm dependencies (`dependencies: {}`, `devDependencies: {}`)
- [ ] All relevant tests pass (`npm test`, plus `npm run spec:check` when touching `.alang` specs)
- [ ] New security or evolution features include deterministic regression tests under `tests/`
- [ ] No personal machine paths, credentials, or private notes are committed
