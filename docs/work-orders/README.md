# Work Orders

Follow-up work on the State-Loop engine is split into seven modules that can be developed in parallel. Each work order defines scope, integration boundaries, owned files, and acceptance criteria.

**What State-Loop is:** When an AI agent wants to modify data, it does not write directly; it proposes the desired end state. The engine validates it against rules, asks a human for approval when required, writes only after everything passes, keeps a full audit trail, and supports undo. The engine is a single binary that reads one JSON request per line and writes one JSON reply per line.

## Modules

| | Module | Size | Ready to start? |
|---|---|---|---|
| 1 | [Approval Web UI](1-approval-web.md) | Large | Yes. Production login connects to your organization's login or optional add-on 7-C |
| 2 | [HTTP Entry & API Keys](2-http.md) | Large | Done |
| 3 | [.NET & Java SDKs](3-sdk-languages.md) | Medium per language | .NET is done. Java is ready to start |
| 4 | [Testing & Release](4-release.md) | Medium | Yes. Testing is done; code signing awaits certificates |
| 5 | [Agent Compatibility & Power-Loss Tests](5-agent-compat.md) | Medium | Yes. Requires agent accounts and VMs |
| 6 | [Engine Core](6-engine-core.md) | Large | Yes. Write the spec first |
| 7 | [Add-on Modules](7-addons.md) | Small to medium each | Lesson exchange is done. Others as needed: ledger cleanup waits on module 6; corporate login can start now |

If staffing is tight, prioritize in order: 4, 1, 2, 3. Module 6 must be owned by one person who knows the engine best—do not split it across two people. Module 5 can be done by QA without Rust experience.

**What is required:**

| | Components |
|---|---|
| Required | Engine |
| Depends on topology | Client SDK (same machine), HTTP entry & API keys (remote machines) |
| Optional | Approval web UI, corporate login connector, lesson exchange, ledger cleanup |

All security rules live inside the engine, so omitting optional modules never weakens security. The HTTP entry, key tool, and approval web UI are bundled in the Node.js package and only run when explicitly invoked.

## File Ownership

Parallel work avoids conflicts because each module edits only its own files.

| Files | Owner |
|---|---|
| `engine/web/` (new) | Module 1 |
| `engine/http/`, `engine/auth/` (new), plus one method in `engine/sdk/node/index.mjs` (see work order) | Module 2 |
| `engine/sdk/`, `engine/conformance/accept_sdk.py` | Module 3 |
| `.github/workflows/`, `engine/check.py`, `engine/release.py`, `engine/sdk/pack.py`, `engine/build.rs`, `engine/licenses.py`, `engine/licenses/`, `engine/build/` (new), `engine/THIRD-PARTY-LICENSES.txt`, plus version/release fields in the four manifests (`Cargo.toml`, `pyproject.toml`, `package.json`, `StateLoop.Client.csproj`) | Module 4 |
| `engine/conformance/agents/`, `engine/conformance/power/` (new) | Module 5 |
| `engine/src/`, `engine/Cargo.toml`, `engine/SPEC.md`, other files in `engine/conformance/`, `specs/change_contract.alang` | Module 6 |
| `engine/addons/` (new) | Module 7 |
| `engine/README.md`, `CHANGELOG.md` | Everyone (edit only sections relevant to your module) |

If you need changes in someone else's files, open an issue for the owner instead of editing them directly. One exception: if your change updates a hardcoded constant in another module's test (e.g., tool count or package filename), you may update that line and ask the owner to review.

**If the engine lacks a feature you need,** open an issue for module 6 stating three things: the problem to solve, the proposed request/response shape, and why existing operations cannot cover it. Once module 6 agrees and updates the spec, both sides can work in parallel against the spec.

## Environment Setup

| Tool | Version | Needed by |
|---|---|---|
| Rust | 1.89+ (1.101.0 for release builds) | Everyone (builds the engine) |
| Python | 3.9+ | Everyone (runs tests) |
| Node.js | 22+ with npm | Everyone (`accept_sdk.py`) |
| .NET SDK | 10+ | Module 3 (skipped if absent) |
| `alang` and `z3` | `alang` 2.6.0+ | Modules 3, 4, 6 (skipped if absent) |
| Chrome or Edge | Any | Module 1 (browser tests skipped if absent) |

Platform-specific prerequisites:

- **Windows:** Use the GNU Rust toolchain (`x86_64-pc-windows-gnu`) with [MinGW-w64](https://www.mingw-w64.org/) `dlltool` on `PATH` (otherwise you will see `dlltool.exe: program not found`). The default MSVC toolchain has not been tested.
- **Linux:** SQLite dev headers and Python venv (`libsqlite3-dev` and `python3-venv` on Debian/Ubuntu).
- **macOS:** Xcode Command Line Tools (`xcode-select --install`).

```sh
python engine/check.py
```

- Builds the engine and runs the entire test suite. Once the final line reports all checks passed, you are ready to work. Missing tools are reported upfront. On Linux and macOS the command may be `python3`.
- When running an individual test on Windows, pass the full binary path `target/release/state-loop-engine.exe` and set `PYTHONUTF8=1`.
- To see it in action: set `STATE_LOOP_ENGINE` to the full path of the engine binary and run `node sdk/node/cli.mjs demo`.

Before starting, read the [engine README](../../engine/README.md) and the spec sections referenced in your work order. If the README and the spec differ, the [specification](../../engine/SPEC.md) is authoritative.

## Shared Rules

**Security**
- `actor` (who) and `now` (current time) are supplied by your host process. Never trust identity claims from an agent, browser, or request payload.
- Data payloads, descriptions, and names are untrusted input—never render or execute them as trusted text.
- When external execution outcome is unknown, reconcile before deciding; never blindly retry.
- Every external call must have a timeout and failure handling.
- Never commit passwords, API keys, or data contents into source code or logs.

**Code**
- Zero third-party runtime dependencies, because many enterprise machines cannot download packages from the internet. If a dependency is genuinely needed, propose it first and update the license inventory.
- Test-only tools are allowed inside your module directory. The repository root must have zero dependencies.
- All files are public. Never include company names, customer data, personal names, internal URLs, or local machine paths.

**Delivery**
- Work on a dedicated module branch (e.g., `work/1-approval-web`). Make small commits that pass tests.
- Run `python engine/check.py` locally before opening a PR and paste the summary line into the PR. **GitHub Actions does not run automatically**; it is triggered manually.
- When touching OS-specific code (files, processes, paths), verify on another OS as well, or ask a maintainer to trigger the GitHub workflow.
- Verify every new test fails before the fix so you know it actually asserts the right thing.
- Document clearly what was tested and what was not. Never claim something is tested unless you ran it.
- Each module keeps a `README.md` in its directory and adds one line to the root `CHANGELOG.md`.
- Review your diff before submitting to ensure no private or local-only content slipped in.

## Pre-Kickoff Decisions

| | Question | Impact | Recommendation |
|---|---|---|---|
| 1 | Build a corporate login connector? | Module 7-C | Optional. Not needed if your host app already authenticates users. Use OpenID Connect (OIDC) if needed |
| 2 | Build a Java SDK? | Module 3 | .NET is done; build Java when there is demand |
| 3 | Who obtains signing certificates and PyPI/npm accounts? | Module 4 | Certificate issuance takes time—start early |
| 4 | How long should audit records be retained? Can personal data be deleted? | Module 6 | Start with export only; confirm deletion policy with legal/audit first |
