# state-loop-engine

Let AI agents change your data without letting them change whatever they like.

An agent never writes to your data directly. It proposes **what the record should look like afterwards**, and the engine:

1. checks the proposal against policies bound to the data, and tells the agent what to fix;
2. waits for human approval when required—by default, nobody can approve a change they wrote or edited;
3. writes it once, even if the agent, network, or engine stops halfway;
4. keeps an append-only audit trail and supports undo, lessons, and zero-token action reuse.

The engine is a single binary backed by one SQLite ledger file on your machine or server. It reads one JSON request per line on stdin, writes one JSON reply per line on stdout, and makes no outbound network connections. Exact behavior is governed by [`SPEC.md`](SPEC.md).

**Client SDKs are available for [Python](sdk/python/README.md), [Node.js](sdk/node/README.md), and [.NET](sdk/dotnet/README.md)** (see [SDK overview](sdk/README.md)). The Node.js package also bundles the [approval web UI](web/README.md) and the [HTTP entry](http/README.md) for remote systems and agents. Other languages integrate directly via this guide.

## Good to Know First

- This is version 0.1, so expect changes.
- It is a ground-up rewrite of [State-Loop 0.10](https://www.npmjs.com/package/state-loop) and cannot open legacy ledgers or configs (both can coexist in the same project using separate files).

## Quick Start

### Install

```sh
pip install state-loop-client      # Python 3.9+
npm install state-loop-client      # Node.js 22+, includes approval web UI and HTTP entry
```

The engine binary is bundled for Windows (x64), Linux (x64 and arm64, including Alpine), and macOS (Apple Silicon and Intel). A [.NET package](sdk/dotnet/README.md) is also available. Zero third-party runtime dependencies.

**Not published yet.** Install directly from local package files (also works offline):

```sh
pip install --no-index --find-links folder-with-the-files state-loop-client
npm install ./state-loop-client-0.1.0.tgz
```

### Run the Demo

```sh
npx state-loop-client demo      # Python: state-loop-client demo
```

An agent raises a price from 120 to 500, gets blocked by a 10% limit, revises to 130, attempts to approve its own change and is refused, then a human approves it and undoes it.

### Connect an AI Agent

```sh
npx state-loop-client init --agent claude
```

Creates `.state-loop/config.json`, wires the engine into the agent's MCP config, and prints the terminal approval command (`a` approve, `b` return, `c` reject).

| `--agent` | Tested? |
|---|---|
| `claude` (Claude Code), `agy` (Antigravity CLI) | Yes |
| `codex`, `vscode` | Connection and proposal verified |
| `cursor`, `gemini` | Written from official docs; not yet run end-to-end |

### Use in Your Own Program

```js
import { Engine } from 'state-loop-client';

const engine = new Engine({ db: 'ledger.db', config: 'config.json' });
const bot = engine.agent('order-bot', { tenant: 't1' });
const amy = engine.human('amy', { tenant: 't1' }); // from your sign-in, never from the agent

const now = await bot.call('state.context', { entity: 'order/7' });
const { change } = await bot.call('change.propose', {
  entity: 'order/7', key: 'PO-1001', baseVersion: now.version,
  after: { inline: { total: 5000 } }, summary: 'Restock',
});

if (change.state === 'draft') console.log(change.issues);
if (change.state === 'pending') {
  await amy.call('change.decide', { change: change.change, decision: 'approve', digest: change.digest });
}
console.log((await bot.call('state.read', { entity: 'order/7' })).content); // { total: 5000 }
await engine.close();
```

## Building

Requires Rust 1.89+ (built and tested on 1.101.0). The only direct third-party crate is `boa_engine`, used to run agent-supplied JavaScript in an isolated sandbox.

```sh
cargo build --release
```

On Windows, use the GNU toolchain (`x86_64-pc-windows-gnu`) with MinGW-w64 `dlltool` on `PATH` (MSVC is untested).

The resulting `target/release/state-loop-engine` is self-contained—no separate sandbox installation required.

System SQLite is used by default: `winsqlite3.dll` on Windows, `libsqlite3` on macOS, and `libsqlite3-dev` on Debian/Ubuntu.

### Portable Release Builds

```sh
python release.py
```

Compiles SQLite directly into the binary (verified by SHA-256), strips build-machine paths, and targets musl on Linux so a single binary runs on RHEL 9 / AlmaLinux 9, Debian 12, and Alpine. Output lands in `target/<target>/release/`.

| Platform | Prerequisites |
|---|---|
| All | Rust 1.101+. First run downloads SQLite amalgamation from [sqlite.org](https://sqlite.org/download.html) and verifies its published hash |
| Linux | `musl-gcc` (`musl-tools` on Debian/Ubuntu) and `rustup target add x86_64-unknown-linux-musl` (or `aarch64-unknown-linux-musl`) |
| Windows | MinGW-w64 `gcc` 14+ |
| macOS | Xcode Command Line Tools |

- **musl performance:** musl's allocator is slower than glibc's. Measured per change on the same host:

  | Change type | musl | glibc |
  |---|---|---|
  | Small record | 2.4 ms | 1.7 ms |
  | 50 KB payload | 43 ms | 23 ms |
  | Small JS transform | 6 ms | 4 ms |

- **glibc build:** `SQLITE3_SOURCE_DIR=/path/to/sqlite-amalgamation cargo build --release`. Target machines need a glibc version no older than the build host (e.g., Debian 12 requires glibc 2.35+, which excludes RHEL 9 and Alpine). Never pass `crt-static` with glibc due to [LGPL obligations](#before-sharing-with-others).
- **Bundling SQLite without `release.py`:** Download the amalgamation and point `SQLITE3_SOURCE_DIR` at the folder containing `sqlite3.c` (compilers configurable via `CC`/`AR`).
- SQLite 3.51.3+ is recommended (fixes a concurrent compaction corruption bug); minimum supported is 3.37.
- 32-bit Windows requires `SQLITE3_SOURCE_DIR`.
- **Do not distribute plain `cargo build` binaries:** they embed local machine paths (often including your username). `release.py` strips them via `CARGO_PROFILE_RELEASE_TRIM_PATHS=all` (or `RUSTFLAGS="--remap-path-prefix=$HOME="` on Cargo < 1.101).

### Before Sharing with Others

Distribute `LICENSE`, `NOTICE`, and [`THIRD-PARTY-LICENSES.txt`](THIRD-PARTY-LICENSES.txt) alongside the binary (SDK packaging scripts include them automatically).

| Embedded component | License |
|---|---|
| `boa_engine`, transitive Rust crates, Rust stdlib | MIT, Apache-2.0, Unicode-3.0, etc. (include notices) |
| Windows: MinGW-w64 runtime | Include notice |
| Linux musl: musl, LLVM libunwind | MIT, Apache-2.0 (include notices) |
| GCC runtime (`libgcc`, etc.) | GPL-3.0-or-later WITH GCC-exception-3.1 |
| Bundled SQLite | Public domain |
| Linux with `crt-static` + glibc | **LGPL**—requires distributing glibc source and relinking support; avoid |

The SDKs, approval web UI, and HTTP entry have zero third-party runtime dependencies. `alang` and `z3` (for A-Lang checks) are installed separately by users.

Whenever `Cargo.lock` or the Rust version changes, regenerate the inventory offline:

```sh
python licenses.py
```

This inventory is compiled from crate metadata and is not legal advice.

## Running

Example `config.json`: engine-managed `order/*` records where `total` cannot exceed 1000.

```json
{"policies": [{"entity": "order/*", "execution": "engine",
  "rules": [{"name": "limit", "path": "total", "op": "lte", "value": 1000}]}]}
```

```sh
state-loop-engine --db ledger.db --config config.json
```

Send one line:

```json
{"actor":{"id":"bot","kind":"agent","tenant":"t1"},"now":1000,"req":{"v":1,"id":"r1","op":"change.propose","input":{"entity":"order/7","key":"p1","baseVersion":"0","after":{"inline":{"total":120}}}}}
```

Receive one line (abbreviated):

```json
{"v":1,"id":"r1","ok":true,"result":{"change":{"entity":"order/7","state":"done","checks":{"rule:limit":"passed"},"newVersion":"1"}}}
```

### Configuring Rules, Approvals, and Undo

```json
{"policies": [{"entity": "order/*", "execution": "engine",
  "rules": [
    {"name": "fields", "path": "$", "op": "only_fields", "value": ["no", "due", "lines"]},
    {"name": "no", "path": "no", "op": "pattern", "value": "PO-\\d{4}"},
    {"name": "due", "path": "due", "op": "format", "value": "date", "optional": true},
    {"name": "sku", "path": "lines.*.sku", "op": "unique"},
    {"name": "sum", "path": "lines.*.amount", "op": "max_sum", "value": "50000"}],
  "approval": {"stages": [
    {"name": "Manager", "people": ["amy", "bob"]},
    {"name": "Finance", "count": 2, "roles": ["finance"],
     "unless": {"path": "lines.*.amount", "op": "max_sum", "value": "1000"}}]},
  "undo": {"mode": "restore", "approval": {"people": ["amy"]}}}]}
```

- **Rules:** Built-in ops cover field allowlists, types, date/email formats, regex patterns, list uniqueness, sum limits, and delta caps (full list in [Spec Section 4](SPEC.md#4-configuration-file)). `max_change` accepts fixed numbers on engine-managed data only; use `hostChecks` for percentage deltas or cross-entity lookups.
- **Approvals:** Use `count` for headcount, `people` (user IDs) or `roles` for designated approvers, and `stages` for ordered multi-stage approvals. One person can approve at most once.
- **Roles come from your host.** The engine maintains no user directory; it trusts `actor.roles` per request (and `--roles` for `approve`/`watch`).
- **Undo:** `change.undo` reverts the latest change; `change.restore` rolls engine-managed data back to a specific version (if any rolled-back change was approved by someone else, the restore also requires another human's approval). External data (`"execution": "worker"`) uses `"mode": "compensate"` with `change.undo` one change at a time.

### Changing Rules

Active rules live in the ledger; `config.json` is your desired state. On first start, the file becomes version 1. **After that, editing the file has no effect until submitted:**

```sh
state-loop-engine rules apply --db ledger.db --config config.json --as human:amy --note "Raise seasonal limit"
```

Tightening changes apply immediately; loosening changes wait for human approval while the old rules stay active. Once approved, running engines pick up the new rules on the next request without restarting. Include `rules apply` in your deployment pipeline.

Control strictness via `ruleChanges`:

```json
"ruleChanges": {"mode": "loosening", "tenant": "t1", "approval": {"roles": ["rule-admin"]}}
```

| `mode` | Tightening | Loosening | Best for |
|---|---|---|---|
| `direct` | Immediate | Immediate | Development, or orgs with external CI/CD approval |
| `loosening` (default) | Immediate | Requires approval | Most organizations |
| `all` | Requires approval | Requires approval | Regulated / strict audit environments |

- **`tenant`:** When set, approvers in that tenant can approve via normal channels and receive notifications. When omitted, there are no notifications and approval requires the local terminal [approval tool](#terminal-approval-tool). In multi-tenant ledgers, set your own org's tenant so customers never see rule changes.
- **Do not set `tenant` if an AI agent can run shell commands on the ledger host**—otherwise it could spawn the engine and claim to be an approver. `init` omits `tenant` by default.
- **`approval`:** Same syntax as data approvals (default: any human). **The submitter can approve their own rule change by default.** For two-person control, set `"excludeRequester": true` and run `rules apply` only from CI/CD (since `--as` is not verified by the engine).
- **Any edit to `ruleChanges` itself requires approval** (even tightening), except under `direct`.
- Ambiguous diffs are treated as loosening (see [Spec: What counts as loosening](SPEC.md#what-counts-as-loosening)). Mixed tightening + loosening waits together; submit tightening separately if you want it live immediately.
- **Inspect state & history:** `state-loop-engine rules --db ledger.db --config config.json` shows active version, diff against file, pending approvals, and rule history. Save its output for audits (`export` covers data changes only).
- **Rollback rules:** Put the previous config back and run `rules apply`.
- **Emergency recovery (no approvers left):** A human at the ledger host terminal runs `state-loop-engine rules recover --db ledger.db --config config.json --as human:amy` (changes only `ruleChanges`, requires a reason, and is audited).
- MCP tool schemas refresh on reconnect; checks and approvals use new rules immediately.
- Changing `untrusted` triggers a one-time rescan on the next request (~5 s for 100k changes).

What this does not prevent:
- **Over-tightening** (takes effect immediately under `loosening`, while reverting needs approval; use `all` if unacceptable).
- **An AI agent with shell access under the same OS account** (can edit/replace the ledger file directly; see [Direct use by AI agents](#direct-use-by-ai-agents-mcp)).
- **Code inside `hostChecks` or file-based A-Lang rules.** Removing a check counts as loosening, but editing external code is invisible to the engine. To govern A-Lang rules in the ledger, see [storing A-Lang rules in the ledger](sdk/node/README.md).
- **Starting a brand-new ledger** (accepts the current config as version 1).

### Startup and Ledger Files

- Exits 0 on EOF. Invalid config or ledger fails fast with exit code 1 and an error on stderr. Once the ledger holds rules, a broken config file logs to stderr while the engine continues using the ledger's rules.
- Multiple engine processes may share one ledger. Do not delete the sibling `ledger.db-engine.lock` file while running.
- Store the ledger on a local disk, never a network share. Stop the engine or use SQLite's online backup API rather than raw file copy.

## Direct Use by AI Agents (MCP)

MCP-capable agents connect with zero custom code. `state-loop-client init` writes this block for you:

```json
{
  "mcpServers": {
    "ledger": {
      "command": "C:/state-loop/state-loop-engine.exe",
      "args": ["mcp", "--db", "C:/state-loop/ledger.db", "--config", "C:/state-loop/config.json",
               "--agent", "ap-bot", "--tenant", "t1"]
    }
  }
}
```

| Agent | Config location |
|---|---|
| Claude Code | Project `.mcp.json` or `--mcp-config <file>` |
| Antigravity CLI (`agy`) | Project `.agents/mcp_config.json` |
| Others | Same `command` and `args`; see [SDK README](sdk/README.md#connecting-to-ai-agents) for Codex, Cursor, Gemini CLI, VS Code |

- Always use absolute paths.
- Use a distinct `--agent` ID per agent; it is recorded on every change.
- Agents receive only the 20 agent-allowed operations (plus `untrusted_extract` when `extract` is configured). They cannot approve, report checks/execution, or switch identities.
- Policy `entity` patterns are visible to agents so they know what exists—never put secrets there.
- Agents are informed that rules cannot be modified through MCP tools and must be submitted via `rules apply`.
- Checks and external workers run in a separate host process pointing at the same ledger.

**These guardrails cannot stop an agent that has shell access under the same OS account.** Isolate the engine and ledger under a separate OS user or container, or disable the agent's shell tool.

Exact details: [`SPEC.md`](SPEC.md) Section 11.

## How Humans Approve

| Approver | Tool |
|---|---|
| Person actively chatting with the agent | In-chat prompt (`inChat`) |
| Offline approver (e.g., manager) | Terminal approval tool or [approval web UI](web/README.md) |
| Existing workflow system | Call `change.decide` from your backend |

### In-Chat Approval Prompts

Off by default. Requires both:
1. `"approval": {"count": 1, "inChat": true}` in the policy (and separately in `undo.approval` if desired).
2. `"--approver", "<person>"` (and optionally `"--roles", "<r1,r2>"`) in MCP `args`.

When the agent proposes a change, the chat UI shows the diff and lets the human approve, return, reject, or defer. Dismissing leaves the change pending. Prompts only appear when it is that person's turn to approve.

| Agent | Status |
|---|---|
| Claude Code 2.1.346 | Works (in non-interactive `claude -p`, changes stay pending) |
| Antigravity CLI 1.6.4 | Unsupported (does not display diff; use the terminal/web approval tool) |
| Codex | Untested |

- Dialogs fit ~3 lines of diff; larger diffs, external refs, or hidden fields fall back to the approval tool.
- In shared `.mcp.json` files, use `"${USERNAME}"` (Windows) or `"${USER}"` (macOS/Linux) instead of hardcoding one person.
- **Do not enable `inChat` on high-risk policies.** The engine trusts the client's response and cannot prove a human clicked it.

### Terminal Approval Tool

```sh
state-loop-engine approve --db ledger.db --config config.json --approver amy --tenant t1
```

Lists changes currently waiting for `amy` (plus a count of items waiting on others). Enter a number to inspect the full diff, then press `a` (approve), `b` (return), or `c` (reject). New arrivals appear automatically with a bell. Pass `--roles <r1,r2>` for role-based stages.

Handles all policies (including rule changes, which allow approve or reject only). Trusts `--approver` and `--roles` without authentication—restrict OS access to the ledger file accordingly.

Exact details: [`SPEC.md`](SPEC.md) Section 12.

## Proactive Notifications

| Recipient | Mechanism | Setup needed? |
|---|---|---|
| Open terminal approval tool | Live updates + bell | None |
| Offline approvers | `watch` forwarded to Slack/email/mobile | Yes (below) |
| Agent (next tool call) | Trailing `updates` section on tool replies | None (all MCP agents) |
| Idle Claude Code session | `PostToolUse` hook wakes the agent | Yes (below) |

### Forwarding to Chat or Email

`watch` streams one NDJSON line per notification with a ready-to-forward `text` field:

```json
{"event":{"seq":12,"type":"awaiting_approval"},"change":{"entity":"price/7","state":"pending"},"waitingFor":[{"kind":"approval","remaining":1}],"text":"agent:bot change to price/7 needs 1 more approval (23h left). Summary: \"Price increase\""}
```

Example forwarder using Python stdlib only:

```python
import json, os, subprocess, urllib.request

SEEN = "notify-seen.txt"  # checkpoint for resumption
after = ["--after", open(SEEN).read()] if os.path.exists(SEEN) else []
watch = subprocess.Popen(
    ["state-loop-engine", "watch", "--db", "ledger.db", "--config", "config.json",
     "--as", "human:amy", "--tenant", "t1", *after],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE)
for line in watch.stdout:
    news = json.loads(line)
    body = json.dumps({"text": news["text"]}).encode()
    request = urllib.request.Request(os.environ["WEBHOOK_URL"], body, {"Content-Type": "application/json"})
    urllib.request.urlopen(request, timeout=10).close()  # fail before saving checkpoint so restart retries
    with open(SEEN, "w") as file:
        file.write(str(news["event"]["seq"]))
raise SystemExit("watch exited")
```

- `--as human:<id>` receives items waiting for them plus outcomes of their own proposals; `agent:<id>` receives that agent's outcomes; `service:<id>` receives every transition (filter by `waitingFor` to drive workers or group notifications). Pass `--roles` with `human:<id>` for role-based stages.
- Notifications reflect current state (intermediate transitions while offline are coalesced). Omitting `--after` emits currently pending items first.
- `watch` exits when its `stdin` closes, so keep `stdin=subprocess.PIPE` open.
- `text` and `change` contain record data—verify data-handling policy before forwarding to external SaaS.

### Waking Claude Code

Add to `.claude/settings.json` (matching the four flags from MCP config and the MCP server name `ledger`):

```json
{
  "hooks": {
    "PostToolUse": [{
      "matcher": "mcp__ledger__change_(propose|revise|undo|restore)",
      "hooks": [{
        "type": "command",
        "command": "C:/state-loop/state-loop-engine.exe",
        "args": ["hook", "--db", "C:/state-loop/ledger.db", "--config", "C:/state-loop/config.json",
                 "--agent", "ap-bot", "--tenant", "t1"],
        "asyncRewake": true,
        "timeout": 90000
      }]
    }]
  }
}
```

- `timeout` is in seconds (90000 = 25 hours, slightly above the 24h default TTL; default without it is 10 minutes).
- Closing the chat stops waiting; the next session sees the update via `updates`.
- **Do not use with `claude -p`** (blocks until result or timeout and does not continue).
- Tested on Claude Code 2.1.346; other agents rely on `updates`.

Exact details: [`SPEC.md`](SPEC.md) Section 13.

## Integrating with Your System

The [Python](sdk/python/README.md), [Node.js](sdk/node/README.md), and [.NET](sdk/dotnet/README.md) SDKs handle `now`, request IDs, framing, and crash retries for you.

Identity and time:
- Always supply `actor` and `now` (epoch ms) from your host; keep clocks synchronized across hosts.
- Self-approval checks match `kind` + `id` across all editors of a change. A human and their agent are distinct actors; host policy decides whether a human may approve their own agent's proposals.

Framing and retries:
- Never reuse a request `id` across distinct requests (the ledger remembers every `id`); reuse it only when retrying the exact same request after a disconnect.
- Read replies concurrently while writing requests to avoid pipe deadlocks.
- Malformed lines return `id: null`.
- `ok: true` means the request was accepted; inspect `state` and `waitingFor` to know whether it finished.

Agent tools:
- `engine.describe` with `op` returns the JSON Schema for that operation.
- Never expose operations whose `who` list excludes `agent`.

Config and data:
- Write `order/*` rather than `order*` (which also matches `orders/1`).
- Remember to [submit config changes](#changing-rules) via `rules apply`.
- Workers seeing `cancelRequested` in `change.renew`/`change.get` should stop if safe and report the outcome.
- The ledger is append-only; retention/pruning is not yet built in.

### Remote Access

Use the [HTTP entry](http/README.md) when systems or AI agents run on other machines, issuing one API key per agent.

### External Systems (`"execution": "worker"`)

With the [Python](sdk/python/README.md), [Node.js](sdk/node/README.md), or [.NET](sdk/dotnet/README.md) worker helpers, implement only read, write, and reconcile callbacks. For A-Lang rules, use the built-in [A-Lang checker](sdk/node/README.md).

Under `"execution": "worker"`, a `service` process loops (or reacts to `watch` plus a 1-minute sweep) doing three things:

1. **Check:** Poll `draft` changes, run each pending `host:<name>` check, and call `change.report` with `issues` and `before: {version, content}` (so approvers see exact diffs; MCP agents wait up to 5 s for fast checks).
2. **Execute:** Poll `approved` changes, read the external system's current version, call `change.begin` (stop on `E_STALE`), apply the write, and call `change.finish` with `done`, `refused` (with `reason` <= 4000 chars—returns to `draft` for revision), `not_done` (retryable), or `unknown` (timeout/disconnect).
3. **Reconcile:** Poll `uncertain` changes, query the external system, and call `change.reconcile` with evidence. Never blindly retry before reconciling.

- Undo `after` is `{"compensate":"<orig>","receipt":"..."}`; fetch the original via `change.get` to read its `before`.
- Stamp the change ID into the external system's audit field for reconciliation and traceability.
- Give agents a read-only lookup tool returning `entity`, current content, version, and expected `after` shape.
- Use human-readable `entity` IDs (e.g. `reading/meter-3/2026-01-05T09:00`); validate existence during checks.
- Never put secrets in `after` or `receipt`.
- Restrict direct write credentials on the external system to this worker so nothing bypasses approval.

Current limits:
- `before` is delivered alongside check reports, so a policy needs at least one `hostChecks` entry for approvers to see diffs (omitted for >64 KB or `ref` payloads).
- In-chat dialogs hold up to 4 lines; larger diffs use the terminal/web approval tool.

## Audit Export

```sh
state-loop-engine export --db ledger.db --tenant t1 [--after <seq>] [--config config.json]
```

- Exports one tenant at a time as NDJSON ordered by `event.seq`.
- Pass the last exported `event.seq` to `--after` for incremental exports (never resume by change ID).
- Includes each change's current full payload (`change`); earlier revisions retain their event `digest` hashes.
- Flags `"untrusted": true` (and known `untrustedPaths`) to warn downstream consumers.
- Opens strictly read-only (`query_only`) with short batched read transactions—no lock file, no schema upgrades, zero write blocking. See [`SPEC.md`](SPEC.md) Section 14.

## Not Yet Supported

- Migrating ledgers or configs from legacy State-Loop (`state-loop` 0.10.x).
- Built-in OpenID Connect (OIDC) login (connect [your org's login](auth/README.md) or use `--dev-auth` locally).
- Content-based approver routing, delegation, or timeout escalation.
- Listing jobs, cross-change event query API, or ledger pruning (see [`designs/`](designs/) for 6-5). Lesson exchange is available as a separate [add-on](addons/lessons/README.md).
- Built-in email/chat delivery (forward `watch` output from your host).
- Binary code signing.
- Untested platforms: 32-bit OSes, Windows ARM, macOS < 15. macOS (Apple Silicon 26, Intel 15) and Linux ARM are tested on GitHub Actions only.

## Testing

```sh
python check.py
```

Builds the engine and runs all tests (unit, conformance, SDKs, approval web UI, HTTP entry) on your local OS. Multi-platform CI runs manually via [`engine.yml`](../.github/workflows/engine.yml). Individual suites:

```sh
cargo test --release
python conformance/accept.py --engine target/release/state-loop-engine
python conformance/accept_mcp.py --engine target/release/state-loop-engine
python conformance/accept_watch.py --engine target/release/state-loop-engine
python conformance/accept_sdk.py --engine target/release/state-loop-engine
python conformance/accept_lessons.py --engine target/release/state-loop-engine
python conformance/accept_rules.py --engine target/release/state-loop-engine
python conformance/accept_looser.py --engine target/release/state-loop-engine
```

Python conformance suites use stdlib only (`--only <name>` filters, `--jobs 6` parallelizes). `accept_looser.py` fuzzes rule pairs to verify that anything classified as non-loosening never accepts input rejected by the old rules (`--seed`, `--rounds`).

## Code Layout

| Path | Responsibility |
|---|---|
| `main.rs`, `engine.rs` | Line I/O, idempotency retries, transactions |
| `mcp.rs`, `chat.rs` | MCP server mode and in-chat approval prompts |
| `approve.rs` | Terminal approval tool |
| `rulebook.rs`, `ops/rules.rs`, `config/compare.rs` | `rules` CLI, rule-change lifecycle, loosening comparison (compile-checked against config fields) |
| `watch.rs` | `watch` and `hook` proactive notifications |
| `export.rs` | Read-only batched tenant audit export |
| `present.rs`, `host.rs` | Human-readable change rendering and host-identity dispatch |
| `protocol.rs`, `fields.rs`, `config.rs`, `error.rs` | Request/config schemas and error codes |
| `operations.json` | Operation metadata and JSON Schemas (unit-tested against `protocol.rs`) |
| `ops/` | Operation handlers (`lifecycle.rs`, `lessons.rs`, `reuse.rs`, `replace.rs`, `untrusted.rs`, `news.rs`) |
| `policy.rs`, `gates.rs` | Access gates (`gates.rs` is generated from `specs/change_contract.alang`—do not hand-edit) |
| `stages.rs` | Multi-stage approval resolution |
| `model.rs`, `rules.rs`, `pattern.rs`, `path.rs`, `diff.rs` | Data model, built-in rule engine, patterns, paths, diffs |
| `code.rs` | Strips comments and long string literals when showing reusable code to agents |
| `store.rs`, `schema.sql`, `schema_v2.sql`, `schema_v3.sql`, `lock.rs`, `sqlite.rs` | SQLite ledger, migrations, write lock, SQLite FFI |
| `sandbox/` | Subprocess JS sandbox (fresh environment per run, 1 s / 64 MB caps) |
| `json.rs`, `number.rs`, `sha256.rs`, `os.rs` | Canonical JSON, exact decimals, SHA-256, CSPRNG |
| `build.rs` | SQLite linkage selection |
| `check.py` | Local full build + test runner |
| `release.py` | Portable release binary builder |
| `web/` | Approval web UI |
| `http/`, `auth/` | HTTP entry, API keys, and auth (`auth/gates.mjs` generated from `specs/http_entry.alang`) |
| `licenses.py`, `licenses/` | Generates `THIRD-PARTY-LICENSES.txt` |
| `sdk/` | Python, Node.js, and .NET SDKs, A-Lang checker, packaging scripts |
| `addons/` | Optional add-ons ([`lessons/`](addons/lessons/README.md) lesson exchange) |

Ledger schema version is stored in `PRAGMA user_version`. Append new migrations to `FORMATS` in `store.rs` without altering released versions. Older engines return `E_LEDGER_NEWER` without touching newer ledgers.
