<div align="center">

<img src="docs/assets/logo.png" alt="State-Loop Logo" width="180" />

<h1>State-Loop</h1>

**Let AI agents change your data — without letting them change whatever they like.**

[Get started](#get-started) · [Connect MCP](#connect-an-ai-agent-mcp) · [Examples](#examples) · [Specification](engine/SPEC.md) · [AGENTS.md](AGENTS.md) · [llms.txt](llms.txt) · [Issues](https://github.com/Lin830326/state-loop/issues)

</div>

> [!WARNING]
> **State-Loop Engine v0.1 is a ground-up Rust rewrite of legacy Node.js State-Loop 0.10 (preserved on [`archive/v0-node`](https://github.com/Lin830326/state-loop/tree/archive/v0-node)).**
> Expect breaking changes before 1.0. **[npm (`state-loop-client` & `state-loop-lessons`)](https://www.npmjs.com/package/state-loop-client)**, **[PyPI (`state-loop-client`)](https://pypi.org/project/state-loop-client/)**, and **[GitHub Releases (`engine-v0.1.0`)](https://github.com/Lin830326/state-loop/releases/tag/engine-v0.1.0)** are live now.

State-Loop is a single-binary Rust engine backed by one SQLite ledger file. An AI agent never writes to your data directly — it proposes **what the record should look like afterwards**, and the engine enforces every step:

- **Policy-checked before write.** Proposals are validated against declarative rules, custom checks, or [A-Lang](https://github.com/Lin830326/alang) / Z3-verified rules. Failures tell the agent exactly what to fix.
- **Human-in-the-loop approval.** High-impact changes wait for a human via terminal CLI or the built-in [Approval Web UI](engine/web/README.md). By default, nobody can approve a change they wrote or edited.
- **Exactly-once & crash-safe.** Every request carries an idempotency key; writes execute once even if the agent, network, or engine crashes halfway.
- **Append-only audit trail & undo.** Records who proposed, checked, approved, and executed every change, and supports clean rollback.
- **Dual-loop learning & zero-token reuse.** Refused proposals distill into short lessons for future runs, and proven small transforms can be reused instead of rewritten.
- **Zero runtime dependencies & offline-first.** Single native binary + one SQLite file on your machine or server; makes zero outbound network calls.

## Packages & Integrations

| Integration | Package / Entry | Status | Notes |
|---|---|---|---|
| **Rust Engine** | `engine/` (`state-loop-engine`) | **Available (build from source)** | Single native binary, JSONL over stdio, zero outbound network |
| **MCP (AI Agents)** | `state-loop-engine mcp` / `POST /mcp` | **Built-in** | Stdio MCP & Streamable HTTP MCP (Claude Code, Antigravity CLI, Codex, VS Code, Cursor, Gemini CLI) |
| **Node.js / npm** | [`state-loop-client`](https://www.npmjs.com/package/state-loop-client) (`engine/sdk/node/`) | **Live on npm (`v0.1.0`)** | Node.js 22+, zero deps; bundles 5-platform engine, Approval Web UI, HTTP entry, and API key tool |
| **Python / PyPI** | [`state-loop-client`](https://pypi.org/project/state-loop-client/) (`engine/sdk/python/`) | **Live on PyPI (`v0.1.0`)** | Python 3.9+, zero deps; bundles engine for all 5 platforms |
| **.NET / NuGet** | `StateLoop.Client` (`engine/sdk/dotnet/`) | **`.nupkg` on [GitHub Releases](https://github.com/Lin830326/state-loop/releases/tag/engine-v0.1.0)** | .NET 10+, zero deps; bundles engine for all 5 platforms (NuGet publishing soon) |
| **HTTP & API Keys** | `engine/http/` & `engine/auth/` | **Built-in** | `POST /v1/call`, `POST /mcp`, `GET /v1/watch` (SSE), scoped Bearer keys |
| **Approval Web UI** | `engine/web/` | **Built-in** | Browser review queue with line-by-line before/after diff and lessons approval |

## Get Started

### Zero-install 5-line demo (Node.js 22+)

```sh
npx -y state-loop-client demo
```

Or install in your project (the 5-platform Rust engine binary is bundled inside, zero extra dependencies):

```sh
npm install state-loop-client      # Node.js 22+
pip install state-loop-client      # Python 3.9+ (run: state-loop-client demo)
```

The demo runs an end-to-end loop: an agent raises a price from `120` to `500`, gets blocked by a 10% rule, revises to `130`, attempts to approve its own change and is refused, then a human approves it and undoes it.

Or paste this prompt into your coding agent:

```text
Set up State-Loop from https://github.com/Lin830326/state-loop (`npx -y state-loop-client init --agent claude`) and run `npx -y state-loop-client demo`.
```

Btw, if State-Loop looks useful, mind dropping a star? [![Star on GitHub](https://img.shields.io/github/stars/Lin830326/state-loop?style=social)](https://github.com/Lin830326/state-loop)

<details>
<summary><b>Build from source (Rust)</b></summary>

```sh
git clone https://github.com/Lin830326/state-loop && cd state-loop
cargo build --release --manifest-path engine/Cargo.toml

# Linux / macOS
STATE_LOOP_ENGINE="$PWD/engine/target/release/state-loop-engine" \
  node engine/sdk/node/cli.mjs demo
```

```powershell
# Windows (PowerShell)
$env:STATE_LOOP_ENGINE = "$PWD\engine\target\release\state-loop-engine.exe"
node engine/sdk/node/cli.mjs demo
```

</details>

### Supported Platforms

| Platform | Build Prerequisites |
|---|---|
| Windows x64 | Rust 1.89+ (`x86_64-pc-windows-gnu` toolchain with MinGW-w64 `dlltool` on `PATH`), Node.js 22+, Python 3.9+ |
| Linux x64 / arm64 (glibc & Alpine musl) | Rust 1.89+, `libsqlite3-dev`, Python 3.9+ (`python3-venv`), Node.js 22+ |
| macOS (Apple Silicon & Intel) | Rust 1.89+, Xcode Command Line Tools, Node.js 22+, Python 3.9+ |

Run the full verification suite locally:

```sh
python engine/check.py
```

## Connect an AI Agent (MCP)

Wire State-Loop into your coding agent with one command:

```sh
npx -y state-loop-client init --agent claude
```

This creates `.state-loop/config.json` with an example policy, adds the engine to the agent's MCP configuration, and prints the terminal approval command (`a` approve, `b` return, `c` reject).

| `--agent` | Status |
|---|---|
| `claude` (Claude Code), `agy` (Antigravity CLI) | Verified across all 9 end-to-end scenarios |
| `codex`, `vscode` | Connection and proposal verified ([#13](https://github.com/Lin830326/state-loop/issues/13)) |
| `cursor`, `gemini` | Written from official docs; seeking testers ([#13](https://github.com/Lin830326/state-loop/issues/13)) |

For remote agents and services, start the built-in [HTTP & Streamable HTTP MCP entry](engine/http/README.md) (`POST /mcp`, `POST /v1/call`, `GET /v1/watch`) with scoped API keys from [`engine/auth/`](engine/auth/README.md).

## Examples

### Define a policy (`config.json`)

Orders up to `1,000` write immediately, orders up to `10,000` wait for one human approver, and anything above `10,000` is refused:

```json
{
  "policies": [{
    "entity": "order/*",
    "execution": "engine",
    "rules": [
      { "name": "limit", "path": "total", "op": "lte", "value": 10000, "message": "An order cannot be over 10,000" }
    ],
    "approval": {
      "count": 1,
      "unless": { "path": "total", "op": "lte", "value": 1000 }
    },
    "undo": { "mode": "restore" }
  }]
}
```

Active rules are stored inside the ledger. Editing `config.json` does nothing until submitted via `rules apply`; stricter rules apply immediately, while looser rules require human approval.

### Node.js SDK

```js
import { Engine } from './engine/sdk/node/index.mjs';

const engine = new Engine({ db: 'ledger.db', config: 'config.json' });
const bot = engine.agent('order-bot', { tenant: 't1' });
const amy = engine.human('amy', { tenant: 't1' }); // from your sign-in, never from the agent

const now = await bot.call('state.context', { entity: 'order/7' });
const { change } = await bot.call('change.propose', {
  entity: 'order/7',
  key: 'PO-1001',
  baseVersion: now.version,
  after: { inline: { total: 5000 } },
  summary: 'Restock',
});

if (change.state === 'draft') console.log(change.issues);
if (change.state === 'pending') {
  await amy.call('change.decide', { change: change.change, decision: 'approve', digest: change.digest });
}
console.log((await bot.call('state.read', { entity: 'order/7' })).content); // { total: 5000 }
await engine.close();
```

### Python SDK

```python
from state_loop_client import Engine

with Engine(db="ledger.db", config="config.json") as engine:
    bot = engine.agent("order-bot", tenant="t1")
    amy = engine.human("amy", tenant="t1")

    now = bot.call("state.context", {"entity": "order/7"})
    res = bot.call("change.propose", {
        "entity": "order/7",
        "key": "PO-1001",
        "baseVersion": now["version"],
        "after": {"inline": {"total": 5000}},
        "summary": "Restock",
    })
    change = res["change"]
    if change["state"] == "pending":
        amy.call("change.decide", {"change": change["change"], "decision": "approve", "digest": change["digest"]})
```

### Approval Web UI

Managers can review pending changes with exact line-by-line before/after diffs and approve, return, or reject from a browser. See [`engine/web/README.md`](engine/web/README.md) to launch the approval server locally or connect it to your organization's login.

## Repository

| Directory | Contents |
|---|---|
| [`engine/`](engine/README.md) | Rust engine source, [`SPEC.md`](engine/SPEC.md), conformance suites, and release scripts |
| [`engine/sdk/`](engine/sdk/README.md) | [Python](engine/sdk/python/README.md), [Node.js](engine/sdk/node/README.md), and [.NET](engine/sdk/dotnet/README.md) client SDKs |
| [`engine/web/`](engine/web/README.md) | Browser-based Approval Web UI & lessons review page |
| [`engine/http/`](engine/http/README.md) | HTTP entry (`POST /v1/call`, `POST /mcp`, `GET /v1/watch`) |
| [`engine/auth/`](engine/auth/README.md) | Scoped API key management and pluggable human identity hook |
| [`engine/addons/`](engine/addons/lessons/README.md) | Optional add-ons (starting with cross-ledger lesson exchange) |
| [`specs/`](specs/change_contract.alang) | Access and lifecycle invariants written in A-Lang and verified by Z3 |
| [`docs/work-orders/`](docs/work-orders/README.md) | Module roadmap, file ownership, and contributor rules |
| [`docs/contract/`](docs/contract/v1-draft.md) | Shared interface contract and design rationale |

## Ecosystem (State-Loop × A-Lang Ω)

State-Loop serves as the transactional runtime alongside the [A-Lang Ω](https://github.com/Lin830326/alang) verification ecosystem:

| Project | Role |
|---|---|
| [`alang`](https://github.com/Lin830326/alang) | Declarative rule & pricing DSL proved with Z3 and Farkas certificates |
| [`phycord`](https://github.com/Lin830326/phycord) | Space-navigated operational workflow gates (`release`, `sec_incident`, `infra_change`) |
| [`a2a-alang-contract`](https://github.com/Lin830326/a2a-alang-contract) | Verifiable A2A v1.0 contract extension in Go with pure-Go rational Farkas verification |
| [`ui-geometry-audit`](https://github.com/Lin830326/ui-geometry-audit) | Screenshot-free headless Chrome UI geometry & functional invariants |
| [`gemcast`](https://github.com/Lin830326/gemcast) | Fail-closed repo bundling & 0-token Gemini Web CDP projection |
| [`agy-doctor`](https://github.com/Lin830326/agy-doctor) | Zero-dependency Go Antigravity customization auditor & MCP App |
| [`architect-skill`](https://github.com/Lin830326/architect-skill) | Z3-gated planning, subtraction-first review & delivery workflow |
| [`eng-toolkit`](https://github.com/Lin830326/eng-toolkit) | Deterministic engineering computation & `pint` unit verification |
| [`tactile-html-editor`](https://github.com/Lin830326/tactile-html-editor) | Tactile visual HTML editor with prompt-injection resistance |

## Contributing, Security & License

- **Agent & Contributor Guide:** Read [`AGENTS.md`](AGENTS.md) and [`CONTRIBUTING.md`](CONTRIBUTING.md) (machine-readable summary in [`llms.txt`](llms.txt)).

- **Roadmap & Issues:** See open [Issues](https://github.com/Lin830326/state-loop/issues) and [`docs/work-orders/`](docs/work-orders/README.md).
- **Security:** Report vulnerabilities privately following [`SECURITY.md`](SECURITY.md).
- **License:** [Apache License 2.0](LICENSE) (see also [`NOTICE`](NOTICE) and [`engine/THIRD-PARTY-LICENSES.txt`](engine/THIRD-PARTY-LICENSES.txt)).
