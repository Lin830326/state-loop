# Client SDKs

Connect the [State-Loop engine](../README.md) to your systems and AI agents. One package each for Python, Node, and .NET, with zero third-party dependencies.

Proposing changes, approving, watching notifications, and integrating external systems are supported in all three. `init` is available in Python and Node. The approval web UI, HTTP gateway, and A-Lang validator are in the Node package, and work with systems written in any language: install the Node package on the machine holding the ledger and run its CLI commands.

| What you want to do | What to use |
|---|---|
| See what it does first | [Demo](#demo) |
| Validate and require approval before AI agents modify data | [`init`](#connecting-to-ai-agents) |
| Data lives in your own system (ERP, database, API) | Worker in [Python](python/README.md#data-in-external-systems), [Node](node/README.md#data-in-external-systems), or [.NET](dotnet/README.md#data-in-external-systems) |
| Propose, approve changes, or watch notifications in your own code | [Python](python/README.md), [Node](node/README.md), [.NET](dotnet/README.md) |
| Let humans approve in a browser | [Approval web UI](../web/README.md) (included in the Node package) |
| Let systems and AI agents on other machines connect | [HTTP gateway](../http/README.md) (included in the Node package) |
| Validate with custom A-Lang rules | [A-Lang validator](node/README.md#checking-with-a-lang-rules) (works regardless of where data lives or what language your system uses) |
| Other languages | No SDK needed: spawn the engine and send one JSON object per line. See the [engine docs](../README.md) |

## Installation

```sh
pip install state-loop-client      # Python 3.9+
npm install state-loop-client      # Node 22+, includes approval web UI and HTTP gateway
```

For .NET 10+, use `StateLoop.Client`; see [installation instructions](dotnet/README.md#installation).

The engine binary is bundled inside for Windows (x64), Linux (x64 and arm64, including Alpine), and macOS (Apple Silicon and Intel), with no external dependencies.

**Not yet published:** the commands above will not find packages on registries yet. Install from pre-built package files offline (also works for air-gapped machines):

```sh
pip install --no-index --find-links <dir-with-wheels> state-loop-client      # pip automatically picks the matching .whl
npm install ./state-loop-client-0.1.0.tgz
```

You can also install directly from source (`pip install ./python`, `npm install ./node`) and point `STATE_LOOP_ENGINE` to the engine binary.

### Building Packages Yourself

```sh
python pack.py --engine ../target/release/state-loop-engine --out dist --internal      # internal company use only
python pack.py --engine engine1 engine2 ... --out dist                                 # public distribution
```

- Provide one engine binary per platform; you can pack on any OS since the target platform is detected from the binary header. Python produces one wheel per platform; Node produces a single tarball containing all platforms, plus a separate tarball for [lesson exchange](../addons/lessons/README.md).
- **For public distribution, build the engine with `release.py`.** Packing aborts with an explanation if the binary links system SQLite or glibc, or embeds build-machine paths.
- **Publishable npm packages require all five platform binaries.** If any platform is missing or `--internal` is passed, `private: true` is kept so npm rejects accidental publishing. `--internal` wheels are also rejected by PyPI.
- When only one platform is provided, npm restricts installation to that platform. When a Linux binary links system glibc, older distros and Alpine are rejected by pip, and Alpine is rejected by npm.
- Automatically bundles engine and third-party licenses. Packing aborts if the license inventory is incomplete.

## Demo

```sh
state-loop-client demo          # Python
npx state-loop-client demo      # Node
```

For .NET, run from source — see the [.NET demo instructions](dotnet/README.md#demo).

```
1. Agent changes price/7 from 120 to 500. Blocked: max 10% change per step, currently 120
2. Agent retries with 130 based on the reason. Check passed, 1 more approval needed
3. Agent tries to approve its own change. Rejected: E_ACTOR_KIND
4. amy approves. Shop is now 130, receipt SHOP-4
5. Agent requests rollback, amy approves. Shop is back to 120
```

Requires no setup and leaves no files behind. The source code ([Python](python/src/state_loop_client/demo.py), [Node](node/demo.mjs), [.NET](dotnet/demo/Program.cs)) serves as a complete external-system integration example you can adapt directly.

## Connecting to AI Agents

Using the Python or Node package, run this inside your project directory (prefix with `npx` for Node):

```sh
state-loop-client init --agent claude
```

It will:
1. Create `.state-loop/` containing the ledger and an example order rule set (existing files are left untouched).
2. Start the engine once with that configuration to verify it works.
3. Add this MCP server to the agent's config file without modifying other entries (stops without overwriting if a server with the same name already exists).

At the end, it prints the next steps, including the command for approvers.

| `--agent` | Config file | Tested |
|---|---|---|
| `claude` (Claude Code) | `.mcp.json` | Yes |
| `agy` (Antigravity CLI) | `.agents/mcp_config.json` | Yes |
| `codex` | `.codex/config.toml` (project must be trusted first) | Verified connection and proposal creation |
| `cursor` | `.cursor/mcp.json` | Untested (per official docs) |
| `gemini` (Gemini CLI) | `.gemini/settings.json` | Untested (per official docs) |
| `vscode` | `.vscode/mcp.json` | Verified connection and proposal creation |

This connects to the engine on the same machine. For agents on another machine, use the [HTTP gateway](../http/README.md). See [agent conformance results](../conformance/agents/README.md) for tested versions and outcomes.

| Option | Purpose |
|---|---|
| `--id` | Agent identifier recorded on every change. Defaults to `--agent` |
| `--tenant` | Tenant name; tenants are isolated from each other. Defaults to `default` |
| `--approver` | Allow the human in the current chat to approve inline (currently Claude Code only). Review risks in the [engine docs](../README.md) first |
| `--name` | Server name shown to the agent. Defaults to `ledger` |
| `--dir` | Project directory. Defaults to the current directory |

- Multiple agents can be connected in the same directory and share the same ledger.
- **When a ledger already exists in the directory, the engine follows the rules stored in the ledger, not `config.json`.** If they differ, `init` warns you and prints a command to inspect the diff. If a ledger exists without `config.json`, `init` stops. Always inspect rules before using a `.state-loop/` folder from someone else.
- Paste the printed commands into PowerShell on Windows, or sh/bash/zsh elsewhere.
- If Codex's config uses `mcp_servers.<name>.command = ...` or `mcp_servers = {...}`, `init` will not edit it; it prints the two lines to add manually and completes the other steps.
- Config files contain absolute paths for this machine. When sharing a project, each person should run `init` locally and not commit the generated config.
- Next, edit `.state-loop/config.json` for your own data and rules. **Changes made after initialization must be submitted to take effect** (`init` prints the full command). Rule relaxations require a human to approve locally with the approval tool. To allow remote approvals or notifications, add `tenant` under `ruleChanges` (review the risks in the [engine docs](../README.md) first).
- **If the agent can execute arbitrary shell commands, these restrictions cannot stop it** — see the MCP security notes in the [engine docs](../README.md).

Engine subcommands can also be run through the SDK with the same arguments: `state-loop-client approve ...`, `watch ...`, `rules ...`, and `export ...`.

## Tests

```sh
export STATE_LOOP_ENGINE=$PWD/../target/release/state-loop-engine
(cd python && python -m unittest discover -s tests)
(cd node && node --test)          # A-Lang tests require alang and z3; skipped if absent
(cd dotnet && dotnet run --project tests --configuration Release)     # requires .NET 10 SDK
python ../conformance/accept_sdk.py --engine $STATE_LOOP_ENGINE
```

The final script verifies that Python and Node `init` produce identical results, all three SDK demos produce the same output, and packed packages install and run in a clean environment (including launching the approval web UI and HTTP gateway per the Node README). Without the .NET 10 SDK, only Python and Node are tested.
