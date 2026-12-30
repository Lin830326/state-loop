# State-Loop Engine

Let AI agents modify data safely: the agent proposes the desired end state, the engine validates it against rules, asks a human for approval when required, writes only after everything passes, keeps a full audit trail, and supports undo.

To use it, start with the [client packages](engine/sdk/README.md) (or see the [engine overview](engine/README.md)). **To contribute, start with the [work orders](docs/work-orders/README.md)**, which cover module boundaries, environment setup, and shared rules.

| Directory | Contents |
|---|---|
| [`docs/work-orders/`](docs/work-orders/README.md) | Work orders for the seven modules |
| [`engine/`](engine/README.md) | Engine source code, [specification](engine/SPEC.md), and conformance tests |
| [`engine/sdk/`](engine/sdk/README.md) | Python, Node.js, and .NET packages, plus how to connect the engine to AI agents |
| [`docs/contract/`](docs/contract/v1-draft.md) | Shared interface documentation and design rationale |
| [`specs/`](specs/change_contract.alang) | Access and lifecycle rules written in A-Lang and verified by Z3 |

**Not yet published.** Links to GitHub releases inside package docs are not live yet; refer to the files in this repository instead.

To report a vulnerability, follow our [security policy](SECURITY.md) privately. License: [Apache License 2.0](LICENSE)
