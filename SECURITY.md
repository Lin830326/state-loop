# Security Policy

## Reporting a Vulnerability

**Please do not open a public issue.** Use GitHub's [private vulnerability reporting](https://github.com/Lin830326/state-loop/security/advisories/new) and include:

- The version, operating system, and package you are using
- Steps to reproduce using made-up data (do not attach real ledgers, keys, or customer data)
- What an attacker can achieve

We aim to respond within 72 hours. Details are published only after a fix is released.

Only the latest version receives security fixes. Please upgrade and verify before reporting.

## What Counts as a Vulnerability

Any case where an AI agent, another tenant, or an unauthenticated caller can do the following using only the engine's own interfaces:

- Modify data without passing rules or required approval, approve a change they authored or edited, or impersonate another actor
- Read another tenant's data, or read content configured to be hidden from agents
- Escape the agent code sandbox to access files, environment variables, or the network
- Use the HTTP entry or the approval web UI without a valid key or sign-in, or trick a signed-in user from another site into approving a change
- Cause an approver to see different content from what is actually written
- Deny service to other users of the engine

## Known Limitations (Not Vulnerabilities)

These are documented design boundaries rather than vulnerabilities. Issues proposing better approaches are welcome:

- **Programs running under the same OS account as the engine with shell/command access** can edit the ledger file directly or claim to be an approver. Names passed via `--as`, `--approver`, and `--roles` are not verified by the engine. To isolate them, run the engine under a [separate account or container](engine/README.md#direct-use-by-ai-agents-mcp).
- **In-chat approval (`inChat`)** relies on the answer returned by the AI tool; the engine cannot verify that a human clicked it. It is off by default and should not be enabled for high-risk data.
- **`--dev-auth`** is a passwordless test sign-in intended for localhost only.
- **The HTTP entry and approval web UI do not terminate TLS.** Place an HTTPS reverse proxy in front of them.
- Bugs in your own custom checks, workers, sign-in modules, or policy rules.

## Downloaded Files

Release packages and engine binaries are not code-signed. Each release includes `SHA256SUMS` so you can verify that downloaded files have not been tampered with.
